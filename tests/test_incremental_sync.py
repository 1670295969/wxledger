"""只使用临时合成库的独立增量同步验收。"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from helpers import create_encrypted_fixture, create_plain_fixture
from wxledger import service as service_module
from wxledger.config import RuntimeConfig, load_config
from wxledger.errors import BudgetError, ConfigurationError, DecryptError, NotFoundError, PermissionProblem, SchemaError, SnapshotError
from helpers import (synthetic_service as WxLocalService, unlocked_call, encrypted_connection,
                     editable_index, encrypted_json, write_encrypted_json)

from wxledger.security import account_hash
from wxledger.store import account_store_dir, current_generation, list_generations

current_generation = unlocked_call(current_generation)
list_generations = unlocked_call(list_generations)


TABLES = ("messages", "contacts", "sessions", "articles", "favorites")


class IncrementalSyncTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wxledger-incremental-synthetic-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.account = "synthetic-incremental-account"
        self.source = self.base / "synthetic-source"
        self.db_root = self.source / self.account / "db_storage"
        self.db_root.mkdir(parents=True)
        self.first = self.db_root / "a.db"
        self.second = self.db_root / "b.db"
        self.fixture(self.first, "a")
        self.fixture(self.second, "b")
        self.config = RuntimeConfig(root=self.source, store_dir=self.base / "store",
                                    export_dir=self.base / "exports", account_id=self.account)
        self.service = WxLocalService(self.config)

    def fixture(self, path, label):
        create_plain_fixture(path, [
            ("keep", "conversation", "sender", 1, label + "-keep"),
            ("modify", "conversation", "sender", 2, label + "-modify"),
            ("remove", "conversation", "sender", 3, label + "-remove"),
        ], [("article", label + "-title", "synthetic-account", 4, None, label + "-article")])
        with contextlib.closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("INSERT INTO wxlocal_contacts VALUES ('contact', ?, 'person')", (label + "-contact",))
            connection.execute("INSERT INTO wxlocal_sessions VALUES ('session', 'contact', 3, 1)")

    def execute(self, path, statement, parameters=()):
        if path.name == "index.sqlite.enc":
            with editable_index(path) as connection:
                connection.execute(statement, parameters)
        else:
            with contextlib.closing(sqlite3.connect(path)) as connection, connection:
                connection.execute(statement, parameters)

    def update_first(self, content="a-updated"):
        self.execute(self.first, "UPDATE wxlocal_messages SET content=? WHERE id='modify'", (content,))

    def index(self, service=None):
        selected = service or self.service
        return current_generation(selected.store_dir, self.account)[1] / "index.sqlite.enc"

    def rows(self, path=None):
        with contextlib.closing(encrypted_connection(path or self.index())) as connection:
            connection.row_factory = sqlite3.Row
            return {
                table: {row["stable_id"]: {key: row[key] for key in row.keys() if key != "generation"}
                        for row in connection.execute(f"SELECT * FROM {table} ORDER BY stable_id")}
                for table in TABLES
            }

    def contents(self):
        return {row["content"] for row in self.rows()["messages"].values()}

    def observed_refresh(self, service=None):
        with mock.patch.object(service_module, "source_connection", wraps=service_module.source_connection) as stage, \
                mock.patch.object(service_module, "parse_database", wraps=service_module.parse_database) as parse:
            result = (service or self.service).refresh()
        staged = [Path(call.args[0]).name for call in stage.call_args_list]
        parsed = [call.args[3] for call in parse.call_args_list]
        return result, staged, parsed

    def assert_full_equivalent(self, encrypted=()):
        oracle = WxLocalService(replace(self.config, store_dir=self.base / "full-store",
                                        export_dir=self.base / "full-exports", sync_strategy="full"))
        for relative, passphrase in encrypted:
            oracle.import_key_prompt(self.account, relative, "passphrase", passphrase)
        full = oracle.refresh()
        self.assertEqual(self.rows(), self.rows(self.index(oracle)))
        incremental = current_generation(self.service.store_dir, self.account)[2]
        self.assertEqual(incremental["status"], full["status"])
        self.assertEqual(incremental["coverage"]["records"], full["coverage"]["records"])
        self.assertEqual(incremental["coverage"]["text_bytes"], full["coverage"]["text_bytes"])

    def assert_delta(self, result, old_rows, *, parsed, reused, removed=0):
        manifest = encrypted_json(Path(result["manifest"]))
        sync = manifest["sync"]
        self.assertEqual(result["sync"], sync)
        self.assertEqual(sync["strategy"], "incremental")
        self.assertEqual(sync["parsed_databases"], parsed)
        self.assertEqual(sync["reused_databases"], reused)
        self.assertEqual(sync["removed_databases"], removed)
        current = self.rows()
        expected = {}
        for table in TABLES:
            old, new = old_rows[table], current[table]
            common = old.keys() & new.keys()
            updated = sum(old[stable_id] != new[stable_id] for stable_id in common)
            expected[table] = {"inserted": len(new.keys() - old.keys()),
                               "deleted": len(old.keys() - new.keys()),
                               "updated": updated, "unchanged": len(common) - updated}
        self.assertEqual(sync["operations"], expected)
        for operation in ("inserted", "deleted", "updated", "unchanged"):
            self.assertEqual(sync[operation], sum(counts[operation] for counts in expected.values()))

    def assert_current_unchanged(self, generation, old_bytes):
        self.assertEqual(current_generation(self.service.store_dir, self.account)[0], generation)
        self.assertEqual(self.index().read_bytes(), old_bytes)
        self.assertEqual(list_generations(self.service.store_dir, self.account), [generation])
        builds = account_store_dir(self.service.store_dir, self.account) / "generations"
        self.assertEqual(list(builds.glob(".building-*")), [])

    def test_strategy_defaults_strict_validation_and_full_forces_refresh(self):
        self.assertEqual(self.config.sync_strategy, "incremental")
        path = self.base / "config.json"
        path.write_text('{"sync_strategy":"full"}', encoding="utf-8")
        self.assertEqual(load_config(path).sync_strategy, "full")
        for value in ("invalid", "", None, True, [], 1):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError):
                    replace(self.config, sync_strategy=value)
                path.write_text(json.dumps({"sync_strategy": value}), encoding="utf-8")
                with self.assertRaises(ConfigurationError):
                    load_config(path)
        full = WxLocalService(replace(self.config, sync_strategy="full"))
        first, staged, parsed = self.observed_refresh(full)
        self.assertEqual(staged, ["a.db", "b.db"])
        self.assertEqual(parsed, ["a.db", "b.db"])
        second, staged, parsed = self.observed_refresh(full)
        self.assertEqual(staged, ["a.db", "b.db"])
        self.assertEqual(parsed, ["a.db", "b.db"])
        self.assertNotEqual(first["generation"], second["generation"])

    def test_first_refresh_parses_all_then_noop_performs_no_stage_or_parse(self):
        first, staged, parsed = self.observed_refresh()
        self.assertEqual(first["status"], "complete")
        self.assertEqual(staged, ["a.db", "b.db"])
        self.assertEqual(parsed, ["a.db", "b.db"])
        pointer = account_store_dir(self.service.store_dir, self.account) / "current.json"
        old_pointer = pointer.read_bytes()
        old_stat = pointer.stat()
        old_index = self.index().read_bytes()
        second, staged, parsed = self.observed_refresh()
        self.assertEqual(second["status"], "no-op")
        self.assertEqual(second["generation"], first["generation"])
        self.assertEqual((staged, parsed), ([], []))
        self.assertEqual(pointer.read_bytes(), old_pointer)
        self.assertEqual(pointer.stat().st_mtime_ns, old_stat.st_mtime_ns)
        self.assertEqual(self.index().read_bytes(), old_index)
        self.assert_full_equivalent()

    def test_one_changed_database_reuses_other_and_preserves_old_cursor_and_index(self):
        first = self.service.refresh()
        old_index = self.index()
        old_bytes = old_index.read_bytes()
        old_stat = old_index.stat()
        old_rows = self.rows()
        cursor = self.service.messages(limit=1)["next_cursor"]
        old_page = self.service.messages(cursor=cursor)
        self.update_first()
        result, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["a.db"], ["a.db"]))
        self.assertNotEqual(result["generation"], first["generation"])
        new_rows = self.rows()
        for table in TABLES:
            for stable_id, row in old_rows[table].items():
                if row["source"].startswith("b.db:"):
                    self.assertEqual(new_rows[table][stable_id], row)
        self.assertIn("a-updated", self.contents())
        self.assertNotIn("a-modify", self.contents())
        self.assertEqual(self.service.messages(cursor=cursor), old_page)
        self.assertEqual(old_index.read_bytes(), old_bytes)
        self.assertEqual(old_index.stat().st_mtime_ns, old_stat.st_mtime_ns)
        self.assertNotEqual(self.index().stat().st_ino, old_stat.st_ino)
        self.assert_delta(result, old_rows, parsed=1, reused=1)
        for item in self.service.messages()["items"]:
            self.assertEqual(item["generation"], result["generation"])
        self.assert_full_equivalent()

    def test_metadata_only_source_change_produces_no_business_dml(self):
        initial = self.service.refresh()
        old_rows = self.rows()
        before = self.first.stat()
        os.utime(self.first, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        result, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), ([], []))
        self.assertEqual(self.rows(), old_rows)
        if result["status"] == "no-op":
            self.assertEqual(initial["generation"], result["generation"])
        else:
            self.assert_delta(result, old_rows, parsed=0, reused=2)

    def test_mixed_insert_update_delete_rows_and_all_record_types_match_full(self):
        self.service.refresh()
        self.update_first()
        self.execute(self.first, "DELETE FROM wxlocal_messages WHERE id='remove'")
        self.execute(self.first, "INSERT INTO wxlocal_messages VALUES ('added','conversation','sender',5,'a-added')")
        self.execute(self.first, "UPDATE wxlocal_contacts SET display_name='new-contact'")
        self.execute(self.first, "UPDATE wxlocal_sessions SET unread_count=7")
        self.execute(self.first, "UPDATE wxlocal_articles SET title='new-title', content='new-article'")
        _, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["a.db"], ["a.db"]))
        self.assertEqual(self.contents(), {"a-keep", "a-updated", "a-added", "b-keep", "b-modify", "b-remove"})
        self.assert_full_equivalent()

    def test_actual_index_dml_does_not_rewrite_unchanged_business_rows(self):
        self.service.refresh()
        old_rows = self.rows()
        old_index = self.index()
        old_bytes = old_index.read_bytes()
        per_connection = []
        real_connect = sqlite3.connect

        def traced_connect(database, *args, **kwargs):
            connection = real_connect(database, *args, **kwargs)
            # 全量索引可能是 :memory:（无 tmpfs 时回退），也可能是 /dev/shm 上的
            # tmpfs 工作库（0.6.1 起为压低构建峰值的默认路径）；两者都要追踪，
            # 后面仍按「是否触及 record_owners」筛出唯一的索引连接。
            if database == ":memory:" or str(database).startswith("/dev/shm/.wxlocal-work-"):
                bucket = []
                per_connection.append(bucket)
                connection.set_trace_callback(bucket.append)
            return connection

        self.update_first()
        self.execute(self.first, "DELETE FROM wxlocal_messages WHERE id='remove'")
        self.execute(self.first, "INSERT INTO wxlocal_messages VALUES ('added','conversation','sender',5,'a-added')")
        self.execute(self.first, "UPDATE wxlocal_contacts SET display_name='new-contact'")
        self.execute(self.first, "UPDATE wxlocal_sessions SET unread_count=7")
        self.execute(self.first, "UPDATE wxlocal_articles SET title='new-title'")
        with mock.patch.object(sqlite3, "connect", side_effect=traced_connect):
            result = self.service.refresh()
        new_rows = self.rows()
        expected = set()
        for table in TABLES:
            old, new = old_rows[table], new_rows[table]
            expected.update((table, "INSERT", stable_id) for stable_id in new.keys() - old.keys())
            expected.update((table, "DELETE", stable_id) for stable_id in old.keys() - new.keys())
            expected.update((table, "UPDATE", stable_id) for stable_id in old.keys() & new.keys()
                            if old[stable_id] != new[stable_id])
        # 只认全量索引连接的语句：它是唯一会触及 record_owners 的工作库
        # （可能是 :memory:，也可能是 /dev/shm 上的 tmpfs 文件库）。
        # 元数据投影库（meta.sqlite.enc）每次刷新都从全量索引重新派生，
        # 其中的全量 INSERT 是派生成本，不是"重写未变化的业务行"。
        statements = [statement for bucket in per_connection
                      if any("record_owners" in item for item in bucket) for statement in bucket]
        actual = []
        pattern = r"^\s*(INSERT(?:\s+OR\s+\w+)?\s+INTO|UPDATE|DELETE\s+FROM)\s+[\"`\[]?(messages|contacts|sessions|articles)\b"
        for statement in statements:
            matched = re.match(pattern, statement, flags=re.IGNORECASE)
            if matched is None:
                continue
            operation = matched.group(1).split()[0].upper()
            table = matched.group(2).lower()
            identifiers = [stable_id for stable_id in old_rows[table].keys() | new_rows[table].keys()
                           if stable_id in statement]
            self.assertEqual(len(identifiers), 1, statement)
            actual.append((table, operation, identifiers[0]))
        self.assertEqual(set(actual), expected)
        self.assertEqual(len(actual), len(expected))
        self.assertEqual(len(actual), 6)
        self.assert_delta(result, old_rows, parsed=1, reused=1)
        self.assertEqual(old_index.read_bytes(), old_bytes)
        self.assert_full_equivalent()

    def test_database_addition_and_deletion_do_not_reparse_remaining_databases(self):
        self.service.refresh()
        old_rows = self.rows()
        third = self.db_root / "c.db"
        self.fixture(third, "c")
        added, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["c.db"], ["c.db"]))
        self.assertEqual(added["coverage"]["database_count"], 3)
        self.assert_delta(added, old_rows, parsed=1, reused=2)
        self.assert_full_equivalent()
        old_rows = self.rows()
        self.second.unlink()
        deleted, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), ([], []))
        self.assertEqual(deleted["coverage"]["database_count"], 2)
        self.assert_delta(deleted, old_rows, parsed=0, reused=2, removed=1)
        self.assertTrue(all(not row["source"].startswith("b.db:")
                            for table in self.rows().values() for row in table.values()))
        self.assert_full_equivalent()

    def test_database_removal_uses_exact_ownership_not_source_prefix(self):
        shadow = self.db_root / "a.db:shadow.db"
        self.fixture(shadow, "shadow")
        self.service.refresh()
        old_rows = self.rows()
        self.first.unlink()
        result, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), ([], []))
        self.assert_delta(result, old_rows, parsed=0, reused=2, removed=1)
        self.assertIn("shadow-keep", self.contents())
        self.assertNotIn("a-keep", self.contents())
        self.assert_full_equivalent()

    def test_content_change_detected_even_with_colliding_metadata(self):
        import wxledger.sync as sync_module

        versions = {}
        real_version = sync_module._version

        def same_metadata(info):
            return versions.setdefault((info.st_dev, info.st_ino), real_version(info))

        with mock.patch.object(sync_module, "_version", side_effect=same_metadata):
            self.service.refresh()
            before = self.first.stat()
            self.update_first("a-change")
            self.assertEqual(before.st_size, self.first.stat().st_size)
            os.utime(self.first, ns=(before.st_atime_ns, before.st_mtime_ns))
            _, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["a.db"], ["a.db"]))
        self.assertIn("a-change", self.contents())
        self.assert_full_equivalent()

    def test_wal_only_commit_invalidates_only_its_database(self):
        connection = sqlite3.connect(self.first)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.service.refresh()
        old_main = self.first.read_bytes()
        connection.execute("UPDATE wxlocal_messages SET content='wal-only-change' WHERE id='modify'")
        connection.commit()
        self.assertEqual(self.first.read_bytes(), old_main)
        wal = Path(str(self.first) + "-wal")
        self.assertGreater(wal.stat().st_size, 32)
        _, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["a.db"], ["a.db"]))
        self.assertIn("wal-only-change", self.contents())
        self.assert_full_equivalent()

    def test_configuration_change_invalidates_database_reuse(self):
        first = self.service.refresh()
        configured = WxLocalService(replace(self.config, default_page_size=2))
        result, staged, parsed = self.observed_refresh(configured)
        self.assertNotEqual(result["generation"], first["generation"])
        self.assertEqual((staged, parsed), (["a.db", "b.db"], ["a.db", "b.db"]))
        self.assertEqual(configured.refresh()["status"], "no-op")

    def test_same_account_relative_paths_in_another_root_do_not_reuse(self):
        initial = self.service.refresh()
        other_source = self.base / "other-synthetic-source"
        other_db_root = other_source / self.account / "db_storage"
        other_db_root.mkdir(parents=True)
        shutil.copyfile(self.first, other_db_root / "a.db")
        shutil.copyfile(self.second, other_db_root / "b.db")
        configured = WxLocalService(replace(self.config, root=other_source))
        result, staged, parsed = self.observed_refresh(configured)
        self.assertNotEqual(result["generation"], initial["generation"])
        self.assertEqual(result["sync"]["strategy"], "full")
        self.assertEqual((staged, parsed), (["a.db", "b.db"], ["a.db", "b.db"]))
        self.assertEqual(result["sync"]["reused_databases"], 0)

    def test_source_directory_disappearing_or_replaced_while_waiting_for_writer_fails(self):
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        real_writer = service_module.generation_writer
        moved = self.db_root.with_name("moved-synthetic-db-storage")
        for replacement in (False, True):
            with self.subTest(replacement=replacement):
                @contextlib.contextmanager
                def writer_with_missing_source(*args, **kwargs):
                    with real_writer(*args, **kwargs) as writer:
                        self.db_root.rename(moved)
                        if replacement:
                            self.db_root.mkdir()
                        try:
                            yield writer
                        finally:
                            if replacement:
                                self.db_root.rmdir()
                            moved.rename(self.db_root)

                with mock.patch.object(service_module, "generation_writer", side_effect=writer_with_missing_source):
                    with self.assertRaises((NotFoundError, SnapshotError)):
                        self.service.refresh()
                self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_current_index_business_tampering_rejected_for_noop_and_changed_refresh(self):
        initial = self.service.refresh()
        index = self.index()
        original = index.read_bytes()
        for changed in (False, True):
            with self.subTest(changed=changed):
                self.execute(index, "UPDATE messages SET content='synthetic-index-tamper' WHERE source='a.db:wxlocal_messages'")
                damaged = index.read_bytes()
                if changed:
                    self.update_first()
                try:
                    with self.assertRaises((SchemaError, SnapshotError)):
                        self.service.refresh()
                    self.assert_current_unchanged(initial["generation"], damaged)
                finally:
                    index.write_bytes(original)

    def test_current_index_missing_and_broken_ownership_fail_closed(self):
        initial = self.service.refresh()
        index = self.index()
        original = index.read_bytes()
        manifest_path = Path(initial["manifest"])
        manifest_bytes = manifest_path.read_bytes()
        for statement in (
            "DELETE FROM record_owners WHERE database_path='a.db'",
            "UPDATE record_owners SET database_path='b.db' WHERE database_path='a.db'",
        ):
            with self.subTest(statement=statement):
                self.execute(index, statement)
                damaged = index.read_bytes()
                manifest = encrypted_json(manifest_path)
                manifest["index_sha256"] = hashlib.sha256(damaged).hexdigest()
                write_encrypted_json(manifest_path, manifest)
                try:
                    with self.assertRaises((SchemaError, SnapshotError)):
                        self.service.refresh()
                    self.assertEqual(current_generation(self.service.store_dir, self.account)[0], initial["generation"])
                    self.assertEqual(index.read_bytes(), damaged)
                finally:
                    index.write_bytes(original)
                    manifest_path.write_bytes(manifest_bytes)
        moved = index.with_name("synthetic-index-held.sqlite")
        index.rename(moved)
        try:
            with self.assertRaises((SchemaError, SnapshotError, NotFoundError, PermissionProblem)):
                self.service.refresh()
            pointer = account_store_dir(self.service.store_dir, self.account) / "current.json"
            self.assertEqual(json.loads(pointer.read_text(encoding="utf-8"))["generation"], initial["generation"])
        finally:
            moved.rename(index)

    def test_ownership_prefix_shadow_mismatch_rejected_even_with_recomputed_digest(self):
        shadow = self.db_root / "a.db:shadow.db"
        self.fixture(shadow, "shadow")
        initial = self.service.refresh()
        index = self.index()
        original = index.read_bytes()
        manifest_path = Path(initial["manifest"])
        manifest_bytes = manifest_path.read_bytes()
        self.execute(index, "UPDATE record_owners SET database_path='a.db' WHERE database_path='a.db:shadow.db'")
        damaged = index.read_bytes()
        manifest = encrypted_json(manifest_path)
        manifest["index_sha256"] = hashlib.sha256(damaged).hexdigest()
        write_encrypted_json(manifest_path, manifest)
        try:
            with self.assertRaises((SchemaError, SnapshotError)):
                self.service.refresh()
            self.assertEqual(current_generation(self.service.store_dir, self.account)[0], initial["generation"])
            self.assertEqual(index.read_bytes(), damaged)
        finally:
            index.write_bytes(original)
            manifest_path.write_bytes(manifest_bytes)

    def test_reused_database_budgets_are_not_taken_from_manifest_counts(self):
        service = WxLocalService(replace(self.config, max_total_records=12))
        initial = service.refresh()
        old_bytes = self.index().read_bytes()
        manifest_path = Path(initial["manifest"])
        manifest = encrypted_json(manifest_path)
        for item in manifest["coverage"]["databases"]:
            item["records"] = dict.fromkeys(TABLES, 0)
            item["text_bytes"] = 0
        manifest["coverage"]["records"] = dict.fromkeys(TABLES, 0)
        manifest["coverage"]["text_bytes"] = 0
        write_encrypted_json(manifest_path, manifest)
        self.execute(self.first, "INSERT INTO wxlocal_messages VALUES ('extra','conversation','sender',5,'extra')")
        with self.assertRaises((BudgetError, SchemaError, SnapshotError)):
            service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_record_budget_counts_reused_database(self):
        service = WxLocalService(replace(self.config, max_total_records=12))
        initial = service.refresh()
        old_bytes = self.index().read_bytes()
        self.execute(self.first, "INSERT INTO wxlocal_messages VALUES ('extra','conversation','sender',5,'extra')")
        with mock.patch.object(service_module, "parse_database", wraps=service_module.parse_database) as parse:
            with self.assertRaises(BudgetError):
                service.refresh()
        self.assertEqual([call.args[3] for call in parse.call_args_list], ["a.db"])
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_text_budget_counts_reused_database(self):
        baseline = self.service.refresh()
        total = baseline["coverage"]["text_bytes"]
        service = WxLocalService(replace(self.config, max_text_bytes=total))
        initial = service.refresh()
        old_bytes = self.index().read_bytes()
        self.update_first("a-modify" + "x" * (total // 2))
        with mock.patch.object(service_module, "parse_database", wraps=service_module.parse_database) as parse:
            with self.assertRaises(BudgetError):
                service.refresh()
        self.assertEqual([call.args[3] for call in parse.call_args_list], ["a.db"])
        self.assertEqual(current_generation(self.service.store_dir, self.account)[0], initial["generation"])
        self.assertEqual(self.index().read_bytes(), old_bytes)

    def test_changed_unknown_schema_drops_old_rows_but_reuses_other_database(self):
        self.service.refresh()
        self.execute(self.first, "CREATE TABLE unknown_table (value TEXT)")
        result, staged, parsed = self.observed_refresh()
        self.assertEqual(result["status"], "partial")
        self.assertEqual((staged, parsed), (["a.db"], []))
        self.assertTrue(all(row["source"].startswith("b.db:")
                            for table in self.rows().values() for row in table.values()))
        self.assert_full_equivalent()

    def test_deleting_every_database_never_returns_old_complete_as_noop(self):
        initial = self.service.refresh()
        old_index = self.index()
        old_bytes = old_index.read_bytes()
        old_rows = self.rows()
        cursor = self.service.messages(limit=1)["next_cursor"]
        old_page = self.service.messages(cursor=cursor)
        self.first.unlink()
        self.second.unlink()
        result = self.service.refresh()
        self.assertEqual(result["status"], "partial")
        self.assertNotEqual(result["generation"], initial["generation"])
        self.assertEqual(result["coverage"]["database_count"], 0)
        self.assertIn("no_databases", {item["code"] for item in result["coverage"]["issues"]})
        self.assertTrue(all(not values for values in self.rows().values()))
        self.assert_delta(result, old_rows, parsed=0, reused=0, removed=2)
        self.assertEqual(result["sync"]["deleted"], 12)
        self.assertEqual(self.service.messages(cursor=cursor), old_page)
        self.assertEqual(old_index.read_bytes(), old_bytes)

    def test_parse_failure_preserves_current_and_old_index(self):
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        self.update_first()
        with mock.patch.object(service_module, "parse_database", side_effect=SnapshotError("合成解析失败")):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_failure_after_actual_merge_dml_never_publishes_partial_index(self):
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        self.update_first()
        real_merge = service_module.merge_database

        def merge_then_fail(*args, **kwargs):
            result = real_merge(*args, **kwargs)
            self.assertEqual(result["messages"]["updated"], 1)
            raise SnapshotError("合成增量写入后失败")

        with mock.patch.object(service_module, "merge_database", side_effect=merge_then_fail):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_mutation_of_reused_database_during_changed_stage_preserves_current(self):
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        self.update_first()
        real_stage = service_module.load_plain_snapshot

        def stage_then_mutate(source, *args, **kwargs):
            staged = real_stage(source, *args, **kwargs)
            self.execute(self.second, "UPDATE wxlocal_messages SET content='raced-reused-row' WHERE id='modify'")
            return staged

        with mock.patch.object(service_module, "load_plain_snapshot", side_effect=stage_then_mutate):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def encrypted_database(self):
        encrypted = self.db_root / "encrypted.db"
        passphrase = "synthetic-incremental-passphrase"
        create_encrypted_fixture(encrypted, passphrase, [("secret", "conversation", "sender", 20, "synthetic-encrypted-body")])
        self.service.import_key_prompt(self.account, encrypted.name, "passphrase", passphrase)
        return encrypted, passphrase

    def test_unchanged_sqlcipher_is_not_staged_decrypted_or_parsed(self):
        encrypted, passphrase = self.encrypted_database()
        self.service.refresh()
        self.update_first()
        with mock.patch("wxledger.crypto.authenticated_connection", wraps=__import__("wxledger.crypto", fromlist=["authenticated_connection"]).authenticated_connection) as decrypt:
            _, staged, parsed = self.observed_refresh()
        self.assertEqual((staged, parsed), (["a.db"], ["a.db"]))
        decrypt.assert_not_called()
        self.assertIn("synthetic-encrypted-body", self.contents())
        self.assert_full_equivalent([(encrypted.name, passphrase)])

    def test_wrong_sqlcipher_key_preserves_current_instead_of_reusing_decrypted_rows(self):
        encrypted, _ = self.encrypted_database()
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        self.service.import_key_prompt(self.account, encrypted.name, "passphrase", "synthetic-wrong-key")
        with self.assertRaises(DecryptError):
            self.service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_sqlcipher_key_replaced_during_parse_is_detected_before_publish(self):
        encrypted, passphrase = self.encrypted_database()
        initial = self.service.refresh()
        old_bytes = self.index().read_bytes()
        self.update_first()
        real_parse = service_module.parse_database

        def parse_then_replace_key(*args, **kwargs):
            result = real_parse(*args, **kwargs)
            self.service.import_key_prompt(self.account, encrypted.name, "passphrase", passphrase)
            return result

        with mock.patch.object(service_module, "parse_database", side_effect=parse_then_replace_key):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assert_current_unchanged(initial["generation"], old_bytes)

    def test_sqlcipher_key_replacement_invalidates_reuse(self):
        encrypted, passphrase = self.encrypted_database()
        initial = self.service.refresh()
        self.service.import_key_prompt(self.account, encrypted.name, "passphrase", passphrase)
        with mock.patch("wxledger.crypto.authenticated_connection", wraps=__import__("wxledger.crypto", fromlist=["authenticated_connection"]).authenticated_connection) as decrypt:
            result, staged, parsed = self.observed_refresh()
        self.assertNotEqual(initial["generation"], result["generation"])
        self.assertIn(encrypted.name, staged)
        self.assertIn(encrypted.name, parsed)
        self.assertEqual(decrypt.call_count, 1)
        self.assertIn("synthetic-encrypted-body", self.contents())
        self.assert_full_equivalent([(encrypted.name, passphrase)])

    def test_sqlcipher_database_reencrypted_with_new_key_matches_full(self):
        encrypted, _ = self.encrypted_database()
        initial = self.service.refresh()
        encrypted.unlink()
        passphrase = "synthetic-rotated-passphrase"
        create_encrypted_fixture(encrypted, passphrase,
                                 [("secret", "conversation", "sender", 20, "rotated-synthetic-body")])
        self.service.import_key_prompt(self.account, encrypted.name, "passphrase", passphrase)
        with mock.patch("wxledger.crypto.authenticated_connection", wraps=__import__("wxledger.crypto", fromlist=["authenticated_connection"]).authenticated_connection) as decrypt:
            result, staged, parsed = self.observed_refresh()
        self.assertNotEqual(result["generation"], initial["generation"])
        self.assertIn(encrypted.name, staged)
        self.assertIn(encrypted.name, parsed)
        self.assertEqual(decrypt.call_count, 1)
        self.assertIn("rotated-synthetic-body", self.contents())
        self.assertNotIn("synthetic-encrypted-body", self.contents())
        self.assert_full_equivalent([(encrypted.name, passphrase)])

    def test_missing_sqlcipher_key_drops_old_rows_instead_of_reusing_secrets(self):
        encrypted, _ = self.encrypted_database()
        self.service.refresh()
        key_directory = self.service.store_dir / "keys" / account_hash(self.account)
        for key_path in key_directory.glob("*.enc"):
            key_path.unlink()
        result, staged, parsed = self.observed_refresh()
        self.assertEqual(result["status"], "partial")
        self.assertNotIn(encrypted.name, staged, "缺少密钥应在创建解密上下文前拒绝")
        self.assertNotIn(encrypted.name, parsed)
        self.assertEqual(list(key_directory.glob("*.enc")), [])
        self.assertNotIn("synthetic-encrypted-body", self.contents())
        self.assertTrue(all(not row["source"].startswith(encrypted.name + ":")
                            for table in self.rows().values() for row in table.values()))
        self.assert_full_equivalent()


if __name__ == "__main__":
    unittest.main()
