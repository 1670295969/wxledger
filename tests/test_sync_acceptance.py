from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from helpers import create_encrypted_fixture, create_plain_fixture
from wxledger.config import RuntimeConfig, load_config
from wxledger.errors import BudgetError, ConfigurationError, NotFoundError, PathBoundaryError, SnapshotError
from helpers import (synthetic_service as WxLocalService, unlocked_call, password_pipe,
                     sdk_inherited_fd)
from wxledger.store import account_store_dir, current_generation, list_generations

current_generation = unlocked_call(current_generation)
list_generations = unlocked_call(list_generations)


class SyncAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="wxledger-independent-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source = self.base / "synthetic-source"
        self.source.mkdir()
        self.account = "synthetic-account"
        self.db_root = self.source / self.account / "db_storage"
        self.db_root.mkdir(parents=True)
        self.database = self.db_root / "message_0.db"
        create_plain_fixture(self.database, [
            (str(i), "conversation", "sender", i, f"synthetic-{i:02d}")
            for i in range(1, 5)
        ])
        self.config = RuntimeConfig(root=self.source, store_dir=self.base / "store",
                                    export_dir=self.base / "exports", account_id=self.account)
        self.service = WxLocalService(self.config)

    def config_file(self, values):
        path = self.base / "config.json"
        path.write_text(json.dumps(values), encoding="utf-8")
        return path

    def update(self, path=None, content="replacement!"):
        with contextlib.closing(sqlite3.connect(path or self.database)) as connection:
            with connection:
                connection.execute("UPDATE wxlocal_messages SET content=? WHERE id='1'", (content,))

    def test_config_defaults_and_explicit_overrides(self):
        defaults = load_config()
        self.assertEqual(defaults.source_mode, "offline")
        self.assertEqual(defaults.max_database_count, 128)
        self.assertFalse(defaults.retention_enabled)
        path = self.config_file({"account_id": self.account, "watch_poll_seconds": 0.25,
                                 "max_total_records": 10})
        result = load_config(path, account_id="override-account", watch_poll_seconds=None)
        self.assertEqual(result.account_id, "override-account")
        self.assertEqual(result.watch_poll_seconds, 0.25)
        self.assertEqual(result.max_total_records, 10)
        self.assertEqual(result.max_source_bytes, defaults.max_source_bytes)

    def test_config_relative_paths_are_relative_to_config_not_cwd(self):
        path = self.config_file({"root": "synthetic-source", "store_dir": "state",
                                 "export_dir": "artifacts"})
        result = load_config(path)
        self.assertEqual(result.root, self.source)
        self.assertEqual(result.store_dir, self.base / "state")
        self.assertEqual(result.export_dir, self.base / "artifacts")
        override = load_config(path, store_dir=str(self.base / "override"))
        self.assertEqual(override.store_dir, self.base / "override")

    def test_config_rejects_unknown_secret_nan_bool_and_duplicate_keys(self):
        cases = [
            '{"unknown": 1}', '{"passphrase": "synthetic"}',
            '{"watch_poll_seconds": NaN}', '{"watch_poll_seconds": Infinity}',
            '{"max_total_records": true}', '{"watch_poll_seconds": false}',
            '{"retention_enabled": 1}', '{"watch_retry_count": 0.5}',
            '{"account_id": "a", "account_id": "b"}', '[]',
            '{"source_mode": "live"}', '{"max_page_size": 201}',
        ]
        path = self.base / "invalid.json"
        for content in cases:
            with self.subTest(content=content):
                path.write_text(content, encoding="utf-8")
                with self.assertRaises(ConfigurationError):
                    load_config(path)
        path.write_text('{"max_total_records": true}', encoding="utf-8")
        with self.assertRaises(ConfigurationError):
            load_config(path, max_total_records=10)

    def test_config_rejects_linked_input_and_oversized_json(self):
        path = self.config_file({"root": "synthetic-source"})
        symlink = self.base / "config-link.json"
        symlink.symlink_to(path)
        with self.assertRaises((ConfigurationError, PathBoundaryError)):
            load_config(symlink)
        hardlink = self.base / "config-hardlink.json"
        os.link(path, hardlink)
        with self.assertRaises(ConfigurationError):
            load_config(hardlink)
        oversized = self.base / "large.json"
        oversized.write_text(" " * 65537, encoding="utf-8")
        with self.assertRaises(ConfigurationError):
            load_config(oversized)

    def test_source_budgets_stop_before_staging_and_keep_current(self):
        original = self.service.refresh()["generation"]
        second = self.db_root / "message_1.db"
        create_plain_fixture(second, [("extra", "conversation", "sender", 8, "extra")])
        configurations = [replace(self.config, max_database_count=1),
                          replace(self.config, max_source_bytes=self.database.stat().st_size)]
        for config in configurations:
            with self.subTest(config=config), mock.patch("wxledger.service.stage_database") as stage:
                with self.assertRaises(BudgetError):
                    WxLocalService(config).refresh()
                stage.assert_not_called()
                self.assertEqual(current_generation(config.store_dir, self.account)[0], original)

    def test_record_and_text_budgets_flow_into_refresh_and_keep_current(self):
        original = self.service.refresh()["generation"]
        for values in ({"max_records_per_database": 3}, {"max_total_records": 3},
                       {"max_text_bytes": 1}):
            with self.subTest(values=values):
                with self.assertRaises(BudgetError):
                    WxLocalService(replace(self.config, **values)).refresh()
                self.assertEqual(current_generation(self.config.store_dir, self.account)[0], original)
                self.assertEqual(list_generations(self.config.store_dir, self.account), [original])

    def test_unchanged_refresh_is_noop_without_staging_or_parse(self):
        first = self.service.refresh()
        pointer = account_store_dir(self.config.store_dir, self.account) / "current.json"
        original_pointer = pointer.read_bytes()
        original_mtime = pointer.stat().st_mtime_ns
        with mock.patch("wxledger.service.stage_database") as stage, \
                mock.patch("wxledger.service.parse_database") as parse:
            second = self.service.refresh()
        self.assertEqual(second["status"], "no-op")
        self.assertEqual(second["generation"], first["generation"])
        stage.assert_not_called()
        parse.assert_not_called()
        self.assertEqual(pointer.read_bytes(), original_pointer)
        self.assertEqual(pointer.stat().st_mtime_ns, original_mtime)
        self.assertEqual(list_generations(self.config.store_dir, self.account), [first["generation"]])
        builds = list(pointer.parent.joinpath("generations").glob(".building-*"))
        self.assertEqual(builds, [])

    def test_same_size_and_mtime_content_change_invalidates_cache(self):
        first = self.service.refresh()
        before = self.database.stat()
        original_bytes = self.database.read_bytes()
        self.update(content="modified--01")
        self.assertNotEqual(original_bytes, self.database.read_bytes())
        self.assertEqual(before.st_size, self.database.stat().st_size)
        os.utime(self.database, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(before.st_mtime_ns, self.database.stat().st_mtime_ns)
        second = self.service.refresh()
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertNotEqual(second["status"], "no-op")
        self.assertIn("modified--01", [item["content"] for item in self.service.messages()["items"]])

    def test_content_hash_invalidates_even_if_metadata_fingerprint_collides(self):
        import wxledger.sync as sync_module

        real_version = sync_module._version
        observed = {}

        def same_metadata(info):
            identity = (info.st_dev, info.st_ino)
            return observed.setdefault(identity, real_version(info))

        with mock.patch("wxledger.sync._version", side_effect=same_metadata):
            first = self.service.refresh()
            self.update(content="hash-must-detect-change")
            second = self.service.refresh()
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertIn("hash-must-detect-change", [item["content"] for item in self.service.messages()["items"]])

    def test_service_default_source_mode_uses_configuration(self):
        service = WxLocalService(replace(self.config, source_mode="staged"))
        service.refresh()
        self.assertEqual(current_generation(self.config.store_dir, self.account)[2]["source_mode"], "staged")

    def test_database_addition_and_removal_invalidate_cache(self):
        first = self.service.refresh()
        extra = self.db_root / "message_1.db"
        create_plain_fixture(extra, [("new", "conversation", "sender", 10, "new-database")])
        second = self.service.refresh()
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertEqual(second["coverage"]["database_count"], 2)
        self.assertEqual(len(self.service.messages()["items"]), 5)
        extra.unlink()
        third = self.service.refresh()
        self.assertNotEqual(third["generation"], second["generation"])
        self.assertEqual(third["coverage"]["database_count"], 1)
        self.assertEqual(len(self.service.messages()["items"]), 4)

    def test_configuration_change_invalidates_cache(self):
        first = self.service.refresh()
        configured = WxLocalService(replace(self.config, max_text_bytes=16384))
        second = configured.refresh()
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertEqual(configured.refresh()["status"], "no-op")

    def test_missing_key_then_import_invalidates_partial_noop(self):
        encrypted = self.db_root / "encrypted.db"
        passphrase = "independent-synthetic-passphrase"
        create_encrypted_fixture(encrypted, passphrase,
                                 [("encrypted", "conversation", "sender", 20, "decrypted-synthetic")])
        first = self.service.refresh()
        self.assertEqual(first["status"], "partial")
        self.assertIn("needs_key", {item["code"] for item in first["coverage"]["issues"]})
        self.assertEqual(self.service.refresh()["status"], "no-op")
        key_file = self.base / "synthetic-key.txt"
        key_file.write_text(passphrase, encoding="utf-8")
        key_file.chmod(0o600)
        self.service.import_key_file(self.account, "encrypted.db", "passphrase", key_file)
        second = self.service.refresh()
        self.assertEqual(second["status"], "complete")
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertIn("decrypted-synthetic", [item["content"] for item in self.service.messages()["items"]])

    def test_cross_database_mutation_during_refresh_preserves_current(self):
        import wxledger.service as service_module

        second_database = self.db_root / "message_1.db"
        create_plain_fixture(second_database, [("second", "conversation", "sender", 8, "second")])
        original = self.service.refresh()["generation"]
        self.update(content="trigger-new-build")
        real_stage = service_module.load_plain_snapshot

        def stage_then_mutate(source, *args, **kwargs):
            result = real_stage(source, *args, **kwargs)
            if source == self.database:
                with contextlib.closing(sqlite3.connect(second_database)) as connection, connection:
                    connection.execute("UPDATE wxlocal_messages SET content='changed-after-first-stage'")
            return result

        with mock.patch("wxledger.service.load_plain_snapshot", side_effect=stage_then_mutate):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assertEqual(current_generation(self.config.store_dir, self.account)[0], original)
        self.assertEqual(len(self.service.messages()["items"]), 5)
        self.assertEqual(list_generations(self.config.store_dir, self.account), [original])

    def test_database_added_mid_refresh_preserves_current(self):
        import wxledger.service as service_module

        original = self.service.refresh()["generation"]
        self.update(content="trigger-another-build")
        real_stage = service_module.load_plain_snapshot

        def stage_then_add(*args, **kwargs):
            result = real_stage(*args, **kwargs)
            create_plain_fixture(self.db_root / "late.db", [("late", "conversation", "sender", 8, "late")])
            return result

        with mock.patch("wxledger.service.load_plain_snapshot", side_effect=stage_then_add):
            with self.assertRaises(SnapshotError):
                self.service.refresh()
        self.assertEqual(current_generation(self.config.store_dir, self.account)[0], original)
        self.assertEqual(list_generations(self.config.store_dir, self.account), [original])

    def test_database_added_while_waiting_for_writer_cannot_be_omitted(self):
        import wxledger.service as service_module

        self.service.refresh()
        self.update(content="writer-wait-change")
        real_writer = service_module.generation_writer

        @contextlib.contextmanager
        def writer_with_arriving_database(*args, **kwargs):
            with real_writer(*args, **kwargs) as writer:
                create_plain_fixture(self.db_root / "arrived.db",
                                     [("arrived", "conversation", "sender", 20, "arrived-while-waiting")])
                yield writer

        with mock.patch("wxledger.service.generation_writer", side_effect=writer_with_arriving_database):
            try:
                self.service.refresh()
            except SnapshotError:
                return
        self.assertIn("arrived-while-waiting", [item["content"] for item in self.service.messages()["items"]])
        self.assertEqual(self.service.refresh()["status"], "no-op")

    def watch_clock(self, config, *, cancel_after=None):
        class SyntheticStop:
            now = 0.0
            cancelled = False
            waits = []

            def is_set(self):
                return self.cancelled

            def wait(self, seconds):
                self.waits.append(seconds)
                self.now += seconds
                if cancel_after is not None and len(self.waits) >= cancel_after:
                    self.cancelled = True
                return self.cancelled

        stop = SyntheticStop()
        service = WxLocalService(replace(self.config, **config))
        return service, stop

    def test_watch_refresh_failure_retries_with_backoff_without_busy_loop(self):
        from wxledger.sync import watch

        service, stop = self.watch_clock({"watch_poll_seconds": 0.1, "watch_debounce_seconds": 0,
                                         "watch_min_interval_seconds": 0, "watch_retry_count": 2,
                                         "watch_backoff_seconds": 0.2, "watch_max_backoff_seconds": 0.4,
                                         "watch_content_check_seconds": 100, "watch_max_cycles": 20})
        attempts = []
        events = []

        def fail_refresh(**kwargs):
            attempts.append(stop.now)
            raise SnapshotError("synthetic-refresh-failure")

        with mock.patch.object(service, "refresh", side_effect=fail_refresh):
            result = watch(service, stop_event=stop, clock=lambda: stop.now, emit=events.append)
        self.assertEqual(len(attempts), 3)
        self.assertGreaterEqual(attempts[1] - attempts[0], 0.2)
        self.assertGreaterEqual(attempts[2] - attempts[1], 0.4)
        self.assertEqual(len(events), 3)
        self.assertTrue(events[-1]["retry_exhausted"])
        self.assertTrue(all(seconds > 0 for seconds in stop.waits))
        self.assertEqual(result["cycles"], 20)

    def test_watch_source_probe_failure_obeys_same_retry_bound(self):
        from wxledger.sync import watch

        service, stop = self.watch_clock({"watch_poll_seconds": 0.1, "watch_retry_count": 2,
                                         "watch_backoff_seconds": 0.2, "watch_max_backoff_seconds": 0.4,
                                         "watch_content_check_seconds": 100, "watch_max_cycles": 20})
        events = []
        with mock.patch("wxledger.sync.source_fingerprint", side_effect=SnapshotError("synthetic-probe-failure")) as probe:
            watch(service, stop_event=stop, clock=lambda: stop.now, emit=events.append)
        self.assertLessEqual(probe.call_count, 3)
        self.assertLessEqual(len(events), 3)
        self.assertTrue(events[-1]["retry_exhausted"])

    def test_watch_recovers_then_stops_via_cancellable_wait(self):
        from wxledger.sync import watch

        service, stop = self.watch_clock({"watch_poll_seconds": 0.1, "watch_debounce_seconds": 0,
                                         "watch_min_interval_seconds": 0, "watch_backoff_seconds": 0.2,
                                         "watch_max_backoff_seconds": 0.4,
                                         "watch_content_check_seconds": 100}, cancel_after=8)
        real_refresh = service.refresh
        attempts = []
        events = []

        def fail_once(**kwargs):
            attempts.append(stop.now)
            if len(attempts) == 1:
                raise SnapshotError("synthetic-transient-failure")
            return real_refresh(**kwargs)

        with mock.patch.object(service, "refresh", side_effect=fail_once):
            result = watch(service, stop_event=stop, clock=lambda: stop.now, emit=events.append)
        self.assertEqual(len(attempts), 2)
        self.assertEqual([event["event"] for event in events], ["error", "refresh"])
        self.assertTrue(result["cancelled"])
        self.assertEqual(len(service.messages()["items"]), 4)

    def test_watch_once_and_preset_stop_do_not_keep_running(self):
        from wxledger.sync import watch

        service, stop = self.watch_clock({})
        events = []
        result = watch(service, once=True, stop_event=stop, clock=lambda: stop.now, emit=events.append)
        self.assertEqual(result["cycles"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(stop.waits, [])
        stop.cancelled = True
        with mock.patch.object(service, "refresh") as refresh:
            result = watch(service, stop_event=stop, clock=lambda: stop.now)
        refresh.assert_not_called()
        self.assertEqual(result["cycles"], 0)

    def ordered_refresh(self, service, number):
        with mock.patch("wxledger.store.uuid.uuid4", return_value=mock.Mock(hex=f"{number:012x}" + "0" * 20)):
            return service.refresh()

    def test_retention_disabled_preserves_cursor_generation(self):
        first = self.ordered_refresh(self.service, 1)
        cursor = self.service.messages(limit=1)["next_cursor"]
        self.update()
        self.ordered_refresh(self.service, 2)
        self.assertEqual(self.service.messages(cursor=cursor)["generation"], first["generation"])
        self.assertEqual(len(list_generations(self.config.store_dir, self.account)), 2)

    def test_retention_removes_expired_cursor_but_protects_current(self):
        service = WxLocalService(replace(self.config, retention_enabled=True,
                                         retention_keep_generations=1, retention_grace_seconds=0))
        first = self.ordered_refresh(service, 1)
        cursor = service.messages(limit=1)["next_cursor"]
        self.update()
        second = self.ordered_refresh(service, 2)
        self.assertNotEqual(first["generation"], second["generation"])
        self.assertEqual(list_generations(self.config.store_dir, self.account), [second["generation"]])
        self.assertEqual(current_generation(self.config.store_dir, self.account)[0], second["generation"])
        with self.assertRaises(NotFoundError):
            service.messages(cursor=cursor)
        self.assertEqual(len(service.messages()["items"]), 4)

    def test_retention_keeps_latest_published_not_lexically_greatest_uuid(self):
        with mock.patch("wxledger.store.time.strftime", return_value="20261128T000000Z"):
            oldest = self.ordered_refresh(self.service, 15)
            self.update(content="recent-generation")
            recent = self.ordered_refresh(self.service, 14)
            self.update(content="current-generation")
            service = WxLocalService(replace(self.config, retention_enabled=True,
                                             retention_keep_generations=2, retention_grace_seconds=0))
            current = self.ordered_refresh(service, 1)
        remaining = set(list_generations(self.config.store_dir, self.account))
        self.assertNotIn(oldest["generation"], remaining)
        self.assertEqual(remaining, {recent["generation"], current["generation"]})

    def test_retention_grace_preserves_recent_cursor(self):
        service = WxLocalService(replace(self.config, retention_enabled=True,
                                         retention_keep_generations=1, retention_grace_seconds=3600))
        first = self.ordered_refresh(service, 1)
        cursor = service.messages(limit=1)["next_cursor"]
        self.update()
        self.ordered_refresh(service, 2)
        self.assertEqual(service.messages(cursor=cursor)["generation"], first["generation"])

    def test_retention_does_not_delete_symlink_or_hardlinked_generation(self):
        service = WxLocalService(replace(self.config, retention_enabled=True,
                                         retention_keep_generations=1, retention_grace_seconds=0))
        first = self.ordered_refresh(self.service, 1)
        self.update(content="generation-two")
        self.ordered_refresh(self.service, 2)
        generation_dir = Path(first["manifest"]).parent
        index = generation_dir / "index.sqlite.enc"
        outside = self.base / "synthetic-outside-sentinel"
        outside.write_text("must-remain", encoding="utf-8")
        index.unlink()
        index.symlink_to(outside)
        self.update(content="generation-three")
        self.ordered_refresh(service, 3)
        self.assertTrue(generation_dir.exists())
        self.assertTrue(index.is_symlink())
        self.assertEqual(outside.read_text(encoding="utf-8"), "must-remain")
        index.unlink()
        os.link(outside, index)
        self.update(content="generation-four")
        self.ordered_refresh(service, 4)
        self.assertTrue(generation_dir.exists())
        self.assertEqual(index.stat().st_nlink, 2)
        self.assertEqual(outside.read_text(encoding="utf-8"), "must-remain")

    def cli(self, arguments):
        from wxledger.cli import main

        stdout, stderr = io.StringIO(), io.StringIO()
        with password_pipe() as descriptor, contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([*arguments, "--passphrase-fd", str(descriptor)])
        return code, stdout.getvalue(), stderr.getvalue()

    def scope_config_file(self, **values):
        return self.config_file({"root": "synthetic-source", "store_dir": "store",
                                 "export_dir": "exports", "account_id": self.account, **values})

    def test_cli_config_refresh_query_defaults_and_explicit_limit(self):
        path = self.scope_config_file(default_page_size=1, max_page_size=2, source_mode="staged")
        code, stdout, stderr = self.cli(["--config", str(path), "refresh"])
        self.assertEqual((code, stderr), (0, ""))
        generation = json.loads(stdout)["generation"]
        self.assertEqual(current_generation(self.config.store_dir, self.account)[2]["source_mode"], "staged")
        code, stdout, stderr = self.cli(["messages", "--config", str(path)])
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(len(json.loads(stdout)["items"]), 1)
        code, stdout, stderr = self.cli(["messages", "--config", str(path), "--limit", "100"])
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(len(json.loads(stdout)["items"]), 2)
        self.assertEqual(json.loads(stdout)["generation"], generation)
        code, stdout, stderr = self.cli(["refresh", "--config", str(path)])
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["status"], "no-op")

    def test_cli_watch_once_jsonl_and_invalid_config_error_stream(self):
        path = self.scope_config_file()
        code, stdout, stderr = self.cli(["watch", "--config", str(path), "--once"])
        self.assertEqual((code, stderr), (0, ""))
        events = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual([event["event"] for event in events], ["refresh", "stopped"])
        invalid = self.config_file({"account_id": "synthetic-sensitive-value", "secret": "synthetic-secret"})
        code, stdout, stderr = self.cli(["status", "--config", str(invalid)])
        self.assertEqual(code, ConfigurationError.exit_code)
        self.assertEqual(stdout, "")
        self.assertEqual(json.loads(stderr)["error"], "configuration_error")
        self.assertNotIn("synthetic-secret", stderr)
        self.assertNotIn("synthetic-sensitive-value", stderr)

    def test_configured_page_article_and_export_budgets_are_enforced(self):
        articles = self.db_root / "articles.db"
        create_plain_fixture(articles, articles=[("a", "title", "account", 1, None, "中文正文" * 100)])
        service = WxLocalService(replace(self.config, default_page_size=1, max_page_size=2,
                                         max_page_bytes=4096, max_article_bytes=7,
                                         max_export_records=1, max_export_bytes=4096))
        service.refresh()
        self.assertEqual(len(service.messages()["items"]), 1)
        self.assertEqual(len(service.messages(limit=100)["items"]), 2)
        article_id = service.articles()["items"][0]["stable_id"]
        article = service.article(article_id)
        self.assertLessEqual(len(article["content"].encode("utf-8")), 7)
        self.assertTrue(article["content_truncated"])
        with self.assertRaises(BudgetError):
            service.export("messages", "jsonl", max_records=100000, allow_plaintext_export=True)

    def test_mcp_config_scope_is_fixed_and_tools_have_no_scope_override(self):
        import anyio
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
        import sys

        self.service.refresh()
        other_db = self.source / "other-synthetic-account" / "db_storage" / "message.db"
        other_db.parent.mkdir(parents=True)
        create_plain_fixture(other_db, [("other", "conversation", "sender", 1, "must-not-leak")])
        path = self.scope_config_file(default_page_size=1, max_page_size=2)
        parameters = StdioServerParameters(command=sys.executable,
                                          args=["-m", "wxledger.mcp_server", "--config", str(path)],
                                          env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")})
        with tempfile.TemporaryFile(mode="w+") as stderr:
            async def exercise():
                with anyio.fail_after(15):
                    async with stdio_client(parameters, errlog=stderr) as (read, write):
                        async with ClientSession(read, write, read_timeout_seconds=5) as session:
                            await session.initialize()
                            tools = await session.list_tools()
                            self.assertEqual({tool.name for tool in tools.tools}, {
                                "status", "list_accounts", "list_contacts", "list_sessions", "get_messages",
                                "search", "list_articles", "get_article", "export", "stats",
                                "list_favorites", "search_favorites"})
                            for tool in tools.tools:
                                properties = tool.input_schema.get("properties", {})
                                self.assertFalse({"root", "account_id", "store_dir", "export_dir", "config", "allow_plaintext_export"} & set(properties))
                            result = await session.call_tool("list_accounts", {})
                            self.assertFalse(result.is_error)
                            self.assertEqual([item["account_id"] for item in result.structured_content["accounts"]], [self.account])
                            page = await session.call_tool("get_messages", {})
                            self.assertFalse(page.is_error)
                            self.assertEqual(len(page.structured_content["items"]), 1)
                            self.assertNotIn("must-not-leak", page.model_dump_json())

            with password_pipe() as descriptor, sdk_inherited_fd(descriptor):
                parameters.args.extend(["--passphrase-fd", str(descriptor)])
                asyncio.run(exercise())
            stderr.seek(0)
            self.assertEqual(stderr.read(), "")


if __name__ == "__main__":
    unittest.main()
