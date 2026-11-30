"""只使用临时合成数据的认证加密与显式解锁验收。"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from helpers import (STORAGE_PASSPHRASE, assert_no_plaintext, call_tool, create_encrypted_fixture,
                     create_plain_fixture, encrypted_connection, password_pipe, synthetic_service)
from wxledger.config import RuntimeConfig, load_config
from wxledger.errors import BudgetError, ConfigurationError, CursorError, DecryptError, NotFoundError, PermissionProblem, SnapshotError, KeyStoreError
from wxledger.keys import PROFILE_ID, load_material
from wxledger.security import StoreSecurity, account_hash, read_encrypted, write_encrypted, read_passphrase_fd
from wxledger.service import WxLocalService
from wxledger.store import current_generation, generation_writer


class EncryptedStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-encryption-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.account = "SYNTHETIC_ACCOUNT_PRIVATE_MARKER_6429"
        self.source = self.base / "source"
        self.database = self.source / self.account / "db_storage" / "message.db"
        self.database.parent.mkdir(parents=True)
        self.markers = [self.account, "SYNTHETIC_MESSAGE_PRIVATE_MARKER_9251",
                        "SYNTHETIC_CONTACT_PRIVATE_MARKER_8763", "SYNTHETIC_ARTICLE_PRIVATE_MARKER_1274",
                        "SYNTHETIC_PUBLISHER_PRIVATE_MARKER_4719", "SYNTHETIC_SOURCE_KEY_MARKER_2391"]
        create_encrypted_fixture(self.database, self.markers[-1],
                                 [("one", "conversation", "sender", 1, self.markers[1])],
                                 [("article", self.markers[3], self.markers[4], 1, None, self.markers[3])])
        import sqlcipher3
        with contextlib.closing(sqlcipher3.connect(self.database)) as connection:
            connection.execute("PRAGMA key = '" + self.markers[-1] + "'")
            connection.execute("INSERT INTO wxlocal_contacts VALUES ('contact', ?, 'person')", (self.markers[2],))
            connection.commit()
        self.config = RuntimeConfig(root=self.source, account_id=self.account,
                                    store_dir=self.base / "store", export_dir=self.base / "exports")
        self.service = synthetic_service(self.config)
        self.service.import_key_prompt(self.account, "message.db", "passphrase", self.markers[-1])

    def _seed_messages(self, count: int, conversations: int = 7) -> None:
        """往加密源库追加消息，用于验证跨分片归并与分页。"""
        import sqlcipher3
        with contextlib.closing(sqlcipher3.connect(self.database)) as connection:
            connection.execute("PRAGMA key = '" + self.markers[-1] + "'")
            connection.executemany(
                "INSERT INTO wxlocal_messages VALUES (?,?,?,?,?)",
                [(f"m{index}", f"conv{index % conversations}", "sender", 1000 + index,
                  f"body-{index:03d}") for index in range(count)])
            connection.commit()

    def test_entire_store_contains_no_plaintext_including_manifest_current_keys_and_sidecars(self):
        result = self.service.refresh()
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.service.messages()["items"][0]["content"], self.markers[1])
        self.assertEqual(self.service.contacts()["items"][0]["display_name"], self.markers[2])
        self.assertEqual(self.service.article(self.service.articles()["items"][0]["stable_id"])["content"], self.markers[3])
        assert_no_plaintext(self, self.config.store_dir, [*self.markers, STORAGE_PASSPHRASE,
                            base64.b64encode(self.markers[-1].encode()), b"SQLite format 3"])
        for path in self.config.store_dir.rglob("*"):
            for marker in self.markers:
                self.assertNotIn(marker, str(path.relative_to(self.config.store_dir)))
        self.assertFalse(list(self.config.store_dir.rglob("*-wal")))
        self.assertFalse(list(self.config.store_dir.rglob("*-journal")))

    def test_parse_has_no_plaintext_temporary_file_even_before_cleanup(self):
        from wxledger import service as module
        real_parse = module.parse_database
        observed = []

        def inspect_and_parse(*args, **kwargs):
            assert_no_plaintext(self, self.config.store_dir, self.markers)
            self.assertFalse(list(self.config.store_dir.rglob(".wxledger-decrypt-*")))
            observed.append(True)
            return real_parse(*args, **kwargs)

        with mock.patch.object(module, "parse_database", side_effect=inspect_and_parse):
            self.service.refresh()
        self.assertTrue(observed)

    def test_failed_build_never_publishes_or_leaves_plaintext(self):
        initial = self.service.refresh()
        from wxledger import service as module
        with mock.patch.object(module, "merge_database", side_effect=SnapshotError("合成解析后故障")):
            full = synthetic_service(replace(self.config, sync_strategy="full"))
            with self.assertRaises(SnapshotError):
                full.refresh()
        self.assertEqual(self.service.messages()["generation"], initial["generation"])
        assert_no_plaintext(self, self.config.store_dir, self.markers)
        self.assertFalse(list(self.config.store_dir.rglob(".building-*")))

    def test_locked_or_wrong_password_service_and_low_level_reads_fail_closed(self):
        self.service.refresh()
        locked = WxLocalService(self.config)
        for method in (locked.messages, locked.contacts, locked.articles, locked.refresh):
            with self.subTest(method=method.__name__), self.assertRaises(PermissionProblem):
                method()
        with self.assertRaises(DecryptError):
            locked.unlock("synthetic-wrong-storage-password")
        with self.assertRaises(PermissionProblem):
            locked.messages()
        with self.assertRaises(PermissionProblem):
            current_generation(self.config.store_dir, self.account)
        locked.unlock(STORAGE_PASSPHRASE)
        self.assertEqual(locked.messages()["items"][0]["content"], self.markers[1])
        locked.security.lock()
        with self.assertRaises(PermissionProblem):
            locked.messages()

    def test_initialization_cannot_overwrite_reset_or_migrate_legacy_state(self):
        metadata = self.config.store_dir / "security.json"
        before = metadata.read_bytes()
        with self.assertRaises(ConfigurationError):
            StoreSecurity(self.config.store_dir).initialize("replacement-synthetic-password")
        self.assertEqual(metadata.read_bytes(), before)
        legacy = self.base / "legacy"
        legacy.mkdir()
        sentinel = legacy / "index.sqlite"
        sentinel.write_bytes(b"SQLite format 3\x00SYNTHETIC_LEGACY_PRIVATE")
        original = sentinel.read_bytes()
        security = StoreSecurity(legacy)
        with self.assertRaises(ConfigurationError):
            security.initialize(STORAGE_PASSPHRASE)
        with self.assertRaises(ConfigurationError):
            security.unlock(STORAGE_PASSPHRASE)
        self.assertEqual(sentinel.read_bytes(), original)
        self.assertEqual([item.name for item in legacy.iterdir() if item.name != ".security.lock"], ["index.sqlite"])

    def test_aead_corruption_cross_purpose_cross_path_cross_store_replays_fail_closed(self):
        security = self.service.security
        data = security.encrypt(self.markers[1].encode(), "synthetic-purpose-a")
        self.assertEqual(security.decrypt(data, "synthetic-purpose-a"), self.markers[1].encode())
        for purpose, payload in (("synthetic-purpose-b", data),
                                 ("synthetic-purpose-a", data[:-1] + bytes([data[-1] ^ 1])),
                                 ("synthetic-purpose-a", self.markers[1].encode()),
                                 ("synthetic-purpose-a", data[:12])):
            with self.subTest(purpose=purpose), self.assertRaises(DecryptError):
                security.decrypt(payload, purpose)
        other = StoreSecurity(self.base / "other-store")
        other.initialize(STORAGE_PASSPHRASE)
        with self.assertRaises(DecryptError):
            other.decrypt(data, "synthetic-purpose-a")
        first = self.config.store_dir / "synthetic-first.enc"
        second = self.config.store_dir / "synthetic-second.enc"
        with security.activate():
            write_encrypted(first, b"synthetic-authenticated-object")
            second.write_bytes(first.read_bytes())
            with self.assertRaises(DecryptError):
                read_encrypted(second, 4096)

    def test_streaming_decrypt_round_trips_and_rejects_middle_tampering(self):
        """流式解密必须与一次性解密等价，且中部篡改/截断/魔数错误一律拒绝。"""
        security = self.service.security
        payload = os.urandom(6 * 1024 * 1024 + 7)
        path = self.config.store_dir / "synthetic-stream-object.enc"
        with security.activate():
            write_encrypted(path, payload)
            self.assertEqual(bytes(read_encrypted(path, 8 * 1024 * 1024)), payload)
            raw = path.read_bytes()
            middle = len(raw) // 2
            path.write_bytes(raw[:middle] + bytes([raw[middle] ^ 1]) + raw[middle + 1:])
            with self.assertRaises(DecryptError):
                read_encrypted(path, 8 * 1024 * 1024)
            path.write_bytes(raw[:-8])
            with self.assertRaises(DecryptError):
                read_encrypted(path, 8 * 1024 * 1024)
            path.write_bytes(b"WXLOCAL-BOGUS-1\0" + raw[16:])
            with self.assertRaises(DecryptError):
                read_encrypted(path, 8 * 1024 * 1024)

    def test_meta_projection_is_published_without_message_bodies_and_matches_full_index(self):
        """元数据投影必须与全量索引计数一致，且不携带任何消息正文列。"""
        self.service.refresh()
        with self.service.security.activate():
            generation = current_generation(self.config.store_dir, self.account)[1]
        meta_path = generation / "meta.sqlite.enc"
        self.assertTrue(meta_path.is_file())
        meta = encrypted_connection(meta_path)
        index = encrypted_connection(generation / "index.sqlite.enc")
        try:
            self.assertEqual(meta.execute("PRAGMA user_version").fetchone(), (2,))
            names = {row[0] for row in meta.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            # v2：文章已移出到独立分片，消息窄表只留计数需要的三列。
            self.assertEqual(names, {"contacts", "sessions", "favorites", "message_index"})
            self.assertEqual([row[1] for row in meta.execute("PRAGMA table_info(message_index)")],
                             ["timestamp", "conversation_id", "sender_id"])
            for table in ("contacts", "sessions", "favorites"):
                self.assertEqual(meta.execute(f"SELECT count(*) FROM {table}").fetchone()[0],
                                 index.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
            self.assertEqual(meta.execute("SELECT count(*) FROM message_index").fetchone()[0],
                             index.execute("SELECT count(*) FROM messages").fetchone()[0])
            article_total = index.execute("SELECT count(*) FROM articles").fetchone()[0]
            shards = sorted(generation.glob("articles-*.sqlite.enc"))
            self.assertEqual(len(shards), self.config.article_shards)
            shard_total = 0
            for shard_path in shards:
                shard = encrypted_connection(shard_path)
                try:
                    shard_total += shard.execute("SELECT count(*) FROM articles").fetchone()[0]
                finally:
                    shard.close()
            self.assertEqual(shard_total, article_total)
            # 消息正文绝不能进小库：任何列都不得等于全量消息 content。
            body = index.execute("SELECT content FROM messages LIMIT 1").fetchone()[0]
            columns = [row[1] for row in meta.execute("PRAGMA table_info(message_index)")]
            dumped = " ".join(str(meta.execute(
                f"SELECT {','.join(columns)} FROM message_index LIMIT 1").fetchone()))
            self.assertNotIn(body, dumped)
        finally:
            meta.close()
            index.close()
        assert_no_plaintext(self, generation, self.markers)

    def test_absent_meta_projection_falls_back_to_full_index(self):
        """旧代没有小库时查询仍可用（结果一致），只是内存回到全量。"""
        self.service.refresh()
        before = self.service.articles()
        with self.service.security.activate():
            generation = current_generation(self.config.store_dir, self.account)[1]
        meta_path = generation / "meta.sqlite.enc"
        original = meta_path.read_bytes()
        meta_path.unlink()
        try:
            self.assertEqual(self.service.articles(), before)
            self.assertEqual(self.service.contacts()["items"][0]["display_name"], self.markers[2])
            self.assertEqual(self.service.stats()["indexed_totals"]["messages"], 1)
        finally:
            meta_path.write_bytes(original)

    def test_corrupted_meta_projection_fails_closed_instead_of_using_full_index(self):
        """小库存在但认证失败时必须报错，不能静默降级（否则掩盖篡改并顶爆内存）。"""
        self.service.refresh()
        with self.service.security.activate():
            generation = current_generation(self.config.store_dir, self.account)[1]
        meta_path = generation / "meta.sqlite.enc"
        original = meta_path.read_bytes()
        corrupted = original[:-1] + bytes([original[-1] ^ 1])
        meta_path.write_bytes(corrupted)
        try:
            with self.assertRaises((DecryptError, SnapshotError)):
                self.service.contacts()
            with self.assertRaises((DecryptError, SnapshotError)):
                self.service.stats()
            self.assertEqual(meta_path.read_bytes(), corrupted)
        finally:
            meta_path.write_bytes(original)

    def test_message_shards_match_full_index_across_shards_and_pages(self):
        """跨片归并、游标续页、会话过滤、检索四条路径都必须与全量索引结果一致。"""
        self._seed_messages(60)
        result = self.service.refresh()
        self.assertEqual(result["status"], "complete")
        with self.service.security.activate():
            _, path, manifest = current_generation(self.config.store_dir, self.account)
        spec = manifest["message_shards"]
        # v3 布局：按会话顺序切出的体积受控分片，每片带 [lo, hi] 会话边界。
        self.assertEqual(len(spec["ranges"]), spec["count"])
        self.assertEqual(spec["target_bytes"], self.config.message_shard_bytes)
        self.assertEqual(spec["ranges"], sorted(spec["ranges"]))
        self.assertGreaterEqual(spec["count"], 1)
        self.assertEqual(sum(spec["records"]), manifest["coverage"]["records"]["messages"])
        for index in range(spec["count"]):
            # 切块按目标体积封片，允许跨过一个记录，但不得出现数量级尖峰。
            self.assertLessEqual(spec["bytes"][f"messages-{index:03d}.sqlite.enc"],
                                 2 * self.config.message_shard_bytes)
        index = encrypted_connection(path / "index.sqlite.enc")
        try:
            expected = [tuple(row) for row in index.execute(
                "SELECT stable_id, conversation_id, content FROM messages "
                "ORDER BY timestamp DESC, stable_id DESC")]
        finally:
            index.close()
        collected, cursor, pages = [], None, 0
        while True:
            page = self.service.messages(limit=7, cursor=cursor, order="desc")
            collected.extend((item["stable_id"], item["conversation_id"], item["content"])
                             for item in page["items"])
            pages += 1
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(collected, expected)
        self.assertGreater(pages, 1)
        target = "conv3"
        conversation_rows = [(item["stable_id"], item["conversation_id"], item["content"])
                             for item in self.service.messages(
                                 conversation_id=target, limit=50, order="desc")["items"]]
        self.assertEqual(conversation_rows, [row for row in expected if row[1] == target])
        hits = [item["stable_id"] for item in self.service.search(
            "body-01", limit=50, order="desc")["items"]]
        self.assertEqual(hits, [row[0] for row in expected if "body-01" in row[2]])

    def test_conversation_query_decrypts_a_single_shard(self):
        """按会话查询只应解密一个分片：这是分片带来的实际内存收益。"""
        self._seed_messages(60)
        self.service.refresh()
        from wxledger import query as query_module
        real = query_module._connect
        seen: list[str] = []

        def spy(index_path):
            seen.append(Path(index_path).name)
            return real(index_path)

        with mock.patch.object(query_module, "_connect", side_effect=spy):
            page = self.service.messages(conversation_id="conv3", limit=5)
        self.assertTrue(page["items"])
        self.assertEqual(len(seen), 1)
        self.assertRegex(seen[0], r"^messages-\d{3}\.sqlite\.enc$")

    def test_missing_message_shard_falls_back_to_full_index(self):
        """任一分片缺失即整体回退全量索引，结果不变（兼容旧代与断片现场）。"""
        self._seed_messages(60)
        self.service.refresh()
        before = [(item["stable_id"], item["content"]) for item in self.service.messages(
            limit=80, order="desc")["items"]]
        with self.service.security.activate():
            path = current_generation(self.config.store_dir, self.account)[1]
        shard = path / "messages-000.sqlite.enc"
        original = shard.read_bytes()
        shard.unlink()
        try:
            after = [(item["stable_id"], item["content"]) for item in self.service.messages(
                limit=80, order="desc")["items"]]
            self.assertEqual(after, before)
        finally:
            shard.write_bytes(original)

    def test_message_shard_layout_change_forces_rebuild(self):
        """目标体积与开关都是布局身份：改配置必须全量重建，否则会读到旧布局。"""
        self._seed_messages(60)
        self.service.refresh()
        with self.service.security.activate():
            first = current_generation(self.config.store_dir, self.account)[1]
        # 目标体积变化：必须重建。
        smaller = synthetic_service(replace(self.config, message_shard_bytes=512 * 1024))
        self.assertEqual(smaller.refresh()["sync"]["strategy"], "full")
        with smaller.security.activate():
            second, second_manifest = current_generation(self.config.store_dir, self.account)[1:]
        self.assertNotEqual(first, second)
        spec = second_manifest["message_shards"]
        self.assertEqual(len(list(second.glob("messages-*.sqlite.enc"))), spec["count"])
        self.assertEqual(smaller.messages(limit=5)["items"][0]["content"], self.markers[1])
        # 关闭分片（0/1）：必须重建，并回退整库解密，结果仍一致。
        off = synthetic_service(replace(self.config, message_shards=1))
        self.assertEqual(off.refresh()["sync"]["strategy"], "full")
        with off.security.activate():
            third, third_manifest = current_generation(self.config.store_dir, self.account)[1:]
        self.assertNotIn("message_shards", third_manifest)
        self.assertEqual(list(third.glob("messages-*.sqlite.enc")), [])
        self.assertEqual(off.messages(limit=5)["items"][0]["content"], self.markers[1])

    def test_small_target_bytes_splits_one_conversation_into_several_shards(self):
        """超大会话必须被切成多片，且按会话查询仍与全量索引完全一致。"""
        self._seed_messages(4000, conversations=1)
        service = synthetic_service(replace(self.config, message_shards=4,
                                            message_shard_bytes=256 * 1024))
        service.refresh()
        with service.security.activate():
            path, manifest = current_generation(self.config.store_dir, self.account)[1:]
        spec = manifest["message_shards"]
        self.assertGreater(spec["count"], 1)
        # 同一个会话 id 必须跨多片出现（被体积切块切开）。
        ids = [item[0] for item in spec["ranges"]]
        self.assertGreater(len(ids), len(set(ids)))
        from wxledger import query as query_module
        real = query_module._connect
        seen: list[str] = []

        def spy(index_path):
            seen.append(Path(index_path).name)
            return real(index_path)

        index = encrypted_connection(path / "index.sqlite.enc")
        try:
            expected = [tuple(row) for row in index.execute(
                "SELECT stable_id, conversation_id, content FROM messages "
                "ORDER BY timestamp DESC, stable_id DESC")]
        finally:
            index.close()
        with mock.patch.object(query_module, "_connect", side_effect=spy):
            page = service.messages(conversation_id="conv0", limit=200, order="desc")
        self.assertTrue(seen)
        self.assertTrue(all(name.startswith("messages-") for name in seen))
        self.assertEqual([(item["stable_id"], item["conversation_id"], item["content"])
                          for item in page["items"]],
                         [row for row in expected if row[1] == "conv0"][:200])

    def test_index_and_manifest_corruption_never_return_partial_data_or_rebuild(self):
        result = self.service.refresh()
        manifest = Path(result["manifest"])
        generation = manifest.parent
        # 分片后每个密文只影响读它的入口：manifest 影响全部查询，meta 影响元数据类
        # 查询，消息分片影响消息/检索，全量索引只被 refresh 的增量复用校验读取。
        cases = (
            (manifest, self.service.messages),
            (generation / "meta.sqlite.enc", self.service.contacts),
            (generation / "articles-000.sqlite.enc", self.service.articles),
            (generation / "messages-000.sqlite.enc", self.service.messages),
            (generation / "index.sqlite.enc", self.service.refresh),
        )
        for path, operation in cases:
            with self.subTest(path=path.name):
                original = path.read_bytes()
                corrupted = original[:-1] + bytes([original[-1] ^ 1])
                path.write_bytes(corrupted)
                try:
                    with self.assertRaises((DecryptError, SnapshotError)):
                        operation()
                    self.assertEqual(path.read_bytes(), corrupted)
                finally:
                    path.write_bytes(original)

    def test_generation_and_key_ciphertexts_cannot_be_replayed_to_other_paths(self):
        initial = self.service.refresh()
        first = Path(initial["manifest"]).parent
        second_service = synthetic_service(replace(self.config, sync_strategy="full"))
        second = Path(second_service.refresh()["manifest"]).parent
        # AAD 是含 generation 的相对路径，所以每一个可查询密文都不能跨代顶替。
        # 全量索引已不是查询入口，它的替换由增量复用的摘要校验拦截（见
        # test_index_and_manifest_corruption_never_return_partial_data_or_rebuild）。
        pairs = (
            (first / "manifest.json.enc", second / "manifest.json.enc", second_service.messages),
            (first / "meta.sqlite.enc", second / "meta.sqlite.enc", second_service.contacts),
            (first / "messages-000.sqlite.enc", second / "messages-000.sqlite.enc",
             second_service.messages),
        )
        for source, target, operation in pairs:
            with self.subTest(path=target.name):
                original = target.read_bytes()
                target.write_bytes(source.read_bytes())
                try:
                    with self.assertRaises((DecryptError, SnapshotError)):
                        operation()
                finally:
                    target.write_bytes(original)
        # 用密钥密文顶替清单同样必须失败关闭。
        key = next((self.config.store_dir / "keys" / account_hash(self.account)).glob("*.enc"))
        second_manifest = second / "manifest.json.enc"
        original = second_manifest.read_bytes()
        second_manifest.write_bytes(key.read_bytes())
        try:
            with self.assertRaises((DecryptError, SnapshotError)):
                second_service.messages()
        finally:
            second_manifest.write_bytes(original)
        assert_no_plaintext(self, self.config.store_dir, self.markers)
        assert_no_plaintext(self, self.config.store_dir, self.markers)

    def test_plaintext_export_requires_per_call_authorization_not_configuration(self):
        self.service.refresh()
        with self.assertRaises(PermissionProblem):
            self.service.export()
        self.assertFalse(self.config.export_dir.exists())
        with self.assertRaises(TypeError):
            replace(self.config, allow_plaintext_export=True)
        config = self.base / "export-config.json"
        config.write_text(json.dumps({"allow_plaintext_export": True}))
        with self.assertRaises(ConfigurationError):
            load_config(config)
        exported = self.service.export("messages", "jsonl", allow_plaintext_export=True)
        self.assertIn(self.markers[1], Path(exported["path"]).read_text())
        before = list(self.config.export_dir.iterdir())
        with self.assertRaises(PermissionProblem):
            self.service.export()
        self.assertEqual(list(self.config.export_dir.iterdir()), before)
        assert_no_plaintext(self, self.config.store_dir, self.markers)

    def test_config_forbids_secrets_and_environment_cannot_unlock(self):
        self.service.refresh()
        for name in ("passphrase", "master_password", "unlock_password", "storage_key", "unlock_fd"):
            path = self.base / "config.json"
            path.write_text(json.dumps({name: STORAGE_PASSPHRASE}))
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                load_config(path)
        with mock.patch.dict(os.environ, {"WXLOCAL_PASSPHRASE": STORAGE_PASSPHRASE,
                                         "WXLOCAL_MASTER_PASSWORD": STORAGE_PASSPHRASE}):
            locked = WxLocalService(self.config)
            with self.assertRaises(PermissionProblem):
                locked.messages()
        self.assertNotIn(STORAGE_PASSPHRASE, repr(self.service.security))
        self.assertNotIn(STORAGE_PASSPHRASE, repr(self.config))

    def test_legacy_base64_source_key_is_rejected_without_automatic_migration(self):
        digest = hashlib.sha256(b"message.db").hexdigest()
        directory = self.config.store_dir / "keys" / account_hash(self.account)
        encrypted = directory / (digest + ".enc")
        encrypted.unlink()
        legacy = directory / (digest + ".json")
        record = {"format": 1, "kind": "passphrase", "secret_b64": base64.b64encode(self.markers[-1].encode()).decode(),
                  "salt_hex": self.database.read_bytes()[:16].hex(), "profile_id": PROFILE_ID,
                  "account_id": self.account, "database_path": "message.db"}
        legacy.write_text(json.dumps(record))
        legacy.chmod(0o600)
        before = legacy.read_bytes()
        with self.service.security.activate():
            with self.assertRaises((KeyStoreError, ConfigurationError, PermissionProblem)):
                load_material(self.config.store_dir, self.account, "message.db", self.database.read_bytes()[:16])
        self.assertEqual(legacy.read_bytes(), before)
        self.assertFalse(encrypted.exists())

    def cli(self, arguments, passphrase=STORAGE_PASSPHRASE):
        with password_pipe(passphrase) as descriptor:
            argv = [sys.executable, "-m", "wxledger.cli", *arguments, "--passphrase-fd", str(descriptor)]
            self.assertNotIn(passphrase, argv)
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
            self.assertNotIn(passphrase, env.values())
            return subprocess.run(argv, pass_fds=(descriptor,), capture_output=True, text=True,
                                  env=env, timeout=20)

    def test_real_cli_init_unlock_wrong_password_and_default_export(self):
        source = self.base / "cli-source" / "synthetic-cli-account" / "db_storage" / "message.db"
        source.parent.mkdir(parents=True)
        create_plain_fixture(source, [("one", "conversation", "sender", 1, "synthetic-cli-message")])
        store = self.base / "cli-store"
        scope = ["--root", str(self.base / "cli-source"), "--store", str(store),
                 "--account", "synthetic-cli-account"]
        initialized = self.cli(["store", "init", *scope])
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        self.assertTrue(json.loads(initialized.stdout)["encrypted"])
        repeated = self.cli(["store", "init", *scope])
        self.assertNotEqual(repeated.returncode, 0)
        refresh = self.cli(["refresh", *scope])
        self.assertEqual(refresh.returncode, 0, refresh.stderr)
        page = self.cli(["messages", *scope])
        self.assertEqual(page.returncode, 0, page.stderr)
        self.assertEqual(json.loads(page.stdout)["items"][0]["content"], "synthetic-cli-message")
        wrong = self.cli(["messages", *scope], "synthetic-wrong-cli-password")
        self.assertNotEqual(wrong.returncode, 0)
        self.assertEqual(wrong.stdout, "")
        self.assertNotIn("synthetic-cli-message", wrong.stderr)
        refused = self.cli(["export", *scope])
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(refused.stdout, "")
        allowed = self.cli(["export", *scope, "--export-dir", str(self.base / "cli-exports"),
                            "--allow-plaintext-export"])
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("synthetic-cli-message", Path(json.loads(allowed.stdout)["path"]).read_text())
        assert_no_plaintext(self, store, ["synthetic-cli-message", "synthetic-cli-account", STORAGE_PASSPHRASE])

    def test_same_account_other_root_cannot_read_cached_service_cli_or_mcp_data(self):
        self.service.refresh()
        article_id = self.service.articles()["items"][0]["stable_id"]
        page = self.service.messages(limit=1)
        other_root = self.base / "other-source"
        other_database = other_root / self.account / "db_storage" / "message.db"
        other_database.parent.mkdir(parents=True)
        create_plain_fixture(other_database, [("other", "conversation", "sender", 1, "other-root-only")])
        other = synthetic_service(replace(self.config, root=other_root))
        for operation in (other.messages, other.contacts, other.sessions, other.articles,
                          lambda: other.article(article_id),
                          lambda: other.export(allow_plaintext_export=True)):
            with self.subTest(operation=operation), self.assertRaises(NotFoundError):
                operation()
        status = other.status()
        self.assertNotIn("generation", status["store"])
        self.assertNotIn(self.markers[1], json.dumps(status))
        scope = ["--root", str(other_root), "--account", self.account, "--store", str(self.config.store_dir)]
        for arguments in (["messages", *scope], ["article", article_id, *scope],
                          ["export", *scope, "--allow-plaintext-export"]):
            result = self.cli(arguments)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn(self.markers[1], result.stderr)
        from wxledger.mcp_server import create_server
        server = create_server(other, allow_plaintext_export=True)
        async def exercise():
            for name, arguments in (("get_messages", {}), ("get_article", {"stable_id": article_id}), ("export", {})):
                result = await call_tool(server, name, arguments)
                self.assertTrue(result.is_error)
                self.assertNotIn(self.markers[1], result.model_dump_json())
        asyncio.run(exercise())
        other.refresh()
        with self.assertRaises(NotFoundError):
            self.service.messages()
        self.assertEqual(page["items"][0]["content"], self.markers[1])

    def test_old_cursor_cannot_cross_database_root_after_other_root_refresh(self):
        import sqlcipher3
        with contextlib.closing(sqlcipher3.connect(self.database)) as connection:
            connection.execute("PRAGMA key = '" + self.markers[-1] + "'")
            connection.execute("INSERT INTO wxlocal_messages VALUES ('two','conversation','sender',2,'second-private-message')")
            connection.commit()
        self.service.refresh()
        cursor = self.service.messages(limit=1)["next_cursor"]
        self.assertTrue(cursor)
        other_root = self.base / "cursor-other-source"
        database = other_root / self.account / "db_storage" / "message.db"
        database.parent.mkdir(parents=True)
        create_plain_fixture(database, [("other", "conversation", "sender", 1, "other-root-only")])
        other = synthetic_service(replace(self.config, root=other_root))
        for phase in ("before", "after"):
            if phase == "after":
                other.refresh()
            with self.subTest(phase=phase), self.assertRaises((NotFoundError, CursorError)):
                other.messages(limit=1, cursor=cursor)
        self.assertNotIn("second-private-message", json.dumps(other.messages()))

    def test_mcp_export_permission_is_fixed_at_startup_and_not_tool_arguments(self):
        from wxledger.mcp_server import create_server
        self.service.refresh()
        async def exercise():
            refused = create_server(self.service)
            tools = await refused.list_tools()
            tool = next(tool for tool in tools if tool.name == "export")
            self.assertNotIn("allow_plaintext_export", tool.input_schema.get("properties", {}))
            result = await call_tool(refused, "export", {})
            self.assertTrue(result.is_error)
            self.assertFalse(self.config.export_dir.exists())
            result = await call_tool(refused, "export", {"allow_plaintext_export": True})
            self.assertTrue(result.is_error)
            self.assertFalse(self.config.export_dir.exists())
            allowed = create_server(self.service, allow_plaintext_export=True)
            result = await call_tool(allowed, "export", {"kind": "messages"})
            self.assertFalse(result.is_error)
            self.assertIn(self.markers[1], Path(result.structured_content["path"]).read_text())
            self.assertTrue((await call_tool(refused, "export", {})).is_error)
        asyncio.run(exercise())

    def test_inspect_result_over_budget_fails_closed(self):
        import sqlcipher3
        with contextlib.closing(sqlcipher3.connect(self.database)) as connection:
            connection.execute("PRAGMA key = '" + self.markers[-1] + "'")
            connection.execute('CREATE TABLE "' + "t" * 300_000 + '" (id TEXT)')
            connection.commit()
        with self.assertRaises(BudgetError):
            self.service.inspect_schema()

    def test_locked_accounts_are_not_disclosed(self):
        self.service.refresh()
        locked = WxLocalService(self.config)
        with self.assertRaises(PermissionProblem):
            locked.list_accounts()

    def test_fd_reader_is_bounded_and_never_reads_stdio(self):
        for descriptor in (-1, 0, 1, 2, True):
            with self.subTest(descriptor=descriptor), self.assertRaises(ConfigurationError):
                read_passphrase_fd(descriptor)
        with password_pipe() as descriptor:
            self.assertEqual(read_passphrase_fd(descriptor), STORAGE_PASSPHRASE.encode())
        with password_pipe("x" * 4097) as descriptor:
            with self.assertRaises(ConfigurationError):
                read_passphrase_fd(descriptor)


if __name__ == "__main__":
    unittest.main()
