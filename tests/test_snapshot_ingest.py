"""活动源快照摄取的独立验收（只使用临时合成数据）。

证明三件事：① 副本与源在两遍扫描窗口内字节一致、布局与账号身份不变；
② 源在窗口内变化时整组作废并有界重试，耗尽则 fail-closed 不发布半份快照；
③ refresh --snapshot 在源持续写入时仍能完成，且不破坏既有 generation 的增量复用。
"""
from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from helpers import create_plain_fixture, synthetic_service
from wxledger import ingest as ingest_module
from wxledger import service as service_module
from wxledger.config import ConfigurationError, RuntimeConfig
from wxledger.discovery import discover
from wxledger.errors import PathBoundaryError, SnapshotError
from wxledger.ingest import capture_source_snapshot
from wxledger.models import Account


MAX_BYTES = 8 * 1024**3


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-ingest-capture-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.account_id = "synthetic-ingest-account"
        self.source = self.base / "source"
        self.db_root = self.source / self.account_id / "db_storage"
        (self.db_root / "message").mkdir(parents=True)
        self.first = self.db_root / "a.db"
        self.first.write_bytes(b"ciphertext-main-a" * 97)
        self.wal = Path(str(self.first) + "-wal")
        self.wal.write_bytes(b"wal-frames-a" * 311)
        self.second = self.db_root / "message" / "b.db"
        self.second.write_bytes(b"ciphertext-main-b" * 53)
        self.destination = self.base / "snapshots"
        self.account = Account(account_id=self.account_id, db_dir=str(self.db_root),
                               data_root=str(self.source), source_mode="offline")

    def capture(self, **kwargs):
        return capture_source_snapshot(self.account, self.destination, max_bytes=MAX_BYTES,
                                       retry_seconds=0, **kwargs)

    def test_all_files_are_frozen_with_private_permissions_and_stable_account_id(self):
        result = self.capture(max_attempts=3)
        self.assertEqual(result.attempts, 1)
        self.assertEqual(result.files, 3)
        self.assertEqual(result.bytes, self.first.stat().st_size + self.wal.stat().st_size
                         + self.second.stat().st_size)
        copy_root = self.destination / self.account_id / "db_storage"
        self.assertEqual((copy_root / "a.db").read_bytes(), self.first.read_bytes())
        self.assertEqual((copy_root / "a.db-wal").read_bytes(), self.wal.read_bytes())
        self.assertEqual((copy_root / "message" / "b.db").read_bytes(), self.second.read_bytes())
        self.assertEqual(result.digests["a.db"], hashlib.sha256(self.first.read_bytes()).hexdigest())
        for path in (copy_root / "a.db", copy_root / "a.db-wal", copy_root / "message" / "b.db"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, str(path))
        for path in (self.destination, self.destination / self.account_id, copy_root,
                     copy_root / "message"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700, str(path))
        found = discover(self.destination, source_mode="offline")
        self.assertEqual([item.account_id for item in found], [self.account_id])
        self.assertEqual(found[0].db_dir, str(copy_root))
        self.assertFalse(list(self.destination.glob(".attempt-*")))

    def test_change_between_the_two_passes_discards_the_whole_batch_and_retries(self):
        real = ingest_module._scan_pass
        changed = [False]

        def hooked(account, source_root, *, max_bytes, write_to=None):
            if write_to is None and not changed[0]:
                changed[0] = True
                self.wal.write_bytes(self.wal.read_bytes() + b"X")
            return real(account, source_root, max_bytes=max_bytes, write_to=write_to)

        with mock.patch.object(ingest_module, "_scan_pass", side_effect=hooked):
            result = self.capture(max_attempts=3)
        self.assertTrue(changed[0])
        self.assertEqual(result.attempts, 2)
        copy_wal = self.destination / self.account_id / "db_storage" / "a.db-wal"
        self.assertEqual(copy_wal.read_bytes(), self.wal.read_bytes())
        self.assertFalse(list(self.destination.glob(".attempt-*")))

    def test_exhausted_retries_fail_closed_without_publishing_a_partial_copy(self):
        real = ingest_module._scan_pass

        def hooked(account, source_root, *, max_bytes, write_to=None):
            if write_to is None:
                self.wal.write_bytes(self.wal.read_bytes() + b"X")
            return real(account, source_root, max_bytes=max_bytes, write_to=write_to)

        with mock.patch.object(ingest_module, "_scan_pass", side_effect=hooked):
            with self.assertRaises(SnapshotError) as caught:
                self.capture(max_attempts=3)
        self.assertIn("持续变化", str(caught.exception))
        self.assertFalse((self.destination / self.account_id).exists())
        self.assertFalse(list(self.destination.glob(".attempt-*")))

    def test_rollback_journal_and_overlapping_destination_are_refused(self):
        Path(str(self.first) + "-journal").write_bytes(b"rollback")
        with self.assertRaises(SnapshotError):
            self.capture(max_attempts=1)
        Path(str(self.first) + "-journal").unlink()
        with self.assertRaises(PathBoundaryError):
            capture_source_snapshot(self.account, self.db_root / "nested",
                                    max_bytes=MAX_BYTES, max_attempts=1, retry_seconds=0)
        self.assertFalse((self.destination / self.account_id).exists())

    def test_stale_attempt_directories_are_cleaned_before_capture(self):
        stale = self.destination / ".attempt-deadbeef"
        stale.mkdir(parents=True)
        (stale / "leftover").write_bytes(b"junk")
        self.capture(max_attempts=1)
        self.assertFalse(stale.exists())


class SnapshotRefreshTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-ingest-refresh-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.account_id = "synthetic-refresh-account"
        self.source = self.base / "source"
        self.db_root = self.source / self.account_id / "db_storage"
        self.db_root.mkdir(parents=True)
        self.first = self.db_root / "a.db"
        create_plain_fixture(self.first, [
            ("keep", "conversation", "sender", 1, "synthetic-keep"),
            ("modify", "conversation", "sender", 2, "synthetic-modify"),
        ], [("article", "synthetic-title", "synthetic-account", 4, None, "synthetic-article")])
        self.config = RuntimeConfig(root=self.source, store_dir=self.base / "store",
                                    export_dir=self.base / "exports", account_id=self.account_id,
                                    snapshot_attempts=3, snapshot_retry_seconds=0)
        self.service = synthetic_service(self.config)

    def test_frozen_refresh_reuses_existing_generation_instead_of_rebuilding(self):
        direct = self.service.refresh()
        self.assertIn(direct["status"], {"complete", "partial"})
        frozen = self.service.refresh(snapshot=True)
        self.assertEqual(frozen["status"], "no-op")
        self.assertEqual(frozen["generation"], direct["generation"])
        self.assertEqual(frozen["ingest"]["mode"], "frozen_snapshot")
        self.assertEqual(frozen["coverage"]["records"], direct["coverage"]["records"])

    def test_refresh_completes_while_the_original_source_keeps_being_written(self):
        """冻结完成后源持续追加字节：本轮所有指纹/解析都必须只读副本。"""
        stop = threading.Event()

        def writer():
            while not stop.is_set():
                with open(self.first, "ab") as handle:
                    handle.write(b"X")
                    handle.flush()
                time.sleep(0.001)

        thread = threading.Thread(target=writer, daemon=True)
        real_capture = service_module.capture_source_snapshot

        def wrapped(*args, **kwargs):
            result = real_capture(*args, **kwargs)
            thread.start()
            return result

        try:
            with mock.patch.object(service_module, "capture_source_snapshot", side_effect=wrapped):
                result = self.service.refresh(snapshot=True)
        finally:
            stop.set()
            if thread.is_alive():
                thread.join(timeout=3)
        self.assertGreater(self.first.stat().st_size, 0)
        self.assertIn(result["status"], {"complete", "partial"})
        self.assertEqual(result["ingest"]["mode"], "frozen_snapshot")
        self.assertGreater(result["ingest"]["bytes"], 0)
        copy_root = Path(result["ingest"]["root"]) / self.account_id / "db_storage"
        frozen_bytes = (copy_root / "a.db").read_bytes()
        self.assertTrue(frozen_bytes.startswith(b"SQLite format 3\0"))
        self.assertEqual(hashlib.sha256(frozen_bytes).hexdigest(),
                         result["ingest"]["digests"]["a.db"])
        self.assertLess(len(frozen_bytes), self.first.stat().st_size)

    def test_snapshot_configuration_is_bounded(self):
        with self.assertRaises(ConfigurationError):
            RuntimeConfig(snapshot_attempts=0)
        with self.assertRaises(ConfigurationError):
            RuntimeConfig(snapshot_attempts=11)
        with self.assertRaises(ConfigurationError):
            RuntimeConfig(snapshot_retry_seconds=61)


if __name__ == "__main__":
    unittest.main()
