"""0.6.1 构建期流式加密 / tmpfs 工作库回归验收（仅合成数据）。"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import STORAGE_PASSPHRASE
from wxledger.errors import DecryptError
from wxledger.security import (MAX_INDEX_BYTES, StoreSecurity, decrypt_to_file, memory_index,
                               read_encrypted, write_encrypted, write_encrypted_file)
from wxledger.service import (_cleanup_stale_tmpfs, _discard_working, _open_working_index,
                              _publish_index, _tmpfs_staging)


def _tmpfs_available(need_bytes: int = 0) -> bool:
    return _tmpfs_staging(need_bytes) is not None


def _dead_pid() -> int | None:
    candidate = os.getpid() + 100_000
    for _ in range(100):
        try:
            os.kill(candidate, 0)
        except ProcessLookupError:
            return candidate
        except (PermissionError, OverflowError):
            return None
        candidate += 1
    return None


class StreamingEncryptionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-stream-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.store = self.base / "store"
        self.store.mkdir(mode=0o700)
        os.chmod(self.store, 0o700)
        self.security = StoreSecurity(self.store)
        self.security.initialize(STORAGE_PASSPHRASE)
        self.addCleanup(self.security.lock)
        self.work = Path(tempfile.mkdtemp(prefix="wxledger-stream-work-",
                                          dir="/dev/shm" if _tmpfs_available() else None))
        self.addCleanup(self._cleanup_work)

    def _cleanup_work(self):
        for path in self.work.iterdir():
            with contextlib.suppress(OSError):
                path.unlink()
        with contextlib.suppress(OSError):
            self.work.rmdir()

    def test_large_object_uses_stream_encryptor_and_round_trips(self):
        """超过阈值必须分块加密，且读端与一次性加密格式完全兼容。"""
        payload = os.urandom(9 * 1024 * 1024 + 17)
        path = self.store / "synthetic-stream.enc"
        with self.security.activate(), mock.patch.object(
                StoreSecurity, "encrypt", side_effect=AssertionError("大对象不应走一次性加密")):
            write_encrypted(path, payload)
        with self.security.activate():
            self.assertEqual(bytes(read_encrypted(path, 16 * 1024 * 1024)), payload)
        self.assertEqual(path.stat().st_size, len(payload) + 15 + 12 + 16)

    def test_encrypted_file_round_trip_and_decrypt_to_file(self):
        """明文来自文件、明文落到文件，两条 0.6.1 新增路径互为逆运算。"""
        payload = os.urandom(5 * 1024 * 1024 + 31)
        plain = self.work / "plain.db"
        plain.write_bytes(payload)
        encrypted = self.store / "synthetic-file.enc"
        restored = self.work / "restored.db"
        with self.security.activate():
            write_encrypted_file(plain, encrypted)
            self.assertEqual(decrypt_to_file(encrypted, restored), len(payload))
            self.assertEqual(restored.read_bytes(), payload)
            # /dev/shm 是 1777，明文工作库绝不能是 0644。
            self.assertEqual(restored.stat().st_mode & 0o777, 0o600)
            # 同一份密文也必须能被只读查询路径解开（read_encrypted 预分配缓冲）。
            self.assertEqual(bytes(read_encrypted(encrypted, 16 * 1024 * 1024)), payload)

    def test_decrypt_to_file_rejects_tampered_ciphertext(self):
        """认证失败不能静默交出明文。"""
        payload = b"synthetic-authenticated-payload" * 4096
        path = self.store / "synthetic-tamper.enc"
        with self.security.activate():
            write_encrypted(path, payload)
        raw = bytearray(path.read_bytes())
        raw[len(raw) // 2] ^= 1
        path.write_bytes(raw)
        os.chmod(path, 0o600)
        restored = self.work / "rejected.db"
        with self.security.activate(), self.assertRaises(DecryptError):
            decrypt_to_file(path, restored)

    @unittest.skipUnless(_tmpfs_available(MAX_INDEX_BYTES), "需要足够空间的 /dev/shm tmpfs")
    def test_publish_does_not_destroy_live_working_index(self):
        """回归：发布阶段的残留清理曾把本进程工作库当垃圾 truncate 掉。

        故障现象是 SQLite 仍持有被清空的 inode，直到派生 meta 时才报「缺表」。
        """
        connection, scratch = _open_working_index()
        try:
            self.assertEqual(scratch.stat().st_mode & 0o777, 0o600)
            connection.executescript("CREATE TABLE sample(value INTEGER); INSERT INTO sample VALUES(7);")
            connection.commit()
            destination = self.store / "published.sqlite.enc"
            with self.security.activate():
                route = _publish_index(connection, destination)
            self.assertEqual(route, "tmpfs")
            # 发布后工作库必须仍然完整可用。
            self.assertEqual(connection.execute("SELECT value FROM sample").fetchone(), (7,))
            with self.security.activate(), memory_index(destination) as published:
                self.assertEqual(published.execute("SELECT value FROM sample").fetchone(), (7,))
        finally:
            _discard_working(connection, scratch)
        self.assertFalse(scratch.exists())
        self.assertFalse(list(Path("/dev/shm").glob(f".wxlocal-publish-{os.getpid()}-*.db")))

    @unittest.skipUnless(_tmpfs_available(), "需要 /dev/shm tmpfs")
    def test_private_umask_protects_sqlite_created_tmpfs_file(self):
        """VACUUM INTO 的目标不能预创建，只能靠 umask 保证 SQLite 建出 0600。"""
        from wxledger.service import _private_umask

        path = self.work / "umask.db"
        with _private_umask():
            connection = sqlite3.connect(str(path))
            connection.execute("CREATE TABLE sample(value INTEGER)")
            connection.close()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(_tmpfs_available(), "需要 /dev/shm tmpfs")
    def test_cleanup_keeps_live_files_and_only_removes_dead_pid_residue(self):
        """本进程、存活进程、格式异常文件一律保留，只清已死进程残留。"""
        dead_pid = _dead_pid()
        if dead_pid is None:
            self.skipTest("找不到可安全模拟的已退出 pid")
        live = Path("/dev/shm") / f".wxlocal-work-{os.getpid()}-live.db"
        live_journal = Path(str(live) + "-journal")
        dead = Path("/dev/shm") / f".wxlocal-work-{dead_pid}-dead.db"
        bogus = Path("/dev/shm") / ".wxlocal-work-not-a-pid.db"
        created = (live, live_journal, dead, bogus)
        for path in created:
            path.write_bytes(b"synthetic-residue")
        try:
            _cleanup_stale_tmpfs()
            self.assertTrue(live.exists())
            self.assertTrue(live_journal.exists())
            self.assertFalse(dead.exists())
            self.assertTrue(bogus.exists())
        finally:
            for path in created:
                with contextlib.suppress(OSError):
                    path.unlink()


if __name__ == "__main__":
    unittest.main()
