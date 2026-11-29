from __future__ import annotations

import contextlib
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sqlcipher3

from wxledger.crypto import authenticated_connection, database_salt
from wxledger.errors import SnapshotError
from wxledger.keys import KeyMaterial, PROFILE_ID
from wxledger.snapshot import _validate_wal, stage_database, load_plain_snapshot


PAGE_SIZE = 4096
FRAME_SIZE = 24 + PAGE_SIZE
RAW_KEY = bytes(range(32))


def rewrite_checksums(wal: bytes, byteorder: str) -> bytes:
    # 独立按官方公式生成测试数据，不复用被测实现。
    data = bytearray(wal)
    data[:4] = (0x377F0682 if byteorder == "little" else 0x377F0683).to_bytes(4, "big")
    s0 = s1 = 0

    def consume(block: bytes) -> bytes:
        nonlocal s0, s1
        words = [int.from_bytes(block[i:i + 4], byteorder) for i in range(0, len(block), 4)]
        for i in range(0, len(words), 2):
            s0 = (s0 + words[i] + s1) % (2 ** 32)
            s1 = (s1 + words[i + 1] + s0) % (2 ** 32)
        return struct.pack(">II", s0, s1)

    data[24:32] = consume(data[:24])
    for offset in range(32, len(data), FRAME_SIZE):
        consume(data[offset:offset + 8])
        data[offset + 16:offset + 24] = consume(data[offset + 24:offset + FRAME_SIZE])
    return bytes(data)


@contextlib.contextmanager
def synthetic_wal(root: Path, encrypted: bool):
    source_root = root / "source"
    source_root.mkdir()
    path = source_root / "sample.db"
    engine = sqlcipher3 if encrypted else sqlite3
    connection = engine.connect(path)
    try:
        if encrypted:
            connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
            connection.execute("PRAGMA cipher_page_size = 4096")
        else:
            connection.execute("PRAGMA page_size = 4096")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        connection.execute("CREATE TABLE sample (value INTEGER NOT NULL)")
        connection.execute("INSERT INTO sample VALUES (1)")
        connection.commit()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for value in (2, 3):
            connection.execute("INSERT INTO sample VALUES (?)", (value,))
            connection.commit()
        yield connection, path, path.with_name(path.name + "-wal")
    finally:
        connection.close()


class WALIntegrityTests(unittest.TestCase):
    def read_staged(self, root: Path, source: Path, encrypted: bool, name: str):
        wal = source.with_name(source.name + "-wal")
        before = (source.read_bytes(), wal.read_bytes())
        if not encrypted:
            with contextlib.closing(load_plain_snapshot(source, source.parent, "offline")) as connection:
                result = connection.execute("SELECT value FROM sample ORDER BY value").fetchall()
            self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))
            self.assertFalse((root / name).exists())
            return result
        staged = stage_database(source, source.parent, root / name, "offline")
        self.assertTrue(staged.wal_included)
        self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))
        output = root / f"{name}.sqlite"
        material = None
        if encrypted:
            material = KeyMaterial("raw_key", RAW_KEY, database_salt(staged.staged_path).hex(),
                                   PROFILE_ID, "synthetic", source.name)
        with authenticated_connection(staged.staged_path, material) as connection:
            result = connection.execute("SELECT value FROM sample ORDER BY value").fetchall()
        self.assertFalse(output.exists())
        self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))
        return result

    def test_committed_messages_survive_both_checksum_byte_orders(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with synthetic_wal(root, encrypted) as (_, source, wal):
                    original = wal.read_bytes()
                    for byteorder in ("little", "big"):
                        with self.subTest(byteorder=byteorder):
                            wal.write_bytes(rewrite_checksums(original, byteorder))
                            self.assertEqual(self.read_staged(root, source, encrypted, byteorder),
                                             [(1,), (2,), (3,)])

    def test_corruption_never_silently_falls_back_to_main_database(self):
        offsets = {
            "magic": 0, "version": 4, "page_size": 8, "checkpoint_sequence": 12,
            "header_salt_1": 16, "header_salt_2": 20,
            "header_checksum_1": 24, "header_checksum_2": 28,
            "page_number": 35, "commit_size": 39,
            "frame_checksum_1": 48, "frame_checksum_2": 52, "page_data_byte_80": 80,
            "later_frame_data": 32 + FRAME_SIZE + 24 + 80,
        }
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with synthetic_wal(root, encrypted) as (_, source, wal):
                    original = wal.read_bytes()
                    for byteorder in ("little", "big"):
                        valid = rewrite_checksums(original, byteorder)
                        for field, offset in offsets.items():
                            with self.subTest(byteorder=byteorder, field=field):
                                damaged = bytearray(valid)
                                damaged[offset] ^= 1
                                wal.write_bytes(damaged)
                                before = (source.read_bytes(), wal.read_bytes())
                                staging = root / f"{byteorder}-{field}"
                                with self.assertRaises(SnapshotError):
                                    if encrypted:
                                        stage_database(source, source.parent, staging, "offline")
                                    else:
                                        load_plain_snapshot(source, source.parent, "offline")
                                self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))
                                self.assertFalse((staging / source.name).exists())
                                self.assertFalse((staging / wal.name).exists())

    def test_stale_wal_generation_ends_log_like_sqlite_and_is_reported(self):
        """上一代 salt 的残留帧不是损坏：SQLite 恢复到该处即停，主库为最后已提交状态。

        微信 4.x 的 WAL 固定 4 MiB 循环使用，实测同一文件内有 5 代 salt，
        当前代一帧都没有；若按"损坏"处理，真实数据永远读不出来。
        但这段信息必须被显式回报，不能表现为"已读到全部最新写入"。
        """
        for encrypted in (False, True):
            for byteorder in ("little", "big"):
                with self.subTest(encrypted=encrypted, byteorder=byteorder), \
                        tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    with synthetic_wal(root, encrypted) as (_, source, wal):
                        data = bytearray(wal.read_bytes())
                        for offset in (40, 44):
                            data[offset] ^= 1
                        # 校验和按改后的帧头重算，只留 salt 一处"过期"，与真实残留一致。
                        wal.write_bytes(rewrite_checksums(data, byteorder))
                        before = (source.read_bytes(), wal.read_bytes())
                        if encrypted:
                            staged = stage_database(source, source.parent, root / "stale", "offline")
                            self.assertTrue(staged.wal_included)
                            self.assertEqual(staged.wal_diagnostics["stop_reason"], "stale_generation")
                            self.assertEqual(staged.wal_diagnostics["applied_frames"], 0)
                            self.assertEqual(staged.wal_diagnostics["stale_frames"], 2)
                            material = KeyMaterial("raw_key", RAW_KEY,
                                                   database_salt(staged.staged_path).hex(),
                                                   PROFILE_ID, "synthetic", source.name)
                            with authenticated_connection(staged.staged_path, material) as connection:
                                result = connection.execute(
                                    "SELECT value FROM sample ORDER BY value").fetchall()
                        else:
                            diagnostics = {}
                            with contextlib.closing(load_plain_snapshot(
                                    source, source.parent, "offline", diagnostics=diagnostics)) as connection:
                                result = connection.execute(
                                    "SELECT value FROM sample ORDER BY value").fetchall()
                            self.assertEqual(diagnostics["stop_reason"], "stale_generation")
                            self.assertEqual(diagnostics["applied_frames"], 0)
                        # 只剩主库里已 checkpoint 的那一条，WAL 的 2、3 属于旧代、不参与恢复。
                        self.assertEqual(result, [(1,)])
                        self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))

    def test_structurally_invalid_fields_rejected_even_with_valid_checksums(self):
        for offset, value in ((4, 3007001), (8, 1024), (32, 0)):
            with self.subTest(offset=offset), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with synthetic_wal(root, False) as (_, source, wal):
                    data = bytearray(wal.read_bytes())
                    data[offset:offset + 4] = value.to_bytes(4, "big")
                    wal.write_bytes(rewrite_checksums(data, "little"))
                    with self.assertRaises(SnapshotError):
                        load_plain_snapshot(source, source.parent, "offline")

    def test_valid_uncommitted_tail_is_checked_but_not_read(self):
        for encrypted in (False, True):
            for byteorder in ("little", "big"):
                with self.subTest(encrypted=encrypted, byteorder=byteorder), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    with synthetic_wal(root, encrypted) as (connection, source, wal):
                        previous_size = wal.stat().st_size
                        connection.execute("INSERT INTO sample VALUES (4)")
                        connection.commit()
                        data = bytearray(wal.read_bytes())
                        self.assertEqual(len(data) - previous_size, FRAME_SIZE)
                        data[previous_size + 4:previous_size + 8] = b"\0" * 4
                        wal.write_bytes(rewrite_checksums(data, byteorder))
                        self.assertEqual(self.read_staged(root, source, encrypted, "staging"),
                                         [(1,), (2,), (3,)])
                        damaged = bytearray(wal.read_bytes())
                        damaged[-1] ^= 1
                        wal.write_bytes(damaged)
                        with self.assertRaises(SnapshotError):
                            if encrypted:
                                stage_database(source, source.parent, root / "damaged-tail", "offline")
                            else:
                                load_plain_snapshot(source, source.parent, "offline")

    def test_truncated_headers_frames_and_extra_tail_bytes_rejected(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with synthetic_wal(root, encrypted) as (_, source, wal):
                    original = wal.read_bytes()
                    malformed = (original[:1], original[:31], original[:33], original[:-1], original + b"\0")
                    for index, data in enumerate(malformed):
                        with self.subTest(index=index):
                            wal.write_bytes(data)
                            with self.assertRaises(SnapshotError):
                                if encrypted:
                                    stage_database(source, source.parent, root / f"staging-{index}", "offline")
                                else:
                                    load_plain_snapshot(source, source.parent, "offline")

    def test_empty_and_valid_header_only_wals_allowed(self):
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with synthetic_wal(root, encrypted) as (_, source, wal):
                    header = wal.read_bytes()[:32]
                    for index, data in enumerate((b"", header)):
                        wal.write_bytes(data)
                        self.assertEqual(self.read_staged(root, source, encrypted, f"staging-{index}"), [(1,)])

    def test_validator_reads_only_bounded_header_and_page_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with synthetic_wal(root, False) as (_, _, wal):
                from wxledger import snapshot
                original_read = snapshot._read_exact
                read_sizes = []

                def bounded_read(handle, size):
                    read_sizes.append(size)
                    self.assertGreater(size, 0)
                    self.assertLessEqual(size, PAGE_SIZE, "WAL 校验不得整文件读取")
                    return original_read(handle, size)

                with mock.patch.object(snapshot, "_read_exact", side_effect=bounded_read):
                    _validate_wal(wal)
                self.assertIn(PAGE_SIZE, read_sizes)
                self.assertIn(24, read_sizes)


if __name__ == "__main__":
    unittest.main()
