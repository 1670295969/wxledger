from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wxledger import crypto
from wxledger.errors import DecryptError, UnsupportedCapability
from wxledger.keys import KeyMaterial, PROFILE_ID
from wxledger.snapshot import load_plain_snapshot
from helpers import create_encrypted_fixture, create_plain_fixture

PASSPHRASE = "synthetic-cleanup-passphrase"


class CryptoCleanupTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "staged.db"
        self.destination = self.root / "output" / "plain.sqlite"
        self.rows = [(str(i), "conversation", "sender", i, "x" * 1500) for i in range(12)]
        create_encrypted_fixture(self.source, PASSPHRASE, self.rows)
        self.material = KeyMaterial("passphrase", PASSPHRASE.encode(), crypto.database_salt(self.source).hex(),
                                    PROFILE_ID, "synthetic-account", "staged.db")

    def assert_no_temporary_files(self):
        self.assertEqual(list(self.root.rglob(".wxledger-decrypt-*")), [])
        self.assertEqual(list(self.root.rglob("*-journal")), [])
        self.assertEqual(list(self.root.rglob("*-wal")), [])
        self.assertEqual(list(self.root.rglob("*-shm")), [])

    def test_success_authenticates_and_cleans_temporary_files(self):
        source_bytes = self.source.read_bytes()
        source_mode = stat.S_IMODE(self.source.stat().st_mode)
        with crypto.authenticated_connection(self.source, self.material) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM wxlocal_messages").fetchone()[0], len(self.rows))
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone()[0], 1)
        self.assertEqual(self.source.read_bytes(), source_bytes)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), source_mode)
        self.assertFalse(self.destination.exists())
        self.assertFalse(self.destination.parent.exists())
        self.assert_no_temporary_files()

    def test_wrong_key_preserves_existing_output_and_removes_temporary_files(self):
        self.destination.parent.mkdir()
        self.destination.write_bytes(b"existing-output")
        wrong = KeyMaterial("passphrase", b"wrong", self.material.salt_hex, PROFILE_ID,
                            "synthetic-account", "staged.db")
        with self.assertRaises(DecryptError):
            with crypto.authenticated_connection(self.source, wrong):
                self.fail("错误密钥不得得到连接")
        self.assertEqual(self.destination.read_bytes(), b"existing-output")
        self.assert_no_temporary_files()

    def test_tampered_non_first_page_leaves_no_output_or_temporary_files(self):
        data = bytearray(self.source.read_bytes())
        hmac_offset = crypto.PROFILE.page_size * 2 - crypto.PROFILE.reserve_size + 16
        data[hmac_offset] ^= 0x80
        self.source.write_bytes(data)
        with self.assertRaises(DecryptError):
            with crypto.authenticated_connection(self.source, self.material):
                self.fail("损坏页不得得到连接")
        self.assertFalse(self.destination.exists())
        self.assert_no_temporary_files()

    def test_connect_failure_removes_temporary_files(self):
        with mock.patch("wxledger.crypto._connect", side_effect=RuntimeError("synthetic connection failure")):
            with self.assertRaises(DecryptError):
                with crypto.authenticated_connection(self.source, self.material):
                    self.fail("连接失败不得继续")
        self.assertFalse(self.destination.exists())
        self.assert_no_temporary_files()

    def test_unsupported_engine_removes_temporary_files(self):
        with mock.patch("wxledger.crypto._connect", side_effect=UnsupportedCapability("synthetic unsupported engine")):
            with self.assertRaises(UnsupportedCapability):
                with crypto.authenticated_connection(self.source, self.material):
                    self.fail("不支持引擎不得继续")
        self.assertFalse(self.destination.exists())
        self.assert_no_temporary_files()

    def test_export_failure_closes_connection_and_removes_sidecars(self):
        for failure in ("authentication", "consumer"):
            with self.subTest(failure=failure):
                connection = mock.Mock()
                connection.execute.return_value.fetchall.return_value = [("ok",)]
                with mock.patch("wxledger.crypto._connect", return_value=connection), \
                     mock.patch("wxledger.crypto._cipher_integrity_check", side_effect=(DecryptError("synthetic authentication failure") if failure == "authentication" else None)):
                    with self.assertRaises(DecryptError):
                        with crypto.authenticated_connection(self.source, self.material):
                            raise RuntimeError("synthetic consumer failure")
                connection.close.assert_called_once_with()
                self.assertFalse(any(call.args[0].startswith("ATTACH") for call in connection.execute.call_args_list))
                self.assertFalse(self.destination.exists())
                self.assert_no_temporary_files()

    def test_special_characters_in_paths_are_uri_escaped(self):
        directory = self.root / "目录 ?#% space"
        directory.mkdir()
        source = directory / "staged ?#%.db"
        self.source.rename(source)
        with crypto.authenticated_connection(source, self.material) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM wxlocal_messages").fetchone()[0], len(self.rows))
        self.assertFalse((directory / "output ?#%.sqlite").exists())
        self.assert_no_temporary_files()

    def test_plain_database_still_exports_successfully(self):
        source = self.root / "plain-staged.sqlite"
        create_plain_fixture(source, self.rows)
        before = source.read_bytes()
        connection = load_plain_snapshot(source, self.root, "offline")
        try:
            self.assertEqual(connection.execute("SELECT count(*) FROM wxlocal_messages").fetchone()[0], len(self.rows))
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
        finally:
            connection.close()
        with self.assertRaises(UnsupportedCapability):
            crypto.backup_database(source, self.destination, None)
        self.assertEqual(source.read_bytes(), before)
        self.assertFalse(self.destination.exists())
        self.assert_no_temporary_files()

    def test_destination_symlink_is_rejected_before_changing_target(self):
        self.destination.parent.mkdir()
        self.destination.symlink_to(self.source)
        before = (self.source.read_bytes(), self.source.stat().st_mode)
        with self.assertRaises(UnsupportedCapability):
            crypto.backup_database(self.source, self.destination, self.material)
        self.assertEqual((self.source.read_bytes(), self.source.stat().st_mode), before)
        self.assertTrue(self.destination.is_symlink())
        self.assert_no_temporary_files()

    def test_destination_hardlink_is_rejected_before_changing_source(self):
        self.destination.parent.mkdir()
        os.link(self.source, self.destination)
        before = (self.source.read_bytes(), self.source.stat().st_mode)
        with self.assertRaises(UnsupportedCapability):
            crypto.backup_database(self.source, self.destination, self.material)
        self.assertEqual((self.source.read_bytes(), self.source.stat().st_mode), before)
        self.assertTrue(self.destination.samefile(self.source))
        self.assert_no_temporary_files()

    def test_destination_parent_symlink_is_rejected_without_chmod(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o755)
        self.destination.parent.symlink_to(outside, target_is_directory=True)
        mode = outside.stat().st_mode
        with self.assertRaises(UnsupportedCapability):
            crypto.backup_database(self.source, self.destination, self.material)
        self.assertEqual(outside.stat().st_mode, mode)
        self.assertFalse((outside / self.destination.name).exists())
        self.assert_no_temporary_files()

    def test_profile_is_applied_after_key_and_setup_failure_closes_connection(self):
        connection = mock.Mock()
        with mock.patch("wxledger.crypto._engine", return_value=mock.Mock(connect=mock.Mock(return_value=connection))):
            self.assertIs(crypto._connect(self.source, self.material, crypto.PROFILE), connection)
        statements = [call.args[0] for call in connection.execute.call_args_list]
        self.assertTrue(statements[0].startswith("PRAGMA key ="))
        self.assertIn("PRAGMA cipher_use_hmac = ON", statements[1:])
        self.assertIn("PRAGMA kdf_iter = 256000", statements[1:])
        connection.close()
        connection.reset_mock()
        connection.execute.side_effect = RuntimeError("synthetic setup failure")
        with mock.patch("wxledger.crypto._engine", return_value=mock.Mock(connect=mock.Mock(return_value=connection))):
            with self.assertRaises(DecryptError):
                crypto._connect(self.source, self.material, crypto.PROFILE)
        connection.close.assert_called_once_with()

    def test_engine_probe_closes_memory_connection_on_success_and_failure(self):
        for failing in (False, True):
            with self.subTest(failing=failing):
                connection = mock.Mock()
                connection.execute.return_value.fetchone.return_value = ("4.synthetic",)
                if failing:
                    connection.execute.side_effect = RuntimeError("synthetic probe failure")
                engine = mock.Mock(connect=mock.Mock(return_value=connection))
                with mock.patch.dict("sys.modules", {"sqlcipher3": engine}):
                    if failing:
                        with self.assertRaises(RuntimeError):
                            crypto._engine()
                    else:
                        self.assertIs(crypto._engine(), engine)
                connection.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
