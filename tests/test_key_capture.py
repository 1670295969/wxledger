"""自动密钥捕获（Linux 进程内存）的合成回归。

不接触任何真实微信数据：加密库、进程内存和候选密钥全部由测试构造。
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sqlcipher3

from helpers import STORAGE_PASSPHRASE, synthetic_security
from wxledger import capture
from wxledger.crypto import database_salt, verify_raw_key
from wxledger.errors import BudgetError, DecryptError, NotFoundError, PermissionProblem, UnsupportedCapability
from wxledger.keys import load_material

ACCOUNT = "synthetic-capture-account"
_CHILD_SHIM = """
import ctypes, time
ctypes.CDLL(None).prctl(15, b"wechat", 0, 0, 0)
cached = {literal!r}
holder = [cached]
print("ready", flush=True)
time.sleep(120)
"""


def create_raw_key_database(path: Path, raw_key: bytes, body: str = "synthetic-capture-body") -> None:
    connection = sqlcipher3.connect(str(path))
    try:
        connection.execute(f'PRAGMA key = "x\'{raw_key.hex()}\'"')
        connection.execute("PRAGMA cipher_page_size = 4096")
        connection.execute("PRAGMA cipher_use_hmac = ON")
        connection.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512")
        connection.execute("CREATE TABLE synthetic_records (id TEXT PRIMARY KEY, body TEXT)")
        connection.execute("INSERT INTO synthetic_records VALUES ('r1', ?)", (body,))
        connection.commit()
    finally:
        connection.close()


class KeyCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="wxledger-capture-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.store = self.root / "store"
        self.security = synthetic_security(self.store)
        self.session = self.security.activate()
        self.session.__enter__()
        self.addCleanup(lambda: self.session.__exit__(None, None, None))
        self.children: list[subprocess.Popen] = []
        self.addCleanup(self._kill_children)

    def _kill_children(self) -> None:
        for child in self.children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            if child.stdout is not None:
                child.stdout.close()

    def _spawn_shim(self, literal: str) -> int:
        script = self.root / f"shim-{len(self.children)}.py"
        script.write_text(_CHILD_SHIM.format(literal=literal), encoding="utf-8")
        child = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, text=True)
        self.children.append(child)
        ready = child.stdout.readline().strip()
        self.assertEqual(ready, "ready", "合成子进程未能就绪")
        return child.pid

    def _database(self, name: str = "message_0.db") -> tuple[str, Path, bytes]:
        relative = f"db_storage/{name}"
        path = self.root / "source" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw_key = os.urandom(32)
        create_raw_key_database(path, raw_key)
        return relative, path, raw_key

    def test_finds_and_scans_a_wechat_named_process(self) -> None:
        relative, _path, raw_key = self._database()
        pid = self._spawn_shim(f"x'{raw_key.hex()}'")
        processes = capture.find_wechat_processes()
        self.assertIn(pid, [item["pid"] for item in processes])
        scan = capture.scan_for_candidates(pid)
        self.assertIn(raw_key.hex(), scan["candidates"])
        self.assertGreater(scan["scanned_bytes"], 0)
        self.assertFalse(scan["truncated"])

    def test_rejects_process_that_is_not_wechat(self) -> None:
        relative, path, _raw_key = self._database()
        with self.assertRaises(PermissionProblem):
            capture.capture_for_databases(self.store, ACCOUNT, [(relative, path)], pids=[os.getpid()])

    def test_verify_raw_key_accepts_only_the_matching_key(self) -> None:
        _relative, path, raw_key = self._database()
        self.assertTrue(verify_raw_key(path, raw_key))
        self.assertFalse(verify_raw_key(path, os.urandom(32)))
        self.assertFalse(verify_raw_key(path, b"short"))

    def test_capture_binds_key_to_database_and_leaves_no_plaintext(self) -> None:
        relative, path, raw_key = self._database()
        pid = self._spawn_shim(f"x'{raw_key.hex()}'")
        result = capture.capture_for_databases(
            self.store, ACCOUNT, [(relative, path)], pids=[pid],
        )
        self.assertEqual(result["unresolved"], [])
        captured = result["captured"]
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["database_path"], relative)
        self.assertEqual(captured[0]["salt_hex"], database_salt(path).hex())
        # 返回结果与落盘内容都不得包含密钥明文。
        self.assertNotIn(raw_key.hex(), repr(result))
        for item in self.store.rglob("*"):
            if item.is_file():
                data = item.read_bytes()
                self.assertNotIn(raw_key.hex().encode(), data, msg=str(item))
                self.assertNotIn(raw_key, data, msg=str(item))
        material = load_material(self.store, ACCOUNT, relative, database_salt(path))
        self.assertEqual(material.kind, "raw_key")
        self.assertEqual(material.secret, raw_key)

    def test_candidate_with_embedded_salt_is_accepted_when_it_matches(self) -> None:
        relative, path, raw_key = self._database()
        salt = database_salt(path)
        literal = f"x'{raw_key.hex()}{salt.hex()}'"
        pid = self._spawn_shim(literal)
        result = capture.capture_for_databases(self.store, ACCOUNT, [(relative, path)], pids=[pid])
        self.assertEqual([item["database_path"] for item in result["captured"]], [relative])

    def test_candidate_with_wrong_embedded_salt_is_not_bound(self) -> None:
        relative, path, raw_key = self._database()
        literal = f"x'{raw_key.hex()}{(b'0' * 16).hex()}'"
        pid = self._spawn_shim(literal)
        result = capture.capture_for_databases(self.store, ACCOUNT, [(relative, path)], pids=[pid])
        self.assertEqual(result["captured"], [])
        self.assertEqual(result["unresolved"], [relative])

    def test_unmatched_database_stays_unresolved(self) -> None:
        relative, path, _raw_key = self._database()
        pid = self._spawn_shim(f"x'{os.urandom(32).hex()}'")
        result = capture.capture_for_databases(self.store, ACCOUNT, [(relative, path)], pids=[pid])
        self.assertEqual(result["captured"], [])
        self.assertEqual(result["unresolved"], [relative])

    def test_zero_budget_is_rejected(self) -> None:
        _relative, _path, raw_key = self._database()
        pid = self._spawn_shim(f"x'{raw_key.hex()}'")
        with self.assertRaises(BudgetError):
            capture.scan_for_candidates(pid, max_scan_bytes=0)

    def test_no_wechat_process_reports_not_found(self) -> None:
        with mock.patch.object(capture, "find_wechat_processes", side_effect=NotFoundError("none")):
            _relative, path, _raw_key = self._database()
            with self.assertRaises(NotFoundError):
                capture.capture_for_databases(self.store, ACCOUNT, [("db_storage/message_0.db", path)])

    def test_non_linux_platform_is_refused(self) -> None:
        with mock.patch.object(capture.sys, "platform", "win32"):
            with self.assertRaises(UnsupportedCapability):
                capture.find_wechat_processes()

    def test_one_candidate_binds_to_every_database_with_the_same_key(self) -> None:
        # 微信 3.x 用同一把 raw key 覆盖多个库（salt 各自不同），一次捕获应全部绑定。
        raw_key = os.urandom(32)
        targets = []
        for name in ("MSG0.db", "MSG1.db"):
            relative = f"Msg/{name}"
            path = self.root / "source" / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            create_raw_key_database(path, raw_key)
            targets.append((relative, path))
        pid = self._spawn_shim(f"x'{raw_key.hex()}'")
        result = capture.capture_for_databases(self.store, ACCOUNT, targets, pids=[pid])
        self.assertEqual(sorted(item["database_path"] for item in result["captured"]),
                         ["Msg/MSG0.db", "Msg/MSG1.db"])
        self.assertEqual(result["unresolved"], [])
        self.assertFalse(result["truncated"])
        self.assertEqual(result["verifications"], 2)
        self.assertEqual(len({item["salt_hex"] for item in result["captured"]}), 2)

    def test_plain_database_needs_no_key_and_is_reported(self) -> None:
        # 3.x 目录里混有明文库（如 xInfo.db）：它不该被绑定密钥，也不该让整次捕获失败。
        relative = "Msg/plain.db"
        path = self.root / "source" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE t (a)")
        connection.commit()
        connection.close()
        raw_key = os.urandom(32)
        encrypted_relative = "Msg/MSG0.db"
        encrypted = self.root / "source" / encrypted_relative
        create_raw_key_database(encrypted, raw_key)
        pid = self._spawn_shim(f"x'{raw_key.hex()}'")
        result = capture.capture_for_databases(
            self.store, ACCOUNT, [(relative, path), (encrypted_relative, encrypted)], pids=[pid])
        self.assertEqual([item["database_path"] for item in result["captured"]], [encrypted_relative])
        self.assertEqual(result["plaintext_databases"], [relative])
        self.assertEqual(result["unresolved"], [])
        self.assertEqual(len(list((self.store / "keys").rglob("*.enc"))), 1)

    def test_all_plaintext_databases_is_reported_as_nothing_to_capture(self) -> None:
        relative = "Msg/plain.db"
        path = self.root / "source" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE t (a)")
        connection.commit()
        connection.close()
        with self.assertRaises(NotFoundError):
            capture.capture_for_databases(self.store, ACCOUNT, [(relative, path)], pids=[os.getpid()])


if __name__ == "__main__":
    unittest.main()
