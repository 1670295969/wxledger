"""微信 3.x 候选结构与 SQLCipher3 参数的合成测试；不访问真实微信、真实密钥或进程。

所有数据库、密钥与记录都是本测试临时生成的合成对象；"3.x 风格"仅指按公开文档构造的
表结构与 SQLCipher 参数组合，不代表已通过真实客户端验证。
"""

from __future__ import annotations

import contextlib
import importlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import sqlcipher3

from helpers import STORAGE_PASSPHRASE, assert_no_plaintext, create_encrypted_fixture, synthetic_security
from wxledger import profiles
from wxledger.config import RuntimeConfig
from wxledger.crypto import authenticated_connection, database_salt, verify_raw_key
from wxledger.discovery import discover
from wxledger.errors import BudgetError, DecryptError, KeyStoreError, SnapshotError
from wxledger.keys import PROFILE_ID, KeyMaterial, import_file, load_material
from wxledger.parse import inspect_schema, parse_database
from wxledger.service import WxLocalService
from wxledger.wechat3_schema import RECOGNIZED3_STATUS, WECHAT3_SCHEMA_ID

RAW_KEY = bytes(range(32))  # 合成密钥，不是任何真实微信密钥
ACCOUNT = "wxid_synthetic_3x"
MARKER = "SYNTHETIC_3X_PRIVATE_MARKER_7781"
APPMSG = ('<msg><appmsg><title>合成3.x文章</title><url>https://example.invalid/a</url>'
          '<type>5</type><pub_time>1700000000</pub_time></appmsg></msg>')

SCHEMA_3X = """
CREATE TABLE MSG (
    localId INTEGER PRIMARY KEY, TalkerId INTEGER, MsgSvrID INTEGER, Type INTEGER, SubType INTEGER,
    IsSender INTEGER, CreateTime INTEGER, Sequence INTEGER, StatusEx INTEGER, FlagEx INTEGER,
    Status INTEGER, MsgServerSeq INTEGER, MsgSequence INTEGER, StrTalker TEXT, StrContent TEXT,
    DisplayContent TEXT, Reserved0 INTEGER, Reserved1 INTEGER, Reserved2 INTEGER, Reserved3 INTEGER,
    Reserved4 INTEGER, Reserved5 INTEGER, Reserved6 INTEGER, CompressContent BLOB,
    BytesExtra BLOB, BytesTrans BLOB);
CREATE TABLE Name2ID (usename TEXT);
CREATE TABLE Contact (UserName TEXT, Alias TEXT, NickName TEXT, DelFlag INTEGER, VerifyFlag INTEGER,
    Remark TEXT, Type INTEGER);
CREATE TABLE Session (strUsrName TEXT, nOrder INTEGER, nUnReadCount INTEGER, strNickName TEXT,
    strContent TEXT, nTime INTEGER);
CREATE TABLE ChatInfo (strUsrName TEXT, nTime INTEGER);
"""


def apply_3x_pragmas(connection, page_size: int = 4096) -> None:
    """按 3.x 参数组合设置连接；参数一律取自注册表，不写死散落值。"""
    profile = profiles.SQLCIPHER3_1024 if page_size == 1024 else profiles.SQLCIPHER3_4096
    for statement in (
        f"PRAGMA cipher_page_size = {profile.page_size}",
        f"PRAGMA kdf_iter = {profile.kdf_iter}",
        f"PRAGMA cipher_kdf_algorithm = {profile.kdf_algorithm}",
        f"PRAGMA cipher_hmac_algorithm = {profile.hmac_algorithm}",
        "PRAGMA cipher_use_hmac = ON",
        f"PRAGMA fast_kdf_iter = {profile.fast_kdf_iter}",
    ):
        connection.execute(statement)


def create_wechat3_plain(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA_3X)
    connection.commit()
    return connection


def create_wechat3_encrypted(path: Path, *, page_size: int = 4096, journal_mode: str = "DELETE",
                             raw_key: bytes = RAW_KEY, keep_open: bool = False):
    connection = sqlcipher3.connect(str(path))
    connection.execute(f'PRAGMA key = "x\'{raw_key.hex()}\'"')
    apply_3x_pragmas(connection, page_size)
    connection.execute(f"PRAGMA journal_mode = {journal_mode}")
    connection.executescript(SCHEMA_3X)
    connection.commit()
    if keep_open:
        return connection
    if journal_mode.upper() == "WAL":
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.close()
    return None


def insert_rows(connection, messages, contacts=None, sessions=None) -> None:
    if messages:
        connection.executemany(
            "INSERT INTO MSG (localId,TalkerId,Type,IsSender,CreateTime,StrTalker,StrContent,CompressContent)"
            " VALUES (?,?,?,?,?,?,?,?)", messages)
    if contacts:
        connection.executemany("INSERT INTO Contact (UserName,NickName,Remark) VALUES (?,?,?)", contacts)
    if sessions:
        connection.executemany(
            "INSERT INTO Session (strUsrName,nOrder,nUnReadCount,strNickName,strContent,nTime)"
            " VALUES (?,?,?,?,?,?)", sessions)
    connection.commit()


MESSAGES = [
    (1, 1, 1, 0, 1_700_000_000, "wxid_friend", f"hi {MARKER}", None),
    (2, 1, 1, 1, 1_700_000_060, "wxid_friend", "reply", None),
    (3, 2, 1, 0, 1_700_000_120, "room@chatroom", "wxid_member:\ngroup message", None),
]


class WeChat3ProfileTests(unittest.TestCase):
    """SQLCipher3 参数与 3.x 结构：从认证到解析的合成端到端。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source_root = self.root / "source"
        self.db_dir = self.source_root / ACCOUNT / "Msg"
        self.db_dir.mkdir(parents=True)
        self.store = self.root / "store"
        synthetic_security(self.store)
        self.config = RuntimeConfig(root=self.source_root, account_id=ACCOUNT, store_dir=self.store,
                                    export_dir=self.root / "exports", source_mode="offline")
        self.key_file = self.root / "source-key"
        self.key_file.write_text(RAW_KEY.hex())
        self.key_file.chmod(0o600)

    def service(self) -> WxLocalService:
        service = WxLocalService(self.config)
        service.unlock(STORAGE_PASSPHRASE)
        return service

    def import_key(self, relative: str, *, profile: str = profiles.AUTO_PROFILE, kind: str = "raw_key",
                   value: bytes | None = None) -> Path:
        source = self.db_dir / relative
        if value is not None:
            self.key_file.write_text(value.hex() if kind == "raw_key" else value.decode("utf-8"))
        self.key_file.chmod(0o600)
        with synthetic_security(self.store).activate():
            return import_file(self.store, ACCOUNT, relative, database_salt(source), kind,
                               self.key_file, profile)

    def build_encrypted(self, name: str = "MSG0.db", **kwargs):
        path = self.db_dir / name
        connection = create_wechat3_encrypted(path, **kwargs)
        return path, connection

    def coverage_items(self, result) -> dict[str, dict]:
        return {item["database_path"]: item for item in result["coverage"]["databases"]}

    # --- 参数组合与认证 -------------------------------------------------

    def test_3x_profile_is_auto_detected_and_reported(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, MESSAGES, contacts=[("wxid_friend", "好友昵称", "备注名")],
                    sessions=[("wxid_friend", 1, 3, "好友昵称", "reply", 1_700_000_060)])
        connection.close()

        self.import_key("MSG0.db")
        result = self.service().refresh()
        self.assertEqual(result["status"], "partial")
        item = self.coverage_items(result)["MSG0.db"]
        self.assertEqual(item["status"], "partial")
        self.assertEqual(item["schema_id"], WECHAT3_SCHEMA_ID)
        self.assertEqual(item["crypto_profile"], profiles.SQLCIPHER3_4096.profile_id)
        self.assertEqual(result["coverage"]["records"]["messages"], 3)

    def test_4x_profile_still_auto_detects(self) -> None:
        target = self.db_dir / "message.db"
        create_encrypted_fixture(target, "synthetic-4x-passphrase", [("m1", "c", "s", 1, "text")])
        self.import_key("message.db", kind="passphrase", value=b"synthetic-4x-passphrase")
        result = self.service().refresh()
        item = self.coverage_items(result)["message.db"]
        self.assertEqual(item["crypto_profile"], PROFILE_ID)

    def test_1024_page_profile_is_supported(self) -> None:
        path, _ = self.build_encrypted("MSG1.db", page_size=1024)
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection, 1024)
        insert_rows(connection, MESSAGES[:1])
        connection.close()

        self.import_key("MSG1.db")
        result = self.service().refresh()
        item = self.coverage_items(result)["MSG1.db"]
        self.assertEqual(item["crypto_profile"], profiles.SQLCIPHER3_1024.profile_id)
        self.assertEqual(result["coverage"]["records"]["messages"], 1)

    def test_wrong_key_fails_closed_without_partial_index(self) -> None:
        self.build_encrypted()
        self.import_key("MSG0.db", value=bytes(range(1, 33)))
        with self.assertRaises(DecryptError):
            self.service().refresh()
        self.assertFalse((self.store / "generations").exists()
                         and any((self.store / "generations").iterdir()))

    def test_explicit_wrong_profile_is_refused_instead_of_falling_back(self) -> None:
        self.build_encrypted()
        self.import_key("MSG0.db", profile=PROFILE_ID)
        with self.assertRaises(DecryptError):
            self.service().refresh()

    def test_unknown_profile_identifier_is_rejected(self) -> None:
        self.build_encrypted()
        with self.assertRaises(KeyStoreError):
            self.import_key("MSG0.db", profile="sqlcipher5-whatever")

    def test_verify_raw_key_reports_the_matching_profile(self) -> None:
        path, _ = self.build_encrypted()
        self.assertEqual(verify_raw_key(path, RAW_KEY), profiles.SQLCIPHER3_4096.profile_id)
        self.assertIsNone(verify_raw_key(path, bytes([9]) * 32))

    # --- 结构适配 -------------------------------------------------------

    def test_group_and_direct_sender_mapping(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, MESSAGES)
        connection.close()
        self.import_key("MSG0.db")
        service = self.service()
        service.refresh()
        items = service.messages(limit=10)["items"]
        by_content = {item["content"]: item for item in items}
        received = by_content[f"hi {MARKER}"]
        self.assertEqual(received["sender_id"], "wxid_friend")
        self.assertEqual(received["conversation_id"], "wxid_friend")
        self.assertEqual(by_content["reply"]["sender_id"], ACCOUNT)
        group = by_content["wxid_member:\ngroup message"]
        self.assertEqual(group["sender_id"], "wxid_member")
        self.assertEqual(group["conversation_id"], "room@chatroom")

    def test_sessions_are_derived_when_session_table_is_absent(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        connection.execute("DROP TABLE Session")
        insert_rows(connection, MESSAGES)
        connection.close()
        self.import_key("MSG0.db")
        service = self.service()
        service.refresh()
        sessions = service.sessions(limit=10)["items"]
        self.assertEqual({item["contact_id"] for item in sessions}, {"wxid_friend", "room@chatroom"})
        self.assertEqual(max(item["last_timestamp"] for item in sessions), 1_700_000_120)

    def test_unknown_tables_are_ignored_and_reported(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, MESSAGES[:1])
        connection.close()
        self.import_key("MSG0.db")
        result = self.service().refresh()
        item = self.coverage_items(result)["MSG0.db"]
        self.assertEqual(item["status"], "partial")
        self.assertIn("ignored_tables=1", item["reason"])

    def test_compressed_rows_are_decoded_into_content(self) -> None:
        """StrContent 为空、长正文只在 CompressContent 里：解码后入库，不再跳过整行。"""
        try:
            zstd = importlib.import_module("zstandard")
        except ImportError:
            self.skipTest("可选zstandard未安装；缺依赖分支由 4.x 适配器用例覆盖")
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, [
            (1, 1, 1, 0, 1_700_000_000, "wxid_friend", "plain", None),
            (2, 1, 1, 0, 1_700_000_030, "wxid_friend", "",
             zstd.ZstdCompressor().compress(f"长正文 {MARKER}".encode("utf-8"))),
        ])
        connection.close()
        self.import_key("MSG0.db")
        result = self.service().refresh()
        item = self.coverage_items(result)["MSG0.db"]
        self.assertEqual(item["notes"], ["compressed_rows_decoded=1"])
        self.assertEqual(result["coverage"]["records"]["messages"], 2)

    def test_compressed_row_with_plain_text_keeps_plain_and_counts_divergence(self) -> None:
        try:
            zstd = importlib.import_module("zstandard")
        except ImportError:
            self.skipTest("可选zstandard未安装")
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, [
            (1, 1, 1, 0, 1_700_000_000, "wxid_friend", "短版",
             zstd.ZstdCompressor().compress("更长的版本".encode("utf-8"))),
        ])
        connection.close()
        self.import_key("MSG0.db")
        result = self.service().refresh()
        item = self.coverage_items(result)["MSG0.db"]
        self.assertEqual(item["notes"], ["compressed_content_differs_from_plain=1"])
        self.assertEqual(result["coverage"]["records"]["messages"], 1)

    def test_type49_appmsg_is_extracted_and_non_appmsg_does_not_abort(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, [
            (1, 1, 49, 0, 1_700_000_000, "wxid_friend", APPMSG, None),
            (2, 1, 49, 0, 1_700_000_030, "wxid_friend", "<msg><location x='1'/></msg>", None),
        ])
        connection.close()
        self.import_key("MSG0.db")
        result = self.service().refresh()
        item = self.coverage_items(result)["MSG0.db"]
        self.assertEqual(result["coverage"]["records"]["articles"], 1)
        self.assertEqual(item["notes"], ["type49_non_appmsg_rows=1"])

    def test_wal_only_commit_is_visible_for_3x(self) -> None:
        connection = create_wechat3_encrypted(self.db_dir / "MSG0.db", journal_mode="WAL", keep_open=True)
        insert_rows(connection, MESSAGES[:1])
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        insert_rows(connection, [(9, 1, 1, 0, 1_700_000_900, "wxid_friend", "wal-only", None)])
        wal = Path(str(self.db_dir / "MSG0.db") + "-wal")
        self.assertGreater(wal.stat().st_size, 32)
        try:
            self.import_key("MSG0.db")
            service = self.service()
            result = service.refresh()
            contents = [item["content"] for item in service.messages(limit=10)["items"]]
            self.assertIn("wal-only", contents)
            self.assertTrue(self.coverage_items(result)["MSG0.db"]["wal_included"])
        finally:
            connection.close()

    # --- 目录发现、明文路径与预算 ---------------------------------------

    def test_legacy_msg_layout_is_discovered(self) -> None:
        accounts = discover(self.source_root)
        self.assertEqual([account.account_id for account in accounts], [ACCOUNT])
        self.assertEqual(Path(accounts[0].db_dir), self.db_dir.resolve())

    def test_plaintext_3x_database_is_parsed_without_keys(self) -> None:
        path = self.db_dir / "plain3x.db"
        connection = create_wechat3_plain(path)
        insert_rows(connection, MESSAGES, contacts=[("wxid_friend", "昵称", None)])
        connection.close()
        inspection = inspect_schema(path)
        self.assertEqual(inspection.status, RECOGNIZED3_STATUS)
        self.assertEqual(inspection.schema_id, WECHAT3_SCHEMA_ID)
        parsed = parse_database(path, ACCOUNT, "gen-1", "plain3x.db")
        self.assertEqual(len(parsed.messages), 3)
        self.assertEqual(len(parsed.contacts), 1)

    def test_oversized_text_is_rejected_by_budget(self) -> None:
        path = self.db_dir / "big3x.db"
        connection = create_wechat3_plain(path)
        insert_rows(connection, [(1, 1, 1, 0, 1, "wxid_friend", "x" * (2 * 1024 * 1024 + 16), None)])
        connection.close()
        with self.assertRaises(BudgetError):
            parse_database(path, ACCOUNT, "gen-1", "big3x.db")

    def test_missing_msg_columns_are_not_guessed(self) -> None:
        path = self.db_dir / "broken3x.db"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE MSG (localId INTEGER PRIMARY KEY, Type INTEGER)")
        connection.commit()
        connection.close()
        inspection = inspect_schema(path)
        self.assertEqual(inspection.status, "unsupported")
        self.assertIn("MSG 缺少公开字段", inspection.reason)

    def test_no_plaintext_marker_leaks_into_the_encrypted_store(self) -> None:
        path, _ = self.build_encrypted()
        connection = sqlcipher3.connect(str(path))
        connection.execute(f'PRAGMA key = "x\'{RAW_KEY.hex()}\'"')
        apply_3x_pragmas(connection)
        insert_rows(connection, MESSAGES)
        connection.close()
        self.import_key("MSG0.db")
        self.service().refresh()
        assert_no_plaintext(self, self.store, [MARKER, "wxid_member", RAW_KEY.hex()])


class WeChat3ProfileUnitTests(unittest.TestCase):
    def test_profile_registry_rejects_unknown_combinations(self) -> None:
        from dataclasses import replace

        from wxledger.errors import UnsupportedCapability

        profiles.SQLCIPHER3_4096.validate()
        with self.assertRaises(UnsupportedCapability):
            replace(profiles.SQLCIPHER3_4096, hmac_algorithm="HMAC_MD5").validate()
        with self.assertRaises(UnsupportedCapability):
            profiles.candidates("bogus-profile")

    def test_stage_rejects_unaligned_ciphertext(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source" / "sample.db"
            source.parent.mkdir()
            source.write_bytes(b"\x01" * 1500)
            with self.assertRaises(SnapshotError):
                from wxledger.snapshot import stage_database
                stage_database(source, source.parent, root / "staging", "offline")

    def test_wal_page_size_outside_profiles_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source" / "sample.db"
            source.parent.mkdir()
            source.write_bytes(b"\x02" * 4096)
            import struct
            header = struct.pack(">8I", 0x377F0682, 3007000, 2048, 0, 0, 0, 0, 0)
            Path(str(source) + "-wal").write_bytes(header)
            from wxledger.snapshot import stage_database
            with self.assertRaises(SnapshotError):
                stage_database(source, source.parent, root / "staging", "offline")


if __name__ == "__main__":
    unittest.main()
