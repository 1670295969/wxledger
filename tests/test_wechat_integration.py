"""候选适配器的合成端到端测试；不访问真实微信、密钥或进程。"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from helpers import create_plain_fixture
from test_wechat_schema import make_message_db
from wxledger.config import RuntimeConfig
from wxledger.errors import BudgetError, SchemaError
from wxledger.parse import FIXTURE_SCHEMA_ID, inspect_schema, parse_database
from helpers import synthetic_service as WxLocalService, unlocked_call, encrypted_connection
from wxledger.store import current_generation
from wxledger.wechat3_schema import WECHAT3_SCHEMA_ID
from wxledger.wechat_favorite import FAVORITE_SCHEMA_ID
from wxledger.wechat_schema import RECOGNIZED_STATUS, WECHAT_SCHEMA_ID

current_generation = unlocked_call(current_generation)


class WeChatIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-integration-synthetic-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "source"
        self.database = self.root / "synthetic-account" / "db_storage" / "arbitrary.db"
        self.database.parent.mkdir(parents=True)
        self.service = WxLocalService(RuntimeConfig(
            root=self.root,
            store_dir=base / "store",
            export_dir=base / "exports",
            account_id="synthetic-account",
        ))

    def execute(self, sql: str, parameters=()) -> None:
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(sql, parameters)
            connection.commit()

    def candidate(self) -> str:
        table = make_message_db(self.database)
        self.execute("CREATE TABLE contact(username TEXT,remark TEXT,nick_name TEXT)")
        self.execute("INSERT INTO contact VALUES(?,?,?)", ("synthetic-reader", "合成备注", "合成昵称"))
        self.execute("CREATE TABLE SessionTable(username TEXT,last_timestamp INTEGER,sort_timestamp INTEGER)")
        self.execute("INSERT INTO SessionTable VALUES(?,?,?)", ("synthetic-reader", 1_700_000_000, 1_700_000_001))
        return table

    def manifest(self) -> dict:
        return current_generation(self.service.store_dir, "synthetic-account")[2]

    def exported_rows(self, result: dict) -> list[dict]:
        return [json.loads(line) for line in Path(result["path"]).read_text(encoding="utf-8").splitlines()]

    def test_refresh_query_export_candidate_remains_partial(self):
        table = self.candidate()
        inspection = inspect_schema(self.database)
        self.assertEqual(inspection.status, RECOGNIZED_STATUS)
        self.assertEqual(inspection.schema_id, WECHAT_SCHEMA_ID)
        parsed = parse_database(self.database, "synthetic-account", "synthetic-generation", "arbitrary.db")
        self.assertEqual(parsed.messages[0].source, f"arbitrary.db:{table}")
        self.assertIsNone(parsed.sessions[0].unread_count)

        before = self.database.read_bytes()
        result = self.service.refresh()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["coverage"]["records"],
                         {"messages": 1, "contacts": 1, "sessions": 1, "articles": 0, "favorites": 0})
        self.assertEqual(result["coverage"]["issues"], [{"database_path": "arbitrary.db", "code": "candidate_adapter_unverified"}])
        database_coverage = result["coverage"]["databases"][0]
        self.assertEqual(database_coverage["status"], "partial")
        self.assertEqual(database_coverage["reason"], inspection.reason)
        self.assertEqual(self.manifest()["adapters"], [WECHAT_SCHEMA_ID])
        self.assertNotIn("adapter", self.manifest())

        for query in (self.service.messages, self.service.contacts, self.service.sessions):
            page = query()
            self.assertEqual(page["status"], "partial")
            self.assertEqual(len(page["items"]), 1)
        message = self.service.messages(conversation_id="synthetic-reader")["items"][0]
        self.assertEqual(message["content"], "人工合成正文")
        self.assertEqual(message["sender_id"], "synthetic-reader")
        self.assertEqual(self.service.search("合成正文")["items"][0]["stable_id"], message["stable_id"])
        self.assertEqual(self.service.contacts()["items"][0]["display_name"], "合成备注")
        self.assertIsNone(self.service.sessions()["items"][0]["unread_count"])
        self.assertEqual(self.service.status()["store"]["status"], "partial")

        export = self.service.export(allow_plaintext_export=True)
        self.assertEqual(export["status"], "partial")
        rows = self.exported_rows(export)
        self.assertEqual(len(rows), 3)
        by_kind = {row["record_type"]: row for row in rows}
        self.assertEqual(by_kind["message"]["content"], message["content"])
        self.assertEqual(by_kind["contact"]["display_name"], "合成备注")
        self.assertIsNone(by_kind["session"]["unread_count"])
        _, generation_path, _ = current_generation(self.service.store_dir, "synthetic-account")
        with closing(encrypted_connection(generation_path / "index.sqlite.enc")) as connection:
            unread = next(row for row in connection.execute("PRAGMA table_info(sessions)") if row[1] == "unread_count")
            self.assertEqual(unread[3], 0)
            self.assertEqual(connection.execute("SELECT unread_count FROM sessions").fetchone(), (None,))

    def test_article_metadata_never_becomes_body_or_verified_publisher(self):
        xml = '<msg><appmsg><title>合成公众号文章候选</title><des>只是摘要，不是正文</des><url>opaque:synthetic-article</url><type>5</type></appmsg></msg>'
        make_message_db(self.database, username="synthetic-publisher", content=xml, kind=(5 << 32) | 49)
        self.assertEqual(self.service.refresh()["status"], "partial")
        articles = self.service.articles()
        self.assertEqual(articles["status"], "partial")
        self.assertEqual(len(articles["items"]), 1)
        article = self.service.article(articles["items"][0]["stable_id"])
        self.assertIsNone(article["content"])
        self.assertEqual(article["body_status"], "missing_local_body")
        self.assertEqual(article["network_fetch"], "disabled")
        self.assertEqual(article["snapshot_status"], "partial")
        self.assertTrue(article["content_untrusted"])
        self.assertEqual(article["account_name"], "synthetic-publisher")
        export = self.service.export(kind="articles", allow_plaintext_export=True)
        self.assertEqual(export["status"], "partial")
        self.assertIsNone(self.exported_rows(export)[0]["content"])
        self.assertIn("只是摘要", self.service.messages()["items"][0]["content"])

    def test_unknown_schema_does_not_report_success_or_adapter(self):
        self.execute("CREATE TABLE messages(id INTEGER,content TEXT)")
        self.execute("INSERT INTO messages VALUES(1,'人工合成数据')")
        self.assertEqual(inspect_schema(self.database).status, "unknown")
        with self.assertRaises(SchemaError):
            parse_database(self.database, "synthetic-account", "synthetic-generation", "arbitrary.db")
        result = self.service.refresh()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["coverage"]["parsed_database_count"], 0)
        self.assertEqual(result["coverage"]["issues"][0]["code"], "unknown_schema")
        self.assertEqual(self.manifest()["adapters"], [])
        self.assertEqual(self.service.messages()["status"], "partial")
        self.assertEqual(self.service.messages()["items"], ())
        self.assertEqual(self.service.export(allow_plaintext_export=True)["status"], "partial")

    def test_unsupported_candidate_does_not_report_empty_complete(self):
        self.execute("CREATE TABLE contact(username TEXT)")
        self.assertEqual(inspect_schema(self.database).status, "unsupported")
        result = self.service.refresh()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["coverage"]["parsed_database_count"], 0)
        self.assertEqual(result["coverage"]["databases"][0]["status"], "unsupported")

    def test_synthetic_adapter_still_complete_with_explicit_unread_zero(self):
        create_plain_fixture(self.database, [("one", "chat", "sender", 123, "合成消息")])
        self.execute("INSERT INTO wxlocal_sessions VALUES('session','chat',123,0)")
        self.assertEqual(inspect_schema(self.database).status, "recognized_fixture")
        result = self.service.refresh()
        self.assertEqual(result["status"], "complete")
        self.assertEqual(self.manifest()["adapters"], [FIXTURE_SCHEMA_ID])
        self.assertEqual(self.service.sessions()["items"][0]["unread_count"], 0)

    def test_mixed_adapters_keep_candidate_limitation(self):
        self.candidate()
        fixture = self.database.with_name("fixture.db")
        create_plain_fixture(fixture, [("one", "chat", "sender", 123, "合成消息")])
        result = self.service.refresh()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["coverage"]["parsed_database_count"], 2)
        self.assertEqual(self.manifest()["adapters"], sorted([FIXTURE_SCHEMA_ID, WECHAT_SCHEMA_ID]))
        self.assertEqual(len(self.service.messages()["items"]), 2)
        self.assertEqual(self.service.messages()["status"], "partial")

    def test_capabilities_disclose_unverified_candidate(self):
        capabilities = self.service.capabilities()
        self.assertEqual(capabilities["minimum_python"], "3.11 with SQLite serialize/deserialize")
        self.assertEqual(capabilities["schema_adapters"],
                         [FIXTURE_SCHEMA_ID, WECHAT_SCHEMA_ID, WECHAT3_SCHEMA_ID, FAVORITE_SCHEMA_ID])
        self.assertIn("未验证", capabilities["wechat_candidate_validation"])
        self.assertIn("partial", capabilities["wechat_candidate_validation"])

    def test_hostile_table_name_safely_dispatched_without_modification(self):
        self.candidate()
        name = 'Msg_bad"); DROP TABLE Name2Id;--'
        quoted = '"' + name.replace('"', '""') + '"'
        self.execute(f"CREATE TABLE {quoted}(payload TEXT)")
        before = self.database.read_bytes()
        self.assertEqual(inspect_schema(self.database).status, "unsupported")
        self.assertEqual(self.service.refresh()["status"], "partial")
        self.assertEqual(before, self.database.read_bytes())
        with closing(sqlite3.connect(self.database)) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM Name2Id").fetchone(), (1,))

    def test_schema_table_budget_applies_before_candidate_dispatch(self):
        from wxledger import parse as parse_module

        with mock.patch.object(parse_module, "MAX_SCHEMA_TABLES", 8):
            with closing(sqlite3.connect(self.database)) as connection:
                for index in range(9):
                    connection.execute(f'CREATE TABLE "synthetic_{index}"(payload TEXT)')
            with self.assertRaisesRegex(BudgetError, "表数预算"):
                inspect_schema(self.database)

    def test_schema_column_budget_applies_before_candidate_dispatch(self):
        columns = ",".join(f'"synthetic_{index}" TEXT' for index in range(129))
        self.execute(f"CREATE TABLE synthetic({columns})")
        with self.assertRaisesRegex(BudgetError, "列数预算"):
            inspect_schema(self.database)


if __name__ == "__main__":
    unittest.main()
