"""收藏（favorite.db）适配器与服务层测试。

全部使用合成库：不读真实微信、不联网、不写源库。
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from helpers import (create_favorite_database, favorite_xml, synthetic_security,
                     synthetic_service)
from wxledger.config import RuntimeConfig
from wxledger.crypto import database_salt
from wxledger.errors import BudgetError, CursorError, PermissionProblem, SchemaError
from wxledger.keys import PROFILE_ID, import_file
from wxledger.parse import inspect_schema, parse_database
from wxledger.wechat_favorite import FAVORITE_SCHEMA_ID, RECOGNIZED_FAVORITE_STATUS

ARTICLE = "http://mp.weixin.qq.com/s?__biz=MzA3MDMyMjkzNg==&amp;mid=2652261720&amp;idx=2"
ROWS = [
    (1, 5, 1_700_000_000, favorite_xml(5, title="Android 插件化原理解析（2）", url=ARTICLE,
                                      desc="Hook 机制之动态代理"), "wxid_me"),
    (2, 2, 1_700_000_100, favorite_xml(2), "wxid_me"),
    (3, 8, 1_700_000_200, favorite_xml(8, title="CarLife-SDK.pdf"), "wxid_me"),
]


class FavoriteParsingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-favorite-parse-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "favorite.db"

    def parse(self, **kwargs):
        return parse_database(self.path, "synthetic-account", "generation-1", "favorite/favorite.db", **kwargs)

    def test_recognized_with_audited_schema_id(self):
        create_favorite_database(self.path, ROWS)
        inspection = inspect_schema(self.path)
        self.assertEqual(inspection.status, RECOGNIZED_FAVORITE_STATUS)
        self.assertEqual(inspection.schema_id, FAVORITE_SCHEMA_ID)
        self.assertIn("partial", inspection.reason)

    def test_fields_extracted_and_entities_unescaped(self):
        create_favorite_database(self.path, ROWS)
        parsed = self.parse()
        self.assertEqual(len(parsed.favorites), 3)
        article = parsed.favorites[0]
        self.assertEqual(article.title, "Android 插件化原理解析（2）")
        self.assertEqual(article.description, "Hook 机制之动态代理")
        # XML 里的 &amp; 必须还原，否则链接打开是"参数错误"。
        self.assertEqual(article.url, "http://mp.weixin.qq.com/s?__biz=MzA3MDMyMjkzNg==&mid=2652261720&idx=2")
        self.assertEqual(article.kind, 5)
        self.assertEqual(article.saved_at, 1_700_000_000)
        self.assertEqual(article.source_type, "3")
        self.assertIsNone(article.account_name)  # fromusr 是自己，不是公众号
        self.assertIn("<favitem", article.content)  # 原文保留可回溯
        self.assertEqual((parsed.messages, parsed.contacts, parsed.sessions, parsed.articles),
                         ((), (), (), ()))

    def test_untitled_rows_counted_not_invented(self):
        create_favorite_database(self.path, ROWS)
        parsed = self.parse()
        self.assertEqual(parsed.favorites[1].title, "")
        self.assertIn("favorite_rows_without_title=1", parsed.notes)

    def test_gh_fromusr_kept_as_account(self):
        create_favorite_database(
            self.path,
            [(1, 5, 1_700_000_000, favorite_xml(5, title="标题", url=ARTICLE, fromusr="gh_abc"), "gh_abc")],
        )
        self.assertEqual(self.parse().favorites[0].account_name, "gh_abc")

    def test_malformed_xml_skipped_and_counted(self):
        create_favorite_database(self.path, [
            (1, 5, 1_700_000_000, "<favitem><desc>被截断", "wxid_me"),
            (2, 5, 1_700_000_100, favorite_xml(5, title="完整条目"), "wxid_me"),
        ])
        parsed = self.parse()
        self.assertEqual([item.title for item in parsed.favorites], ["完整条目"])
        self.assertIn("favorite_rows_unparsable_xml=1", parsed.notes)

    def test_dtd_and_entities_rejected_not_skipped(self):
        create_favorite_database(self.path, [
            (1, 5, 1_700_000_000, '<!DOCTYPE favitem [<!ENTITY x "boom">]><favitem/>', "wxid_me"),
        ])
        with self.assertRaisesRegex(SchemaError, "DTD"):
            self.parse()

    def test_missing_required_column_is_unsupported(self):
        schema = (
            "CREATE TABLE fav_db_item(local_id INTEGER PRIMARY KEY, type INTEGER,"
            " update_time INTEGER, content TEXT);"
        )
        create_favorite_database(self.path, [], schema=schema)
        inspection = inspect_schema(self.path)
        self.assertEqual(inspection.status, "unsupported")
        self.assertIn("fromusr", inspection.reason)

    def test_tag_table_shape_change_is_unsupported(self):
        schema = (
            "CREATE TABLE fav_db_item(local_id INTEGER PRIMARY KEY, type INTEGER,"
            " update_time INTEGER, content TEXT, fromusr TEXT);"
            "CREATE TABLE fav_tag_db_item(local_id INTEGER PRIMARY KEY, name TEXT);"
        )
        create_favorite_database(self.path, [], schema=schema)
        self.assertEqual(inspect_schema(self.path).status, "unsupported")

    def test_database_without_fav_table_is_unknown(self):
        create_favorite_database(self.path, [], schema="CREATE TABLE Name2Id(user_name TEXT);")
        self.assertEqual(inspect_schema(self.path).status, "unknown")

    def test_row_budget_enforced(self):
        create_favorite_database(self.path, ROWS)
        with self.assertRaisesRegex(BudgetError, "记录预算"):
            self.parse(max_records=2)


class FavoriteServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-favorite-service-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "source"
        self.database = self.root / "synthetic-account" / "db_storage" / "favorite" / "favorite.db"
        self.database.parent.mkdir(parents=True)
        self.store = base / "store"
        self.service = synthetic_service(RuntimeConfig(
            root=self.root, store_dir=self.store, export_dir=base / "exports",
            account_id="synthetic-account"))

    def refresh(self):
        return self.service.refresh()

    def test_refresh_indexes_favorites_and_defaults_to_newest_first(self):
        create_favorite_database(self.database, ROWS)
        before = self.database.read_bytes()
        result = self.refresh()
        self.assertEqual(before, self.database.read_bytes())
        self.assertEqual(result["coverage"]["records"]["favorites"], 3)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["coverage"]["issues"],
                         [{"database_path": "favorite/favorite.db", "code": "candidate_adapter_unverified"}])
        coverage = result["coverage"]["databases"][0]
        self.assertEqual(coverage["schema_id"], FAVORITE_SCHEMA_ID)
        self.assertEqual(coverage["status"], "partial")
        page = self.service.favorites()
        self.assertEqual([item["kind"] for item in page["items"]], [8, 2, 5])
        self.assertEqual(page["status"], "partial")

    def test_kind_filter_and_time_window(self):
        create_favorite_database(self.database, ROWS)
        self.refresh()
        self.assertEqual(len(self.service.favorites(kind=5)["items"]), 1)
        self.assertEqual(len(self.service.favorites(since=1_700_000_150)["items"]), 1)
        self.assertEqual(len(self.service.favorites(until=1_700_000_150)["items"]), 2)
        self.assertEqual(self.service.favorites(kind=5)["items"][0]["kind"], 5)

    def test_pagination_walks_backwards_and_cursor_is_bound_to_filters(self):
        create_favorite_database(self.database, ROWS)
        self.refresh()
        first = self.service.favorites(limit=2)
        self.assertEqual(len(first["items"]), 2)
        self.assertIsNotNone(first["next_cursor"])
        second = self.service.favorites(limit=2, cursor=first["next_cursor"])
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_cursor"])
        self.assertEqual({item["local_id"] for item in first["items"]} & {item["local_id"] for item in second["items"]}, set())
        with self.assertRaises(CursorError):
            self.service.favorites(limit=2, cursor=first["next_cursor"], kind=5)
        with self.assertRaises(CursorError):
            self.service.favorites(limit=2, cursor=first["next_cursor"], order="asc")

    def test_search_matches_title_and_url(self):
        create_favorite_database(self.database, ROWS)
        self.refresh()
        self.assertEqual(len(self.service.search_favorites("插件化")["items"]), 1)
        self.assertEqual(len(self.service.search_favorites("mp.weixin")["items"]), 1)
        self.assertEqual(self.service.search_favorites("不存在的关键词")["items"], ())

    def test_stats_counts_favorites_in_window(self):
        create_favorite_database(self.database, ROWS)
        self.refresh()
        result = self.service.stats(since=1_700_000_050)
        self.assertEqual(result["favorites"]["count"], 2)
        self.assertEqual(result["indexed_totals"]["favorites"], 3)
        self.assertEqual(result["time_fields"]["favorites"], "saved_at")

    def test_export_requires_explicit_opt_in_and_carries_raw_xml(self):
        create_favorite_database(self.database, ROWS)
        self.refresh()
        with self.assertRaises(PermissionProblem):
            self.service.export(kind="favorites")
        export = self.service.export(kind="favorites", allow_plaintext_export=True)
        rows = [json.loads(line) for line in Path(export["path"]).read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 3)
        self.assertEqual({row["record_type"] for row in rows}, {"favorite"})
        self.assertIn("<favitem", rows[0]["content"])

    def test_encrypted_favorite_database_with_imported_key(self):
        key_text = "synthetic-favorite-passphrase"
        create_favorite_database(self.database, ROWS, passphrase=key_text)
        key_file = Path(self.temp.name) / "favorite-key"
        key_file.write_text(key_text, encoding="utf-8")
        key_file.chmod(0o600)
        synthetic_security(self.store)
        with synthetic_security(self.store).activate():
            import_file(self.store, "synthetic-account", "favorite/favorite.db",
                        database_salt(self.database), "passphrase", key_file, PROFILE_ID)
        result = self.refresh()
        self.assertEqual(result["coverage"]["records"]["favorites"], 3)
        coverage = result["coverage"]["databases"][0]
        self.assertTrue(coverage["encrypted"])
        self.assertEqual(coverage["status"], "partial")
        self.assertIn("crypto_profile", coverage)
        self.assertEqual(len(self.service.favorites()["items"]), 3)


class FavoriteSchemaVersionTests(unittest.TestCase):
    def test_index_rejects_old_user_version(self):
        from helpers import synthetic_security, unlocked_writer
        from wxledger.parse import validate_index
        from wxledger.errors import SchemaError

        temp = tempfile.TemporaryDirectory(prefix="wxledger-favorite-version-")
        self.addCleanup(temp.cleanup)
        store = Path(temp.name) / "store"
        synthetic_security(store)
        with unlocked_writer(store, "account-a") as writer:
            from wxledger.parse import create_index
            import sqlite3
            connection = sqlite3.connect(":memory:")
            create_index(connection, [], "account-a", writer.generation)
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone(), (3,))
            columns = [row[1] for row in connection.execute("PRAGMA table_info(favorites)")]
            self.assertEqual(columns, ["stable_id", "account_id", "generation", "source", "local_id",
                                       "kind", "saved_at", "title", "description", "url",
                                       "account_name", "source_type", "content"])
            connection.execute("PRAGMA user_version = 2")
            with self.assertRaisesRegex(SchemaError, "版本无效"):
                validate_index(connection, "account-a", [])
            connection.close()


if __name__ == "__main__":
    unittest.main()
