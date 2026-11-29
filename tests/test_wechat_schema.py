"""仅使用人工合成SQLite结构验证候选适配器，不访问真实账户。"""

from __future__ import annotations

import hashlib
import importlib
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from wxledger.errors import BudgetError, SchemaError
from wxledger.wechat_schema import (
    DEFAULT_LIMITS,
    RECOGNIZED_STATUS,
    WeChatParseLimits,
    inspect_wechat_schema,
    parse_wechat_database,
    split_message_type,
)


def message_table(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()


def make_message_db(path: Path, *, username: str = "synthetic-reader", content: object = "人工合成正文", kind: int = 1, encoding: int | None = None, sender: int = 17, compress: object = None, compress_type: str = "BLOB") -> str:
    table = message_table(username)
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE Name2Id (id INTEGER,user_name TEXT)")
        # id刻意不同于rowid，以防适配器误把显式id当成Name2Id身份。
        connection.execute("INSERT INTO Name2Id(rowid,id,user_name) VALUES(17,999,?)", (username,))
        columns = ", WCDB_CT_message_content INTEGER" if encoding is not None else ""
        columns += f", compress_content {compress_type}" if compress is not None else ""
        connection.execute(f'CREATE TABLE "{table}" (local_id INTEGER,local_type INTEGER,create_time INTEGER,real_sender_id INTEGER,message_content BLOB{columns})')
        values = [1, kind, 1_700_000_000, sender, content]
        if encoding is not None:
            values.append(encoding)
        if compress is not None:
            values.append(compress)
        placeholders = ",".join("?" for _ in values)
        connection.execute(f'INSERT INTO "{table}" VALUES ({placeholders})', values)
        connection.commit()
    finally:
        connection.close()
    return table


class WeChatSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-candidate-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "arbitrary.db"

    def parse(self, *, source: str = "message/source-a", limits=DEFAULT_LIMITS):
        return parse_wechat_database(self.path, "synthetic-account", "generation-one", source, limits=limits)

    def execute(self, sql: str, values=()) -> None:
        connection = sqlite3.connect(self.path)
        try:
            connection.execute(sql, values)
            connection.commit()
        finally:
            connection.close()

    def zstd(self):
        try:
            return importlib.import_module("zstandard")
        except ImportError:
            self.skipTest("可选zstandard未安装；缺依赖分支由独立用例覆盖")

    def test_contact_and_session_public_fields(self):
        self.execute("CREATE TABLE contact(username TEXT,remark TEXT,nick_name TEXT)")
        self.execute("INSERT INTO contact VALUES(?,?,?)", ("person", "备注优先", "昵称"))
        self.execute("CREATE TABLE stranger(username TEXT,remark TEXT,nick_name TEXT)")
        self.execute("INSERT INTO stranger VALUES(?,?,?)", ("visitor", "", "访客"))
        self.execute("CREATE TABLE SessionTable(username TEXT,last_timestamp INTEGER,sort_timestamp INTEGER)")
        self.execute("INSERT INTO SessionTable VALUES(?,?,?)", ("person", 123, 456))
        self.execute("CREATE TABLE SessionNoContactInfoTable(username TEXT,session_title TEXT)")
        self.execute("INSERT INTO SessionNoContactInfoTable VALUES(?,?)", ("fallback", "会话备用标题"))
        inspection = inspect_wechat_schema(self.path)
        self.assertEqual(inspection.status, RECOGNIZED_STATUS)
        self.assertIn("partial", inspection.reason)
        parsed = self.parse()
        self.assertEqual([x.display_name for x in parsed.contacts], ["备注优先", "访客", "会话备用标题"])
        self.assertTrue(all(x.kind == "unknown" for x in parsed.contacts))
        self.assertEqual(parsed.sessions[0].contact_id, "person")
        self.assertEqual(parsed.sessions[0].last_timestamp, 123)
        self.assertIsNone(parsed.sessions[0].unread_count)

    def test_message_rowid_and_source_identity(self):
        table = make_message_db(self.path)
        parsed = self.parse()
        message = parsed.messages[0]
        self.assertEqual(message.sender_id, "synthetic-reader")
        self.assertEqual(message.conversation_id, "synthetic-reader")
        self.assertEqual(message.source, f"message/source-a:{table}")
        self.assertNotEqual(message.stable_id, self.parse(source="message/source-b").messages[0].stable_id)
        self.assertEqual(message.stable_id, self.parse().messages[0].stable_id)

    def test_biz_and_ordinary_filenames_have_identical_semantics(self):
        make_message_db(self.path, username="synthetic-publisher")
        expected = self.parse()
        renamed = self.path.with_name("biz_message_3.db")
        self.path.rename(renamed)
        actual = parse_wechat_database(renamed, "synthetic-account", "generation-one", "message/source-a")
        self.assertEqual(expected, actual)

    def test_source_table_local_identity_and_sendinfo_evidence(self):
        first = make_message_db(self.path)
        second = message_table("synthetic-other")
        self.execute("INSERT INTO Name2Id(rowid,id,user_name) VALUES(23,999,?)", ("synthetic-other",))
        self.execute(f'CREATE TABLE "{second}" AS SELECT * FROM "{first}"')
        self.execute("CREATE TABLE SendInfo(chat_name_id INTEGER,msg_local_id INTEGER)")
        self.execute("INSERT INTO SendInfo VALUES(17,1)")
        parsed = self.parse()
        self.assertEqual(len(parsed.messages), 2)
        self.assertEqual(len({m.stable_id for m in parsed.messages}), 2)
        self.assertEqual({m.conversation_id for m in parsed.messages}, {"synthetic-reader", "synthetic-other"})
        self.assertEqual({m.sender_id for m in parsed.messages}, {"synthetic-reader"})

    def test_type_low32_high32(self):
        self.assertEqual(split_message_type((19 << 32) | 49), (49, 19))
        self.assertEqual(split_message_type(1), (1, 0))

    def test_single_link_metadata_no_body_or_network(self):
        xml = '<msg><appmsg><title>人工文章</title><des>只是摘要</des><url>https://example.invalid/article?a=1&amp;b=2</url><type>5</type></appmsg></msg>'
        make_message_db(self.path, content=xml, kind=(5 << 32) | 49)
        parsed = self.parse()
        self.assertEqual(len(parsed.articles), 1)
        self.assertEqual(parsed.articles[0].title, "人工文章")
        self.assertEqual(parsed.articles[0].url, "https://example.invalid/article?a=1&b=2")
        self.assertIsNone(parsed.articles[0].content)
        self.assertIsNone(parsed.articles[0].published_at)
        self.assertEqual(parsed.messages[0].content, xml)

    def test_multiple_article_items_and_stable_ids(self):
        xml = '<msg><appmsg><type>5</type><mmreader><category><name>合成作者</name><item><title>第一篇</title><url>opaque:first</url><summary>摘要</summary><cover>opaque:cover</cover><pub_time>123</pub_time></item><item><title>第二篇</title><url>opaque:second</url><digest>非正文</digest></item></category></mmreader></appmsg></msg>'
        make_message_db(self.path, content=xml, kind=49)
        articles = self.parse().articles
        self.assertEqual(len(articles), 2)
        self.assertEqual(articles[0].published_at, 123)
        self.assertNotEqual(articles[0].stable_id, articles[1].stable_id)
        self.assertTrue(all(x.content is None for x in articles))

    def test_type49_file_not_fabricated_as_article(self):
        make_message_db(self.path, content='<msg><appmsg><type>6</type><title>合成文件</title></appmsg></msg>', kind=49)
        parsed = self.parse()
        self.assertEqual(len(parsed.messages), 1)
        self.assertEqual(parsed.articles, ())

    def test_unknown_schema_and_misleading_filename_rejected(self):
        self.path = self.path.with_name("message_0.db")
        self.execute("CREATE TABLE messages(id INTEGER,content TEXT)")
        self.assertEqual(inspect_wechat_schema(self.path).status, "unknown")
        with self.assertRaises(SchemaError):
            self.parse()

    def test_known_missing_columns_rejected(self):
        self.execute("CREATE TABLE contact(username TEXT)")
        self.assertEqual(inspect_wechat_schema(self.path).status, "unsupported")
        with self.assertRaises(SchemaError):
            self.parse()

    def test_unknown_extra_table_is_counted_not_silently_ignored(self):
        """真实 4.x 库必然带未审���表（实测单库 6~13 张）。只登记不解析，
        必须出现在 notes 里，而不是整库判死或静默跳过。"""
        make_message_db(self.path)
        self.execute("CREATE TABLE Unreviewed(payload TEXT)")
        inspection = inspect_wechat_schema(self.path)
        self.assertEqual(inspection.status, "recognized_wechat_candidate")
        self.assertIn("1 张未审计表", inspection.reason)
        parsed = self.parse()
        self.assertIn("unaudited_tables_not_parsed=1", parsed.notes)
        self.assertIn("Unreviewed", " ".join(parsed.notes))

    def test_malicious_table_name_safely_inspected_and_rejected(self):
        make_message_db(self.path)
        name = 'Msg_bad"); DROP TABLE Name2Id;--'
        quoted = '"' + name.replace('"', '""') + '"'
        self.execute(f"CREATE TABLE {quoted}(local_id INTEGER)")
        self.assertEqual(inspect_wechat_schema(self.path).status, "unsupported")
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)
        self.assertEqual(connection.execute("SELECT count(*) FROM Name2Id").fetchone(), (1,))

    def test_no_username_hash_mapping_rejected(self):
        table = make_message_db(self.path)
        self.execute(f'ALTER TABLE "{table}" RENAME TO "Msg_{"a" * 32}"')
        with self.assertRaisesRegex(SchemaError, "MD5"):
            self.parse()

    def test_sender_explicit_id_not_mistaken_for_rowid(self):
        """real_sender_id 指 Name2Id.rowid；查不到时留空并计数，不猜身份。"""
        make_message_db(self.path, sender=999)
        parsed = self.parse()
        self.assertEqual(len(parsed.messages), 1)
        self.assertEqual(parsed.messages[0].sender_id, "")
        self.assertIn("unmapped_sender_rows=1", parsed.notes)

    def test_rowid_shadow_and_without_rowid_rejected(self):
        make_message_db(self.path)
        self.execute("ALTER TABLE Name2Id ADD COLUMN rowid INTEGER")
        self.assertEqual(inspect_wechat_schema(self.path).status, "unsupported")
        other = self.path.with_name("without.db")
        table = message_table("synthetic-reader")
        connection = sqlite3.connect(other)
        connection.execute("CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY) WITHOUT ROWID")
        connection.execute(f'CREATE TABLE "{table}"(local_id INTEGER,local_type INTEGER,create_time INTEGER,real_sender_id INTEGER,message_content TEXT)')
        connection.close()
        self.assertEqual(inspect_wechat_schema(other).status, "unsupported")

    def test_name_mapping_alone_is_not_empty_domain_support(self):
        self.execute("CREATE TABLE Name2Id(user_name TEXT)")
        self.execute("INSERT INTO Name2Id VALUES(?)", ("synthetic-reader",))
        self.assertEqual(inspect_wechat_schema(self.path).status, "unknown")
        with self.assertRaises(SchemaError):
            self.parse()

    def test_msg_without_name_mapping_is_unsupported(self):
        table = message_table("synthetic-reader")
        self.execute(f'CREATE TABLE "{table}"(local_id INTEGER,local_type INTEGER,create_time INTEGER,real_sender_id INTEGER,message_content TEXT)')
        self.assertEqual(inspect_wechat_schema(self.path).status, "unsupported")

    def test_bad_utf8_and_unknown_encoding_explicit_failure(self):
        make_message_db(self.path, content=b"\xff\xfe")
        with self.assertRaisesRegex(SchemaError, "UTF8"):
            self.parse()
        table = message_table("synthetic-reader")
        self.execute(f'ALTER TABLE "{table}" ADD COLUMN WCDB_CT_message_content INTEGER')
        self.execute(f'UPDATE "{table}" SET WCDB_CT_message_content=9')
        with self.assertRaisesRegex(SchemaError, "编码标记"):
            self.parse()

    def test_utf8_blob_supported(self):
        make_message_db(self.path, content="合成UTF8".encode("utf-8"), encoding=0)
        self.assertEqual(self.parse().messages[0].content, "合成UTF8")

    def test_zstd_dependency_missing_is_not_empty(self):
        make_message_db(self.path, content=b"synthetic-zstd", encoding=4)
        with mock.patch("wxledger.wechat_schema.importlib.import_module", side_effect=ImportError("synthetic missing")):
            with self.assertRaisesRegex(SchemaError, "zstandard"):
                self.parse()

    def test_zstd_roundtrip_and_decompression_budget(self):
        zstd = self.zstd()
        content = zstd.ZstdCompressor().compress("人工压缩正文".encode("utf-8"))
        make_message_db(self.path, content=content, encoding=4)
        self.assertEqual(self.parse().messages[0].content, "人工压缩正文")
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_decompressed_bytes=8))

    def test_zstd_bad_stream_explicit_failure(self):
        self.zstd()
        make_message_db(self.path, content=b"not-a-zstd-stream", encoding=4)
        with self.assertRaisesRegex(SchemaError, "zstd正文解压失败"):
            self.parse()

    def test_compress_content_zstd_fills_empty_plain_text(self):
        """长正文只在 compress_content 里时按 zstd 解码补进正文，不再整条丢消息。"""
        zstd = self.zstd()
        make_message_db(self.path, content="", compress=zstd.ZstdCompressor().compress("长正文".encode("utf-8")))
        parsed = self.parse()
        self.assertEqual(len(parsed.messages), 1)
        self.assertEqual(parsed.messages[0].content, "长正文")
        self.assertIn("compressed_rows_decoded=1", parsed.notes)

    def test_compress_content_text_column_is_accepted(self):
        make_message_db(self.path, content="", compress="纯文本长正文", compress_type="TEXT")
        parsed = self.parse()
        self.assertEqual(parsed.messages[0].content, "纯文本长正文")
        self.assertIn("compressed_rows_decoded=1", parsed.notes)

    def test_compress_content_divergence_keeps_plain_and_counts(self):
        """两份正文都非空且不同：保留 message_content，只计数，不替用户改判。"""
        zstd = self.zstd()
        make_message_db(self.path, content="短版", compress=zstd.ZstdCompressor().compress("更长的版本".encode("utf-8")))
        parsed = self.parse()
        self.assertEqual(parsed.messages[0].content, "短版")
        self.assertIn("compressed_content_differs_from_plain=1", parsed.notes)
        self.assertNotIn("compressed_rows_decoded=1", parsed.notes)

    def test_compress_content_bad_zstd_is_explicit_failure(self):
        self.zstd()
        make_message_db(self.path, content="", compress=b"not-a-zstd-stream")
        with self.assertRaisesRegex(SchemaError, "zstd正文解压失败"):
            self.parse()

    def test_compress_content_unsupported_type_rejected(self):
        make_message_db(self.path, content="", compress=123, compress_type="INTEGER")
        with self.assertRaisesRegex(SchemaError, "压缩正文字段"):
            self.parse()

    def test_dtd_and_entity_rejected(self):
        make_message_db(self.path, content='<!DOCTYPE msg [<!ENTITY x SYSTEM "file:///synthetic-secret">]><msg><appmsg><title>&x;</title></appmsg></msg>', kind=49)
        with self.assertRaisesRegex(SchemaError, "DTD"):
            self.parse()

    def test_xml_budgets(self):
        table = make_message_db(self.path, content='<msg><appmsg><type>5</type><title>标题</title><url>opaque:url</url></appmsg></msg>', kind=49)
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_xml_bytes=16))
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_xml_depth=2))
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_xml_nodes=3))
        self.execute(f'UPDATE "{table}" SET message_content=?', ('<msg><appmsg>' + '<nested>' * 80 + '</nested>' * 80 + '</appmsg></msg>',))
        with self.assertRaises(BudgetError):
            self.parse()

    def test_malformed_xml_and_missing_article_metadata(self):
        """截断 XML / 缺 URL 的行不产出 Article，只计数；消息正文本身保留。"""
        table = make_message_db(self.path, content='<msg><appmsg>', kind=49)
        parsed = self.parse()
        self.assertEqual(parsed.articles, ())
        self.assertEqual(len(parsed.messages), 1)
        self.assertIn("type49_rows_without_article=1", parsed.notes)
        self.execute(f'UPDATE "{table}" SET message_content=?', ('<msg><appmsg><type>5</type><title>缺链接</title></appmsg></msg>',))
        parsed = self.parse()
        self.assertEqual(parsed.articles, ())
        self.assertIn("type49_rows_without_article=1", parsed.notes)

    def test_table_row_text_and_cell_budgets(self):
        make_message_db(self.path)
        with self.assertRaises(BudgetError):
            inspect_wechat_schema(self.path, limits=replace(DEFAULT_LIMITS, max_tables=1))
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_rows=1))
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_text_bytes=8))
        with self.assertRaises(BudgetError):
            self.parse(limits=replace(DEFAULT_LIMITS, max_cell_bytes=8))

    def test_duplicate_local_ids_rejected(self):
        table = make_message_db(self.path)
        self.execute(f'INSERT INTO "{table}" SELECT * FROM "{table}"')
        with self.assertRaisesRegex(SchemaError, "local_id重复"):
            self.parse()

    def test_read_only_and_missing_database_not_created(self):
        make_message_db(self.path)
        before = self.path.read_bytes()
        self.parse()
        inspect_wechat_schema(self.path)
        self.assertEqual(before, self.path.read_bytes())
        missing = self.path.with_name("missing.db")
        self.assertEqual(inspect_wechat_schema(missing).status, "unreadable")
        self.assertFalse(missing.exists())

    def test_limits_must_be_positive(self):
        with self.assertRaises(ValueError):
            WeChatParseLimits(max_rows=0)


if __name__ == "__main__":
    unittest.main()
