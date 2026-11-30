"""合成结构与公开微信候选结构的严格识别、分发和规范化索引。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import astuple, dataclass, fields
from pathlib import Path
from urllib.parse import quote
from typing import Any

from .errors import BudgetError, PermissionProblem, SchemaError
from .models import Article, Contact, Favorite, Message, Session

INDEX_FORMAT = "wxlocal.normalized-index.v3"
INDEX_TABLES = ("messages", "contacts", "sessions", "articles", "favorites")

# --- 派生元数据投影（meta.sqlite.enc） -------------------------------------
# 认证加密必须整文件进出，导致"查一篇文章"要先把 1.21GB（其中 972MB 是聊天正文）
# 全量解密进内存。这里把非消息表 + 消息的"时间/会话/发送者"窄投影单独发布成一个
# 小库，查询时只解小库。它**不含任何消息正文**，也不参与增量变更判定——每次刷新
# 都从全量索引重新派生，全量索引仍是唯一事实来源。
#
# v2 进一步瘦身：文章表移出到独立分片（article-shards），消息窄表去掉 stable_id
# 与两个索引——它们只服务 count(*)/count(DISTINCT)，占了 59MB 却没人需要。
# 投影因此从 178MB 降到约 27MB，查询峰值约 2×27MB。
META_FORMAT = "wxlocal.meta-projection.v2"
META_MIRRORED_TABLES = ("contacts", "sessions", "favorites")
META_TABLES = META_MIRRORED_TABLES + ("message_index",)
META_SCHEMA = (
    "CREATE TABLE contacts (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, contact_id TEXT NOT NULL, display_name TEXT NOT NULL, kind TEXT NOT NULL);"
    "CREATE INDEX contacts_order ON contacts(contact_id, stable_id);"
    "CREATE TABLE sessions (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, contact_id TEXT NOT NULL, last_timestamp INTEGER NOT NULL, unread_count INTEGER);"
    "CREATE INDEX sessions_order ON sessions(last_timestamp DESC, stable_id);"
    "CREATE TABLE favorites (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, local_id INTEGER NOT NULL, kind INTEGER NOT NULL, saved_at INTEGER NOT NULL, title TEXT NOT NULL, description TEXT, url TEXT, account_name TEXT, source_type TEXT, content TEXT NOT NULL);"
    "CREATE INDEX favorites_order ON favorites(saved_at, stable_id);"
    "CREATE INDEX favorites_kind ON favorites(kind, saved_at, stable_id);"
    "CREATE TABLE message_index (timestamp INTEGER NOT NULL, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL);"
    "PRAGMA user_version = 2;"
)
# 元数据投影里 message_index 的列（v2 去掉 stable_id：统计只要计数与去重集合）。
MESSAGE_INDEX_COLUMNS = ("timestamp", "conversation_id", "sender_id")

# --- 派生文章分片（articles-NNN.sqlite.enc） -------------------------------
# 文章行是 meta 里最大的一张表（79k 行 ≈ 65MB），而查公众号更新一次只需要一页。
# 按 stable_id 哈希切成固定片：列表按 (published_at, stable_id) 跨片归并，
# 单篇取正文按哈希只解 1 片。固定片数即可路由，不需要体积切块（行大小均匀）。
ARTICLE_FORMAT = "wxlocal.article-shards.v1"
ARTICLE_COLUMNS = ("stable_id", "account_id", "generation", "source", "title",
                   "account_name", "published_at", "url", "content")
ARTICLE_SCHEMA = (
    "CREATE TABLE articles (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, account_name TEXT NOT NULL, published_at INTEGER, url TEXT, content TEXT);"
    "CREATE INDEX articles_order ON articles(published_at, stable_id);"
    "PRAGMA user_version = 1;"
)


def article_shard_name(index: int) -> str:
    return f"articles-{index:03d}.sqlite.enc"


def article_shard(stable_id: str, count: int) -> int:
    """文章 → 分片号。构建与查询必须用同一算法，否则取正文会找不到行。"""
    return message_bucket(stable_id, count)

# --- 派生消息正文分片（messages-NNN.sqlite.enc） ---------------------------
# 整文件 AEAD 没有随机访问：一个密文文件必须整体解密，于是内存峰值 ≈ 2×单文件
# 体积（明文 + 内存库）。v1 按会话哈希切固定 K 片，实测最大一片 144MB，峰值仍
# 371MB；v2 加了一层桶内体积切块。v3 收敛成一个更简单的布局：
#   * 一次有序扫描（conversation_id, timestamp, stable_id）顺序灌片；
#   * 单片体积受 target_bytes 约束，超大会话自然跨多片；
#   * 每片记 [lo, hi] 会话边界，按会话查询命中 1 片（跨片会话命中连续几片）。
# 于是峰值 ≈ 2×target_bytes，与全库体积无关，且路由不需要哈希桶表。
# 分片仍是**派生投影**：每次刷新重建、不参与增量判定，全量索引是唯一事实来源；
# 缺片时查询回退全量索引。
MESSAGES_FORMAT = "wxlocal.messages-shards.v3"
MESSAGES_COLUMNS = ("stable_id", "account_id", "generation", "source",
                    "conversation_id", "sender_id", "timestamp", "content")
MESSAGES_SCHEMA = (
    "CREATE TABLE messages (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL, timestamp INTEGER NOT NULL, content TEXT NOT NULL);"
    "PRAGMA user_version = 1;"
)


def message_shard_name(index: int) -> str:
    return f"messages-{index:03d}.sqlite.enc"


def message_bucket(conversation_id: str, buckets: int) -> int:
    """会话 → 哈希桶号。构建与查询必须用同一算法，否则按会话查询会找不到行。"""
    if not isinstance(buckets, int) or isinstance(buckets, bool) or buckets < 1:
        raise ValueError("分桶数必须为正整数")
    digest = hashlib.sha256(conversation_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") % buckets


def _message_row_cost(row) -> int:
    """估算一行的落盘字节，用于切块边界。

    只要求「同一输入切分稳定、与真实体积同量级」；分片边界不参与任何认证或
    正确性判定，所以按字符数估算即可，避免为 1GB 正文逐行 encode。
    """
    return len(row[0]) + len(row[3]) + len(row[4]) + len(row[5]) + len(row[7]) + 96
FIXTURE_SCHEMA_ID = "wxlocal.synthetic-fixture.v1"
TABLES: dict[str, tuple[tuple[str, str, bool], ...]] = {
    "wxlocal_messages": (
        ("id", "TEXT", True),
        ("conversation_id", "TEXT", True),
        ("sender_id", "TEXT", True),
        ("timestamp", "INTEGER", True),
        ("content", "TEXT", True),
    ),
    "wxlocal_contacts": (
        ("id", "TEXT", True),
        ("display_name", "TEXT", True),
        ("kind", "TEXT", True),
    ),
    "wxlocal_sessions": (
        ("id", "TEXT", True),
        ("contact_id", "TEXT", True),
        ("last_timestamp", "INTEGER", True),
        ("unread_count", "INTEGER", True),
    ),
    "wxlocal_articles": (
        ("id", "TEXT", True),
        ("title", "TEXT", True),
        ("account_name", "TEXT", True),
        ("published_at", "INTEGER", False),
        ("url", "TEXT", False),
        ("content", "TEXT", False),
    ),
}
EXPECTED_TABLE_NAMES = {"wxlocal_schema", *TABLES}


@dataclass(frozen=True)
class SchemaInspection:
    status: str
    schema_id: str | None
    fingerprint: str
    tables: tuple[str, ...]
    reason: str | None = None


@dataclass(frozen=True)
class ParsedDatabase:
    source_path: str
    fingerprint: str
    messages: tuple[Message, ...]
    contacts: tuple[Contact, ...]
    sessions: tuple[Session, ...]
    articles: tuple[Article, ...]
    # 适配器如实上报的"看得到但没读"的计数（例如压缩正文行数），不参与索引，
    # 只用于 manifest/coverage，避免静默丢弃。
    notes: tuple[str, ...] = ()
    # 收藏单独成表：只在 favorite.db 里出现，其他库恒为空。
    favorites: tuple[Favorite, ...] = ()


def _connection(path: Path) -> sqlite3.Connection:
    if hasattr(path, "execute"):
        from .security import BorrowedConnection
        return BorrowedConnection(path)
    uri = "file:" + quote(str(path.resolve()), safe="/") + "?mode=ro"
    return sqlite3.connect(uri, uri=True)


# 微信 4.x 每个会话一张 Msg_<md5> 表，单库实测 317~390 张表，128 张的旧上限不够用。
MAX_SCHEMA_TABLES = 2048
MAX_SCHEMA_COLUMNS = 128


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _schema_shape(connection: sqlite3.Connection) -> tuple[tuple[str, tuple[tuple[Any, ...], ...]], ...]:
    names = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchmany(MAX_SCHEMA_TABLES + 1)
    if len(names) > MAX_SCHEMA_TABLES:
        raise BudgetError("超过结构检查表数预算")
    shape = []
    for (name,) in names:
        columns = connection.execute(f"PRAGMA table_info({_identifier(name)})").fetchmany(MAX_SCHEMA_COLUMNS + 1)
        if len(columns) > MAX_SCHEMA_COLUMNS:
            raise BudgetError("超过结构检查列数预算")
        shape.append((name, tuple((row[1], str(row[2]).upper(), int(row[3]), int(row[5])) for row in columns)))
    return tuple(shape)


def _fingerprint(shape: tuple[tuple[str, tuple[tuple[Any, ...], ...]], ...]) -> str:
    payload = json.dumps(shape, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _known_shape(shape: tuple[tuple[str, tuple[tuple[Any, ...], ...]], ...]) -> bool:
    if {name for name, _ in shape} != EXPECTED_TABLE_NAMES:
        return False
    by_name = dict(shape)
    marker = by_name["wxlocal_schema"]
    if tuple(row[:2] for row in marker) != (("schema_id", "TEXT"),):
        return False
    for table_name, expected in TABLES.items():
        actual = by_name[table_name]
        normalized = tuple((name, type_name, bool(notnull)) for name, type_name, notnull, _ in actual)
        if normalized != expected:
            return False
        if not actual or actual[0][3] != 1 or any(row[3] for row in actual[1:]):
            return False
    return True


def inspect_schema(path: Path) -> SchemaInspection:
    try:
        connection = _connection(path)
        try:
            shape = _schema_shape(connection)
            fingerprint = _fingerprint(shape)
            names = tuple(name for name, _ in shape)
            schema_id = None
            if "wxlocal_schema" in names:
                columns = {row[1] for row in connection.execute('PRAGMA table_info("wxlocal_schema")')}
                if "schema_id" in columns:
                    row = connection.execute("SELECT schema_id FROM wxlocal_schema LIMIT 1").fetchone()
                    schema_id = str(row[0]) if row else None
            if _known_shape(shape) and schema_id == FIXTURE_SCHEMA_ID:
                return SchemaInspection("recognized_fixture", schema_id, fingerprint, names)
        finally:
            connection.close()
    except sqlite3.Error:
        return SchemaInspection("unreadable", None, "", (), "database could not be inspected")
    from .wechat3_schema import inspect_wechat3_schema
    from .wechat_schema import inspect_wechat_schema

    inspection = inspect_wechat_schema(path)
    if inspection.status in {"unknown", "unsupported", "unreadable"}:
        if inspection.status == "unknown":
            # 收藏库自成一类结构（fav_db_item），既不是 4.x 消息库也不是 3.x Msg 库，
            # 所以在两种消息结构都没认出来时先做一次严格识别。收藏库形状不对
            # （缺审计字段/标签表变形）必须如实报 unsupported，不能被后面的 unknown 覆盖。
            from .wechat_favorite import (RECOGNIZED_FAVORITE_STATUS, inspect_favorite_schema)
            favorite = inspect_favorite_schema(path)
            if favorite.status in {RECOGNIZED_FAVORITE_STATUS, "unsupported"}:
                return favorite
        # 4.x 候选是严格白名单；不匹配时再按 3.x 公开结构检查一次，仍不匹配就保留 4.x 的结论。
        fallback = inspect_wechat3_schema(path)
        if fallback.status != "unknown":
            return fallback
    return inspection


def _stable_id(source: str, table: str, local_id: str) -> str:
    digest = hashlib.sha256(f"{source}\0{table}\0{local_id}".encode("utf-8")).hexdigest()
    return f"{table}:{digest}"


def parse_database(
    path: Path,
    account_id: str,
    generation: str,
    source_path: str,
    *,
    max_records: int = 50_000,
    max_text_bytes: int = 32 * 1024 * 1024,
) -> ParsedDatabase:
    if (type(max_records) is not int or not 1 <= max_records <= 1_000_000
            or type(max_text_bytes) is not int or not 1 <= max_text_bytes <= 2 * 1024**3):
        raise BudgetError("解析预算无效")
    inspection = inspect_schema(path)
    if inspection.status == "recognized_wechat3_candidate":
        from dataclasses import replace

        from .wechat3_schema import parse_wechat3_database
        from .wechat_schema import DEFAULT_LIMITS

        return parse_wechat3_database(path, account_id, generation, source_path,
                                      limits=replace(DEFAULT_LIMITS, max_rows=max_records,
                                                     max_text_bytes=max_text_bytes))
    if inspection.status == "recognized_wechat_candidate":
        from .wechat_schema import parse_wechat_database, DEFAULT_LIMITS
        from dataclasses import replace

        return parse_wechat_database(path, account_id, generation, source_path,
                                     limits=replace(DEFAULT_LIMITS, max_rows=max_records,
                                                    max_text_bytes=max_text_bytes))
    if inspection.status == "recognized_favorite_candidate":
        from dataclasses import replace

        from .wechat_favorite import DEFAULT_LIMITS as FAVORITE_LIMITS
        from .wechat_favorite import parse_favorite_database

        return parse_favorite_database(path, account_id, generation, source_path,
                                       limits=replace(FAVORITE_LIMITS, max_rows=max_records,
                                                      max_text_bytes=max_text_bytes))
    if inspection.status != "recognized_fixture":
        raise SchemaError(
            f"未知或不可读 schema，已拒绝按文件名猜测字段含义: {source_path} "
            f"(fingerprint={inspection.fingerprint or 'unavailable'})"
        )
    connection = _connection(path)
    try:
        table_counts = {
            table: int(connection.execute(f"SELECT count(*) FROM {_identifier(table)}").fetchone()[0])
            for table in TABLES
        }
        if sum(table_counts.values()) > max_records:
            raise BudgetError(f"{source_path} 超过每库记录预算")
        text_bytes = 0
        for table, columns in TABLES.items():
            expression = "+".join(
                f"length(CAST(coalesce({_identifier(name)},'') AS BLOB))"
                for name, kind, _ in columns if kind == "TEXT"
            )
            text_bytes += int(connection.execute(
                f"SELECT coalesce(sum({expression}),0) FROM {_identifier(table)}"
            ).fetchone()[0])
            if text_bytes > max_text_bytes:
                raise BudgetError(f"{source_path} 超过每库文本预算")
        messages = tuple(
            Message(
                _stable_id(source_path, "wxlocal_messages", row[0]),
                account_id,
                generation,
                f"{source_path}:wxlocal_messages",
                row[1],
                row[2],
                int(row[3]),
                row[4],
            )
            for row in connection.execute(
                "SELECT id, conversation_id, sender_id, timestamp, content "
                "FROM wxlocal_messages ORDER BY timestamp, id"
            )
        )
        contacts = tuple(
            Contact(
                _stable_id(source_path, "wxlocal_contacts", row[0]),
                account_id,
                generation,
                f"{source_path}:wxlocal_contacts",
                row[0],
                row[1],
                row[2],
            )
            for row in connection.execute(
                "SELECT id, display_name, kind FROM wxlocal_contacts ORDER BY id"
            )
        )
        sessions = tuple(
            Session(
                _stable_id(source_path, "wxlocal_sessions", row[0]),
                account_id,
                generation,
                f"{source_path}:wxlocal_sessions",
                row[1],
                int(row[2]),
                int(row[3]),
            )
            for row in connection.execute(
                "SELECT id, contact_id, last_timestamp, unread_count "
                "FROM wxlocal_sessions ORDER BY last_timestamp, id"
            )
        )
        articles = tuple(
            Article(
                _stable_id(source_path, "wxlocal_articles", row[0]),
                account_id,
                generation,
                f"{source_path}:wxlocal_articles",
                row[1],
                row[2],
                int(row[3]) if row[3] is not None else None,
                row[4],
                row[5],
            )
            for row in connection.execute(
                "SELECT id, title, account_name, published_at, url, content "
                "FROM wxlocal_articles ORDER BY published_at, id"
            )
        )
        return ParsedDatabase(source_path, inspection.fingerprint, messages, contacts, sessions, articles)
    except (BudgetError, SchemaError):
        raise
    except sqlite3.Error as exc:
        raise SchemaError(f"fixture schema 数据读取失败: {source_path}") from exc
    finally:
        connection.close()


def create_index(path: Path, parsed: list[ParsedDatabase], account_id: str, generation: str,
                 *, base_index: Path | None = None) -> dict[str, int]:
    from .errors import PermissionProblem
    if base_index is not None or not hasattr(path, "execute"):
        raise PermissionProblem("索引仅允许在显式内存连接中创建，禁止明文路径")
    _require_working_index(path)
    borrowed = True
    connection = path
    try:
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA secure_delete=ON")
        connection.executescript(
            "CREATE TABLE messages (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL, timestamp INTEGER NOT NULL, content TEXT NOT NULL);"
            "CREATE INDEX messages_order ON messages(timestamp, stable_id);"
            "CREATE INDEX messages_conversation ON messages(conversation_id, timestamp, stable_id);"
            "CREATE TABLE contacts (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, contact_id TEXT NOT NULL, display_name TEXT NOT NULL, kind TEXT NOT NULL);"
            "CREATE INDEX contacts_order ON contacts(contact_id, stable_id);"
            "CREATE TABLE sessions (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, contact_id TEXT NOT NULL, last_timestamp INTEGER NOT NULL, unread_count INTEGER);"
            "CREATE INDEX sessions_order ON sessions(last_timestamp DESC, stable_id);"
            "CREATE TABLE articles (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, account_name TEXT NOT NULL, published_at INTEGER, url TEXT, content TEXT);"
            "CREATE INDEX articles_order ON articles(published_at, stable_id);"
            "CREATE TABLE favorites (stable_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation TEXT NOT NULL, source TEXT NOT NULL, local_id INTEGER NOT NULL, kind INTEGER NOT NULL, saved_at INTEGER NOT NULL, title TEXT NOT NULL, description TEXT, url TEXT, account_name TEXT, source_type TEXT, content TEXT NOT NULL);"
            "CREATE INDEX favorites_order ON favorites(saved_at, stable_id);"
            "CREATE INDEX favorites_kind ON favorites(kind, saved_at, stable_id);"
            "CREATE TABLE record_owners (database_path TEXT NOT NULL, record_table TEXT NOT NULL, stable_id TEXT NOT NULL, PRIMARY KEY(record_table, stable_id));"
            "CREATE INDEX record_owners_database ON record_owners(database_path, record_table, stable_id);"
            "PRAGMA user_version = 3;"
        )
        totals = {"messages": 0, "contacts": 0, "sessions": 0, "articles": 0, "favorites": 0}
        for database in parsed:
            for table in INDEX_TABLES:
                connection.executemany(
                    "INSERT INTO record_owners VALUES (?,?,?)",
                    [(database.source_path, table, item.stable_id) for item in getattr(database, table)],
                )
            connection.executemany(
                "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?)",
                [(item.stable_id, item.account_id, item.generation, item.source, item.conversation_id, item.sender_id, item.timestamp, item.content) for item in database.messages],
            )
            connection.executemany(
                "INSERT INTO contacts VALUES (?,?,?,?,?,?,?)",
                [(item.stable_id, item.account_id, item.generation, item.source, item.contact_id, item.display_name, item.kind) for item in database.contacts],
            )
            connection.executemany(
                "INSERT INTO sessions VALUES (?,?,?,?,?,?,?)",
                [(item.stable_id, item.account_id, item.generation, item.source, item.contact_id, item.last_timestamp, item.unread_count) for item in database.sessions],
            )
            connection.executemany(
                "INSERT INTO articles VALUES (?,?,?,?,?,?,?,?,?)",
                [(item.stable_id, item.account_id, item.generation, item.source, item.title, item.account_name, item.published_at, item.url, item.content) for item in database.articles],
            )
            connection.executemany(
                "INSERT INTO favorites VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(item.stable_id, item.account_id, item.generation, item.source, item.local_id, item.kind, item.saved_at, item.title, item.description, item.url, item.account_name, item.source_type, item.content) for item in database.favorites],
            )
            totals["messages"] += len(database.messages)
            totals["contacts"] += len(database.contacts)
            totals["sessions"] += len(database.sessions)
            totals["articles"] += len(database.articles)
            totals["favorites"] += len(database.favorites)
        connection.commit()
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity != ("ok",):
            raise SchemaError("规范化索引未通过 integrity_check")
        return totals
    finally:
        if not borrowed:
            connection.close()


def _require_working_index(index: sqlite3.Connection) -> None:
    """工作索引必须来自内存或私有 tmpfs，绝不接受磁盘上的明文库。

    refresh 会把工作库放到 /dev/shm（内存文件系统）以压低峰值；除此之外任何
    落物理磁盘的明文索引都不允许作为派生来源，避免绕过加密存储边界。
    """
    for row in index.execute("PRAGMA database_list"):
        location = row[2]
        if location and not location.startswith("/dev/shm/"):
            raise PermissionProblem("源索引必须位于内存或私有 tmpfs")


def build_meta_index(index: sqlite3.Connection) -> sqlite3.Connection:
    """从全量索引派生元数据投影库；不含任何消息正文。

    只做拷贝，不做判定：记录是否变化由全量索引负责，投影永远跟随它重建。
    """
    _require_working_index(index)
    meta = sqlite3.connect(":memory:")
    try:
        meta.execute("PRAGMA temp_store=MEMORY")
        meta.execute("PRAGMA secure_delete=ON")
        meta.executescript(META_SCHEMA)
        for table in META_MIRRORED_TABLES:
            columns = [row[1] for row in index.execute(f"PRAGMA table_info({table})")]
            if not columns:
                raise SchemaError(f"全量索引缺少表 {table}")
            insert = f"INSERT INTO {table} VALUES ({','.join('?' for _ in columns)})"
            cursor = index.execute(f"SELECT {','.join(columns)} FROM {table}")
            while True:
                batch = cursor.fetchmany(4096)
                if not batch:
                    break
                meta.executemany(insert, batch)
        cursor = index.execute("SELECT timestamp,conversation_id,sender_id FROM messages")
        while True:
            batch = cursor.fetchmany(8192)
            if not batch:
                break
            meta.executemany("INSERT INTO message_index VALUES (?,?,?)", batch)
        meta.commit()
        return meta
    except BaseException:
        meta.close()
        raise


def validate_messages_shard(connection: sqlite3.Connection) -> int:
    """分片必须是完整的 messages 表，且不得夹带其它表。"""
    if connection.execute("PRAGMA user_version").fetchone() != (1,):
        raise SchemaError("消息分片版本无效")
    names = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    if names != {"messages"}:
        raise SchemaError("消息分片表集合无效")
    if tuple(row[1] for row in connection.execute("PRAGMA table_info(messages)")) != MESSAGES_COLUMNS:
        raise SchemaError("消息分片列结构无效")
    if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise SchemaError("消息分片未通过 integrity_check")
    return int(connection.execute("SELECT count(*) FROM messages").fetchone()[0])


def _new_messages_shard() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA temp_store=MEMORY")
    connection.execute("PRAGMA secure_delete=ON")
    connection.executescript(MESSAGES_SCHEMA)
    return connection


def build_message_shards(index: sqlite3.Connection, target_bytes: int,
                         emit) -> dict[str, list]:
    """按会话顺序 + 目标体积切分消息正文；``emit(分片号, 内存连接)`` 负责落盘。

    一次有序扫描（conversation_id, timestamp, stable_id）顺序灌片，凑满
    ``target_bytes`` 就封片：

    * 任一时刻只有一个分片在内存里增长，构建峰值只与单片相关；
    * 分片是**按会话 id 连续**的区间，于是路由只需每片的 ``[lo, hi]`` 边界
      （``ranges``），按会话查询通常命中 1 片，不必扫全部分片；
    * 单个超大会话跨多片时，这些片共享同一个 id，``ranges`` 里连续出现，
      查询侧线性扫边界即可收齐。

    返回 ``{"records": [...], "ranges": [[lo, hi], ...]}``，顺序与分片号一致。
    """
    if not isinstance(target_bytes, int) or isinstance(target_bytes, bool) or target_bytes < 1:
        raise ValueError("分片目标体积必须为正整数")
    _require_working_index(index)
    columns = ",".join(MESSAGES_COLUMNS)
    insert = f"INSERT INTO messages VALUES ({','.join('?' for _ in MESSAGES_COLUMNS)})"
    records: list[int] = []
    ranges: list[list[str]] = []
    position = 0
    connection: sqlite3.Connection | None = None
    pending: list[tuple] = []
    cost = 0
    lo = hi = None

    def flush() -> None:
        """封片：写入挂起行 → 校验 → 交给 emit 加密落盘 → 释放内存库。"""
        nonlocal connection, pending, cost, position, lo, hi
        if connection is None:
            return
        if pending:
            connection.executemany(insert, pending)
            pending = []
        connection.commit()
        records.append(validate_messages_shard(connection))
        emit(position, connection)
        position += 1
        ranges.append([lo, hi])
        connection.close()
        connection = None
        cost = 0
        lo = hi = None

    try:
        cursor = index.execute(
            f"SELECT {columns} FROM messages ORDER BY conversation_id, timestamp, stable_id")
        while True:
            batch = cursor.fetchmany(1024)
            if not batch:
                break
            for row in batch:
                if connection is None:
                    connection = _new_messages_shard()
                    lo = hi = row[4]
                hi = row[4]
                pending.append(row)
                cost += _message_row_cost(row)
                if len(pending) >= 512:
                    connection.executemany(insert, pending)
                    pending = []
                if cost >= target_bytes:
                    flush()
        flush()
    finally:
        if connection is not None:
            connection.close()
    total = int(index.execute("SELECT count(*) FROM messages").fetchone()[0])
    if sum(records) != total:
        raise SchemaError("消息分片记录总数与全量索引不一致")
    return {"records": records, "ranges": ranges}


def validate_meta_index(meta: sqlite3.Connection, totals: dict[str, int]) -> dict[str, int]:
    """投影必须与全量索引计数逐一相等，且不得携带正文列。"""
    try:
        if meta.execute("PRAGMA user_version").fetchone() != (2,):
            raise SchemaError("元数据投影版本无效")
        names = {row[0] for row in meta.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if names != set(META_TABLES):
            raise SchemaError("元数据投影表集合无效")
        if tuple(row[1] for row in meta.execute("PRAGMA table_info(message_index)")) != MESSAGE_INDEX_COLUMNS:
            raise SchemaError("元数据投影的消息窄表结构无效（不得含正文列或行标识）")
        counts = {table: int(meta.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
                  for table in META_TABLES}
        expected = {table: totals[table] for table in META_MIRRORED_TABLES}
        expected["message_index"] = totals["messages"]
        if counts != expected:
            raise SchemaError("元数据投影记录数与全量索引不一致")
        if meta.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise SchemaError("元数据投影未通过 integrity_check")
        return counts
    except sqlite3.Error as exc:
        raise SchemaError("元数据投影校验失败") from exc


def validate_article_shard(connection: sqlite3.Connection) -> int:
    """文章分片必须是完整的 articles 表，且不得夹带其它表。"""
    if connection.execute("PRAGMA user_version").fetchone() != (1,):
        raise SchemaError("文章分片版本无效")
    names = {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    if names != {"articles"}:
        raise SchemaError("文章分片表集合无效")
    if tuple(row[1] for row in connection.execute("PRAGMA table_info(articles)")) != ARTICLE_COLUMNS:
        raise SchemaError("文章分片列结构无效")
    if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise SchemaError("文章分片未通过 integrity_check")
    return int(connection.execute("SELECT count(*) FROM articles").fetchone()[0])


def build_article_shards(index: sqlite3.Connection, count: int, emit) -> list[int]:
    """按 stable_id 哈希把文章切成 ``count`` 片；``emit(分片号, 内存连接)`` 负责落盘。

    逐片构建：任一时刻只有一片驻留内存，构建峰值与单片相关，而不是把全部文章
    同时摊成 K 份。
    """
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise ValueError("文章分片数必须为正整数")
    _require_working_index(index)
    columns = ",".join(ARTICLE_COLUMNS)
    insert = f"INSERT INTO articles VALUES ({','.join('?' for _ in ARTICLE_COLUMNS)})"
    counts: list[int] = []
    for shard in range(count):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA temp_store=MEMORY")
            connection.execute("PRAGMA secure_delete=ON")
            connection.executescript(ARTICLE_SCHEMA)
            cursor = index.execute(f"SELECT {columns} FROM articles")
            while True:
                batch = cursor.fetchmany(4096)
                if not batch:
                    break
                rows = [row for row in batch if article_shard(row[0], count) == shard]
                if rows:
                    connection.executemany(insert, rows)
            connection.commit()
            counts.append(validate_article_shard(connection))
            emit(shard, connection)
        finally:
            connection.close()
    total = int(index.execute("SELECT count(*) FROM articles").fetchone()[0])
    if sum(counts) != total:
        raise SchemaError("文章分片记录总数与全量索引不一致")
    return counts


def merge_database(connection: sqlite3.Connection, source_path: str,
                   database: ParsedDatabase | None) -> dict[str, dict[str, int]]:
    """在调用方的新代事务内只修改确实变化的记录，归属不使用路径前缀匹配。"""
    connection.execute("PRAGMA secure_delete=ON")
    operations = {}
    for table in INDEX_TABLES:
        old = {
            row[0]: tuple(row)
            for row in connection.execute(
                f"SELECT r.* FROM {table} r JOIN record_owners o "
                "ON o.record_table=? AND o.stable_id=r.stable_id WHERE o.database_path=?",
                (table, source_path),
            )
        }
        new = {item.stable_id: astuple(item) for item in getattr(database, table)} if database else {}
        counts = {"inserted": 0, "updated": 0, "deleted": 0, "unchanged": 0}
        columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
        for stable_id in old.keys() - new.keys():
            connection.execute(f"DELETE FROM {table} WHERE stable_id=?", (stable_id,))
            connection.execute("DELETE FROM record_owners WHERE record_table=? AND stable_id=?", (table, stable_id))
            counts["deleted"] += 1
        for stable_id, values in new.items():
            previous = old.get(stable_id)
            if previous is None:
                connection.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in values)})", values)
                connection.execute("INSERT INTO record_owners VALUES (?,?,?)", (source_path, table, stable_id))
                counts["inserted"] += 1
            elif previous[:2] + previous[3:] != values[:2] + values[3:]:
                assignments = ','.join(f'{column}=?' for column in columns[1:])
                connection.execute(f"UPDATE {table} SET {assignments} WHERE stable_id=?", values[1:] + (stable_id,))
                counts["updated"] += 1
            else:
                counts["unchanged"] += 1
        operations[table] = counts
    return operations


def validate_index(connection: sqlite3.Connection, account_id: str, database_paths) -> None:
    """拒绝损坏的格式、跨账号记录及不完整/错配归属；不信任manifest计数。"""
    allowed = set(database_paths)
    try:
        if connection.execute("PRAGMA user_version").fetchone() != (3,):
            raise SchemaError("规范化索引版本无效")
        objects = connection.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        expected_tables = set(INDEX_TABLES) | {"record_owners"}
        if {name for kind, name in objects if kind == "table"} != expected_tables:
            raise SchemaError("规范化索引表集合无效")
        if any(kind not in {"table", "index"} for kind, _ in objects):
            raise SchemaError("规范化索引包含非预期对象")
        models = {"messages": Message, "contacts": Contact, "sessions": Session,
                  "articles": Article, "favorites": Favorite}
        for table, model in models.items():
            columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")]
            if columns != [field.name for field in fields(model)]:
                raise SchemaError("规范化索引字段无效")
            if connection.execute(f"SELECT 1 FROM {table} WHERE account_id != ? OR account_id IS NULL LIMIT 1", (account_id,)).fetchone():
                raise SchemaError("规范化索引账号不匹配")
            if connection.execute(
                f"SELECT 1 FROM {table} r LEFT JOIN record_owners o ON o.record_table=? AND o.stable_id=r.stable_id "
                "GROUP BY r.stable_id HAVING count(o.stable_id) != 1 LIMIT 1", (table,)
            ).fetchone():
                raise SchemaError("规范化索引记录归属不完整")
            if connection.execute(
                f"SELECT 1 FROM record_owners o LEFT JOIN {table} r ON r.stable_id=o.stable_id "
                "WHERE o.record_table=? AND (r.stable_id IS NULL OR "
                "substr(r.source,1,length(o.database_path)+1) != o.database_path || ':' OR "
                "length(substr(r.source,length(o.database_path)+2))=0 OR "
                "instr(substr(r.source,length(o.database_path)+2),':')>0) LIMIT 1", (table,)
            ).fetchone():
                raise SchemaError("规范化索引记录归属错配")
        if [row[1] for row in connection.execute("PRAGMA table_info(record_owners)")] != ["database_path", "record_table", "stable_id"]:
            raise SchemaError("规范化索引归属字段无效")
        for path, table in connection.execute("SELECT DISTINCT database_path,record_table FROM record_owners"):
            if path not in allowed or table not in INDEX_TABLES:
                raise SchemaError("规范化索引包含未知数据库归属")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise SchemaError("规范化索引完整性校验失败")
    except sqlite3.Error as exc:
        raise SchemaError("规范化索引无法安全复用") from exc


def index_database_usage(connection: sqlite3.Connection, source_path: str) -> tuple[dict[str, int], int]:
    counts = {}
    text_bytes = 0
    for table in INDEX_TABLES:
        columns = [row[1] for row in connection.execute(f"PRAGMA table_info({table})")
                   if str(row[2]).upper() == "TEXT"]
        expression = "+".join(f"length(CAST(coalesce(r.{_identifier(field)},'') AS BLOB))"
                              for field in columns)
        expression += "+" + "+".join(
            f"length(CAST(o.{field} AS BLOB))" for field in ("database_path", "record_table", "stable_id")
        )
        count, size = connection.execute(
            f"SELECT count(*), coalesce(sum({expression}),0) FROM {table} r JOIN record_owners o "
            "ON o.record_table=? AND o.stable_id=r.stable_id WHERE o.database_path=?",
            (table, source_path),
        ).fetchone()
        counts[table] = count
        text_bytes += size
    return counts, text_bytes
