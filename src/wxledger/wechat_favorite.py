"""微信收藏库（favorite.db/fav_db_item）结构适配器。

只做一件事：把用户自己收藏过的条目读出标题、摘要、链接、来源类型和原始 XML。
不做的事，且必须如实写在 notes/reason 里：

* 不写回微信：收藏标签（fav_tag_db_item）只读不写，本适配器不产生任何标签；
* 不猜测未审计字段：只有 fav_db_item 的 local_id/type/update_time/content/fromusr
  参与解析，其他列（server_id、flag、ext_buf…）原样留在 content 之外的源库里，
  不进索引也不推测含义；
* 不编造公众号名：微信把公众号文章的来源记成"自己"，本地没有 __biz→昵称的可靠映射，
  因此 account_name 只保留能确认的 gh_/wxid_ 值，其余留空；
* 不联网：URL 只作为字符串保存，从不访问。

结构证据（真实账户 1109 条实测）：
fav_db_item(local_id, server_id, type, update_seq, flag, update_time, version, content,
source_id, sync_status, upload_status, fromusr, fromusr_id, realchatname,
realchatname_id, ext_buf)；content 是 <favitem type="N"> XML，标题在
datalist/dataitem/datatitle，链接在 link 或 weburlitem/stream_weburl，且实体
（&amp; 等）未还原，比较前必须 html.unescape。
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from .errors import BudgetError, SchemaError
from .models import Favorite
from .parse import ParsedDatabase, SchemaInspection

FAVORITE_SCHEMA_ID = "wxlocal.wechat4-favorite-candidate.v1"
RECOGNIZED_FAVORITE_STATUS = "recognized_favorite_candidate"

_REQUIRED = {"fav_db_item": {"local_id", "type", "update_time", "content", "fromusr"}}
# 标签表存在时必须仍是已审计的形状；形状变了宁可判 unsupported，也不按名字猜列。
_TAG_TABLES = {
    "fav_tag_db_item": {"local_id", "server_id", "name", "seq"},
    "fav_bind_tag_db_item": {"tag_local_id", "tag_server_id", "fav_local_id", "fav_server_id"},
}
_UNSAFE_XML = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_LINK_FALLBACK = re.compile(r"https?://[^\s<>\"]+")
# 标题在 XML 里的候选路径，按真实数据的命中率排序（datatitle 1032/1109）。
_TITLE_PATHS = (
    "datalist/dataitem/datatitle",
    "weburlitem/pagetitle",
    "pagetitle",
    "datalist/dataitem/datadesc",
    "weburlitem/pagedesc",
    "pagedesc",
    "desc",
    "title",
)
_URL_PATHS = ("link", "weburlitem/stream_weburl", "stream_weburl", "url")
_REASON = (
    "partial：收藏结构按真实账户核验（1109 条）；不写回微信、不生成标签、不解析未审计列；"
    "公众号名仅保留可确认的 gh_/wxid_ 值；链接只存字符串不访问"
)


@dataclass(frozen=True)
class FavoriteLimits:
    max_tables: int = 2048
    max_columns: int = 128
    max_rows: int = 200_000
    max_text_bytes: int = 64 * 1024 * 1024
    max_cell_bytes: int = 2 * 1024 * 1024
    max_xml_bytes: int = 512 * 1024
    max_xml_depth: int = 32
    max_xml_nodes: int = 4096

    def __post_init__(self) -> None:
        if any(value <= 0 for value in self.__dict__.values()):
            raise ValueError("收藏适配器预算必须为正整数")


DEFAULT_LIMITS = FavoriteLimits()


def _identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _open(path: Path) -> sqlite3.Connection:
    if hasattr(path, "execute"):
        from .security import BorrowedConnection
        return BorrowedConnection(path)
    connection = sqlite3.connect("file:" + quote(str(Path(path).resolve()), safe="/") + "?mode=ro", uri=True)
    connection.execute("PRAGMA query_only=ON")
    connection.execute("BEGIN")
    return connection


def _shape(connection: sqlite3.Connection, limits: FavoriteLimits):
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchmany(limits.max_tables + 1)
    if len(rows) > limits.max_tables:
        raise BudgetError("超过收藏结构表数预算")
    shape, columns = [], {}
    for (name,) in rows:
        info = connection.execute(f"PRAGMA table_info({_identifier(name)})").fetchmany(limits.max_columns + 1)
        if len(info) > limits.max_columns:
            raise BudgetError("超过收藏结构列数预算")
        shape.append((name, tuple((row[1], row[2], row[3], row[5]) for row in info)))
        columns[name] = {row[1] for row in info}
    return shape, columns


def _inspect(connection: sqlite3.Connection, limits: FavoriteLimits) -> SchemaInspection:
    shape, columns = _shape(connection, limits)
    fingerprint = hashlib.sha256(json.dumps(shape, ensure_ascii=True).encode("ascii")).hexdigest()
    names = tuple(name for name, _ in shape)
    if "fav_db_item" not in columns:
        return SchemaInspection("unknown", None, fingerprint, names, "没有收藏条目表")
    missing = _REQUIRED["fav_db_item"] - columns["fav_db_item"]
    if missing:
        return SchemaInspection("unsupported", None, fingerprint, names,
                                "fav_db_item 缺少审计字段: " + ",".join(sorted(missing)))
    for table, required in _TAG_TABLES.items():
        if table in columns and not required <= columns[table]:
            return SchemaInspection("unsupported", None, fingerprint, names,
                                    f"{table} 形状与审计结构不一致（禁止按列名猜）")
    unaudited = [name for name in names if name != "fav_db_item" and name not in _TAG_TABLES]
    reason = _REASON
    if unaudited:
        reason = f"{reason}；另有 {len(unaudited)} 张未审计表只登记不解析"
    return SchemaInspection(RECOGNIZED_FAVORITE_STATUS, FAVORITE_SCHEMA_ID, fingerprint, names, reason)


def inspect_favorite_schema(path: Path, *, limits: FavoriteLimits = DEFAULT_LIMITS) -> SchemaInspection:
    connection = None
    try:
        connection = _open(path)
        return _inspect(connection, limits)
    except sqlite3.Error:
        return SchemaInspection("unreadable", None, "", (), "收藏数据库不可读")
    finally:
        if connection is not None:
            connection.close()


def _stable(source: str, table: str, local_id: str) -> str:
    digest = hashlib.sha256(f"{source}\0{table}\0{local_id}".encode("utf-8")).hexdigest()
    return f"{table}:{digest}"


class _Budget:
    def __init__(self, limits: FavoriteLimits) -> None:
        self.limits = limits
        self.text_bytes = 0
        self.records = 0

    def text(self, value: str) -> str:
        size = len(value.encode("utf-8"))
        self.text_bytes += size
        if size > self.limits.max_cell_bytes or self.text_bytes > self.limits.max_text_bytes:
            raise BudgetError("超过收藏文本预算")
        return value

    def record(self) -> None:
        self.records += 1
        if self.records > self.limits.max_rows:
            raise BudgetError("超过收藏输出记录预算")


class _MalformedXml(SchemaError):
    """单条收藏的 XML 畸形：只跳过这一条并计数，不判整库损坏。"""


def _preflight(connection: sqlite3.Connection, limits: FavoriteLimits) -> None:
    count = connection.execute(
        "SELECT count(*) FROM (SELECT 1 FROM \"fav_db_item\" LIMIT ?)", (limits.max_rows + 1,)
    ).fetchone()[0]
    if count > limits.max_rows:
        raise BudgetError("超过收藏输入记录预算")
    for column in connection.execute('PRAGMA table_info("fav_db_item")').fetchall():
        name = _identifier(column[1])
        size, largest = connection.execute(
            f"SELECT coalesce(sum(length(CAST({name} AS BLOB))),0),"
            f" coalesce(max(length(CAST({name} AS BLOB))),0) FROM \"fav_db_item\""
        ).fetchone()
        if largest > limits.max_cell_bytes or size > limits.max_text_bytes:
            raise BudgetError("超过收藏存储文本预算")


def _xml_root(content: str, limits: FavoriteLimits) -> ET.Element:
    if len(content.encode("utf-8")) > limits.max_xml_bytes:
        raise BudgetError("超过收藏 XML 大小预算")
    if _UNSAFE_XML.search(content):
        raise SchemaError("收藏 XML 禁止 DTD 和实体声明")
    parser = ET.XMLPullParser(events=("start", "end"))
    depth = nodes = 0
    root = None
    try:
        for offset in range(0, len(content), 4096):
            parser.feed(content[offset:offset + 4096])
            for event, node in parser.read_events():
                if event == "start":
                    if root is None:
                        root = node
                    depth += 1
                    nodes += 1
                    if depth > limits.max_xml_depth or nodes > limits.max_xml_nodes:
                        raise BudgetError("超过收藏 XML 深度或节点预算")
                else:
                    depth -= 1
        parser.close()
    except ET.ParseError as exc:
        raise _MalformedXml("收藏 XML 格式不支持") from exc
    if root is None or root.tag != "favitem":
        raise SchemaError("仅支持 favitem 收藏 XML 结构")
    return root


def _first_text(root: ET.Element, paths: tuple[str, ...]) -> str:
    for path in paths:
        value = (root.findtext(path) or "").strip()
        if value:
            return re.sub(r"\s+", " ", value)
    return ""


def _extract(content: str, limits: FavoriteLimits) -> tuple[str, str, str, str]:
    """返回 (标题, 摘要, 链接, 来源类型)；解析失败抛 _MalformedXml。"""
    root = _xml_root(content, limits)
    title = _first_text(root, _TITLE_PATHS)
    description = _first_text(root, ("datalist/dataitem/datadesc", "weburlitem/pagedesc", "pagedesc"))
    url = ""
    for path in _URL_PATHS:
        candidate = (root.findtext(path) or "").strip()
        if candidate:
            url = candidate
            break
    if not url:
        match = _LINK_FALLBACK.search(content)
        url = match.group(0) if match else ""
    url = html.unescape(url)
    source = root.find("source")
    source_type = (source.get("sourcetype") or "").strip() if source is not None else ""
    return title, description, url, source_type


def parse_favorite_database(
    path: Path,
    account_id: str,
    generation: str,
    source_path: str,
    *,
    limits: FavoriteLimits = DEFAULT_LIMITS,
) -> ParsedDatabase:
    connection = None
    try:
        connection = _open(path)
        inspection = _inspect(connection, limits)
        if inspection.status != RECOGNIZED_FAVORITE_STATUS:
            raise SchemaError(f"未知或不支持的收藏结构：{inspection.reason}")
        _preflight(connection, limits)
        budget = _Budget(limits)
        favorites = []
        seen = set()
        untitled = malformed = 0
        for local_id, kind, saved_at, content, fromusr in connection.execute(
            'SELECT local_id,type,update_time,content,fromusr FROM "fav_db_item" ORDER BY update_time,local_id'
        ):
            if not isinstance(local_id, int) or isinstance(local_id, bool):
                raise SchemaError("收藏 local_id 不是整数")
            if local_id in seen:
                raise SchemaError("同一收藏库 local_id 重复")
            seen.add(local_id)
            if not isinstance(saved_at, int) or isinstance(saved_at, bool):
                raise SchemaError("收藏 update_time 不是整数")
            if not isinstance(kind, int) or isinstance(kind, bool):
                raise SchemaError("收藏 type 不是整数")
            if isinstance(content, bytes):
                try:
                    content = content.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    raise SchemaError("收藏 content 不是受支持的 UTF-8") from exc
            if not isinstance(content, str):
                raise SchemaError("收藏 content 不是文本")
            try:
                title, description, url, source_type = _extract(content, limits)
            except _MalformedXml:
                # 单条畸形只跳过并计数：真实库里存在被截断的长文收藏，
                # 但它不该让另外 1100 条可用记录一起消失。
                malformed += 1
                continue
            if not title:
                untitled += 1
            fromusr = (fromusr or "").strip() if isinstance(fromusr, str) else ""
            # 只认公众号 id。sourcetype=3 时微信把 fromusr 记成"自己"（实测 910/911 条），
            # 填进去会把每个收藏都标成本人，所以非 gh_ 一律留空，绝不臆造来源。
            account = fromusr if fromusr.startswith("gh_") else ""
            budget.record()
            favorites.append(Favorite(
                _stable(source_path, "fav_db_item", str(local_id)),
                account_id,
                generation,
                f"{source_path}:fav_db_item",
                local_id,
                kind,
                saved_at,
                budget.text(title),
                budget.text(description) if description else None,
                budget.text(url) if url else None,
                budget.text(account) if account else None,
                budget.text(source_type) if source_type else None,
                budget.text(content),
            ))
        notes: list[str] = []
        if untitled:
            notes.append(f"favorite_rows_without_title={untitled}")
        if malformed:
            notes.append(f"favorite_rows_unparsable_xml={malformed}")
        unaudited = [name for name in inspection.tables
                     if name not in {"fav_db_item", *_TAG_TABLES}]
        if unaudited:
            notes.append(f"unaudited_tables_not_parsed={len(unaudited)}")
            notes.append("unaudited_table_names=" + ",".join(unaudited[:16]))
        return ParsedDatabase(source_path, inspection.fingerprint, (), (), (), (),
                              tuple(notes), tuple(favorites))
    except (BudgetError, SchemaError):
        raise
    except (sqlite3.Error, UnicodeError, ValueError, TypeError) as exc:
        raise SchemaError("收藏结构读取失败；未返回部分或伪空结果") from exc
    finally:
        if connection is not None:
            connection.close()
