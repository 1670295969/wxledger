"""微信4公开结构候选适配器；不是经过真实账户验证的端到端支持。"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from .errors import BudgetError, SchemaError
from .models import Article, Contact, Message, Session
from .parse import ParsedDatabase, SchemaInspection

# 固定版本公开证据（仅采用字段和映射；不沿用上游宽松解码、联网或密钥逻辑）：
# https://raw.githubusercontent.com/lopleec/wxchat-export/1cab4b1d886de77ad038e625aa380d032a0df84d/src/wxchat_export/parser.py
# SessionTable: username,last_timestamp,sort_timestamp；SessionNoContactInfoTable:
# username,session_title；contact/stranger: username,remark,nick_name；
# Msg_<md5(username)>；Name2Id.user_name 由 SQLite rowid 映射 real_sender_id；
# SendInfo.chat_name_id,msg_local_id 用于发送信息，不能将任意 id 列当成 rowid。
# https://raw.githubusercontent.com/vpcoderli/wxq/ace5cc7cb7cccfd491bb90ec9eff298a08cf1afd/src/wxq/services/message_service.py
# https://raw.githubusercontent.com/vpcoderli/wxq/ace5cc7cb7cccfd491bb90ec9eff298a08cf1afd/src/wxq/services/message_parser.py
# SELECT local_id,local_type,create_time,real_sender_id,message_content,
# WCDB_CT_message_content；ct=4 的 bytes 是 zstd；local_type 低32位为基本类型，
# 高32位为子类型。未带 WCDB 列的变体只接受 UTF8（不猜测其他压缩）。
# https://raw.githubusercontent.com/xxxxshuai/WeChatMsg/14b466dcc4c60b43d9d79301e489c8d6029daed4/wxManager/db_v4/biz_message.py
# BizMessageDB 同样使用 Msg_<md5(username)> 和 real_sender_id=Name2Id.rowid。
# 因此本适配器对普通/公众号消息采用同一结构识别，完全不检查数据库文件名。
# https://raw.githubusercontent.com/MaleleStudySpace/wx-assist/f91642d206d64cbea019a652b5b51c29fe84540e/src/assistant/oa_parser.py
# appmsg 的 title,des,url,type；mmreader/category/item 的 title,url,
# summary/digest,cover,pub_time。摘要不是文章正文，本模型不存摘要、封面，
# Article.content 始终为 None；URL 只作为字符串保存，绝不访问。

WECHAT_SCHEMA_ID = "wxlocal.wechat4-public-candidate.v1"
RECOGNIZED_STATUS = "recognized_wechat_candidate"
_MSG_NAME = re.compile(r"Msg_[0-9a-f]{32}\Z")
_UNSAFE_XML = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_REQUIRED = {
    "contact": {"username", "remark", "nick_name"},
    "stranger": {"username", "remark", "nick_name"},
    "SessionTable": {"username", "last_timestamp", "sort_timestamp"},
    "SessionNoContactInfoTable": {"username", "session_title"},
    "Name2Id": {"user_name"},
    "SendInfo": {"chat_name_id", "msg_local_id"},
}
_MESSAGE_COLUMNS = {"local_id", "local_type", "create_time", "real_sender_id", "message_content"}
_PARTIAL_REASON = (
    "partial：仅公开字段候选；未验证真实账户；未读数未知，记为None；"
    "不解码媒体正文；compress_content 按 BLOB=zstd / TEXT=UTF-8 解码，"
    "两份正文不同时保留 message_content 只计数；SendInfo仅校验字段，不推断收发方向；"
    "链接元数据不证明公众号身份，正文为None"
)


@dataclass(frozen=True)
class WeChatParseLimits:
    max_tables: int = 2048
    max_columns: int = 128
    max_rows: int = 50_000
    max_text_bytes: int = 32 * 1024 * 1024
    max_cell_bytes: int = 2 * 1024 * 1024
    max_decompressed_bytes: int = 2 * 1024 * 1024
    max_xml_bytes: int = 512 * 1024
    max_xml_depth: int = 32
    max_xml_nodes: int = 4096

    def __post_init__(self) -> None:
        if any(value <= 0 for value in self.__dict__.values()):
            raise ValueError("候选适配器预算必须为正整数")


DEFAULT_LIMITS = WeChatParseLimits()


def _identifier(name: str) -> str:
    # SQLite 标识符不能参数化；所有名称统一双引号转义，动态消息表另有正则。
    return '"' + name.replace('"', '""') + '"'


def _open(path: Path) -> sqlite3.Connection:
    if hasattr(path, "execute"):
        from .security import BorrowedConnection
        return BorrowedConnection(path)
    connection = sqlite3.connect("file:" + quote(str(Path(path).resolve()), safe="/") + "?mode=ro", uri=True)
    connection.execute("PRAGMA query_only=ON")
    connection.execute("BEGIN")
    return connection


def _inspect(connection: sqlite3.Connection, limits: WeChatParseLimits) -> SchemaInspection:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchmany(limits.max_tables + 1)
    if len(rows) > limits.max_tables:
        raise BudgetError("超过候选结构表数预算")
    shape = []
    columns = {}
    for (name,) in rows:
        info = connection.execute(f"PRAGMA table_info({_identifier(name)})").fetchmany(limits.max_columns + 1)
        if len(info) > limits.max_columns:
            raise BudgetError("超过候选结构列数预算")
        shape.append((name, tuple((r[1], r[2], r[3], r[5]) for r in info)))
        columns[name] = {r[1] for r in info}
    fingerprint = hashlib.sha256(json.dumps(shape, ensure_ascii=True).encode("ascii")).hexdigest()
    names = tuple(name for name, _ in shape)
    recognized = False
    unaudited = []
    for name in names:
        if name.startswith("Msg_"):
            if not _MSG_NAME.fullmatch(name) or not _MESSAGE_COLUMNS <= columns[name]:
                return SchemaInspection("unsupported", None, fingerprint, names, "消息表名或必需字段不符合公开证据")
            recognized = True
        elif name in _REQUIRED:
            if not _REQUIRED[name] <= columns[name]:
                return SchemaInspection("unsupported", None, fingerprint, names, f"{name} 缺少公开字段")
            if name not in {"SendInfo", "Name2Id"}:
                recognized = True
        else:
            # 真实 4.x 库（实测 316 张表）必然带额外表：biz_info、chat_room_info_detail、
            # SessionUnreadStatTable_1 等。这些表只登记为"未审计、不解析"，绝不按名字猜语义；
            # 与 3.x 适配器同一原则，避免因为一张未知表把整个库判死。
            unaudited.append(name)
    if any(_MSG_NAME.fullmatch(name) for name in names):
        if "Name2Id" not in names:
            return SchemaInspection("unsupported", None, fingerprint, names, "消息表缺少Name2Id，无法确定会话")
        if {c.lower() for c in columns["Name2Id"]} & {"rowid", "_rowid_", "oid"}:
            return SchemaInspection("unsupported", None, fingerprint, names, "Name2Id遮蔽SQLite rowid")
        # WITHOUT ROWID 结构不能提供上游依赖的 SQLite rowid。
        try:
            connection.execute('SELECT rowid FROM "Name2Id" LIMIT 0')
        except sqlite3.Error:
            return SchemaInspection("unsupported", None, fingerprint, names, "Name2Id没有SQLite rowid")
    if not recognized:
        return SchemaInspection("unknown", None, fingerprint, names, "没有受审计的领域表")
    reason = _PARTIAL_REASON
    if unaudited:
        reason = f"{reason}；另有 {len(unaudited)} 张未审计表只登记不解析"
    return SchemaInspection(RECOGNIZED_STATUS, WECHAT_SCHEMA_ID, fingerprint, names, reason)


def inspect_wechat_schema(path: Path, *, limits: WeChatParseLimits = DEFAULT_LIMITS) -> SchemaInspection:
    """只读检查已授权快照；路径边界由调用方校验，预算超限抛BudgetError。"""
    connection = None
    try:
        connection = _open(path)
        return _inspect(connection, limits)
    except sqlite3.Error:
        return SchemaInspection("unreadable", None, "", (), "候选数据库不可读")
    finally:
        if connection is not None:
            connection.close()


def _stable(source: str, table: str, local_id: str) -> str:
    digest = hashlib.sha256(f"{source}\0{table}\0{local_id}".encode("utf-8")).hexdigest()
    return f"{table}:{digest}"


def _text(value: object, *, optional: bool = False) -> str:
    if optional and value is None:
        return ""
    if not isinstance(value, str):
        raise SchemaError("候选文本字段不是UTF8字符串")
    return value


def _integer(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise SchemaError("候选整数字段格式不支持")
    return value


class _MalformedXml(SchemaError):
    """畸形或被截断的 XML：不解析、只计数，不当作整库损坏。"""


class _Budget:
    def __init__(self, limits: WeChatParseLimits) -> None:
        self.limits = limits
        self.text_bytes = 0
        self.records = 0

    def text(self, value: str) -> str:
        size = len(value.encode("utf-8"))
        self.text_bytes += size
        if size > self.limits.max_cell_bytes or self.text_bytes > self.limits.max_text_bytes:
            raise BudgetError("超过候选文本预算")
        return value

    def record(self) -> None:
        self.records += 1
        if self.records > self.limits.max_rows:
            raise BudgetError("超过候选输出记录预算")


def _preflight(connection: sqlite3.Connection, names: tuple[str, ...], limits: WeChatParseLimits) -> None:
    total_rows = total_bytes = 0
    for table in names:
        quoted = _identifier(table)
        count = connection.execute(f"SELECT count(*) FROM (SELECT 1 FROM {quoted} LIMIT ?)", (limits.max_rows + 1,)).fetchone()[0]
        total_rows += count
        if total_rows > limits.max_rows:
            raise BudgetError("超过候选输入记录预算")
        # 先在SQLite中计算大小，避免把超大BLOB/文本搬进Python。
        columns = connection.execute(f"PRAGMA table_info({quoted})").fetchall()
        for column in columns:
            name = _identifier(column[1])
            size, largest = connection.execute(
                f"SELECT coalesce(sum(length(CAST({name} AS BLOB))),0), coalesce(max(length(CAST({name} AS BLOB))),0) FROM {quoted}"
            ).fetchone()
            total_bytes += size
            if largest > limits.max_cell_bytes or total_bytes > limits.max_text_bytes:
                raise BudgetError("超过候选存储文本预算")


def _decode(content: object, compression: object, budget: _Budget) -> str:
    if compression not in (None, 0, 4):
        raise SchemaError("不支持的WCDB正文编码标记")
    if compression == 4:
        if not isinstance(content, bytes):
            raise SchemaError("zstd正文不是BLOB")
        try:
            zstd = importlib.import_module("zstandard")
        except ImportError as exc:
            raise SchemaError("zstd正文需要可选依赖zstandard，已拒绝伪空内容") from exc
        try:
            # 有声明长度时必须先检查，否则max_output_size无法限制该类帧的分配。
            frame_size = zstd.frame_content_size(content)
            if frame_size not in (zstd.CONTENTSIZE_UNKNOWN, zstd.CONTENTSIZE_ERROR):
                if frame_size > budget.limits.max_decompressed_bytes:
                    raise BudgetError("超过zstd解压预算")
            window_limit = max(1024, budget.limits.max_decompressed_bytes)
            if zstd.get_frame_parameters(content).window_size > window_limit:
                raise BudgetError("超过zstd解压窗口预算")
            decoder = zstd.ZstdDecompressor(
                max_window_size=(window_limit + 1023) // 1024
            )
            with decoder.stream_reader(content, read_across_frames=True) as reader:
                raw = reader.read(budget.limits.max_decompressed_bytes + 1)
            if len(raw) > budget.limits.max_decompressed_bytes:
                raise BudgetError("超过zstd解压预算")
            # stream_reader可接受截断流；第二次有界验证要求完整单帧且无尾随数据。
            verified = decoder.decompress(
                content, max_output_size=budget.limits.max_decompressed_bytes,
                allow_extra_data=False,
            )
            if verified != raw:
                raise SchemaError("zstd正文不是受支持的完整单帧")
            content = raw
        except BudgetError:
            raise
        except Exception as exc:
            raise SchemaError("zstd正文解压失败") from exc
    if isinstance(content, bytes):
        try:
            content = content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SchemaError("正文不是受支持的UTF8；不猜测压缩编码") from exc
    return budget.text(_text(content))


def _decode_compressed_text(value: object, budget: _Budget) -> str:
    """解码 compress_content / CompressContent 这类"长文本另一份"。

    该列没有 WCDB 编码标记：BLOB 按 zstd（与 ct=4 同一套有界解码和 UTF-8 校验），
    TEXT 直接接受。类型不对就硬拒绝，不猜测其它压缩格式。
    """
    if isinstance(value, bytes):
        return _decode(value, 4, budget)
    if isinstance(value, str):
        return budget.text(_text(value))
    raise SchemaError("压缩正文字段不是受支持的BLOB或文本")


def split_message_type(raw_type: int) -> tuple[int, int]:
    """公开结构中的local_type低32位基本类型、高32位子类型。"""
    return raw_type & 0xFFFFFFFF, (raw_type >> 32) & 0xFFFFFFFF


def _xml_root(content: str, limits: WeChatParseLimits) -> ET.Element:
    if len(content.encode("utf-8")) > limits.max_xml_bytes:
        raise BudgetError("超过XML大小预算")
    if _UNSAFE_XML.search(content):
        raise SchemaError("XML禁止DTD和实体声明")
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
                        raise BudgetError("超过XML深度或节点预算")
                else:
                    depth -= 1
        parser.close()
    except ET.ParseError as exc:
        raise _MalformedXml("appmsg XML格式不支持") from exc
    if root is None or root.tag != "msg":
        raise SchemaError("仅支持msg/appmsg XML候选结构")
    return root


def _article_metadata(content: str, limits: WeChatParseLimits) -> tuple[list[tuple[str, str, int | None]], int]:
    """返回 (文章元数据, 未产出文章的行数)。

    类型 49 里混有大量非文章行：引用、系统提示、小程序、视频号等，往往只有 title
    没有 url。真实数据里这类行极多，判定为"损坏"会让整个库无法解析；因此只计数
    并如实写入 notes，绝不编造 URL、也不静默当成文章。
    """
    try:
        root = _xml_root(content, limits)
    except _MalformedXml:
        # 实测类型 49 里存在被截断/非 XML 的行（长文章被裁剪）。只计数不解析；
        # DTD/实体与 XML 预算超限仍然硬拒绝，安全边界不放宽。
        return [], 1
    app = root.find("appmsg")
    if app is None:
        return [], 1
    items = app.findall("mmreader/category/item")
    if not items:
        if (app.findtext("type") or "").strip() != "5":
            return [], 0
        items = [app]
    result = []
    skipped = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        url = (item.findtext("url") or "").strip()
        if not title or not url:
            skipped += 1
            continue
        published = (item.findtext("pub_time") or "").strip()
        if published and not re.fullmatch(r"[0-9]{1,12}", published):
            raise SchemaError("文章发布时间格式不支持")
        result.append((title, url, int(published) if published else None))
    return result, skipped


def parse_wechat_database(
    path: Path,
    account_id: str,
    generation: str,
    source_path: str,
    *,
    limits: WeChatParseLimits = DEFAULT_LIMITS,
) -> ParsedDatabase:
    """解析已授权稳定快照的结构候选；调用方校验路径，失败不返回伪空。"""
    connection = None
    try:
        connection = _open(path)
        inspection = _inspect(connection, limits)
        if inspection.status != RECOGNIZED_STATUS:
            raise SchemaError(f"未知或不支持的微信候选结构：{inspection.reason}")
        _preflight(connection, inspection.tables, limits)
        budget = _Budget(limits)
        contacts, sessions, messages, articles = [], [], [], []
        names: dict[int, str] = {}
        display: dict[str, str] = {}
        empty_name_rows = 0
        if "Name2Id" in inspection.tables:
            for rowid, username in connection.execute('SELECT rowid,user_name FROM "Name2Id" ORDER BY rowid'):
                username = budget.text(_text(username))
                if not username:
                    # 实测 message_0.db 有 1 行为空（已注销/系统占位）。跳过并计数，
                    # 不因此判定整库不可读；引用到该 rowid 的消息会在下方按未映射处理。
                    empty_name_rows += 1
                    continue
                names[rowid] = username
        table_users: dict[str, str] = {}
        for username in names.values():
            table_name = "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()
            if table_name in table_users and table_users[table_name] != username:
                raise SchemaError("会话表哈希映射冲突")
            table_users[table_name] = username
        for table in ("contact", "stranger", "SessionNoContactInfoTable"):
            if table not in inspection.tables:
                continue
            columns = "username,session_title" if table == "SessionNoContactInfoTable" else "username,remark,nick_name"
            seen = set()
            for row in connection.execute(f"SELECT {columns} FROM {_identifier(table)} ORDER BY username"):
                username = budget.text(_text(row[0]))
                if not username or username in seen:
                    raise SchemaError("联系人候选身份为空或重复")
                seen.add(username)
                label = next((budget.text(_text(value, optional=True)) for value in row[1:] if value), username)
                display.setdefault(username, label)
                budget.record()
                contacts.append(Contact(_stable(source_path, table, username), account_id, generation, f"{source_path}:{table}", username, label, "unknown"))
        if "SessionTable" in inspection.tables:
            seen = set()
            for username, timestamp, sort_timestamp in connection.execute('SELECT username,last_timestamp,sort_timestamp FROM "SessionTable" ORDER BY sort_timestamp,last_timestamp,username'):
                username = budget.text(_text(username))
                if not username or username in seen:
                    raise SchemaError("会话候选身份为空或重复")
                seen.add(username)
                _integer(sort_timestamp)
                budget.record()
                sessions.append(Session(_stable(source_path, "SessionTable", username), account_id, generation, f"{source_path}:SessionTable", username, _integer(timestamp), None))
        compressed_rows_total = 0
        divergent_rows_total = 0
        skipped_articles_total = 0
        unmapped_sender_total = 0
        for table in inspection.tables:
            if not _MSG_NAME.fullmatch(table):
                continue
            if table not in table_users:
                raise SchemaError("Msg_表无法通过Name2Id的用户名MD5映射会话")
            username = table_users[table]
            compressed_rows = 0
            divergent_rows = 0
            skipped_articles = 0
            unmapped_sender_rows = 0
            columns = {row[1] for row in connection.execute(f"PRAGMA table_info({_identifier(table)})")}
            compression = '"WCDB_CT_message_content"' if "WCDB_CT_message_content" in columns else "NULL"
            compressed = '"compress_content"' if "compress_content" in columns else "NULL"
            seen_ids = set()
            query = f"SELECT local_id,local_type,create_time,real_sender_id,message_content,{compression},{compressed} FROM {_identifier(table)} ORDER BY create_time,local_id"
            for local_id, raw_type, timestamp, sender, content, encoding, other_content in connection.execute(query):
                local_id = _integer(local_id)
                if local_id in seen_ids:
                    raise SchemaError("同一消息表local_id重复")
                seen_ids.add(local_id)
                sender_name = names.get(_integer(sender))
                if sender_name is None:
                    # Name2Id 缺该 rowid（已注销/空用户名占位）时无法还原发送者，
                    # 留空并计数，不编造、也不因此丢掉整条消息。
                    unmapped_sender_rows += 1
                    sender_name = ""
                text = _decode(content, encoding, budget)
                if other_content not in (None, "", b""):
                    # compress_content 是长文本的另一份（通常是更完整的一版）。实测 4.x 三张
                    # 消息库 23.7 万行该列全为空；一旦非空就按 BLOB=zstd / TEXT=UTF-8 解码。
                    # 旧实现在这里直接 continue 整条丢弃，属于会静默丢消息的缺陷。
                    alternate = _decode_compressed_text(other_content, budget)
                    if not text:
                        text = alternate
                        compressed_rows += 1
                    elif alternate != text:
                        # 两份正文都非空且不同：保留 message_content，只计数上报，
                        # 不替用户判断哪一份"更对"，也不覆盖既有语义。
                        divergent_rows += 1
                base_type, _subtype = split_message_type(_integer(raw_type))
                budget.record()
                messages.append(Message(_stable(source_path, table, str(local_id)), account_id, generation, f"{source_path}:{table}", username, sender_name, _integer(timestamp), text))
                if base_type == 49:
                    xml = text
                    if username.endswith("@chatroom") and ":\n" in xml and not xml.lstrip().startswith("<"):
                        _, xml = xml.split(":\n", 1)
                    metadata, skipped = _article_metadata(xml, limits)
                    skipped_articles += skipped
                    for index, (title, url, published) in enumerate(metadata):
                        budget.record()
                        articles.append(Article(_stable(source_path, table, f"{local_id}:article:{index}"), account_id, generation, f"{source_path}:{table}", budget.text(title), display.get(username, username), published, budget.text(url), None))
            compressed_rows_total += compressed_rows
            divergent_rows_total += divergent_rows
            skipped_articles_total += skipped_articles
            unmapped_sender_total += unmapped_sender_rows
        unaudited_tables = [name for name in inspection.tables
                            if not _MSG_NAME.fullmatch(name) and name not in _REQUIRED]
        notes: list[str] = []
        if empty_name_rows:
            notes.append(f"empty_name2id_rows={empty_name_rows}")
        if compressed_rows_total:
            notes.append(f"compressed_rows_decoded={compressed_rows_total}")
        if divergent_rows_total:
            notes.append(f"compressed_content_differs_from_plain={divergent_rows_total}")
        if skipped_articles_total:
            notes.append(f"type49_rows_without_article={skipped_articles_total}")
        if unmapped_sender_total:
            notes.append(f"unmapped_sender_rows={unmapped_sender_total}")
        if unaudited_tables:
            notes.append(f"unaudited_tables_not_parsed={len(unaudited_tables)}")
            notes.append("unaudited_table_names=" + ",".join(unaudited_tables[:16]))
        return ParsedDatabase(source_path, inspection.fingerprint, tuple(messages), tuple(contacts),
                              tuple(sessions), tuple(articles), tuple(notes))
    except (BudgetError, SchemaError):
        raise
    except (sqlite3.Error, UnicodeError, ValueError, TypeError) as exc:
        raise SchemaError("微信候选结构读取失败；未返回部分或伪空结果") from exc
    finally:
        if connection is not None:
            connection.close()
