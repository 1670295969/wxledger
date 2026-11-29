"""微信 3.x 公开结构候选适配器；不是经过真实账户验证的端到端支持。

公开证据（仅采用字段与映射，不沿用上游代码）：
- ``Msg/MSG*.db``、``Msg/ChatMsg.db`` 的 ``MSG`` 表字段：localId、TalkerId、MsgSvrID、
  Type、SubType、IsSender、CreateTime、Sequence、StatusEx、FlagEx、Status、MsgServerSeq、
  MsgSequence、StrTalker、StrContent、DisplayContent、Reserved0..6、CompressContent、
  BytesExtra、BytesTrans；``Name2ID`` 以 SQLite rowid 映射会话，``TalkerId`` 引用该 rowid。
  ref: https://github.com/xaoyaoo/PyWxDump/issues/31
- ``MicroMsg.db`` 的 ``Contact``（UserName、Alias、NickName、Remark、Type 等）与
  ``Session``（strUsrName、nOrder、nUnReadCount、strNickName、strContent、nTime）。
  ref: https://cloud.tencent.com/developer/article/2474185

本适配器的取舍：
- 只读 ``MSG`` / ``Contact`` / ``Session`` / ``Name2ID`` 四张表；其它表（FTS、媒体索引等）
  一律不读，只在 reason 中列出被忽略的表数量，绝不给未审计的表猜语义；
- ``StrContent`` 只按 UTF-8 文本接受；``CompressContent`` 非空时按 BLOB=zstd /
  TEXT=UTF-8 有界解码后补进正文，两份不同则保留 ``StrContent`` 并把差异计数写入 notes，
  不静默丢弃行；``BytesExtra`` 仍未解析；
- 每条消息的会话取 ``StrTalker``（缺失时回退 ``TalkerId``→``Name2ID``），发送者按
  ``IsSender`` 与本机账号判断，群聊再尝试 ``wxid:\\n`` 前缀；无法判定时不猜；
- 结果始终标记 partial：字段含义来自公开文档，未在真实账号上验证。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from . import wechat_schema as wx4
from .errors import BudgetError, SchemaError
from .models import Article, Contact, Message, Session
from .parse import ParsedDatabase, SchemaInspection

WECHAT3_SCHEMA_ID = "wxlocal.wechat3-public-candidate.v1"
RECOGNIZED3_STATUS = "recognized_wechat3_candidate"

_MSG_TABLE = "MSG"
_MSG_REQUIRED = {"localId", "Type", "CreateTime", "IsSender", "StrTalker", "StrContent"}
_CONTACT_REQUIRED = {"UserName", "NickName"}
_SESSION_REQUIRED = {"strUsrName", "nTime"}
_NAME2ID_COLUMNS = ("usename", "user_name", "UserName", "username")
_READ_TABLES = ("MSG", "Contact", "Session")
_BASE_REASON = (
    "partial：微信3.x公开字段候选；未验证真实账户；未读数按Session.nUnReadCount或None；"
    "CompressContent 按 BLOB=zstd / TEXT=UTF-8 解码，两份正文不同时保留 StrContent 只计数；"
    "不解析BytesExtra、不读媒体正文；仅接受UTF-8正文"
)


def _shape(connection: sqlite3.Connection, limits: wx4.WeChatParseLimits):
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchmany(limits.max_tables + 1)
    if len(rows) > limits.max_tables:
        raise BudgetError("超过候选结构表数预算")
    shape = []
    columns: dict[str, set[str]] = {}
    for (name,) in rows:
        info = connection.execute(f"PRAGMA table_info({wx4._identifier(name)})").fetchmany(limits.max_columns + 1)
        if len(info) > limits.max_columns:
            raise BudgetError("超过候选结构列数预算")
        shape.append((name, tuple((row[1], row[2]) for row in info)))
        columns[name] = {row[1] for row in info}
    fingerprint = hashlib.sha256(json.dumps(shape, ensure_ascii=True).encode("ascii")).hexdigest()
    return tuple(name for name, _ in shape), columns, fingerprint


def _inspect3(connection: sqlite3.Connection, limits: wx4.WeChatParseLimits) -> SchemaInspection:
    names, columns, fingerprint = _shape(connection, limits)
    if _MSG_TABLE not in columns:
        return SchemaInspection("unknown", None, fingerprint, names, "没有 MSG 表，不作为微信3.x结构处理")
    if not _MSG_REQUIRED <= columns[_MSG_TABLE]:
        missing = ",".join(sorted(_MSG_REQUIRED - columns[_MSG_TABLE]))
        return SchemaInspection("unsupported", None, fingerprint, names, f"MSG 缺少公开字段: {missing}")
    if "Contact" in columns and not _CONTACT_REQUIRED <= columns["Contact"]:
        missing = ",".join(sorted(_CONTACT_REQUIRED - columns["Contact"]))
        return SchemaInspection("unsupported", None, fingerprint, names, f"Contact 缺少公开字段: {missing}")
    if "Session" in columns and not _SESSION_REQUIRED <= columns["Session"]:
        missing = ",".join(sorted(_SESSION_REQUIRED - columns["Session"]))
        return SchemaInspection("unsupported", None, fingerprint, names, f"Session 缺少公开字段: {missing}")
    ignored = sorted(set(names) - set(_READ_TABLES) - {"Name2ID"})
    reason = _BASE_REASON + (f"；ignored_tables={len(ignored)}" if ignored else "")
    return SchemaInspection(RECOGNIZED3_STATUS, WECHAT3_SCHEMA_ID, fingerprint, names, reason)


def inspect_wechat3_schema(path: Path, *, limits: wx4.WeChatParseLimits = wx4.DEFAULT_LIMITS) -> SchemaInspection:
    """只读检查已授权快照；路径边界由调用方校验，预算超限抛BudgetError。"""
    connection = None
    try:
        connection = wx4._open(path)
        return _inspect3(connection, limits)
    except sqlite3.Error:
        return SchemaInspection("unreadable", None, "", (), "候选数据库不可读")
    finally:
        if connection is not None:
            connection.close()


class _Budget:
    def __init__(self, limits: wx4.WeChatParseLimits) -> None:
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


def _preflight3(connection: sqlite3.Connection, tables: list[str], limits: wx4.WeChatParseLimits) -> None:
    """在SQL层预算记录数与所有持久化TEXT字段；BLOB列不参与文本预算（本适配器从不读取）。"""
    total_rows = total_bytes = 0
    for table in tables:
        quoted = wx4._identifier(table)
        count = connection.execute(
            f"SELECT count(*) FROM (SELECT 1 FROM {quoted} LIMIT ?)", (limits.max_rows + 1,)
        ).fetchone()[0]
        total_rows += count
        if total_rows > limits.max_rows:
            raise BudgetError("超过候选输入记录预算")
        for column in connection.execute(f"PRAGMA table_info({quoted})").fetchall():
            declared = str(column[2] or "").upper()
            if "TEXT" not in declared:
                continue
            name = wx4._identifier(column[1])
            size, largest = connection.execute(
                f"SELECT coalesce(sum(length(CAST({name} AS BLOB))),0), "
                f"coalesce(max(length(CAST({name} AS BLOB))),0) FROM {quoted}"
            ).fetchone()
            total_bytes += size
            if largest > limits.max_cell_bytes or total_bytes > limits.max_text_bytes:
                raise BudgetError("超过候选存储文本预算")


def _sender(conversation: str, content: str, is_sender: int, account_id: str) -> str:
    if is_sender == 1:
        # 本机发出：发送者就是被授权账号本身，不额外猜测 wxid 别名。
        return account_id
    if conversation.endswith("@chatroom"):
        prefix = content.split(":\n", 1)[0]
        if prefix and len(prefix) <= 128 and not content.lstrip().startswith("<") \
                and " " not in prefix and "\n" not in prefix:
            return prefix
    return conversation


def parse_wechat3_database(
    path: Path,
    account_id: str,
    generation: str,
    source_path: str,
    *,
    limits: wx4.WeChatParseLimits = wx4.DEFAULT_LIMITS,
) -> ParsedDatabase:
    """解析已授权稳定快照的微信3.x公开结构候选；失败不返回伪空。"""
    connection = None
    try:
        connection = wx4._open(path)
        inspection = _inspect3(connection, limits)
        if inspection.status != RECOGNIZED3_STATUS:
            raise SchemaError(f"未知或不支持的微信3.x候选结构：{inspection.reason}")
        names, columns, _fingerprint = _shape(connection, limits)
        _preflight3(connection, [table for table in _READ_TABLES if table in columns], limits)
        budget = _Budget(limits)
        notes: list[str] = []

        name_map: dict[int, str] = {}
        if "Name2ID" in columns:
            column = next((name for name in _NAME2ID_COLUMNS if name in columns["Name2ID"]), None)
            if column is None:
                notes.append("name2id_without_audited_column=1")
            else:
                for rowid, username in connection.execute(
                    f'SELECT rowid,{wx4._identifier(column)} FROM "Name2ID" ORDER BY rowid'
                ):
                    username = budget.text(wx4._text(username))
                    if username:
                        name_map[rowid] = username

        contacts: list[Contact] = []
        if "Contact" in columns:
            has_remark = "Remark" in columns["Contact"]
            expression = 'UserName,"Remark"' if has_remark else "UserName"
            seen = set()
            for row in connection.execute(f'SELECT {expression} FROM "Contact" ORDER BY UserName'):
                username = budget.text(wx4._text(row[0]))
                if not username or username in seen:
                    raise SchemaError("联系人候选身份为空或重复")
                seen.add(username)
                label = ""
                if has_remark and row[1] is not None:
                    label = budget.text(wx4._text(row[1], optional=True))
                budget.record()
                contacts.append(
                    Contact(wx4._stable(source_path, "Contact", username), account_id, generation,
                            f"{source_path}:Contact", username, label or username, "unknown")
                )

        messages: list[Message] = []
        articles: list[Article] = []
        last_seen: dict[str, int] = {}
        compressed = unresolved = non_appmsg = divergent = 0
        extra_columns = []
        if "CompressContent" in columns["MSG"]:
            extra_columns.append("CompressContent")
        else:
            extra_columns.append("NULL")
        if "TalkerId" in columns["MSG"]:
            extra_columns.append("TalkerId")
        else:
            extra_columns.append("NULL")
        query = ('SELECT localId,Type,CreateTime,IsSender,StrTalker,StrContent,'
                 + ",".join(extra_columns) + ' FROM "MSG" ORDER BY CreateTime,localId')
        for local_id, raw_type, timestamp, is_sender, talker, content, compress, talker_id in connection.execute(query):
            local_id = wx4._integer(local_id)
            text = budget.text(wx4._text(content, optional=True))
            if compress not in (None, "", b""):
                # 3.x 把长正文放进 CompressContent、StrContent 留空。旧实现直接跳过整行，
                # 等于丢掉长消息；这里按 BLOB=zstd / TEXT=UTF-8 有界解码后使用。
                alternate = wx4._decode_compressed_text(compress, budget)
                if not text:
                    text = alternate
                    compressed += 1
                elif alternate != text:
                    # 两份都非空且不同：保留 StrContent，只计数，不替用户判断。
                    divergent += 1
            conversation = budget.text(wx4._text(talker, optional=True)) if talker is not None else ""
            if not conversation and talker_id is not None:
                conversation = name_map.get(wx4._integer(talker_id), "")
            if not conversation:
                unresolved += 1
                continue
            sender = _sender(conversation, text, wx4._integer(is_sender), account_id)
            create_time = wx4._integer(timestamp)
            budget.record()
            messages.append(
                Message(wx4._stable(source_path, "MSG", str(local_id)), account_id, generation,
                        f"{source_path}:MSG", conversation, sender, create_time, text)
            )
            previous = last_seen.get(conversation)
            if previous is None or create_time > previous:
                last_seen[conversation] = create_time
            base_type, _subtype = wx4.split_message_type(wx4._integer(raw_type))
            if base_type != 49:
                continue
            xml = text
            if conversation.endswith("@chatroom") and ":\n" in xml and not xml.lstrip().startswith("<"):
                xml = xml.split(":\n", 1)[1]
            try:
                metadata, skipped = wx4._article_metadata(xml, limits)
            except BudgetError:
                raise
            except SchemaError:
                # 3.x 的 Type=49 还包含文件/引用/转账等非公众号结构，只跳过不猜。
                non_appmsg += 1
                continue
            non_appmsg += skipped
            for index, (title, url, published) in enumerate(metadata):
                budget.record()
                articles.append(
                    Article(wx4._stable(source_path, "MSG", f"{local_id}:article:{index}"), account_id,
                            generation, f"{source_path}:MSG", budget.text(title), conversation,
                            published, budget.text(url), None)
                )

        sessions: list[Session] = []
        if "Session" in columns:
            has_unread = "nUnReadCount" in columns["Session"]
            expression = 'strUsrName,nTime,"nUnReadCount"' if has_unread else "strUsrName,nTime"
            seen_sessions = set()
            for row in connection.execute(f'SELECT {expression} FROM "Session" ORDER BY nTime'):
                contact_id = budget.text(wx4._text(row[0]))
                if not contact_id or contact_id in seen_sessions:
                    raise SchemaError("会话候选身份为空或重复")
                seen_sessions.add(contact_id)
                budget.record()
                sessions.append(
                    Session(wx4._stable(source_path, "Session", contact_id), account_id, generation,
                            f"{source_path}:Session", contact_id, wx4._integer(row[1]),
                            wx4._integer(row[2]) if has_unread and row[2] is not None else None)
                )
        covered = {session.contact_id for session in sessions}
        for contact_id, last_timestamp in sorted(last_seen.items()):
            if contact_id in covered:
                continue
            budget.record()
            sessions.append(
                Session(wx4._stable(source_path, "Session", contact_id), account_id, generation,
                        f"{source_path}:MSG", contact_id, last_timestamp, None)
            )

        if compressed:
            notes.append(f"compressed_rows_decoded={compressed}")
        if divergent:
            notes.append(f"compressed_content_differs_from_plain={divergent}")
        if unresolved:
            notes.append(f"unresolved_conversation_rows={unresolved}")
        if non_appmsg:
            notes.append(f"type49_non_appmsg_rows={non_appmsg}")
        return ParsedDatabase(source_path, inspection.fingerprint, tuple(messages), tuple(contacts),
                              tuple(sessions), tuple(articles), tuple(notes))
    except (BudgetError, SchemaError):
        raise
    except (sqlite3.Error, UnicodeError, ValueError, TypeError) as exc:
        raise SchemaError("微信3.x候选结构读取失败；未返回部分或伪空结果") from exc
    finally:
        if connection is not None:
            connection.close()
