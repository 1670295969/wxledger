"""Bounded read-only queries over one immutable generation."""

from __future__ import annotations

import base64
import hashlib
import heapq
import json
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .errors import BudgetError, CursorError, NotFoundError
from .models import Page
from .parse import article_shard, article_shard_name, message_bucket, message_shard_name
from .policy import check_private_file
from .store import current_generation, open_generation, generation_reader
from . import timewindow

MAX_PAGE_ITEMS = 200
MAX_PAGE_BYTES = 256_000
MAX_CURSOR_BYTES = 2048


def _connect(index_path: Path) -> sqlite3.Connection:
    from .security import memory_index
    connection = memory_index(index_path)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
    except BaseException:
        connection.close()
        raise
    return connection


META_SHARD = "meta"
FULL_SHARD = "index"
MESSAGES_SHARD = "messages"
ARTICLES_SHARD = "articles"


def _shard_path(generation_path: Path, shard: str) -> Path:
    """选分片文件。

    `meta` 分片是小库（只含元数据与消息窄投影），缺失时回退全量索引以兼容旧代；
    文件存在但损坏则直接报错，绝不静默降级到全量（否则会掩盖篡改并顶爆内存）。
    """
    if shard == META_SHARD:
        candidate = generation_path / "meta.sqlite.enc"
        if candidate.is_file():
            return candidate
    elif shard != FULL_SHARD:
        raise ValueError("未知索引分片")
    return generation_path / "index.sqlite.enc"


def _shard_paths(generation_path: Path, manifest: dict[str, Any], shard: str,
                 conversation_id: str | None = None,
                 stable_id: str | None = None) -> list[Path]:
    """把逻辑分片解析成实际文件列表。

    消息分片是按会话 id 连续切出的体积受控分片（v3）：每片带 ``[lo, hi]`` 边界，
    按会话查询只需命中覆盖该 id 的 1 片（跨片会话命中连续几片），跨会话/检索逐片
    解再归并。任一分片缺失即整体回退全量索引（保持旧代可读）；但若分片存在却解密
    失败，绝不静默换全量——那会掩盖篡改，也会把内存打回 GB 级。

    兼容旧布局：v2 的 ``bucket_shards``（会话哈希桶 + 桶内切块）与 v1 的固定哈希
    片仍可路由，只是新代不会再产出。

    文章分片按 stable_id 哈希切分：列表跨片归并，取正文按 stable_id 只解 1 片；
    旧代没有文章分片时回退元数据投影（v1 投影里还带着文章表）。
    """
    if shard == ARTICLES_SHARD:
        spec = manifest.get("article_shards")
        count = spec.get("count") if isinstance(spec, dict) else None
        if not isinstance(count, int) or count < 1:
            return [_shard_path(generation_path, META_SHARD)]
        paths = [generation_path / article_shard_name(index) for index in range(count)]
        if not all(path.is_file() for path in paths):
            return [_shard_path(generation_path, META_SHARD)]
        if stable_id is not None:
            return [paths[article_shard(stable_id, count)]]
        return paths
    if shard != MESSAGES_SHARD:
        return [_shard_path(generation_path, shard)]
    spec = manifest.get("message_shards")
    count = spec.get("count") if isinstance(spec, dict) else None
    if not isinstance(count, int) or count < 1:
        return [generation_path / "index.sqlite.enc"]
    paths = [generation_path / message_shard_name(index) for index in range(count)]
    if not all(path.is_file() for path in paths):
        return [generation_path / "index.sqlite.enc"]
    if conversation_id is not None:
        ranges = spec.get("ranges")
        if (isinstance(ranges, list) and len(ranges) == count
                and all(isinstance(item, list) and len(item) == 2 for item in ranges)):
            # v3 布局：每片记 [lo, hi]。分片数只有几十，线性扫边界比二分更不易错。
            selected = [index for index, (low, high) in enumerate(ranges)
                        if low <= conversation_id <= high]
            if selected:
                return [paths[index] for index in selected]
        bucket_shards = spec.get("bucket_shards")
        if isinstance(bucket_shards, list) and all(
                isinstance(value, int) and not isinstance(value, bool) for value in bucket_shards):
            # v2 布局：桶号由会话哈希确定，桶内分片是连续区间 [start, start+span)。
            bucket = message_bucket(conversation_id, len(bucket_shards))
            start = sum(bucket_shards[:bucket])
            span = bucket_shards[bucket]
            if span >= 1:
                return paths[start:start + span]
        else:
            # v1 布局（无桶表）：一个桶一片。
            return [paths[message_bucket(conversation_id, count)]]
    return paths


def _filters_hash(filters: dict[str, Any]) -> str:
    value = json.dumps(filters, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _decode_cursor(cursor: str, account_id: str, kind: str, filter_hash: str) -> dict[str, Any]:
    if not isinstance(cursor, str) or len(cursor.encode("utf-8")) > MAX_CURSOR_BYTES:
        raise CursorError("cursor 超出长度限制")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        value = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise CursorError("cursor 格式无效") from exc
    if (
        not isinstance(value, dict)
        or value.get("format") != 1
        or value.get("account_id") != account_id
        or value.get("kind") != kind
        or value.get("filter_hash") != filter_hash
        or not isinstance(value.get("generation"), str)
        or not isinstance(value.get("key"), list)
    ):
        raise CursorError("cursor 与账号、筛选条件或结果类型不匹配")
    return value


def _encode_cursor(account_id: str, generation: str, kind: str, filter_hash: str, key: list[Any]) -> str:
    value = {
        "format": 1,
        "account_id": account_id,
        "generation": generation,
        "kind": kind,
        "filter_hash": filter_hash,
        "key": key,
    }
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).decode("ascii").rstrip("=")


def _generation(
    store_dir: Path, account_id: str, cursor: str | None, kind: str, filter_hash: str
) -> tuple[str, Path, dict[str, Any], dict[str, Any] | None]:
    if cursor:
        value = _decode_cursor(cursor, account_id, kind, filter_hash)
        generation, path, manifest = open_generation(store_dir, account_id, value["generation"])
        return generation, path, manifest, value
    generation, path, manifest = current_generation(store_dir, account_id)
    return generation, path, manifest, None


def _after_condition(kind: str, key: list[Any], descending: bool = False) -> tuple[str, list[Any]]:
    try:
        if kind in {"messages", "search"} and len(key) == 2:
            timestamp, stable_id = int(key[0]), str(key[1])
            if descending:
                return "timestamp < ? OR (timestamp = ? AND stable_id < ?)", [timestamp, timestamp, stable_id]
            return "timestamp > ? OR (timestamp = ? AND stable_id > ?)", [timestamp, timestamp, stable_id]
        if kind == "contacts" and len(key) == 2:
            contact_id, stable_id = map(str, key)
            return "contact_id > ? OR (contact_id = ? AND stable_id > ?)", [contact_id, contact_id, stable_id]
        if kind == "sessions" and len(key) == 2:
            timestamp, stable_id = int(key[0]), str(key[1])
            return "last_timestamp < ? OR (last_timestamp = ? AND stable_id > ?)", [timestamp, timestamp, stable_id]
        if kind == "articles" and len(key) == 2:
            published, stable_id = key[0], str(key[1])
            # 两种方向下 NULL 都视为"最小"，SQLite 的差异只体现在排序位置：
            # 升序在最前、降序在最后。游标条件按同一假定推进，不重复也不漏行。
            if published is None:
                if descending:
                    return "published_at IS NOT NULL OR (published_at IS NULL AND stable_id < ?)", [stable_id]
                return "published_at IS NOT NULL OR (published_at IS NULL AND stable_id > ?)", [stable_id]
            published = int(published)
            if descending:
                return ("published_at < ? OR (published_at = ? AND stable_id < ?)"
                        " OR published_at IS NULL"), [published, published, stable_id]
            return "published_at > ? OR (published_at = ? AND stable_id > ?)", [published, published, stable_id]
        if kind in {"favorites", "favorites_search"} and len(key) == 2:
            saved_at, stable_id = int(key[0]), str(key[1])
            if descending:
                return "saved_at < ? OR (saved_at = ? AND stable_id < ?)", [saved_at, saved_at, stable_id]
            return "saved_at > ? OR (saved_at = ? AND stable_id > ?)", [saved_at, saved_at, stable_id]
    except (ValueError, TypeError) as exc:
        raise CursorError("cursor 排序位置无效") from exc
    raise CursorError("cursor 的排序位置无效")


def _apply_cursor(sql: str, kind: str, key: list[Any], descending: bool = False) -> tuple[str, list[Any]]:
    try:
        select_part, order_part = sql.rsplit(" ORDER BY ", 1)
    except ValueError as exc:
        raise ValueError("internal query has no stable order") from exc
    condition, params = _after_condition(kind, key, descending)
    joiner = " AND " if " WHERE " in select_part else " WHERE "
    return select_part + joiner + "(" + condition + ") ORDER BY " + order_part, params


def _page_bytes(items: list[dict[str, Any]], generation: str, status: str, cursor: str | None) -> int:
    """按 CLI/MCP 最保守的 ASCII 转义序列化整个分页信封。"""
    payload = {"items": items, "generation": generation, "next_cursor": cursor, "status": status}
    return len(json.dumps(payload, ensure_ascii=True).encode("utf-8"))


def _sortable(value: Any) -> tuple[int, Any]:
    """跨片归并的排序键：NULL 排最前（与 SQLite 默认 NULLS FIRST 一致），且不与数值混比。"""
    return (0, 0) if value is None else (1, value)


def _merge_rows(paths: list[Path], sql: str, params: list[Any], limit: int,
                key_from_row, descending: bool) -> list[dict[str, Any]]:
    """逐片解密后归并，内存峰值只与单分片相关，不随全库增长。

    每片各取 ``limit+1`` 行足以覆盖全局前 ``limit+1``：某一片在全局前 N 名里
    的占比不可能超过 N。行在连接关闭前转成 dict，避免跨连接持有 Row 对象；
    累积结果每轮立即裁剪回 ``limit+1``，否则 100+ 片 × 每片 21 行正文会把
    峰值重新堆起来（实测差 40MB）。
    """
    def sort_key(row):
        return tuple(_sortable(value) for value in key_from_row(row))

    keep = limit + 1
    collected: list[dict[str, Any]] = []
    for path in paths:
        connection = _connect(path)
        try:
            collected.extend(dict(row) for row in connection.execute(sql, params))
        finally:
            connection.close()
        if len(collected) > keep:
            collected = heapq.nlargest(keep, collected, key=sort_key) if descending \
                else heapq.nsmallest(keep, collected, key=sort_key)
    collected.sort(key=sort_key, reverse=descending)
    return collected[:keep]


@generation_reader
def _page(
    store_dir: Path,
    account_id: str,
    kind: str,
    filters: dict[str, Any],
    cursor: str | None,
    limit: int,
    sql: str,
    params: list[Any],
    key_from_row,
    transform,
    max_page_bytes: int = MAX_PAGE_BYTES,
    descending: bool = False,
    shard: str = META_SHARD,
    per_item_generation: bool = True,
) -> Page:
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit 必须是正整数")
    limit = min(limit, MAX_PAGE_ITEMS)
    filter_hash = _filters_hash(filters)
    generation, path, manifest, cursor_value = _generation(store_dir, account_id, cursor, kind, filter_hash)
    if cursor_value is not None:
        sql, cursor_params = _apply_cursor(sql, kind, cursor_value["key"], descending)
        params.extend(cursor_params)
    params.append(limit + 1)
    paths = _shard_paths(path, manifest, shard, conversation_id=filters.get("conversation_id"))
    if len(paths) == 1:
        connection = _connect(paths[0])
        try:
            rows = connection.execute(sql, params).fetchall()
        finally:
            connection.close()
    else:
        rows = _merge_rows(paths, sql, params, limit, key_from_row, descending)
    status = str(manifest.get("status", "partial"))
    has_more = len(rows) > limit
    visible = rows[:limit]
    output: list[dict[str, Any]] = []
    keys: list[list[Any]] = []
    used = 2  # 信封内 items 数组的括号与分隔符
    for position, row in enumerate(visible):
        item = transform(row)
        if per_item_generation:
            item["generation"] = generation
        item["content_untrusted"] = True
        encoded = json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) + used > max_page_bytes:
            if not output:
                # 首条即超预算：仍要下发（随后按字符收缩），是否续页取决于后面是否还有行。
                output.append(item)
                keys.append(key_from_row(row))
                has_more = position < len(rows) - 1
            else:
                # 当前行未下发，它本身即是待续记录，必须给出游标。
                has_more = True
            break
        output.append(item)
        keys.append(key_from_row(row))
        used += len(encoded) + 1

    def cursor_for(count: int) -> str | None:
        if not has_more or count <= 0:
            return None
        cursor = _encode_cursor(account_id, generation, kind, filter_hash, keys[count - 1])
        if len(cursor.encode("utf-8")) > MAX_CURSOR_BYTES:
            # 不得生成解码端必然拒绝的游标：宁可失败，也不静默截断结果。
            raise BudgetError("分页游标超出长度上限，拒绝返回不可用游标")
        return cursor

    while len(output) > 1 and _page_bytes(
        output, generation, status, cursor_for(len(output))
    ) > max_page_bytes:
        output.pop()
        keys.pop()
        has_more = True
    next_cursor = cursor_for(len(output)) if output else None
    if not _page_bytes(output, generation, status, next_cursor) <= max_page_bytes:
        if not output:
            raise BudgetError("分页响应预算无法容纳空页")
        content = output[0].get("content")
        if not isinstance(content, str) or not content:
            raise BudgetError("单条记录超过 MCP/CLI 响应预算")
        # 单条即超预算：按字符二分收缩正文，最大限度保留可读内容。
        output[0]["truncated"] = True
        low, high = 0, len(content)
        while low < high:
            middle = (low + high + 1) // 2
            output[0]["content"] = content[:middle]
            if _page_bytes(output, generation, status, next_cursor) <= max_page_bytes:
                low = middle
            else:
                high = middle - 1
        output[0]["content"] = content[:low]
        if _page_bytes(output, generation, status, next_cursor) > max_page_bytes:
            raise BudgetError("单条记录超过 MCP/CLI 响应预算")
    return Page(tuple(output), generation, next_cursor, status)


def list_contacts(store_dir: Path, account_id: str, limit: int = 100, cursor: str | None = None, *, max_page_bytes: int = MAX_PAGE_BYTES) -> Page:
    sql = "SELECT stable_id, account_id, generation, source, contact_id, display_name, kind FROM contacts ORDER BY contact_id, stable_id LIMIT ?"
    return _page(store_dir, account_id, "contacts", {}, cursor, limit, sql, [], lambda row: [row["contact_id"], row["stable_id"]], lambda row: dict(row), max_page_bytes)


def list_sessions(store_dir: Path, account_id: str, limit: int = 100, cursor: str | None = None, *, max_page_bytes: int = MAX_PAGE_BYTES) -> Page:
    sql = "SELECT stable_id, account_id, generation, source, contact_id, last_timestamp, unread_count FROM sessions ORDER BY last_timestamp DESC, stable_id LIMIT ?"
    return _page(store_dir, account_id, "sessions", {}, cursor, limit, sql, [], lambda row: [row["last_timestamp"], row["stable_id"]], lambda row: dict(row), max_page_bytes)


def get_messages(
    store_dir: Path,
    account_id: str,
    limit: int = 100,
    cursor: str | None = None,
    conversation_id: str | None = None,
    *,
    order: str = "asc",
    since: str | int | None = None,
    until: str | int | None = None,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> Page:
    if order not in {"asc", "desc"}:
        raise ValueError("order 只能是 asc 或 desc")
    descending = order == "desc"
    start, end = timewindow.parse_window(since, until)
    # order 与时间窗都参与筛选指纹：正序游标、旧时间窗游标都不能拿到别的结果集里继续用。
    filters = {"conversation_id": conversation_id, "order": order, "since": start, "until": end}
    direction = "DESC" if descending else "ASC"
    clauses: list[str] = []
    params: list[Any] = []
    if conversation_id is not None:
        clauses.append("conversation_id = ?")
        params.append(conversation_id)
    window_clauses, window_params = timewindow.conditions("timestamp", start, end)
    clauses.extend(window_clauses)
    params.extend(window_params)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT stable_id, account_id, generation, source, conversation_id, sender_id, timestamp, content "
        "FROM messages" + where + f" ORDER BY timestamp {direction}, stable_id {direction} LIMIT ?"
    )
    return _page(
        store_dir,
        account_id,
        "messages",
        filters,
        cursor,
        limit,
        sql,
        params,
        lambda row: [row["timestamp"], row["stable_id"]],
        lambda row: dict(row),
        max_page_bytes,
        descending=descending,
        shard=MESSAGES_SHARD,
    )


def search_messages(
    store_dir: Path,
    account_id: str,
    query: str,
    limit: int = 100,
    cursor: str | None = None,
    *,
    order: str = "asc",
    since: str | int | None = None,
    until: str | int | None = None,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> Page:
    if not isinstance(query, str) or not query or len(query.encode("utf-8")) > 1024:
        raise ValueError("search query 必须为 1..1024 UTF-8 字节")
    if order not in {"asc", "desc"}:
        raise ValueError("order 只能是 asc 或 desc")
    descending = order == "desc"
    start, end = timewindow.parse_window(since, until)
    escaped = query.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    # order 与时间窗都参与筛选指纹：正序游标、旧时间窗游标都不能拿到别的结果集里继续用。
    filters = {"query": query, "order": order, "since": start, "until": end}
    direction = "DESC" if descending else "ASC"
    clauses = ["content LIKE ? ESCAPE '!'"]
    params: list[Any] = [f"%{escaped}%"]
    window_clauses, window_params = timewindow.conditions("timestamp", start, end)
    clauses.extend(window_clauses)
    params.extend(window_params)
    sql = (
        "SELECT stable_id, account_id, generation, source, conversation_id, sender_id, timestamp, content "
        "FROM messages WHERE " + " AND ".join(clauses)
        + f" ORDER BY timestamp {direction}, stable_id {direction} LIMIT ?"
    )
    return _page(
        store_dir,
        account_id,
        "search",
        filters,
        cursor,
        limit,
        sql,
        params,
        lambda row: [row["timestamp"], row["stable_id"]],
        lambda row: dict(row),
        max_page_bytes,
        descending=descending,
        shard=MESSAGES_SHARD,
    )


ARTICLE_FIELDS = ("stable_id", "account_id", "generation", "source", "title",
                  "account_name", "published_at", "url")

# brief 投影：列表场景只回答「谁、什么时候、发了什么」。
# url（均值 207 字符）、source（61）、account_id 与 generation（跨行恒定）占单条
# 89% 的体积却不参与筛选与扫读；需要链接时按 stable_id 调 get_article 即可。
ARTICLE_BRIEF_FIELDS = ("stable_id", "title", "account_name", "published_at")

MAX_MATCH_TERMS = 12
MAX_MATCH_TERM_CHARS = 40


def _match_clause(match: str) -> tuple[str, list[str]]:
    """标题关键词 OR 组合；空格分词，按字面量匹配（不当通配符解释）。"""
    terms = [term for term in match.split() if term]
    if not terms:
        return "", []
    if len(terms) > MAX_MATCH_TERMS:
        terms = terms[:MAX_MATCH_TERMS]
    parts: list[str] = []
    params: list[str] = []
    for term in terms:
        if len(term) > MAX_MATCH_TERM_CHARS:
            raise ValueError(f"match 单个关键词不得超过 {MAX_MATCH_TERM_CHARS} 字符")
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        parts.append("title LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")
    return "(" + " OR ".join(parts) + ")", params


def _account_clause(account: str) -> tuple[str, list[str]]:
    """公众号过滤：逗号分隔的精确 id 列表，前缀 `!` 表示排除。"""
    include: list[str] = []
    exclude: list[str] = []
    for raw in account.split(","):
        item = raw.strip()
        if not item:
            continue
        if item.startswith("!"):
            if len(item) > 1:
                exclude.append(item[1:])
        else:
            include.append(item)
    clauses: list[str] = []
    params: list[str] = []
    if include:
        clauses.append("account_name IN (" + ",".join("?" * len(include)) + ")")
        params.extend(include)
    if exclude:
        clauses.append("account_name NOT IN (" + ",".join("?" * len(exclude)) + ")")
        params.extend(exclude)
    if not clauses:
        return "", []
    return "(" + " AND ".join(clauses) + ")", params


def account_titles(store_dir: Path, account_id: str) -> dict[str, str]:
    """`gh_xxx` → 公众号名称。联系人表在 meta 分片里，实测 517 条约 0.07s。

    必须在已持有读锁的安全上下文内调用（由 `_page` 的装饰器保证）。
    回填失败不得影响主查询：拿不到名字就返回空表，让上层退回原始 id。
    """
    try:
        _, path, manifest = current_generation(store_dir, account_id)
        connection = _connect(_shard_path(path, META_SHARD))
    except (sqlite3.Error, OSError):
        return {}
    try:
        rows = connection.execute(
            "SELECT contact_id, display_name FROM contacts WHERE contact_id LIKE 'gh\\_%' ESCAPE '\\'"
        ).fetchall()
        return {row["contact_id"]: row["display_name"] for row in rows}
    except sqlite3.Error:
        return {}
    finally:
        connection.close()


def list_articles(
    store_dir: Path,
    account_id: str,
    limit: int = 100,
    cursor: str | None = None,
    *,
    since: str | int | None = None,
    until: str | int | None = None,
    account: str | None = None,
    match: str | None = None,
    order: str = "asc",
    brief: bool = False,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> Page:
    """列出公众号文章。

    `order='desc'` 便于「最近更新」场景；NULL 发布时间按 SQLite 语义排在末尾
    （升序在最前），游标条件对两种方向分别处理，不会漏行。
    """
    if order not in {"asc", "desc"}:
        raise ValueError("order 只能是 asc 或 desc")
    descending = order == "desc"
    start, end = timewindow.parse_window(since, until)
    # 筛选指纹必须覆盖所有影响结果集与投影的条件，否则换条件复用游标会串页。
    filters = {"since": start, "until": end, "account": account, "match": match,
               "order": order, "brief": bool(brief)}
    clauses, params = timewindow.conditions("published_at", start, end)
    if account:
        clause, values = _account_clause(account)
        if clause:
            clauses.append(clause)
            params.extend(values)
    if match:
        clause, values = _match_clause(match)
        if clause:
            clauses.append(clause)
            params.extend(values)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    direction = "DESC" if descending else "ASC"
    fields = ARTICLE_BRIEF_FIELDS if brief else ARTICLE_FIELDS
    sql = (
        "SELECT " + ",".join(fields) + " FROM articles" + where
        + f" ORDER BY published_at {direction}, stable_id {direction} LIMIT ?"
    )
    # 号名回填按需触发：只在真有行要输出时才去解 meta 分片，空结果零开销。
    titles: dict[str, str] | None = None

    def transform(row) -> dict[str, Any]:
        nonlocal titles
        item = dict(row)
        name = item.get("account_name")
        if isinstance(name, str):
            if titles is None:
                titles = account_titles(store_dir, account_id)
            # 附加号名而非替换原 id：id 仍是稳定主键，号名可能被改名覆盖。
            item["account_title"] = titles.get(name, name)
        return item

    return _page(store_dir, account_id, "articles", filters, cursor, limit, sql, params,
                 lambda row: [row["published_at"], row["stable_id"]], transform,
                 max_page_bytes, descending=descending, shard=ARTICLES_SHARD,
                 # brief 是列表场景的瘦身投影：分页信封已带 generation，
                 # 每行重复一遍纯粹是浪费（29 字符 × 行数）。
                 per_item_generation=not brief)


FAVORITE_FIELDS = ("stable_id", "account_id", "generation", "source", "local_id", "kind",
                   "saved_at", "title", "description", "url", "account_name", "source_type")


def list_favorites(
    store_dir: Path,
    account_id: str,
    limit: int = 100,
    cursor: str | None = None,
    *,
    kind: int | None = None,
    order: str = "desc",
    since: str | int | None = None,
    until: str | int | None = None,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> Page:
    """列出收藏。默认按收藏时间倒序（最近收藏在前）。

    收藏原文（content）不在这里返回：单条可达数十 KB，列表场景只需要标题与链接；
    需要原文用 export。kind 对应微信 favitem 的 type（5=文章/链接，2=图片，8=文件，
    1=文本），未知类型照常返回，不丢弃。
    """
    if order not in {"asc", "desc"}:
        raise ValueError("order 只能是 asc 或 desc")
    if kind is not None and (type(kind) is not int or kind < 0):
        raise ValueError("kind 必须是非负整数")
    descending = order == "desc"
    start, end = timewindow.parse_window(since, until)
    # kind/order/时间窗都进筛选指纹：换筛选条件或换方向的游标必须被拒绝。
    filters = {"kind": kind, "order": order, "since": start, "until": end}
    direction = "DESC" if descending else "ASC"
    clauses: list[str] = []
    params: list[Any] = []
    if kind is not None:
        clauses.append("kind = ?")
        params.append(kind)
    window_clauses, window_params = timewindow.conditions("saved_at", start, end)
    clauses.extend(window_clauses)
    params.extend(window_params)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        "SELECT " + ",".join(FAVORITE_FIELDS) + " FROM favorites" + where
        + f" ORDER BY saved_at {direction}, stable_id {direction} LIMIT ?"
    )
    return _page(
        store_dir,
        account_id,
        "favorites",
        filters,
        cursor,
        limit,
        sql,
        params,
        lambda row: [row["saved_at"], row["stable_id"]],
        lambda row: dict(row),
        max_page_bytes,
        descending=descending,
    )


def search_favorites(
    store_dir: Path,
    account_id: str,
    query: str,
    limit: int = 100,
    cursor: str | None = None,
    *,
    order: str = "desc",
    since: str | int | None = None,
    until: str | int | None = None,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> Page:
    """在收藏的标题、摘要、链接里搜。原文 XML 不参与匹配（不是正文，且会放大误命中）。"""
    if not isinstance(query, str) or not query or len(query.encode("utf-8")) > 1024:
        raise ValueError("search query 必须为 1..1024 UTF-8 字节")
    if order not in {"asc", "desc"}:
        raise ValueError("order 只能是 asc 或 desc")
    descending = order == "desc"
    start, end = timewindow.parse_window(since, until)
    escaped = query.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    pattern = f"%{escaped}%"
    filters = {"query": query, "order": order, "since": start, "until": end}
    direction = "DESC" if descending else "ASC"
    clauses = ["(title LIKE ? ESCAPE '!' OR coalesce(description,'') LIKE ? ESCAPE '!'"
               " OR coalesce(url,'') LIKE ? ESCAPE '!')"]
    params: list[Any] = [pattern, pattern, pattern]
    window_clauses, window_params = timewindow.conditions("saved_at", start, end)
    clauses.extend(window_clauses)
    params.extend(window_params)
    sql = (
        "SELECT " + ",".join(FAVORITE_FIELDS) + " FROM favorites WHERE " + " AND ".join(clauses)
        + f" ORDER BY saved_at {direction}, stable_id {direction} LIMIT ?"
    )
    return _page(
        store_dir,
        account_id,
        "favorites_search",
        filters,
        cursor,
        limit,
        sql,
        params,
        lambda row: [row["saved_at"], row["stable_id"]],
        lambda row: dict(row),
        max_page_bytes,
        descending=descending,
    )


def _article_counts(paths: list[Path], start, end) -> tuple[int, int, int, int]:
    """跨文章分片聚合计数：count 求和、公众号去重取并集。

    文章表里混着系统通知（notifymessage）、群聊转发、openim 等条目，它们的会话 id
    不是 gh_ 开头；公众号口径只认 gh_ 前缀，其余单列计数。
    """
    window, params = timewindow.conditions("published_at", start, end)
    official_where = " WHERE " + " AND ".join([*window, "account_name LIKE 'gh_%'"])
    other_where = " WHERE " + " AND ".join([*window, "account_name NOT LIKE 'gh_%'"])
    count, excluded, total = 0, 0, 0
    accounts: set[str] = set()
    for path in paths:
        connection = _connect(path)
        try:
            count += int(connection.execute(
                "SELECT count(*) FROM articles" + official_where, params).fetchone()[0])
            accounts.update(name for (name,) in connection.execute(
                "SELECT DISTINCT account_name FROM articles" + official_where, params))
            excluded += int(connection.execute(
                "SELECT count(*) FROM articles" + other_where, params).fetchone()[0])
            total += int(connection.execute(
                "SELECT count(*) FROM articles WHERE account_name LIKE 'gh_%'").fetchone()[0])
        finally:
            connection.close()
    return count, len(accounts), excluded, total


@generation_reader
def summarize(
    store_dir: Path,
    account_id: str,
    since: str | int | None = None,
    until: str | int | None = None,
    *,
    max_page_bytes: int = MAX_PAGE_BYTES,
) -> dict[str, Any]:
    """按时间窗聚合计数：只回数字，不回任何正文。

    时间列固定为内部常量（messages.timestamp / articles.published_at /
    sessions.last_timestamp / favorites.saved_at），contacts 没有时间列因此不参与区间统计。
    """
    if type(max_page_bytes) is not int or not 1 <= max_page_bytes <= MAX_PAGE_BYTES:
        raise BudgetError("统计响应预算无效")
    start, end = timewindow.parse_window(since, until)
    generation, path, manifest = current_generation(store_dir, account_id)
    meta_path = _shard_path(path, META_SHARD)
    # 元数据分片只保留消息的时间/会话/发送者窄表；旧代没有该分片时退回全量表名。
    message_table = "message_index" if meta_path.name == "meta.sqlite.enc" else "messages"
    connection = _connect(meta_path)
    try:
        message_clauses, message_params = timewindow.conditions("timestamp", start, end)
        message_where = (" WHERE " + " AND ".join(message_clauses)) if message_clauses else ""
        messages = connection.execute(
            f"SELECT count(*), count(DISTINCT conversation_id), count(DISTINCT sender_id) FROM {message_table}"
            + message_where, message_params
        ).fetchone()
        session_clauses, session_params = timewindow.conditions("last_timestamp", start, end)
        session_where = (" WHERE " + " AND ".join(session_clauses)) if session_clauses else ""
        sessions = connection.execute(
            "SELECT count(*) FROM sessions" + session_where, session_params
        ).fetchone()
        favorite_clauses, favorite_params = timewindow.conditions("saved_at", start, end)
        favorite_where = (" WHERE " + " AND ".join(favorite_clauses)) if favorite_clauses else ""
        favorites = connection.execute(
            "SELECT count(*), count(DISTINCT kind) FROM favorites" + favorite_where, favorite_params
        ).fetchone()
        meta_totals = connection.execute(
            f"SELECT (SELECT count(*) FROM {message_table}),"
            " (SELECT count(*) FROM sessions),"
            " (SELECT count(*) FROM favorites)"
        ).fetchone()
    finally:
        connection.close()
    # 文章独立分片：逐片统计后聚合（count 求和、公众号取并集），峰值只与单片相关。
    articles, article_accounts, excluded, article_total = _article_counts(
        _shard_paths(path, manifest, ARTICLES_SHARD), start, end)
    result: dict[str, Any] = {
        "window": {
            "since": start,
            "until": end,
            "since_iso": timewindow.iso(start),
            "until_iso": timewindow.iso(end),
        },
        "messages": {"count": int(messages[0]), "conversations": int(messages[1]), "senders": int(messages[2])},
        "articles": {"count": articles, "accounts": article_accounts,
                     "excluded_non_official": excluded},
        "sessions": {"active_in_window": int(sessions[0])},
        "favorites": {"count": int(favorites[0]), "kinds": int(favorites[1])},
        "indexed_totals": {"messages": int(meta_totals[0]), "articles": article_total,
                           "sessions": int(meta_totals[1]), "favorites": int(meta_totals[2])},
        "time_fields": {"messages": "timestamp", "articles": "published_at",
                        "sessions": "last_timestamp", "favorites": "saved_at"},
        "scope": "indexed_only",
        "generation": generation,
        "snapshot_status": str(manifest.get("status", "partial")),
    }
    if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > max_page_bytes:
        raise BudgetError("统计结果超过响应预算")
    return result


@generation_reader
def get_article(store_dir: Path, account_id: str, stable_id: str, *,
                max_response_bytes: int = MAX_PAGE_BYTES,
                max_content_bytes: int = 240_000) -> dict[str, Any]:
    if (type(max_response_bytes) is not int or not 1 <= max_response_bytes <= MAX_PAGE_BYTES
            or type(max_content_bytes) is not int or not 1 <= max_content_bytes <= MAX_PAGE_BYTES):
        raise BudgetError("文章响应预算无效")
    generation, path, manifest = current_generation(store_dir, account_id)
    connection = _connect(_shard_paths(path, manifest, ARTICLES_SHARD, stable_id=stable_id)[0])
    fields = ("stable_id", "account_id", "generation", "source", "title", "account_name", "published_at", "url")
    text_fields = tuple(field for field in fields if field != "published_at")
    try:
        lengths = connection.execute(
            "SELECT " + ",".join(f"length(CAST(coalesce({field},'') AS BLOB))" for field in text_fields)
            + ",length(CAST(content AS BLOB)) FROM articles WHERE stable_id=?", (stable_id,)
        ).fetchone()
        if lengths is None:
            raise NotFoundError("没有找到本地文章索引")
        if sum(lengths[:-1]) > max_response_bytes:
            raise BudgetError("文章非正文元数据超过响应预算")
        content_size = lengths[-1]
        allowance = min(max_content_bytes, max_response_bytes)
        row = connection.execute(
            "SELECT " + ",".join(fields) + ",substr(CAST(content AS BLOB),1,?) AS content FROM articles WHERE stable_id=?",
            (allowance, stable_id),
        ).fetchone()
    finally:
        connection.close()
    result = dict(row)
    if isinstance(result["content"], bytes):
        result["content"] = result["content"].decode("utf-8", errors="ignore")
    result["content_untrusted"] = True
    result["body_status"] = "available_local" if content_size else "missing_local_body"
    result["network_fetch"] = "disabled"
    result["generation"] = generation
    result["snapshot_status"] = manifest.get("status", "partial")

    def response_size():
        # ASCII转义及默认分隔符保守覆盖CLI和MCP的完整JSON结果。
        return len(json.dumps(result, ensure_ascii=True).encode("utf-8"))

    content = result["content"]
    if content_size is not None and content_size > len((content or "").encode("utf-8")):
        result["content_truncated"] = True
    if response_size() <= max_response_bytes:
        return result
    if not isinstance(content, str):
        raise BudgetError("文章非正文元数据超过响应预算")
    result["content"] = ""
    result["content_truncated"] = True
    if response_size() > max_response_bytes:
        raise BudgetError("文章非正文元数据超过响应预算")
    low, high = 0, len(content)
    while low < high:
        middle = (low + high + 1) // 2
        result["content"] = content[:middle]
        if response_size() <= max_response_bytes:
            low = middle
        else:
            high = middle - 1
    result["content"] = content[:low]
    return result
