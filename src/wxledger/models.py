"""Stable domain records shared by parsing, queries and adapters."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Account:
    account_id: str
    db_dir: str
    data_root: str
    source_mode: str = "offline"


@dataclass(frozen=True)
class Message:
    stable_id: str
    account_id: str
    generation: str
    source: str
    conversation_id: str
    sender_id: str
    timestamp: int
    content: str


@dataclass(frozen=True)
class Contact:
    stable_id: str
    account_id: str
    generation: str
    source: str
    contact_id: str
    display_name: str
    kind: str


@dataclass(frozen=True)
class Session:
    stable_id: str
    account_id: str
    generation: str
    source: str
    contact_id: str
    last_timestamp: int
    unread_count: int | None


@dataclass(frozen=True)
class Article:
    stable_id: str
    account_id: str
    generation: str
    source: str
    title: str
    account_name: str
    published_at: int | None
    url: str | None
    content: str | None


@dataclass(frozen=True)
class Favorite:
    """微信收藏（favorite.db/fav_db_item）。

    ``content`` 保存原始 favitem XML：微信端没有版本的字段解释，保留原文才能回溯；
    标题/摘要/链接是解析结果，解析不出来就留空，绝不编造。
    """

    stable_id: str
    account_id: str
    generation: str
    source: str
    local_id: int
    kind: int
    saved_at: int
    title: str
    description: str | None
    url: str | None
    account_name: str | None
    source_type: str | None
    content: str


@dataclass(frozen=True)
class Page:
    items: tuple[dict[str, Any], ...]
    generation: str | None
    next_cursor: str | None
    status: str = "complete"


def jsonable(value: Any) -> Any:
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    if isinstance(value, (tuple, list)):
        return [jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    return value
