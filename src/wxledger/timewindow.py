"""把人类可读的时间输入规范成 epoch 秒区间（since 含、until 不含）。

只做输入规范化，不碰存储：解析结果最终拼进 SQL 的 ``>=`` / ``<`` 条件，
时间列名由调用方以内部常量传入，绝不来自用户输入。
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# 允许 epoch 秒、ISO 日期/时间、以及少量固定别名；不做自然语言猜测。
_RELATIVE = re.compile(r"^(\d+)([smhd])$")
_EPOCH = re.compile(r"^-?\d{1,12}$")
_NAMED = {
    "now": "now",
    "今天": "today",
    "今日": "today",
    "today": "today",
    "昨天": "yesterday",
    "yesterday": "yesterday",
    "明天": "tomorrow",
    "tomorrow": "tomorrow",
}
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
MAX_REASONABLE_EPOCH = 4102444800  # 2100-01-01，超出即视为输入错误


def _now() -> datetime:
    return datetime.now().astimezone()


def _midnight(offset_days: int = 0) -> datetime:
    moment = _now().replace(hour=0, minute=0, second=0, microsecond=0)
    return moment + timedelta(days=offset_days)


def parse_point(value: str | int | None, *, name: str = "time") -> int | None:
    """解析单个时间点；None/空串原样返回 None（表示不设边界）。"""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{name} 不是有效时间")
    if isinstance(value, int):
        point = value
    elif isinstance(value, float):
        if not value.is_integer():
            raise ValueError(f"{name} 不是有效时间")
        point = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        lowered = text.lower()
        if lowered in _NAMED:
            alias = _NAMED[lowered]
            if alias == "now":
                point = int(_now().timestamp())
            elif alias == "today":
                point = int(_midnight().timestamp())
            elif alias == "yesterday":
                point = int(_midnight(-1).timestamp())
            else:
                point = int(_midnight(1).timestamp())
        elif _EPOCH.match(text):
            point = int(text)
        elif _RELATIVE.match(lowered):
            amount, unit = _RELATIVE.match(lowered).groups()
            # 相对时间必须对齐到分钟再返回：`7d`/`24h` 若带上微秒，同一轮分页里
            # 第二页算出的窗口比第一页早零点几秒，窗口进入筛选指纹后游标必然失配
            # （实测第 2 页直接报 cursor 与筛选条件不匹配）。对齐后同一分钟内
            # 多次调用得到同一 epoch，且对 1d 以上粒度最多偏 59 秒，无实际影响。
            point = int(_now().timestamp()) - int(amount) * _UNIT_SECONDS[unit]
            point -= point % 60
        else:
            point = _parse_iso(text, name)
    else:
        raise ValueError(f"{name} 不是有效时间")

    if not 0 <= point <= MAX_REASONABLE_EPOCH:
        raise ValueError(f"{name} 超出可接受范围")
    return point


def _parse_iso(text: str, name: str) -> int:
    normalized = text.replace("/", "-").replace(" ", "T", 1) if "T" not in text and " " in text else text
    try:
        moment = datetime.fromisoformat(normalized)
    except ValueError:
        raise ValueError(f"{name} 需为 ISO 日期/时间、epoch 秒或 today/yesterday/7d 这类写法") from None
    if moment.tzinfo is None:
        # 无时区视为本机时区，避免 UTC 偏移带来的跨日误判。
        moment = moment.astimezone()
    return int(moment.timestamp())


def parse_window(since: str | int | None = None, until: str | int | None = None) -> tuple[int | None, int | None]:
    start = parse_point(since, name="since")
    end = parse_point(until, name="until")
    if start is not None and end is not None and end <= start:
        raise ValueError("until 必须晚于 since")
    return start, end


def conditions(column: str, start: int | None, end: int | None) -> tuple[list[str], list[int]]:
    """生成区间条件片段；column 只能由调用方以字面量传入。"""
    if not column.isidentifier():
        raise ValueError("时间列名无效")
    clauses: list[str] = []
    params: list[int] = []
    if start is not None:
        clauses.append(f"{column} >= ?")
        params.append(start)
    if end is not None:
        clauses.append(f"{column} < ?")
        params.append(end)
    return clauses, params


def iso(point: int | None) -> str | None:
    if point is None:
        return None
    return datetime.fromtimestamp(point, tz=timezone.utc).astimezone().isoformat()
