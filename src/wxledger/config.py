"""显式、严格的运行配置；不读取应用配置或凭据。"""

from __future__ import annotations

import json
import math
import os
import platform
import stat
from dataclasses import dataclass, fields
from pathlib import Path

from .errors import ConfigurationError
from .policy import checked_path


@dataclass(frozen=True)
class RuntimeConfig:
    root: Path | None = None
    store_dir: Path | None = None
    export_dir: Path | None = None
    account_id: str | None = None
    source_mode: str = "offline"
    sync_strategy: str = "incremental"
    # 活动源冻结：把全部数据库与 WAL 复制成静态副本后再刷新，不需要停止微信写入。
    snapshot_attempts: int = 3
    snapshot_retry_seconds: float = 0.5
    snapshot_dir: Path | None = None
    max_database_count: int = 128
    max_source_bytes: int = 8 * 1024 * 1024 * 1024
    max_records_per_database: int = 50_000
    max_total_records: int = 250_000
    max_text_bytes: int = 128 * 1024 * 1024
    default_page_size: int = 100
    max_page_size: int = 200
    max_page_bytes: int = 256_000
    max_article_bytes: int = 240_000
    max_export_records: int = 100_000
    max_export_bytes: int = 64 * 1024 * 1024
    watch_poll_seconds: float = 2.0
    watch_debounce_seconds: float = 2.0
    watch_min_interval_seconds: float = 5.0
    watch_content_check_seconds: float = 300.0
    watch_retry_count: int = 3
    watch_backoff_seconds: float = 2.0
    watch_max_backoff_seconds: float = 60.0
    watch_initial_refresh: bool = True
    watch_max_cycles: int = 0
    retention_enabled: bool = False
    retention_keep_generations: int = 3
    retention_grace_seconds: float = 86400.0
    # 消息正文分片：分桶数（会话哈希）与单分片目标体积。
    # 0/1 分桶表示不分片（查询退化为整库解密）。分片是派生投影，跨片查询逐片
    # 解密后归并，单次查询内存 ≈ 2×单分片体积，与全库体积解耦。
    message_shards: int = 16
    message_shard_bytes: int = 8 * 1024 * 1024
    # 文章分片数：公众号列表/取正文按 stable_id 哈希路由，列表跨片归并。
    # 文章行大小均匀，固定片数即可；片数属布局身份，改配置触发全量重建。
    article_shards: int = 16

    def __post_init__(self):
        for field in fields(self):
            name, value = field.name, getattr(self, field.name)
            if name in {"root", "store_dir", "export_dir", "snapshot_dir"}:
                if value is not None and not isinstance(value, Path):
                    raise ConfigurationError(f"{name} 必须为路径")
            elif name == "account_id":
                if value is not None and (not isinstance(value, str) or not value or len(value.encode()) > 1024):
                    raise ConfigurationError("account_id 必须为非空短字符串")
            elif name == "source_mode":
                validate_source_mode(value)
            elif name == "sync_strategy":
                if not isinstance(value, str) or value not in {"incremental", "full"}:
                    raise ConfigurationError("sync_strategy 仅支持 incremental 或 full")
            elif name in {"watch_initial_refresh", "retention_enabled"}:
                if type(value) is not bool:
                    raise ConfigurationError(f"{name} 必须为布尔值")
            else:
                low, high = _RANGES[name]
                expected_int = type(field.default) is int
                if (type(value) is not int if expected_int else type(value) not in (int, float)):
                    raise ConfigurationError(f"{name} 数值类型无效")
                if not low <= value <= high or not math.isfinite(value):
                    raise ConfigurationError(f"{name} 超出允许范围 {low}..{high}")
        if self.default_page_size > self.max_page_size:
            raise ConfigurationError("default_page_size 不能超过 max_page_size")
        if self.watch_backoff_seconds > self.watch_max_backoff_seconds:
            raise ConfigurationError("watch_backoff_seconds 不能超过最大退避")


# 协议响应、解析器和导出安全上限不能通过配置放宽；允许缩小预算。
# 记录预算的上限按真实 4.x 数据集校准：单库实测 161,085 条消息、全账号 236,319 条，
# 原上限（单库 5 万 / 全量 25 万）会让合法数据无法索引，因此放宽到 1M / 2M。
_RANGES = {
    "max_database_count": (1, 128), "max_source_bytes": (1, 8 * 1024**3),
    "max_records_per_database": (1, 1_000_000), "max_total_records": (1, 2_000_000),
    "max_text_bytes": (1, 2 * 1024**3), "default_page_size": (1, 200),
    "max_page_size": (1, 200), "max_page_bytes": (4096, 256_000),
    "max_article_bytes": (1, 240_000), "max_export_records": (1, 1_000_000),
    "max_export_bytes": (1, 2 * 1024**3), "snapshot_attempts": (1, 10),
    "snapshot_retry_seconds": (0, 60), "watch_poll_seconds": (0.05, 86400),
    "watch_debounce_seconds": (0, 86400), "watch_min_interval_seconds": (0, 86400),
    "watch_content_check_seconds": (0.05, 604800), "watch_retry_count": (0, 100),
    "watch_backoff_seconds": (0.05, 86400), "watch_max_backoff_seconds": (0.05, 86400),
    "watch_max_cycles": (0, 10_000_000), "retention_keep_generations": (1, 10000),
    "retention_grace_seconds": (0, 315360000), "message_shards": (0, 256),
    # 单片目标体积：小于 256KiB 会让分片数膨胀（每片都是一个 SQLite 文件），
    # 大于 512MiB 则失去「峰值受控」的意义。
    "message_shard_bytes": (256 * 1024, 512 * 1024**2),
    "article_shards": (1, 256),
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError("JSON 配置含重复键")
        result[key] = value
    return result


def load_config(path: Path | None = None, **overrides) -> RuntimeConfig:
    values = {}
    names = {field.name for field in fields(RuntimeConfig)}
    if path is not None:
        try:
            path = checked_path(path)
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
                raise ConfigurationError("配置必须为不超过 64 KiB 的无硬链接普通文件")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                actual = os.fstat(source.fileno())
                if not os.path.samestat(info, actual) or actual.st_nlink != 1:
                    raise ConfigurationError("读取期间配置文件已变化")
                data = source.read(65537)
            if len(data) > 65536:
                raise ConfigurationError("配置文件超过大小上限")
            values = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                                parse_constant=lambda _: (_ for _ in ()).throw(ConfigurationError("配置不允许 NaN 或 Infinity")))
        except (OSError, ValueError, RecursionError) as exc:
            raise ConfigurationError("无法读取有效 JSON 配置") from exc
        if not isinstance(values, dict) or set(values) - names:
            raise ConfigurationError("JSON 配置必须是仅含已知键的对象；不接受密钥字段")
        # 配置本身也必须有效，不能用 CLI 覆盖来掩盖非法字段。
        converted = dict(values)
        for name in ("root", "store_dir", "export_dir", "snapshot_dir"):
            if name in converted:
                value = converted[name]
                if not isinstance(value, str) or not value:
                    raise ConfigurationError(f"{name} 必须为非空路径字符串")
                candidate = Path(value).expanduser()
                converted[name] = checked_path(candidate if candidate.is_absolute() else path.parent / candidate)
        RuntimeConfig(**converted)
        values = converted
    if set(overrides) - names:
        raise ConfigurationError("未知 CLI 配置项")
    for name, value in overrides.items():
        if value is not None:
            values[name] = checked_path(Path(value)) if name in {"root", "store_dir", "export_dir", "snapshot_dir"} else value
    return RuntimeConfig(**values)


def default_store_dir() -> Path:
    system = platform.system().lower()
    if system == "windows":
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            raise ConfigurationError("LOCALAPPDATA 未设置，请显式指定 --store")
        return Path(base) / "wxledger"
    if system == "darwin":
        return Path.home() / "Library" / "Application Support" / "wxledger"
    base = os.environ.get("XDG_STATE_HOME")
    return Path(base) / "wxledger" if base else Path.home() / ".local" / "state" / "wxledger"


def default_export_dir(store_dir: Path) -> Path:
    return store_dir / "exports"


def validate_source_mode(mode: str) -> str:
    if not isinstance(mode, str) or mode not in {"offline", "staged", "live"}:
        raise ConfigurationError("source_mode 仅支持 offline、staged 或 live")
    if mode == "live":
        raise ConfigurationError("活动源不支持快照。请停止写入并使用 offline，或提供不再变化的 staged 源。")
    return mode
