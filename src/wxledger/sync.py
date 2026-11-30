"""静态源变化检测；观察到静默不构成停写保证。"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import time
from pathlib import Path

from .discovery import database_files
from .errors import BudgetError, SnapshotError, WxLocalError
from .policy import checked_path


def _version(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def source_directory_identity(account):
    path = checked_path(Path(account.db_dir))
    try:
        info = path.lstat()
    except OSError as exc:
        raise SnapshotError("授权数据库目录不存在或不可访问") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise SnapshotError("授权数据库根不是普通目录")
    return (info.st_dev, info.st_ino)


def source_fingerprint(account, config, *, content=False):
    directory_identity = source_directory_identity(account)
    entries = []
    total = 0
    databases = database_files(account)
    if len(databases) > config.max_database_count:
        raise BudgetError("源数据库数量超过预算")
    for relative, database in databases:
        for suffix in ("", "-wal", "-journal"):
            path = checked_path(Path(str(database) + suffix))
            try:
                info = path.lstat()
            except FileNotFoundError:
                if suffix:
                    entries.append((relative + suffix, None))
                    continue
                raise SnapshotError("源数据库在枚举期间消失") from None
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise SnapshotError("源数据库及 sidecar 必须为无硬链接普通文件")
            if suffix == "-journal":
                raise SnapshotError("源存在 rollback journal，拒绝建立静态快照")
            total += info.st_size
            if total > config.max_source_bytes:
                raise BudgetError("源文件总量超过预算")
            digest = None
            if content:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as source:
                    opened = os.fstat(source.fileno())
                    if _version(info) != _version(opened):
                        raise SnapshotError("源在读取前发生变化")
                    hasher = hashlib.sha256()
                    remaining = info.st_size
                    while remaining:
                        block = source.read(min(1024 * 1024, remaining))
                        if not block:
                            raise SnapshotError("源在读取期间截断")
                        hasher.update(block)
                        remaining -= len(block)
                    if source.read(1) or _version(info) != _version(os.fstat(source.fileno())):
                        raise SnapshotError("源在读取期间发生变化")
                    digest = hasher.hexdigest()
                if _version(info) != _version(checked_path(path).lstat()):
                    raise SnapshotError("源在读取后发生变化")
            entries.append((relative + suffix, _version(info), digest))
    # 第二次枚举捕获跨库新增、删除及较早读取文件的变化。
    if content:
        metadata = source_fingerprint(account, config, content=False)
        expected = [(entry[0], entry[1], None) if len(entry) == 3 else entry for entry in entries]
        if metadata != expected:
            raise SnapshotError("源整体在指纹检查期间发生变化")
    if source_directory_identity(account) != directory_identity:
        raise SnapshotError("授权数据库目录在检查期间被替换")
    return entries


def fingerprint_id(entries):
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def watch(service, *, once=False, stop_event=None, emit=None, clock=time.monotonic,
          snapshot=False):
    """有界重试、可取消调度；max_cycles 统计观察周期而非成功刷新次数。

    ``snapshot=True`` 时每轮先冻结活动源为静态副本，源持续写入也不影响该轮
    generation；变化检测仍对原始授权根做，保证不会漏掉源更新。
    """
    stop = stop_event if stop_event is not None else threading.Event()
    config = service.config
    account = service._account(source_mode=config.source_mode)
    emit = emit or (lambda event: None)
    previous = None
    pending = config.watch_initial_refresh or once
    changed_at = clock()
    last_attempt = float("-inf")
    last_content = clock()
    next_retry = float("-inf")
    failures = 0
    cycles = 0
    while not stop.is_set():
        now = clock()
        if failures and now < next_retry:
            cycles += 1
            if once or config.watch_max_cycles and cycles >= config.watch_max_cycles:
                break
            stop.wait(config.watch_poll_seconds)
            continue
        if failures > config.watch_retry_count:
            failures = 0
        try:
            metadata = source_fingerprint(account, config)
            if metadata != previous:
                if previous is not None or config.watch_initial_refresh or once:
                    pending = True
                    changed_at = now
                    failures = 0
                    next_retry = float("-inf")
                previous = metadata
            periodic = now - last_content >= config.watch_content_check_seconds
            ready = pending and now - changed_at >= config.watch_debounce_seconds
            due = (ready or (periodic and not pending) or once) and now >= next_retry and now - last_attempt >= config.watch_min_interval_seconds
            # initial=false 首周期仅建立基线，不刷新。
            if cycles == 0 and not config.watch_initial_refresh and not once:
                due = False
                last_content = now
            if due and failures <= config.watch_retry_count:
                last_attempt = now
                result = service.refresh(source_mode=config.source_mode, snapshot=snapshot)
                emit({"event": "refresh", **result})
                pending = False
                failures = 0
                next_retry = float("-inf")
                last_content = clock()
        except Exception as exc:
            failures += 1
            emit({"event": "error", "error": exc.code if isinstance(exc, WxLocalError) else "source_unavailable",
                  "retry_exhausted": failures > config.watch_retry_count})
            pending = True
            last_attempt = now
            next_retry = now + min(config.watch_max_backoff_seconds, config.watch_backoff_seconds * 2 ** min(failures - 1, 30))
            if failures > config.watch_retry_count:
                # 等待周期复核或实际源变化后再开启一组有界重试。
                next_retry = now + config.watch_content_check_seconds
                last_content = now
        cycles += 1
        if once or config.watch_max_cycles and cycles >= config.watch_max_cycles:
            break
        stop.wait(config.watch_poll_seconds)
    return {"event": "stopped", "cycles": cycles, "cancelled": stop.is_set()}
