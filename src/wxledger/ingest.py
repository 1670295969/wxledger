"""活动源的一致性快照摄取。

把授权账号目录下的全部数据库与 WAL 在很短的窗口内字节复制成一份**不再变化**的
静态副本，之后 refresh 的所有校验（内容指纹、暂存、解析）都对着副本做，微信继续
写入源目录也不会让刷新失败。

一致性模型（与 :mod:`snapshot` 同源，不引入新的宽松语义）：

1. 逐库经 ``_source_files`` 安全打开文件描述符，读前/读后校验 stat 版本、目录
   inode、WAL 出现或消失、rollback journal —— 单文件内部不允许撕裂。
2. 全部文件复制完后**再对源做一遍完整只读复核**。只有两遍观察到的文件集合、
   stat 版本与 SHA-256 完全一致，才认为这批副本对应同一个静止窗口。任一项不同
   就整组作废并重试；重试有界，耗尽即 fail-closed，绝不发布半份快照。
3. 副本只是密文字节搬运，不解密、不产生明文落盘；目录 0700、文件 0600。

注意：这是「窗口内零变化」的一致性，不是数据库级事务快照。微信 4.x 的 WAL 为
4MiB 循环复用，若写入恰好落在两遍扫描之间，复核会发现并整组重试。
"""

from __future__ import annotations

import contextlib
import os
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .discovery import database_files
from .errors import BudgetError, PathBoundaryError, SnapshotError
from .policy import checked_path, ensure_private_dir
from .snapshot import MAX_SNAPSHOT_BYTES, _read_source, _source_files, _stat_version


class _SourceMoved(SnapshotError):
    """两遍扫描不一致，或源文件在复制窗口内变化；允许有界重试。"""


@dataclass(frozen=True)
class CaptureResult:
    root: Path
    account_id: str
    files: int
    bytes: int
    attempts: int
    elapsed_seconds: float
    digests: dict[str, str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": "frozen_snapshot",
            "account_id": self.account_id,
            "root": str(self.root),
            "files": self.files,
            "bytes": self.bytes,
            "attempts": self.attempts,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "digests": self.digests,
        }


def _private_target(root: Path, name: str, cache: dict[Path, bool]) -> Path:
    """在私有快照根内逐组件创建目录，不跟随任何符号链接。"""
    parts = Path(name).parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise PathBoundaryError(f"快照相对路径无效: {name}")
    parent = root
    for part in parts[:-1]:
        parent = parent / part
        if parent not in cache:
            ensure_private_dir(parent)
            cache[parent] = True
    return parent / parts[-1]


def _write_copy(handle, size: int, destination: Path) -> bytes:
    parent_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(destination.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    try:
        with os.fdopen(fd, "wb") as output:
            digest = _read_source(handle, size, output)[0]
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            destination.unlink()
        raise
    # umask 只会收紧权限；显式归位以满足私有路径检查（恰好 0600）。
    os.chmod(destination, 0o600)
    return digest


def _scan_pass(account, source_root: Path, *, max_bytes: int,
               write_to: Path | None = None) -> tuple[dict[str, tuple], list[str]]:
    """扫描一遍源：可选同时写副本；返回 (相对名 -> (stat版本, sha256), 库清单)。"""
    observed: dict[str, tuple] = {}
    names: list[str] = []
    total = 0
    cache: dict[Path, bool] = {}
    for _relative, source in database_files(account):
        with _source_files(source, source_root, max_bytes) as (_path, relative, main, wal, _verify):
            names.append(relative)
            for suffix, item in (("", main), ("-wal", wal)):
                if item is None:
                    continue
                handle, info = item
                name = relative + suffix
                total += info.st_size
                if total > max_bytes:
                    raise BudgetError("快照源文件总量超过预算")
                if write_to is None:
                    digest = _read_source(handle, info.st_size)[0]
                else:
                    digest = _write_copy(handle, info.st_size, _private_target(write_to, name, cache))
                observed[name] = (_stat_version(info), digest)
    if not names:
        raise SnapshotError("授权账号目录下没有可摄取的数据库")
    return observed, names


def _publish_attempt(destination: Path, account_id: str, attempt: Path) -> None:
    target = destination / account_id
    if target.exists():
        shutil.rmtree(target)
    os.replace(attempt / account_id, target)
    ensure_private_dir(target)
    shutil.rmtree(attempt, ignore_errors=True)


def capture_source_snapshot(account, destination: Path, *, max_bytes: int = MAX_SNAPSHOT_BYTES,
                            max_attempts: int = 3, retry_seconds: float = 0.5) -> CaptureResult:
    """冻结账号源为静态副本；成功返回可作为 discover 授权根的路径。"""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SNAPSHOT_BYTES:
        raise BudgetError("快照字节预算无效")
    if type(max_attempts) is not int or not 1 <= max_attempts <= 10:
        raise BudgetError("快照重试次数无效")
    if type(retry_seconds) not in (int, float) or not 0 <= retry_seconds <= 60:
        raise BudgetError("快照重试间隔无效")
    source_root = checked_path(Path(account.db_dir))
    account_id = account.account_id
    if not account_id or account_id in {".", ".."} or "/" in account_id or "\\" in account_id:
        raise PathBoundaryError("账号标识不能用作快照目录名")
    destination = checked_path(destination)
    if destination.is_relative_to(source_root) or source_root.is_relative_to(destination):
        raise PathBoundaryError("快照目录与源数据库授权根不能重叠")
    destination = ensure_private_dir(destination)
    # 写锁内串行执行，此处只清理上一次崩溃可能留下的半成品；带前缀限定，不碰已发布副本。
    for stale in destination.glob(".attempt-*"):
        if stale.is_dir():
            shutil.rmtree(stale, ignore_errors=True)

    started = time.monotonic()
    last_error: Exception | None = None
    for attempt_number in range(1, max_attempts + 1):
        attempt = destination / f".attempt-{uuid.uuid4().hex}"
        staging = ensure_private_dir(attempt / account.account_id / source_root.name)
        try:
            first, names = _scan_pass(account, source_root, max_bytes=max_bytes, write_to=staging)
            second, names_again = _scan_pass(account, source_root, max_bytes=max_bytes)
            if names != names_again or first != second:
                raise _SourceMoved("源在快照摄取窗口内发生变化，整组副本作废")
            _publish_attempt(destination, account.account_id, attempt)
            return CaptureResult(
                root=destination, account_id=account.account_id,
                files=len(first), bytes=sum(item[0][2] for item in first.values()),
                attempts=attempt_number, elapsed_seconds=time.monotonic() - started,
                digests={name: digest.hex() for name, (_version, digest) in sorted(first.items())},
            )
        except (SnapshotError, OSError) as exc:
            last_error = exc
            shutil.rmtree(attempt, ignore_errors=True)
            if attempt_number < max_attempts:
                time.sleep(retry_seconds)
                continue
        except (BudgetError, PathBoundaryError):
            shutil.rmtree(attempt, ignore_errors=True)
            raise
    raise SnapshotError(
        f"源在 {max_attempts} 次摄取窗口内持续变化，无法建立一致副本；"
        f"未发布任何 generation（{last_error}）"
    ) from last_error
