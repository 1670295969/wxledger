"""Private immutable cache generations and atomic publication."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Iterator

from .security import require_security, account_hash, read_encrypted, write_encrypted
from .errors import NotFoundError, PathBoundaryError, PermissionProblem, SnapshotError
from .policy import (
    check_private_file,
    checked_path,
    ensure_private_dir,
    ensure_private_file,
    is_link_or_reparse,
    secure_path,
)

GENERATION_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
MAX_CURRENT_BYTES = 16 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024


def account_store_dir(store_dir: Path, account_id: str) -> Path:
    import hashlib

    digest = hashlib.sha256(account_id.encode("utf-8")).hexdigest()
    return ensure_private_dir(store_dir / "accounts" / digest)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path = check_private_file(path, missing_ok=True)
    ensure_private_dir(path.parent)
    fd, temp_name = tempfile.mkstemp(prefix=".wxledger-", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        secure_path(temp, False)
        check_private_file(path, missing_ok=True)
        os.replace(temp, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except Exception:
        with contextlib.suppress(OSError, PathBoundaryError):
            checked_path(temp).unlink()
        raise


def atomic_write_stream(path: Path, write_body, mode: int = 0o600) -> None:
    """同 ``atomic_write``，但内容由 ``write_body(文件对象)`` 分块写入。

    用于 1GB 级索引：先把整份密文拼成 bytes 再落盘会让峰值再翻一倍，这里
    直接对着临时文件流式写，进程内存只与块大小相关。原子替换语义不变。
    """
    path = check_private_file(path, missing_ok=True)
    ensure_private_dir(path.parent)
    fd, temp_name = tempfile.mkstemp(prefix=".wxledger-", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            write_body(output)
            output.flush()
            os.fsync(output.fileno())
        secure_path(temp, False)
        check_private_file(path, missing_ok=True)
        os.replace(temp, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except Exception:
        with contextlib.suppress(OSError, PathBoundaryError):
            checked_path(temp).unlink()
        raise


class FileLock:
    def __init__(self, path: Path, *, shared: bool = False):
        self.shared = shared
        self.path = path
        self.handle = None

    def __enter__(self) -> "FileLock":
        path = check_private_file(self.path, missing_ok=True)
        ensure_private_dir(path.parent)
        fd = None
        try:
            import fcntl

            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
            secure_path(path, False)
            fcntl.flock(fd, fcntl.LOCK_SH if self.shared else fcntl.LOCK_EX)
            self.handle = fd
            fd = None
            return self
        except (OSError, ImportError) as exc:
            raise PermissionProblem("无法获取跨进程缓存写锁") from exc
        finally:
            if fd is not None:
                os.close(fd)

    def __exit__(self, exc_type, exc, traceback) -> None:
        if self.handle is None:
            return
        try:
            import fcntl

            fcntl.flock(self.handle, fcntl.LOCK_UN)
        finally:
            os.close(self.handle)
            self.handle = None


class GenerationWriter:
    def __init__(self, store_dir: Path, account_id: str):
        require_security(store_dir)
        self.account_id = account_id
        self.account_dir = account_store_dir(store_dir, account_id)
        self.generations_dir = ensure_private_dir(self.account_dir / "generations")
        self.lock = FileLock(self.account_dir / ".write.lock")
        self.generation = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:12]
        self.building = self.generations_dir / f".building-{self.generation}"
        self.final = self.generations_dir / self.generation

    def __enter__(self) -> "GenerationWriter":
        self.lock.__enter__()
        try:
            self._remove_stale_builds()
            self.building.mkdir(mode=0o700)
            secure_path(self.building, True)
            ensure_private_dir(self.building / "data")
            return self
        except Exception:
            self.lock.__exit__(None, None, None)
            raise

    def _remove_stale_builds(self) -> None:
        for path in checked_path(self.generations_dir).iterdir():
            self._remove_build(path)

    def _remove_build(self, path: Path) -> None:
        suffix = path.name.removeprefix(".building-")
        if suffix == path.name or not GENERATION_RE.fullmatch(suffix):
            return
        # Python 3.12+ 移除了 shutil.rmtree.avoids_symlink_attacks（fd 实现默认安全）；
        # 旧版本仍依赖该标记判断平台是否支持，缺省按支持处理。
        if path.parent != self.generations_dir or not getattr(shutil.rmtree, "avoids_symlink_attacks", True):
            return
        try:
            path = checked_path(path)
            root = path.lstat()
            if (
                not stat.S_ISDIR(root.st_mode)
                or root.st_uid != os.geteuid()
                or root.st_dev != path.parent.lstat().st_dev
            ):
                return
            directories = [path]
            while directories:
                with os.scandir(directories.pop()) as entries:
                    for entry in entries:
                        info = entry.stat(follow_symlinks=False)
                        if is_link_or_reparse(info) or info.st_dev != root.st_dev:
                            return
                        if stat.S_ISDIR(info.st_mode):
                            directories.append(entry.path)
            shutil.rmtree(path)
        except (FileNotFoundError, PathBoundaryError):
            return

    def publish(self, manifest: dict[str, Any]) -> Path:
        if manifest.get("account_id") != self.account_id:
            raise SnapshotError("generation manifest 账号不匹配")
        manifest = dict(manifest)
        manifest.update({"format": 1, "generation": self.generation,
                         "managed_by": "wxledger-generation-v1", "published_at": time.time()})
        building = checked_path(self.building)
        final = checked_path(self.final)
        if final.exists():
            raise SnapshotError("generation 发布目标已存在")
        _check_index(building)
        pointer = {
            "format": 1,
            "account_hash": account_hash(self.account_id),
            "generation": self.generation,
        }
        manifest_data = _encode_json(manifest, MAX_MANIFEST_BYTES)
        pointer_data = _encode_json(pointer, MAX_CURRENT_BYTES)
        pointer_path = check_private_file(self.account_dir / "current.json", missing_ok=True)
        write_encrypted(building / "manifest.json.enc", manifest_data)
        os.replace(building, final)
        self.building = None
        atomic_write(pointer_path, pointer_data)
        return final

    def collect(self, keep: int, grace_seconds: float) -> list[str]:
        """仅写锁持有者调用；独占读取锁保护正在查询或导出的 generation。"""
        removed = []
        with FileLock(self.account_dir / ".read.lock"):
            current, _, _ = current_generation(self.account_dir.parents[1], self.account_id)
            names = []
            for candidate in self.generations_dir.iterdir():
                if not GENERATION_RE.fullmatch(candidate.name):
                    continue
                try:
                    _, _, item = _read_generation(self.account_dir, self.account_id, candidate.name)
                    published = item.get("published_at", 0)
                    if type(published) in (int, float) and 0 <= published <= time.time():
                        names.append((published, candidate.name))
                except (OSError, PathBoundaryError, SnapshotError, PermissionProblem):
                    continue
            names = [name for _, name in sorted(names)]
            protected = set(names[-keep:]) | {current}
            for name in names:
                if name in protected:
                    continue
                path = self.generations_dir / name
                try:
                    _, _, manifest = _read_generation(self.account_dir, self.account_id, name)
                    published = manifest.get("published_at")
                    if (manifest.get("managed_by") != "wxledger-generation-v1"
                            or type(published) not in (int, float)
                            or not 0 <= published <= time.time() - grace_seconds):
                        continue
                    root = path.lstat()
                    safe = stat.S_ISDIR(root.st_mode) and root.st_uid == os.geteuid() and stat.S_IMODE(root.st_mode) == 0o700
                    # 已发布 generation 只允许这些固定文件/目录（meta 投影与消息分片为可选，
                    # 兼容旧代）；异常内容绝不递归删除。
                    names = {entry.name for entry in path.iterdir()}
                    if not {"data", "index.sqlite.enc", "manifest.json.enc"} <= names:
                        continue
                    if not all(name == "data" or is_generation_file(name) for name in names):
                        continue
                    for item in path.iterdir():
                        info = item.lstat()
                        if item.name == "data":
                            if not stat.S_ISDIR(info.st_mode) or is_link_or_reparse(info):
                                safe = False
                                break
                            safe &= stat.S_IMODE(info.st_mode) == 0o700 and not any(item.iterdir())
                        else:
                            safe &= stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                        safe &= info.st_uid == os.geteuid() and info.st_dev == root.st_dev and not is_link_or_reparse(info)
                    # 该属性由 shutil 依平台能力写入，某些运行时（嵌入式解释器）不会设置；
                    # 缺省按支持处理，与 _remove_build 的判断保持一致，绝不因属性缺失而跳过回收。
                    if safe and getattr(shutil.rmtree, "avoids_symlink_attacks", True):
                        shutil.rmtree(path)
                        removed.append(name)
                except (OSError, PathBoundaryError, SnapshotError, PermissionProblem):
                    continue
        return removed

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            if self.building is not None:
                self._remove_build(self.building)
        finally:
            self.lock.__exit__(exc_type, exc, traceback)


@contextlib.contextmanager
def generation_writer(store_dir: Path, account_id: str) -> Iterator[GenerationWriter]:
    writer = GenerationWriter(store_dir, account_id)
    with writer:
        yield writer


def generation_reader(function):
    from functools import wraps
    from inspect import signature
    parameters = signature(function)

    @wraps(function)
    def guarded(store_dir, *args, **kwargs):
        require_security(store_dir)
        account_id = parameters.bind(store_dir, *args, **kwargs).arguments["account_id"]
        account_dir = account_store_dir(store_dir, account_id)
        with FileLock(account_dir / ".read.lock", shared=True):
            return function(store_dir, *args, **kwargs)
    return guarded


def _encode_json(value: dict[str, Any], max_bytes: int) -> bytes:
    data = (json.dumps(value, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > max_bytes:
        raise SnapshotError("缓存元数据过大")
    return data


def _load_json(path: Path, max_bytes: int) -> dict[str, Any]:
    ensure_private_file(path)
    try:
        with path.open("rb") as source:
            data = source.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise SnapshotError(f"缓存元数据过大: {path.name}")
        value = json.loads(data.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise SnapshotError(f"缓存元数据损坏: {path.name}") from exc
    if not isinstance(value, dict):
        raise SnapshotError(f"缓存元数据格式无效: {path.name}")
    return value


_GENERATION_FILES = frozenset({"index.sqlite.enc", "meta.sqlite.enc", "manifest.json.enc"})
# 分片属派生投影，数量随配置变化，因此按命名规则识别而不是列白名单。
_MESSAGE_SHARD_FILE = re.compile(r"messages-\d{3,}\.sqlite\.enc\Z")
_ARTICLE_SHARD_FILE = re.compile(r"articles-\d{3,}\.sqlite\.enc\Z")


def is_generation_file(name: str) -> bool:
    """代目录里允许出现的普通文件；其它内容一律视为异常，绝不递归删除。"""
    return (name in _GENERATION_FILES or bool(_MESSAGE_SHARD_FILE.match(name))
            or bool(_ARTICLE_SHARD_FILE.match(name)))


def _check_index(directory: Path) -> None:
    """已发布代只允许固定文件与消息分片。

    任何其它内容（`-wal`/`-shm`/`-journal` sidecar、未知文件、符号链接）都必须
    失败关闭：这些既是篡改信号，也会让 SQLite 打开时读到非预期状态。
    """
    for entry in directory.iterdir():
        if entry.name == "data":
            continue
        # 先做路径边界与所有权校验：悬空/越界链接要抛边界错误，而不是被当成未知文件。
        check_private_file(entry, missing_ok=True)
        if not is_generation_file(entry.name):
            raise SnapshotError(f"已发布代存在意外内容: {entry.name}")


def _file_version(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_index(source: Path, output=None, *, max_bytes=None, digest=True,
                chunk_bytes=1024 * 1024) -> str:
    """有界读取私有密文；``digest=False`` 时跳过整文件 SHA-256（仅查询路径用）。

    查询路径不需要摘要：AEAD 已经逐字节认证过，再算一遍 1GB 的 SHA-256 只会
    让每个分片多花几十毫秒（100+ 分片累计数秒）。写入/校验路径仍走默认摘要。
    """
    source = check_private_file(source)
    before = source.stat()
    if max_bytes is not None and before.st_size > max_bytes:
        raise SnapshotError("加密对象超过读取预算")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    hasher = hashlib.sha256() if digest else None
    try:
        input_file = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with input_file:
        opened = os.fstat(input_file.fileno())
        if (_file_version(before) != _file_version(opened) or opened.st_nlink != 1
                or opened.st_uid != os.geteuid() or stat.S_IMODE(opened.st_mode) != 0o600):
            raise SnapshotError("读取前旧代索引发生变化")
        remaining = before.st_size
        while remaining:
            block = input_file.read(min(chunk_bytes, remaining))
            if not block:
                raise SnapshotError("读取期间索引截断")
            remaining -= len(block)
            if hasher is not None:
                hasher.update(block)
            if output is not None:
                output.write(block)
        if input_file.read(1) or _file_version(before) != _file_version(os.fstat(input_file.fileno())):
            raise SnapshotError("读取期间旧代索引发生变化")
    if _file_version(before) != _file_version(check_private_file(source).stat()):
        raise SnapshotError("读取后旧代索引路径发生变化")
    return hasher.hexdigest() if hasher is not None else ""


def index_digest(source: Path) -> str:
    """有界读取已发布私有索引；摘要是损坏检测，不是带密钥认证。"""
    try:
        return _read_index(source)
    except OSError as exc:
        raise SnapshotError("无法安全读取旧代索引") from exc


def copy_index(source: Path, destination: Path) -> None:
    """复制私有不可变索引，不使用硬链接，不触碰旧代。"""
    destination = check_private_file(destination, missing_ok=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output:
        _read_index(source, output)
        output.flush()
        os.fsync(output.fileno())
    secure_path(destination, False)


def current_generation(store_dir: Path, account_id: str) -> tuple[str, Path, dict[str, Any]]:
    require_security(store_dir)
    account_dir = account_store_dir(store_dir, account_id)
    pointer_path = check_private_file(account_dir / "current.json", missing_ok=True)
    if not pointer_path.is_file():
        raise NotFoundError("尚无已发布快照，请先执行 refresh")
    pointer = _load_json(pointer_path, MAX_CURRENT_BYTES)
    generation = pointer.get("generation")
    if pointer.get("account_hash") != account_hash(account_id) or not isinstance(generation, str) or not GENERATION_RE.fullmatch(generation):
        raise SnapshotError("当前快照入口无效")
    return _read_generation(account_dir, account_id, generation, current=True)


def open_generation(
    store_dir: Path, account_id: str, generation: str
) -> tuple[str, Path, dict[str, Any]]:
    require_security(store_dir)
    if not GENERATION_RE.fullmatch(generation):
        raise SnapshotError("generation 标识格式无效")
    account_dir = account_store_dir(store_dir, account_id)
    return _read_generation(account_dir, account_id, generation)


def _read_generation(
    account_dir: Path, account_id: str, generation: str, *, current: bool = False
) -> tuple[str, Path, dict[str, Any]]:
    path = checked_path(account_dir / "generations" / generation)
    if not path.is_dir():
        if current:
            raise SnapshotError("当前 generation 不存在或越界")
        raise NotFoundError("cursor 对应的 generation 已不存在")
    _check_index(path)
    require_security(account_dir.parents[1])
    try:
        manifest = json.loads(read_encrypted(path / "manifest.json.enc", MAX_MANIFEST_BYTES))
    except (ValueError, RecursionError):
        raise SnapshotError("加密manifest格式无效") from None
    if not isinstance(manifest, dict):
        raise SnapshotError("加密manifest格式无效")
    if manifest.get("generation") != generation or manifest.get("account_id") != account_id:
        raise SnapshotError("generation manifest 不匹配")
    require_security(account_dir.parents[1]).validate_scope(account_id, manifest)
    return generation, path, manifest


def list_generations(store_dir: Path, account_id: str) -> list[str]:
    require_security(store_dir)
    account_dir = account_store_dir(store_dir, account_id)
    generations_dir = checked_path(account_dir / "generations")
    if not generations_dir.exists():
        return []
    return sorted(
        path.name
        for path in generations_dir.iterdir()
        if GENERATION_RE.fullmatch(path.name) and checked_path(path).is_dir()
    )
