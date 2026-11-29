"""静态源的安全密文暂存与不落盘明文 WAL 恢复。"""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import stat
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path

from .config import validate_source_mode
from .errors import BudgetError, PathBoundaryError, SnapshotError, UnsupportedCapability
from .policy import assert_no_symlink_components, checked_path, ensure_private_dir
from .profiles import MIN_PAGE_SIZE, SUPPORTED_PAGE_SIZES

MAX_SNAPSHOT_BYTES = 8 * 1024**3
PAGE_SIZE = 4096


@dataclass(frozen=True)
class StagedDatabase:
    source_path: str
    relative_path: str
    staged_path: Path
    wal_included: bool
    source_mode: str
    wal_diagnostics: dict | None = None


def _stat_version(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _version(path: Path):
    info = checked_path(path).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise SnapshotError("源数据库及 WAL 必须是无硬链接普通文件")
    return _stat_version(info)


def _open_directory(path: Path) -> int:
    """逐组件打开目录，避免检查后沿被替换的祖先符号链接访问。"""
    path = checked_path(path)
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = following
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_regular(parent_fd: int, name: str, *, optional: bool = False):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    except FileNotFoundError:
        if optional:
            return None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise SnapshotError("源数据库及 WAL 必须是无硬链接普通文件")
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if _stat_version(named) != _stat_version(info):
            raise SnapshotError("源文件在打开期间发生变化")
        return os.fdopen(fd, "rb"), info
    except BaseException:
        os.close(fd)
        raise


def _entry_exists(parent_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@contextlib.contextmanager
def _source_files(source: Path, source_root: Path, max_bytes: int):
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_SNAPSHOT_BYTES:
        raise BudgetError("静态源字节预算无效")
    root = checked_path(source_root)
    path = assert_no_symlink_components(source, root)
    relative = path.relative_to(root)
    if not relative.parts:
        raise PathBoundaryError("数据库必须是授权根下的文件")
    root_fd = parent_fd = None
    opened = []
    try:
        root_fd = _open_directory(root)
        root_info = os.fstat(root_fd)
        parent_fd = os.dup(root_fd)
        for component in relative.parts[:-1]:
            following = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = following
        parent_info = os.fstat(parent_fd)
        name = relative.name
        if _entry_exists(parent_fd, name + "-journal"):
            raise SnapshotError("源存在 rollback journal，拒绝建立静态快照")
        main = _open_regular(parent_fd, name)
        opened.append(main)
        wal = _open_regular(parent_fd, name + "-wal", optional=True)
        if wal is not None:
            opened.append(wal)
        if sum(item[1].st_size for item in opened) > max_bytes:
            raise BudgetError("主库和 WAL 总量超过静态源预算")

        def verify():
            if _entry_exists(parent_fd, name + "-journal"):
                raise SnapshotError("读取期间源出现 rollback journal")
            if _entry_exists(parent_fd, name + "-wal") != (wal is not None):
                raise SnapshotError("读取期间源 WAL 出现或消失")
            for suffix, item in (("", main), ("-wal", wal)):
                if item is None:
                    continue
                handle, before = item
                after = os.stat(name + suffix, dir_fd=parent_fd, follow_symlinks=False)
                if (_stat_version(before) != _stat_version(os.fstat(handle.fileno()))
                        or _stat_version(before) != _stat_version(after)
                        or after.st_nlink != 1):
                    raise SnapshotError("读取期间源数据库或 WAL 发生变化")
            current_root = _open_directory(root)
            current_parent = None
            try:
                if not os.path.samestat(root_info, os.fstat(current_root)):
                    raise SnapshotError("读取期间授权根被替换")
                current_parent = _open_directory(path.parent)
                if not os.path.samestat(parent_info, os.fstat(current_parent)):
                    raise SnapshotError("读取期间源数据库目录被替换")
            finally:
                os.close(current_root)
                if current_parent is not None:
                    os.close(current_parent)

        verify()
        yield path, relative.as_posix(), main, wal, verify
        verify()
    except (BudgetError, SnapshotError, PathBoundaryError):
        raise
    except OSError as exc:
        raise SnapshotError("无法安全读取静态数据库或 WAL") from exc
    finally:
        for handle, _ in opened:
            handle.close()
        if parent_fd is not None:
            os.close(parent_fd)
        if root_fd is not None:
            os.close(root_fd)


def _read_exact(handle, size: int) -> bytes:
    result = handle.read(size)
    if len(result) != size:
        raise SnapshotError("源文件读取期间截断")
    return result


def _read_source(handle, size: int, output=None, *, collect=False):
    handle.seek(0)
    digest = hashlib.sha256()
    data = bytearray() if collect else None
    remaining = size
    while remaining:
        block = _read_exact(handle, min(1024 * 1024, remaining))
        remaining -= len(block)
        digest.update(block)
        if output is not None:
            output.write(block)
        if data is not None:
            data.extend(block)
    if handle.read(1):
        raise SnapshotError("读取期间源文件增长")
    return digest.digest(), data


def read_source_prefix(source: Path, source_root: Path | None = None, size: int = 16) -> bytes:
    """只经安全文件描述符读取前缀，不跟随祖先或末级链接。"""
    if type(size) is not int or not 1 <= size <= PAGE_SIZE:
        raise ValueError("前缀读取长度无效")
    with _source_files(source, source_root or source.parent, MAX_SNAPSHOT_BYTES) as (_, _, main, _, verify):
        value = main[0].read(size)
        verify()
        return value


def _wal_checksum(data: bytes, state: tuple[int, int], word_format: str) -> tuple[int, int]:
    # WAL checksum 只检测损坏；密文页认证仍由 SQLCipher 引擎执行。
    s0, s1 = state
    for x0, x1 in struct.iter_unpack(word_format, data):
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _scan_wal(handle, size: int, max_bytes: int = MAX_SNAPSHOT_BYTES):
    """按 SQLite 语义扫描 WAL：salt 不匹配即日志结束，而不是损坏。

    WAL 文件在 checkpoint 重置后会被复用，头部 salt 换成新一代，上一代帧仍留在
    文件里（微信 4.x 的 WAL 固定 4 MiB 循环使用，实测同一文件内有 5 代 salt）。
    SQLite 自身的恢复逻辑正是"遇到 salt 不匹配的帧即停止"，这些帧不参与恢复。
    因此这里只把边界内的帧当作有效日志，并把越过边界的情况如实记入 diagnostics，
    绝不静默丢弃；而校验和/页号等结构错误仍然 fail-closed。
    """
    handle.seek(0)
    hasher = hashlib.sha256()
    if size == 0:
        return hasher.digest(), 0, 0, None, {
            "frames": 0, "applied_frames": 0, "stale_frames": 0, "stop_reason": "empty"}
    if size < 32:
        raise SnapshotError("WAL header 或尾帧不完整，拒绝回退主库")
    header = _read_exact(handle, 32)
    hasher.update(header)
    magic, version, page_size, _, salt0, salt1, check0, check1 = struct.unpack(">8I", header)
    if magic not in {0x377F0682, 0x377F0683} or version != 3007000:
        raise SnapshotError("WAL 头不符合受支持的 SQLite 格式")
    # 页大小由 WAL 头自述，只接受受支持 profile 的取值，不接受任意值。
    if page_size not in SUPPORTED_PAGE_SIZES:
        raise SnapshotError("WAL 页大小不在受支持的 SQLCipher profile 内")
    frame_size = 24 + page_size
    frame_count = (size - 32) // frame_size
    word_format = "<2I" if magic == 0x377F0682 else ">2I"
    checksum = _wal_checksum(header[:24], (0, 0), word_format)
    if checksum != (check0, check1):
        raise SnapshotError("WAL header checksum 不匹配")
    last_commit = final_pages = applied = 0
    stop_reason = None
    while applied < frame_count:
        frame = _read_exact(handle, 24)
        page = _read_exact(handle, page_size)
        hasher.update(frame)
        hasher.update(page)
        page_number, db_size, frame_salt0, frame_salt1, check0, check1 = struct.unpack(">6I", frame)
        if (frame_salt0, frame_salt1) != (salt0, salt1):
            # 上一代 WAL 周期的残留帧：SQLite 会在此结束日志，主库即最后已提交状态。
            stop_reason = "stale_generation"
            break
        if not 1 <= page_number < 0xFFFFFFFF or page_number * page_size > max_bytes:
            raise SnapshotError("WAL 页编号超过受支持范围或预算")
        if db_size and (db_size >= 0xFFFFFFFF or db_size * page_size > max_bytes):
            raise BudgetError("WAL 提交的数据库大小超过预算")
        checksum = _wal_checksum(frame[:8], checksum, word_format)
        checksum = _wal_checksum(page, checksum, word_format)
        if checksum != (check0, check1):
            raise SnapshotError("WAL 帧 checksum 不匹配，拒绝回退主库")
        applied += 1
        if db_size:
            last_commit, final_pages = applied, db_size
    remaining = size - handle.tell()
    if remaining:
        if stop_reason is None:
            raise SnapshotError("WAL 尾帧不完整，拒绝回退主库")
        # 已判定为旧代残留，剩余字节只用于内容指纹，不再解释。
        while remaining:
            block = _read_exact(handle, min(PAGE_SIZE, remaining))
            hasher.update(block)
            remaining -= len(block)
    if handle.read(1):
        raise SnapshotError("WAL 校验期间增长")
    diagnostics = {
        "frames": frame_count,
        "applied_frames": last_commit,
        "valid_frames": applied,
        "stale_frames": frame_count - applied,
        "stop_reason": stop_reason or ("complete" if applied else "empty"),
    }
    return hasher.digest(), last_commit, final_pages, page_size, diagnostics


def _validate_wal(path: Path) -> None:
    with _source_files(path, path.parent, MAX_SNAPSHOT_BYTES) as (_, _, main, _, _):
        _scan_wal(main[0], main[1].st_size)


def _digest(path: Path) -> str:
    with _source_files(path, path.parent, MAX_SNAPSHOT_BYTES) as (_, _, main, _, _):
        return _read_source(main[0], main[1].st_size)[0].hex()


def _sidecar_exists(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def load_plain_snapshot(source: Path, source_root: Path, source_mode: str,
                        max_bytes: int = MAX_SNAPSHOT_BYTES,
                        diagnostics: dict | None = None) -> sqlite3.Connection:
    """恢复最后已提交的静态明文快照；连接由调用者关闭，明文绝不落盘。"""
    validate_source_mode(source_mode)
    if not hasattr(sqlite3.Connection, "deserialize"):
        raise UnsupportedCapability("当前 Python/SQLite 不支持内存快照反序列化")
    connection = None
    try:
        with _source_files(source, source_root, max_bytes) as (_, _, main, wal, verify):
            handle, info = main
            digest, data = _read_source(handle, info.st_size, collect=True)
            if len(data) < 100 or data[:16] != b"SQLite format 3\0":
                raise SnapshotError("明文快照不是有效 SQLite 数据库")
            page_size = int.from_bytes(data[16:18], "big")
            page_size = 65536 if page_size == 1 else page_size
            if page_size < 512 or page_size > 65536 or page_size & (page_size - 1) or len(data) % page_size:
                raise SnapshotError("SQLite 主库页大小或长度无效")
            wal_digest = None
            if wal is not None:
                wal_handle, wal_info = wal
                wal_digest, last_commit, final_pages, wal_page_size, wal_info_out = _scan_wal(
                    wal_handle, wal_info.st_size, max_bytes)
                if diagnostics is not None:
                    diagnostics.clear()
                    diagnostics.update(wal_info_out)
                if wal_page_size is not None and wal_page_size != page_size:
                    raise SnapshotError("WAL 页大小与主库页大小不一致，拒绝回退")
                if last_commit:
                    final_size = final_pages * page_size
                    if final_size > len(data):
                        data.extend(b"\0" * (final_size - len(data)))
                    else:
                        del data[final_size:]
                    wal_handle.seek(32)
                    for _ in range(last_commit):
                        frame = _read_exact(wal_handle, 24)
                        page = _read_exact(wal_handle, page_size)
                        page_number = int.from_bytes(frame[:4], "big")
                        if page_number <= final_pages:
                            offset = (page_number - 1) * page_size
                            data[offset:offset + page_size] = page
            verify()
            if _read_source(handle, info.st_size)[0] != digest:
                raise SnapshotError("读取期间主库内容发生变化")
            if wal is not None and _read_source(wal[0], wal[1].st_size)[0] != wal_digest:
                raise SnapshotError("读取期间 WAL 内容发生变化")
            verify()
            recovered_page_size = int.from_bytes(data[16:18], "big")
            recovered_page_size = 65536 if recovered_page_size == 1 else recovered_page_size
            if data[:16] != b"SQLite format 3\0" or recovered_page_size != page_size:
                raise SnapshotError("恢复后的 SQLite 页头无效")
            if data[18] not in (1, 2) or data[19] not in (1, 2):
                raise SnapshotError("SQLite 读写版本不受支持")
            # WAL 已只在内存应用；禁止反序列化连接尝试访问磁盘 sidecar。
            data[18:20] = b"\x01\x01"
            connection = sqlite3.connect(":memory:")
            connection.execute("PRAGMA temp_store=MEMORY")
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.deserialize(data)
            connection.execute("PRAGMA journal_mode=MEMORY")
            if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise SnapshotError("内存 SQLite 快照未通过完整性校验")
            connection.execute("PRAGMA query_only=ON")
        return connection
    except BaseException as exc:
        if connection is not None:
            connection.close()
        if isinstance(exc, sqlite3.Error):
            raise SnapshotError("无法读取恢复后的内存 SQLite 快照") from exc
        raise


def stage_database(source: Path, source_root: Path, staging_root: Path,
                   source_mode: str, *, max_bytes: int = MAX_SNAPSHOT_BYTES) -> StagedDatabase:
    mode = validate_source_mode(source_mode)
    staging_root = checked_path(staging_root)
    source_root = checked_path(source_root)
    if staging_root.is_relative_to(source_root) or source_root.is_relative_to(staging_root):
        raise PathBoundaryError("暂存根与源数据库授权根不能重叠")
    created = []
    target_directory = None
    complete = False
    wal_diagnostics = None
    try:
        with _source_files(source, source_root, max_bytes) as (path, relative, main, wal, verify):
            if main[0].read(16) == b"SQLite format 3\0":
                raise SnapshotError("明文源必须使用内存快照，禁止磁盘暂存")
            size = main[1].st_size
            if size < MIN_PAGE_SIZE or size % MIN_PAGE_SIZE:
                # 密文库页大小只能取受支持 profile 的值（1024/4096），文件长度必须是整页；
                # 任意非分页字节（可能是明文）一律拒绝，避免把未认证内容复制进私有存储。
                raise SnapshotError("源不是受支持分页大小（1024/4096）的密文数据库，禁止暂存副本")
            root = ensure_private_dir(staging_root)
            root_fd = _open_directory(root)
            directory_name = "snapshot-" + uuid.uuid4().hex
            try:
                os.mkdir(directory_name, mode=0o700, dir_fd=root_fd)
            finally:
                os.close(root_fd)
            target_directory = root / directory_name
            target = target_directory / "source.db"
            sources = [(main, target)]
            if wal is not None:
                sources.append((wal, target.with_name("source.db-wal")))
            digests = []
            for (handle, info), output_path in sources:
                parent_fd = _open_directory(output_path.parent)
                try:
                    fd = os.open(output_path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
                created.append(output_path)
                with os.fdopen(fd, "wb") as output:
                    digests.append(_read_source(handle, info.st_size, output)[0])
                    output.flush()
                    os.fsync(output.fileno())
            if wal is not None:
                wal_diagnostics = _scan_wal(wal[0], wal[1].st_size, max_bytes)[4]
                _validate_wal(target.with_name("source.db-wal"))
            verify()
            for ((handle, info), output_path), digest in zip(sources, digests):
                if _read_source(handle, info.st_size)[0] != digest or bytes.fromhex(_digest(output_path)) != digest:
                    raise SnapshotError("暂存副本或源文件内容发生变化")
            verify()
        complete = True
        return StagedDatabase(str(path), relative, target, wal is not None, mode, wal_diagnostics)
    except OSError as exc:
        raise SnapshotError("无法安全建立密文暂存副本") from exc
    finally:
        if not complete:
            for output_path in reversed(created):
                with contextlib.suppress(OSError, PathBoundaryError):
                    checked_path(output_path).unlink()
            if target_directory is not None:
                with contextlib.suppress(OSError, PathBoundaryError):
                    checked_path(target_directory).rmdir()
