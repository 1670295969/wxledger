"""Filesystem permission and path-scope checks for private wxledger state."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from .errors import PathBoundaryError, PermissionProblem


def is_link_or_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _lstat_no_links(path: Path) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if is_link_or_reparse(info):
        raise PathBoundaryError(f"拒绝沿符号链接或重解析点访问路径: {path}")
    return info


def _macos_var_anchor(root: Path) -> tuple[Path, os.stat_result]:
    # macOS normally exposes /private/var as /var, including in TMPDIR.
    # Trust only this root-owned system alias with its exact, fixed target.
    # Check the canonical directories directly and never resolve other aliases.
    alias = root / "var"
    private = root / "private"
    target = private / "var"
    info = alias.lstat()
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or os.readlink(alias) not in {
        "private/var", "/private/var"
    }:
        raise PathBoundaryError("macOS /var 不是受支持的系统别名，请使用规范路径")
    for directory in (root, private, target):
        info = _lstat_no_links(directory)
        if info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise PathBoundaryError(f"macOS /var 的规范系统目录不可信: {directory}")
    return target, info


def checked_path(path: Path) -> Path:
    """Return an absolute path after checking every existing component with lstat."""
    path = path.expanduser().absolute()
    current = Path(path.anchor)
    info = _lstat_no_links(current)
    parts = path.parts[1:]
    if sys.platform == "darwin" and current == Path("/") and parts[:1] == ("var",):
        current, info = _macos_var_anchor(current)
        parts = parts[1:]
    for part in parts:
        if info is not None and not stat.S_ISDIR(info.st_mode):
            raise PathBoundaryError(f"路径的上级不是目录: {current}")
        if part == "..":
            # The OS must be able to enter the preceding directory. A link or
            # missing prefix must never disappear as a result of normalization.
            if info is None or current == current.parent:
                raise PathBoundaryError(f"无法安全解析上级目录: {path}")
            current = current.parent
            info = _lstat_no_links(current)
        else:
            current = current / part
            if info is not None:
                info = _lstat_no_links(current)
    return current


def assert_no_symlink_components(path: Path, root: Path) -> Path:
    checked_root = checked_path(root)
    candidate = checked_path(path)
    if not candidate.is_relative_to(checked_root):
        raise PathBoundaryError(f"路径超出授权根: {path}")
    return candidate


def assert_within(path: Path, root: Path) -> Path:
    try:
        candidate = assert_no_symlink_components(path, root)
        candidate.lstat()
        return candidate
    except OSError as exc:
        raise PathBoundaryError(f"路径超出授权根或无法解析: {path}") from exc


def require_private_state() -> None:
    if os.name == "nt":
        raise PermissionProblem("尚未验证 Windows 私有 DACL 替换，拒绝访问私有存储")


def _check_owned(info: os.stat_result, path: Path, is_directory: bool) -> None:
    if is_link_or_reparse(info):
        raise PathBoundaryError(f"私有路径不能是符号链接或重解析点: {path}")
    valid_type = stat.S_ISDIR(info.st_mode) if is_directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_uid != os.geteuid() or (not is_directory and info.st_nlink != 1):
        if os.geteuid() == 0 and info.st_uid != 0:
            raise PermissionProblem(
                "不要用 sudo/root 运行：私有存储属于 uid "
                f"{info.st_uid}，root 身份会被有意拒绝。需要 ptrace 权限时请临时把 "
                "kernel.yama.ptrace_scope 设为 0，仍以本人身份运行（可用 wxledger-capture）: "
                f"{path}"
            )
        raise PermissionProblem(f"私有路径的类型、所有权或硬链接计数不符合要求: {path}")


def check_private_file(path: Path, *, missing_ok: bool = False) -> Path:
    require_private_state()
    path = checked_path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not missing_ok:
            raise
    else:
        _check_owned(info, path, False)
    return path


def secure_path(path: Path, is_directory: bool) -> None:
    require_private_state()
    path = checked_path(path)
    if path == path.parent or (sys.platform == "darwin" and path == Path("/private/var")):
        raise PermissionProblem(f"不能将系统锚点用作私有路径: {path}")
    mode = 0o700 if is_directory else 0o600
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    if is_directory:
        flags |= os.O_DIRECTORY
    try:
        expected = path.lstat()
        _check_owned(expected, path, is_directory)
        fd = os.open(path, flags)
        try:
            actual = os.fstat(fd)
            _check_owned(actual, path, is_directory)
            if not os.path.samestat(expected, actual):
                raise PathBoundaryError(f"保护期间私有路径已更换: {path}")
            if stat.S_IMODE(actual.st_mode) != mode:
                os.fchmod(fd, mode)
            actual = os.fstat(fd)
            _check_owned(actual, path, is_directory)
            if stat.S_IMODE(actual.st_mode) != mode:
                raise PermissionProblem(f"私有路径权限不符合要求: {path}")
        finally:
            os.close(fd)
    except OSError as exc:
        raise PermissionProblem(f"无法保护私有路径: {path}") from exc


def ensure_private_dir(path: Path) -> Path:
    require_private_state()
    path = checked_path(path)
    missing = []
    current = path
    try:
        while _lstat_no_links(current) is None:
            if current == current.parent:
                raise PermissionProblem(f"文件系统根目录不可访问: {current}")
            missing.append(current)
            current = current.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700, exist_ok=True)
            _lstat_no_links(directory)
    except OSError as exc:
        raise PermissionProblem(f"无法创建私有目录: {path}") from exc
    secure_path(path, True)
    return path


def ensure_private_file(path: Path) -> None:
    secure_path(path, False)
