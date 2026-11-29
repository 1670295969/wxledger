"""Bounded discovery of explicitly authorized WeChat data directories."""

from __future__ import annotations

import os
import platform
from pathlib import Path

from .errors import NotFoundError, PathBoundaryError, PermissionProblem
from .models import Account
from .policy import assert_no_symlink_components, assert_within

DB_STORAGE = "db_storage"
# 微信 3.x（PC/Mac/Linux）把数据库直接放在账号目录下的 Msg/（旧版另有 Msg/Multi/ 分片）。
LEGACY_MSG_DIR = "Msg"
ACCOUNT_DB_DIR_NAMES = (DB_STORAGE, LEGACY_MSG_DIR)


def _account_at(db_dir: Path, root: Path, authorized_root: Path, mode: str) -> Account | None:
    if not db_dir.is_dir():
        return None
    assert_no_symlink_components(db_dir, authorized_root)
    resolved_db = assert_within(db_dir, authorized_root)
    if resolved_db.name not in ACCOUNT_DB_DIR_NAMES:
        return None
    return Account(
        account_id=resolved_db.parent.name,
        db_dir=str(resolved_db),
        data_root=str(root.resolve()),
        source_mode=mode,
    )


def _candidate_db_dirs(root: Path) -> list[Path]:
    if root.name in ACCOUNT_DB_DIR_NAMES:
        return [root]
    for name in ACCOUNT_DB_DIR_NAMES:
        if (root / name).is_dir():
            return [root / name]
    bases = [root]
    nested = root / "xwechat_files"
    if nested.is_dir():
        bases.append(nested)
    return [
        child / name
        for base in bases
        for child in sorted(base.iterdir())
        if child.is_dir()
        for name in ACCOUNT_DB_DIR_NAMES
        if (child / name).is_dir()
    ]


def discover(root: str | os.PathLike[str] | None = None, source_mode: str = "offline") -> list[Account]:
    """Find accounts only under one caller-authorized root or standard locations."""
    from .config import validate_source_mode

    mode = validate_source_mode(source_mode)
    explicit = root is not None
    roots = [Path(root).expanduser()] if explicit else default_roots()
    if not roots:
        raise NotFoundError("没有找到候选数据目录。请通过 --root 指定授权的数据根目录。")
    accounts: list[Account] = []
    seen: set[str] = set()
    for candidate_root in roots:
        try:
            resolved_root = candidate_root.resolve(strict=True)
        except PermissionError as exc:
            raise PermissionProblem(f"无权访问候选根目录: {candidate_root}") from exc
        except OSError as exc:
            if explicit:
                raise NotFoundError(f"指定的数据根目录不存在或不可访问: {candidate_root}") from exc
            continue
        if not resolved_root.is_dir():
            if explicit:
                raise NotFoundError(f"指定的数据根不是目录: {candidate_root}")
            continue
        if explicit and candidate_root.is_symlink():
            raise PathBoundaryError("显式授权根不能是符号链接")
        for db_dir in _candidate_db_dirs(resolved_root):
            account = _account_at(db_dir, resolved_root, resolved_root, mode)
            if account and account.db_dir not in seen:
                accounts.append(account)
                seen.add(account.db_dir)
    if explicit and not accounts:
        raise NotFoundError(
            f"指定根目录下没有可识别的 db_storage 数据库布局: {Path(root).expanduser()}"
        )
    return sorted(accounts, key=lambda item: item.account_id)


def default_roots() -> list[Path]:
    home = Path.home()
    system = platform.system().lower()
    if system == "windows":
        candidates = []
        for env_key in ("APPDATA", "USERPROFILE"):
            value = os.environ.get(env_key)
            if value:
                base = Path(value)
                candidates.extend((base / "Tencent" / "Weixin" / "xwechat_files", base / "Documents" / "xwechat_files",
                                   base / "Documents" / "WeChat Files"))
        return [path for path in candidates if path.is_dir()]
    if system == "darwin":
        candidates = [
            home / "Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files",
            home / "Documents/xwechat_files",
            home / "Documents/WeChat Files",
        ]
    else:
        candidates = [
            home / ".xwechat/xwechat_files",
            home / ".local/share/xwechat_files",
            home / "Documents/xwechat_files",
            # 微信 3.x（wechat-uos 等）默认根；本地化桌面目录名无法通用推断，需显式 --root。
            home / "Documents/WeChat Files",
            home / "WeChat Files",
        ]
    return [path for path in candidates if path.is_dir()]


def account_by_id(accounts: list[Account], account_id: str | None) -> Account:
    if not accounts:
        raise NotFoundError("授权根目录下没有可用账号")
    if account_id is None:
        if len(accounts) == 1:
            return accounts[0]
        raise NotFoundError("检测到多个账号，请显式指定 --account")
    matches = [account for account in accounts if account.account_id == account_id]
    if len(matches) != 1:
        raise NotFoundError(f"授权根目录中没有唯一匹配的账号: {account_id}")
    return matches[0]


def database_files(account: Account) -> list[tuple[str, Path]]:
    root = Path(account.db_dir)
    files: list[tuple[str, Path]] = []
    try:
        for path in sorted(root.rglob("*.db")):
            assert_no_symlink_components(path, root)
            resolved = assert_within(path, root)
            if resolved.is_file():
                files.append((resolved.relative_to(root).as_posix(), resolved))
    except PermissionError as exc:
        raise PermissionProblem(f"无权枚举授权账号数据库: {root}") from exc
    return files
