"""Typed, account- and database-bound key material storage."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import profiles as profile_registry
from .security import require_security, account_hash, read_encrypted, write_encrypted
from .errors import KeyStoreError, NotFoundError, PathBoundaryError, PermissionProblem
from .policy import (
    check_private_file,
    checked_path,
    ensure_private_dir,
    ensure_private_file,
    require_private_state,
)

PROFILE_ID = profile_registry.DEFAULT_PROFILE_ID
MAX_KEY_RECORD_BYTES = 64 * 1024
MAX_KEY_INPUT_BYTES = 8192


@dataclass(frozen=True)
class KeyMaterial:
    kind: str
    secret: bytes = field(repr=False)
    salt_hex: str
    profile_id: str
    account_id: str
    database_path: str

    def __post_init__(self) -> None:
        if self.kind not in {"passphrase", "raw_key"}:
            raise KeyStoreError("密钥材料类型必须是 passphrase 或 raw_key")
        if not profile_registry.is_valid(self.profile_id):
            raise KeyStoreError("未知的 SQLCipher profile")
        if not re.fullmatch(r"[0-9a-f]{32}", self.salt_hex):
            raise KeyStoreError("绑定的数据库 salt 格式无效")
        if not self.account_id or self.database_path.startswith("/") or ".." in Path(self.database_path).parts:
            raise KeyStoreError("密钥绑定的账号或数据库路径无效")
        if self.kind == "raw_key" and len(self.secret) != 32:
            raise KeyStoreError("SQLCipher raw key 必须为 32 字节")
        if self.kind == "passphrase" and (not self.secret or len(self.secret) > 4096):
            raise KeyStoreError("passphrase 长度无效")


def _safe_account_id(account_id: str) -> str:
    if not account_id or account_id in {".", ".."} or any(c in account_id for c in "/\\\0"):
        raise PathBoundaryError("账号标识不是安全的单一路径名称")
    return account_id


def _entry_path(store_dir: Path, account_id: str, database_path: str) -> Path:
    require_security(store_dir)
    account_id = account_hash(_safe_account_id(account_id))
    normalized = Path(database_path)
    if normalized.is_absolute() or not database_path or ".." in normalized.parts:
        raise PathBoundaryError("数据库绑定必须是账号 db_storage 内的相对路径")
    digest = hashlib.sha256(database_path.encode("utf-8")).hexdigest()
    directory = ensure_private_dir(store_dir / "keys" / account_id)
    return directory / f"{digest}.enc"


def _encode(material: KeyMaterial) -> bytes:
    record = {
        "format": 1,
        "kind": material.kind,
        "secret_b64": base64.b64encode(material.secret).decode("ascii"),
        "salt_hex": material.salt_hex,
        "profile_id": material.profile_id,
        "account_id": material.account_id,
        "database_path": material.database_path,
    }
    return (json.dumps(record, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")


def _decode(path: Path) -> KeyMaterial:
    ensure_private_file(path)
    try:
        data = read_encrypted(path, MAX_KEY_RECORD_BYTES)
        if len(data) > MAX_KEY_RECORD_BYTES:
            raise KeyStoreError(f"密钥记录过大: {path.name}")
        record = json.loads(data.decode("utf-8"))
        if not isinstance(record, dict) or set(record) != {
            "format", "kind", "secret_b64", "salt_hex", "profile_id", "account_id", "database_path"
        } or record["format"] != 1:
            raise ValueError("unsupported key record")
        secret = base64.b64decode(record["secret_b64"], validate=True)
        return KeyMaterial(
            kind=record["kind"],
            secret=secret,
            salt_hex=record["salt_hex"],
            profile_id=record["profile_id"],
            account_id=record["account_id"],
            database_path=record["database_path"],
        )
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise KeyStoreError(f"密钥记录损坏或格式未知: {path.name}") from exc


def store_material(store_dir: Path, material: KeyMaterial) -> Path:
    from .store import atomic_write

    data = _encode(material)
    if len(data) > MAX_KEY_RECORD_BYTES:
        raise KeyStoreError("密钥记录过大")
    path = _entry_path(store_dir, material.account_id, material.database_path)
    write_encrypted(path, data)
    return path


def import_file(
    store_dir: Path,
    account_id: str,
    database_path: str,
    salt: bytes,
    kind: str,
    source_file: Path,
    profile_id: str = profile_registry.AUTO_PROFILE,
) -> Path:
    if os.name == "nt":
        raise PermissionProblem("尚未验证 Windows 密钥输入文件的 DACL，拒绝导入")
    if not profile_registry.is_valid(profile_id):
        raise KeyStoreError("未知的 SQLCipher profile")
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        source_file = checked_path(source_file)
        if not stat.S_ISREG(source_file.lstat().st_mode):
            raise KeyStoreError("密钥输入必须是普通文件")
        with os.fdopen(os.open(source_file, flags), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise KeyStoreError("密钥输入必须是当前用户拥有的普通文件，且不能有额外硬链接")
            if info.st_mode & 0o077:
                raise KeyStoreError("密钥输入文件对组或其他用户可访问，请先收紧权限")
            payload = source.read(MAX_KEY_INPUT_BYTES + 1)
    except OSError as exc:
        raise KeyStoreError(f"无法安全读取密钥输入文件: {source_file}") from exc
    if len(payload) > MAX_KEY_INPUT_BYTES:
        raise KeyStoreError("密钥输入文件过大")
    secret = _parse_secret(kind, payload)
    material = KeyMaterial(
        kind=kind,
        secret=secret,
        salt_hex=salt.hex(),
        profile_id=profile_id,
        account_id=account_id,
        database_path=database_path,
    )
    return store_material(store_dir, material)


def from_prompt(kind: str, value: str) -> bytes:
    return _parse_secret(kind, value.encode("utf-8"))


def _parse_secret(kind: str, payload: bytes) -> bytes:
    if kind == "passphrase":
        value = payload[:-2] if payload.endswith(b"\r\n") else payload[:-1] if payload.endswith(b"\n") else payload
        if not value or len(value) > 4096 or b"\0" in value:
            raise KeyStoreError("passphrase 内容无效")
        try:
            value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KeyStoreError("SQLCipher passphrase 必须是 UTF-8") from exc
        return value
    if kind == "raw_key":
        try:
            value = payload.decode("ascii").strip()
            if value.lower().startswith("x'") and value.endswith("'"):
                value = value[2:-1]
            raw = bytes.fromhex(value)
        except (UnicodeDecodeError, ValueError) as exc:
            raise KeyStoreError("raw key 文件应包含 64 个十六进制字符") from exc
        if len(raw) != 32:
            raise KeyStoreError("SQLCipher raw key 必须是 32 字节")
        return raw
    raise KeyStoreError("key kind 必须是 passphrase 或 raw_key")


def load_material(
    store_dir: Path,
    account_id: str,
    database_path: str,
    salt: bytes,
) -> KeyMaterial:
    path = check_private_file(_entry_path(store_dir, account_id, database_path), missing_ok=True)
    if not path.is_file():
        legacy_paths = (path.with_suffix(".json"), store_dir / "keys" / _safe_account_id(account_id) / path.with_suffix(".json").name)
        if any(checked_path(candidate).exists() for candidate in legacy_paths):
            raise KeyStoreError("发现旧版明文密钥记录；拒绝迁移，请使用全新store显式重新导入")
        raise NotFoundError("尚未为此账号和数据库导入密钥")
    material = _decode(path)
    if material.account_id != account_id or material.database_path != database_path:
        raise KeyStoreError("密钥绑定与请求的账号或数据库不匹配")
    if material.salt_hex != salt.hex():
        raise KeyStoreError("密钥绑定的 salt 与数据库不匹配")
    return material


def key_record_identity(store_dir: Path, account_id: str, database_path: str) -> dict:
    """读取有界私有密钥记录的版本；不向调用者返回密钥内容。"""
    path = check_private_file(_entry_path(store_dir, account_id, database_path), missing_ok=True)
    try:
        path.lstat()
    except FileNotFoundError:
        return {"status": "missing"}
    ensure_private_file(path)
    before = path.lstat()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        version = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if version(before) != version(opened):
            raise KeyStoreError("密钥记录在读取前发生变化")
        payload = source.read(MAX_KEY_RECORD_BYTES + 1)
        if len(payload) > MAX_KEY_RECORD_BYTES:
            raise KeyStoreError("密钥记录过大")
        if version(before) != version(os.fstat(source.fileno())):
            raise KeyStoreError("密钥记录在读取期间发生变化")
    if version(before) != version(check_private_file(path).stat()):
        raise KeyStoreError("密钥记录在读取后发生变化")
    return {"status": "present", "version": list(version(before)),
            "content_sha256": hashlib.sha256(payload).hexdigest()}


def inspect_keys(store_dir: Path, account_id: str) -> list[dict[str, str]]:
    require_private_state()
    require_security(store_dir)
    directory = checked_path(store_dir / "keys" / account_hash(_safe_account_id(account_id)))
    if not directory.exists():
        return []
    entries = []
    for path in sorted(directory.glob("*.enc")):
        material = _decode(path)
        entries.append(
            {
                "kind": material.kind,
                "profile_id": material.profile_id,
                "account_id": material.account_id,
                "database_path": material.database_path,
                "salt_hex": material.salt_hex,
            }
        )
    return entries
