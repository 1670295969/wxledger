"""显式解锁的内存安全上下文；敏感持久化只允许认证密文。"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import hashlib
import json
import os
import sqlite3
from functools import wraps
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import DecryptError, ConfigurationError, PermissionProblem
from .policy import check_private_file, checked_path, ensure_private_dir, ensure_private_file

FORMAT = "wxlocal.encrypted-store.v1"
KDF = {"name": "scrypt", "n": 32768, "r": 8, "p": 1, "length": 32}
MAGIC = b"WXLOCAL-AEAD-1\0"
_ACTIVE = contextvars.ContextVar("wxlocal_security", default=None)
_READ_SCOPE = contextvars.ContextVar("wxlocal_read_scope", default=None)
# 索引镜像上限。真实 4.x 数据集解压后正文约 785MB（公众号文章 XML 占大头），
# 512 MiB 会让合法数据无法发布，因此放宽到 2 GiB。
MAX_INDEX_BYTES = 2 * 1024**3


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def account_hash(account_id):
    return hashlib.sha256(account_id.encode("utf-8")).hexdigest()


def _password(value):
    if not isinstance(value, (str, bytes)):
        raise ConfigurationError("必须显式提供主密码")
    value = value.encode("utf-8") if isinstance(value, str) else value
    if not value or len(value) > 4096 or b"\0" in value:
        raise ConfigurationError("主密码长度或格式无效")
    return value


def read_passphrase_fd(descriptor: int) -> bytes:
    if type(descriptor) is not int or descriptor < 3:
        raise ConfigurationError("主密码必须来自显式继承的独立文件描述符")
    duplicate = None
    try:
        duplicate = os.dup(descriptor)
        source = os.fdopen(duplicate, "rb")
        duplicate = None
        with source:
            value = source.read(4098)
    except OSError:
        raise ConfigurationError("无法读取主密码文件描述符") from None
    finally:
        if duplicate is not None:
            os.close(duplicate)
    if len(value) > 4097:
        raise ConfigurationError("主密码输入过大")
    value = value[:-2] if value.endswith(b"\r\n") else value[:-1] if value.endswith(b"\n") else value
    return _password(value)


class StoreSecurity:
    def __init__(self, store_dir: Path):
        self.store_dir = ensure_private_dir(store_dir)
        self._key = None

    def __repr__(self):
        return f"StoreSecurity(unlocked={self.unlocked})"

    @property
    def unlocked(self):
        return self._key is not None

    @property
    def metadata_path(self):
        return self.store_dir / "security.json"

    def initialize(self, passphrase):
        from .store import atomic_write, FileLock
        with FileLock(self.store_dir / ".security.lock"):
            if self.metadata_path.exists():
                raise ConfigurationError("存储已初始化，禁止重置；请显式解锁")
            if any(path.name != ".security.lock" for path in self.store_dir.iterdir()):
                raise ConfigurationError("目录非空或含旧版明文状态；请使用全新store，不自动迁移或删除")
            salt = os.urandom(16)
            key = Scrypt(salt=salt, **{k: v for k, v in KDF.items() if k != "name"}).derive(_password(passphrase))
            nonce = os.urandom(12)
            metadata = {"format": FORMAT, "kdf": KDF, "salt": _b64(salt),
                        "key_check": _b64(nonce + AESGCM(key).encrypt(nonce, b"wxlocal-unlock-v1", FORMAT.encode()))}
            atomic_write(self.metadata_path, json.dumps(metadata, sort_keys=True).encode())
            self._key = key

    def unlock(self, passphrase):
        self.lock()
        path = check_private_file(self.metadata_path, missing_ok=True)
        if not path.is_file():
            raise ConfigurationError("未初始化或旧版明文store；必须显式store init使用全新目录")
        try:
            ensure_private_file(path)
            from .store import _read_index
            import io
            buffer = io.BytesIO()
            _read_index(path, buffer, max_bytes=4096)
            metadata = json.loads(buffer.getvalue())
            if set(metadata) != {"format", "kdf", "salt", "key_check"} or metadata["format"] != FORMAT or metadata["kdf"] != KDF:
                raise ValueError
            salt = base64.b64decode(metadata["salt"], validate=True)
            check = base64.b64decode(metadata["key_check"], validate=True)
            if len(salt) != 16 or len(check) != 45:
                raise ValueError
            key = Scrypt(salt=salt, **{k: v for k, v in KDF.items() if k != "name"}).derive(_password(passphrase))
            if AESGCM(key).decrypt(check[:12], check[12:], FORMAT.encode()) != b"wxlocal-unlock-v1":
                raise ValueError
        except (ValueError, TypeError, KeyError, InvalidTag, OSError, RecursionError):
            raise DecryptError("主密码错误或加密存储元数据损坏") from None
        self._key = key

    def lock(self):
        self._key = None

    def require(self):
        if not self.unlocked:
            raise PermissionProblem("加密存储已锁定；请显式解锁")

    @contextlib.contextmanager
    def activate(self):
        self.require()
        token = _ACTIVE.set(self)
        try:
            yield self
        finally:
            _ACTIVE.reset(token)

    @contextlib.contextmanager
    def scope(self, account_id, database_root):
        self.require()
        token = _READ_SCOPE.set((self, account_id, str(checked_path(Path(database_root)))))
        try:
            yield self
        finally:
            _READ_SCOPE.reset(token)

    def validate_scope(self, account_id, manifest):
        scope = _READ_SCOPE.get()
        if scope is None:
            return
        owner, expected_account, database_root = scope
        compatibility = manifest.get("compatibility", {})
        if (owner is not self or account_id != expected_account
                or not isinstance(compatibility, dict)
                or compatibility.get("account_id") != expected_account
                or compatibility.get("database_root") != database_root):
            from .errors import NotFoundError
            raise NotFoundError("授权来源尚无匹配快照，请先执行 refresh")

    def encrypt(self, data: bytes, purpose: str) -> bytes:
        self.require()
        nonce = os.urandom(12)
        return MAGIC + nonce + AESGCM(self._key).encrypt(nonce, data, (FORMAT + ":" + purpose).encode())

    def decrypt(self, data: bytes, purpose: str) -> bytes:
        self.require()
        try:
            if not data.startswith(MAGIC):
                raise ValueError
            payload = data[len(MAGIC):]
            return AESGCM(self._key).decrypt(payload[:12], payload[12:], (FORMAT + ":" + purpose).encode())
        except (ValueError, InvalidTag):
            raise DecryptError("加密对象认证失败；拒绝明文或损坏数据") from None


def require_security(store_dir=None):
    security = _ACTIVE.get()
    if security is None:
        raise PermissionProblem("加密存储已锁定；请显式解锁")
    security.require()
    if store_dir is not None and Path(store_dir).absolute() != security.store_dir:
        raise PermissionProblem("安全上下文不属于此存储")
    return security


def secured(function):
    @wraps(function)
    def guarded(self, *args, **kwargs):
        with self.security.activate():
            return function(self, *args, **kwargs)
    return guarded


def purpose_for(path):
    security = require_security()
    try:
        relative = checked_path(Path(path)).relative_to(security.store_dir)
        parts = list(relative.parts)
        from .store import GENERATION_RE
        if (len(parts) == 5 and parts[0] == "accounts" and parts[2] == "generations"
                and parts[3].startswith(".building-")
                and GENERATION_RE.fullmatch(parts[3].removeprefix(".building-"))):
            parts[3] = parts[3].removeprefix(".building-")
        return Path(*parts).as_posix()
    except ValueError:
        raise PermissionProblem("加密对象超出安全存储") from None


def read_encrypted(path, max_bytes):
    require_security()
    purpose = purpose_for(path)
    path = check_private_file(path)
    ensure_private_file(path)
    if path.stat().st_size > max_bytes + 128:
        raise DecryptError("加密对象超过读取预算")
    from .store import _read_index
    import io
    buffer = io.BytesIO()
    _read_index(path, buffer, max_bytes=max_bytes + 128)
    plaintext = require_security().decrypt(buffer.getvalue(), purpose)
    if len(plaintext) > max_bytes:
        raise DecryptError("解密对象超过读取预算")
    return plaintext


def write_encrypted(path, data):
    from .store import atomic_write
    atomic_write(path, require_security().encrypt(data, purpose_for(path)))


def memory_index(path, *, writable=False):
    """把加密索引加载成内存 SQLite。

    deserialize() 得到的连接，缓冲区固定为镜像大小，任何需要新增页的写入都会
    返回 SQLITE_FULL（实测：316276 页的真实索引连一行都插不进去）。因此
    writable=True 时先反序列化到只读缓冲，再用 backup API 复制进一个全新的
    可增长内存库；只读路径保持不变，避免每次查询多付一次全库复制。
    """
    from .errors import UnsupportedCapability
    if not hasattr(sqlite3.Connection, "deserialize") or not hasattr(sqlite3.Connection, "serialize"):
        raise UnsupportedCapability("当前SQLite不支持内存索引序列化")
    data = read_encrypted(path, MAX_INDEX_BYTES)
    source = sqlite3.connect(":memory:")
    target = None
    try:
        source.execute("PRAGMA temp_store=MEMORY")
        source.execute("PRAGMA trusted_schema=OFF")
        source.deserialize(data)
        if writable:
            target = sqlite3.connect(":memory:")
            target.execute("PRAGMA temp_store=MEMORY")
            target.execute("PRAGMA trusted_schema=OFF")
            source.backup(target)
            source.close()
            source = None
            connection = target
            target = None
        else:
            connection = source
            source = None
        connection.execute("PRAGMA secure_delete=ON")
        return connection
    except sqlite3.Error:
        for handle in (target, source):
            with contextlib.suppress(sqlite3.Error):
                if handle is not None:
                    handle.close()
        raise DecryptError("加密内存索引格式损坏") from None
    except BaseException:
        for handle in (target, source):
            with contextlib.suppress(sqlite3.Error):
                if handle is not None:
                    handle.close()
        raise


class BorrowedConnection:
    """将连接借给现有解析器；底层连接由安全作用域关闭。"""
    def __init__(self, connection):
        self.connection = connection

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def close(self):
        pass
