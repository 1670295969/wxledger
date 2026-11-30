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
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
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


    def stream_decryptor(self, purpose: str, tag: bytes, limit: int,
                         expected: int | None = None) -> "_StreamDecryptor":
        """大对象流式解密写入端；密钥不出本对象。"""
        self.require()
        return _StreamDecryptor(self._key, purpose, tag, limit, expected)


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


class _StreamDecryptor:
    """顺序解密写入端。

    一次性 `AESGCM.decrypt()` 会为 1.24GB 索引同时驻留「输入副本 + 输出 + 返回副本」，
    实测峰值 4.9GB。这里按 1MB 块就地解密，只保留一份明文；AEAD 语义不变：
    先校验 MAGIC，AAD 仍是 `FORMAT:purpose`，末 16 字节作为 tag 参与认证，
    在 `finish()` 通过前不交出任何明文。
    """

    __slots__ = ("key", "purpose", "tag", "limit", "head", "tail", "decryptor", "plaintext",
                 "expected", "offset")

    def __init__(self, key, purpose, tag, limit, expected=None):
        self.key = key
        self.purpose = purpose
        self.tag = tag
        self.limit = limit
        self.head = b""
        self.tail = b""
        self.decryptor = None
        # 已知明文长度时一次预分配：bytearray 边追加边扩容会在中途多留一份旧缓冲，
        # 让 24MB 的分片在解密瞬间顶到 3×（实测峰值差 20~30MB）。
        self.expected = expected if isinstance(expected, int) and expected >= 0 else None
        self.plaintext = bytearray(self.expected) if self.expected else bytearray()
        self.offset = 0

    def write(self, block):
        if self.decryptor is None:
            self.head += block
            if len(self.head) <= len(MAGIC) + 12:
                return len(block)
            if not self.head.startswith(MAGIC):
                raise DecryptError("加密对象认证失败；拒绝明文或损坏数据")
            nonce = bytes(self.head[len(MAGIC):len(MAGIC) + 12])
            block = self.head[len(MAGIC) + 12:]
            self.head = b""
            self.decryptor = Cipher(algorithms.AES(self.key), modes.GCM(nonce, self.tag)).decryptor()
            self.decryptor.authenticate_additional_data((FORMAT + ":" + self.purpose).encode())
        buffered = self.tail + block
        if len(buffered) <= 16:
            self.tail = buffered
            return len(block)
        emit, self.tail = buffered[:-16], buffered[-16:]
        chunk = self.decryptor.update(emit)
        if self.expected is not None:
            end = self.offset + len(chunk)
            if end > self.expected:
                raise DecryptError("加密对象长度与声明的明文长度不符")
            self.plaintext[self.offset:end] = chunk
            self.offset = end
        else:
            self.plaintext += chunk
        if len(self.plaintext) > self.limit:
            raise DecryptError("解密对象超过读取预算")
        return len(block)

    def finish(self):
        if self.decryptor is None or len(self.tail) != 16:
            raise DecryptError("加密对象认证失败；拒绝明文或损坏数据")
        try:
            if self.tail != self.tag:
                raise InvalidTag
            self.decryptor.finalize()
        except (ValueError, InvalidTag):
            raise DecryptError("加密对象认证失败；拒绝明文或损坏数据") from None
        if self.expected is not None and self.offset != self.expected:
            raise DecryptError("加密对象长度与声明的明文长度不符")
        return self.plaintext


def _read_tail(path, size):
    """只读密文末尾 size 字节（用于取 AEAD tag），避免为拿 tag 全文预读一遍。"""
    import stat as stat_module
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        opened = os.fstat(handle.fileno())
        if (opened.st_nlink != 1 or opened.st_uid != os.geteuid()
                or stat_module.S_IMODE(opened.st_mode) != 0o600):
            raise DecryptError("加密对象属性异常；拒绝读取")
        handle.seek(0, os.SEEK_END)
        total = handle.tell()
        if total < size:
            raise DecryptError("加密对象认证失败；拒绝明文或损坏数据")
        handle.seek(total - size)
        tail = handle.read(size)
        if len(tail) != size:
            raise DecryptError("加密对象认证失败；拒绝明文或损坏数据")
        return tail


def read_encrypted(path, max_bytes):
    security = require_security()
    purpose = purpose_for(path)
    path = check_private_file(path)
    ensure_private_file(path)
    if path.stat().st_size > max_bytes + 128:
        raise DecryptError("加密对象超过读取预算")
    from .store import _read_index
    # tag 只读文件尾 16 字节；主体一次性流式解密（走 _read_index 的文件身份校验）。
    # 明文长度由密文长度唯一确定（MAGIC + nonce + 明文 + tag），据此预分配缓冲，
    # 峰值稳定在「明文一份 + 内存库一份」。
    expected = max(0, path.stat().st_size - len(MAGIC) - 12 - 16)
    sink = security.stream_decryptor(purpose, _read_tail(path, 16), max_bytes, expected)
    _read_index(path, sink, max_bytes=max_bytes + 128, digest=False,
                chunk_bytes=4 * 1024 * 1024)
    return sink.finish()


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
        # deserialize 已把整库拷进 SQLite 自己的内存，明文字节不再需要，
        # 立刻释放，避免"明文 + 内存库"两份长期共存。
        data = None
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
