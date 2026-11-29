"""SQLCipher 认证只读连接；不提供明文落盘解密。

支持多个参数组合（profile）：4.x 与 3.x 的 PBKDF2/HMAC 算法不同，页大小可能是 4096 或 1024。
参数组合必须在页级 HMAC 认证中自证：认证失败的组合被丢弃，绝不"按最像的"接受。
"""

from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import profiles as profile_registry
from .errors import DecryptError, StructureUnverifiable, WxLocalError, UnsupportedCapability
from .keys import KeyMaterial
from .policy import checked_path

PROFILE = profile_registry.SQLCIPHER4_4096
# 兼容既有导入：默认 profile 的标识。
PROFILE_ID = profile_registry.DEFAULT_PROFILE_ID


def _engine() -> Any:
    try:
        import sqlcipher3
    except ImportError:
        raise UnsupportedCapability("缺少SQLCipher4引擎") from None
    connection = sqlcipher3.connect(":memory:")
    try:
        version = connection.execute("PRAGMA cipher_version").fetchone()
    finally:
        connection.close()
    if not version or not str(version[0]).startswith("4."):
        raise UnsupportedCapability("当前引擎不是受支持的SQLCipher4")
    return sqlcipher3


def is_plain_sqlite(path: Path) -> bool:
    try:
        from .snapshot import read_source_prefix
        return read_source_prefix(path) == b"SQLite format 3\0"
    except OSError:
        raise DecryptError("无法读取数据库文件") from None


def database_salt(path: Path) -> bytes:
    try:
        from .snapshot import read_source_prefix
        salt = read_source_prefix(path)
    except OSError:
        raise DecryptError("无法读取数据库salt") from None
    if len(salt) != 16 or salt == b"SQLite format 3\0":
        raise DecryptError("数据库没有可绑定的SQLCipher salt")
    return salt


def _apply_profile(connection, profile: profile_registry.CipherProfile) -> None:
    """逐项显式设置参数；取值只能来自注册表，不接受外部字符串拼入 pragma。"""
    profile.validate()
    connection.execute(f"PRAGMA cipher_page_size = {profile.page_size:d}")
    connection.execute(f"PRAGMA kdf_iter = {profile.kdf_iter:d}")
    connection.execute(f"PRAGMA cipher_kdf_algorithm = {profile.kdf_algorithm}")
    connection.execute(f"PRAGMA cipher_hmac_algorithm = {profile.hmac_algorithm}")
    connection.execute("PRAGMA cipher_use_hmac = ON")
    connection.execute(f"PRAGMA fast_kdf_iter = {profile.fast_kdf_iter:d}")


def _connect(path: Path, material: KeyMaterial, profile: profile_registry.CipherProfile):
    engine = _engine()
    uri = "file:" + quote(os.fspath(checked_path(path)), safe="/") + "?mode=ro"
    connection = engine.connect(uri, uri=True, timeout=10.0)
    try:
        if material.kind == "raw_key":
            connection.execute(f'PRAGMA key = "x\'{material.secret.hex()}\'"')
        else:
            escaped = material.secret.decode("utf-8").replace("'", "''")
            connection.execute(f"PRAGMA key = '{escaped}'")
        _apply_profile(connection, profile)
        connection.execute("PRAGMA temp_store=MEMORY")
        connection.execute("PRAGMA query_only=ON")
        return connection
    except Exception:
        connection.close()
        raise DecryptError("SQLCipher上下文初始化失败") from None


def _cipher_integrity_check(connection) -> dict[str, int]:
    """全页 HMAC 认证；只放行文件尾部不属于数据库的预分配页。

    SQLCipher 的 ``cipher_integrity_check`` 按"文件长度 / 页大小"扫描，而 WCDB 会把
    文件预分配得比逻辑库更大（实测 message_0.db 48640 页文件只有 46627 页是数据库），
    尾部预留页的 HMAC 必然对不上。``page_count`` 之外的页不参与任何 SQL 读取，
    放行它们不会让未认证内容进入结果；声明范围之内只要有一页失败仍然拒绝。
    """
    try:
        issues = connection.execute("PRAGMA cipher_integrity_check").fetchall()
    except Exception:
        raise UnsupportedCapability("引擎未提供页认证检查，拒绝处理密文") from None
    if not issues:
        return {"tail_pages": 0}
    try:
        page_count = int(connection.execute("PRAGMA page_count").fetchone()[0] or 0)
    except Exception:
        raise DecryptError("无法读取数据库页数，拒绝放行未认证页") from None
    outside = 0
    for row in issues:
        message = row[0] if isinstance(row, (tuple, list)) else row
        match = re.search(r"(\d+)\D*$", str(message))
        if match is None or int(match.group(1)) <= page_count:
            raise DecryptError("SQLCipher页认证失败")
        outside += 1
    return {"tail_pages": outside}


def _sqlite_integrity_check(connection):
    try:
        result = connection.execute("PRAGMA integrity_check").fetchall()
    except Exception:
        # 页认证已经在 _cipher_integrity_check 里逐页通过，这里的失败只可能是结构性
        # 原因（典型是 WCDB 自定义 FTS 虚拟表模块本机未注册，integrity_check 无法执行）。
        # 不能伪装成"密钥不对"，也不能当作"已校验"。
        raise StructureUnverifiable("数据库结构检查无法执行（虚拟表模块不可用）") from None
    if result != [("ok",)]:
        raise DecryptError("数据库完整性检查失败")


@contextlib.contextmanager
def authenticated_connection(source: Path, material: KeyMaterial, *, detected: dict[str, str] | None = None):
    """按 profile 逐个认证；只有页认证与结构检查都通过的连接才会交给调用方。

    ``detected`` 非空时写入实际生效的 profile 标识，便于 manifest 如实记录，
    且不额外跑一次 KDF。
    """
    if database_salt(source).hex() != material.salt_hex:
        raise DecryptError("密钥salt绑定不匹配")
    # 引擎缺失是环境问题，必须如实上报，不能被下面的 profile 循环伪装成"认证失败"。
    _engine()
    attempted = profile_registry.candidates(material.profile_id)
    for profile in attempted:
        connection = None
        stats: dict[str, int] = {}
        try:
            connection = _connect(source, material, profile)
            stats = _cipher_integrity_check(connection)
            _sqlite_integrity_check(connection)
        except DecryptError:
            # 该参数组合认证失败是预期路径：可能是另一代 profile，也可能是密钥不对；
            # 只有全部候选都失败才判定为无法认证。
            if connection is not None:
                connection.close()
            continue
        except StructureUnverifiable:
            # 页认证已过，是结构层面的能力缺失；换 profile 也不会变好，直接上报。
            if connection is not None:
                connection.close()
            raise
        except UnsupportedCapability:
            # 引擎能力缺失属于环境问题，不能当作"换一个 profile 再试"。
            if connection is not None:
                connection.close()
            raise
        except Exception:
            if connection is not None:
                connection.close()
            continue
        try:
            if detected is not None:
                detected["profile_id"] = profile.profile_id
                if stats.get("tail_pages"):
                    detected["unauthenticated_tail_pages"] = str(stats["tail_pages"])
            yield connection
            break
        except WxLocalError:
            raise
        except Exception:
            raise DecryptError("密文数据库解析失败") from None
        finally:
            connection.close()
    else:
        raise DecryptError(f"无法认证密文数据库：{len(attempted)} 个受支持 profile 均未通过页认证")


def verify_raw_key(path: Path, raw_key: bytes) -> str | None:
    """用候选 raw key 认证数据库；成功时返回命中的 profile 标识，否则 None。

    只读首页元数据，不返回记录内容、不落盘，用于内存捕获后的候选甄别。
    """
    if not isinstance(raw_key, bytes) or len(raw_key) != 32:
        return None
    try:
        salt = database_salt(path)
    except Exception:
        return None
    material = KeyMaterial(
        kind="raw_key",
        secret=raw_key,
        salt_hex=salt.hex(),
        profile_id=profile_registry.AUTO_PROFILE,
        account_id="probe",
        database_path="probe",
    )
    for profile in profile_registry.PROFILES:
        connection = None
        try:
            connection = _connect(path, material, profile)
            # 读取 sqlite_master 会触发页 1 的 HMAC 校验；密钥或参数错误时引擎拒绝。
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return profile.profile_id
        except Exception:
            continue
        finally:
            if connection is not None:
                connection.close()
    return None


def backup_database(source: Path, destination: Path, material: KeyMaterial | None):
    raise UnsupportedCapability("0.4禁止将解密数据库落盘；请使用认证只读连接")


def capability():
    try:
        engine = _engine()
        conn = engine.connect(":memory:")
        try:
            version = conn.execute("PRAGMA cipher_version").fetchone()[0]
        finally:
            conn.close()
        return {"status": "available", "engine": "sqlcipher3-binary", "cipher_version": version,
                "profile_id": PROFILE_ID, "default_profile_id": PROFILE_ID,
                "supported_profiles": profile_registry.describe(),
                "profile_selection": "explicit or auto-detect; every candidate must pass page-level HMAC",
                "per_page_hmac": "engine-authenticated"}
    except UnsupportedCapability as exc:
        return {"status": "unavailable", "reason": str(exc)}
