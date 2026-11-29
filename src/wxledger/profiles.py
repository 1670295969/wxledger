"""受支持的 SQLCipher 参数组合（profile）注册表。

微信各代使用不同的 SQLCipher 参数：4.x 为 4096 页 + PBKDF2-HMAC-SHA512(256000) + HMAC-SHA512，
3.x 为 PBKDF2-HMAC-SHA1(64000) + HMAC-SHA1（页大小 1024 与 4096 两种实测形态）。

本模块只描述参数，不做任何猜测：
- 每个 profile 都必须用页级 HMAC 认证通过才被采用，参数不符只会认证失败，不会被当作"另一把密钥"接受；
- 允许的取值全部来自本注册表，配置文件与命令行不能注入任意 pragma 值；
- ``auto`` 表示"由认证结果决定"，不是"跳过认证"。
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import UnsupportedCapability

AUTO_PROFILE = "auto"


@dataclass(frozen=True)
class CipherProfile:
    profile_id: str
    compatibility: int
    page_size: int
    kdf_iter: int
    kdf_algorithm: str
    hmac_algorithm: str
    fast_kdf_iter: int
    reserve_size: int

    def validate(self) -> "CipherProfile":
        if PROFILE_BY_ID.get(self.profile_id) != self:
            raise UnsupportedCapability("未知SQLCipher参数组合，拒绝降级")
        return self


SQLCIPHER4_4096 = CipherProfile(
    profile_id="sqlcipher4-4096-pbkdf2-sha512-hmac-sha512-v1",
    compatibility=4,
    page_size=4096,
    kdf_iter=256_000,
    kdf_algorithm="PBKDF2_HMAC_SHA512",
    hmac_algorithm="HMAC_SHA512",
    fast_kdf_iter=2,
    reserve_size=80,
)

SQLCIPHER3_4096 = CipherProfile(
    profile_id="sqlcipher3-4096-pbkdf2-sha1-hmac-sha1-v1",
    compatibility=3,
    page_size=4096,
    kdf_iter=64_000,
    kdf_algorithm="PBKDF2_HMAC_SHA1",
    hmac_algorithm="HMAC_SHA1",
    fast_kdf_iter=2,
    reserve_size=48,
)

SQLCIPHER3_1024 = CipherProfile(
    profile_id="sqlcipher3-1024-pbkdf2-sha1-hmac-sha1-v1",
    compatibility=3,
    page_size=1024,
    kdf_iter=64_000,
    kdf_algorithm="PBKDF2_HMAC_SHA1",
    hmac_algorithm="HMAC_SHA1",
    fast_kdf_iter=2,
    reserve_size=48,
)

# 顺序即认证尝试顺序：先 4.x（当前主流），再 3.x。顺序不构成信任差异，全部都要过页认证。
PROFILES: tuple[CipherProfile, ...] = (SQLCIPHER4_4096, SQLCIPHER3_4096, SQLCIPHER3_1024)
PROFILE_BY_ID = {profile.profile_id: profile for profile in PROFILES}
DEFAULT_PROFILE_ID = SQLCIPHER4_4096.profile_id
PROFILE_IDS = tuple(profile.profile_id for profile in PROFILES)
SUPPORTED_PAGE_SIZES = frozenset(profile.page_size for profile in PROFILES)
MIN_PAGE_SIZE = min(SUPPORTED_PAGE_SIZES)
MAX_RESERVE_SIZE = max(profile.reserve_size for profile in PROFILES)


def is_valid(profile_id: object) -> bool:
    return isinstance(profile_id, str) and (profile_id == AUTO_PROFILE or profile_id in PROFILE_BY_ID)


def candidates(profile_id: str) -> tuple[CipherProfile, ...]:
    """返回需要尝试的 profile 序列；未知取值直接拒绝，不静默回退到默认。"""
    if profile_id == AUTO_PROFILE:
        return PROFILES
    if profile_id not in PROFILE_BY_ID:
        raise UnsupportedCapability("未知的 SQLCipher profile 标识")
    return (PROFILE_BY_ID[profile_id],)


def identity() -> str:
    """profile 集合身份；参数集合变化会使既有缓存失效，避免用旧索引解释新参数。"""
    return "profiles:" + ",".join(PROFILE_IDS)


def describe() -> list[dict[str, object]]:
    return [
        {
            "profile_id": profile.profile_id,
            "compatibility": profile.compatibility,
            "page_size": profile.page_size,
            "kdf_iter": profile.kdf_iter,
            "kdf_algorithm": profile.kdf_algorithm,
            "hmac_algorithm": profile.hmac_algorithm,
            "reserve_size": profile.reserve_size,
        }
        for profile in PROFILES
    ]
