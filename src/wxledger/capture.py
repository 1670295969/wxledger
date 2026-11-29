"""从运行中的微信进程内存捕获 SQLCipher raw key（仅 Linux）。

实现的依据是公开工作记录的事实描述，不含上游代码：
- 微信 4.x 每个数据库使用独立的 32 字节 raw key 与 16 字节 salt（文件头前 16 字节）；
- 为避免重复 PBKDF2，派生后的 raw key 会以 ``x'<hex>'`` 字符串形式缓存在进程内存；
- Linux 需要读 ``/proc/<pid>/maps`` 与 ``/proc/<pid>/mem``，通常要求 root 或 CAP_SYS_PTRACE。

安全边界：
- 只读目标进程内存，不 attach、不写、不暂停、不改动微信；
- 仅接受可确认为微信的进程（comm 或 exe 名），拒绝扫描任意 pid；
- 捕获到的密钥只经 :func:`wxledger.keys.store_material` 加密写入私有 vault，从不回显或返回明文；
- 权限不足、平台不支持、候选超预算时 fail-closed 退出，不做降级猜测。
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from pathlib import Path

from .errors import BudgetError, KeyStoreError, NotFoundError, PermissionProblem, UnsupportedCapability
from .keys import KeyMaterial, store_material

# 内存里 raw key 的缓存形态：x'<64 hex>' 或 x'<64 hex key + 32 hex salt>'。
_KEY_PATTERN = re.compile(rb"x'([0-9a-fA-F]{64}(?:[0-9a-fA-F]{32})?)'")
_WECHAT_NAMES = {"wechat", "weixin", "wechatappex", "wechat.exe", "weixin.exe"}
_SKIP_PREFIXES = ("/dev/", "/sys/", "/proc/", "/memfd:")
_DEFAULT_MAX_SCAN_BYTES = 1024 * 1024 * 1024
_DEFAULT_MAX_REGION_BYTES = 512 * 1024 * 1024
_DEFAULT_MAX_CANDIDATES = 4096
# 每个"候选密钥 × 目标库"的页认证都算一次；3.x 的多库共用同一把 key 时成本随库数增长。
_DEFAULT_MAX_VERIFICATIONS = 20_000
_CHUNK_BYTES = 4 * 1024 * 1024
_OVERLAP_BYTES = 256


def _platform_supported() -> bool:
    return sys.platform.startswith("linux")


def _read_text(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _process_identity(pid: int) -> tuple[str, str]:
    comm = _read_text(f"/proc/{pid}/comm").strip()
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    return comm, exe


def _is_wechat(comm: str, exe: str) -> bool:
    name = comm.strip().lower()
    if name in _WECHAT_NAMES:
        return True
    base = os.path.basename(exe).lower()
    if base in _WECHAT_NAMES:
        return True
    lowered = exe.lower()
    return lowered.startswith("/opt/wechat/") or "/xwechat/" in lowered


def find_wechat_processes() -> list[dict[str, object]]:
    """枚举可识别的微信进程；不读取任何进程内存。"""
    if not _platform_supported():
        raise UnsupportedCapability("自动密钥捕获目前只在 Linux 实现")
    found = []
    for entry in sorted(os.listdir("/proc")):
        if not entry.isdigit():
            continue
        pid = int(entry)
        comm, exe = _process_identity(pid)
        if not comm:
            continue
        if _is_wechat(comm, exe):
            found.append({"pid": pid, "comm": comm, "exe": exe})
    if not found:
        raise NotFoundError("未找到运行中的微信进程；请先登录并保持微信运行")
    return found


def _readable_regions(pid: int) -> list[tuple[int, int, str]]:
    """解析 maps，返回 (start, end, path)，只保留可读区域。"""
    regions = []
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split(maxsplit=5)
                if len(fields) < 5:
                    continue
                addresses, perms = fields[0], fields[1]
                if "r" not in perms:
                    continue
                path = fields[5].strip() if len(fields) > 5 else ""
                if path.startswith(_SKIP_PREFIXES):
                    continue
                try:
                    start_text, end_text = addresses.split("-")
                    start, end = int(start_text, 16), int(end_text, 16)
                except ValueError:
                    continue
                if end > start:
                    regions.append((start, end, path))
    except OSError as exc:
        raise PermissionProblem("无法枚举微信进程内存区域") from exc
    return regions


def _priority(path: str) -> int:
    if not path:
        return 0
    if path == "[heap]":
        return 0
    if path.startswith("["):
        return 1
    return 2


def _open_mem(pid: int) -> int:
    try:
        return os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    except PermissionError as exc:
        raise PermissionProblem(
            "读取微信进程内存被系统拒绝；需要 root 或 CAP_SYS_PTRACE，且 yama ptrace_scope 不应阻止该进程"
        ) from exc
    except OSError as exc:
        raise PermissionProblem("无法打开微信进程内存") from exc


def _candidates_from(data: bytes) -> set[str]:
    return {match.group(1).decode("ascii").lower() for match in _KEY_PATTERN.finditer(data)}


def scan_for_candidates(
    pid: int,
    *,
    max_scan_bytes: int = _DEFAULT_MAX_SCAN_BYTES,
    max_region_bytes: int = _DEFAULT_MAX_REGION_BYTES,
    max_candidates: int = _DEFAULT_MAX_CANDIDATES,
) -> dict[str, object]:
    """扫描进程内存，返回候选密钥（只读，不修改目标）。"""
    if not _platform_supported():
        raise UnsupportedCapability("自动密钥捕获目前只在 Linux 实现")
    if max_scan_bytes <= 0 or max_region_bytes <= 0 or max_candidates <= 0:
        raise BudgetError("内存扫描预算必须为正整数")
    regions = _readable_regions(pid)
    if not regions:
        raise NotFoundError("微信进程没有可读内存区域")
    ordered = sorted(regions, key=lambda item: (_priority(item[2]), item[0]))
    candidates: set[str] = set()
    scanned = 0
    visited = 0
    fd = _open_mem(pid)
    try:
        for start, end, _path in ordered:
            if scanned >= max_scan_bytes or len(candidates) >= max_candidates:
                break
            length = min(end - start, max_region_bytes, max_scan_bytes - scanned)
            if length <= 0:
                continue
            tail = b""
            offset = start
            remaining = length
            while remaining > 0:
                want = min(_CHUNK_BYTES, remaining)
                try:
                    data = os.pread(fd, want, offset)
                except OSError:
                    data = b""
                if not data:
                    break
                window = tail + data
                candidates |= _candidates_from(window)
                tail = window[-_OVERLAP_BYTES:]
                offset += len(data)
                remaining -= len(data)
                scanned += len(data)
                if scanned >= max_scan_bytes or len(candidates) >= max_candidates:
                    break
            visited += 1
    finally:
        os.close(fd)
    return {
        "pid": pid,
        "regions_total": len(regions),
        "regions_scanned": visited,
        "scanned_bytes": scanned,
        "truncated": scanned >= max_scan_bytes or len(candidates) >= max_candidates,
        "candidates": sorted(candidates)[:max_candidates],
    }


def _split_candidate(candidate: str) -> tuple[bytes, bytes | None]:
    raw = bytes.fromhex(candidate)
    if len(raw) == 32:
        return raw, None
    return raw[:32], raw[32:48]


def capture_for_databases(
    store_dir: Path,
    account_id: str,
    databases: list[tuple[str, Path]],
    *,
    pids: list[int] | None = None,
    max_scan_bytes: int = _DEFAULT_MAX_SCAN_BYTES,
    max_region_bytes: int = _DEFAULT_MAX_REGION_BYTES,
    max_candidates: int = _DEFAULT_MAX_CANDIDATES,
    max_verifications: int = _DEFAULT_MAX_VERIFICATIONS,
) -> dict[str, object]:
    """从微信进程内存捕获各库 raw key，并只以加密形式写入私有 vault。

    返回结果不含任何密钥明文，仅含绑定信息与密钥指纹前缀，便于审计。
    """
    from .crypto import database_salt, is_plain_sqlite, verify_raw_key

    if not databases:
        raise NotFoundError("没有需要绑定的数据库；请先确认授权账号目录（db_storage 或 Msg）存在")
    targets = []
    plaintext = []
    for relative, path in databases:
        if is_plain_sqlite(path):
            # 明文库本身不需要密钥，不能因为它让整次捕获失败。
            plaintext.append(relative)
            continue
        targets.append((relative, path, database_salt(path)))
    if not targets:
        raise NotFoundError("授权目录下没有需要密钥的密文数据库")
    selected = pids if pids is not None else [item["pid"] for item in find_wechat_processes()]
    if not selected:
        raise NotFoundError("没有可扫描的微信进程")

    captured: list[dict[str, str]] = []
    pending = {relative for relative, _path, _salt in targets}
    verifications = 0
    truncated = False
    scans = []
    for pid in selected:
        if not pending:
            break
        comm, exe = _process_identity(pid)
        if not _is_wechat(comm, exe):
            raise PermissionProblem(f"拒绝扫描非微信进程 pid={pid}")
        scan = scan_for_candidates(
            pid,
            max_scan_bytes=max_scan_bytes,
            max_region_bytes=max_region_bytes,
            max_candidates=max_candidates,
        )
        scans.append({key: value for key, value in scan.items() if key != "candidates"})
        for candidate in scan["candidates"]:
            if not pending:
                break
            raw_key, embedded_salt = _split_candidate(candidate)
            for relative, path, salt in targets:
                if relative not in pending:
                    continue
                if embedded_salt is not None and embedded_salt != salt:
                    continue
                if verifications >= max_verifications:
                    # 3.x 的同一把 key 会同时命中多个库，逐个认证的代价随库数量线性增长；
                    # 上限必须有界，达到即停止并如实标记 truncated。
                    truncated = True
                    break
                verifications += 1
                profile_id = verify_raw_key(path, raw_key)
                if profile_id is None:
                    continue
                material = KeyMaterial(
                    kind="raw_key",
                    secret=raw_key,
                    salt_hex=salt.hex(),
                    profile_id=profile_id,
                    account_id=account_id,
                    database_path=relative,
                )
                store_material(store_dir, material)
                captured.append(
                    {
                        "database_path": relative,
                        "salt_hex": salt.hex(),
                        "profile_id": profile_id,
                        "key_fingerprint": hashlib.sha256(raw_key).hexdigest()[:16],
                    }
                )
                pending.discard(relative)
            if truncated:
                break
    return {
        "account_id": account_id,
        "platform": "linux",
        "processes": selected,
        "scans": scans,
        "captured": captured,
        "unresolved": sorted(pending),
        "plaintext_databases": sorted(plaintext),
        "verifications": verifications,
        "truncated": truncated,
    }
