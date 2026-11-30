"""Application service shared by the CLI and the stdio MCP adapter."""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import export as export_module
from .config import RuntimeConfig, default_export_dir, default_store_dir, validate_source_mode
from .crypto import capability as crypto_capability, database_salt, is_plain_sqlite
from .discovery import account_by_id, database_files, discover
from .errors import (BudgetError, NotFoundError, SchemaError, SnapshotError, StructureUnverifiable,
                     WxLocalError)
from .sync import source_fingerprint, fingerprint_id, source_directory_identity
from dataclasses import asdict
from . import __version__
from .keys import KeyMaterial, PROFILE_ID, from_prompt, import_file, key_record_identity, load_material, store_material
from . import profiles as profile_registry
from .models import Account, jsonable
from .parse import (ARTICLE_FORMAT, FIXTURE_SCHEMA_ID, INDEX_FORMAT, INDEX_TABLES, MESSAGES_FORMAT,
                    META_FORMAT, article_shard_name, build_article_shards, build_message_shards,
                    build_meta_index, create_index, index_database_usage, inspect_schema,
                    merge_database, message_shard_name, parse_database, validate_index,
                    validate_meta_index)
from .wechat3_schema import RECOGNIZED3_STATUS, WECHAT3_SCHEMA_ID
from .wechat_favorite import FAVORITE_SCHEMA_ID, RECOGNIZED_FAVORITE_STATUS
from .wechat_schema import RECOGNIZED_STATUS, WECHAT_SCHEMA_ID
from .policy import ensure_private_dir, secure_path
from .query import get_article as query_get_article
from .query import get_messages as query_get_messages
from .query import list_articles as query_list_articles
from .query import list_contacts as query_list_contacts
from .query import list_favorites as query_list_favorites
from .query import list_sessions as query_list_sessions
from .query import search_favorites as query_search_favorites
from .query import search_messages as query_search_messages
from .query import summarize as query_summarize
from .snapshot import stage_database, load_plain_snapshot
from contextlib import contextmanager


@contextmanager
def source_connection(source, source_root, staging_root, source_mode, material=None, *, max_bytes=8 * 1024**3,
                      detected=None):
    if is_plain_sqlite(source):
        diagnostics: dict = {}
        connection = load_plain_snapshot(source, source_root, source_mode, max_bytes=max_bytes,
                                         diagnostics=diagnostics)
        try:
            yield connection, Path(str(source) + "-wal").exists(), diagnostics
        finally:
            connection.close()
    else:
        from .crypto import authenticated_connection
        staged = stage_database(source, source_root, staging_root, source_mode, max_bytes=max_bytes)
        with authenticated_connection(staged.staged_path, material, detected=detected) as connection:
            yield connection, staged.wal_included, staged.wal_diagnostics or {}

from .security import MAX_INDEX_BYTES, StoreSecurity, secured, memory_index, write_encrypted
from .store import FileLock, account_store_dir, current_generation, generation_writer, list_generations, index_digest

MAX_DATABASE_COUNT = 128
MAX_TOTAL_SOURCE_BYTES = 8 * 1024 * 1024 * 1024
MAX_RECORDS_PER_DATABASE = 50_000
MAX_TOTAL_RECORDS = 250_000


def _bounded_result(value: Any, limit: int, message: str) -> Any:
    """按最保守的 ASCII 转义序列化整个响应，超预算即失败而不是截断。"""
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(data) > limit:
        raise BudgetError(message)
    return value


def _serialized_index(connection: Any, limit: int = MAX_INDEX_BYTES) -> bytes:
    """发布前限制索引镜像大小；读取端使用同一上限。"""
    image = connection.serialize()
    if len(image) > limit:
        raise BudgetError(f"序列化索引超过 {limit // (1024 ** 2)} MiB 发布上限")
    return image
MAX_TOTAL_TEXT_BYTES = 128 * 1024 * 1024
MAX_META_BYTES = 512 * 1024 * 1024
MAX_ARTICLE_RESPONSE_BYTES = 240_000


def _default_config(config: RuntimeConfig | None) -> RuntimeConfig:
    if config is not None:
        return config
    store = default_store_dir()
    return RuntimeConfig(store_dir=store, export_dir=default_export_dir(store))


class WxLocalService:
    def __init__(self, config: RuntimeConfig | None = None, *, passphrase: str | bytes | None = None):
        self.config = _default_config(config)
        self.store_dir = ensure_private_dir(self.config.store_dir or default_store_dir())
        self.export_dir = self.config.export_dir or default_export_dir(self.store_dir)
        self.security = StoreSecurity(self.store_dir)
        if passphrase is not None:
            self.unlock(passphrase)
        if self.config.root is not None:
            self.config.root.expanduser()

    def initialize_store(self, passphrase):
        self.security.initialize(passphrase)
        return {"status": "initialized", "encrypted": True}

    def unlock(self, passphrase):
        self.security.unlock(passphrase)
        return {"status": "unlocked"}

    def lock(self):
        self.security.lock()
        return {"status": "locked"}

    def _accounts(self, source_mode: str | None = None) -> list[Account]:
        return discover(self.config.root, source_mode=source_mode or self.config.source_mode)

    def _account(self, account_id: str | None = None, source_mode: str | None = None) -> Account:
        selected_id = account_id or self.config.account_id
        return account_by_id(self._accounts(source_mode), selected_id)

    def capabilities(self) -> dict[str, Any]:
        try:
            mcp_version = importlib.metadata.version("mcp")
            mcp_state = "available"
        except importlib.metadata.PackageNotFoundError:
            mcp_version = None
            mcp_state = "unavailable"
        system = platform.system()
        if os.name == "nt":
            permissions = "unavailable: private state is refused until native protected DACL replacement is verified"
        elif system in {"Linux", "Darwin"}:
            permissions = (
                "owner-only 0700 directories and 0600 files; Linux host synthetic tests passed"
                if system == "Linux"
                else "owner-only permission implementation present; native macOS behavior unverified"
            )
        else:
            permissions = "unsupported private permission backend"
        return {
            "python": sys.version.split()[0],
            "minimum_python": "3.11 with SQLite serialize/deserialize",
            "storage": {"format": "wxlocal.encrypted-store.v1", "encryption": "AES-256-GCM",
                        "kdf": "scrypt N=32768 r=8 p=1", "index": "encrypted serialized memory SQLite",
                        "plaintext_export": "explicit opt-in only", "encrypted_export": "not implemented"},
            "platform": system,
            "sqlcipher": crypto_capability(),
            "mcp_sdk": {"status": mcp_state, "version": mcp_version},
            "private_permissions": permissions,
            "snapshot": {
                "supported_modes": ["offline", "staged"],
                "live": "unsupported, refused",
                "wal": "plain SQLite committed WAL replay stays in memory; encrypted SQLCipher main/WAL stage only ciphertext and use authenticated read-only connection",
            },
            "automatic_key_capture": {
                "status": "implemented_linux_synthetic_only",
                "linux": "available via explicit `keys capture`: read-only /proc/<pid>/maps and /proc/<pid>/mem, "
                         "requires root or CAP_SYS_PTRACE, candidates verified by page-1 HMAC before binding",
                "windows": "unavailable, no process-memory backend",
                "macos": "unavailable, no process-memory backend",
                "verified_on_real_wechat": False,
            },
            "schema_adapters": [FIXTURE_SCHEMA_ID, WECHAT_SCHEMA_ID, WECHAT3_SCHEMA_ID, FAVORITE_SCHEMA_ID],
            "wechat_candidate_validation": (
                "公开结构候选；微信4.x 消息与收藏已在一台 Linux 真实账户上核验，"
                "Windows/macOS 与其他账号未验证；解析成功仍标 partial"),
            "source_layouts": {"wechat4": "<root>/<account>/db_storage/*.db", "wechat3": "<root>/<account>/Msg/*.db"},
            "message_text_compression": {
                "wechat4": "WCDB_CT_message_content=4 与 compress_content 均按 zstd 有界解码；"
                           "compress_content 实测在真实库 23.7 万行全为空，非空时按 BLOB=zstd / TEXT=UTF-8 解码",
                "wechat3": "CompressContent 按 BLOB=zstd / TEXT=UTF-8 有界解码；仅合成库验证，未在真实 3.x 账号验证",
                "divergence_policy": "两份正文都非空且不同时保留主字段，只把差异计数写入 notes",
            },
            "index_sharding": {
                "files": {"index.sqlite.enc": "全量规范化索引（唯一事实来源）",
                          "meta.sqlite.enc": "派生元数据投影：联系人/会话/收藏 + 消息计数窄表，不含消息正文与文章",
                          "messages-NNN.sqlite.enc": (f"派生消息正文分片：按会话 id 连续切片，单片约 "
                                                      f"{self.config.message_shard_bytes} 字节，每片记 [lo,hi] 会话边界"
                                                      f"（message_shards 0/1 关闭）"),
                          "articles-NNN.sqlite.enc": f"派生文章分片：按 stable_id 哈希切成 {self.config.article_shards} 片"},
                "why": ("整文件 AEAD 没有随机访问，一个密文必须整体解密，峰值 ≈ 2×单文件体积；"
                        "因此把大表切成受体积约束的小片，峰值与全库体积解耦"),
                "readers": {"contacts/sessions/favorites/stats 计数": "meta.sqlite.enc",
                            "articles 列表": "全部文章分片逐片解密后归并",
                            "文章正文": "该 stable_id 所属的 1 个文章分片",
                            "messages 指定会话": "按 ranges 命中的连续消息分片（通常 1 片，超大会话跨片）",
                            "messages 跨会话 / search": "全部消息分片逐片解密后归并"},
                "fallback": "旧代缺投影或任一分片时回退上一级（meta → 全量索引）；文件存在但认证失败则报错，不静默降级",
                "merge_policy": "每片各取 limit+1 行再全局排序截断；分片开关/目标体积/文章片数属布局身份，改配置触发全量重建",
                "measured_real_linux": {
                    "corpus": "236,832 消息 / 79,016 文章 / 767 会话；全量索引 1.24GB",
                    "meta_bytes": "178MB → 22MB",
                    "message_shards": "最大 144MB → 最大 15MB（102 片）",
                    "messages_peak_rss": "371MB → 91MB（4.7s → 2.8s）",
                    "search_peak_rss": "373MB → 73MB（5.8s → 4.2s）",
                    "articles_peak_rss": "385MB → 67MB（1.2s → 0.5s）",
                    "stats_peak_rss": "385MB → 80MB",
                    "single_conversation_peak_rss": "37MB → 70MB（体积切片后单片下限变大）"},
            },
            "article_network_fetch": "disabled",
        }

    def doctor(self) -> dict[str, Any]:
        status = self.status()
        return {"capabilities": self.capabilities(), "store": status["store"]}

    def status(self) -> dict[str, Any]:
        if not self.security.unlocked:
            return {"status": "ok", "capabilities": self.capabilities(), "store": {
                "status": "locked" if self.security.metadata_path.exists() else "not_initialized",
                "encrypted": self.security.metadata_path.exists(), "unlocked": False}}
        with self.security.activate():
            return self._unlocked_status()

    def _unlocked_status(self):
        store_state: dict[str, Any] = {"path": str(self.store_dir), "status": "not_initialized", "encrypted": True, "unlocked": True}
        account_id = self.config.account_id
        if account_id:
            try:
                account = self._account(account_id)
                account_dir = account_store_dir(self.store_dir, account_id)
                with self.security.scope(account.account_id, account.db_dir), FileLock(account_dir / ".read.lock", shared=True):
                    generation, path, manifest = current_generation(self.store_dir, account_id)
                    store_state = {
                        "path": str(self.store_dir),
                        "status": manifest.get("status", "partial"),
                        "account_id": account_id,
                        "generation": generation,
                        "generations": len(list_generations(self.store_dir, account_id)),
                        "coverage": manifest.get("coverage", {}),
                    }
            except NotFoundError:
                store_state["account_id"] = account_id
        return {"status": "ok", "capabilities": self.capabilities(), "store": store_state}

    @secured
    def list_accounts(self, source_mode: str | None = None) -> list[dict[str, Any]]:
        accounts = self._accounts(source_mode)
        result = []
        for account in accounts:
            databases = database_files(account)
            result.append(
                {
                    "account_id": account.account_id,
                    "database_count": len(databases),
                    "database_paths": [relative for relative, _ in databases],
                    "source_mode": account.source_mode,
                }
            )
        return result

    @secured
    def import_key_file(
        self,
        account_id: str,
        database_path: str,
        kind: str,
        key_file: Path,
        profile: str | None = None,
    ) -> dict[str, Any]:
        account = self._account(account_id)
        files = dict(database_files(account))
        if database_path not in files:
            raise NotFoundError("指定数据库不在授权账号目录中")
        source = files[database_path]
        if is_plain_sqlite(source):
            raise SchemaError("明文 SQLite 库无需导入 SQLCipher 密钥")
        salt = database_salt(source)
        profile_id = profile or profile_registry.AUTO_PROFILE
        if not profile_registry.is_valid(profile_id):
            raise SchemaError("未知的 SQLCipher profile 标识")
        entry = import_file(self.store_dir, account.account_id, database_path, salt, kind, key_file,
                            profile_id=profile_id)
        return {
            "status": "imported",
            "account_id": account.account_id,
            "database_path": database_path,
            "kind": kind,
            "profile_id": profile_id,
            "salt_hex": salt.hex(),
            "metadata_path": str(entry.resolve()),
        }

    @secured
    def import_key_prompt(self, account_id: str, database_path: str, kind: str, value: str,
                          profile: str | None = None) -> dict[str, Any]:
        account = self._account(account_id)
        files = dict(database_files(account))
        if database_path not in files:
            raise NotFoundError("指定数据库不在授权账号目录中")
        source = files[database_path]
        if is_plain_sqlite(source):
            raise SchemaError("明文 SQLite 库无需导入 SQLCipher 密钥")
        salt = database_salt(source)
        profile_id = profile or profile_registry.AUTO_PROFILE
        if not profile_registry.is_valid(profile_id):
            raise SchemaError("未知的 SQLCipher profile 标识")
        secret = from_prompt(kind, value)
        material = KeyMaterial(kind, secret, salt.hex(), profile_id, account.account_id, database_path)
        entry = store_material(self.store_dir, material)
        return {
            "status": "imported",
            "account_id": account.account_id,
            "database_path": database_path,
            "kind": kind,
            "profile_id": profile_id,
            "salt_hex": salt.hex(),
            "metadata_path": str(entry.resolve()),
        }

    @secured
    def inspect_keys(self, account_id: str) -> list[dict[str, str]]:
        from .keys import inspect_keys

        account = self._account(account_id)
        return _bounded_result(inspect_keys(self.store_dir, account.account_id), self.config.max_page_bytes,
                               "密钥检查结果超过响应预算")

    @secured
    def capture_keys(self, account_id: str | None = None, *, pids: list[int] | None = None,
                     max_scan_bytes: int | None = None, max_region_bytes: int | None = None,
                     max_candidates: int | None = None,
                     max_verifications: int | None = None) -> dict[str, Any]:
        """从运行中的微信进程内存捕获各库 raw key；不返回值中的明文密钥。"""
        from .capture import capture_for_databases

        account = self._account(account_id)
        budgets = {name: value for name, value in (
            ("max_scan_bytes", max_scan_bytes),
            ("max_region_bytes", max_region_bytes),
            ("max_candidates", max_candidates),
            ("max_verifications", max_verifications),
        ) if value is not None}
        result = capture_for_databases(self.store_dir, account.account_id, database_files(account),
                                       pids=pids, **budgets)
        return _bounded_result(result, self.config.max_page_bytes, "密钥捕获结果超过响应预算")

    @secured
    def inspect_schema(self, account_id: str | None = None, source_mode: str | None = None) -> list[dict[str, Any]]:
        source_mode = source_mode or self.config.source_mode
        account = self._account(account_id, source_mode)
        directory_identity = source_directory_identity(account)
        results = []
        with tempfile.TemporaryDirectory(prefix=".wxledger-inspect-", dir=self.store_dir) as temp_name:
            temp_dir = ensure_private_dir(Path(temp_name))
            staged_root = ensure_private_dir(temp_dir / "staged")
            before = source_fingerprint(account, self.config, content=True)
            for index, (relative, source) in enumerate(database_files(account)):
                try:
                    material = None if is_plain_sqlite(source) else load_material(self.store_dir, account.account_id, relative, database_salt(source))
                    with source_connection(source, Path(account.db_dir), staged_root, source_mode, material,
                                           max_bytes=self.config.max_source_bytes) as (plain, _, _):
                        inspection = inspect_schema(plain)
                    results.append(
                        {
                            "database_path": relative,
                            "status": inspection.status,
                            "schema_id": inspection.schema_id,
                            "fingerprint": inspection.fingerprint,
                            "tables": list(inspection.tables),
                            "reason": inspection.reason,
                        }
                    )
                except NotFoundError:
                    results.append({"database_path": relative, "status": "needs_key", "fingerprint": None})
                _bounded_result(results, self.config.max_page_bytes, "结构检查结果超过响应预算")
            if (source_fingerprint(account, self.config, content=True) != before
                    or source_directory_identity(account) != directory_identity):
                raise SnapshotError("源或授权目录在结构检查期间发生变化")
        return results

    @secured
    def refresh(self, account_id: str | None = None, source_mode: str | None = None) -> dict[str, Any]:
        source_mode = validate_source_mode(source_mode or self.config.source_mode)
        account = self._account(account_id, source_mode)
        directory_identity = source_directory_identity(account)
        with generation_writer(self.store_dir, account.account_id) as writer:
            if source_directory_identity(account) != directory_identity:
                raise SnapshotError("授权数据库目录在等待写锁期间被替换")
            before = source_fingerprint(account, self.config, content=True)
            database_list = database_files(account)
            if source_fingerprint(account, self.config) != [
                (entry[0], entry[1], None) if len(entry) == 3 else entry for entry in before
            ]:
                raise SnapshotError("源整体在枚举期间发生变化")
            source_entries = {entry[0]: entry for entry in before}
            identities = {}
            for relative, _ in database_list:
                content = {
                    suffix or "database": ({"size": source_entries[relative + suffix][1][2],
                                             "sha256": source_entries[relative + suffix][2]}
                                            if source_entries[relative + suffix][1] is not None else None)
                    for suffix in ("", "-wal", "-journal")
                }
                identities[relative] = {"content_identity": content,
                                        "key_identity": key_record_identity(self.store_dir, account.account_id, relative)}
            config_id = fingerprint_id(json.loads(json.dumps(asdict(self.config), sort_keys=True, default=str)))
            compatibility = fingerprint_id([INDEX_FORMAT, __version__, FIXTURE_SCHEMA_ID, WECHAT_SCHEMA_ID,
                                            WECHAT3_SCHEMA_ID, FAVORITE_SCHEMA_ID, profile_registry.identity(),
                                            source_mode, account.account_id, account.db_dir, config_id])
            cache_identity = fingerprint_id([compatibility, config_id, identities])
            try:
                generation, existing_path, existing = current_generation(self.store_dir, account.account_id)
            except NotFoundError:
                existing = {}
            compatible = (existing.get("index_format") == INDEX_FORMAT
                          and existing.get("compatibility_identity") == compatibility
                          and existing.get("meta_format") == META_FORMAT
                          and existing.get("message_shard_format") == self._shard_format()
                          and existing.get("article_shard_format") == self._article_shard_format())
            incremental = compatible and self.config.sync_strategy == "incremental"
            if incremental:
                if index_digest(existing_path / "index.sqlite.enc") != existing.get("index_sha256"):
                    raise SnapshotError("旧代索引摘要不匹配，拒绝增量复用")
                previous_paths = [item["database_path"] for item in existing.get("coverage", {}).get("databases", [])]
                verified = memory_index(existing_path / "index.sqlite.enc")
                try:
                    validate_index(verified, account.account_id, previous_paths)
                finally:
                    verified.close()
            if incremental and existing.get("cache_identity") == cache_identity:
                if source_fingerprint(account, self.config, content=True) != before:
                    raise SnapshotError("源整体在刷新期间发生变化")
                self._check_key_identities(account.account_id, identities)
                if source_directory_identity(account) != directory_identity:
                    raise SnapshotError("授权数据库目录在刷新期间被替换")
                noop_operations = {
                    table: {"inserted": 0, "updated": 0, "deleted": 0,
                            "unchanged": existing["coverage"]["records"][table]}
                    for table in INDEX_TABLES
                }
                return {"status": "no-op", "snapshot_status": existing.get("status", "partial"),
                        "account_id": account.account_id, "generation": generation,
                        "manifest": str(existing_path / "manifest.json.enc"), "coverage": existing["coverage"],
                        "sync": {"strategy": "incremental", "requested_strategy": "incremental",
                                 "reused_databases": len(database_list), "parsed_databases": 0,
                                 "removed_databases": 0, "operations": noop_operations,
                                 "inserted": 0, "updated": 0, "deleted": 0,
                                 "unchanged": sum(counts["unchanged"] for counts in noop_operations.values())}}
            index_path = writer.building / "index.sqlite.enc"
            meta_path = writer.building / "meta.sqlite.enc"
            if incremental:
                connection = memory_index(existing_path / "index.sqlite.enc", writable=True)
            else:
                connection = sqlite3.connect(":memory:")
                create_index(connection, [], account.account_id, writer.generation)
            staged_root = ensure_private_dir(writer.building / ".staged")
            work_root = ensure_private_dir(writer.building / ".work")
            previous = {item["database_path"]: item for item in existing.get("coverage", {}).get("databases", [])} if incremental else {}
            coverage = []
            issues = []
            adapters = set()
            totals = dict.fromkeys(INDEX_TABLES, 0)
            meta_counts: dict[str, int] = {}
            text_bytes = 0
            operations = {table: dict.fromkeys(("inserted", "updated", "deleted", "unchanged"), 0) for table in INDEX_TABLES}
            sync = {"strategy": "incremental" if incremental else "full",
                    "requested_strategy": self.config.sync_strategy, "reused_databases": 0,
                    "parsed_databases": 0, "removed_databases": 0,
                    "operations": operations}
            try:
                connection.execute("BEGIN IMMEDIATE")
                validate_index(connection, account.account_id, previous.keys() if incremental else [])
                owners = {row[0] for row in connection.execute("SELECT DISTINCT database_path FROM record_owners")}
                for relative in sorted((owners | previous.keys()) - identities.keys()):
                    self._add_operations(operations, merge_database(connection, relative, None))
                    sync["removed_databases"] += 1
                for index, (relative, source) in enumerate(database_list):
                    old = previous.get(relative, {})
                    identity = identities[relative]
                    reusable = (incremental and old.get("content_identity") == identity["content_identity"]
                                and old.get("key_identity") == identity["key_identity"])
                    if reusable:
                        item = dict(old)
                        item["snapshot"] = "reused"
                        sync["reused_databases"] += 1
                    else:
                        try:
                            item = self._refresh_database(account, relative, source, index, writer.generation,
                                                          staged_root, work_root, source_mode, connection, operations)
                        except StructureUnverifiable as exc:
                            # 页认证已通过，只是结构检查依赖本机缺失的虚拟表模块。
                            # 不读任何内容，也不让整轮 refresh 因此失败。
                            item = {"database_path": relative, "snapshot": "memory", "wal_included": False,
                                    "encrypted": True, "status": "structure_unverifiable",
                                    "reason": str(exc),
                                    "notes": ["源库依赖本机未注册的虚拟表模块（WCDB 自定义 FTS），"
                                              "结构检查无法执行；未读取任何内容"]}
                            self._add_operations(operations, merge_database(connection, relative, None))
                        sync["parsed_databases"] += int(item.get("status") in {"parsed", "partial"})
                    item.update(identity)
                    counts, size = index_database_usage(connection, relative)
                    if reusable:
                        for table, count in counts.items():
                            operations[table]["unchanged"] += count
                    item["records"] = counts
                    item["text_bytes"] = size
                    if sum(counts.values()) > self.config.max_records_per_database:
                        raise BudgetError(f"{relative} 超过每库记录预算")
                    text_bytes += size
                    for table, count in counts.items():
                        totals[table] += count
                    if text_bytes > self.config.max_text_bytes:
                        raise BudgetError("解析文本总量超过本版 refresh 上限")
                    if sum(totals.values()) > self.config.max_total_records:
                        raise BudgetError("解析记录总量超过本版 refresh 上限")
                    if item["status"] in {"parsed", "partial"}:
                        adapters.add(item["schema_id"])
                    if item["status"] != "parsed":
                        code = ("candidate_adapter_unverified" if item["status"] == "partial" else
                                "needs_key" if item["status"] == "needs_key" else
                                "structure_unverifiable" if item["status"] == "structure_unverifiable" else
                                "unknown_schema")
                        issues.append({"database_path": relative, "code": code})
                    coverage.append(item)
                if not database_list:
                    issues.append({"database_path": "", "code": "no_databases"})
                validate_index(connection, account.account_id, identities.keys())
                connection.commit()
                write_encrypted(index_path, _serialized_index(connection))
                # 从同一份全量索引派生元数据投影：查询公众号/联系人只解这个小库。
                meta = build_meta_index(connection)
                try:
                    meta_counts = validate_meta_index(meta, totals)
                    write_encrypted(meta_path, _serialized_index(meta, MAX_META_BYTES))
                finally:
                    meta.close()
                # 消息正文按 conversation_id 有序一次扫描、顺序灌片，单片受
                # message_shard_bytes 约束：消息与检索查询逐片解密后归并，单次
                # 内存只与「单片体积」相关，不再随全库增长。
                # 文章按 stable_id 哈希独立分片：列表跨片归并，取正文只解 1 片。
                shard_spec = None
                article_spec = None
                if self.config.message_shards >= 2:
                    shard_spec = self._write_message_shards(connection, writer.building, totals)
                article_spec = self._write_article_shards(
                    connection, writer.building, self.config.article_shards, totals)
            except BaseException:
                connection.rollback()
                raise
            finally:
                connection.close()
            shutil.rmtree(staged_root)
            shutil.rmtree(work_root)
            for operation in ("inserted", "updated", "deleted", "unchanged"):
                sync[operation] = sum(counts[operation] for counts in operations.values())
            status = "complete" if not issues and database_list else "partial"
            manifest = {
                "account_id": account.account_id, "created_at": writer.generation,
                "source_mode": source_mode, "status": status, "adapters": sorted(adapters),
                "automatic_key_capture": "implemented_linux_explicit_command_unverified_on_real_wechat",
                "program_version": __version__, "index_format": INDEX_FORMAT,
                "index_sha256": index_digest(index_path),
                "meta_format": META_FORMAT,
                "meta_sha256": index_digest(meta_path),
                "meta_bytes": meta_path.stat().st_size,
                "meta_records": meta_counts,
                "meta_projection": ("derived_from_index_at_build_time; excludes message bodies and articles; "
                                    "queries fall back to the full index when this file is absent"),
                "message_shard_format": self._shard_format(),
                "article_shard_format": self._article_shard_format(),
                **({"message_shards": shard_spec} if shard_spec else {}),
                "article_shards": article_spec,
                "compatibility_identity": compatibility,
                "compatibility": {"account_id": account.account_id, "database_root": account.db_dir,
                                  "config_identity": config_id, "source_mode": source_mode,
                                  "adapter_ids": [FIXTURE_SCHEMA_ID, WECHAT_SCHEMA_ID, WECHAT3_SCHEMA_ID,
                                                  FAVORITE_SCHEMA_ID],
                                  "crypto_profile": PROFILE_ID,
                                  "crypto_profile_selection": "explicit-or-auto-detected",
                                  "supported_crypto_profiles": list(profile_registry.PROFILE_IDS),
                                  "detected_crypto_profiles": sorted({item["crypto_profile"] for item in coverage
                                                                       if item.get("crypto_profile")})},
                "record_ownership": "record_owners(database_path, record_table, stable_id); exact equality",
                "generation_projection": "selected_snapshot_at_read_time",
                "incremental_sync": "per_database_content_and_key_identity_exact_record_diff",
                "io_scope": "source hashing, private index copy and changed encrypted database scans may be full-size",
                "cache_identity": cache_identity, "sync": sync,
                "coverage": {"database_count": len(database_list),
                             "source_bytes": sum(entry[1][2] for entry in before if entry[1] is not None),
                             "parsed_database_count": sum(item["status"] in {"parsed", "partial"} for item in coverage),
                             "records": totals, "text_bytes": text_bytes, "issues": issues, "databases": coverage},
            }
            if source_fingerprint(account, self.config, content=True) != before:
                raise SnapshotError("源整体在刷新期间发生变化，保留旧 generation；请确认源已停写")
            self._check_key_identities(account.account_id, identities)
            if source_directory_identity(account) != directory_identity:
                raise SnapshotError("授权数据库目录在刷新期间被替换")
            final = writer.publish(manifest)
            retention = None
            if self.config.retention_enabled:
                try:
                    removed = writer.collect(self.config.retention_keep_generations, self.config.retention_grace_seconds)
                    retention = {"status": "ok", "removed_generations": removed}
                except Exception as exc:
                    retention = {"status": "warning", "error_code": exc.code if isinstance(exc, WxLocalError) else "retention_failed"}
        result = {"status": status, "account_id": account.account_id, "generation": writer.generation,
                  "manifest": str((final / "manifest.json.enc").resolve()), "coverage": manifest["coverage"], "sync": sync}
        if retention is not None:
            result["retention"] = retention
        return result

    @staticmethod
    def _add_operations(total, changes):
        for table, counts in changes.items():
            for operation, count in counts.items():
                total[table][operation] += count

    def _shard_format(self) -> str:
        """分片布局身份。开关与目标体积变化必须触发重建，否则新代仍按旧布局路由。"""
        enabled = "on" if self.config.message_shards >= 2 else "off"
        return f"{MESSAGES_FORMAT}:{enabled}:{self.config.message_shard_bytes}"

    def _article_shard_format(self) -> str:
        """文章分片布局身份。片数变化必须触发重建，否则新代会按旧片数路由。"""
        return f"{ARTICLE_FORMAT}:{self.config.article_shards}"

    def _write_article_shards(self, index, directory: Path, count: int, totals: dict) -> dict:
        """把文章表按 stable_id 哈希切成独立密文分片，逐片单独 AEAD。"""
        digests: dict[str, str] = {}
        sizes: dict[str, int] = {}

        def emit(position: int, shard: sqlite3.Connection) -> None:
            path = directory / article_shard_name(position)
            write_encrypted(path, _serialized_index(shard))
            digests[path.name] = index_digest(path)
            sizes[path.name] = path.stat().st_size

        records = build_article_shards(index, count, emit)
        if sum(records) != totals["articles"]:
            raise SchemaError("文章分片记录数与索引统计不一致")
        return {"format": ARTICLE_FORMAT, "count": count, "records": records,
                "sha256": digests, "bytes": sizes,
                "policy": ("derived_from_index_at_build_time; hash(stable_id) shards; "
                           "queries fall back to the metadata projection then the full index "
                           "when any shard is absent")}

    def _write_message_shards(self, index, directory: Path, totals: dict) -> dict:
        """逐片加密落盘；每个分片单独 AEAD，认证边界与全量索引一致。"""
        digests: dict[str, str] = {}
        sizes: dict[str, int] = {}

        def emit(position: int, shard: sqlite3.Connection) -> None:
            path = directory / message_shard_name(position)
            write_encrypted(path, _serialized_index(shard))
            digests[path.name] = index_digest(path)
            sizes[path.name] = path.stat().st_size

        plan = build_message_shards(index, self.config.message_shard_bytes, emit)
        records = plan["records"]
        if sum(records) != totals["messages"]:
            raise SchemaError("消息分片记录数与索引统计不一致")
        return {"format": MESSAGES_FORMAT, "count": len(records), "ranges": plan["ranges"],
                "target_bytes": self.config.message_shard_bytes,
                "records": records, "sha256": digests, "bytes": sizes,
                "policy": ("derived_from_index_at_build_time; conversation-ordered shards of at most "
                           "target_bytes, each carrying its [lo,hi] conversation range; "
                           "queries fall back to the full index when any shard is absent")}

    def _check_key_identities(self, account_id, identities):
        for relative, identity in identities.items():
            if key_record_identity(self.store_dir, account_id, relative) != identity["key_identity"]:
                raise SnapshotError("密钥记录在刷新期间发生变化，保留旧 generation")

    def _refresh_database(self, account, relative, source, index, generation, staged_root, work_root,
                          source_mode, connection, operations):
        encrypted = not is_plain_sqlite(source)
        item = {"database_path": relative, "snapshot": "memory", "wal_included": False, "encrypted": encrypted}
        material = None
        detected: dict[str, str] = {}
        if encrypted:
            try:
                material = load_material(self.store_dir, account.account_id, relative, database_salt(source))
            except NotFoundError:
                item["status"] = "needs_key"
                self._add_operations(operations, merge_database(connection, relative, None))
                return item
        with source_connection(source, Path(account.db_dir), staged_root, source_mode, material,
                               max_bytes=self.config.max_source_bytes,
                               detected=detected) as (plain, wal_included, wal_diagnostics):
            item["wal_included"] = wal_included
            extra_notes: list[str] = []
            if wal_diagnostics:
                item["wal"] = dict(wal_diagnostics)
                stale = int(wal_diagnostics.get("stale_frames") or 0)
                if stale:
                    # 不是损坏：这些帧属于上一代 salt 周期，SQLite 恢复时同样会跳过。
                    # 必须如实记入 notes，避免被误读成"已包含全部最新写入"。
                    extra_notes.append(
                        f"WAL 中 {stale} 帧属于上一代 salt 周期，按 SQLite 语义未参与恢复；"
                        f"本次读到的是主库最后已提交状态（有效帧 {wal_diagnostics.get('applied_frames', 0)}）")
            if encrypted:
                # 认证成功的 profile 由加密层回报，不额外跑一次 KDF，也不按文件名/版本猜。
                item["crypto_profile"] = detected.get("profile_id", material.profile_id)
                if detected.get("unauthenticated_tail_pages"):
                    tail = int(detected["unauthenticated_tail_pages"])
                    item["unauthenticated_tail_pages"] = tail
                    extra_notes.append(
                        f"文件尾部预分配 {tail} 页不在数据库 page_count 内、未通过页认证，"
                        f"不参与读取；声明范围内的页全部通过认证")
            inspection = inspect_schema(plain)
            item.update({"schema_id": inspection.schema_id, "fingerprint": inspection.fingerprint,
                         "reason": inspection.reason, "status": inspection.status})
            if inspection.status not in {"recognized_fixture", RECOGNIZED_STATUS, RECOGNIZED3_STATUS,
                                         RECOGNIZED_FAVORITE_STATUS}:
                self._add_operations(operations, merge_database(connection, relative, None))
                return item
            database = parse_database(plain, account.account_id, generation, relative,
                                      max_records=min(self.config.max_records_per_database,
                                                      self.config.max_total_records),
                                      max_text_bytes=self.config.max_text_bytes)
            self._add_operations(operations, merge_database(connection, relative, database))
            notes = list(extra_notes)
            if database.notes:
                notes.extend(database.notes)
            if notes:
                item["notes"] = notes
            item["status"] = "parsed" if inspection.status == "recognized_fixture" else "partial"
            return item

    def _limit(self, limit):
        if limit is None:
            return self.config.default_page_size
        if type(limit) is not int or limit < 1:
            raise ValueError("limit 必须为正整数")
        return min(limit, self.config.max_page_size)

    @secured
    def contacts(self, account_id: str | None = None, limit: int | None = None, cursor: str | None = None):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_list_contacts(self.store_dir, account.account_id, self._limit(limit), cursor, max_page_bytes=self.config.max_page_bytes))

    @secured
    def sessions(self, account_id: str | None = None, limit: int | None = None, cursor: str | None = None):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_list_sessions(self.store_dir, account.account_id, self._limit(limit), cursor, max_page_bytes=self.config.max_page_bytes))

    @secured
    def messages(
        self,
        account_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        conversation_id: str | None = None,
        order: str = "asc",
        since: str | int | None = None,
        until: str | int | None = None,
    ):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_get_messages(self.store_dir, account.account_id, self._limit(limit), cursor, conversation_id, order=order, since=since, until=until, max_page_bytes=self.config.max_page_bytes))

    @secured
    def search(self, query: str, account_id: str | None = None, limit: int | None = None, cursor: str | None = None,
               order: str = "asc", since: str | int | None = None, until: str | int | None = None):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_search_messages(self.store_dir, account.account_id, query, self._limit(limit), cursor, order=order, since=since, until=until, max_page_bytes=self.config.max_page_bytes))

    @secured
    def articles(self, account_id: str | None = None, limit: int | None = None, cursor: str | None = None,
                 since: str | int | None = None, until: str | int | None = None):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_list_articles(self.store_dir, account.account_id, self._limit(limit), cursor, since=since, until=until, max_page_bytes=self.config.max_page_bytes))

    @secured
    def favorites(self, account_id: str | None = None, limit: int | None = None, cursor: str | None = None,
                  kind: int | None = None, order: str = "desc",
                  since: str | int | None = None, until: str | int | None = None):
        """列出收藏；默认最近收藏在前。不改写微信收藏，也不生成标签。"""
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_list_favorites(self.store_dir, account.account_id, self._limit(limit), cursor,
                                                 kind=kind, order=order, since=since, until=until,
                                                 max_page_bytes=self.config.max_page_bytes))

    @secured
    def search_favorites(self, query: str, account_id: str | None = None, limit: int | None = None,
                         cursor: str | None = None, order: str = "desc",
                         since: str | int | None = None, until: str | int | None = None):
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_search_favorites(self.store_dir, account.account_id, query, self._limit(limit),
                                                   cursor, order=order, since=since, until=until,
                                                   max_page_bytes=self.config.max_page_bytes))

    @secured
    def stats(self, account_id: str | None = None, since: str | int | None = None,
              until: str | int | None = None) -> dict[str, Any]:
        """按时间窗聚合计数；只回数字，不回正文。"""
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return jsonable(query_summarize(self.store_dir, account.account_id, since, until,
                                            max_page_bytes=self.config.max_page_bytes))

    @secured
    def article(self, stable_id: str, account_id: str | None = None) -> dict[str, Any]:
        account = self._account(account_id)
        with self.security.scope(account.account_id, account.db_dir):
            return query_get_article(self.store_dir, account.account_id, stable_id,
                                     max_response_bytes=self.config.max_page_bytes,
                                     max_content_bytes=self.config.max_article_bytes)

    @secured
    def export(
        self,
        kind: str = "all",
        format: str = "jsonl",
        account_id: str | None = None,
        max_records: int | None = None,
        *,
        allow_plaintext_export: bool = False,
    ) -> dict[str, Any]:
        account = self._account(account_id)
        if max_records is None:
            max_records = self.config.max_export_records
        if type(max_records) is not int or not 1 <= max_records <= self.config.max_export_records:
            raise BudgetError("max_records 超过配置导出预算")
        with self.security.scope(account.account_id, account.db_dir):
            return export_module.export_snapshot(
                self.store_dir, self.export_dir, account.account_id, kind, format, max_records,
                max_bytes=self.config.max_export_bytes, allow_plaintext_export=allow_plaintext_export,
            )
