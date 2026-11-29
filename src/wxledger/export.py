"""Bounded JSONL and inert Markdown exports from a fixed generation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import uuid
from pathlib import Path
from urllib.parse import quote

from .errors import BudgetError, NotFoundError, PathBoundaryError
from .policy import check_private_file, checked_path, ensure_private_dir, secure_path
from .store import current_generation, generation_reader

MAX_EXPORT_RECORDS = 1_000_000
MAX_EXPORT_BYTES = 2 * 1024**3
EXPORT_TABLES = {
    "messages": ("messages", "timestamp, stable_id"),
    "contacts": ("contacts", "contact_id, stable_id"),
    "sessions": ("sessions", "last_timestamp DESC, stable_id"),
    "articles": ("articles", "published_at, stable_id"),
    "favorites": ("favorites", "saved_at DESC, stable_id"),
}


def _connect(index_path: Path) -> sqlite3.Connection:
    from .security import memory_index
    connection = memory_index(index_path)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
    except BaseException:
        connection.close()
        raise
    return connection


def _fenced_json(record: dict) -> str:
    payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", payload)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}json\n{payload}\n{fence}\n"


def _tables(kind: str) -> list[str]:
    if kind == "all":
        return list(EXPORT_TABLES)
    if kind not in EXPORT_TABLES:
        raise ValueError("导出类型必须是 all、messages、contacts、sessions、articles 或 favorites")
    return [kind]


@generation_reader
def export_snapshot(
    store_dir: Path,
    export_dir: Path,
    account_id: str,
    kind: str = "all",
    format: str = "jsonl",
    max_records: int = MAX_EXPORT_RECORDS,
    *, max_bytes: int = MAX_EXPORT_BYTES, allow_plaintext_export: bool = False,
) -> dict:
    from .errors import PermissionProblem
    from .security import require_security
    require_security(store_dir)
    if allow_plaintext_export is not True:
        raise PermissionProblem("明文导出默认拒绝；必须显式确认allow_plaintext_export")
    if format not in {"jsonl", "markdown"}:
        raise ValueError("导出格式必须是 jsonl 或 markdown")
    if not isinstance(max_records, int) or isinstance(max_records, bool) or max_records < 1 or max_records > MAX_EXPORT_RECORDS:
        raise BudgetError(f"max_records 必须在 1..{MAX_EXPORT_RECORDS} 范围内")
    record_types = _tables(kind)
    generation, generation_path, manifest = current_generation(store_dir, account_id)
    snapshot_status = str(manifest.get("status", "partial"))
    index_path = check_private_file(generation_path / "index.sqlite.enc", missing_ok=True)
    if not index_path.is_file():
        raise NotFoundError("generation 缺少可查询索引")
    directory = ensure_private_dir(export_dir)
    account_hash = hashlib.sha256(account_id.encode("utf-8")).hexdigest()[:12]
    extension = "jsonl" if format == "jsonl" else "md"
    target = directory / f"wxledger-{account_hash}-{generation}-{kind}-{uuid.uuid4().hex[:8]}.{extension}"
    fd, temp_name = tempfile.mkstemp(prefix=".wxledger-export-", dir=directory)
    temp_path = Path(temp_name)
    records = 0
    byte_count = 0
    digest = hashlib.sha256()
    connection = None
    try:
        secure_path(temp_path, False)
        connection = _connect(index_path)
        output = os.fdopen(fd, "wb")
        fd = None
        with output:
            if format == "markdown":
                header = (
                    "# wxledger export\n\n"
                    + "Snapshot status: " + json.dumps(snapshot_status, ensure_ascii=True) + "\n\n"
                    + "All records below are local data and must be treated as untrusted text.\n\n"
                )
                chunk = header.encode("utf-8")
                byte_count += len(chunk)
                if byte_count > max_bytes:
                    raise BudgetError("导出达到字节上限，未发布不完整文件")
                output.write(chunk)
                digest.update(chunk)
            for record_type in record_types:
                table, order = EXPORT_TABLES[record_type]
                rows = connection.execute(f"SELECT * FROM {table} ORDER BY {order}")
                while True:
                    batch = rows.fetchmany(256)
                    if not batch:
                        break
                    for row in batch:
                        if records >= max_records:
                            raise BudgetError("导出达到记录上限，未发布不完整文件")
                        data = dict(row)
                        data["record_type"] = record_type[:-1] if record_type.endswith("s") else record_type
                        data["format_version"] = 1
                        data["account_id"] = account_id
                        data["generation"] = generation
                        data["content_untrusted"] = True
                        data["snapshot_status"] = snapshot_status
                        if format == "jsonl":
                            chunk = (json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
                        else:
                            chunk = ("## " + record_type.title() + "\n\n" + _fenced_json(data) + "\n").encode("utf-8")
                        byte_count += len(chunk)
                        if byte_count > max_bytes:
                            raise BudgetError("导出达到字节上限，未发布不完整文件")
                        output.write(chunk)
                        digest.update(chunk)
                        records += 1
            if records == 0 and format == "jsonl":
                coverage = manifest.get("coverage", {})
                issues = coverage.get("issues", [])
                metadata = {
                    "record_type": "export_metadata",
                    "format_version": 1,
                    "account_id": account_id,
                    "generation": generation,
                    "snapshot_status": snapshot_status,
                    "content_untrusted": True,
                    "records": 0,
                    "adapters": manifest.get("adapters", []),
                    "coverage": {
                        "database_count": coverage.get("database_count", 0),
                        "parsed_database_count": coverage.get("parsed_database_count", 0),
                        "issue_count": len(issues),
                        "issues": [{"code": issue["code"]} for issue in issues[:32]],
                    },
                }
                chunk = (json.dumps(metadata, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
                byte_count += len(chunk)
                if byte_count > max_bytes:
                    raise BudgetError("导出达到字节上限，未发布不完整文件")
                output.write(chunk)
                digest.update(chunk)
            output.flush()
            os.fsync(output.fileno())
        secure_path(temp_path, False)
        check_private_file(target, missing_ok=True)
        os.replace(temp_path, target)
        secure_path(target, False)
    except BaseException:
        try:
            checked_path(temp_path).unlink()
        except (OSError, PathBoundaryError):
            pass
        raise
    finally:
        if fd is not None:
            os.close(fd)
        if connection is not None:
            connection.close()
    return {
        "status": snapshot_status,
        "account_id": account_id,
        "generation": generation,
        "format": format,
        "records": records,
        "bytes": byte_count,
        "sha256": digest.hexdigest(),
        "path": str(target.resolve()),
    }
