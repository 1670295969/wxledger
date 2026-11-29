from __future__ import annotations

import contextlib
import os
import sqlite3
from pathlib import Path
from typing import Any
from functools import wraps
from unittest import mock

import sqlcipher3

from wxledger.crypto import PROFILE


STORAGE_PASSPHRASE = "synthetic-storage-master-passphrase-only-for-tests"


def synthetic_security(store: Path):
    from wxledger.security import StoreSecurity

    security = StoreSecurity(store)
    if security.metadata_path.exists():
        security.unlock(STORAGE_PASSPHRASE)
    else:
        from wxledger.errors import ConfigurationError
        try:
            security.initialize(STORAGE_PASSPHRASE)
        except ConfigurationError:
            if not security.metadata_path.exists():
                raise
            security.unlock(STORAGE_PASSPHRASE)
    return security


def synthetic_service(config):
    from wxledger.service import WxLocalService

    synthetic_security(config.store_dir)
    service = WxLocalService(config)
    service.unlock(STORAGE_PASSPHRASE)
    return service


class ToolFailure:
    """把进程内 MCP SDK 抛出的 ToolError 归一为可断言的错误结果。"""

    is_error = True
    structured_content = None

    def __init__(self, message: str):
        self.message = message

    def model_dump_json(self) -> str:
        import json

        return json.dumps({"error": self.message}, ensure_ascii=False)


async def call_tool(server, name: str, arguments: dict[str, Any]):
    """进程内调用 MCP 工具；官方 SDK 2.3.0 在失败时直接抛出 ToolError。"""
    from mcp.server.mcpserver.exceptions import ToolError

    try:
        return await server.call_tool(name, arguments)
    except ToolError as exc:
        return ToolFailure(str(exc))


def encrypted_connection(path: Path):
    from wxledger.security import memory_index

    store = next(parent for parent in path.parents if (parent / "security.json").is_file())
    with synthetic_security(store).activate():
        return memory_index(path)


@contextlib.contextmanager
def editable_index(path: Path):
    from wxledger.security import write_encrypted

    connection = encrypted_connection(path)
    try:
        yield connection
        connection.commit()
        store = next(parent for parent in path.parents if (parent / "security.json").is_file())
        with synthetic_security(store).activate():
            write_encrypted(path, connection.serialize())
    finally:
        connection.close()


def encrypted_json(path: Path):
    import json
    from wxledger.security import read_encrypted

    store = next(parent for parent in path.parents if (parent / "security.json").is_file())
    with synthetic_security(store).activate():
        return json.loads(read_encrypted(path, 2 * 1024 * 1024))


def write_encrypted_json(path: Path, value):
    import json
    from wxledger.security import write_encrypted

    store = next(parent for parent in path.parents if (parent / "security.json").is_file())
    with synthetic_security(store).activate():
        write_encrypted(path, json.dumps(value).encode("utf-8"))


def unlocked_call(function):
    @wraps(function)
    def call(store, *args, **kwargs):
        from wxledger.security import require_security
        from wxledger.errors import PermissionProblem
        try:
            require_security(store)
        except PermissionProblem:
            with synthetic_security(store).activate():
                return function(store, *args, **kwargs)
        return function(store, *args, **kwargs)
    return call


@contextlib.contextmanager
def unlocked_writer(store, *args, **kwargs):
    from wxledger.store import generation_writer

    with synthetic_security(store).activate():
        with generation_writer(store, *args, **kwargs) as writer:
            yield writer


def assert_no_plaintext(testcase, root: Path, markers) -> None:
    encoded = [marker.encode("utf-8") if isinstance(marker, str) else marker for marker in markers]
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            for marker in encoded:
                testcase.assertNotIn(marker, data, f"敏感标记出现在 {path.relative_to(root)}")


@contextlib.contextmanager
def password_pipe(passphrase: str = STORAGE_PASSPHRASE):
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, passphrase.encode("utf-8") + b"\n")
        os.close(write_fd)
        write_fd = None
        yield read_fd
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


@contextlib.contextmanager
def sdk_inherited_fd(descriptor: int):
    import anyio

    original = anyio.open_process

    async def open_process(*args, **kwargs):
        kwargs["pass_fds"] = (*kwargs.get("pass_fds", ()), descriptor)
        return await original(*args, **kwargs)

    with mock.patch.object(anyio, "open_process", side_effect=open_process):
        yield


def create_fixture_schema(connection) -> None:
    connection.executescript(
        "CREATE TABLE wxlocal_schema (schema_id TEXT PRIMARY KEY);"
        "INSERT INTO wxlocal_schema VALUES ('wxlocal.synthetic-fixture.v1');"
        "CREATE TABLE wxlocal_messages (id TEXT NOT NULL PRIMARY KEY, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL, timestamp INTEGER NOT NULL, content TEXT NOT NULL);"
        "CREATE TABLE wxlocal_contacts (id TEXT NOT NULL PRIMARY KEY, display_name TEXT NOT NULL, kind TEXT NOT NULL);"
        "CREATE TABLE wxlocal_sessions (id TEXT NOT NULL PRIMARY KEY, contact_id TEXT NOT NULL, last_timestamp INTEGER NOT NULL, unread_count INTEGER NOT NULL);"
        "CREATE TABLE wxlocal_articles (id TEXT NOT NULL PRIMARY KEY, title TEXT NOT NULL, account_name TEXT NOT NULL, published_at INTEGER, url TEXT, content TEXT);"
    )


def insert_fixture_rows(
    connection,
    messages: list[tuple[str, str, str, int, str]] | None = None,
    articles: list[tuple[str, str, str, int | None, str | None, str | None]] | None = None,
) -> None:
    if messages:
        connection.executemany("INSERT INTO wxlocal_messages VALUES (?,?,?,?,?)", messages)
    if articles:
        connection.executemany("INSERT INTO wxlocal_articles VALUES (?,?,?,?,?,?)", articles)


def create_plain_fixture(
    path: Path,
    messages: list[tuple[str, str, str, int, str]] | None = None,
    articles: list[tuple[str, str, str, int | None, str | None, str | None]] | None = None,
) -> None:
    connection = sqlite3.connect(path)
    create_fixture_schema(connection)
    insert_fixture_rows(connection, messages, articles)
    connection.commit()
    connection.close()


def create_encrypted_fixture(
    path: Path,
    passphrase: str,
    messages: list[tuple[str, str, str, int, str]] | None = None,
    articles: list[tuple[str, str, str, int | None, str | None, str | None]] | None = None,
    journal_mode: str = "DELETE",
) -> None:
    connection = sqlcipher3.connect(path)
    for pragma in (
        f"PRAGMA key = '{passphrase.replace(chr(39), chr(39) * 2)}'",
        f"PRAGMA cipher_page_size = {PROFILE.page_size}",
        f"PRAGMA kdf_iter = {PROFILE.kdf_iter}",
        f"PRAGMA cipher_kdf_algorithm = {PROFILE.kdf_algorithm}",
        f"PRAGMA cipher_hmac_algorithm = {PROFILE.hmac_algorithm}",
        "PRAGMA cipher_use_hmac = ON",
    ):
        connection.execute(pragma)
    connection.execute(f"PRAGMA journal_mode = {journal_mode}")
    create_fixture_schema(connection)
    insert_fixture_rows(connection, messages, articles)
    connection.commit()
    if journal_mode.upper() == "WAL":
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.close()


FAVORITE_SCHEMA = (
    "CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY);"
    "CREATE TABLE fav_db_item(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER,"
    " type INTEGER, update_seq INTEGER, flag INTEGER, update_time INTEGER, version INTEGER,"
    " content TEXT, source_id TEXT, sync_status INTEGER, upload_status INTEGER, fromusr TEXT,"
    " fromusr_id INTEGER, realchatname TEXT, realchatname_id INTEGER, ext_buf TEXT);"
    "CREATE TABLE fav_tag_db_item(local_id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER,"
    " name TEXT, seq INTEGER);"
    "CREATE TABLE fav_bind_tag_db_item(tag_local_id INTEGER, tag_server_id INTEGER,"
    " fav_local_id INTEGER, fav_server_id INTEGER, op_code INTEGER);"
)


def favorite_xml(kind: int, *, title: str = "", url: str = "", desc: str = "",
                 sourcetype: str = "3", fromusr: str = "", extra: str = "") -> str:
    """构造与真实 favorite.db 同形的 favitem XML（标题在 datalist/dataitem/datatitle）。"""
    body = [f'<favitem type="{kind}">']
    body.append(f'<source sourcetype="{sourcetype}" sourceid="__biz=TEST|mid=1|idx=1">'
                f'<fromusr>{fromusr}</fromusr><tousr>wxid_me</tousr></source>')
    if title or desc:
        body.append("<datalist><dataitem>")
        if title:
            body.append(f"<datatitle>{title}</datatitle>")
        if desc:
            body.append(f"<datadesc>{desc}</datadesc>")
        body.append("</dataitem></datalist>")
    if url:
        body.append(f"<link>{url}</link>")
    body.append(extra)
    body.append("</favitem>")
    return "".join(body)


def create_favorite_database(
    path: Path,
    rows: list[tuple[int, int, int, str, str]],
    *,
    passphrase: str | None = None,
    schema: str = FAVORITE_SCHEMA,
) -> None:
    """rows: (local_id, type, update_time, content_xml, fromusr)。passphrase 非空时写成 SQLCipher 库。"""
    if passphrase is None:
        connection = sqlite3.connect(path)
    else:
        connection = sqlcipher3.connect(path)
        for pragma in (
            f"PRAGMA key = '{passphrase.replace(chr(39), chr(39) * 2)}'",
            f"PRAGMA cipher_page_size = {PROFILE.page_size}",
            f"PRAGMA kdf_iter = {PROFILE.kdf_iter}",
            f"PRAGMA cipher_kdf_algorithm = {PROFILE.kdf_algorithm}",
            f"PRAGMA cipher_hmac_algorithm = {PROFILE.hmac_algorithm}",
            "PRAGMA cipher_use_hmac = ON",
        ):
            connection.execute(pragma)
    try:
        connection.executescript(schema)
        if rows:
            connection.executemany(
                "INSERT INTO fav_db_item(local_id,type,update_time,content,fromusr) VALUES (?,?,?,?,?)",
                rows,
            )
        connection.commit()
    finally:
        connection.close()


def create_wal_database(path: Path, passphrase: str) -> tuple[Any, Path]:
    create_encrypted_fixture(path, passphrase, journal_mode="WAL")
    connection = sqlcipher3.connect(path)
    connection.execute(f"PRAGMA key = '{passphrase}'")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute(
        "INSERT INTO wxlocal_messages VALUES ('wal-committed','conversation','sender',100,'committed-in-wal')"
    )
    connection.commit()
    wal_path = Path(str(path) + "-wal")
    if not wal_path.exists() or wal_path.stat().st_size <= 32:
        connection.close()
        raise AssertionError("SQLCipher did not leave committed pages in a WAL")
    return connection, wal_path
