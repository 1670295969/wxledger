from __future__ import annotations

import errno
import json
import os
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wxledger import export, query
from wxledger.errors import BudgetError, PathBoundaryError, PermissionProblem
from wxledger.parse import create_index
from wxledger.policy import secure_path
from wxledger.store import current_generation, generation_writer, list_generations


from helpers import synthetic_security, assert_no_plaintext
from wxledger.security import write_encrypted

ACCOUNT = "synthetic-delivery-account"


def _make_index(path: Path, generation: str, label: str = "initial") -> None:
    connection = sqlite3.connect(":memory:")
    create_index(connection, [], ACCOUNT, generation)
    try:
        prefix = (ACCOUNT, generation, "synthetic.sqlite")
        connection.executemany(
            "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?)",
            [(f"message-{i}", *prefix, "conversation", "sender", i, f"synthetic {label} {i}") for i in range(3)],
        )
        connection.execute("INSERT INTO contacts VALUES (?,?,?,?,?,?,?)", ("contact", *prefix, "sender", "synthetic name", "person"))
        connection.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?)", ("session", *prefix, "conversation", 2, 0))
        connection.execute("INSERT INTO articles VALUES (?,?,?,?,?,?,?,?,?)", ("article", *prefix, "synthetic title", "synthetic publisher", 1, None, "synthetic body"))
        connection.commit()
        write_encrypted(path, connection.serialize())
    finally:
        connection.close()
    secure_path(path, False)


CHILD = r'''
import json
import os
import runpy
import sys
from pathlib import Path
from wxledger.store import current_generation, generation_writer

sys.path.insert(0, str(Path(sys.argv[1]).parent))
helpers = runpy.run_path(sys.argv[1])
store = Path(sys.argv[2])
label = sys.argv[3]
security = helpers["synthetic_security"](store)
activation = security.activate()
activation.__enter__()
print(json.dumps({"event": "attempting", "label": label}), flush=True)
with generation_writer(store, helpers["ACCOUNT"]) as writer:
    previous = current_generation(store, helpers["ACCOUNT"])[0]
    print(json.dumps({"event": "acquired", "generation": writer.generation, "previous": previous}), flush=True)
    helpers["_make_index"](writer.building / "index.sqlite.enc", writer.generation, label)
    if label == "crash":
        os._exit(29)
    if sys.stdin.readline().strip() != "publish":
        raise RuntimeError("missing synthetic publication gate")
    writer.publish({"account_id": helpers["ACCOUNT"], "status": "partial"})
    print(json.dumps({"event": "published", "generation": writer.generation}), flush=True)
'''


@unittest.skipIf(os.name == "nt", "当前私有存储策略不支持 Windows")
class DeliverySafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-delivery-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = self.root / "store"
        self.exports = self.root / "exports"
        self.security = synthetic_security(self.store)
        self.enterContext(self.security.activate())
        with generation_writer(self.store, ACCOUNT) as writer:
            _make_index(writer.building / "index.sqlite.enc", writer.generation)
            self.path = writer.publish({"account_id": ACCOUNT, "status": "partial"})
            self.generation = writer.generation

    def _child_args(self, label: str) -> list[str]:
        return [sys.executable, "-c", CHILD, str(Path(__file__).absolute()), str(self.store), label]

    def _start_child(self, label: str):
        process = subprocess.Popen(self._child_args(label), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self._close_child, process)
        return process

    @staticmethod
    def _close_child(process):
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=5)

    def _event(self, process):
        ready, _, _ = select.select([process.stdout], [], [], 5)
        self.assertTrue(ready, "子进程没有及时报告锁状态")
        line = process.stdout.readline()
        self.assertTrue(line, "子进程意外退出")
        return json.loads(line)

    def test_independent_process_writers_serialize_and_keep_previous_cursor(self):
        first_page = query.get_messages(self.store, ACCOUNT, limit=1)
        first = self._start_child("first")
        self.assertEqual(self._event(first)["event"], "attempting")
        acquired_first = self._event(first)
        self.assertEqual(acquired_first["previous"], self.generation)
        second = self._start_child("second")
        self.assertEqual(self._event(second)["event"], "attempting")
        ready, _, _ = select.select([second.stdout], [], [], 0.2)
        self.assertFalse(ready, "第二个独立进程不应在第一个发布前持有写锁")
        self.assertEqual(current_generation(self.store, ACCOUNT)[0], self.generation)
        first.stdin.write(b"publish\n")
        first.stdin.flush()
        published_first = self._event(first)
        self.assertEqual(published_first["event"], "published")
        acquired_second = self._event(second)
        self.assertEqual(acquired_second["previous"], acquired_first["generation"])
        second.stdin.write(b"publish\n")
        second.stdin.flush()
        self.assertEqual(self._event(second)["event"], "published")
        for process in (first, second):
            _, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(current_generation(self.store, ACCOUNT)[0], acquired_second["generation"])
        self.assertEqual(len(list_generations(self.store, ACCOUNT)), 3)
        next_page = query.get_messages(self.store, ACCOUNT, limit=2, cursor=first_page.next_cursor)
        self.assertEqual(next_page.generation, self.generation)
        self.assertEqual([item["content"] for item in next_page.items], ["synthetic initial 1", "synthetic initial 2"])
        self.assertEqual(next_page.status, "partial")

    def test_crashed_process_never_switches_current_and_next_writer_recovers(self):
        pointer = self.path.parent.parent / "current.json"
        original_pointer = pointer.read_bytes()
        result = subprocess.run(self._child_args("crash"), capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 29, result.stderr)
        self.assertEqual(pointer.read_bytes(), original_pointer)
        self.assertEqual(current_generation(self.store, ACCOUNT)[0], self.generation)
        self.assertEqual(list_generations(self.store, ACCOUNT), [self.generation])
        self.assertTrue(list(self.path.parent.glob(".building-*")))
        assert_no_plaintext(self, self.store, [ACCOUNT, "synthetic crash", "synthetic name",
                                             "synthetic title", "synthetic body", b"SQLite format 3"])
        recovery = subprocess.run(self._child_args("recovery"), input="publish\n", capture_output=True, text=True, timeout=10)
        self.assertEqual(recovery.returncode, 0, recovery.stderr)
        self.assertNotEqual(current_generation(self.store, ACCOUNT)[0], self.generation)
        self.assertFalse(list(self.path.parent.glob(".building-*")))
        self.assertEqual(len(list_generations(self.store, ACCOUNT)), 2)

    def test_every_query_record_is_untrusted_and_partial_is_preserved(self):
        calls = [query.get_messages, query.list_contacts, query.list_sessions, query.list_articles]
        for call in calls:
            with self.subTest(query=call.__name__):
                page = call(self.store, ACCOUNT)
                self.assertTrue(page.items)
                self.assertTrue(all(item.get("content_untrusted") is True for item in page.items))
                self.assertEqual(page.status, "partial")
        searched = query.search_messages(self.store, ACCOUNT, "synthetic")
        self.assertEqual(len(searched.items), 3)
        self.assertTrue(all(item.get("content_untrusted") is True for item in searched.items))
        self.assertEqual(searched.status, "partial")
        article = query.get_article(self.store, ACCOUNT, "article")
        self.assertIs(article["content_untrusted"], True)
        self.assertEqual(article["snapshot_status"], "partial")

    def test_all_jsonl_and_markdown_records_are_explicitly_untrusted(self):
        result = export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True)
        records = [json.loads(line) for line in Path(result["path"]).read_text().splitlines()]
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["records"], 6)
        self.assertEqual({record["record_type"] for record in records}, {"message", "contact", "session", "article"})
        self.assertTrue(all(record.get("content_untrusted") is True for record in records))
        self.assertTrue(all(record["snapshot_status"] == "partial" for record in records))
        markdown = export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True, format="markdown")
        text = Path(markdown["path"]).read_text()
        self.assertEqual(text.count('"content_untrusted":true'), 6)
        self.assertEqual(text.count('"snapshot_status":"partial"'), 6)
        self.assertIn('Snapshot status: "partial"', text)
        self.assertEqual(markdown["status"], "partial")

    def test_empty_exports_preserve_partial_and_jsonl_has_path_free_metadata(self):
        with generation_writer(self.store, ACCOUNT) as writer:
            connection = sqlite3.connect(":memory:")
            try:
                create_index(connection, [], ACCOUNT, writer.generation)
                write_encrypted(writer.building / "index.sqlite.enc", connection.serialize())
            finally:
                connection.close()
            secure_path(writer.building / "index.sqlite.enc", False)
            writer.publish({
                "account_id": ACCOUNT,
                "status": "partial",
                "adapters": ["synthetic-candidate"],
                "coverage": {
                    "database_count": 2,
                    "parsed_database_count": 0,
                    "databases": [{"database_path": str(self.root / "private-source.sqlite")}],
                    "issues": [{"code": "needs_key", "database_path": str(self.root / "private-source.sqlite")}],
                },
            })
        result = export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True)
        payload = Path(result["path"]).read_bytes()
        rows = [json.loads(line) for line in payload.splitlines()]
        self.assertEqual(result["records"], 0)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["bytes"], len(payload))
        self.assertEqual(len(rows), 1)
        metadata = rows[0]
        self.assertEqual(metadata["record_type"], "export_metadata")
        self.assertEqual(metadata["snapshot_status"], "partial")
        self.assertEqual(metadata["records"], 0)
        self.assertIs(metadata["content_untrusted"], True)
        self.assertEqual(metadata["adapters"], ["synthetic-candidate"])
        self.assertEqual(metadata["coverage"], {"database_count": 2, "parsed_database_count": 0, "issue_count": 1, "issues": [{"code": "needs_key"}]})
        self.assertNotIn(str(self.root).encode(), payload)
        self.assertNotIn(b"database_path", payload)
        markdown = export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True, format="markdown")
        self.assertEqual(markdown["records"], 0)
        self.assertIn('Snapshot status: "partial"', Path(markdown["path"]).read_text())

    def test_linked_index_is_rejected_by_query_and_export_before_sqlite_open(self):
        outside = self.root / "outside"
        outside.mkdir()
        original = self.path / "index.sqlite.enc"
        (outside / "index.sqlite.enc").write_bytes(original.read_bytes())
        leaf_dir = self.root / "leaf"
        leaf_dir.mkdir()
        (leaf_dir / "index.sqlite.enc").symlink_to(outside / "index.sqlite.enc")
        ancestor_dir = self.root / "ancestor"
        ancestor_dir.symlink_to(outside, target_is_directory=True)
        hard_dir = self.root / "hard"
        hard_dir.mkdir()
        os.link(outside / "index.sqlite.enc", hard_dir / "index.sqlite.enc")
        for directory in (leaf_dir, ancestor_dir, hard_dir):
            for module in (query, export):
                with self.subTest(path=directory.name, module=module.__name__):
                    with mock.patch.object(module.sqlite3, "connect", wraps=sqlite3.connect) as connect:
                        with self.assertRaises((PathBoundaryError, PermissionProblem)):
                            module._connect(directory / "index.sqlite.enc")
                        connect.assert_not_called()
            for call in (lambda: query.get_messages(self.store, ACCOUNT), lambda: query.get_article(self.store, ACCOUNT, "article"), lambda: export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True)):
                with mock.patch.object(query, "current_generation", return_value=(self.generation, directory, {"status": "partial"})), mock.patch.object(export, "current_generation", return_value=(self.generation, directory, {"status": "partial"})):
                    with self.assertRaises((PathBoundaryError, PermissionProblem)):
                        call()
        self.assertFalse(self.exports.exists())

    def test_connect_initialization_failure_closes_connection(self):
        for module in (query, export):
            with self.subTest(module=module.__name__):
                connection = mock.Mock()
                connection.execute.side_effect = sqlite3.OperationalError("synthetic pragma failure")
                with mock.patch("wxledger.security.memory_index", return_value=connection):
                    with self.assertRaises(sqlite3.OperationalError):
                        module._connect(self.path / "index.sqlite.enc")
                connection.close.assert_called_once_with()

    def test_export_resource_failures_close_fd_and_remove_temporary_file(self):
        original_mkstemp = tempfile.mkstemp
        original_fdopen = os.fdopen
        for failure in ("connect", "fdopen", "private_check"):
            with self.subTest(failure=failure):
                allocated = []

                def allocate(*args, **kwargs):
                    resource = original_mkstemp(*args, **kwargs)
                    allocated.append(resource)
                    return resource

                if failure == "connect":
                    failing = mock.patch.object(export, "_connect", side_effect=sqlite3.OperationalError("synthetic connection failure"))
                    error = sqlite3.OperationalError
                elif failure == "fdopen":
                    def fail_writer(fd, mode="r", *args, **kwargs):
                        if "w" in mode:
                            raise OSError("synthetic fdopen failure")
                        return original_fdopen(fd, mode, *args, **kwargs)
                    failing = mock.patch.object(export.os, "fdopen", side_effect=fail_writer)
                    error = OSError
                else:
                    failing = mock.patch.object(export, "secure_path", side_effect=PermissionProblem("synthetic private check failure"))
                    error = PermissionProblem
                with mock.patch.object(export.tempfile, "mkstemp", side_effect=allocate), failing:
                    with self.assertRaises(error):
                        export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True)
                self.assertEqual(len(allocated), 1)
                fd, name = allocated[0]
                with self.assertRaises(OSError) as closed:
                    os.fstat(fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertFalse(Path(name).exists())
                self.assertEqual(list(self.exports.iterdir()), [])

    def test_export_checks_private_temp_before_writing_and_target_before_replace(self):
        checked = []
        real_secure = export.secure_path
        real_check = export.check_private_file

        def protect(path, directory):
            if path.name.startswith(".wxledger-export-"):
                checked.append(path.stat().st_size)
            return real_secure(path, directory)

        def reject_target(path, **kwargs):
            if path.name.startswith("wxledger-"):
                raise PermissionProblem("synthetic target refusal")
            return real_check(path, **kwargs)

        with mock.patch.object(export, "secure_path", side_effect=protect), mock.patch.object(export, "check_private_file", side_effect=reject_target), mock.patch.object(export.os, "replace") as replace:
            with self.assertRaises(PermissionProblem):
                export.export_snapshot(self.store, self.exports, ACCOUNT, allow_plaintext_export=True)
            replace.assert_not_called()
        self.assertEqual(checked[0], 0)
        self.assertGreater(checked[-1], 0)
        self.assertEqual(list(self.exports.iterdir()), [])


class PageAndInspectBudgetTests(unittest.TestCase):
    """分页信封、游标与索引镜像必须与读取端上限对称。"""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wxledger-page-budget-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = self.root / "store"
        self.security = synthetic_security(self.store)
        self.enterContext(self.security.activate())
        with generation_writer(self.store, ACCOUNT) as writer:
            connection = sqlite3.connect(":memory:")
            create_index(connection, [], ACCOUNT, writer.generation)
            prefix = (ACCOUNT, writer.generation, "synthetic.sqlite")
            connection.executemany(
                "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?)",
                [(f"message-{i:03d}", *prefix, "conversation", "sender", i, "合成正文" * 8 + f"-{i:03d}")
                 for i in range(20)],
            )
            for stable_id, contact_id in (("c0", "a"), ("c1", "x" * 3000), ("c2", "zz")):
                connection.execute("INSERT INTO contacts VALUES (?,?,?,?,?,?,?)",
                                   (stable_id, *prefix, contact_id, "synthetic name", "person"))
            connection.commit()
            write_encrypted(writer.building / "index.sqlite.enc", connection.serialize())
            connection.close()
            writer.publish({"account_id": ACCOUNT, "status": "partial"})

    @staticmethod
    def _size(page) -> int:
        payload = {"items": [dict(item) for item in page.items], "generation": page.generation,
                   "next_cursor": page.next_cursor, "status": page.status}
        return len(json.dumps(payload, ensure_ascii=True).encode("utf-8"))

    def test_complete_page_envelope_fits_budget_including_cursor(self):
        for budget in (4096, 6000, 8192):
            with self.subTest(budget=budget):
                page = query.get_messages(self.store, ACCOUNT, limit=20, max_page_bytes=budget)
                self.assertLessEqual(self._size(page), budget)
                self.assertTrue(page.items)
                if page.next_cursor is not None:
                    self.assertLessEqual(len(page.next_cursor.encode("utf-8")), query.MAX_CURSOR_BYTES)

    def test_budgeted_pagination_reaches_every_record(self):
        seen, cursor, pages = [], None, 0
        while True:
            page = query.get_messages(self.store, ACCOUNT, limit=5, cursor=cursor, max_page_bytes=6000)
            self.assertLessEqual(self._size(page), 6000)
            seen.extend(item["stable_id"] for item in page.items)
            pages += 1
            cursor = page.next_cursor
            if cursor is None:
                break
        self.assertEqual(seen, [f"message-{i:03d}" for i in range(20)])
        self.assertGreater(pages, 1)

    def _store_with(self, name, rows):
        """独立 store：rows 为 (stable_id, content)，按列表顺序作时间戳。"""
        store = self.root / name
        security = synthetic_security(store)
        with security.activate():
            with generation_writer(store, ACCOUNT) as writer:
                connection = sqlite3.connect(":memory:")
                create_index(connection, [], ACCOUNT, writer.generation)
                connection.executemany(
                    "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?)",
                    [(stable_id, ACCOUNT, writer.generation, "synthetic.sqlite", "conversation", "sender",
                      timestamp, content) for timestamp, (stable_id, content) in enumerate(rows)],
                )
                connection.commit()
                write_encrypted(writer.building / "index.sqlite.enc", connection.serialize())
                connection.close()
                writer.publish({"account_id": ACCOUNT, "status": "partial"})
        return store, security

    def test_single_oversized_message_is_shrunk_not_dropped(self):
        store, security = self._store_with("oversized-store", [(("message-huge"), "超大正文" * 20_000)])
        with security.activate():
            page = query.get_messages(store, ACCOUNT, limit=1, max_page_bytes=4096)
            self.assertLessEqual(self._size(page), 4096)
            self.assertEqual(page.items[0]["stable_id"], "message-huge")
            self.assertTrue(page.items[0]["truncated"])
            self.assertIn("超大正文", page.items[0]["content"])

    def test_budget_break_before_last_record_still_paginates(self):
        # 超预算发生在最后一条之前时必须给出游标，不得静默丢弃该记录。
        store, security = self._store_with(
            "tail-store", [("first", "a" * 500), ("second", "b" * 500), ("tail-huge", "尾部" * 20_000)]
        )
        with security.activate():
            first = query.get_messages(store, ACCOUNT, limit=200, max_page_bytes=4096)
            self.assertIsNotNone(first.next_cursor)
            self.assertEqual([item["stable_id"] for item in first.items], ["first", "second"])
            last = query.get_messages(store, ACCOUNT, limit=200, cursor=first.next_cursor, max_page_bytes=4096)
            self.assertEqual([item["stable_id"] for item in last.items], ["tail-huge"])
            self.assertLessEqual(self._size(last), 4096)
            self.assertIsNone(last.next_cursor)

    def test_cursor_over_length_limit_fails_closed(self):
        # 第二行 contact_id 长达 3000 字符，游标必然超过 2048 字节上限。
        with self.assertRaises(BudgetError):
            query.list_contacts(self.store, ACCOUNT, limit=2)
        # 不产生游标的整页读取仍然可用。
        page = query.list_contacts(self.store, ACCOUNT, limit=3)
        self.assertIsNone(page.next_cursor)
        self.assertEqual(len(page.items), 3)

    def test_published_index_image_is_capped_at_the_read_side_limit(self):
        from types import SimpleNamespace
        from wxledger import service as module

        from wxledger import security as security_module

        # 发布端与读取端必须共用同一个上限，否则会出现"能写不能读"。
        self.assertEqual(module.MAX_INDEX_BYTES, security_module.MAX_INDEX_BYTES)
        self.assertGreaterEqual(module.MAX_INDEX_BYTES, 512 * 1024 * 1024)
        image = SimpleNamespace(serialize=lambda: b"x" * 11)
        self.assertEqual(len(module._serialized_index(image, 11)), 11)
        with self.assertRaises(BudgetError):
            module._serialized_index(image, 10)


if __name__ == "__main__":
    unittest.main()