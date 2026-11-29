"""严格配置与源整体校验的合成回归测试。"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from helpers import create_encrypted_fixture, create_plain_fixture
from wxledger.config import RuntimeConfig, load_config
from wxledger.errors import BudgetError, ConfigurationError, PathBoundaryError, PermissionProblem, SnapshotError
from helpers import synthetic_service as WxLocalService, unlocked_call
from wxledger.security import account_hash
from wxledger.store import current_generation

current_generation = unlocked_call(current_generation)


class ConfigSyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def config(self, data):
        path = self.root / "config.json"
        path.write_text(data, encoding="utf-8")
        return path

    def test_strict_json_rejects_invalid_values_and_secrets(self):
        for value in ('[]', '{"unknown":1}', '{"key":"secret"}', '{"max_page_size":true}',
                      '{"watch_poll_seconds":NaN}', '{"watch_poll_seconds":1e999}',
                      '{"root":null}', '{"source_mode":[]}', '{"source_mode":"live"}',
                      '{"max_page_size":201}', '{"max_page_size":1,"max_page_size":2}',
                      '{"retention_enabled":1}', '{"default_page_size":201}'):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                load_config(self.config(value))

    def test_relative_paths_cli_precedence_and_no_autoload(self):
        path = self.config('{"root":"source","store_dir":"state","default_page_size":2}')
        loaded = load_config(path, default_page_size=3)
        self.assertEqual(loaded.root, self.root / "source")
        self.assertEqual(loaded.store_dir, self.root / "state")
        self.assertEqual(loaded.default_page_size, 3)
        self.assertEqual(load_config().default_page_size, 100)
        with self.assertRaises(ConfigurationError):
            load_config(self.config('{"default_page_size":false}'), default_page_size=3)

    def test_config_and_path_links_and_hardlinks_are_refused(self):
        path = self.config('{}')
        link = self.root / "link.json"
        link.symlink_to(path)
        with self.assertRaises(PathBoundaryError):
            load_config(link)
        hard = self.root / "hard.json"
        os.link(path, hard)
        with self.assertRaises(ConfigurationError):
            load_config(path)
        hard.unlink()
        directory = self.root / "directory"
        directory.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        with self.assertRaises(PathBoundaryError):
            load_config(self.config('{"store_dir":"alias/state"}'))

    def ready(self):
        source = self.root / "source" / "synthetic-account" / "db_storage"
        source.mkdir(parents=True)
        database = source / "one.db"
        create_plain_fixture(database, [(str(i), "c", "s", i, "body") for i in range(3)])
        service = WxLocalService(RuntimeConfig(root=self.root / "source", store_dir=self.root / "store", account_id="synthetic-account"))
        return service, database

    def test_cross_database_change_before_publish_keeps_old(self):
        service, database = self.ready()
        previous = service.refresh()["generation"]
        connection = sqlite3.connect(database)
        connection.execute("UPDATE wxlocal_messages SET content='updated'")
        connection.commit()
        connection.close()
        from wxledger import service as module
        original = module.merge_database
        def raced(*args, **kwargs):
            result = original(*args, **kwargs)
            create_plain_fixture(database.parent / "new.db", [])
            return result
        with mock.patch.object(module, "merge_database", side_effect=raced), self.assertRaises(SnapshotError):
            service.refresh()
        self.assertEqual(current_generation(service.store_dir, "synthetic-account")[0], previous)

    def test_noop_skips_staging_and_config_change_invalidates(self):
        service, _ = self.ready()
        previous = service.refresh()["generation"]
        with mock.patch("wxledger.service.stage_database", side_effect=AssertionError("不能复制")):
            self.assertEqual(service.refresh()["status"], "no-op")
        changed = WxLocalService(replace(service.config, default_page_size=1))
        self.assertNotEqual(changed.refresh()["generation"], previous)
        self.assertEqual(len(changed.messages()["items"]), 1)

    def test_encrypted_refresh_noop_preserves_key_version_and_skips_staging(self):
        source = self.root / "source" / "synthetic-account" / "db_storage"
        source.mkdir(parents=True)
        database = source / "encrypted.db"
        passphrase = "synthetic-noop-passphrase"
        create_encrypted_fixture(database, passphrase, [("one", "c", "s", 1, "encrypted-body")])
        service = WxLocalService(RuntimeConfig(root=self.root / "source", store_dir=self.root / "store",
                                               account_id="synthetic-account"))
        missing = service.refresh()
        self.assertEqual(missing["status"], "partial")
        self.assertEqual(service.refresh()["status"], "no-op")
        service.import_key_prompt("synthetic-account", "encrypted.db", "passphrase", passphrase)
        key_path = next((service.store_dir / "keys" / account_hash("synthetic-account")).glob("*.enc"))
        key_before = key_path.stat()
        first = service.refresh()
        self.assertEqual(first["status"], "complete")
        self.assertNotEqual(first["generation"], missing["generation"])
        self.assertEqual(service.messages()["items"][0]["content"], "encrypted-body")
        with mock.patch("wxledger.service.stage_database", side_effect=AssertionError("不能暂存")), \
                mock.patch("wxledger.service.parse_database", side_effect=AssertionError("不能解析")):
            for _ in range(3):
                repeated = service.refresh()
                self.assertEqual(repeated["status"], "no-op")
                self.assertEqual(repeated["generation"], first["generation"])
        key_after = key_path.stat()
        self.assertEqual((key_before.st_ino, key_before.st_mtime_ns, key_before.st_ctime_ns),
                         (key_after.st_ino, key_after.st_mtime_ns, key_after.st_ctime_ns))
        service.import_key_prompt("synthetic-account", "encrypted.db", "passphrase", passphrase)
        replaced = service.refresh()
        self.assertEqual(replaced["status"], "complete")
        self.assertNotEqual(replaced["generation"], first["generation"])
        self.assertEqual(service.refresh()["status"], "no-op")

    def test_private_permissions_only_change_when_required(self):
        from wxledger.policy import secure_path

        directory = self.root / "private"
        directory.mkdir(mode=0o700)
        path = directory / "record"
        path.write_bytes(b"synthetic")
        path.chmod(0o600)
        with mock.patch("wxledger.policy.os.fchmod", wraps=os.fchmod) as chmod:
            secure_path(directory, True)
            secure_path(path, False)
            chmod.assert_not_called()
            path.chmod(0o644)
            secure_path(path, False)
            self.assertEqual(chmod.call_count, 1)
            self.assertEqual(path.stat().st_mode & 0o7777, 0o600)

    def test_huge_integer_configuration_is_rejected_without_overflow(self):
        for name in ("max_export_bytes", "watch_poll_seconds"):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                load_config(self.config('{"' + name + '":' + '1' + '0' * 1000 + '}'))
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                RuntimeConfig(**{name: 10 ** 1000})

    def test_watch_periodic_check_does_not_bypass_pending_debounce(self):
        from wxledger.sync import watch

        service, _ = self.ready()
        service = WxLocalService(replace(service.config, watch_initial_refresh=False,
                                         watch_poll_seconds=1, watch_debounce_seconds=3,
                                         watch_content_check_seconds=2,
                                         watch_min_interval_seconds=0, watch_max_cycles=7))

        class SyntheticStop:
            now = 0

            def is_set(self):
                return False

            def wait(self, seconds):
                self.now += seconds
                return False

        stop = SyntheticStop()
        attempts = []

        def refresh(**kwargs):
            attempts.append(stop.now)
            return {"status": "no-op"}

        with mock.patch("wxledger.sync.source_fingerprint", side_effect=lambda *args: [min(stop.now, 3)]), \
                mock.patch.object(service, "refresh", side_effect=refresh):
            result = watch(service, stop_event=stop, clock=lambda: stop.now)
        self.assertEqual(attempts, [6])
        self.assertEqual(result["cycles"], 7)

    def test_status_holds_shared_lock_for_current_and_generation_list(self):
        import fcntl
        from wxledger import service as module
        from wxledger.store import account_store_dir

        service, _ = self.ready()
        service.refresh()
        lock_path = account_store_dir(service.store_dir, "synthetic-account") / ".read.lock"
        checked = []

        def assert_locked(function):
            def read(*args, **kwargs):
                descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(descriptor)
                checked.append(function.__name__)
                return function(*args, **kwargs)
            return read

        with mock.patch.object(module, "current_generation", side_effect=assert_locked(module.current_generation)), \
                mock.patch.object(module, "list_generations", side_effect=assert_locked(module.list_generations)):
            self.assertEqual(service.status()["store"]["generations"], 1)
        self.assertEqual(checked, ["current_generation", "list_generations"])

    def test_empty_markdown_header_obeys_export_byte_budget(self):
        service, _ = self.ready()
        service.refresh()
        limited = WxLocalService(replace(service.config, max_export_bytes=1))
        with self.assertRaises(BudgetError):
            limited.export("contacts", "markdown", allow_plaintext_export=True)
        self.assertEqual(list(limited.export_dir.iterdir()), [])

    def test_retention_failure_warns_without_failing_published_refresh(self):
        service, database = self.ready()
        for failure, code in ((PermissionProblem("synthetic-private-token"), "permission_denied"),
                              (OSError("synthetic-private-token"), "retention_failed")):
            with self.subTest(code=code):
                previous = service.refresh()["generation"]
                with contextlib.closing(sqlite3.connect(database)) as connection:
                    with connection:
                        connection.execute("UPDATE wxlocal_messages SET content=?", (code,))
                configured = WxLocalService(replace(service.config, retention_enabled=True))
                with mock.patch("wxledger.store.GenerationWriter.collect", side_effect=failure):
                    result = configured.refresh()
                self.assertEqual(result["status"], "complete")
                self.assertNotEqual(result["generation"], previous)
                self.assertEqual(result["retention"], {"status": "warning", "error_code": code})
                self.assertEqual(current_generation(service.store_dir, "synthetic-account")[0], result["generation"])
                self.assertEqual(configured.messages()["items"][0]["content"], code)
                self.assertNotIn("synthetic-private-token", json.dumps(result))

    def test_cli_interrupt_and_error_are_redacted(self):
        from wxledger.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("wxledger.cli._run", side_effect=KeyboardInterrupt):
            self.assertEqual(main(["doctor"]), 130)
        self.assertTrue(json.loads(out.getvalue())["cancelled"])
        with contextlib.redirect_stderr(err), mock.patch("wxledger.cli._run", side_effect=OSError("private-token")):
            self.assertEqual(main(["doctor"]), 2)
        self.assertNotIn("private-token", err.getvalue())
