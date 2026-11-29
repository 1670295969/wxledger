"""Regression tests using only synthetic files in temporary directories."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from wxledger import policy, snapshot
from wxledger.errors import DecryptError, KeyStoreError, PathBoundaryError, PermissionProblem, SnapshotError
from wxledger.keys import (
    MAX_KEY_RECORD_BYTES,
    PROFILE_ID,
    KeyMaterial,
    import_file,
    inspect_keys,
    load_material,
    store_material,
)
from wxledger.store import (
    MAX_CURRENT_BYTES,
    MAX_MANIFEST_BYTES,
    atomic_write,
    current_generation,
    generation_writer,
    list_generations,
    open_generation,
)

from helpers import unlocked_call, unlocked_writer, synthetic_security
from wxledger.security import account_hash, write_encrypted

# 非 SQLite 头、但按 4096 字节页对齐的合成密文占位内容。
SYNTHETIC_CIPHERTEXT = b"synthetic database".ljust(4096, b"\x00")

current_generation = unlocked_call(current_generation)
open_generation = unlocked_call(open_generation)
list_generations = unlocked_call(list_generations)
generation_writer = unlocked_writer
import_file = unlocked_call(import_file)
inspect_keys = unlocked_call(inspect_keys)
load_material = unlocked_call(load_material)
store_material = unlocked_call(store_material)

ACCOUNT = "synthetic"
DATABASE = "message.db"
SALT = bytes(range(16))
MATERIAL = KeyMaterial("passphrase", b"synthetic value", SALT.hex(), PROFILE_ID, ACCOUNT, DATABASE)


@unittest.skipIf(os.name == "nt", "private Windows storage intentionally fails closed")
class SecurityBoundaryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.store = self.root / "state"
        self.security = synthetic_security(self.store)
        self.enterContext(self.security.activate())

    def publish(self):
        with generation_writer(self.store, ACCOUNT) as writer:
            final = writer.publish({"account_id": ACCOUNT})
            return writer.account_dir, writer.generation, final

    def source_database(self):
        source_root = self.root / "source"
        source_root.mkdir()
        source = source_root / DATABASE
        source.write_bytes(SYNTHETIC_CIPHERTEXT)
        return source, source_root

    def test_ancestor_links_and_dotdot_are_checked_before_writes(self):
        outside = self.root / "outside"
        outside.mkdir()
        original = outside / "secret"
        original.write_bytes(b"unchanged")
        original.chmod(0o644)
        alias = self.root / "alias"
        alias.symlink_to(outside, target_is_directory=True)

        for operation in (
            lambda: policy.ensure_private_dir(alias / "new"),
            lambda: policy.ensure_private_file(alias / "secret"),
            lambda: policy.secure_path(alias / "secret", False),
            lambda: atomic_write(alias / "secret", b"replaced"),
            lambda: policy.assert_no_symlink_components(alias / "child" / "leaf", alias / "child"),
            lambda: policy.ensure_private_dir(alias / ".." / "unsafe"),
        ):
            with self.subTest(operation=operation), self.assertRaises(PathBoundaryError):
                operation()

        real = self.root / "real"
        real.mkdir()
        self.assertEqual(policy.ensure_private_dir(real / ".." / "safe"), self.root / "safe")
        with self.assertRaises(PathBoundaryError):
            policy.assert_no_symlink_components(real / ".." / "safe", real)
        self.assertEqual(list(outside.iterdir()), [original])
        self.assertEqual(original.read_bytes(), b"unchanged")
        self.assertEqual(stat.S_IMODE(original.stat().st_mode), 0o644)

    def test_reparse_attribute_rejects_ancestor_above_scope(self):
        ancestor = self.root / "ancestor"
        scoped = ancestor / "scoped"
        scoped.mkdir(parents=True)
        original_lstat = Path.lstat

        def lstat(path):
            info = original_lstat(path)
            if path == ancestor:
                return SimpleNamespace(
                    st_mode=info.st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                )
            return info

        with mock.patch.object(Path, "lstat", lstat):
            with self.assertRaises(PathBoundaryError):
                policy.assert_no_symlink_components(scoped / "new", scoped)
            with self.assertRaises(PathBoundaryError):
                policy.ensure_private_dir(scoped / "new")
        self.assertFalse((scoped / "new").exists())

    def test_leaf_links_and_hardlinks_cannot_change_another_file(self):
        outside = self.root / "outside"
        outside.write_bytes(b"unchanged")
        outside.chmod(0o644)
        state = policy.ensure_private_dir(self.store)
        symlink = state / "symlink"
        symlink.symlink_to(outside)
        hardlink = state / "hardlink"
        os.link(outside, hardlink)
        for path, error in ((symlink, PathBoundaryError), (hardlink, PermissionProblem)):
            with self.subTest(path=path):
                with self.assertRaises(error):
                    policy.secure_path(path, False)
                with self.assertRaises(error):
                    atomic_write(path, b"replacement")
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o644)
        self.assertEqual(outside.read_bytes(), b"unchanged")

    def test_private_modes_and_import_source_permissions(self):
        self.root.chmod(0o755)
        source = self.root / "import"
        source.write_bytes(MATERIAL.secret + b"\n")
        source.chmod(0o400)
        saved = import_file(self.store, ACCOUNT, DATABASE, SALT, "passphrase", source, PROFILE_ID)
        self.assertEqual(load_material(self.store, ACCOUNT, DATABASE, SALT), MATERIAL)
        for path, mode in ((self.root, 0o755), (self.store, 0o700), (saved, 0o600), (source, 0o400)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)

        input_alias = self.root / "input-alias"
        input_alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(PathBoundaryError):
            import_file(self.store, ACCOUNT, DATABASE, SALT, "passphrase", input_alias / "import")
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o400)

    def test_key_ancestor_and_dangling_leaf_rejected_on_read_and_write(self):
        key = store_material(self.store, MATERIAL)
        outside = self.root / "external-keys"
        key.parent.parent.rename(outside)
        (self.store / "keys").symlink_to(outside, target_is_directory=True)
        for operation in (
            lambda: load_material(self.store, ACCOUNT, DATABASE, SALT),
            lambda: inspect_keys(self.store, ACCOUNT),
            lambda: store_material(self.store, MATERIAL),
        ):
            with self.subTest(operation=operation), self.assertRaises(PathBoundaryError):
                operation()
        external_key = outside / account_hash(ACCOUNT) / key.name
        self.assertTrue(external_key.is_file())

        (self.store / "keys").unlink()
        outside.rename(self.store / "keys")
        key.unlink()
        key.symlink_to(self.root / "missing")
        with self.assertRaises(PathBoundaryError):
            load_material(self.store, ACCOUNT, DATABASE, SALT)
        with self.assertRaises(PathBoundaryError):
            store_material(self.store, MATERIAL)
        self.assertTrue(key.is_symlink())

    def test_cache_ancestor_link_rejected_by_all_generation_entry_points(self):
        account, generation, _ = self.publish()
        outside = self.root / "external-generations"
        generations = account / "generations"
        generations.rename(outside)
        generations.symlink_to(outside, target_is_directory=True)

        for operation in (
            lambda: current_generation(self.store, ACCOUNT),
            lambda: open_generation(self.store, ACCOUNT, generation),
            lambda: list_generations(self.store, ACCOUNT),
        ):
            with self.subTest(operation=operation), self.assertRaises(PathBoundaryError):
                operation()
        with self.assertRaises(PathBoundaryError), generation_writer(self.store, ACCOUNT):
            self.fail("writer entered through a linked ancestor")
        self.assertTrue((outside / generation / "manifest.json.enc").is_file())

    def test_cache_leaf_links_rejected_with_dangling_targets(self):
        account, generation, final = self.publish()
        for path in (final / "index.sqlite.enc", final / "index.sqlite.enc-wal", final / "manifest.json.enc"):
            with self.subTest(path=path):
                previous = path.read_bytes() if path.exists() else None
                path.unlink(missing_ok=True)
                path.symlink_to(self.root / "missing")
                with self.assertRaises(PathBoundaryError):
                    current_generation(self.store, ACCOUNT)
                with self.assertRaises(PathBoundaryError):
                    open_generation(self.store, ACCOUNT, generation)
                path.unlink()
                if previous is not None:
                    path.write_bytes(previous)

        pointer = account / "current.json"
        pointer.unlink()
        pointer.symlink_to(self.root / "missing")
        with self.assertRaises(PathBoundaryError):
            current_generation(self.store, ACCOUNT)
        with self.assertRaises(PathBoundaryError), generation_writer(self.store, ACCOUNT) as writer:
            writer.publish({"account_id": ACCOUNT})
        self.assertTrue(pointer.is_symlink())
        self.assertEqual(list_generations(self.store, ACCOUNT), [generation])

    def test_writer_refuses_linked_index_before_publication(self):
        with generation_writer(self.store, ACCOUNT) as writer:
            (writer.building / "index.sqlite.enc").symlink_to(self.root / "missing")
            with self.assertRaises(PathBoundaryError):
                writer.publish({"account_id": ACCOUNT})
        self.assertEqual(list_generations(self.store, ACCOUNT), [])

    def test_stale_cleanup_skips_non_build_names_and_linked_trees(self):
        # 属性并非所有运行时都会设置（嵌入式解释器可能没有），缺省按“支持”处理。
        if not getattr(shutil.rmtree, "avoids_symlink_attacks", True):
            self.skipTest("safe automatic cleanup unavailable")
        account, _, _ = self.publish()
        generations = account / "generations"
        removable = generations / ".building-20010101T000000Z-000000000001"
        wrong_name = generations / ".building-not-a-generation"
        linked = generations / ".building-20010101T000000Z-000000000002"
        nested = generations / ".building-20010101T000000Z-000000000003"
        outside = self.root / "outside"
        for directory in (removable, wrong_name, nested, outside):
            directory.mkdir()
            (directory / "keep").touch()
        linked.symlink_to(outside, target_is_directory=True)
        (nested / "escape").symlink_to(outside, target_is_directory=True)

        with generation_writer(self.store, ACCOUNT):
            self.assertFalse(removable.exists())
            self.assertTrue(linked.is_symlink())
            for directory in (wrong_name, nested, outside):
                self.assertTrue((directory / "keep").is_file())

    def test_metadata_read_limits_for_pointer_manifest_and_keys(self):
        account, _, final = self.publish()
        key = store_material(self.store, MATERIAL)
        cases = (
            (account / "current.json", MAX_CURRENT_BYTES, SnapshotError, lambda: current_generation(self.store, ACCOUNT)),
            (final / "manifest.json.enc", MAX_MANIFEST_BYTES, DecryptError, lambda: open_generation(self.store, ACCOUNT, final.name)),
            (key, MAX_KEY_RECORD_BYTES, DecryptError, lambda: load_material(self.store, ACCOUNT, DATABASE, SALT)),
        )
        for path, limit, error, operation in cases:
            with self.subTest(path=path):
                original = path.read_bytes()
                if path.suffix == ".enc":
                    write_encrypted(path, b" " * (limit + 1))
                else:
                    path.write_bytes(original.ljust(limit + 1, b" "))
                with mock.patch("json.loads", side_effect=AssertionError("oversize JSON was parsed")):
                    with self.assertRaisesRegex(error, "过大|预算"):
                        operation()
                path.write_bytes(original)

    def test_rollback_journal_refused_without_recovery_or_staging(self):
        source, source_root = self.source_database()
        stage = self.root / "stage"
        journal = source.with_name(source.name + "-journal")
        for content in (b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7" + bytes(504), b""):
            with self.subTest(size=len(content)):
                journal.write_bytes(content)
                before = journal.stat()
                with self.assertRaisesRegex(SnapshotError, "rollback journal"):
                    snapshot.stage_database(source, source_root, stage, "offline")
                self.assertEqual(journal.stat().st_mtime_ns, before.st_mtime_ns)
                self.assertEqual(journal.read_bytes(), content)
                self.assertEqual(source.read_bytes(), SYNTHETIC_CIPHERTEXT)
                self.assertFalse(stage.exists())
        journal.unlink()
        journal.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(SnapshotError, "rollback journal"):
            snapshot.stage_database(source, source_root, stage, "offline")
        self.assertTrue(journal.is_symlink())

    def test_sidecar_changes_during_copy_are_rejected(self):
        source, source_root = self.source_database()
        stage = self.root / "stage"
        original_copy = snapshot._read_source
        for suffix in ("-wal", "-journal"):
            with self.subTest(suffix=suffix):
                sidecar = source.with_name(source.name + suffix)

                def copy_then_create(*args, **kwargs):
                    result = original_copy(*args, **kwargs)
                    sidecar.touch()
                    return result

                with mock.patch.object(snapshot, "_read_source", side_effect=copy_then_create):
                    with self.assertRaises(SnapshotError):
                        snapshot.stage_database(source, source_root, stage, "staged")
                self.assertTrue(sidecar.is_file())
                self.assertFalse((stage / DATABASE).exists())
                sidecar.unlink()

        wal = source.with_name(source.name + "-wal")
        wal.touch()

        def copy_then_remove(*args, **kwargs):
            result = original_copy(*args, **kwargs)
            wal.unlink(missing_ok=True)
            return result

        with mock.patch.object(snapshot, "_read_source", side_effect=copy_then_remove):
            with self.assertRaises(SnapshotError):
                snapshot.stage_database(source, source_root, stage, "offline")
        self.assertFalse((stage / DATABASE).exists())

    def test_unaligned_source_is_never_copied_into_private_storage(self):
        source, source_root = self.source_database()
        payload = b"synthetic plaintext that is not paginated"
        source.write_bytes(payload)
        stage = self.root / "stage"
        with self.assertRaisesRegex(SnapshotError, "禁止暂存副本"):
            snapshot.stage_database(source, source_root, stage, "offline")
        self.assertEqual(list(stage.iterdir()) if stage.exists() else [], [])
        self.assertEqual(source.read_bytes(), payload)

    def test_snapshot_keeps_source_mode_and_creates_private_copies(self):
        source, source_root = self.source_database()
        source_root.chmod(0o755)
        source.chmod(0o644)
        with self.assertRaises(PathBoundaryError):
            snapshot.stage_database(source, source_root, source_root / "stage", "offline")
        staged = snapshot.stage_database(source, source_root, self.root / "stage", "offline")
        self.assertEqual(staged.staged_path.read_bytes(), source.read_bytes())
        self.assertEqual(stat.S_IMODE(staged.staged_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(source_root.stat().st_mode), 0o755)


class PlatformPolicyTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "tests the macOS alias policy with synthetic stat results")
    def test_macos_var_alias_only_uses_the_fixed_trusted_anchor(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        link = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        paths = {
            Path("/"): directory,
            Path("/var"): link,
            Path("/private"): directory,
            Path("/private/var"): directory,
        }

        def synthetic_lstat(path):
            if path not in paths:
                raise FileNotFoundError(path)
            return paths[path]

        with mock.patch.object(policy.sys, "platform", "darwin"), mock.patch.object(
            Path, "lstat", synthetic_lstat
        ), mock.patch.object(os, "readlink", return_value="private/var") as readlink:
            self.assertEqual(policy.checked_path(Path("/var/new")), Path("/private/var/new"))
            readlink.return_value = "/elsewhere"
            with self.assertRaises(PathBoundaryError):
                policy.checked_path(Path("/var/new"))
            readlink.return_value = "private/var"
            paths[Path("/private")] = SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0)
            with self.assertRaises(PathBoundaryError):
                policy.checked_path(Path("/var/new"))

    def test_private_state_and_key_import_refuse_unverified_windows_dacls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = root / "state"
            source = root / "source"
            with mock.patch.object(os, "name", "nt"):
                with self.assertRaisesRegex(PermissionProblem, "DACL"):
                    policy.ensure_private_dir(store)
                with self.assertRaisesRegex(PermissionProblem, "DACL"):
                    policy.secure_path(source, False)
                with self.assertRaisesRegex(PermissionProblem, "DACL"):
                    import_file(store, ACCOUNT, DATABASE, SALT, "passphrase", source)
            self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
