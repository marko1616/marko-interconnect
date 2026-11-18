"""Private-settings migration contracts, without live network or credentials."""
import base64
import copy
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from scripts import migrate_wg0 as migration
from server import settings as server_settings
from server.tests.test_composition import composed
from server.tests.test_service import add_second_device, root_settings, settings


ROOT = Path(__file__).resolve().parents[2]


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.path = self.directory / "settings.json"
        self.root = composed(["normal", "resolver", "overlay"])
        device = self.root["devices"][0]
        device.update(platform="windows", wireguard=settings()["wireguard"])
        device["wireguard"]["address"] = "10.77.0.2"
        self.root["shared"]["rename_rules"] = [{"pattern": "shared", "replacement": "manual"}]
        self.root["shared"]["subscriptions"][0]["rename_rules"] = [
            {"pattern": "named", "replacement": "source-specific"}]
        other = copy.deepcopy(device)
        other.update(id="android", api_key="android_" + "y" * 40, platform="android")
        other["wireguard"].update(address="10.77.0.3", private_key=base64.b64encode(bytes(range(32, 64))).decode())
        self.root["devices"].append(other)
        self.save()

    def save(self):
        # Deliberately preserve unusual whitespace in the exact-byte backup.
        self.original = (json.dumps(self.root, indent=3) + "\n\n").encode()
        self.path.write_bytes(self.original)
        self.path.chmod(0o600)

    def backups(self):
        return list(self.directory.glob("settings.json.bak-*"))

    def assert_unchanged(self):
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(self.backups(), [])
        self.assertEqual(list(self.directory.glob(".wg0-*.tmp")), [])

    def test_default_is_dry_run_and_output_has_no_private_values(self):
        report = migration.migrate_wg0(self.path, "phone")
        self.assertEqual(report["changed_fields"], ["wireguard.system", "wireguard.name"])
        self.assertTrue(report["dry_run"])
        self.assert_unchanged()
        visible = json.dumps(report)
        for secret in (self.root["devices"][0]["api_key"],
                       self.root["devices"][0]["wireguard"]["private_key"],
                       self.root["devices"][0]["wireguard"]["endpoint"],
                       self.root["shared"]["subscriptions"][0]["url"]):
            self.assertNotIn(secret, visible)

    def test_apply_changes_only_three_fields_and_preserves_exact_backup(self):
        del self.root["devices"][0]["platform"]
        self.save()
        report = migration.migrate_wg0(self.path, "phone", dry_run=False)
        expected = copy.deepcopy(self.root)
        expected["devices"][0]["platform"] = "windows"
        expected["devices"][0]["wireguard"].update(system=True, name="wg0")
        self.assertEqual(json.loads(self.path.read_bytes()), expected)
        self.assertEqual(report["changed_fields"], ["platform", "wireguard.system", "wireguard.name"])
        self.assertEqual(Path(report["backup"]).read_bytes(), self.original)
        self.assertEqual(len(self.backups()), 1)
        self.assertEqual(list(self.directory.glob(".wg0-*.tmp")), [])
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(Path(report["backup"]).stat().st_mode & 0o777, 0o600)
        # Even an untouched device's bare address is not normalized on disk.
        self.assertEqual(expected["devices"][1]["wireguard"]["address"], "10.77.0.3")

    def test_legacy_schema_works_without_service_or_subscription_migration(self):
        self.root = add_second_device(root_settings())
        self.save()
        migration.migrate_wg0(self.path, "phone", dry_run=False)
        migrated = json.loads(self.path.read_bytes())
        expected = copy.deepcopy(self.root)
        expected["devices"][0]["platform"] = "windows"
        expected["devices"][0]["wireguard"].update(system=True, name="wg0")
        self.assertEqual(migrated, expected)
        self.assertNotIn("services", migrated)

    def test_second_apply_is_noop_without_reformatting_or_another_backup(self):
        migration.migrate_wg0(self.path, "phone", dry_run=False)
        first = self.path.read_bytes()
        info = self.path.stat()
        report = migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assertEqual(report["changed_fields"], [])
        self.assertIsNone(report["backup"])
        self.assertEqual(self.path.read_bytes(), first)
        self.assertEqual(self.path.stat().st_mtime_ns, info.st_mtime_ns)
        self.assertEqual(len(self.backups()), 1)

    def test_selects_exact_id_and_does_not_guess_missing_wireguard(self):
        for ident in ("pho", "Phone", "", "phone*", "missing"):
            with self.subTest(ident=ident), self.assertRaises(migration.MigrationError):
                migration.migrate_wg0(self.path, ident, dry_run=False)
        self.assert_unchanged()
        self.root["devices"][0].pop("wireguard")
        self.save()
        with self.assertRaisesRegex(migration.MigrationError, "existing_wireguard_required"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assert_unchanged()

    def test_explicit_non_windows_is_rejected_and_existing_name_is_not_renamed(self):
        for platform in ("android", "linux", None, "Windows"):
            self.root["devices"][0]["platform"] = platform
            self.save()
            with self.subTest(platform=platform), self.assertRaisesRegex(
                    migration.MigrationError, "explicit_non_windows_platform"):
                migration.migrate_wg0(self.path, "phone", dry_run=False)
            self.assert_unchanged()
        self.root["devices"][0]["platform"] = "windows"
        self.root["devices"][0]["wireguard"].update(system=True, name="wg-private")
        self.save()
        with self.assertRaisesRegex(migration.MigrationError, "existing_interface_name_conflict"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assert_unchanged()

    def test_whole_document_validation_fails_without_writes_or_error_leaks(self):
        self.root["devices"][1]["api_key"] = "invalid-private-secret"
        self.save()
        with self.assertRaisesRegex(migration.MigrationError, "^config_validation_failed$"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assert_unchanged()
        with patch.object(server_settings, "device_settings", side_effect=ValueError("private-secret")):
            with self.assertRaisesRegex(migration.MigrationError, "^config_validation_failed$"):
                migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assert_unchanged()

    def test_composed_wireguard_service_membership_is_not_invented(self):
        self.root["devices"][0]["services"].remove("overlay")
        self.save()
        with self.assertRaisesRegex(migration.MigrationError, "config_validation_failed"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assert_unchanged()

    def test_duplicate_keys_and_non_finite_numbers_are_rejected(self):
        for raw, code in ((b'{"devices":[],"devices":[]}', "duplicate_json_key"),
                          (b'{"devices":[],"shared":{"secret":NaN}}', "non_finite_json"),
                          (b'{"devices":[],"shared":{"secret":Infinity}}', "non_finite_json"),
                          (b'{"devices":[],"shared":{"secret":1e999}}', "non_finite_json"),
                          (b'{"devices":[],"shared":{"x":1,"x":2}}', "duplicate_json_key")):
            self.path.write_bytes(raw)
            with self.subTest(code=code), self.assertRaisesRegex(migration.MigrationError, code):
                migration.migrate_wg0(self.path, "phone", dry_run=False)
            self.assertEqual(self.path.read_bytes(), raw)
            self.assertEqual(self.backups(), [])

    @unittest.skipUnless(os.name == "posix", "POSIX ownership and permissions")
    def test_unsafe_modes_owner_and_symlinks_are_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaisesRegex(migration.MigrationError, "unsafe_owner_or_permissions"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.path.chmod(0o600)
        with patch.object(migration.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaisesRegex(migration.MigrationError, "unsafe_owner_or_permissions"):
                migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.directory.chmod(0o777)
        with self.assertRaisesRegex(migration.MigrationError, "unsafe_owner_or_permissions"):
            migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.directory.chmod(0o700)
        link = self.directory / "linked.json"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(migration.MigrationError, "symlink_not_allowed"):
            migration.migrate_wg0(link, "phone", dry_run=False)
        self.assert_unchanged()

    def test_concurrent_edit_before_and_after_backup_is_preserved(self):
        original_check = migration._assert_unchanged
        concurrent = self.original + b"\n"
        for change_at in (1, 2):
            self.save()
            calls = 0
            def change_then_check(*args):
                nonlocal calls
                calls += 1
                if calls == change_at:
                    self.path.write_bytes(concurrent)
                return original_check(*args)
            with patch.object(migration, "_assert_unchanged", side_effect=change_then_check):
                with self.subTest(change_at=change_at), self.assertRaisesRegex(
                        migration.MigrationError, "source_changed"):
                    migration.migrate_wg0(self.path, "phone", dry_run=False)
            self.assertEqual(self.path.read_bytes(), concurrent)
            self.assertEqual(list(self.directory.glob(".wg0-*.tmp")), [])
        self.assertEqual(len(self.backups()), 1)
        self.assertEqual(self.backups()[0].read_bytes(), self.original)

    def test_atomic_replace_failure_keeps_source_and_backup_without_secret_error(self):
        with patch.object(migration.os, "replace", side_effect=OSError("private-secret")):
            with self.assertRaisesRegex(migration.MigrationError, "^filesystem_or_encoding_failure$"):
                migration.migrate_wg0(self.path, "phone", dry_run=False)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(len(self.backups()), 1)
        self.assertEqual(self.backups()[0].read_bytes(), self.original)
        self.assertEqual(list(self.directory.glob(".wg0-*.tmp")), [])

    def test_ipython_run_and_pasted_exec_preview_and_apply(self):
        script = ROOT / "scripts/migrate_wg0.py"
        for pasted in (False, True):
            self.save()
            output = io.StringIO()
            with patch("builtins.input", side_effect=[str(self.path), "phone", "APPLY"]), redirect_stdout(output):
                if pasted:
                    exec(compile(script.read_text(), "<ipython-input>", "exec"), {"__name__": "__main__"})
                else:
                    runpy.run_path(str(script), run_name="__main__")
            self.assertIn("Applied.", output.getvalue())
            self.assertTrue(json.loads(self.path.read_bytes())["devices"][0]["wireguard"]["system"])
            self.assertNotIn(self.root["devices"][0]["wireguard"]["private_key"], output.getvalue())
            self.assertNotIn(self.root["shared"]["subscriptions"][0]["url"], output.getvalue())

    def test_interactive_enter_is_dry_run_and_edit_during_prompt_blocks_apply(self):
        with patch("builtins.input", side_effect=[str(self.path), "phone", ""]), redirect_stdout(io.StringIO()):
            migration.main()
        self.assert_unchanged()
        responses = iter([str(self.path), "phone", "APPLY"])
        concurrent = self.original + b"\n"
        def answer(_prompt):
            value = next(responses)
            if value == "APPLY":
                self.path.write_bytes(concurrent)
            return value
        output = io.StringIO()
        with patch("builtins.input", side_effect=answer), redirect_stdout(output):
            migration.main()
        self.assertIn("source_changed", output.getvalue())
        self.assertEqual(self.path.read_bytes(), concurrent)
        self.assertEqual(self.backups(), [])


if __name__ == "__main__":
    unittest.main()
