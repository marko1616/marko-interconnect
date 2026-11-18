"""Opt one existing Windows device into wg0; run from the patched repository root.

IPython: %run scripts/migrate_wg0.py
Or: exec(Path("scripts/migrate_wg0.py").read_text(), {"__name__": "__main__"})
Programmatic: migrate_wg0("private-config/settings.json", "exact-device-id")
The function defaults to dry-run. Stop other settings writers before applying.
Only platform, wireguard.system and wireguard.name may change. No schema,
subscription-rule, credential, service-membership or address migration is done.
"""
import copy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import uuid


class MigrationError(Exception):
    """Stable, non-sensitive reason code; never include original input errors."""


def _reject_constant(_value):
    raise MigrationError("non_finite_json")


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise MigrationError("duplicate_json_key")
        value[key] = item
    return value


def _finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise MigrationError("non_finite_json")
    return result


def _decode(raw):
    try:
        root = json.loads(raw, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant, parse_float=_finite_float)
    except (ValueError, UnicodeError, RecursionError):
        raise MigrationError("invalid_json") from None
    if not isinstance(root, dict) or not isinstance(root.get("devices"), list):
        raise MigrationError("invalid_settings_shape")
    return root


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode, info.st_uid, info.st_nlink)


def _read_source(path):
    # Do not resolve away symlinks before checking them.
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise MigrationError("symlink_not_allowed")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise MigrationError("regular_private_file_required")
    if os.name == "posix":
        parent = path.parent.stat()
        if (info.st_uid != os.getuid() or info.st_mode & 0o077 or
                parent.st_uid != os.getuid() or parent.st_mode & 0o022):
            raise MigrationError("unsafe_owner_or_permissions")
    if info.st_size > 8 * 1024 * 1024:
        raise MigrationError("settings_too_large")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(info):
            raise MigrationError("source_changed")
        raw = stream.read(8 * 1024 * 1024 + 1)
        if _fingerprint(os.fstat(stream.fileno())) != _fingerprint(info):
            raise MigrationError("source_changed")
    if len(raw) != info.st_size:
        raise MigrationError("source_changed")
    return raw, _fingerprint(info)


def _validate(candidate):
    # Work in the patched checkout, not an unrelated installed server package.
    root = Path.cwd()
    expected = root / "server/settings.py"
    if not expected.is_file():
        raise MigrationError("run_from_patched_repository_root")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        from server import settings
        if Path(settings.__file__).resolve() != expected.resolve():
            raise MigrationError("wrong_server_validator")
        # device_settings normalizes addresses in place: never pass our output.
        settings.device_settings(copy.deepcopy(candidate))
    except MigrationError:
        raise
    except Exception:
        raise MigrationError("config_validation_failed") from None


def _selected(root, device_id):
    if not isinstance(device_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", device_id):
        raise MigrationError("exact_device_id_required")
    found = [d for d in root["devices"] if isinstance(d, dict) and d.get("id") == device_id]
    if len(found) != 1:
        raise MigrationError("device_id_missing_or_ambiguous")
    device = found[0]
    if not isinstance(device.get("wireguard"), dict):
        raise MigrationError("existing_wireguard_required")
    if "platform" in device and device["platform"] != "windows":
        raise MigrationError("explicit_non_windows_platform")
    if "name" in device["wireguard"] and device["wireguard"]["name"] != "wg0":
        raise MigrationError("existing_interface_name_conflict")
    return device


def _safe_summary(device):
    ident = device.get("id")
    if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident):
        raise MigrationError("invalid_device_id")
    platform = device.get("platform", "unspecified")
    if platform not in ("windows", "linux", "android", "unspecified"):
        platform = "invalid"
    try:
        address = str(ipaddress.ip_interface(device["wireguard"]["address"]).ip)
    except (ValueError, TypeError, KeyError):
        address = "invalid"
    return {"device_id": ident, "platform": platform, "address": address}


def _assert_unchanged(path, raw, fingerprint):
    current, current_fingerprint = _read_source(path)
    if current != raw or current_fingerprint != fingerprint:
        raise MigrationError("source_changed")


def _replace(path, raw, fingerprint, encoded):
    temporary = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=".wg0-", suffix=".tmp", dir=path.parent)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        _assert_unchanged(path, raw, fingerprint)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = path.with_name(path.name + ".bak-" + stamp + "-" + uuid.uuid4().hex)
        descriptor = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _assert_unchanged(path, raw, fingerprint)
        os.replace(temporary, path)
        temporary = None
        return str(backup)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def migrate_wg0(config_path, device_id, *, dry_run=True, expected_digest=None):
    """Validate and preview one exact Windows device; opt in with dry_run=False.

    Missing platform means the caller is explicitly selecting this as a Windows
    device. An existing non-Windows platform or different name is never changed.
    Returned metadata contains no configuration credentials or remote endpoints.
    expected_digest optionally binds an interactive apply to its preview bytes.
    """
    try:
        path = Path(config_path).expanduser().absolute()
        raw, fingerprint = _read_source(path)
        if expected_digest is not None and hashlib.sha256(raw).hexdigest() != expected_digest:
            raise MigrationError("source_changed")
        candidate = _decode(raw)
        device = _selected(candidate, device_id)
        before = copy.deepcopy(device)
        device["platform"] = "windows"
        device["wireguard"].update(system=True, name="wg0")
        _validate(candidate)
        changed = []
        if before.get("platform") != "windows":
            changed.append("platform")
        for field, value in (("system", True), ("name", "wg0")):
            if before["wireguard"].get(field) != value or type(before["wireguard"].get(field)) is not type(value):
                changed.append("wireguard." + field)
        report = dict(_safe_summary(device), changed_fields=changed, dry_run=dry_run, backup=None)
        if changed and not dry_run:
            encoded = (json.dumps(candidate, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")
            report["backup"] = _replace(path, raw, fingerprint, encoded)
        return report
    except (OSError, ValueError, TypeError, RecursionError):
        raise MigrationError("filesystem_or_encoding_failure") from None


def main():
    """IPython-friendly prompt, with dry-run review before explicit write."""
    try:
        print("Windows wg0 migration. Stop other settings writers before applying.")
        path = Path(input("Settings path [private-config/settings.json]: ").strip()
                    or "private-config/settings.json").expanduser().absolute()
        raw, _ = _read_source(path)
        root = _decode(raw)
        for device in root["devices"]:
            if isinstance(device, dict) and isinstance(device.get("wireguard"), dict):
                print(json.dumps(_safe_summary(device), ensure_ascii=True))
        ident = input("Exact ID of the Windows device (blank cancels): ").strip()
        if not ident:
            print("Cancelled; no files changed.")
            return
        digest = hashlib.sha256(raw).hexdigest()
        preview = migrate_wg0(path, ident, expected_digest=digest)
        print(json.dumps({k: preview[k] for k in ("device_id", "platform", "address", "changed_fields")}))
        if not preview["changed_fields"]:
            print("Already configured; no files changed.")
            return
        if input("Type APPLY to write, or press Enter to keep this dry-run: ").strip() != "APPLY":
            print("Dry-run only; no files changed.")
            return
        report = migrate_wg0(path, ident, dry_run=False, expected_digest=digest)
        print("Applied. Exact-byte backup: " + report["backup"])
    except MigrationError as error:
        print("Migration stopped: " + str(error))
    except (OSError, ValueError, TypeError, RecursionError):
        print("Migration stopped: filesystem_or_encoding_failure")
    except (EOFError, KeyboardInterrupt):
        print("Cancelled; no further writes requested.")


if __name__ == "__main__":
    main()
