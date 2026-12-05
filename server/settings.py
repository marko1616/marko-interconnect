"""Private-file boundary. Legacy documents normalize once into the same v2 model."""

from pathlib import Path
import json
import os
import stat
import math
from .constants import LIMIT
from .configuration import normalize
from .model import digest
from .validation import require

# These names remain input-validation APIs for old migration tools, not runtime compilers.
from .legacy import device_settings, features, validate, EMPTY_RULES

__all__ = [
    "device_settings",
    "features",
    "validate",
    "EMPTY_RULES",
    "load_model",
    "load_settings",
    "read_private",
    "decode",
]


def read_private(path, limit=LIMIT):
    path = Path(path)
    require(not any(p.is_symlink() for p in (path, *path.parents)), "settings_symlink")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        require(
            stat.S_ISREG(before.st_mode)
            and before.st_uid == os.getuid()
            and before.st_mode & 0o077 == 0,
            "settings_owner_permissions",
        )
        require(before.st_size <= limit, "settings_size")
        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())
        require(
            (before.st_ino, before.st_mtime_ns, before.st_ctime_ns, before.st_size)
            == (after.st_ino, after.st_mtime_ns, after.st_ctime_ns, len(raw)),
            "settings_changed",
        )
    return raw


def decode(raw):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate_json_key")
            result[k] = v
        return result

    def invalid(_):
        require(False, "non_finite_json")

    def finite(value):
        result = float(value)
        require(math.isfinite(result), "non_finite_json")
        return result

    result = json.loads(
        raw, object_pairs_hook=unique, parse_constant=invalid, parse_float=finite
    )
    require(isinstance(result, dict), "settings_object")
    return result


def load_model(path):
    path = Path(path)
    raw = read_private(path)
    root = decode(raw)
    secrets = {}
    secret_raw = b""
    if root.get("schema_version") == 2:
        name = root.get("secrets_file")
        require(
            isinstance(name, str)
            and name
            and not Path(name).is_absolute()
            and ".." not in Path(name).parts,
            "secrets_path",
        )
        secret_path = path.parent / name
        secret_raw = read_private(secret_path)
        secrets = decode(secret_raw)
    model = normalize(
        root, secrets, digest({"config": raw.hex(), "secrets": secret_raw.hex()})
    )
    require(read_private(path) == raw, "settings_changed")
    if root.get("schema_version") == 2:
        require(read_private(secret_path) == secret_raw, "secrets_changed")
    return model


def load_settings(path):
    # Kept for management and old input migration API. It never downgrades v2 to v1.
    root = decode(read_private(path))
    if root.get("schema_version") == 2:
        load_model(path)
    else:
        device_settings(root)
    return root
