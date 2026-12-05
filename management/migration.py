"""Preview-bound, recoverable v1 migration. Does not render, restart or deploy."""

from pathlib import Path
import hashlib
import os
import uuid
from server.configuration import normalize
from server.migration import migrate_document
from server.settings import read_private, decode, load_model
from server.storage import atomic_write, encode
from server.validation import require


def exclusive_private(path, data):
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def migrate_v2(path, *, apply=False, expected_digest=None):
    """All cooperating writers must be stopped by the operator before apply.

    Byte CAS checks detect stale previews. Ordinary filesystems lack conditional
    rename against external writers; do not claim this prevents their last-moment
    races. Settings replace is the commit point; preceding files are recovery data.
    """
    path = Path(path).absolute()
    raw = read_private(path)
    root = decode(raw)
    digest = hashlib.sha256(raw).hexdigest()
    require(
        expected_digest is None or expected_digest == digest, "migration_source_changed"
    )
    if root.get("schema_version") == 2:
        model = load_model(path)
        return {
            "changed": False,
            "devices": len(model.document()["devices"]),
            "digest": digest,
        }
    config, secrets = migrate_document(root)
    normalize(config, secrets)
    report = {
        "changed": True,
        "devices": len(config["devices"]),
        "policies": len(config["routing"]["policies"]),
        "rules": len(config["routing"]["rules"]),
        "networks": len(config["networks"]),
        "digest": digest,
    }
    if not apply:
        return report
    require(expected_digest is not None, "migration_preview_required")
    require(
        path.parent.stat().st_uid == os.getuid()
        and not path.parent.stat().st_mode & 0o022,
        "migration_parent_permissions",
    )
    stamp = uuid.uuid4().hex
    backup = path.with_name(path.name + ".v1-backup-" + stamp)
    secret = path.with_name("secrets-v2-" + stamp + ".json")
    config["secrets_file"] = secret.name
    require(read_private(path) == raw, "migration_source_changed")
    exclusive_private(backup, raw)
    exclusive_private(secret, encode(secrets))
    require(read_private(path) == raw, "migration_source_changed")
    atomic_write(path, encode(config))
    # Failure here is deliberately not rolled back over a potentially newer write.
    load_model(path)
    return dict(report, backup=str(backup), secrets_file=str(secret), committed=True)
