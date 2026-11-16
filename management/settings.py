"""Project settings responsibilities."""
import copy
import json
import os
from server.contracts import Invalid
from server.storage import atomic_write, encode
from server.settings import load_settings, device_settings
from .paths import ROOT


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise Invalid("directory_ownership")
    path.chmod(0o700)


def initialize(root=ROOT):
    path = root / "private-config"
    private_dir(path)
    target = path / "settings.json"
    template = (root / "server/templates/private-config/settings.json").read_bytes()
    # Never overwrite a user-populated file: keep the original private settings.
    with target.open("xb") as f:
        os.chmod(target, 0o600)
        f.write(template)
    return target


def render(root=ROOT):
    s = copy.deepcopy(load_settings(root / "private-config/settings.json"))
    builtin = json.loads((root / "server/data/direct.json").read_bytes())
    direct_rules = ([item['rules'] for item in s['services'].values() if item['type'] == 'direct']
                    if 'services' in s else [s['shared']['direct']])
    for rules in direct_rules:
        for field in builtin:
            rules[field] = sorted(set(builtin[field] + rules[field]))
    device_settings(s)
    for name in ("runtime", "state"):
        private_dir(root / name)
    # Atomic replace: the read-only bind mount always sees a complete file.
    atomic_write(root / "runtime/settings.json", encode(s))
    # Compose runs the service as the same owner as the host 0600 settings.
    atomic_write(root / ".env", f"LOCAL_UID={os.getuid()}\nLOCAL_GID={os.getgid()}\n".encode())
    return root / "runtime/settings.json"
