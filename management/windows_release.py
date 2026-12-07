"""Assemble a self-contained Windows x64 runtime (never run Windows binaries)."""
import hashlib
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZIP_DEFLATED, ZipFile

from server.contracts import Invalid
from .client_build import TARGETS, build_capture, build_clients

CORE = 'sing-box-1.14.2-windows-amd64'
ASSETS = (
    ('https://github.com/SagerNet/sing-box/releases/download/v1.14.2/' + CORE + '.zip',
     'c2d8bfff918755808781dfdeeb8581b6c91eb3a243d9a7b55483cfc0c0684d32',
     {CORE + '/' + n: n for n in ('sing-box.exe', 'libcronet.dll')} |
     {CORE + '/LICENSE': 'licenses/sing-box.txt'}),
    ('https://www.wintun.net/builds/wintun-0.14.1.zip',
     '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
     {'wintun/bin/amd64/wintun.dll': 'wintun.dll', 'wintun/LICENSE.txt': 'licenses/wintun.txt'}),
)
CLIENT = 'marko-interconnect-dispatcher-client.exe'
GUI = 'marko-selector-gui.exe'


def verified_asset(cache, url, digest):
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / url.rsplit('/', 1)[1]

    def matches(candidate):
        with candidate.open('rb') as src:
            return hashlib.file_digest(src, 'sha256').hexdigest() == digest

    if path.is_file() and matches(path):
        return path
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        candidate = Path(tmp) / 'download'
        try:
            with urlopen(url, timeout=120) as src, candidate.open('wb') as dst:
                shutil.copyfileobj(src, dst)
        except OSError as exc:
            raise Invalid(f'Download failed: {url} ({exc.reason if hasattr(exc, "reason") else exc}); check HTTPS_PROXY and retry') from exc
        if not matches(candidate):
            raise Invalid('SHA-256 mismatch for ' + path.name + '; no release published')
        candidate.replace(path)
    return path


def build_windows_release(root):
    root = Path(root).resolve()
    dist = root / 'dist'
    cache = root / 'client/target/runtime-downloads'
    assets = [(verified_asset(cache, url, sha), members) for url, sha, members in ASSETS]
    build_clients(root, 'windows')
    capture = Path(build_capture(root))
    binaries = root / 'client/target' / TARGETS['windows'] / 'release'
    dest = dist / 'marko-windows-x64.zip'
    with tempfile.TemporaryDirectory(dir=dist) as tmp:
        package = Path(tmp) / dest.name
        with ZipFile(package, 'w', ZIP_DEFLATED) as out:
            for name in (CLIENT, GUI):
                out.write(binaries / name, name)
            out.write(capture, 'marko-capture.exe')
            for archive, members in assets:
                with ZipFile(archive) as src:
                    for member, name in members.items():
                        with src.open(member) as inp, out.open(name, 'w') as dst:
                            shutil.copyfileobj(inp, dst)
            out.write(root / 'docs/windows-egress-runbook.md', 'START-HERE.md')
            out.writestr('Setup.cmd', '@echo off\r\n"%~dp0' + CLIENT + '" v1-setup\r\npause\r\n')
        package.replace(dest)
    return str(dest)
