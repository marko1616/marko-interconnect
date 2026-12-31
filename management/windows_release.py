"""Assemble a self-contained Windows x64 runtime (never run Windows binaries)."""
import hashlib
import json
import os
import subprocess
import shutil
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from server.contracts import Invalid
from . import assets as _assets
from .assets import ensure_iced_fonts, ensure_patched_winit, verified_asset as _verified_asset
from .client_build import TARGETS, build_capture, build_clients
from .release_paths import check_release_paths, configure_release

CORE = 'sing-box-1.14.12-windows-amd64'
ASSETS = (
    ('https://github.com/SagerNet/sing-box/releases/download/v1.14.12/' + CORE + '.zip',
     '9ac21f14aa2b5e7c9f93109959403fcdbce16932af774e134c34f0ee0da89a47',
     {CORE + '/' + n: n for n in ('sing-box.exe', 'libcronet.dll')} |
     {CORE + '/LICENSE': 'licenses/sing-box.txt'}),
    ('https://www.wintun.net/builds/wintun-0.14.1.zip',
     '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51',
     {'wintun/bin/amd64/wintun.dll': 'wintun.dll', 'wintun/LICENSE.txt': 'licenses/wintun.txt'}),
)
CLIENT = 'marko-interconnect-dispatcher-client.exe'
GUI = 'interconn-client.exe'
ICED_UI = 'interconn-iced-ui.exe'
RELEASE_ZIP = 'interconn-client-windows-x64.zip'


def build_iced_ui(root):
    root = Path(root).resolve()
    fonts_dir = ensure_iced_fonts(root)
    ensure_patched_winit(root)
    manifest = root / 'client/interconn-iced-ui/Cargo.toml'
    target = TARGETS['windows']
    target_dir = root / 'client/target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), INTERCONN_FONTS_DIR=str(fonts_dir))
    version = '1.85.1'
    env.update(RUSTUP_TOOLCHAIN=version)
    env.setdefault('RUSTUP_HOME', str(target_dir / 'rustup'))
    iced_cargo_home = target_dir / 'cargo-home-iced'
    if iced_cargo_home.is_dir():
        env['CARGO_HOME'] = str(iced_cargo_home)
    else:
        env.setdefault('CARGO_HOME', str(iced_cargo_home))
    wrapper_dir = target_dir / 'linkers'
    wrapper = wrapper_dir / target
    ar = wrapper_dir / 'zig-ar'
    env['PATH'] = str(wrapper_dir) + os.pathsep + env.get('PATH', '')
    env['AR_' + target.replace('-', '_')] = str(ar)
    env['CARGO_TARGET_' + target.upper().replace('-', '_') + '_LINKER'] = str(wrapper)
    env['CC_' + target.replace('-', '_')] = str(wrapper)
    configure_release(root, env, target, zig=True)
    env['ZIG_GLOBAL_CACHE_DIR'] = str(target_dir / 'zig-cache')
    args = ['rustup', 'run', version, 'cargo', 'build', '--release', '--manifest-path', str(manifest), '--target', target]
    if (manifest.with_name('Cargo.lock')).is_file():
        args.insert(5, '--locked')
    subprocess.run(args, cwd=root, env=env, check=True)
    binary = target_dir / target / 'release' / ICED_UI
    check_release_paths(binary.read_bytes(), ICED_UI, root, env)
    return binary


urlopen = _assets.urlopen


def verified_asset(cache, url, digest):
    _assets.urlopen = urlopen
    return _verified_asset(cache, url, digest)


def revision_for(root, explicit=None):
    """Only the checkout itself or a git-archive stamp may supply provenance."""
    if (root / ".git").exists():
        revision = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD"], cwd=root,
                                           text=True).strip()
        if subprocess.check_output(["git", "status", "--porcelain"], cwd=root):
            raise Invalid("Uncommitted files. Use a clean checkout to package Windows.")
    else:
        stamp = root / ".source-revision"
        revision = stamp.read_text().strip() if stamp.is_file() else explicit
    if (not revision or len(revision) != 40 or any(c not in "0123456789abcdef" for c in revision)
            or (explicit is not None and explicit != revision)):
        raise Invalid("Missing or inconsistent source revision. Use a clean git checkout or git archive.")
    return revision


def build_windows_release(root, source_revision=None, output_name=RELEASE_ZIP):
    if Path(output_name).name != output_name or not output_name.endswith('.zip'):
        raise Invalid('Windows release output must be a ZIP filename')
    root = Path(root).resolve()
    revision = revision_for(root, source_revision)
    dist = root / 'dist'
    cache = root / 'client/target/runtime-downloads'
    assets = [(verified_asset(cache, url, sha), members) for url, sha, members in ASSETS]
    # Build the data plane before embedding its hashes in the desktop installer.
    build_clients(root, 'windows')
    capture = Path(build_capture(root))
    iced_ui = build_iced_ui(root)
    binaries = root / 'client/target' / TARGETS['windows'] / 'release'
    dest = dist / output_name
    with tempfile.TemporaryDirectory(dir=dist) as tmp:
        stage = Path(tmp) / 'payload'; stage.mkdir()
        (stage / 'bin').mkdir()
        shutil.copy2(binaries / CLIENT, stage / 'bin' / CLIENT)
        shutil.copy2(capture, stage / 'bin/marko-capture.exe')
        shutil.copy2(iced_ui, stage / 'bin' / ICED_UI)
        for archive, members in assets:
            with ZipFile(archive) as src:
                for member, name in members.items():
                    output = stage / (name if name.startswith('licenses/') else 'bin/' + name)
                    output.parent.mkdir(parents=True, exist_ok=True)
                    with src.open(member) as inp, output.open('wb') as dst:
                        shutil.copyfileobj(inp, dst)
        manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in sorted((stage / 'bin').iterdir())}
        manifest_json = json.dumps(manifest, sort_keys=True, separators=(',', ':'))
        prior = os.environ.get('MARKO_PAYLOAD_MANIFEST')
        try:
            os.environ['MARKO_PAYLOAD_MANIFEST'] = manifest_json
            build_clients(root, 'windows')
        finally:
            if prior is None: os.environ.pop('MARKO_PAYLOAD_MANIFEST', None)
            else: os.environ['MARKO_PAYLOAD_MANIFEST'] = prior
        # A GUI-only hash embedding must not silently change the service payload.
        if hashlib.sha256((binaries / CLIENT).read_bytes()).hexdigest() != manifest[CLIENT]:
            raise Invalid('service changed while embedding GUI manifest')
        shutil.copy2(binaries / GUI, stage / GUI)
        for binary in (stage / GUI, stage / 'bin' / CLIENT, stage / 'bin' / ICED_UI,
                       stage / 'bin/marko-capture.exe'):
            check_release_paths(binary.read_bytes(), binary.name, root, os.environ)
        (stage / 'bin/MANIFEST.json').write_text(manifest_json + '\n')
        shutil.copy2(root / 'docs/licenses/Inter-OFL.txt', stage / 'licenses/Inter-OFL.txt')
        shutil.copy2(root / 'docs/licenses/JetBrainsMono-OFL.txt', stage / 'licenses/JetBrainsMono-OFL.txt')
        shutil.copy2(root / 'docs/windows-desktop.md', stage / 'START-HERE.md')
        if revision_for(root, source_revision) != revision:
            raise Invalid("Source revision changed during the build")
        (stage / 'SOURCE.txt').write_text(revision + '\n')
        hashes = {p.relative_to(stage).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in sorted(stage.rglob('*')) if p.is_file()}
        (stage / 'SHA256SUMS').write_text(''.join(f'{h}  {n}\n' for n,h in hashes.items()))
        package = Path(tmp) / dest.name
        with ZipFile(package, 'w', ZIP_DEFLATED) as out:
            for p in sorted(stage.rglob('*')):
                if p.is_file(): out.write(p, p.relative_to(stage).as_posix())
        package.replace(dest)
    return str(dest)
