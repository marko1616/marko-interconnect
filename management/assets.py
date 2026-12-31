"""Checksum-verified build asset downloads (fonts, GeoIP, runtime zips)."""
import hashlib
import os
import re
import shutil
import tarfile
import tempfile
from contextlib import nullcontext
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile, is_zipfile

from server.contracts import Invalid

FONT_ASSETS = (
    (
        'https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip',
        '9883fdd4a49d4fb66bd8177ba6625ef9a64aa45899767dde3d36aa425756b11e',
        {
            'extras/ttf/Inter-Regular.ttf': 'Inter-Regular.ttf',
            'extras/ttf/Inter-Medium.ttf': 'Inter-Medium.ttf',
            'extras/ttf/Inter-SemiBold.ttf': 'Inter-SemiBold.ttf',
            'extras/ttf/Inter-Bold.ttf': 'Inter-Bold.ttf',
        },
    ),
    (
        'https://github.com/JetBrains/JetBrainsMono/releases/download/v2.304/JetBrainsMono-2.304.zip',
        '6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf',
        {
            'fonts/ttf/JetBrainsMono-Regular.ttf': 'JetBrainsMono-Regular.ttf',
        },
    ),
    # Static Saira faces: variable-font axis defaults are renderer-dependent.
    (
        'https://fonts.gstatic.com/s/saira/v23/memWYa2wxmKQyPMrZX79wwYZQMhsyuShhKMjjbU9uXuA71rCosg.ttf',
        '933a6bcc6b58e4d9840f37216ab10fd6cb13e61e4db88fa88680b5e0158cd815',
        {'Saira-Regular.ttf': 'Saira-Regular.ttf'},
    ),
    (
        'https://fonts.gstatic.com/s/saira/v23/memWYa2wxmKQyPMrZX79wwYZQMhsyuShhKMjjbU9uXuA72jCosg.ttf',
        '3d953694fa347c62d10f357aa11268809b9bd453334d99a7ed4ea7bacf4f5e7f',
        {'Saira-Medium.ttf': 'Saira-Medium.ttf'},
    ),
    (
        'https://fonts.gstatic.com/s/saira/v23/memWYa2wxmKQyPMrZX79wwYZQMhsyuShhKMjjbU9uXuA74TFosg.ttf',
        'f140663807c442d03c4c04ebe695c01d16425ee09fbf132031adeb558330c9fd',
        {'Saira-SemiBold.ttf': 'Saira-SemiBold.ttf'},
    ),
    (
        'https://fonts.gstatic.com/s/saira/v23/memWYa2wxmKQyPMrZX79wwYZQMhsyuShhKMjjbU9uXuA773Fosg.ttf',
        '358575c9245022c6ea14323afa79a1d2efa30bcd783c84caae32dba8fb88d230',
        {'Saira-Bold.ttf': 'Saira-Bold.ttf'},
    ),
    (
        'https://fonts.gstatic.com/s/saira/v23/memWYa2wxmKQyPMrZX79wwYZQMhs4-ShhKMjjbU9uXuA773Fosg.ttf',
        '551e3954e12e5fad53ece78e7e5c7562f6a6335a929afa665cd72844cf1d49a1',
        {'Saira-SemiExpandedBold.ttf': 'Saira-SemiExpandedBold.ttf'},
    ),
    # Original, unmodified Simplified Chinese faces. Licence: docs/windows-desktop.md.
    (
        'https://developer.huawei.com/images/download/general/HarmonyOS-Sans.zip',
        'fb02c86e358cd9aad8d4dfa957ee502381e7ee2e94499a9133add4324b6ce69a',
        {
            f'HarmonyOS Sans/HarmonyOS_Sans_SC/HarmonyOS_Sans_SC_{weight}.ttf':
                f'HarmonyOS_Sans_SC_{weight}.ttf'
            for weight in ('Regular', 'Medium', 'Bold', 'Black')
        },
    ),
)

GEOIP_DB_URL = 'https://github.com/SagerNet/sing-geoip/releases/download/20261112/geoip.db'
GEOIP_DB_SHA256 = '0da32148f688ba65c0c6b2e2e0b1e6261802534819545d6fd2e3c8e71322825e'
GEOIP_DB_FILENAME = 'geoip-20261112.db'

WINIT_VERSION = '0.30.13'
WINIT_CRATE_URL = f'https://static.crates.io/crates/winit/winit-{WINIT_VERSION}.crate'
WINIT_CRATE_SHA256 = 'a6755fa58a9f8350bd1e472d4c3fcc25f824ec358933bba33306d0b63df5978d'
WINIT_PATCH_REL = f'client/interconn-iced-ui/patches/winit-{WINIT_VERSION}-dpi.patch'


def verified_asset(cache, url, digest, filename=None):
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / (filename or url.rsplit('/', 1)[1])

    def matches(candidate):
        with candidate.open('rb') as src:
            return hashlib.file_digest(src, 'sha256').hexdigest() == digest

    if path.is_file() and matches(path):
        return path
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        candidate = Path(tmp) / 'download'
        try:
            with urlopen(url, timeout=180) as src, candidate.open('wb') as dst:
                shutil.copyfileobj(src, dst)
        except OSError as exc:
            raise Invalid(
                f'Download failed: {url} ({exc.reason if hasattr(exc, "reason") else exc}); check HTTPS_PROXY and retry'
            ) from exc
        if not matches(candidate):
            raise Invalid('SHA-256 mismatch for ' + path.name + '; no asset published')
        candidate.replace(path)
    return path


def _font_stamp(fonts_dir, members):
    """Detect missing, stale or damaged extractions without touching unrelated archives."""
    stamp = hashlib.sha256()
    for member, name in members.items():
        path = fonts_dir / name
        if not path.is_file() or path.is_symlink():
            return None
        stamp.update(f'{member}\0{name}\0'.encode())
        with path.open('rb') as stream:
            stamp.update(hashlib.file_digest(stream, 'sha256').digest())
    return stamp.digest()


def ensure_iced_fonts(root):
    """Download and verify Saira, Inter, JetBrains Mono and HarmonyOS Sans SC."""
    root = Path(root).resolve()
    fonts_dir = root / 'client/target/fonts'
    fonts_dir.mkdir(parents=True, exist_ok=True)
    cache = root / 'client/target/runtime-downloads'
    for url, digest, members in FONT_ASSETS:
        stamp = fonts_dir / f'.extracted-{digest}'
        if not stamp.is_symlink() and stamp.is_file() and stamp.read_bytes() == _font_stamp(fonts_dir, members):
            continue
        archive = verified_asset(cache, url, digest)
        # Only a pinned, single-face TTF or OTF can be supplied outside a ZIP.
        with (ZipFile(archive) if is_zipfile(archive) else nullcontext()) as src:
            if src is None and (len(members) != 1 or archive.suffix not in ('.ttf', '.otf')):
                raise Invalid(f'Expected a font archive or a single TTF/OTF: {archive.name}')
            for member, out_name in members.items():
                dest = fonts_dir / out_name
                with tempfile.NamedTemporaryFile(dir=fonts_dir, delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    source = src.open(member) if src is not None else archive.open('rb')
                    with source as inp, tmp_path.open('wb') as dst:
                        shutil.copyfileobj(inp, dst)
                    tmp_path.replace(dest)
                finally:
                    tmp_path.unlink(missing_ok=True)
        extracted = _font_stamp(fonts_dir, members)
        if extracted is None:
            raise Invalid(f'Incomplete font extraction: {archive.name}')
        with tempfile.TemporaryDirectory(dir=fonts_dir) as tmp:
            candidate = Path(tmp) / 'stamp'
            candidate.write_bytes(extracted)
            candidate.replace(stamp)
    return fonts_dir


def find_sing_box(sing_box=None):
    for candidate in (
        sing_box,
        os.environ.get('SING_BOX'),
        shutil.which('sing-box'),
        '/usr/local/bin/sing-box',
    ):
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def ensure_geoip_foreign(root, sing_box=None, force=False):
    """Download pinned sing-geoip geoip.db and compile server/data/geoip-foreign.srs."""
    from server.geoip_build import compile_geoip_foreign

    root = Path(root).resolve()
    target = root / 'server/data/geoip-foreign.srs'
    if not force and target.is_file() and target.stat().st_size > 0:
        return target
    core = find_sing_box(sing_box)
    if not core:
        raise Invalid(
            'sing-box binary not found locally (set SING_BOX or build via Docker `python3 cli.py build`)'
        )
    cache = root / 'client/target/runtime-downloads'
    geoip_db = verified_asset(cache, GEOIP_DB_URL, GEOIP_DB_SHA256, filename=GEOIP_DB_FILENAME)
    return compile_geoip_foreign(geoip_db, target, sing_box=core)


_HUNK_RE = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def apply_unified_patch(base_dir, patch_text):
    """Apply a unified diff strictly (exact context match, no external patch binary)."""
    base_dir = Path(base_dir).resolve()
    lines = patch_text.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        if not lines[i].startswith('--- '):
            i += 1
            continue
        if i + 1 >= len(lines) or not lines[i + 1].startswith('+++ '):
            raise Invalid('Malformed unified patch header')
        rel = lines[i + 1][4:].split('\t', 1)[0].strip()
        if rel.startswith('b/'):
            rel = rel[2:]
        target = (base_dir / rel).resolve()
        if base_dir not in target.parents:
            raise Invalid(f'Patch target escapes base directory: {rel}')
        i += 2
        orig = target.read_text(encoding='utf-8').splitlines(keepends=True)
        out = []
        cursor = 0
        while i < len(lines) and lines[i].startswith('@@ '):
            m = _HUNK_RE.match(lines[i])
            if not m:
                raise Invalid(f'Malformed patch hunk header: {lines[i]!r}')
            old_start = int(m.group(1))
            old_len = int(m.group(2)) if m.group(2) is not None else 1
            i += 1
            hunk_start = max(old_start - 1, 0)
            if hunk_start < cursor:
                raise Invalid(f'Overlapping patch hunk in {rel}')
            out.extend(orig[cursor:hunk_start])
            cursor = hunk_start
            consumed = 0
            while i < len(lines) and not lines[i].startswith(('@@ ', '--- ')):
                line = lines[i]
                if line.startswith('\\'):
                    i += 1
                    continue
                tag, body = line[0], line[1:]
                if tag == ' ':
                    if cursor >= len(orig) or orig[cursor] != body:
                        raise Invalid(f'Patch context mismatch in {rel} at line {cursor + 1}')
                    out.append(body)
                    cursor += 1
                    consumed += 1
                elif tag == '-':
                    if cursor >= len(orig) or orig[cursor] != body:
                        raise Invalid(f'Patch removal mismatch in {rel} at line {cursor + 1}')
                    cursor += 1
                    consumed += 1
                elif tag == '+':
                    out.append(body)
                else:
                    raise Invalid(f'Unexpected patch line prefix in {rel}: {tag!r}')
                i += 1
            if consumed != old_len:
                raise Invalid(f'Patch hunk length mismatch in {rel}: expected {old_len}, got {consumed}')
        out.extend(orig[cursor:])
        target.write_text(''.join(out), encoding='utf-8')


def ensure_patched_winit(root):
    """Prepare patched winit crate in client/target/patched-crates/winit-0.30.13."""
    root = Path(root).resolve()
    patch_file = root / WINIT_PATCH_REL
    if not patch_file.is_file():
        raise Invalid(f'Missing winit patch file: {patch_file}')
    patch_bytes = patch_file.read_bytes()
    stamp = hashlib.sha256(patch_bytes + WINIT_CRATE_SHA256.encode('ascii')).hexdigest()
    out_dir = root / 'client/target/patched-crates' / f'winit-{WINIT_VERSION}'
    stamp_file = out_dir / '.patch-sha256'
    if (out_dir / 'Cargo.toml').is_file() and stamp_file.is_file() and stamp_file.read_text().strip() == stamp:
        return out_dir

    crate_path = None
    cargo_cache = root / 'client/target/cargo-home-iced/registry/cache'
    if cargo_cache.is_dir():
        for candidate in cargo_cache.rglob(f'winit-{WINIT_VERSION}.crate'):
            with candidate.open('rb') as src:
                if hashlib.file_digest(src, 'sha256').hexdigest() == WINIT_CRATE_SHA256:
                    crate_path = candidate
                    break
    if crate_path is None:
        crate_path = verified_asset(
            root / 'client/target/runtime-downloads',
            WINIT_CRATE_URL,
            WINIT_CRATE_SHA256,
            filename=f'winit-{WINIT_VERSION}.crate',
        )

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir.parent) as tmp:
        tmp_root = Path(tmp)
        prefix = f'winit-{WINIT_VERSION}/'
        with tarfile.open(crate_path, 'r:gz') as tar:
            for member in tar.getmembers():
                if not member.name.startswith(prefix) or '..' in Path(member.name).parts:
                    raise Invalid(f'Unexpected archive member in winit crate: {member.name}')
                if member.issym() or member.islnk():
                    raise Invalid(f'Refusing symlink in winit crate: {member.name}')
            tar.extractall(tmp_root)
        extracted = tmp_root / f'winit-{WINIT_VERSION}'
        apply_unified_patch(extracted, patch_bytes.decode('utf-8'))
        (extracted / '.patch-sha256').write_text(stamp + '\n', encoding='utf-8')
        if out_dir.exists():
            shutil.rmtree(out_dir)
        shutil.move(str(extracted), str(out_dir))
    return out_dir
