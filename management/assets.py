"""Checksum-verified build asset downloads (fonts, GeoIP, runtime zips)."""
import hashlib
import os
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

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
)

GEOIP_DB_URL = 'https://github.com/SagerNet/sing-geoip/releases/download/20261112/geoip.db'
GEOIP_DB_SHA256 = '0da32148f688ba65c0c6b2e2e0b1e6261802534819545d6fd2e3c8e71322825e'
GEOIP_DB_FILENAME = 'geoip-20261112.db'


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


def ensure_iced_fonts(root):
    """Download and verify Inter + JetBrains Mono TTFs into client/target/fonts/."""
    root = Path(root).resolve()
    fonts_dir = root / 'client/target/fonts'
    fonts_dir.mkdir(parents=True, exist_ok=True)
    expected = [name for _, _, members in FONT_ASSETS for name in members.values()]
    if all((fonts_dir / name).is_file() and (fonts_dir / name).stat().st_size > 0 for name in expected):
        return fonts_dir
    cache = root / 'client/target/runtime-downloads'
    for url, digest, members in FONT_ASSETS:
        archive = verified_asset(cache, url, digest)
        with ZipFile(archive) as src:
            for member, out_name in members.items():
                dest = fonts_dir / out_name
                with tempfile.NamedTemporaryFile(dir=fonts_dir, delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    with src.open(member) as inp, tmp_path.open('wb') as dst:
                        shutil.copyfileobj(inp, dst)
                    tmp_path.replace(dest)
                finally:
                    tmp_path.unlink(missing_ok=True)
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
