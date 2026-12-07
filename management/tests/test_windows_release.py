import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from management import windows_release as w
from server.contracts import Invalid


class ReleaseTests(unittest.TestCase):
    def test_checksum_required_before_caching_and_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            url = 'https://example.invalid/example.zip'
            digest = hashlib.sha256(b'correct').hexdigest()
            with patch.object(w, 'urlopen', return_value=io.BytesIO(b'wrong')):
                with self.assertRaisesRegex(Invalid, 'SHA-256'):
                    w.verified_asset(cache, url, digest)
            self.assertFalse((cache / 'example.zip').exists())
            with patch.object(w, 'urlopen', return_value=io.BytesIO(b'correct')) as download:
                path = w.verified_asset(cache, url, digest)
                self.assertEqual(path, w.verified_asset(cache, url, digest))
                download.assert_called_once()

    def test_allowlist_and_preserve_last_release_on_missing_gui(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = root / 'client/target' / w.TARGETS['windows'] / 'release'
            release.mkdir(parents=True)
            for name in (w.CLIENT, w.GUI, 'marko-capture.exe', 'not-for-release.key'):
                (release / name).write_bytes(name.encode())
            (root / 'dist').mkdir()
            (root / 'docs').mkdir()
            (root / 'docs/windows-egress-runbook.md').write_text('test')
            upstream = root / 'upstream.zip'
            with ZipFile(upstream, 'w') as z:
                for _, _, members in w.ASSETS:
                    for key in members:
                        z.writestr(key, key)
                z.writestr('extra', 'ignore')
            with patch.object(w, 'verified_asset', return_value=upstream), \
                    patch.object(w, 'build_clients') as rust, \
                    patch.object(w, 'build_capture', return_value=release / 'marko-capture.exe'):
                package = Path(w.build_windows_release(root))
                rust.assert_called_once_with(root, 'windows')
                original = package.read_bytes()
                with ZipFile(package) as z:
                    self.assertEqual(set(z.namelist()), {w.CLIENT, w.GUI, 'marko-capture.exe',
                        'sing-box.exe', 'libcronet.dll', 'wintun.dll', 'licenses/sing-box.txt',
                        'licenses/wintun.txt', 'Setup.cmd', 'START-HERE.md'})
                (release / w.GUI).unlink()
                with self.assertRaises(FileNotFoundError):
                    w.build_windows_release(root)
                self.assertEqual(package.read_bytes(), original)
