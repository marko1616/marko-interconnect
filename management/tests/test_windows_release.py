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
            for name in (w.CLIENT, w.GUI, 'marko-capture.exe', w.ICED_UI, 'not-for-release.key'):
                (release / name).write_bytes(name.encode())
            (root / 'dist').mkdir()
            (root / 'docs/licenses').mkdir(parents=True)
            (root / 'docs/windows-desktop.md').write_text('test')
            (root / 'docs/licenses/Inter-OFL.txt').write_text('inter')
            (root / 'docs/licenses/JetBrainsMono-OFL.txt').write_text('jbm')
            upstream = root / 'upstream.zip'
            with ZipFile(upstream, 'w') as z:
                for _, _, members in w.ASSETS:
                    for key in members:
                        z.writestr(key, key)
                z.writestr('extra', 'ignore')
            with patch.object(w, 'verified_asset', return_value=upstream), \
                    patch.object(w, 'build_clients') as rust, \
                    patch.object(w, 'build_capture', return_value=release / 'marko-capture.exe'), \
                    patch.object(w, 'build_iced_ui', return_value=release / w.ICED_UI):
                package = Path(w.build_windows_release(root, source_revision="a"*40))
                self.assertEqual(package.name, w.RELEASE_ZIP)
                self.assertEqual(rust.call_count, 2)
                original = package.read_bytes()
                with ZipFile(package) as z:
                    self.assertEqual(set(z.namelist()), {w.GUI, 'bin/'+w.CLIENT, 'bin/marko-capture.exe',
                        'bin/'+w.ICED_UI, 'bin/sing-box.exe', 'bin/libcronet.dll', 'bin/wintun.dll',
                        'licenses/sing-box.txt', 'licenses/wintun.txt',
                        'licenses/Inter-OFL.txt', 'licenses/JetBrainsMono-OFL.txt', 'bin/MANIFEST.json',
                        'START-HERE.md','SOURCE.txt','SHA256SUMS'})
                    self.assertNotIn('not-for-release.key', z.namelist())
                    self.assertEqual(z.read('SOURCE.txt'), b'a'*40 + b'\n')
                    for line in z.read('SHA256SUMS').decode().splitlines():
                        digest, name = line.split('  ',1)
                        self.assertEqual(digest,hashlib.sha256(z.read(name)).hexdigest())
                (release / w.GUI).unlink()
                with self.assertRaises(FileNotFoundError):
                    w.build_windows_release(root, source_revision="a"*40)
                self.assertEqual(package.read_bytes(), original)

    def test_ensure_iced_fonts_extracts_all_verified_ttfs(self):
        from management import assets

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / 'fonts.zip'
            with ZipFile(archive, 'w') as z:
                for _, _, members in assets.FONT_ASSETS:
                    for src_member, dst_name in members.items():
                        z.writestr(src_member, f'font:{dst_name}'.encode())
            with patch.object(assets, 'verified_asset', return_value=archive) as fetch:
                fonts_dir = assets.ensure_iced_fonts(root)
                self.assertEqual(fetch.call_count, len(assets.FONT_ASSETS))
                for _, _, members in assets.FONT_ASSETS:
                    for dst_name in members.values():
                        self.assertEqual((fonts_dir / dst_name).read_bytes(), f'font:{dst_name}'.encode())
                # Second call reuses extracted files without re-fetching.
                assets.ensure_iced_fonts(root)
                self.assertEqual(fetch.call_count, len(assets.FONT_ASSETS))

    def test_apply_unified_patch_strict_context(self):
        from management import assets

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / 'src/demo.rs'
            target.parent.mkdir(parents=True)
            target.write_text('line1\nold_val\nline3\n', encoding='utf-8')
            patch_text = (
                '--- a/src/demo.rs\n'
                '+++ b/src/demo.rs\n'
                '@@ -1,3 +1,3 @@\n'
                ' line1\n'
                '-old_val\n'
                '+new_val\n'
                ' line3\n'
            )
            assets.apply_unified_patch(base, patch_text)
            self.assertEqual(target.read_text(encoding='utf-8'), 'line1\nnew_val\nline3\n')
            with self.assertRaisesRegex(Invalid, 'mismatch'):
                assets.apply_unified_patch(base, patch_text)
