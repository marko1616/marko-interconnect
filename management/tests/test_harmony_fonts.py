"""Offline regressions for the Simplified Chinese font cache."""
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from management import assets
from server.contracts import Invalid


class HarmonyFontTests(unittest.TestCase):
    def test_cached_faces_are_checked_and_recovered_from_verified_zip(self):
        url, _, members = next(item for item in assets.FONT_ASSETS if item[0].endswith('/HarmonyOS-Sans.zip'))
        self.assertEqual(set(members.values()), {
            f'HarmonyOS_Sans_SC_{weight}.ttf' for weight in ('Regular', 'Medium', 'Bold', 'Black')
        })
        source = io.BytesIO()
        with ZipFile(source, 'w') as archive:
            for member, name in members.items():
                archive.writestr(member, name.encode())
        digest = hashlib.sha256(source.getvalue()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(assets, 'FONT_ASSETS', [(url, digest, members)]), \
                patch.object(assets, 'urlopen', return_value=io.BytesIO(source.getvalue())) as fetch:
            root = Path(tmp)
            fonts = root / 'client/target/fonts'
            fonts.mkdir(parents=True)
            for name in members.values():
                (fonts / name).write_bytes(b'old cache')
            self.assertEqual(assets.ensure_iced_fonts(root), fonts)
            black = fonts / 'HarmonyOS_Sans_SC_Black.ttf'
            black.write_bytes(b'?' * len(black.name))
            assets.ensure_iced_fonts(root)
            self.assertEqual(black.read_bytes(), black.name.encode())
            fetch.assert_called_once()

            # Neither a corrupt ZIP nor a failed re-download can overwrite a sibling face.
            (root / 'client/target/runtime-downloads/HarmonyOS-Sans.zip').write_bytes(b'bad zip')
            black.unlink()
            fetch.return_value = io.BytesIO(b'bad download')
            with self.assertRaisesRegex(Invalid, 'SHA-256'):
                assets.ensure_iced_fonts(root)
            self.assertFalse(black.exists())
            regular = fonts / 'HarmonyOS_Sans_SC_Regular.ttf'
            self.assertEqual(regular.read_bytes(), regular.name.encode())
