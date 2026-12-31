import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from rehearse import unpack


class PackageTests(unittest.TestCase):
    def test_only_the_verified_versioned_binary_is_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "gatekeeper-v0.1.0-windows-amd64.zip"
            with zipfile.ZipFile(archive, "w") as package:
                package.writestr(archive.with_suffix(".exe").name, b"binary")
                package.writestr("../outside", b"ignored")
            manifest = root / "SHA256SUMS"
            target = root / "gatekeeper.exe"
            manifest.write_text("0" * 64 + "  " + archive.name)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                unpack(archive, target)
            self.assertFalse(target.exists())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            manifest.write_text(f"{digest.upper()}  {archive.name}\n")
            unpack(archive, target)
            self.assertEqual(target.read_bytes(), b"binary")
            self.assertFalse((root.parent / "outside").exists())
