import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import warnings
import zipfile

from verify_windows_package import verify


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / "gatekeeper-v0.2.0-windows-amd64.zip"
        self.files = {
            self.archive.with_suffix(".exe").name: "build/windows-release/gatekeeper.exe",
            "config.example.json": "config.example.json",
            "PILOT.md": "docs/runbooks/pilot.md",
            "RELEASE.md": "docs/runbooks/release.md",
        }
        for path in self.files.values():
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"fixture")
        (self.root / "vcpkg.json").write_text(json.dumps({"version": "0.2.0"}), encoding="utf-8")
        self.cache = self.root / "build/windows-release/CMakeCache.txt"
        self.cache.write_text("CMAKE_PROJECT_VERSION:STATIC=0.2.0\n", encoding="utf-8")
        self.package()

    def package(self, extra=None):
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, path in self.files.items():
                archive.write(self.root / path, name)
            if extra:
                archive.writestr(extra, b"unexpected")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        (self.root / "SHA256SUMS").write_text(f"{digest.upper()}  {self.archive.name}\n", encoding="ascii")

    def test_complete_package_and_source_match(self):
        verify(self.archive)
        verify(self.archive, self.root)

    def test_rejects_tampering_and_stale_payload_even_with_a_valid_manifest(self):
        (self.root / "config.example.json").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "config.example.json"):
            verify(self.archive, self.root)
        self.archive.write_bytes(self.archive.read_bytes() + b"extra")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify(self.archive)

    def test_rejects_missing_duplicate_and_unexpected_members(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            self.package("PILOT.md")
        with self.assertRaisesRegex(ValueError, "members"):
            verify(self.archive)
        self.package("../outside")
        with self.assertRaisesRegex(ValueError, "members"):
            verify(self.archive)
        del self.files["PILOT.md"]
        self.package()
        with self.assertRaisesRegex(ValueError, "members"):
            verify(self.archive)

    def test_requires_matching_cmake_and_manifest_versions(self):
        self.cache.write_text("CMAKE_PROJECT_VERSION:STATIC=0.1.0\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "version"):
            verify(self.archive, self.root)
        self.cache.write_text("CMAKE_PROJECT_VERSION:STATIC=0.2.0\n", encoding="utf-8")
        (self.root / "vcpkg.json").write_text('{"version":"0.1.0"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "version"):
            verify(self.archive, self.root)
