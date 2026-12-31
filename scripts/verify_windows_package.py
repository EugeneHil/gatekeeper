"""Verify the inner Windows ZIP before extraction or publication."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile


def verify(archive, source=None):
    match = re.fullmatch(r"gatekeeper-v(\d+\.\d+\.\d+)-windows-amd64\.zip", archive.name)
    if not match:
        raise ValueError(f"Unexpected package name: {archive.name}")
    version = match.group(1)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = archive.with_name("SHA256SUMS").read_text(encoding="ascii").splitlines()
    if [line.lower() for line in manifest] != [f"{digest}  {archive.name}"]:
        raise ValueError(f"SHA-256 mismatch: {archive}")
    files = {
        archive.with_suffix(".exe").name: "build/windows-release/gatekeeper.exe",
        "config.example.json": "config.example.json",
        "PILOT.md": "docs/runbooks/pilot.md",
        "RELEASE.md": "docs/runbooks/release.md",
    }
    if source is not None:
        metadata = json.loads((source / "vcpkg.json").read_text(encoding="utf-8"))
        cache = (source / "build/windows-release/CMakeCache.txt").read_text(encoding="utf-8").splitlines()
        if metadata["version"] != version or f"CMAKE_PROJECT_VERSION:STATIC={version}" not in cache:
            raise ValueError(f"Package version {version} must match vcpkg.json and the CMake build")
    with zipfile.ZipFile(archive) as package:
        if sorted(package.namelist()) != sorted(files):
            raise ValueError("Unexpected, missing or duplicate ZIP members")
        for name, path in files.items():
            contents = package.read(name)
            if not contents:
                raise ValueError(f"Empty member: {name}")
            if source is not None and contents != (source / path).read_bytes():
                raise ValueError(f"Source mismatch: {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--source", type=Path, help="compare against the Release build and source tree")
    args = parser.parse_args()
    verify(args.archive, args.source)
    print(f"Verified {args.archive.name}")
