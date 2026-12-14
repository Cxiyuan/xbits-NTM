#!/usr/bin/env python3
"""Verify the pinned contract package carried by the CI fixture archive."""

from __future__ import annotations

import argparse
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, build_contract_manifest


def _extract_safely(archive_path: Path, destination: Path) -> None:
    with tarfile.open(archive_path, mode="r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            relative = PurePosixPath(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                raise RuntimeError(f"unsafe archive member: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise RuntimeError(f"archive member is not a regular file or directory: {member.name}")
        archive.extractall(destination, members=members, filter="data")


def verify_contract_package(archive_path: Path, pin: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="xbits-contract-archive-") as temporary:
        root = Path(temporary)
        _extract_safely(archive_path, root)
        bundle = root / "item63-contracts-v0.1"
        manifest = build_contract_manifest(bundle, expected_pin=pin)
        return str(manifest["bundle_sha256"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)
    args = parser.parse_args()
    digest = verify_contract_package(args.archive.resolve(), args.pin.resolve())
    print(f"PASS contract-package {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
