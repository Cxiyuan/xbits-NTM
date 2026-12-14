#!/usr/bin/env python3
"""Create the deterministic item 63 contract package CI fixture."""

from __future__ import annotations

import argparse
import gzip
import io
import os
import sys
import tarfile
import tempfile
from pathlib import Path

# Direct script execution puts scripts/ci, rather than the repository root, on
# sys.path. The repository has no package initializers for these script folders,
# so make the root an explicit prerequisite for one canonical module import.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.contract_archive import assert_no_pax_extensions, assert_packager_runtime

from xbits_ntm.contracts import ARCHITECTURE_PATH, DEFAULT_CONTRACT_PIN_PATH, build_contract_manifest


def _tar_info(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    return info


def _write_fixture_archive(members: list[tuple[str, Path]], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=f".{output.name}.", delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        with temporary_path.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    for name, path in members:
                        payload = path.read_bytes()
                        archive.addfile(_tar_info(name, len(payload)), fileobj=io.BytesIO(payload))
        assert_no_pax_extensions(temporary_path)
        os.replace(temporary_path, output)
    finally:
        temporary_path.unlink(missing_ok=True)


def create_fixture(bundle: Path, output: Path, pin: Path) -> str:
    bundle = bundle.resolve()
    manifest = build_contract_manifest(bundle, expected_pin=pin)
    architecture = (bundle / ARCHITECTURE_PATH).resolve()
    members: list[tuple[str, Path]] = []
    for path in sorted(bundle.rglob("*")):
        if not path.is_file():
            continue
        if path.is_symlink():
            raise RuntimeError(f"contract package contains a symlink: {path}")
        members.append((f"{bundle.name}/{path.relative_to(bundle).as_posix()}", path))
    if architecture.is_symlink() or not architecture.is_file():
        raise RuntimeError("contract architecture must be a real file")
    members.append((architecture.name, architecture))
    members.sort(key=lambda item: item[0])
    _write_fixture_archive(members, output)
    return str(manifest["bundle_sha256"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)
    args = parser.parse_args()
    # Help and malformed command lines are interactive paths that produce no
    # bytes. Check the runtime only after parsing, but before packing.
    assert_packager_runtime()
    digest = create_fixture(args.bundle.resolve(), args.output.resolve(), args.pin.resolve())
    print(f"PASS contract-fixture {args.output} {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
