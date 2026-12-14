#!/usr/bin/env python3
"""Create the deterministic item 63 contract package CI fixture."""

from __future__ import annotations

import argparse
import gzip
import io
import os
import tarfile
import tempfile
from pathlib import Path

try:
    from scripts.ci.update_m1_evidence import _assert_packager_runtime
except ModuleNotFoundError:  # Direct execution adds scripts/ci to sys.path.
    from update_m1_evidence import _assert_packager_runtime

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


def _assert_no_pax_extensions(archive_path: Path) -> None:
    extended_types = {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK}
    with tarfile.open(archive_path, mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.type in extended_types or member.type != tarfile.REGTYPE or member.pax_headers:
                raise RuntimeError(f"contract fixture requires a PAX extended header for {member.name!r}")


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
        _assert_no_pax_extensions(temporary_path)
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
    _assert_packager_runtime()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)
    args = parser.parse_args()
    digest = create_fixture(args.bundle.resolve(), args.output.resolve(), args.pin.resolve())
    print(f"PASS contract-fixture {args.output} {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
