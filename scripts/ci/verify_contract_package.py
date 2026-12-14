#!/usr/bin/env python3
"""Verify the pinned contract package carried by the CI fixture archive."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

try:
    from scripts.ci.contract_limitations import normalize_limitations
except ModuleNotFoundError:  # Direct execution adds scripts/ci to sys.path.
    from contract_limitations import normalize_limitations

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, build_contract_manifest


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _uncompressed_tar_metadata(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with gzip.open(path, mode="rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _manifest_file_digest(manifest: dict[str, object], logical_name: str) -> str:
    files = manifest.get("files")
    _require(isinstance(files, list), "contract manifest files must be a list")
    matches = [item for item in files if isinstance(item, dict) and item.get("logical_name") == logical_name]
    _require(len(matches) == 1 and isinstance(matches[0].get("sha256"), str), f"contract manifest lacks one digest for {logical_name}")
    return matches[0]["sha256"]


def _verify_attestation(archive_path: Path, pin_path: Path, attestation_path: Path, manifest: dict[str, object]) -> None:
    try:
        attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
        pin = json.loads(pin_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cannot read contract attestation inputs: {exc}") from exc
    _require(isinstance(attestation, dict), "contract attestation must contain a JSON object")
    _require(isinstance(pin, dict), "contract pin must contain a JSON object")
    _require(attestation.get("schema") == "xbits.item63.contract-attestation/v1", "contract attestation schema drifted")
    _require(attestation.get("status") == "code_gates_pass", "contract attestation status drifted")
    _require(attestation.get("bundle_sha256") == pin.get("bundle_sha256") == manifest.get("bundle_sha256"), "attestation bundle digest differs from pin or archive")
    _require(attestation.get("pin_sha256") == _sha256(pin_path), "attestation pin digest differs from the contract pin")
    _require(attestation.get("archive_sha256") == _sha256(archive_path), "attestation archive digest differs from the CI archive")
    tar_sha256, tar_size = _uncompressed_tar_metadata(archive_path)
    _require(attestation.get("contract_archive_tar_sha256") == tar_sha256, "attestation uncompressed tar digest differs from the CI archive")
    _require(attestation.get("contract_archive_tar_size") == tar_size, "attestation uncompressed tar size differs from the CI archive")
    _require(attestation.get("sha256sums_sha256") == pin.get("sums_sha256") == manifest.get("sha256sums_sha256"), "attestation SHA256SUMS digest differs from pin or archive")
    with tarfile.open(archive_path, mode="r:gz") as archive:
        member_count = len(archive.getmembers())
    _require(member_count == pin.get("file_count") + 1, "contract archive member count differs from pin file count plus SHA256SUMS")
    _require(attestation.get("archive_member_count") == member_count, "attestation archive member count differs from the archive")
    _require(attestation.get("archive_members") == {"bundle_files": pin.get("file_count"), "sha256sums": 1}, "attestation archive member breakdown drifted")
    frozen = attestation.get("frozen_artifacts")
    _require(isinstance(frozen, dict) and set(frozen) == {"ground_truth", "scenario_manifest"}, "attestation must bind both frozen artifacts")
    for name, item in frozen.items():
        _require(isinstance(item, dict), f"attestation {name} binding must be an object")
        logical_name = item.get("logical_name")
        _require(isinstance(logical_name, str), f"attestation {name} logical name is missing")
        _require(item.get("sha256") == _manifest_file_digest(manifest, logical_name), f"attestation {name} digest differs from the archive manifest")
    limitations = attestation.get("limitations")
    try:
        normalize_limitations(limitations, label="attestation limitations")
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc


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


def verify_contract_package(archive_path: Path, pin: Path, attestation: Path | None = None) -> str:
    with tempfile.TemporaryDirectory(prefix="xbits-contract-archive-") as temporary:
        root = Path(temporary)
        _extract_safely(archive_path, root)
        bundle = root / "item63-contracts-v0.1"
        manifest = build_contract_manifest(bundle, expected_pin=pin)
        if attestation is not None:
            _verify_attestation(archive_path, pin, attestation, manifest)
        return str(manifest["bundle_sha256"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)
    parser.add_argument("--attestation", type=Path)
    args = parser.parse_args()
    digest = verify_contract_package(
        args.archive.resolve(),
        args.pin.resolve(),
        args.attestation.resolve() if args.attestation else None,
    )
    print(f"PASS contract-package {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
