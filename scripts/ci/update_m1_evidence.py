#!/usr/bin/env python3
"""Refresh the local-only M1 evidence hashes from pinned generated artifacts."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import platform
import tarfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from scripts.ci.contract_archive import uncompressed_tar_metadata
    from scripts.ci.contract_limitations import normalize_limitations
except ModuleNotFoundError:  # Direct execution adds scripts/ci to sys.path.
    from contract_archive import uncompressed_tar_metadata
    from contract_limitations import normalize_limitations


ROOT = Path(__file__).resolve().parents[2]
ALLOWED_ZLIB_RUNTIME_VERSIONS = frozenset({"1.3"})


def _assert_packager_runtime() -> None:
    python_version = platform.python_version()
    compile_version = zlib.ZLIB_VERSION
    runtime_version = getattr(zlib, "ZLIB_RUNTIME_VERSION", None)
    if runtime_version not in ALLOWED_ZLIB_RUNTIME_VERSIONS:
        raise RuntimeError(
            "unsupported contract packager zlib runtime "
            f"{runtime_version!r} (Python {python_version}, compile-time zlib {compile_version}); "
            "update the run-sheet and ALLOWED_ZLIB_RUNTIME_VERSIONS explicitly"
        )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json_object(path: Path, label: str) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{label} must contain a JSON object")
    return value


def _manifest_file_digest(manifest: dict[str, Any], logical_name: str) -> str:
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("contract manifest files must be a list")
    matches = [item for item in files if isinstance(item, dict) and item.get("logical_name") == logical_name]
    if len(matches) != 1 or not isinstance(matches[0].get("sha256"), str):
        raise ValueError(f"contract manifest must contain one digest for {logical_name}")
    return matches[0]["sha256"]


def _generated_bundle_digest(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read generated contract types: {exc}") from exc
    if len(lines) < 2:
        raise ValueError("generated contract types must contain CONTRACT_BUNDLE_SHA256 on line 2")
    name, separator, literal = lines[1].partition("=")
    if not separator or name.strip() != "CONTRACT_BUNDLE_SHA256":
        raise ValueError("generated contract types must contain CONTRACT_BUNDLE_SHA256 on line 2")
    try:
        digest = ast.literal_eval(literal.strip())
    except (SyntaxError, ValueError) as exc:
        raise ValueError("generated contract types CONTRACT_BUNDLE_SHA256 must be a string literal") from exc
    if not isinstance(digest, str) or len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("generated contract types CONTRACT_BUNDLE_SHA256 must be a lowercase SHA-256")
    return digest


def update_evidence(
    *,
    pin: Path,
    manifest: Path,
    generated_types: Path,
    evidence: Path,
    archive: Path,
    sha256sums: Path,
    ground_truth: Path,
    scenario_manifest: Path,
    attestation: Path,
    commit: str | None,
) -> tuple[str, str]:
    pin = pin.resolve()
    manifest = manifest.resolve()
    generated_types = generated_types.resolve()
    evidence = evidence.resolve()
    archive = archive.resolve()
    sha256sums = sha256sums.resolve()
    ground_truth = ground_truth.resolve()
    scenario_manifest = scenario_manifest.resolve()
    attestation = attestation.resolve()

    pin_value = _json_object(pin, "contract pin")
    manifest_value = _json_object(manifest, "contract manifest")
    document = _json_object(evidence, "M1 evidence")
    binding = document.get("contract_binding")
    if not isinstance(binding, dict):
        raise ValueError("M1 evidence lacks a contract_binding object")
    generated_bundle_digest = _generated_bundle_digest(generated_types)
    if generated_bundle_digest != pin_value.get("bundle_sha256"):
        raise ValueError("generated contract types CONTRACT_BUNDLE_SHA256 differs from the contract pin")

    sums_digest = _sha256(sha256sums)
    if pin_value.get("sums_sha256") != sums_digest:
        raise ValueError("contract pin and SHA256SUMS digests differ")
    if manifest_value.get("sha256sums_sha256") != sums_digest:
        raise ValueError("contract manifest and SHA256SUMS digests differ")
    if pin_value.get("bundle_sha256") != manifest_value.get("bundle_sha256"):
        raise ValueError("contract pin and manifest bundle digests differ")
    if pin_value.get("file_count") != manifest_value.get("file_count"):
        raise ValueError("contract pin and manifest file counts differ")
    if pin_value.get("invariant_count") != manifest_value["counts"]["invariants"]:
        raise ValueError("contract pin and manifest invariant counts differ")
    self_test = manifest_value["validator"]["self_test"]
    if pin_value.get("negative_case_count") != self_test["negative_cases"]:
        raise ValueError("contract pin and validator negative-case counts differ")
    if pin_value.get("positive_case_count") != self_test["positive_cases"]:
        raise ValueError("contract pin and validator positive-case counts differ")

    frozen_artifacts: dict[str, dict[str, str]] = {}
    for name, path in (("ground_truth", ground_truth), ("scenario_manifest", scenario_manifest)):
        logical_name = f"artifacts/{path.name}"
        digest = _sha256(path)
        if _manifest_file_digest(manifest_value, logical_name) != digest:
            raise ValueError(f"{name} digest differs from the contract manifest")
        frozen_artifacts[name] = {"logical_name": logical_name, "sha256": digest}

    binding["bundle_sha256"] = pin_value["bundle_sha256"]
    binding["counts"] = manifest_value["counts"]
    binding["file_count"] = pin_value["file_count"]
    binding["sha256sums"] = sums_digest
    binding["sha256sums_entries_verified"] = pin_value["file_count"]
    binding["validator_sha256"] = pin_value["validator_sha256"]
    binding["validator_self_test"] = (
        f"PASS self-test:{self_test['cases']}-cases:"
        f"{self_test['negative_cases']}-negative,"
        f"{self_test['positive_cases']}-positive"
    )
    binding["contract_pin_path"] = str(pin)
    binding["contract_pin_sha256"] = _sha256(pin)
    binding["manifest_path"] = str(manifest)
    binding["manifest_sha256"] = _sha256(manifest)
    binding["generated_types_path"] = str(generated_types)
    binding["generated_types_sha256"] = _sha256(generated_types)
    binding["contract_archive_path"] = str(archive)
    binding["contract_archive_sha256"] = _sha256(archive)
    tar_sha256, tar_size = uncompressed_tar_metadata(archive)
    with tarfile.open(archive, mode="r:gz") as archive_file:
        archive_member_count = len(archive_file.getmembers())
    if archive_member_count != pin_value["file_count"] + 1:
        raise ValueError("contract archive must contain the bundle files and SHA256SUMS exactly once")
    binding["contract_archive_member_count"] = archive_member_count
    binding["contract_archive_members"] = {"bundle_files": pin_value["file_count"], "sha256sums": 1}
    binding["frozen_artifacts"] = frozen_artifacts
    gates = document.get("m1_01", {}).get("gates")
    if isinstance(gates, dict):
        gates["contract_validator_negative_cases"] = self_test["negative_cases"]
        gates["invariants"] = manifest_value["counts"]["invariants"]
    if commit is not None:
        repository = document.get("repository")
        if not isinstance(repository, dict):
            raise ValueError("M1 evidence lacks a repository object")
        repository["commit"] = commit
        repository["commit_short"] = commit[:7]
    normalized_limitations = normalize_limitations(
        document.get("known_limitations"),
        label="M1 evidence known_limitations",
    )
    document["generated_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    evidence.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    attestation_value = {
        "schema": "xbits.item63.contract-attestation/v1",
        "status": "code_gates_pass",
        "bundle_sha256": pin_value["bundle_sha256"],
        "pin_sha256": _sha256(pin),
        "archive_sha256": _sha256(archive),
        "contract_archive_tar_sha256": tar_sha256,
        "contract_archive_tar_size": tar_size,
        "archive_member_count": archive_member_count,
        "archive_members": {"bundle_files": pin_value["file_count"], "sha256sums": 1},
        "sha256sums_sha256": sums_digest,
        "frozen_artifacts": frozen_artifacts,
        "limitations": normalized_limitations,
    }
    attestation.write_text(json.dumps(attestation_value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return _sha256(evidence), _sha256(attestation)


def main() -> int:
    _assert_packager_runtime()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", type=Path, default=ROOT / "src/xbits_ntm/contract-pin.json")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=ROOT / "local-docs/research/item63-m1-01-evidence/contract-bundle-manifest.json",
    )
    parser.add_argument(
        "--generated-types",
        type=Path,
        default=ROOT / "local-docs/research/item63-m1-01-evidence/generated-contract-types.py",
    )
    parser.add_argument(
        "--evidence",
        type=Path,
        default=ROOT / "local-docs/research/item63-m1-code-evidence.json",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=ROOT / "tests/fixtures/item63-contracts-v0.1.tar.gz",
    )
    parser.add_argument(
        "--sha256sums",
        type=Path,
        default=ROOT / "local-docs/research/item63-contracts-v0.1/SHA256SUMS",
    )
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=ROOT / "local-docs/research/item63-contracts-v0.1/artifacts/gt-expected-133.json",
    )
    parser.add_argument(
        "--scenario-manifest",
        type=Path,
        default=ROOT / "local-docs/research/item63-contracts-v0.1/artifacts/scenario-manifest.json",
    )
    parser.add_argument(
        "--attestation",
        type=Path,
        default=ROOT / "tests/fixtures/item63-contract-attestation.json",
    )
    parser.add_argument("--commit")
    args = parser.parse_args()
    evidence_digest, attestation_digest = update_evidence(
        pin=args.pin,
        manifest=args.manifest,
        generated_types=args.generated_types,
        evidence=args.evidence,
        archive=args.archive,
        sha256sums=args.sha256sums,
        ground_truth=args.ground_truth,
        scenario_manifest=args.scenario_manifest,
        attestation=args.attestation,
        commit=args.commit,
    )
    print(f"PASS evidence {args.evidence} {evidence_digest}")
    print(f"PASS attestation {args.attestation} {attestation_digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
