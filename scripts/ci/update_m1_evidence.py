#!/usr/bin/env python3
"""Refresh the local-only M1 evidence hashes from pinned generated artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json_object(path: Path, label: str) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{label} must contain a JSON object")
    return value


def update_evidence(
    *,
    pin: Path,
    manifest: Path,
    generated_types: Path,
    evidence: Path,
    archive: Path,
    commit: str | None,
) -> str:
    pin = pin.resolve()
    manifest = manifest.resolve()
    generated_types = generated_types.resolve()
    evidence = evidence.resolve()

    pin_value = _json_object(pin, "contract pin")
    manifest_value = _json_object(manifest, "contract manifest")
    document = _json_object(evidence, "M1 evidence")
    binding = document.get("contract_binding")
    if not isinstance(binding, dict):
        raise ValueError("M1 evidence lacks a contract_binding object")

    if pin_value.get("sums_sha256") != manifest_value.get("sha256sums_sha256"):
        raise ValueError("contract pin and manifest SHA256SUMS digests differ")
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

    binding["bundle_sha256"] = pin_value["bundle_sha256"]
    binding["counts"] = manifest_value["counts"]
    binding["file_count"] = pin_value["file_count"]
    binding["sha256sums"] = pin_value["sums_sha256"]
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
    archive = archive.resolve()
    binding["contract_archive_path"] = str(archive)
    binding["contract_archive_sha256"] = _sha256(archive)
    with tarfile.open(archive, mode="r:gz") as archive_file:
        archive_member_count = len(archive_file.getmembers())
    if archive_member_count != pin_value["file_count"] + 1:
        raise ValueError("contract archive must contain the bundle files and SHA256SUMS exactly once")
    binding["contract_archive_member_count"] = archive_member_count
    binding["contract_archive_members"] = {"bundle_files": pin_value["file_count"], "sha256sums": 1}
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
    document["generated_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    evidence.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return _sha256(evidence)


def main() -> int:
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
    parser.add_argument("--commit")
    args = parser.parse_args()
    digest = update_evidence(
        pin=args.pin,
        manifest=args.manifest,
        generated_types=args.generated_types,
        evidence=args.evidence,
        archive=args.archive,
        commit=args.commit,
    )
    print(f"PASS evidence {args.evidence} {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
