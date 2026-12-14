"""Manifest validation for packaged delivery scenario evidence.

The evidence archive must contain the scenario artifacts themselves, not only
transcriptions in ``evidence.json``.  This module builds and verifies a
byte-level manifest so a reviewer can prove that the referenced paths and
contents are present in the package.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from xbits_ntm.delivery.errors import EvidenceValidationError


MANIFEST_NAME = "manifest.json"
REQUIRED_SCENARIO_PATHS = ("retry/spool/delivery.log",)
FAILURE_ATTEMPT_RE = re.compile(r"^failures/[^/]+/attempt-[^/]+\.json$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(root: Path | str) -> dict[str, Any]:
    root = Path(root)
    if not root.is_dir():
        raise EvidenceValidationError(f"evidence root is not a directory: {root}")
    files: list[dict[str, Any]] = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        if relative == MANIFEST_NAME:
            continue
        files.append({"path": relative, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return {"schema": "xbits.delivery.evidence-manifest/v1", "files": files}


def write_manifest(root: Path | str) -> dict[str, Any]:
    root = Path(root)
    manifest = build_manifest(root)
    payload = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    (root / MANIFEST_NAME).write_bytes(payload)
    return manifest


def validate_manifest(root: Path | str, manifest: Mapping[str, Any]) -> int:
    root = Path(root)
    if not root.is_dir():
        raise EvidenceValidationError(f"evidence root is not a directory: {root}")
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise EvidenceValidationError("manifest.files must be a list")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise EvidenceValidationError("manifest file entry must be an object")
        relative = entry.get("path")
        expected_bytes = entry.get("bytes")
        expected_sha256 = entry.get("sha256")
        if not isinstance(relative, str) or not relative:
            raise EvidenceValidationError("manifest file path must be a non-empty string")
        if relative in seen:
            raise EvidenceValidationError(f"duplicate manifest path: {relative}")
        seen.add(relative)
        path = root / relative
        try:
            resolved = path.resolve()
            resolved.relative_to(root.resolve())
        except (OSError, ValueError) as exc:
            raise EvidenceValidationError(f"manifest path escapes the evidence root: {relative}") from exc
        if not path.is_file():
            raise EvidenceValidationError(f"manifest path is missing from the package: {relative}")
        if not isinstance(expected_bytes, int) or isinstance(expected_bytes, bool) or expected_bytes < 0:
            raise EvidenceValidationError(f"manifest byte count is invalid: {relative}")
        if not isinstance(expected_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None:
            raise EvidenceValidationError(f"manifest sha256 is invalid: {relative}")
        actual_bytes = path.stat().st_size
        if actual_bytes != expected_bytes:
            raise EvidenceValidationError(
                f"manifest byte count mismatch for {relative}: expected {expected_bytes}, found {actual_bytes}"
            )
        actual_sha256 = sha256_file(path)
        if actual_sha256 != expected_sha256:
            raise EvidenceValidationError(
                f"manifest sha256 mismatch for {relative}: expected {expected_sha256}, found {actual_sha256}"
            )

    missing = [required for required in REQUIRED_SCENARIO_PATHS if required not in seen]
    if missing:
        raise EvidenceValidationError(f"required scenario files are not packaged: {missing}")
    if not any(FAILURE_ATTEMPT_RE.fullmatch(relative) for relative in seen):
        raise EvidenceValidationError("packaged failure attempts are missing: failures/<id>/attempt-*.json")
    return len(entries)


def load_and_validate_manifest(root: Path | str) -> dict[str, Any]:
    root = Path(root)
    path = root / MANIFEST_NAME
    if not path.is_file():
        raise EvidenceValidationError(f"evidence manifest is missing: {path}")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceValidationError(f"cannot read evidence manifest: {exc}") from exc
    if not isinstance(manifest, Mapping):
        raise EvidenceValidationError("evidence manifest must be an object")
    validate_manifest(root, manifest)
    return dict(manifest)
