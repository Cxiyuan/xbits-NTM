"""Validate immutable run manifests and start/close snapshots.

The manifest binds the exact engine binaries, configuration, contract bundle,
identity policy, and input artifacts used by a run.  Start and close snapshots
must contain the same manifest; any byte-level effective drift is rejected.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator

from .contracts import canonical_json_bytes, sha256_bytes


class RunManifestError(RuntimeError):
    """Raised when a run manifest or snapshot is incomplete or unstable."""


SCHEMA_DIR = Path(__file__).parent / "schemas"
MANIFEST_SCHEMA_PATH = SCHEMA_DIR / "run-manifest-v1.schema.json"
SNAPSHOT_SCHEMA_PATH = SCHEMA_DIR / "run-snapshot-v1.schema.json"

ZERO_SHA256 = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

ENGINE_NAMES = ("suricata", "zeek", "ndpi")
ARTIFACT_NAMES = ("pcap", "rules", "ground_truth", "scenario")
COMMUNITY_ID_SOURCES = {
    "suricata": "suricata_native",
    "zeek": "zeek_policy",
    "ndpi": "ndpi_adapter",
}
ZEEK_POLICY_PATH = "policy/protocols/conn/community-id-logging"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RunManifestError(message)


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RunManifestError(f"cannot read {label}: {exc}") from exc
    _require(isinstance(value, dict), f"{label} must contain a JSON object")
    return value


def _validator(path: Path) -> Draft202012Validator:
    schema = _load_json(path, f"schema {path.name}")
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        raise RunManifestError(f"{path.name} fails Draft 2020-12 meta-validation: {exc}") from exc
    return Draft202012Validator(schema)


def _schema_validate(value: Mapping[str, Any], path: Path, label: str) -> None:
    errors = sorted(_validator(path).iter_errors(value), key=lambda error: list(error.path))
    _require(not errors, f"{label} fails its schema: " + "; ".join(error.message for error in errors))


def _nonzero_sha(value: Any, label: str) -> None:
    _require(isinstance(value, str) and SHA256_RE.fullmatch(value) is not None, f"{label} must be a lowercase SHA-256")
    _require(value != ZERO_SHA256, f"{label} cannot be an all-zero digest")


def _timestamp(value: Any, label: str) -> datetime:
    _require(isinstance(value, str) and TIMESTAMP_RE.fullmatch(value) is not None, f"{label} must use UTC microseconds")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as exc:
        raise RunManifestError(f"{label} is not a valid timestamp") from exc


def manifest_sha256(manifest: Mapping[str, Any]) -> str:
    return sha256_bytes(canonical_json_bytes(manifest))


def validate_run_manifest(manifest: Mapping[str, Any]) -> None:
    _schema_validate(manifest, MANIFEST_SCHEMA_PATH, "run manifest")

    run_id = manifest.get("run_id")
    _require(isinstance(run_id, str) and UUID_RE.fullmatch(run_id) is not None, "run_id must be a canonical UUID")
    _require(uuid.UUID(run_id).int != 0, "run_id cannot be the nil UUID")
    _timestamp(manifest.get("created_at"), "created_at")

    candidate = manifest["candidate"]
    for key in ("commit", "tree"):
        value = candidate[key]
        _require(value != "0" * len(value), f"candidate.{key} cannot be all zero")
    contract = manifest["contract_bundle"]
    _nonzero_sha(contract["manifest_sha256"], "contract_bundle.manifest_sha256")
    _nonzero_sha(contract["bundle_sha256"], "contract_bundle.bundle_sha256")

    engines = manifest["engines"]
    _require(set(engines) == set(ENGINE_NAMES), "engines must contain suricata, zeek, and ndpi exactly")
    for name in ENGINE_NAMES:
        engine = engines[name]
        _require(engine["name"] == name, f"engine key/name mismatch for {name}")
        _nonzero_sha(engine["binary_sha256"], f"engines.{name}.binary_sha256")
        _nonzero_sha(engine["config_sha256"], f"engines.{name}.config_sha256")

    community_id = manifest["community_id"]
    seed = community_id["seed"]
    _require(isinstance(seed, int) and not isinstance(seed, bool) and 0 <= seed <= 65535, "Community ID seed must be explicit and in 0..65535")
    _require(community_id["algorithm"] == "community-id-v1", "Community ID algorithm must be community-id-v1")
    _require(community_id["sources"] == COMMUNITY_ID_SOURCES, "Community ID source policy drifted")
    _require(community_id["zeek_policy_path"] == ZEEK_POLICY_PATH, "Zeek Community ID policy path drifted")

    policies = manifest["policies"]
    smb = policies["smb"]
    _require(smb["split"] == "first_backslash", "SMB username must split on the first backslash")
    _require(smb["domain_case"] == "upper" and smb["user_case"] == "preserve", "SMB username case policy drifted")
    asset = policies["asset_scope"]
    _require(asset["source"] == "platform_asset_registry", "asset_scope must come from the platform asset registry")
    _timestamp(asset["refreshed_at"], "policies.asset_scope.refreshed_at")
    _require(asset["fallback"] == "unknown" and asset["conservative_treatment"] == "internal", "asset_scope fallback policy drifted")
    _require(asset["refresh_policy"] == "daily_or_asset_change", "asset_scope refresh policy drifted")

    capture = manifest["capture"]
    expected_capture_source = "pcap_replay" if manifest["network_mode"] == "offline" else "live_capture"
    _require(capture["source"] == expected_capture_source, "capture source does not match network mode")

    artifacts = manifest["artifacts"]
    _require(set(artifacts) == set(ARTIFACT_NAMES), "artifacts must contain pcap, rules, ground_truth, and scenario exactly")
    for name in ARTIFACT_NAMES:
        artifact = artifacts[name]
        status = artifact["status"]
        if status == "frozen":
            _require(isinstance(artifact["artifact_id"], str) and artifact["artifact_id"].strip(), f"artifacts.{name}.artifact_id is required when frozen")
            _nonzero_sha(artifact["sha256"], f"artifacts.{name}.sha256")
        else:
            _require(status == "not_applicable", f"artifacts.{name}.status must be frozen or not_applicable")
            _require(artifact["artifact_id"] is None and artifact["sha256"] is None, f"artifacts.{name} must not claim data when not applicable")
        if manifest["network_mode"] == "offline":
            _require(status == "frozen", f"offline run requires frozen artifacts.{name}")


def validate_run_pair(first: Mapping[str, Any], second: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    validate_run_manifest(first)
    validate_run_manifest(second)
    by_mode = {first["network_mode"]: first, second["network_mode"]: second}
    _require(set(by_mode) == {"offline", "online"}, "run pair must contain one offline and one online manifest")
    offline = by_mode["offline"]
    online = by_mode["online"]
    _require(offline["run_id"] != online["run_id"], "online and offline runs must use independent run_ids")
    _require(offline["run_marker"] != online["run_marker"], "online and offline runs must use independent run markers")
    _require(offline["contract_bundle"] == online["contract_bundle"], "online and offline runs must bind the same contract bundle")
    _require(offline["candidate"]["commit"] == online["candidate"]["commit"], "online and offline runs must use the same candidate commit")
    return offline, online


def create_snapshot(manifest: Mapping[str, Any], phase: str, captured_at: str) -> dict[str, Any]:
    validate_run_manifest(manifest)
    _require(phase in {"start", "close"}, "snapshot phase must be start or close")
    snapshot_time = _timestamp(captured_at, "captured_at")
    manifest_time = _timestamp(manifest["created_at"], "created_at")
    _require(snapshot_time >= manifest_time, "snapshot predates manifest creation")
    snapshot = {
        "schema": "xbits.security.run-snapshot/v1",
        "phase": phase,
        "captured_at": captured_at,
        "manifest_sha256": manifest_sha256(manifest),
        "manifest": copy.deepcopy(manifest),
    }
    _schema_validate(snapshot, SNAPSHOT_SCHEMA_PATH, "run snapshot")
    return snapshot


def _validate_snapshot(snapshot: Mapping[str, Any]) -> None:
    _schema_validate(snapshot, SNAPSHOT_SCHEMA_PATH, "run snapshot")
    snapshot_time = _timestamp(snapshot["captured_at"], "snapshot.captured_at")
    validate_run_manifest(snapshot["manifest"])
    _require(snapshot_time >= _timestamp(snapshot["manifest"]["created_at"], "manifest.created_at"), "snapshot predates manifest creation")
    expected = manifest_sha256(snapshot["manifest"])
    _require(snapshot["manifest_sha256"] == expected, "snapshot manifest_sha256 does not match its manifest")


def verify_snapshot_pair(start: Mapping[str, Any], close: Mapping[str, Any]) -> str:
    _validate_snapshot(start)
    _validate_snapshot(close)
    _require(start["phase"] == "start", "first snapshot must be the start snapshot")
    _require(close["phase"] == "close", "second snapshot must be the close snapshot")
    _require(start["manifest"] == close["manifest"], "run manifest drifted between start and close")
    _require(start["manifest_sha256"] == close["manifest_sha256"], "run manifest digest drifted between start and close")
    started = _timestamp(start["captured_at"], "start.captured_at")
    closed = _timestamp(close["captured_at"], "close.captured_at")
    _require(started <= closed, "close snapshot predates the start snapshot")
    return close["manifest_sha256"]


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(value) + b"\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate", help="validate one immutable run manifest")
    validate_parser.add_argument("--manifest", type=Path, required=True)

    pair_parser = subparsers.add_parser("validate-pair", help="validate independent online/offline manifests")
    pair_parser.add_argument("--offline", type=Path, required=True)
    pair_parser.add_argument("--online", type=Path, required=True)

    snapshot_parser = subparsers.add_parser("snapshot", help="create a start or close manifest snapshot")
    snapshot_parser.add_argument("--manifest", type=Path, required=True)
    snapshot_parser.add_argument("--phase", choices=("start", "close"), required=True)
    snapshot_parser.add_argument("--captured-at", required=True)
    snapshot_parser.add_argument("--output", type=Path, required=True)

    verify_parser = subparsers.add_parser("verify-snapshots", help="require identical start and close manifests")
    verify_parser.add_argument("--start", type=Path, required=True)
    verify_parser.add_argument("--close", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            manifest = _load_json(args.manifest, "run manifest")
            validate_run_manifest(manifest)
            print(f"PASS run-manifest {manifest_sha256(manifest)}")
            return 0
        if args.command == "validate-pair":
            offline = _load_json(args.offline, "offline run manifest")
            online = _load_json(args.online, "online run manifest")
            validate_run_pair(offline, online)
            print(f"PASS run-pair offline={offline['run_id']} online={online['run_id']}")
            return 0
        if args.command == "snapshot":
            manifest = _load_json(args.manifest, "run manifest")
            snapshot = create_snapshot(manifest, args.phase, args.captured_at)
            _write_json(args.output, snapshot)
            print(f"PASS snapshot {args.phase} {snapshot['manifest_sha256']}")
            return 0
        if args.command == "verify-snapshots":
            start = _load_json(args.start, "start snapshot")
            close = _load_json(args.close, "close snapshot")
            digest = verify_snapshot_pair(start, close)
            print(f"PASS snapshots {digest}")
            return 0
    except RunManifestError as exc:
        print(f"FAIL run-manifest: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
