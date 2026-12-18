"""Load and bind the frozen security contract as deterministic build inputs.

The frozen contract remains outside the application repository.  This module
accepts its directory as an explicit input, verifies every path listed by the
bundle's SHA256SUMS, executes the contract validator, and renders the
implementation projection from the schemas and registries themselves.  No
security reason-code, field, invariant, or tier list is copied into Python
source; the run-manifest schema's two policy reason-code constants are
separately checked against this registry-derived projection at runtime.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from jsonschema import Draft202012Validator


class ContractBundleError(RuntimeError):
    """Raised when the frozen contract cannot be bound without drift."""


ARCHITECTURE_PATH = "../item63-engine-data-architecture-v0.6.md"
ARCHITECTURE_VERSION = "v0.6"
CONTRACT_PACKAGE_VERSION = "v0.6.2"
CONTRACT_VERSION_SCHEMA = "xbits.security.contract-version/v1"
SCHEMA_GENERATION = "v1"
RUNTIME_IDENTITY_BINDING = "sha256"
ARCHITECTURE_HEADING_RE = re.compile(r"^# .*\bv0\.6\s*$")
DEFAULT_CONTRACT_PIN_PATH = Path(__file__).with_name("contract-pin.json")
ALLOWED_EXTERNAL_BUNDLE_PATHS = frozenset({ARCHITECTURE_PATH})
FORBIDDEN_BUNDLE_PATHS = frozenset({"../item63-m1-implementation-plan-v0.1.md"})

SCHEMA_BINDINGS: Mapping[str, str] = {
    "event": "security-event-v1.schema.json",
    "metrics": "security-metrics-v1.schema.json",
    "acceptance": "security-acceptance-v1.schema.json",
    "gt_evaluation": "security-gt-evaluation-v1.schema.json",
    "module_objects": "module-objects-v1.schema.json",
    "reason_registry": "reason-codes-v1.schema.json",
}

SCHEMA_IDS: Mapping[str, str] = {
    "event": "urn:xbits:security-event:v1",
    "metrics": "urn:xbits:security-metrics:v1",
    "acceptance": "urn:xbits:security-acceptance:v1",
    "gt_evaluation": "urn:xbits:security-gt-evaluation:v1",
    "module_objects": "urn:xbits:module-objects:v1",
    "reason_registry": "urn:xbits:reason-codes:v1",
}

REGISTRY_BINDINGS: Mapping[str, str] = {
    "reason": "reason-codes-v1.json",
    "runtime": "runtime-reason-codes-v1.json",
    "field": "field-registry-v1.json",
    "threshold": "threshold-registry-v1.json",
    "artifact": "frozen-artifacts-v1.json",
}

SUPPORT_BINDINGS: Mapping[str, str] = {
    "version": "contract-version-v1.json",
    "invariants": "contract-invariants-v1.json",
    "validator": "contract-validator.py",
    "load_set": "load-set-v4.csv",
}

REQUIRED_BUILD_INPUTS = frozenset(
    {ARCHITECTURE_PATH, *SCHEMA_BINDINGS.values(), *REGISTRY_BINDINGS.values(), *SUPPORT_BINDINGS.values()}
)

EXPECTED_SCHEMA_COUNT = 6
EXPECTED_SECURITY_REASON_COUNT = 35
EXPECTED_METRIC_REASON_COUNT = 13
EXPECTED_LOCATOR_REASON_COUNT = 6
EXPECTED_FIELD_PATTERN_COUNT = 20
EXPECTED_TIER_COUNT = 3
ZERO_SHA256 = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUMS_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


@dataclass(frozen=True)
class FileRecord:
    logical_name: str
    sha256: str


@dataclass(frozen=True)
class ContractProjection:
    event_kinds: tuple[str, ...]
    security_reason_codes: tuple[str, ...]
    metric_reason_codes: tuple[str, ...]
    locator_reason_codes: tuple[str, ...]
    field_name_patterns: tuple[str, ...]
    invariant_ids: tuple[str, ...]
    threshold_tiers: tuple[str, ...]


@dataclass(frozen=True)
class ContractBundle:
    root: Path
    records: tuple[FileRecord, ...]
    contract_version: Mapping[str, Any]
    schemas: Mapping[str, Mapping[str, Any]]
    registries: Mapping[str, Mapping[str, Any]]
    projection: ContractProjection
    sums_sha256: str
    bundle_sha256: str
    self_test: Mapping[str, Any] | None


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_bundle_path(root: Path, logical_name: str) -> Path:
    candidate = Path(logical_name)
    if candidate.is_absolute():
        raise ContractBundleError(f"manifest path must be relative: {logical_name}")
    target = (root / candidate).resolve()
    if target != root.resolve() and not target.is_relative_to(root.resolve()):
        if candidate.as_posix() not in ALLOWED_EXTERNAL_BUNDLE_PATHS:
            raise ContractBundleError(f"external manifest path is not allowlisted: {logical_name}")
    return target


def _read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ContractBundleError(f"cannot read {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise ContractBundleError(f"{label} must contain a JSON object")
    return value


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractBundleError(message)


def _load_contract_pin(pin: Path | str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(pin, Mapping):
        value = dict(pin)
    else:
        value = _read_json(Path(pin), "contract pin")
    schema = _read_json(Path(__file__).parent / "schemas" / "contract-pin-v1.schema.json", "contract pin schema")
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        raise ContractBundleError(f"contract pin schema is invalid: {exc}") from exc
    errors = sorted(Draft202012Validator(schema).iter_errors(value), key=lambda error: list(error.path))
    _require(not errors, "contract pin fails its schema: " + "; ".join(error.message for error in errors))
    return value


def _warn_plan_drift(root: Path, pin: Mapping[str, Any]) -> None:
    plan = (root.parent / "item63-m1-implementation-plan-v0.1.md").resolve()
    if plan.is_file():
        actual = sha256_file(plan)
        if actual != pin["plan_sha256"]:
            print(
                "WARNING contract plan digest changed outside bundle identity: "
                f"pinned {pin['plan_sha256']}, actual {actual}",
                file=sys.stderr,
            )


def _read_and_verify_sums(root: Path) -> tuple[tuple[FileRecord, ...], str]:
    sums_path = root / "SHA256SUMS"
    try:
        content = sums_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ContractBundleError(f"cannot read SHA256SUMS: {exc}") from exc

    records: dict[str, str] = {}
    for line_number, line in enumerate(content.splitlines(), start=1):
        if not line:
            raise ContractBundleError(f"blank SHA256SUMS line {line_number}")
        match = SUMS_LINE_RE.fullmatch(line)
        if match is None:
            raise ContractBundleError(f"invalid SHA256SUMS line {line_number}")
        expected, logical_name = match.groups()
        _require(logical_name not in FORBIDDEN_BUNDLE_PATHS, f"path is outside the contract identity: {logical_name}")
        if logical_name in records:
            raise ContractBundleError(f"duplicate manifest path: {logical_name}")
        _require(expected != ZERO_SHA256, f"zero digest is forbidden: {logical_name}")
        target = _safe_bundle_path(root, logical_name)
        _require(target.is_file(), f"manifest entry is missing: {logical_name}")
        actual = sha256_file(target)
        _require(actual == expected, f"digest mismatch for {logical_name}: expected {expected}, got {actual}")
        records[logical_name] = expected

    _require(bool(records), "SHA256SUMS contains no entries")
    missing = sorted(REQUIRED_BUILD_INPUTS - records.keys())
    _require(not missing, "required build inputs are absent from SHA256SUMS: " + ", ".join(missing))
    actual_files = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    }
    actual_files.update(
        logical_name
        for logical_name in ALLOWED_EXTERNAL_BUNDLE_PATHS
        if (root / logical_name).resolve().is_file()
    )
    missing_entries = sorted(actual_files - records.keys())
    stale_entries = sorted(records.keys() - actual_files)
    _require(not missing_entries, "package files are absent from SHA256SUMS: " + ", ".join(missing_entries))
    _require(not stale_entries, "SHA256SUMS names files absent from the package: " + ", ".join(stale_entries))
    ordered = tuple(FileRecord(name, records[name]) for name in sorted(records))
    return ordered, sha256_file(sums_path)


def _validate_architecture(root: Path) -> None:
    path = _safe_bundle_path(root, ARCHITECTURE_PATH)
    try:
        first_line = path.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, UnicodeError, IndexError) as exc:
        raise ContractBundleError(f"cannot read architecture heading: {exc}") from exc
    _require(ARCHITECTURE_HEADING_RE.match(first_line) is not None, "architecture heading does not bind v0.6")


def _validate_contract_version(root: Path, pin: Mapping[str, Any]) -> Mapping[str, Any]:
    version = _read_json(root / SUPPORT_BINDINGS["version"], "contract version")
    _require(version.get("schema") == CONTRACT_VERSION_SCHEMA, "unexpected contract version schema")
    _require(version.get("package_version") == CONTRACT_PACKAGE_VERSION, "contract package version drifted")
    _require(version.get("package_version") == pin.get("package_version"), "contract package version differs from the external pin")
    _require(version.get("architecture_version") == ARCHITECTURE_VERSION, "contract version architecture drifted")
    _require(version.get("schema_generation") == SCHEMA_GENERATION, "contract schema generation drifted")
    _require(version.get("runtime_binding") == RUNTIME_IDENTITY_BINDING, "contract runtime binding must be sha256")
    return version


def _json_pointer(value: Mapping[str, Any], pointer: str) -> Any:
    current: Any = value
    for token in pointer.lstrip("/").split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            if token not in current:
                raise ContractBundleError(f"JSON pointer not found: {pointer}")
            current = current[token]
        elif isinstance(current, Sequence) and not isinstance(current, (str, bytes)):
            try:
                current = current[int(token)]
            except (ValueError, IndexError) as exc:
                raise ContractBundleError(f"JSON pointer not found: {pointer}") from exc
        else:
            raise ContractBundleError(f"JSON pointer traverses a scalar: {pointer}")
    return current


def _strings(value: Any, label: str) -> tuple[str, ...]:
    _require(isinstance(value, list) and all(isinstance(item, str) for item in value), f"{label} must be a string array")
    return tuple(value)


def _validate_frozen_registries(registries: Mapping[str, Mapping[str, Any]]) -> None:
    expected_schemas = {
        "reason": "xbits.reason-codes/v1",
        "runtime": "xbits.runtime-reason-codes/v1",
        "field": "xbits.field-registry/v1",
        "threshold": "xbits.security-threshold-registry/v1",
        "artifact": "xbits.security-artifact-registry/v1",
    }
    for name, expected_schema in expected_schemas.items():
        registry = registries[name]
        _require(registry.get("schema") == expected_schema, f"unexpected {name} registry schema")
        _require(registry.get("status") == "frozen", f"{name} registry is not frozen")
        timestamp = registry.get("frozen_at")
        _require(isinstance(timestamp, str) and timestamp.endswith("Z"), f"{name} registry lacks a UTC frozen_at")

    invariants = registries["invariants"]
    _require(invariants.get("schema") == "xbits.contract-invariants/v1", "unexpected invariant registry schema")
    _require(invariants.get("status") == "frozen", "invariant registry is not frozen")
    invariant_timestamp = invariants.get("frozen_at")
    _require(isinstance(invariant_timestamp, str) and invariant_timestamp.endswith("Z"), "invariant registry lacks a UTC frozen_at")


def _validate_reason_registry(reason: Mapping[str, Any]) -> tuple[str, ...]:
    codes = reason.get("codes")
    _require(isinstance(codes, list), "reason registry codes must be an array")
    _require(len(codes) == EXPECTED_SECURITY_REASON_COUNT, f"security reason count must be {EXPECTED_SECURITY_REASON_COUNT}")
    names = _strings([item.get("code") for item in codes if isinstance(item, Mapping)], "security reason codes")
    _require(len(names) == len(codes), "every security reason must be an object with a code")
    _require(len(set(names)) == len(names), "security reason codes are not unique")
    _require(not any(item.get("status") != "active" for item in codes), "security reason registry contains inactive codes")
    return names


def _validate_runtime_registry(runtime: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    metric_codes = runtime.get("metric_codes")
    locator_codes = runtime.get("locator_codes")
    _require(isinstance(metric_codes, list) and len(metric_codes) == EXPECTED_METRIC_REASON_COUNT, f"metric reason count must be {EXPECTED_METRIC_REASON_COUNT}")
    _require(isinstance(locator_codes, list) and len(locator_codes) == EXPECTED_LOCATOR_REASON_COUNT, f"locator reason count must be {EXPECTED_LOCATOR_REASON_COUNT}")
    metric_names = _strings([item.get("code") for item in metric_codes if isinstance(item, Mapping)], "metric reason codes")
    locator_names = _strings([item.get("code") for item in locator_codes if isinstance(item, Mapping)], "locator reason codes")
    _require(len(metric_names) == len(metric_codes) and len(set(metric_names)) == len(metric_names), "metric reason codes are malformed or duplicated")
    _require(len(locator_names) == len(locator_codes) and len(set(locator_names)) == len(locator_names), "locator reason codes are malformed or duplicated")
    _require(all(name.startswith("M_") for name in metric_names), "metric reason codes must use the M_ namespace")
    _require(all(name.startswith("L_") for name in locator_names), "locator reason codes must use the L_ namespace")
    return metric_names, locator_names


def _validate_field_registry(field: Mapping[str, Any]) -> tuple[str, ...]:
    fields = field.get("fields")
    _require(isinstance(fields, list) and len(fields) == EXPECTED_FIELD_PATTERN_COUNT, f"field pattern count must be {EXPECTED_FIELD_PATTERN_COUNT}")
    patterns = _strings([item.get("name_pattern") for item in fields if isinstance(item, Mapping)], "field name patterns")
    _require(len(patterns) == len(fields) and len(set(patterns)) == len(patterns), "field name patterns are malformed or duplicated")
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ContractBundleError(f"invalid field name pattern {pattern!r}: {exc}") from exc
    return patterns


def _validate_invariants(invariants: Mapping[str, Any]) -> tuple[str, ...]:
    rows = invariants.get("invariants")
    _require(isinstance(rows, list) and bool(rows), "invariant registry must contain at least one invariant")
    ids = _strings([item.get("id") for item in rows if isinstance(item, Mapping)], "invariant ids")
    _require(len(ids) == len(rows) and len(set(ids)) == len(ids), "invariant ids are malformed or duplicated")
    _require(invariants.get("validator") == SUPPORT_BINDINGS["validator"], "invariant registry validator binding drifted")
    return ids


def _validate_threshold_registry(threshold: Mapping[str, Any]) -> tuple[str, ...]:
    tiers = threshold.get("tiers")
    _require(isinstance(tiers, list) and len(tiers) == EXPECTED_TIER_COUNT, f"threshold tier count must be {EXPECTED_TIER_COUNT}")
    names = _strings([item.get("tier") for item in tiers if isinstance(item, Mapping)], "threshold tiers")
    _require(tuple(names) == ("T1", "T2", "T3"), "threshold tiers must be T1, T2, T3 in order")
    by_name = {item["tier"]: item for item in tiers}
    expected = {
        "T1": ("gate", 10, 2, 0.95, 50),
        "T2": ("gate", 50, 10, 0.85, 150),
    }
    for name, (mode, max_fp, max_weekly, min_detection, max_fn) in expected.items():
        item = by_name[name]
        observed = (
            item.get("decision_mode"),
            item.get("max_false_positive_per_mille"),
            item.get("max_absolute_per_week"),
            item.get("min_detection_ratio"),
            item.get("max_false_negative_per_mille"),
        )
        _require(observed == (mode, max_fp, max_weekly, min_detection, max_fn), f"{name} threshold binding drifted")
    t3 = by_name["T3"]
    _require(t3.get("decision_mode") == "observation_only", "T3 must remain observation-only")
    _require(all(t3.get(key) is None for key in ("max_false_positive_per_mille", "min_detection_ratio", "max_false_negative_per_mille", "max_absolute_per_week")), "T3 must not gain numeric gates")
    return names


def _validate_artifact_registry(root: Path, artifact: Mapping[str, Any]) -> tuple[int, tuple[str, ...]]:
    _require(artifact.get("policies") == {
        "nonzero_sha256_required": True,
        "frozen_without_matching_digest_forces_unverified": True,
        "load_set_must_match_registry": True,
    }, "artifact registry policy values drifted")
    load_set = artifact.get("load_set")
    _require(isinstance(load_set, Mapping), "artifact registry load_set must be an object")
    _require(load_set.get("status") == "frozen", "load-set artifact is not frozen")
    declared_rows = load_set.get("rows")
    _require(isinstance(declared_rows, int) and not isinstance(declared_rows, bool) and declared_rows > 0, "load-set registry rows must be a positive integer")
    digest = load_set.get("sha256")
    _require(isinstance(digest, str) and SHA256_RE.fullmatch(digest) is not None and digest != ZERO_SHA256, "load-set digest is invalid")
    relative = load_set.get("path")
    _require(isinstance(relative, str) and relative == SUPPORT_BINDINGS["load_set"], "load-set path drifted from the bundled artifact")
    target = _safe_bundle_path(root, relative)
    _require(target.is_file(), "load-set artifact is missing")
    _require(sha256_file(target) == digest, "load-set artifact digest does not match its registry binding")
    try:
        with target.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            _require(reader.fieldnames is not None and {"sid", "rev"}.issubset(reader.fieldnames), "load-set CSV must contain the frozen sid and rev columns")
            rows = list(reader)
            sids = [row["sid"].strip() for row in rows]
            sid_revisions = [(row["sid"].strip(), row["rev"].strip()) for row in rows]
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ContractBundleError(f"cannot count load-set sids: {exc}") from exc
    _require(all(sids) and len(sids) == len(set(sids)), "load-set sid values must be non-empty and unique")
    _require(len(sid_revisions) == len(set(sid_revisions)), "load-set sid/rev values must be unique")
    _require(declared_rows == len(sids), "load-set registry rows differ from the actual unique sid count")
    frozen_values: dict[str, Mapping[str, Any]] = {}
    for name in ("ground_truth", "scenario_manifest"):
        item = artifact.get(name)
        _require(isinstance(item, Mapping), f"artifact registry {name} must be an object")
        _require(item.get("status") in {"pending_external_freeze", "frozen"}, f"artifact registry {name} has an invalid status")
        if item.get("status") == "pending_external_freeze":
            _require(
                all(item.get(key) is None for key in ("sha256", "artifact_id", "path", "schema_path", "schema_sha256")),
                f"pending {name} must not claim an artifact or schema",
            )
        else:
            artifact_id = item.get("artifact_id")
            frozen_digest = item.get("sha256")
            _require(isinstance(artifact_id, str) and bool(artifact_id.strip()), f"frozen {name} requires a non-empty artifact_id")
            _require(
                isinstance(frozen_digest, str)
                and SHA256_RE.fullmatch(frozen_digest) is not None
                and frozen_digest != ZERO_SHA256,
                f"frozen {name} requires a nonzero sha256",
            )
            schema_digest = item.get("schema_sha256")
            _require(
                isinstance(schema_digest, str)
                and SHA256_RE.fullmatch(schema_digest) is not None
                and schema_digest != ZERO_SHA256,
                f"frozen {name} requires a nonzero schema_sha256",
            )
            targets: list[Path] = []
            for key in ("path", "schema_path"):
                relative = item.get(key)
                _require(isinstance(relative, str) and bool(relative) and not Path(relative).is_absolute(), f"frozen {name} requires a relative {key}")
                target = _safe_bundle_path(root, relative)
                _require(target.is_relative_to(root.resolve()) and target.is_file(), f"frozen {name} {key} is missing or escapes the package")
                targets.append(target)
            _require(sha256_file(targets[0]) == frozen_digest, f"frozen {name} digest does not match current bytes")
            _require(sha256_file(targets[1]) == schema_digest, f"frozen {name} schema digest does not match current bytes")
            artifact_schema = _read_json(targets[1], f"{name} schema")
            try:
                Draft202012Validator.check_schema(artifact_schema)
            except Exception as exc:
                raise ContractBundleError(f"{name} schema fails Draft 2020-12 meta-validation: {exc}") from exc
            artifact_value = _read_json(targets[0], name)
            frozen_values[name] = artifact_value
            artifact_errors = sorted(Draft202012Validator(artifact_schema).iter_errors(artifact_value), key=lambda error: list(error.path))
            _require(not artifact_errors, f"{name} fails its registered schema: " + "; ".join(error.message for error in artifact_errors))
    if "scenario_manifest" in frozen_values:
        source_gt_id = frozen_values["scenario_manifest"].get("source_gt_artifact_id")
        expected_gt_id = artifact["ground_truth"].get("artifact_id")
        _require(source_gt_id == expected_gt_id, "scenario manifest source_gt_artifact_id differs from the frozen ground-truth artifact_id")
    frozen_paths = tuple(
        item[key]
        for name in ("ground_truth", "scenario_manifest")
        for item in (artifact[name],)
        if item.get("status") == "frozen"
        for key in ("path", "schema_path")
    )
    return len(sids), frozen_paths


def _run_contract_self_test(root: Path) -> Mapping[str, Any]:
    validator_path = root / SUPPORT_BINDINGS["validator"]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        result = subprocess.run(
            [sys.executable, "-B", str(validator_path), "--self-test", "--json"],
            cwd=root,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractBundleError(f"contract validator could not run: {exc}") from exc
    output = (result.stdout + result.stderr).strip()
    _require(result.returncode == 0, f"contract validator self-test failed: {output}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ContractBundleError(f"contract validator self-test did not emit structured JSON: {output}") from exc
    _require(isinstance(payload, Mapping) and payload.get("status") == "PASS", f"contract validator self-test status is not PASS: {output}")
    summary = payload.get("self_test")
    _require(isinstance(summary, Mapping), f"contract validator self-test summary is missing: {output}")
    cases = summary.get("cases")
    negative_cases = summary.get("negative_cases")
    positive_cases = summary.get("positive_cases")
    failed = summary.get("failed")
    executed = summary.get("executed")
    executable_invariants = summary.get("invariants")
    _require(isinstance(cases, int) and not isinstance(cases, bool) and cases > 0, "contract validator self-test case count is invalid")
    _require(isinstance(negative_cases, int) and not isinstance(negative_cases, bool) and negative_cases > 0, "contract validator negative-case count is invalid")
    _require(isinstance(positive_cases, int) and not isinstance(positive_cases, bool) and positive_cases > 0, "contract validator positive-case count is invalid")
    _require(cases == negative_cases + positive_cases, "contract validator self-test case counts do not reconcile")
    _require(failed == [], "contract validator self-test reports failed cases")
    _require(isinstance(executed, list) and len(executed) == cases and all(isinstance(item, str) and item for item in executed), "contract validator self-test execution inventory is invalid")
    _require(len(set(executed)) == len(executed), "contract validator self-test execution inventory contains duplicates")
    _require(isinstance(executable_invariants, list) and all(isinstance(item, str) and item for item in executable_invariants), "contract validator self-test invariant inventory is invalid")
    _require(len(set(executable_invariants)) == len(executable_invariants), "contract validator self-test invariant inventory contains duplicates")
    return summary


def _bundle_digest(sums_sha256: str, records: Iterable[FileRecord]) -> str:
    payload = {
        "sums_sha256": sums_sha256,
        "files": [{"logical_name": item.logical_name, "sha256": item.sha256} for item in records],
    }
    return sha256_bytes(b"xbits.contract-bundle/v1\0" + canonical_json_bytes(payload))


def load_contract_bundle(
    bundle_dir: Path | str,
    *,
    run_self_test: bool = True,
    expected_pin: Path | str | Mapping[str, Any] = DEFAULT_CONTRACT_PIN_PATH,
) -> ContractBundle:
    root = Path(bundle_dir).resolve()
    _require(root.is_dir(), f"contract bundle directory does not exist: {root}")
    pin = _load_contract_pin(expected_pin)
    _warn_plan_drift(root, pin)
    records, sums_sha256 = _read_and_verify_sums(root)
    _require(len(records) == pin["file_count"], "contract manifest file count differs from the external contract pin")
    _require(sums_sha256 == pin["sums_sha256"], "SHA256SUMS digest differs from the external contract pin")
    validator_digest = sha256_file(root / SUPPORT_BINDINGS["validator"])
    _require(validator_digest == pin["validator_sha256"], "contract validator digest differs from the external contract pin")
    bundle_digest = _bundle_digest(sums_sha256, records)
    _require(bundle_digest == pin["bundle_sha256"], "contract bundle digest differs from the external contract pin")
    contract_version = _validate_contract_version(root, pin)

    schemas: dict[str, Mapping[str, Any]] = {}
    for name, relative in SCHEMA_BINDINGS.items():
        schema = _read_json(root / relative, f"{name} schema")
        _require(schema.get("$id") == SCHEMA_IDS[name], f"{name} schema id drifted from {SCHEMA_IDS[name]}")
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:  # jsonschema exposes several schema-error types
            raise ContractBundleError(f"{name} schema fails Draft 2020-12 meta-validation: {exc}") from exc
        schemas[name] = schema
    _require(len(schemas) == EXPECTED_SCHEMA_COUNT, f"schema count must be {EXPECTED_SCHEMA_COUNT}")
    _validate_architecture(root)

    registries: dict[str, Mapping[str, Any]] = {}
    for name, relative in REGISTRY_BINDINGS.items():
        registries[name] = _read_json(root / relative, f"{name} registry")
    registries["invariants"] = _read_json(root / SUPPORT_BINDINGS["invariants"], "invariant registry")
    _validate_frozen_registries(registries)

    reason_schema_errors = sorted(
        Draft202012Validator(schemas["reason_registry"]).iter_errors(registries["reason"]),
        key=lambda error: list(error.path),
    )
    _require(not reason_schema_errors, "reason registry fails its schema: " + "; ".join(error.message for error in reason_schema_errors))

    security_reasons = _validate_reason_registry(registries["reason"])
    metric_reasons, locator_reasons = _validate_runtime_registry(registries["runtime"])
    field_patterns = _validate_field_registry(registries["field"])
    invariant_ids = _validate_invariants(registries["invariants"])
    _require(len(invariant_ids) == pin["invariant_count"], "invariant count differs from the external contract pin")
    tier_names = _validate_threshold_registry(registries["threshold"])
    load_set_rows, artifact_paths = _validate_artifact_registry(root, registries["artifact"])
    _require(load_set_rows == pin["load_set_rows"], "load-set row count differs from the external contract pin")
    missing_artifact_paths = sorted(set(artifact_paths) - {item.logical_name for item in records})
    _require(not missing_artifact_paths, "frozen artifact inputs are absent from SHA256SUMS: " + ", ".join(missing_artifact_paths))

    event_kinds = _strings(_json_pointer(schemas["event"], "/properties/event_kind/enum"), "event kind projection")
    schema_reasons = _strings(_json_pointer(schemas["event"], "/$defs/reasonCode/enum"), "event reason projection")
    schema_metric_reasons = _strings(_json_pointer(schemas["metrics"], "/$defs/metricReasonCode/enum"), "metrics reason projection")
    schema_locator_reasons = _strings(_json_pointer(schemas["event"], "/$defs/locatorReasonCode/oneOf/0/enum"), "locator reason projection")
    _require(schema_reasons == security_reasons, "security reason enum differs from the registry")
    _require(schema_metric_reasons == metric_reasons, "metric reason enum differs from the runtime registry")
    _require(schema_locator_reasons == locator_reasons, "locator reason enum differs from the runtime registry")

    projection = ContractProjection(
        event_kinds=event_kinds,
        security_reason_codes=security_reasons,
        metric_reason_codes=metric_reasons,
        locator_reason_codes=locator_reasons,
        field_name_patterns=field_patterns,
        invariant_ids=invariant_ids,
        threshold_tiers=tier_names,
    )
    self_test = _run_contract_self_test(root) if run_self_test else None
    if self_test is not None:
        _require(
            set(self_test["invariants"]) == set(invariant_ids) and len(self_test["invariants"]) == len(invariant_ids),
            "contract validator executable invariants differ from the invariant registry",
        )
        _require(self_test["negative_cases"] == pin["negative_case_count"], "contract validator negative-case count differs from the external contract pin")
        _require(self_test["positive_cases"] == pin["positive_case_count"], "contract validator positive-case count differs from the external contract pin")

    return ContractBundle(
        root=root,
        records=records,
        contract_version=contract_version,
        schemas=schemas,
        registries=registries,
        projection=projection,
        sums_sha256=sums_sha256,
        bundle_sha256=bundle_digest,
        self_test=self_test,
    )


def _schema_summary(bundle: ContractBundle) -> list[dict[str, Any]]:
    return [
        {
            "logical_name": SCHEMA_BINDINGS[name],
            "schema": bundle.schemas[name].get("$id"),
            "title": bundle.schemas[name].get("title"),
        }
        for name in sorted(SCHEMA_BINDINGS)
    ]


def build_contract_manifest(
    bundle_dir: Path | str,
    *,
    run_self_test: bool = True,
    expected_pin: Path | str | Mapping[str, Any] = DEFAULT_CONTRACT_PIN_PATH,
) -> dict[str, Any]:
    bundle = load_contract_bundle(bundle_dir, run_self_test=run_self_test, expected_pin=expected_pin)
    _require(bundle.self_test is not None, "contract manifest requires a completed validator self-test")
    projection = bundle.projection
    manifest: dict[str, Any] = {
        "schema": "xbits.security.contract-bundle-manifest/v1",
        "status": "ready",
        "architecture": {
            "logical_name": ARCHITECTURE_PATH,
            "version": ARCHITECTURE_VERSION,
            "sha256": next(item.sha256 for item in bundle.records if item.logical_name == ARCHITECTURE_PATH),
        },
        "contract_version": {
            "logical_name": SUPPORT_BINDINGS["version"],
            "sha256": next(item.sha256 for item in bundle.records if item.logical_name == SUPPORT_BINDINGS["version"]),
            "package_version": bundle.contract_version["package_version"],
            "architecture_version": bundle.contract_version["architecture_version"],
            "schema_generation": bundle.contract_version["schema_generation"],
            "runtime_binding": bundle.contract_version["runtime_binding"],
        },
        "bundle_sha256": bundle.bundle_sha256,
        "sha256sums_sha256": bundle.sums_sha256,
        "file_count": len(bundle.records),
        "files": [
            {"logical_name": item.logical_name, "sha256": item.sha256}
            for item in bundle.records
        ],
        "schemas": _schema_summary(bundle),
        "registries": {
            name: {
                "logical_name": relative,
                "version": bundle.registries[name].get("registry_version") or bundle.registries[name].get("version"),
            }
            for name, relative in {**REGISTRY_BINDINGS, "invariants": SUPPORT_BINDINGS["invariants"]}.items()
        },
        "projection": {
            "event_kinds": list(projection.event_kinds),
            "security_reason_codes": list(projection.security_reason_codes),
            "metric_reason_codes": list(projection.metric_reason_codes),
            "locator_reason_codes": list(projection.locator_reason_codes),
            "field_name_patterns": list(projection.field_name_patterns),
            "invariant_ids": list(projection.invariant_ids),
            "threshold_tiers": list(projection.threshold_tiers),
        },
        "counts": {
            "schemas": len(bundle.schemas),
            "registries": len(REGISTRY_BINDINGS),
            "invariants": len(projection.invariant_ids),
            "security_reason_codes": len(projection.security_reason_codes),
            "metric_reason_codes": len(projection.metric_reason_codes),
            "locator_reason_codes": len(projection.locator_reason_codes),
            "field_name_patterns": len(projection.field_name_patterns),
            "threshold_tiers": len(projection.threshold_tiers),
        },
        "validator": {
            "logical_name": SUPPORT_BINDINGS["validator"],
            "self_test": {
                "cases": bundle.self_test["cases"],
                "negative_cases": bundle.self_test["negative_cases"],
                "positive_cases": bundle.self_test["positive_cases"],
                "failed": bundle.self_test["failed"],
                "invariants": bundle.self_test["invariants"],
            },
        },
    }
    manifest_schema = _read_json(
        Path(__file__).parent / "schemas" / "contract-bundle-manifest-v1.schema.json",
        "contract bundle manifest schema",
    )
    Draft202012Validator.check_schema(manifest_schema)
    errors = sorted(Draft202012Validator(manifest_schema).iter_errors(manifest), key=lambda error: list(error.path))
    _require(not errors, "generated contract manifest fails its schema: " + "; ".join(error.message for error in errors))
    return manifest


def _render_tuple(name: str, values: Sequence[str]) -> str:
    body = "\n".join(f"    {value!r}," for value in values)
    return f"{name} = (\n{body}\n)\n"


def render_types_module(manifest: Mapping[str, Any]) -> str:
    projection = manifest["projection"]
    sections = [
        '"""Generated implementation projection. Do not edit by hand."""\n',
        f"CONTRACT_BUNDLE_SHA256 = {manifest['bundle_sha256']!r}\n",
        f"CONTRACT_PACKAGE_VERSION = {manifest['contract_version']['package_version']!r}\n",
        f"ARCHITECTURE_SHA256 = {manifest['architecture']['sha256']!r}\n\n",
        _render_tuple("EVENT_KINDS", projection["event_kinds"]),
        "\n",
        _render_tuple("SECURITY_REASON_CODES", projection["security_reason_codes"]),
        "\n",
        _render_tuple("METRIC_REASON_CODES", projection["metric_reason_codes"]),
        "\n",
        _render_tuple("LOCATOR_REASON_CODES", projection["locator_reason_codes"]),
        "\n",
        _render_tuple("FIELD_NAME_PATTERNS", projection["field_name_patterns"]),
        "\n",
        _render_tuple("INVARIANT_IDS", projection["invariant_ids"]),
        "\n",
        _render_tuple("THRESHOLD_TIERS", projection["threshold_tiers"]),
    ]
    return "".join(sections)


def verify_manifest_binding(
    manifest_path: Path | str,
    bundle_dir: Path | str,
    *,
    expected_pin: Path | str | Mapping[str, Any] = DEFAULT_CONTRACT_PIN_PATH,
) -> str:
    path = Path(manifest_path)
    try:
        supplied = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ContractBundleError(f"cannot read supplied contract manifest: {exc}") from exc
    expected = build_contract_manifest(bundle_dir, expected_pin=expected_pin)
    _require(supplied == expected, "supplied contract manifest differs from the frozen bundle projection")
    return str(expected["bundle_sha256"])


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify_parser = subparsers.add_parser("verify", help="verify a frozen bundle and render its projection")
    verify_parser.add_argument("--bundle", type=Path, required=True)
    verify_parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)
    verify_parser.add_argument("--output", type=Path)
    verify_parser.add_argument("--generated-types", type=Path)

    manifest_parser = subparsers.add_parser("verify-manifest", help="compare a saved manifest with a bundle")
    manifest_parser.add_argument("--manifest", type=Path, required=True)
    manifest_parser.add_argument("--bundle", type=Path, required=True)
    manifest_parser.add_argument("--pin", type=Path, default=DEFAULT_CONTRACT_PIN_PATH)

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            manifest = build_contract_manifest(args.bundle, expected_pin=args.pin)
            payload = canonical_json_bytes(manifest) + b"\n"
            if args.output:
                _write_text(args.output, payload.decode("utf-8"))
            if args.generated_types:
                _write_text(args.generated_types, render_types_module(manifest))
            digest = manifest["bundle_sha256"]
            if not args.output and not args.generated_types:
                sys.stdout.buffer.write(payload)
            else:
                print(f"PASS contract-bundle {digest}")
            return 0
        if args.command == "verify-manifest":
            digest = verify_manifest_binding(args.manifest, args.bundle, expected_pin=args.pin)
            print(f"PASS contract-manifest {digest}")
            return 0
    except ContractBundleError as exc:
        print(f"FAIL contract-bundle: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
