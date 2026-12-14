"""Load and bind the frozen security contract as deterministic build inputs.

The frozen contract remains outside the application repository.  This module
accepts its directory as an explicit input, verifies every path listed by the
bundle's SHA256SUMS, executes the contract validator, and renders the
implementation projection from the schemas and registries themselves.  No
security reason-code, field, invariant, or tier list is copied into source.
"""

from __future__ import annotations

import argparse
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
ARCHITECTURE_HEADING_RE = re.compile(r"^# .*\bv0\.6\s*$")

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
    "invariants": "contract-invariants-v1.json",
    "validator": "contract-validator.py",
    "load_set": "load-set-v4.csv",
}

REQUIRED_BUILD_INPUTS = frozenset(
    {ARCHITECTURE_PATH, *SCHEMA_BINDINGS.values(), *REGISTRY_BINDINGS.values(), *SUPPORT_BINDINGS.values()}
)

EXPECTED_SCHEMA_COUNT = 6
EXPECTED_INVARIANT_COUNT = 39
EXPECTED_SECURITY_REASON_COUNT = 35
EXPECTED_METRIC_REASON_COUNT = 13
EXPECTED_LOCATOR_REASON_COUNT = 6
EXPECTED_FIELD_PATTERN_COUNT = 19
EXPECTED_TIER_COUNT = 3
EXPECTED_LOAD_SET_ROWS = 2_532
EXPECTED_SELF_TEST = "PASS self-test:71-negative-cases"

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
    schemas: Mapping[str, Mapping[str, Any]]
    registries: Mapping[str, Mapping[str, Any]]
    projection: ContractProjection
    sums_sha256: str
    bundle_sha256: str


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
    package_parent = root.resolve().parent
    if target != root.resolve() and not target.is_relative_to(package_parent):
        raise ContractBundleError(f"manifest path escapes the package parent: {logical_name}")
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
    ordered = tuple(FileRecord(name, records[name]) for name in sorted(records))
    return ordered, sha256_file(sums_path)


def _validate_architecture(root: Path) -> None:
    path = _safe_bundle_path(root, ARCHITECTURE_PATH)
    try:
        first_line = path.read_text(encoding="utf-8").splitlines()[0]
    except (OSError, UnicodeError, IndexError) as exc:
        raise ContractBundleError(f"cannot read architecture heading: {exc}") from exc
    _require(ARCHITECTURE_HEADING_RE.match(first_line) is not None, "architecture heading does not bind v0.6")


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


def _validate_frozen_registries(registries: Mapping[str, Mapping[str, Any]]) -> str:
    expected_schemas = {
        "reason": "xbits.reason-codes/v1",
        "runtime": "xbits.runtime-reason-codes/v1",
        "field": "xbits.field-registry/v1",
        "threshold": "xbits.security-threshold-registry/v1",
        "artifact": "xbits.security-artifact-registry/v1",
    }
    timestamps: set[str] = set()
    for name, expected_schema in expected_schemas.items():
        registry = registries[name]
        _require(registry.get("schema") == expected_schema, f"unexpected {name} registry schema")
        _require(registry.get("status") == "frozen", f"{name} registry is not frozen")
        timestamp = registry.get("frozen_at")
        _require(isinstance(timestamp, str) and timestamp.endswith("Z"), f"{name} registry lacks a UTC frozen_at")
        timestamps.add(timestamp)

    invariants = registries["invariants"]
    _require(invariants.get("schema") == "xbits.contract-invariants/v1", "unexpected invariant registry schema")
    _require(invariants.get("status") == "frozen", "invariant registry is not frozen")
    invariant_timestamp = invariants.get("frozen_at")
    _require(isinstance(invariant_timestamp, str) and invariant_timestamp.endswith("Z"), "invariant registry lacks a UTC frozen_at")
    timestamps.add(invariant_timestamp)
    _require(len(timestamps) == 1, "frozen registries do not share one freeze timestamp")
    return next(iter(timestamps))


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
    _require(isinstance(rows, list) and len(rows) == EXPECTED_INVARIANT_COUNT, f"invariant count must be {EXPECTED_INVARIANT_COUNT}")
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


def _validate_artifact_registry(root: Path, artifact: Mapping[str, Any]) -> None:
    load_set = artifact.get("load_set")
    _require(isinstance(load_set, Mapping), "artifact registry load_set must be an object")
    _require(load_set.get("status") == "frozen", "load-set artifact is not frozen")
    _require(load_set.get("rows") == EXPECTED_LOAD_SET_ROWS, f"load-set row count must be {EXPECTED_LOAD_SET_ROWS}")
    digest = load_set.get("sha256")
    _require(isinstance(digest, str) and SHA256_RE.fullmatch(digest) is not None and digest != ZERO_SHA256, "load-set digest is invalid")
    relative = load_set.get("path")
    _require(isinstance(relative, str) and relative == SUPPORT_BINDINGS["load_set"], "load-set path drifted from the bundled artifact")
    target = _safe_bundle_path(root, relative)
    _require(target.is_file(), "load-set artifact is missing")
    _require(sha256_file(target) == digest, "load-set artifact digest does not match its registry binding")
    for name in ("ground_truth", "scenario_manifest"):
        item = artifact.get(name)
        _require(isinstance(item, Mapping), f"artifact registry {name} must be an object")
        _require(item.get("status") in {"pending_external_freeze", "frozen"}, f"artifact registry {name} has an invalid status")
        if item.get("status") == "pending_external_freeze":
            _require(item.get("sha256") is None and item.get("artifact_id") is None, f"pending {name} must not claim an artifact")


def _run_contract_self_test(root: Path) -> None:
    validator_path = root / SUPPORT_BINDINGS["validator"]
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        result = subprocess.run(
            [sys.executable, "-B", str(validator_path), "--self-test"],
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
    _require(EXPECTED_SELF_TEST in output, f"contract validator did not report the M1 baseline: {output}")


def _bundle_digest(sums_sha256: str, records: Iterable[FileRecord]) -> str:
    payload = {
        "sums_sha256": sums_sha256,
        "files": [{"logical_name": item.logical_name, "sha256": item.sha256} for item in records],
    }
    return sha256_bytes(b"xbits.contract-bundle/v1\0" + canonical_json_bytes(payload))


def load_contract_bundle(bundle_dir: Path | str, *, run_self_test: bool = True) -> ContractBundle:
    root = Path(bundle_dir).resolve()
    _require(root.is_dir(), f"contract bundle directory does not exist: {root}")
    records, sums_sha256 = _read_and_verify_sums(root)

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
    tier_names = _validate_threshold_registry(registries["threshold"])
    _validate_artifact_registry(root, registries["artifact"])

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
    if run_self_test:
        _run_contract_self_test(root)

    return ContractBundle(
        root=root,
        records=records,
        schemas=schemas,
        registries=registries,
        projection=projection,
        sums_sha256=sums_sha256,
        bundle_sha256=_bundle_digest(sums_sha256, records),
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


def build_contract_manifest(bundle_dir: Path | str, *, run_self_test: bool = True) -> dict[str, Any]:
    bundle = load_contract_bundle(bundle_dir, run_self_test=run_self_test)
    projection = bundle.projection
    manifest: dict[str, Any] = {
        "schema": "xbits.security.contract-bundle-manifest/v1",
        "status": "ready",
        "architecture": {
            "logical_name": ARCHITECTURE_PATH,
            "version": ARCHITECTURE_VERSION,
            "sha256": next(item.sha256 for item in bundle.records if item.logical_name == ARCHITECTURE_PATH),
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
            "self_test": EXPECTED_SELF_TEST,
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


def verify_manifest_binding(manifest_path: Path | str, bundle_dir: Path | str) -> str:
    path = Path(manifest_path)
    try:
        supplied = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ContractBundleError(f"cannot read supplied contract manifest: {exc}") from exc
    expected = build_contract_manifest(bundle_dir)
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
    verify_parser.add_argument("--output", type=Path)
    verify_parser.add_argument("--generated-types", type=Path)

    manifest_parser = subparsers.add_parser("verify-manifest", help="compare a saved manifest with a bundle")
    manifest_parser.add_argument("--manifest", type=Path, required=True)
    manifest_parser.add_argument("--bundle", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            manifest = build_contract_manifest(args.bundle)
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
            digest = verify_manifest_binding(args.manifest, args.bundle)
            print(f"PASS contract-manifest {digest}")
            return 0
    except ContractBundleError as exc:
        print(f"FAIL contract-bundle: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
