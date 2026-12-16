#!/usr/bin/env python3
"""Machine-readable xbits-db overlay/coverage/predicate validator.

This gate deliberately does NOT vendor or reproduce the PR-1 formal overlay,
observation schema, algorithms golden file, or effective field catalog.  It
consumes those artifacts by path (or the advisory overlay v0.3 candidate when
PR-1 has not landed yet) and validates consistency and safety invariants:

- totals/protocol field counts are derived from the machine-readable JSON
  arrays, never from hand-maintained constants;
- missing fields, duplicate fields, or planned/design_ready marked verified are
  rejected;
- field_role must be ``observation``; nullable must be false; db.encrypted is
  forbidden everywhere;
- allowed reason codes are constrained per four-state contract;
- enum fields reject present values outside the frozen enum (including the
  forbidden placeholder ``unknown``);
- applicability predicates are declarative, same-protocol, acyclic, bounded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

STATES = frozenset({"present", "absent", "not_observed", "not_applicable"})
PROTOCOLS = ("postgresql", "mysql", "redis", "mssql", "oracle")
REGISTERED_REASON_CODES = frozenset(
    {
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_OBJECT_MISSING",
        "R_ENCRYPTED_CONTENT",
        "R_OBJECT_TRUNCATED",
        "R_CAPTURE_LOSS",
        "R_REASSEMBLY_INCOMPLETE",
        "R_MALFORMED_RECORD",
        "R_FIELD_DECODE_UNSUPPORTED",
        "R_FIELD_ENUM_UNKNOWN",
        "R_FIELD_STRUCTURALLY_ABSENT",
        "R_FIELD_NOT_APPLICABLE",
    }
)
NOT_OBSERVED_REASONS = frozenset(
    {
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_OBJECT_MISSING",
        "R_ENCRYPTED_CONTENT",
        "R_OBJECT_TRUNCATED",
        "R_CAPTURE_LOSS",
        "R_REASSEMBLY_INCOMPLETE",
        "R_MALFORMED_RECORD",
        "R_FIELD_DECODE_UNSUPPORTED",
        "R_FIELD_ENUM_UNKNOWN",
    }
)
REQUIRED_STRUCTURED_COLUMNS = (
    "canonical_name",
    "field_role",
    "producer",
    "output_location",
    "type",
    "nullable",
    "allowed_states",
    "allowed_reason_codes_per_state",
    "witness_type",
    "scope",
    "applicability_predicate",
    "sensitivity",
    "persistence_boundary",
)
PREDICATE_SCHEMA = "xbits.db-predicate/v1"
PREDICATE_OPS = frozenset({"always", "present", "eq", "in", "and", "or", "not"})
PRODUCERS = frozenset({"zeek_plugin", "zeek_site_script", "db_adapter_derived"})
WITNESS_TYPES = frozenset(
    {"wire_field", "derived_protocol_state", "count_only", "hash_only", "none"}
)
SCOPES = frozenset({"session", "statement", "result"})
SENSITIVITIES = frozenset({"none", "low", "medium", "high"})
LEGACY_SENSITIVITY_MAP = {"无": "none", "低": "low", "中": "medium", "高": "high"}
PERSISTENCE_BOUNDARIES = frozenset(
    {
        "event_field",
        "hash_only",
        "count_or_code_only",
        "redacted_form_only",
        "normalized_template_no_literals",
        "identifier_truncate_no_secret",
    }
)
VERIFIED_STRINGS = frozenset({"verified", "complete", "delivered", "implemented"})
PLANNED_STRINGS = frozenset(
    {"planned", "design_ready", "design_ready_pending_implementation", "pending", "not_started"}
)
FORBIDDEN_PLACEHOLDER_ENUMS = {
    "error_phase": frozenset({"unknown"}),
}


class Finding(dict):
    def __init__(self, kind: str, message: str, *, path: str = "", field: str = "") -> None:
        super().__init__(kind=kind, message=message)
        if path:
            self["path"] = path
        if field:
            self["field"] = field


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _as_field_list(container: Any) -> list[Mapping[str, Any]]:
    if isinstance(container, list):
        return [item for item in container if isinstance(item, Mapping)]
    if isinstance(container, Mapping):
        out: list[Mapping[str, Any]] = []
        for key, value in container.items():
            if isinstance(value, Mapping):
                item = dict(value)
                item.setdefault("canonical_name", key)
                out.append(item)
            elif isinstance(value, str):
                out.append({"canonical_name": key, "delivery_state": value})
        return out
    return []


def extract_overlay_fields(overlay: Mapping[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Return protocol -> field entries plus declared metadata.

    Supports the advisory v0.3 overlay structure and the PR-1 effective/catalog
    style without defining a second schema.
    """

    protocols: dict[str, list[dict[str, Any]]] = {proto: [] for proto in PROTOCOLS}
    declaration: dict[str, Any] = {}
    raw_protocols = overlay.get("protocols")
    if isinstance(raw_protocols, Mapping):
        for proto, value in raw_protocols.items():
            entries: list[dict[str, Any]] = []
            if isinstance(value, Mapping):
                if "fields" in value:
                    entries = [dict(item) for item in _as_field_list(value.get("fields"))]
                elif "effective_fields" in value:
                    entries = [dict(item) for item in _as_field_list(value.get("effective_fields"))]
                if "overlay_must_fields" in value and isinstance(value["overlay_must_fields"], list):
                    declaration.setdefault("protocol_must_fields", {})[proto] = list(value["overlay_must_fields"])
                for key in ("overlay_field_count", "overlay_must_count", "overlay_should_count"):
                    if key in value:
                        declaration.setdefault("protocol_counts", {}).setdefault(proto, {})[key] = value[key]
            elif isinstance(value, list):
                entries = [dict(item) for item in _as_field_list(value)]
            for item in entries:
                item.setdefault("_protocol", proto)
            protocols[proto] = entries
    else:
        # Top-level effective field array/object: group by canonical prefix.
        for key in ("effective_fields", "fields", "field_coverage", "catalog"):
            if key in overlay:
                entries = _as_field_list(overlay.get(key))
                if entries:
                    for item in entries:
                        name = str(item.get("canonical_name", ""))
                        proto = name.split(".", 1)[0]
                        if proto in protocols:
                            item = dict(item)
                            item.setdefault("_protocol", proto)
                            protocols[proto].append(item)
                    break
    if "totals" in overlay and isinstance(overlay["totals"], Mapping):
        declaration["totals"] = dict(overlay["totals"])
    if "base_catalog" in overlay and isinstance(overlay["base_catalog"], Mapping):
        declaration["base_catalog"] = dict(overlay["base_catalog"])
    if "base_catalog_sha256" in overlay:
        declaration["base_catalog_sha256"] = overlay["base_catalog_sha256"]
    if "pre_encryption_preserved_fields" in overlay:
        declaration["pre_encryption_preserved_fields"] = overlay["pre_encryption_preserved_fields"]
    if "semantics_decisions" in overlay:
        declaration["semantics_decisions"] = overlay["semantics_decisions"]
    return protocols, declaration


def _collect_key_values(obj: Any, target_key: str) -> list[Any]:
    found: list[Any] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if key == target_key:
                found.append(value)
            found.extend(_collect_key_values(value, target_key))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_key_values(item, target_key))
    return found


def _wildcard_keys(obj: Any, target: str = "db.encrypted") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if key == target:
                hits.append(target)
            hits.extend(_wildcard_keys(value, target))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_wildcard_keys(item, target))
    return hits


def validate_predicate(
    predicate: Any,
    *,
    protocol: str,
    field_name: str,
    fields_by_name: Mapping[str, Mapping[str, Any]],
    path: str,
    refs_graph: dict[str, set[str]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    def err(kind: str, message: str) -> None:
        findings.append(Finding(kind, message, path=path, field=field_name))

    if not isinstance(predicate, Mapping):
        err("predicate_invalid", "applicability_predicate must be an object")
        return findings
    if predicate.get("schema") not in (None, PREDICATE_SCHEMA):
        err("predicate_schema", f"unexpected predicate schema {predicate.get('schema')!r}")
    node_count = 0
    refs: dict[str, set[str]] = refs_graph if refs_graph is not None else {}

    def walk(node: Any, depth: int, owner: str) -> None:
        nonlocal node_count
        if depth > 8:
            err("predicate_depth", f"predicate nesting depth exceeds 8 at {owner}")
            return
        if not isinstance(node, Mapping):
            err("predicate_node", f"predicate node at {owner} must be an object")
            return
        node_count += 1
        if node_count > 32:
            err("predicate_size", "predicate total node count exceeds 32")
            return
        op = node.get("op")
        if op not in PREDICATE_OPS:
            err("predicate_op", f"unsupported predicate op {op!r} at {owner}")
            return
        allowed_keys = {
            "always": {"op"},
            "present": {"op", "field"},
            "eq": {"op", "field", "value"},
            "in": {"op", "field", "values"},
            "and": {"op", "args", "schema"},
            "or": {"op", "args", "schema"},
            "not": {"op", "arg", "schema"},
        }[str(op)]
        extra = set(node.keys()) - allowed_keys - {"schema"}
        if extra:
            err("predicate_extra_keys", f"predicate op {op!r} has unsupported keys {sorted(extra)}")
        if op == "always":
            return
        if op in ("present", "eq", "in"):
            target = node.get("field")
            if not isinstance(target, str) or target not in fields_by_name:
                err("predicate_unknown_field", f"predicate references unregistered field {target!r}")
                return
            if not target.startswith(protocol + "."):
                err("predicate_cross_protocol", f"predicate references other protocol field {target!r}")
            if target == field_name:
                err("predicate_self_reference", "predicate must not reference its own field")
            refs.setdefault(field_name, set()).add(target)
            target_spec = fields_by_name[target]
            if op == "present":
                return
            if op == "eq":
                if "value" not in node or isinstance(node.get("value"), (dict, list)) or node.get("value") is None:
                    err("predicate_value", "eq predicate requires bool|string|int value")
                    return
                values = [node["value"]]
            else:
                values = node.get("values")
                if not isinstance(values, list) or not values:
                    err("predicate_values", "in predicate requires non-empty values array")
                    return
                if any(isinstance(v, (dict, list)) or v is None for v in values):
                    err("predicate_values_type", "in predicate values must be bool|string|int")
                    return
            enum_values = target_spec.get("enum")
            for value in values:
                if isinstance(value, str) and len(value) > 128:
                    err("predicate_string_limit", "predicate string constant exceeds 128 characters")
                if isinstance(enum_values, list) and value not in enum_values:
                    err("predicate_enum_value", f"predicate value {value!r} not in {target!r} enum")
                if target_spec.get("python_kind") == "boolean" and not isinstance(value, bool):
                    err("predicate_type", f"predicate value {value!r} not boolean for {target!r}")
                if target_spec.get("python_kind") == "integer" and (
                    not isinstance(value, int) or isinstance(value, bool)
                ):
                    err("predicate_type", f"predicate value {value!r} not integer for {target!r}")
                if target_spec.get("python_kind") == "string" and not isinstance(value, str):
                    err("predicate_type", f"predicate value {value!r} not string for {target!r}")
            return
        if op in ("and", "or"):
            args = node.get("args")
            if not isinstance(args, list) or not args:
                err("predicate_args", f"{op} predicate requires non-empty args")
                return
            for idx, child in enumerate(args):
                walk(child, depth + 1, f"{owner}.{op}[{idx}]")
            return
        if op == "not":
            arg = node.get("arg")
            if not isinstance(arg, Mapping):
                err("predicate_arg", "not predicate requires single arg object")
                return
            walk(arg, depth + 1, f"{owner}.not")

    walk(predicate, 0, field_name)
    # Detect cycles in reference graph for this protocol.
    visiting: set[str] = set()
    visited: set[str] = set()

    def has_cycle(node: str) -> bool:
        if node in visiting:
            return True
        if node in visited:
            return False
        visiting.add(node)
        for nxt in refs.get(node, ()):
            if has_cycle(nxt):
                return True
        visiting.remove(node)
        visited.add(node)
        return False

    for node in list(refs):
        if has_cycle(node):
            err("predicate_cycle", f"predicate field reference cycle involving {node!r}")
            break
    return findings


def validate_field_entry(
    entry: Mapping[str, Any],
    *,
    protocol: str,
    path: str,
    strict_structured: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    name = str(entry.get("canonical_name", ""))
    if not name:
        return [Finding("field_missing_name", "field entry lacks canonical_name", path=path)]
    if name == "db.encrypted" or name.startswith("db."):
        findings.append(Finding("forbidden_field", "db.encrypted/db.* is not a registered DB field", path=path, field=name))
        if name == "db.encrypted":
            findings.append(Finding("forbidden_db_encrypted", "db.encrypted must not appear in catalog/overlay", path=path, field=name))
    if not name.startswith(protocol + "."):
        findings.append(Finding("field_protocol_prefix", f"canonical_name {name!r} does not match protocol {protocol!r}", path=path, field=name))
    kind = entry.get("python_kind")
    if kind == "enum":
        enum_values = entry.get("enum")
        if not isinstance(enum_values, list) or not enum_values:
            if strict_structured or "enum" in entry:
                findings.append(Finding("enum_missing", "enum field has no frozen enum value list", path=path, field=name))
        else:
            if len(set(map(str, enum_values))) != len(enum_values):
                findings.append(Finding("enum_duplicate", "enum contains duplicates", path=path, field=name))
            short = name.split(".")[-1]
            forbidden = FORBIDDEN_PLACEHOLDER_ENUMS.get(short)
            if forbidden and forbidden.intersection(map(str, enum_values)):
                findings.append(
                    Finding("enum_placeholder_forbidden", f"enum {name} must not contain placeholder 'unknown'", path=path, field=name)
                )
    if "field_role" in entry:
        if entry.get("field_role") != "observation":
            findings.append(
                Finding("field_role_non_observation", f"field_role must be observation, got {entry.get('field_role')!r}", path=path, field=name)
            )
    elif strict_structured:
        findings.append(Finding("structured_column_missing", "field_role is required", path=path, field=name))
    if "nullable" in entry and entry.get("nullable") is not False:
        findings.append(Finding("nullable_must_be_false", "nullable must be false for all DB fields", path=path, field=name))
    elif strict_structured and "nullable" not in entry:
        findings.append(Finding("structured_column_missing", "nullable is required", path=path, field=name))
    allowed_states = entry.get("allowed_states")
    if allowed_states is not None:
        if not isinstance(allowed_states, list) or not allowed_states:
            findings.append(Finding("allowed_states_invalid", "allowed_states must be a non-empty list", path=path, field=name))
        else:
            bad = [state for state in allowed_states if state not in STATES]
            if bad:
                findings.append(Finding("allowed_states_unknown", f"unregistered states {bad}", path=path, field=name))
            if "present" not in allowed_states:
                findings.append(Finding("allowed_states_present_missing", "allowed_states must include present", path=path, field=name))
    elif strict_structured:
        findings.append(Finding("structured_column_missing", "allowed_states is required", path=path, field=name))
    reason_map = entry.get("allowed_reason_codes_per_state")
    if reason_map is not None:
        if not isinstance(reason_map, Mapping):
            findings.append(Finding("reason_map_invalid", "allowed_reason_codes_per_state must be an object", path=path, field=name))
        else:
            for state, reasons in reason_map.items():
                if state not in STATES:
                    findings.append(Finding("reason_state_unknown", f"unknown state {state!r} in reason map", path=path, field=name))
                    continue
                if not isinstance(reasons, list):
                    findings.append(Finding("reason_list_invalid", f"reasons for {state} must be a list", path=path, field=name))
                    continue
                for code in reasons:
                    if code not in REGISTERED_REASON_CODES:
                        findings.append(Finding("reason_unregistered", f"unregistered reason code {code!r}", path=path, field=name))
                if state == "present" and reasons:
                    findings.append(Finding("reason_present_nonempty", "present state must not allow reason codes", path=path, field=name))
                if state == "absent" and set(reasons) - {"R_FIELD_STRUCTURALLY_ABSENT"}:
                    findings.append(Finding("reason_absent_invalid", "absent only allows R_FIELD_STRUCTURALLY_ABSENT", path=path, field=name))
                if state == "not_applicable" and set(reasons) - {"R_FIELD_NOT_APPLICABLE"}:
                    findings.append(Finding("reason_not_applicable_invalid", "not_applicable only allows R_FIELD_NOT_APPLICABLE", path=path, field=name))
                if state == "not_observed" and set(reasons) - NOT_OBSERVED_REASONS:
                    findings.append(Finding("reason_not_observed_invalid", "not_observed reason not in registered field-level set", path=path, field=name))
    elif strict_structured:
        findings.append(Finding("structured_column_missing", "allowed_reason_codes_per_state is required", path=path, field=name))
    for column, allowed in (
        ("producer", PRODUCERS),
        ("witness_type", WITNESS_TYPES),
        ("scope", SCOPES),
        ("sensitivity", SENSITIVITIES),
        ("persistence_boundary", PERSISTENCE_BOUNDARIES),
    ):
        if column in entry:
            value = entry[column]
            if column == "sensitivity" and not strict_structured:
                value = LEGACY_SENSITIVITY_MAP.get(value, value)
            if value not in allowed:
                findings.append(Finding(f"{column}_invalid", f"invalid {column} {entry[column]!r}", path=path, field=name))
        elif strict_structured and column not in ("producer",):
            findings.append(Finding("structured_column_missing", f"{column} is required", path=path, field=name))
    if "delivery_state" in entry:
        state = entry["delivery_state"]
        if state in VERIFIED_STRINGS and entry.get("planned") is True:
            findings.append(Finding("planned_marked_verified", "planned field cannot have verified delivery_state", path=path, field=name))
    return findings


def validate_observation_record(record: Mapping[str, Any], fields_by_name: Mapping[str, Mapping[str, Any]]) -> list[Finding]:
    """Validate one sanitized observation/event record against catalog rules."""

    findings: list[Finding] = []

    def walk_forbidden(obj: Any, pointer: str) -> None:
        if isinstance(obj, Mapping):
            for key, value in obj.items():
                if key == "db.encrypted":
                    findings.append(Finding("forbidden_db_encrypted", f"db.encrypted appears at {pointer}/{key}"))
                walk_forbidden(value, f"{pointer}/{key}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                walk_forbidden(item, f"{pointer}/{idx}")

    walk_forbidden(record, "")
    fields = record.get("fields")
    if fields is None and isinstance(record.get("field_states"), Mapping):
        fields = record["field_states"]
    if isinstance(fields, Mapping):
        for name, cell in fields.items():
            if name == "db.encrypted":
                findings.append(Finding("forbidden_db_encrypted", "fields contains db.encrypted", field=name))
                continue
            spec = fields_by_name.get(str(name))
            if spec is None:
                findings.append(Finding("unregistered_field_emitted", f"field {name!r} is not in overlay catalog", field=str(name)))
                continue
            if not isinstance(cell, Mapping):
                findings.append(Finding("cell_invalid", "field cell must be object", field=str(name)))
                continue
            state = cell.get("state")
            value = cell.get("value")
            reason = cell.get("reason_code")
            if state not in STATES:
                findings.append(Finding("cell_state_invalid", f"invalid state {state!r}", field=str(name)))
                continue
            if state == "present":
                if value is None:
                    findings.append(Finding("present_null_value", "present cell value must not be null", field=str(name)))
                if reason is not None:
                    findings.append(Finding("present_reason_nonnull", "present cell reason_code must be null", field=str(name)))
                enum_values = spec.get("enum")
                if isinstance(enum_values, list) and enum_values and value not in enum_values:
                    findings.append(Finding("unknown_enum_present", f"present enum value {value!r} not in frozen enum", field=str(name)))
                if value == "unknown" and isinstance(enum_values, list) and enum_values and "unknown" not in enum_values:
                    findings.append(Finding("unknown_enum_placeholder_present", "present placeholder 'unknown' is forbidden", field=str(name)))
            else:
                if value is not None:
                    findings.append(Finding("missing_state_value_nonnull", f"{state} cell value must be null", field=str(name)))
                if reason not in REGISTERED_REASON_CODES:
                    findings.append(Finding("missing_reason_invalid", f"{state} cell requires registered reason_code", field=str(name)))
                if state == "absent" and reason != "R_FIELD_STRUCTURALLY_ABSENT":
                    findings.append(Finding("absent_reason_invalid", "absent must use R_FIELD_STRUCTURALLY_ABSENT", field=str(name)))
                if state == "not_applicable" and reason != "R_FIELD_NOT_APPLICABLE":
                    findings.append(Finding("not_applicable_reason_invalid", "not_applicable must use R_FIELD_NOT_APPLICABLE", field=str(name)))
                if state == "not_observed" and reason in ("R_FIELD_STRUCTURALLY_ABSENT", "R_FIELD_NOT_APPLICABLE"):
                    findings.append(Finding("not_observed_reason_invalid", f"not_observed cannot use {reason}", field=str(name)))
    return findings


def validate_coverage_map(
    overlay_fields: Mapping[str, Mapping[str, Any]],
    coverage_payload: Any,
    *,
    path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    entries: dict[str, Mapping[str, Any]] = {}
    raw = coverage_payload
    if isinstance(raw, Mapping):
        for key in ("fields", "field_coverage", "coverage", "effective_fields"):
            if key in raw:
                raw = raw[key]
                break
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if isinstance(value, Mapping):
                entry = dict(value)
                entry.setdefault("canonical_name", key)
                entries[str(key)] = entry
            elif isinstance(value, str):
                entries[str(key)] = {"canonical_name": key, "delivery_state": value}
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, Mapping) and item.get("canonical_name"):
                entries[str(item["canonical_name"])] = item
    else:
        return [Finding("coverage_format", "coverage payload has no field map/list", path=path)]
    for name in sorted(set(overlay_fields) - set(entries)):
        findings.append(Finding("coverage_missing_field", f"coverage is missing overlay field {name}", path=path, field=name))
    for name in sorted(set(entries) - set(overlay_fields)):
        if name == "db.encrypted":
            findings.append(Finding("forbidden_db_encrypted", "coverage mentions db.encrypted", path=path, field=name))
        else:
            findings.append(Finding("coverage_unregistered_field", f"coverage has field not in overlay: {name}", path=path, field=name))
    for name, entry in entries.items():
        if name == "db.encrypted":
            findings.append(Finding("forbidden_db_encrypted", "coverage mentions db.encrypted", path=path, field=name))
            continue
        if "field_role" in entry and entry.get("field_role") != "observation":
            findings.append(Finding("field_role_non_observation", "field_role must be observation", path=path, field=name))
        state = entry.get("delivery_state", entry.get("status", entry.get("verification_state")))
        verified_flag = entry.get("verified") is True or entry.get("is_verified") is True
        if isinstance(state, str):
            lowered = state.strip().lower()
            if lowered in PLANNED_STRINGS and verified_flag:
                findings.append(Finding("planned_marked_verified", f"planned/design state {state!r} cannot be verified", path=path, field=name))
            if lowered in PLANNED_STRINGS and entry.get("verified_evidence"):
                findings.append(Finding("planned_marked_verified", "planned state cannot attach verified_evidence", path=path, field=name))
            if lowered in VERIFIED_STRINGS and entry.get("planned") is True:
                findings.append(Finding("planned_marked_verified", "planned flag conflicts with verified state", path=path, field=name))
        if entry.get("planned") is True and verified_flag:
            findings.append(Finding("planned_marked_verified", "planned flag cannot be verified", path=path, field=name))
    return findings


def validate_overlay_file(
    path: Path,
    *,
    baseline_path: Path | None = None,
    strict_structured: bool = False,
    expected_totals: tuple[int, int, int] | None = None,
) -> dict[str, Any]:
    findings: list[Finding] = []
    overlay = _load_json(path)
    if not isinstance(overlay, Mapping):
        return {
            "schema": "xbits.db-coverage-validation-report/v1",
            "status": "fail",
            "overlay_path": str(path),
            "findings": [Finding("overlay_format", "overlay root must be a JSON object", path=str(path))],
        }
    protocols, declaration = extract_overlay_fields(overlay)
    computed: dict[str, Any] = {"protocols": {}, "fields": 0, "must": 0, "should": 0}
    all_fields: dict[str, Mapping[str, Any]] = {}
    per_protocol_entries: dict[str, list[Mapping[str, Any]]] = {}
    for proto in PROTOCOLS:
        entries = protocols.get(proto, [])
        per_protocol_entries[proto] = entries
        must_names = declaration.get("protocol_must_fields", {}).get(proto)
        must_count: int
        if isinstance(must_names, list):
            must_count = len(must_names)
        else:
            must_count = sum(1 for e in entries if e.get("overlay_severity") == "must" or e.get("severity") == "must")
        computed["protocols"][proto] = {
            "fields": len(entries),
            "must": must_count,
            "should": len(entries) - must_count,
        }
        computed["fields"] += len(entries)
        computed["must"] += must_count
        for entry in entries:
            name = str(entry.get("canonical_name", ""))
            if not name:
                findings.append(Finding("field_missing_name", "field entry lacks canonical_name", path=str(path)))
                continue
            if name in all_fields:
                findings.append(Finding("duplicate_field", f"duplicate canonical field {name}", path=str(path), field=name))
            all_fields[name] = entry
            findings.extend(
                validate_field_entry(entry, protocol=proto, path=str(path), strict_structured=strict_structured)
            )
    computed["should"] = computed["fields"] - computed["must"]

    # Cross-check declared totals/counts derived from the machine-readable arrays.
    declared_totals = declaration.get("totals", {})
    if declared_totals:
        for key, computed_key in (("fields", "fields"), ("must_fields", "must"), ("should_fields", "should")):
            if key in declared_totals and int(declared_totals[key]) != computed[computed_key]:
                findings.append(
                    Finding(
                        "totals_mismatch",
                        f"declared totals.{key}={declared_totals[key]} != computed {computed[computed_key]}",
                        path=str(path),
                    )
                )
    for proto, counts in declaration.get("protocol_counts", {}).items():
        if proto not in computed["protocols"]:
            continue
        if "overlay_field_count" in counts and int(counts["overlay_field_count"]) != computed["protocols"][proto]["fields"]:
            findings.append(Finding("protocol_count_mismatch", f"{proto} declared fields count mismatch", path=str(path)))
        if "overlay_must_count" in counts and int(counts["overlay_must_count"]) != computed["protocols"][proto]["must"]:
            findings.append(Finding("protocol_count_mismatch", f"{proto} declared must count mismatch", path=str(path)))
        if "overlay_should_count" in counts and int(counts["overlay_should_count"]) != computed["protocols"][proto]["should"]:
            findings.append(Finding("protocol_count_mismatch", f"{proto} declared should count mismatch", path=str(path)))
    if expected_totals is not None:
        exp_fields, exp_must, exp_should = expected_totals
        if (computed["fields"], computed["must"], computed["should"]) != expected_totals:
            findings.append(
                Finding(
                    "expected_totals_mismatch",
                    f"computed totals {computed['fields']}/{computed['must']}/{computed['should']} != expected {exp_fields}/{exp_must}/{exp_should}",
                    path=str(path),
                )
            )

    # db.encrypted forbidden anywhere in overlay.
    for _ in _wildcard_keys(overlay, "db.encrypted"):
        findings.append(Finding("forbidden_db_encrypted", "db.encrypted must not appear in overlay", path=str(path)))

    # Baseline binding if available.
    base = declaration.get("base_catalog", {})
    base_sha = declaration.get("base_catalog_sha256") or (base.get("sha256") if isinstance(base, Mapping) else None)
    if baseline_path is None:
        candidate = Path(__file__).resolve().parents[2] / "src" / "xbits_ntm" / "db" / "field_catalog_v0.7.json"
        if candidate.is_file():
            baseline_path = candidate
    if baseline_path is not None and baseline_path.is_file():
        actual_sha = _sha256_file(baseline_path)
        if base_sha and base_sha != actual_sha:
            findings.append(
                Finding("baseline_sha_mismatch", f"overlay base catalog sha {base_sha} != actual {actual_sha}", path=str(path))
            )
    elif base_sha:
        findings.append(Finding("baseline_missing", "baseline catalog file is missing for sha binding", path=str(path)))

    # Validate declarative predicates (fields_by_name lookup) with one shared
    # reference graph so cross-field cycles are detected.
    predicate_refs: dict[str, set[str]] = {}
    for proto, entries in per_protocol_entries.items():
        for entry in entries:
            name = str(entry.get("canonical_name", ""))
            if not name:
                continue
            predicate = entry.get("applicability_predicate", entry.get("predicate"))
            if predicate is not None:
                findings.extend(
                    validate_predicate(
                        predicate,
                        protocol=proto,
                        field_name=name,
                        fields_by_name=all_fields,
                        path=str(path),
                        refs_graph=predicate_refs,
                    )
                )
            elif strict_structured:
                findings.append(Finding("structured_column_missing", "applicability_predicate is required", path=str(path), field=name))

    # parse_blind_B must be derived from the ranked not_observed codes minus
    # R_ENCRYPTED_CONTENT, and every copy in the overlay must agree.
    rank_entries = overlay.get("db_reason_code_total_order")
    expected_parse_blind: list[str] | None = None
    if isinstance(rank_entries, list):
        ordered: list[tuple[int, str]] = []
        for item in rank_entries:
            if isinstance(item, Mapping) and isinstance(item.get("rank"), int) and isinstance(item.get("code"), str):
                ordered.append((int(item["rank"]), str(item["code"])))
        ordered.sort()
        expected_parse_blind = [
            code
            for _, code in ordered
            if code
            in {
                "R_ANALYZER_UNAVAILABLE",
                "R_ANALYZER_RECORD_MISSING",
                "R_OBJECT_MISSING",
                "R_OBJECT_TRUNCATED",
                "R_CAPTURE_LOSS",
                "R_REASSEMBLY_INCOMPLETE",
                "R_MALFORMED_RECORD",
                "R_FIELD_DECODE_UNSUPPORTED",
                "R_FIELD_ENUM_UNKNOWN",
            }
        ]
    if expected_parse_blind is None:
        expected_parse_blind = [
            "R_ANALYZER_UNAVAILABLE",
            "R_ANALYZER_RECORD_MISSING",
            "R_OBJECT_MISSING",
            "R_OBJECT_TRUNCATED",
            "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE",
            "R_MALFORMED_RECORD",
            "R_FIELD_DECODE_UNSUPPORTED",
            "R_FIELD_ENUM_UNKNOWN",
        ]
    parse_blind_copies = _collect_key_values(overlay, "parse_blind_B")
    for value in parse_blind_copies:
        if not isinstance(value, list) or [str(x) for x in value] != expected_parse_blind:
            findings.append(
                Finding(
                    "parse_blind_mismatch",
                    f"parse_blind_B must equal 9 ranked parse-blind codes {expected_parse_blind}, got {value!r}",
                    path=str(path),
                )
            )
    if parse_blind_copies and "R_ENCRYPTED_CONTENT" in json.dumps(parse_blind_copies):
        findings.append(Finding("parse_blind_encrypted_forbidden", "R_ENCRYPTED_CONTENT must not be parse_blind", path=str(path)))

    # Pre-encryption preserved fields must reference registered fields (when
    # declared).  Accept both canonical names and protocol-local short names.
    for pre in _collect_key_values(overlay, "pre_encryption_preserved_fields"):
        if not isinstance(pre, Mapping):
            continue
        seen_findings: set[tuple[str, str]] = set()
        for proto, names in pre.items():
            for item in names or []:
                raw_item = str(item)
                field_part = raw_item.split("=", 1)[0]
                canonical = field_part
                if canonical not in all_fields and not canonical.startswith(str(proto) + "."):
                    candidate = f"{proto}.{field_part}"
                    if candidate in all_fields:
                        canonical = candidate
                if canonical not in all_fields:
                    key = (str(proto), raw_item)
                    if key not in seen_findings:
                        seen_findings.add(key)
                        findings.append(
                            Finding("pre_encryption_unknown_field", f"{proto} pre-encryption whitelist references unknown field {raw_item}", path=str(path))
                        )
                elif not canonical.startswith(str(proto) + "."):
                    key = (str(proto), raw_item)
                    if key not in seen_findings:
                        seen_findings.add(key)
                        findings.append(
                            Finding("pre_encryption_cross_protocol", f"{proto} whitelist references {canonical}", path=str(path))
                        )
                elif "=" in raw_item:
                    expected_value = raw_item.split("=", 1)[1]
                    spec = all_fields[canonical]
                    enum_values = spec.get("enum")
                    if isinstance(enum_values, list) and enum_values and expected_value not in enum_values:
                        findings.append(
                            Finding("pre_encryption_enum_value", f"{proto} whitelist value {raw_item!r} not in frozen enum", path=str(path))
                        )

    return {
        "schema": "xbits.db-coverage-validation-report/v1",
        "status": "pass" if not findings else "fail",
        "overlay_path": str(path),
        "computed": computed,
        "field_count": len(all_fields),
        "strict_structured": strict_structured,
        "findings": findings,
    }


def validate_artifacts(
    *,
    overlay: Path | None,
    coverage: Path | None,
    schema_path: Path | None,
    algorithms_path: Path | None,
    baseline: Path | None,
    strict_structured: bool,
    expected_totals: tuple[int, int, int] | None,
) -> dict[str, Any]:
    findings: list[Finding] = []
    overlay_report: dict[str, Any] | None = None
    overlay_fields: dict[str, Mapping[str, Any]] = {}
    if overlay is not None:
        overlay_report = validate_overlay_file(
            overlay,
            baseline_path=baseline,
            strict_structured=strict_structured,
            expected_totals=expected_totals,
        )
        findings.extend(overlay_report["findings"])
        raw = _load_json(overlay)
        protocols, _ = extract_overlay_fields(raw)
        for entries in protocols.values():
            for entry in entries:
                if entry.get("canonical_name"):
                    overlay_fields[str(entry["canonical_name"])] = entry
    if coverage is not None:
        if not overlay_fields:
            findings.append(Finding("coverage_requires_overlay", "coverage validation requires --overlay", path=str(coverage)))
        else:
            payload = _load_json(coverage)
            found = validate_coverage_map(overlay_fields, payload, path=str(coverage))
            findings.extend(found)
            # Also reject db.encrypted/planned-verified nested anywhere in coverage.
            if _wildcard_keys(payload, "db.encrypted"):
                findings.append(Finding("forbidden_db_encrypted", "coverage contains db.encrypted", path=str(coverage)))
    if schema_path is not None:
        if not schema_path.is_file():
            findings.append(Finding("schema_missing", "PR-1 observation schema artifact is missing", path=str(schema_path)))
        else:
            text = schema_path.read_text(encoding="utf-8")
            if "db.encrypted" in text:
                findings.append(Finding("forbidden_db_encrypted", "observation schema mentions db.encrypted", path=str(schema_path)))
            if "xbits.db-observation/v1" not in text:
                findings.append(Finding("schema_id_missing", "observation schema lacks xbits.db-observation/v1 id", path=str(schema_path)))
            for required in ("R_ENCRYPTED_CONTENT", "R_FIELD_ENUM_UNKNOWN", "R_FIELD_DECODE_UNSUPPORTED"):
                if required not in text:
                    findings.append(Finding("schema_reason_codes_missing", f"observation schema lacks required reason code {required}", path=str(schema_path)))
            for required in ("xbits.db-session/v1", "session_key"):
                if required not in text:
                    findings.append(Finding("schema_session_key_missing", f"observation schema lacks required session_key/session evidence token {required}", path=str(schema_path)))
    if algorithms_path is not None:
        if not algorithms_path.is_file():
            findings.append(Finding("algorithms_missing", "PR-1 algorithms golden artifact is missing", path=str(algorithms_path)))
        else:
            payload = _load_json(algorithms_path)
            text = json.dumps(payload, ensure_ascii=False)
            for norm in (
                "sql-template-v1",
                "proc-name-v1",
                "redis-key-v1",
                "redis-script-v1",
                "error-message-v1",
            ):
                if norm not in text:
                    findings.append(Finding("algorithm_missing", f"algorithms artifact lacks {norm}", path=str(algorithms_path)))
            if "golden" not in text.lower() and "vector" not in text.lower():
                findings.append(Finding("golden_vectors_missing", "algorithms artifact lacks golden vectors", path=str(algorithms_path)))
    return {
        "schema": "xbits.db-coverage-validation-report/v1",
        "status": "pass" if not findings else "fail",
        "overlay_report": overlay_report,
        "coverage_path": str(coverage) if coverage else None,
        "schema_path": str(schema_path) if schema_path else None,
        "algorithms_path": str(algorithms_path) if algorithms_path else None,
        "findings": findings,
    }


def _parse_expected_totals(values: list[str] | None) -> tuple[int, int, int] | None:
    if not values:
        return None
    if len(values) != 3:
        raise SystemExit("--expected-totals requires three integers: FIELDS MUST SHOULD")
    return int(values[0]), int(values[1]), int(values[2])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate xbits-db overlay/coverage artifacts")
    parser.add_argument("--overlay", type=Path, help="advisory overlay v0.3 or PR-1 formal overlay/effective catalog JSON")
    parser.add_argument("--coverage", type=Path, help="field-coverage-db-v0.7-r4.json or generic coverage JSON")
    parser.add_argument("--schema", type=Path, help="PR-1 db_observation_v1.schema.json artifact")
    parser.add_argument("--algorithms", type=Path, help="PR-1 db_algorithms_v1.json artifact")
    parser.add_argument("--baseline", type=Path, help="baseline field_catalog_v0.7.json (sha binding)")
    parser.add_argument("--strict-structured", action="store_true", help="require all structured catalog columns (PR-1 effective catalog)")
    parser.add_argument("--expected-totals", nargs=3, metavar=("FIELDS", "MUST", "SHOULD"))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = validate_artifacts(
        overlay=args.overlay,
        coverage=args.coverage,
        schema_path=args.schema,
        algorithms_path=args.algorithms,
        baseline=args.baseline,
        strict_structured=args.strict_structured,
        expected_totals=_parse_expected_totals(args.expected_totals),
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"coverage-validation: {report['status']} "
            f"({len(report['findings'])} findings)"
        )
        if report.get("overlay_report"):
            computed = report["overlay_report"].get("computed", {})
            print(
                "  computed totals: "
                f"{computed.get('fields')} fields / {computed.get('must')} must / {computed.get('should')} should"
            )
            for proto, counts in computed.get("protocols", {}).items():
                print(f"  {proto}: {counts['fields']} fields / {counts['must']} must / {counts['should']} should")
        for finding in report["findings"]:
            loc = finding.get("field") or finding.get("path") or ""
            print(f"  - [{finding['kind']}] {loc}: {finding['message']}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
