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
import re
from typing import Any, Iterable, Mapping

_TOOLS_DIR = Path(__file__).resolve().parent
_TESTS_DIR = _TOOLS_DIR.parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
from lib import normalization as norm  # noqa: E402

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
    "analyzer_version_state",
    "python_kind",
    "delivery_state",
    "overlay_severity",
)
REQUIRED_PRE_ENCRYPTION_FIELDS = {
    "postgresql": frozenset({"ssl_requested", "ssl_negotiated"}),
    "mysql": frozenset(
        {"server_version", "ssl_requested", "capability_flags", "ssl_negotiated"}
    ),
    "redis": frozenset({"tls_detected"}),
    "mssql": frozenset(
        {"tds_version", "prelogin_encryption", "tls_negotiated", "session_encryption"}
    ),
    "oracle": frozenset(
        {
            "native_encryption",
            "tls_negotiated",
            "service_name",
            "sid",
            "username",
            "client_program",
            "client_machine",
            "terminal",
        }
    ),
}
GATE0_BINDINGS_SHA256 = {
    "approval_record": "5a7588dfdc54d5c857d36936150a4165ff8f6254813172c92a701962da72fb95",
    "gate0_doc": "3f8e571eb3091f4ecb4792ab0055d08fd82971948c39378858b5ae92412bb385",
    "gate0_inputs": "baa8b7b070b84c57839f4ab13e4d0f9521515812bd52cd2ef062270b00298f39",
    "v0_3_1_final_decisions": "961ce0619d369024b7292286cfdedf2ba8e417a750982f33aefc84ddcf6c4f55",
}
PYTHON_KINDS = frozenset({"string", "integer", "boolean", "enum"})
REASON_PRECEDENCE = {
    "R_ANALYZER_UNAVAILABLE": 1,
    "R_ANALYZER_RECORD_MISSING": 2,
    "R_OBJECT_MISSING": 3,
    "R_ENCRYPTED_CONTENT": 4,
    "R_OBJECT_TRUNCATED": 5,
    "R_CAPTURE_LOSS": 6,
    "R_REASSEMBLY_INCOMPLETE": 7,
    "R_MALFORMED_RECORD": 8,
    "R_FIELD_DECODE_UNSUPPORTED": 9,
    "R_FIELD_ENUM_UNKNOWN": 10,
    "R_FIELD_STRUCTURALLY_ABSENT": 11,
    "R_FIELD_NOT_APPLICABLE": 12,
}
ALGORITHM_NAMES = (
    "sql-template-v1",
    "proc-name-v1",
    "redis-key-v1",
    "redis-script-v1",
    "error-message-v1",
    "session-key",
)
ALGORITHM_ALIASES = {
    "session-key": "session-key",
    "session-key-v1": "session-key",
    "sql-template-v1": "sql-template-v1",
    "proc-name-v1": "proc-name-v1",
    "redis-key-v1": "redis-key-v1",
    "redis-script-v1": "redis-script-v1",
    "error-message-v1": "error-message-v1",
    "redis-payload-bytes-v1": "redis-payload-bytes-v1",
}
EXTRA_ALGORITHM_NAMES = ("redis-payload-bytes-v1",)
APPROVED_TARGET_TOTALS = {
    "P0": 90,
    "P1": 36,
    "P2": 4,
    "fields": 130,
    "must_fields": 90,
    "should_fields": 40,
}
APPROVED_TARGET_PROTOCOL_COUNTS = {
    "postgresql": {"fields": 27, "must": 17, "should": 10},
    "mysql": {"fields": 26, "must": 20, "should": 6},
    "redis": {"fields": 21, "must": 16, "should": 5},
    "mssql": {"fields": 30, "must": 20, "should": 10},
    "oracle": {"fields": 26, "must": 17, "should": 9},
}
# Frozen v0.3.1 section 6.2 / section 5.2 golden constants bound by the strict
# checker (independent of vectors supplied inside an algorithms artifact).
FROZEN_SQL_SUCCESS = (
    (
        "SELECT * FROM users WHERE id = 42 AND name = 'alice' AND flag = x'deadbeef'",
        "SELECT * FROM users WHERE id = ? AND name = ? AND flag = ?",
        "4441a08254cfa81cb8c9cd38aac02ca3e7d33f2b8348b04c41b832ae861c9895",
    ),
    (
        "select  N'Bob' , 3.14e-2 , 0x1F from t /* c */ where a=1 -- tail\n;",
        "select ? , ? , ? from t where a=?",
        "ec2a434e41291736b4479119bf90aa3d7d29c723244c45483888d3553930264c",
    ),
    (
        "SELECT $$hello 'x'$$, $tag$body$tag$, \"col\" FROM t;",
        "SELECT ?, ?, ? FROM t",
        "b1f1385630b68233093109961abeb18ed981e50cce5fcb93982d5fac641009b9",
    ),
    (
        "SELECT E'it\\'s', b'101', X'0A', .5, 1e+3 FROM t;",
        "SELECT ?, ?, ?, ?, ? FROM t",
        "33282032a428991af940574f39c3b160000408634a5ef289e04a8f78f16647c5",
    ),
    (
        "SELECT * FROM t WHERE name = '张三' AND n = 100;",
        "SELECT * FROM t WHERE name = ? AND n = ?",
        "daa8b81803f9083d01e8fd69358e73ffda6eaff8d9c69ba64bd5b39e62aabdef",
    ),
)
FROZEN_SQL_FAIL = (
    ("SELECT 'unterminated", "R_MALFORMED_RECORD"),
    ("SELECT 1 /* nested /* x */ */", "R_MALFORMED_RECORD"),
    ("SELECT 1 # comment", "R_MALFORMED_RECORD"),
    ("   ;  ", "R_MALFORMED_RECORD"),
)
FROZEN_PROC = (
    ("dbo.sp_GetUser", "dbo.sp_GetUser", "28e46086592d18bcbfe96d3ee5dd9d10ef8a86376244877c748ff47ec8628df9"),
    ("sp_ü", "sp_ü", "5f1e6d70e1ada6fbc1163373d5eebbbdf767ea50c1d508997045b6f4fa929fc0"),
    ("a" * 257, "a" * 256, "02d7160d77e18c6447be80c2e355c7ed4388545271702c50253b0914c65ce5fe"),
)
FROZEN_REDIS_KEY = (
    ("616263", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("00ff", 2, "06eb7d6a69ee19e5fbdf749018d3d2abfa04bcbd1365db312eb86dc7169389b8"),
    ("e4b8ade69687", 6, "72726d8818f693066ceb69afa364218b692e62ea92b385782363780f47529c21"),
)
FROZEN_REDIS_SCRIPT = (
    ("72657475726e2031", "486d9affb60dbb0063b03d8e23a6ccf6364ce203dc3a9f56f20e750eb41ecade"),
    (
        "72656469732e63616c6c2822474554222c204b4559535b315d290a00ff",
        "e0506a33b2b9310d4014364db90f0606926502f4a524ed0524379a14e2c1ec7b",
    ),
)
FROZEN_ERROR_MESSAGE = (
    ("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (
        "70617373776f72642061757468656e7469636174696f6e206661696c656420666f7220757365722022616c69636522",
        "620bac3660f38a98e1f82fd8c142a0281d206fff5a15c4dc7b4ed59e086d3226",
    ),
    (
        "e99499e8afaf3a20e8afade6b395e99499e8afaf",
        "0e8c1ad643d42c02c829b2adbcea0b0c8881f3349687acac6fa03d35bb133130",
    ),
    (
        "4c006f00670069006e0020006600610069006c0065006400200066006f00720020007500730065007200200061006c006900630065002e00",
        "47a41c70bfc704f60675fcf3598ed546817a144077a520c9b9de61a09e513bdf",
    ),
)
FROZEN_SESSION_KEY = (
    (
        ["dbk-v1", "uid", "zeek-probe01", "xbits/db/postgresql", "cap-20261217-a", "C1234567890abcdef"],
        "dbk1:ffa2d3dd8a047caf9c64abe4d3dcbad81ecebd1ef58f91b4f46d6351736891d0",
    ),
    (
        [
            "dbk-v1",
            "tuple",
            "zeek-probe01",
            "xbits/db/postgresql",
            "cap-20261217-a",
            "tcp",
            "10.0.0.1",
            54321,
            "10.0.0.2",
            5432,
            1765950000000000000,
        ],
        "dbk1:c0c74e014c0b04335adf70027b9ec7c128773eb4696ebb9f9771d607b2820b49",
    ),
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


def _repo_baseline_field_specs() -> dict[str, Mapping[str, Any]]:
    baseline_path = Path(__file__).resolve().parents[4] / "src" / "xbits_ntm" / "db" / "field_catalog_v0.7.json"
    try:
        if not baseline_path.is_file():
            return {}
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    specs: dict[str, Mapping[str, Any]] = {}
    for protocol_spec in data.get("protocols", {}).values():
        if not isinstance(protocol_spec, Mapping):
            continue
        for field in protocol_spec.get("fields", []) or []:
            if isinstance(field, Mapping) and field.get("canonical_name"):
                specs[str(field["canonical_name"])] = field
    return specs


def _extract_protocol_fields(proto: str, value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [dict(item) for item in _as_field_list(value)]
    if not isinstance(value, Mapping):
        return []
    if "fields" in value:
        return [dict(item) for item in _as_field_list(value.get("fields"))]
    if "effective_fields" in value:
        return [dict(item) for item in _as_field_list(value.get("effective_fields"))]
    # PR-1 additive overlay shape: metadata_patch (baseline fields) +
    # field_additions (new fields).  Fields are merged for effective checks;
    # immutable baseline columns omitted by metadata_patch are filled from the
    # immutable baseline catalog, and severity is derived from priority.
    additions = value.get("field_additions")
    metadata_patch = value.get("metadata_patch")
    if additions is None and metadata_patch is None:
        return []
    entries: list[dict[str, Any]] = []
    for item in _as_field_list(additions if additions is not None else []):
        entry = dict(item)
        entries.append(entry)
    if isinstance(metadata_patch, Mapping):
        for name, patch in metadata_patch.items():
            if isinstance(patch, Mapping):
                entry = dict(patch)
                entry.setdefault("canonical_name", str(name))
                entries.append(entry)
            elif isinstance(patch, str):
                entries.append({"canonical_name": str(name), "delivery_state": patch})
    elif isinstance(metadata_patch, list):
        for item in _as_field_list(metadata_patch):
            entries.append(dict(item))
    must_names_raw = value.get("overlay_must_fields", value.get("must_fields"))
    must_names = set(str(x) for x in must_names_raw) if isinstance(must_names_raw, list) else set()
    baseline_specs = _repo_baseline_field_specs()
    for entry in entries:
        name = str(entry.get("canonical_name", ""))
        base = baseline_specs.get(name)
        if isinstance(entry.get("type"), Mapping):
            type_map = entry["type"]
            if "enum" not in entry and isinstance(type_map.get("enum"), list):
                entry["enum"] = list(type_map["enum"])
            if "min" not in entry and isinstance(type_map.get("min"), int):
                entry["min"] = type_map["min"]
            if "max" not in entry and isinstance(type_map.get("max"), int):
                entry["max"] = type_map["max"]
        if base:
            if "python_kind" not in entry:
                entry["python_kind"] = base.get("python_kind")
            for immutable_key in ("source_spec_name", "spec_type", "value_kind"):
                if immutable_key not in entry and immutable_key in base:
                    entry[immutable_key] = base.get(immutable_key)
        explicit = entry.get("overlay_severity", entry.get("severity"))
        priority = entry.get("priority", entry.get("overlay_priority"))
        derived_from_priority = None
        if priority == "P0":
            derived_from_priority = "must"
        elif priority in ("P1", "P2"):
            derived_from_priority = "should"
        if explicit in ("must", "should") and derived_from_priority and explicit != derived_from_priority:
            entry["_severity_priority_conflict"] = {
                "explicit": explicit,
                "priority": priority,
            }
        derived = explicit if explicit in ("must", "should") else derived_from_priority
        if derived is None and must_names:
            derived = "must" if name in must_names else "should"
        if "overlay_severity" not in entry and derived in ("must", "should"):
            entry["overlay_severity"] = derived
        if "severity" not in entry and derived in ("must", "should"):
            entry["severity"] = derived
    return entries


def extract_overlay_fields(overlay: Mapping[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Return protocol -> merged field entries plus declared metadata.

    Supports advisory v0.3.x overlay shapes, PR-1 additive overlay shape
    (metadata_patch + field_additions), and PR-1 effective-catalog shape
    (fields list) without defining a second schema.
    """

    protocols: dict[str, list[dict[str, Any]]] = {proto: [] for proto in PROTOCOLS}
    declaration: dict[str, Any] = {}
    raw_protocols = overlay.get("protocols")
    if isinstance(raw_protocols, Mapping):
        for proto, value in raw_protocols.items():
            entries = _extract_protocol_fields(str(proto), value)
            for item in entries:
                item.setdefault("_protocol", proto)
            protocols[proto] = entries
            if isinstance(value, Mapping):
                must_names = value.get("overlay_must_fields", value.get("must_fields"))
                if isinstance(must_names, list):
                    declaration.setdefault("protocol_must_fields", {})[proto] = list(must_names)
                for key in ("overlay_field_count", "overlay_must_count", "overlay_should_count"):
                    if key in value:
                        declaration.setdefault("protocol_counts", {}).setdefault(proto, {})[key] = value[key]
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


def _find_db_encrypted_paths(obj: Any, pointer: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            child = f"{pointer}/{key}"
            if key == "db.encrypted":
                hits.append(child)
            if value == "db.encrypted":
                hits.append(child + "[value]")
            hits.extend(_find_db_encrypted_paths(value, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_db_encrypted_paths(item, f"{pointer}/{idx}"))
    return hits


def _find_planned_verified_paths(obj: Any, pointer: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, Mapping):
        planned_flag = obj.get("planned") is True
        verified_flag = obj.get("verified") is True or obj.get("is_verified") is True
        state_raw = obj.get(
            "delivery_state", obj.get("status", obj.get("verification_state"))
        )
        state = state_raw.strip().lower() if isinstance(state_raw, str) else None
        verified_evidence = bool(obj.get("verified_evidence"))
        if (
            (planned_flag and (verified_flag or state in VERIFIED_STRINGS or verified_evidence))
            or (state in PLANNED_STRINGS and (verified_flag or verified_evidence))
            or (state in VERIFIED_STRINGS and planned_flag)
        ):
            hits.append(pointer or "/")
        for key, value in obj.items():
            hits.extend(_find_planned_verified_paths(value, f"{pointer}/{key}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_planned_verified_paths(item, f"{pointer}/{idx}"))
    return hits


def _algo_vectors_from_container(container: Any) -> list[Mapping[str, Any]]:
    if isinstance(container, list):
        return [item for item in container if isinstance(item, Mapping)]
    if not isinstance(container, Mapping):
        return []
    vectors: list[Mapping[str, Any]] = []
    for key, value in container.items():
        if not isinstance(value, list):
            continue
        if (
            key in {"golden_vectors", "vectors", "cases", "examples", "test_vectors", "vectors_golden", "tests"}
            or key.endswith("_vectors")
        ):
            vectors.extend(item for item in value if isinstance(item, Mapping))
    if vectors:
        return vectors
    for key in ("golden_vectors", "vectors", "cases", "examples"):
        value = container.get(key)
        if isinstance(value, Mapping):
            nested = [v for v in value.values() if isinstance(v, Mapping)]
            if nested:
                return nested
    return []


def _collect_algorithm_vectors(payload: Any) -> dict[str, list[Mapping[str, Any]]]:
    found: dict[str, list[Mapping[str, Any]]] = {
        name: [] for name in list(ALGORITHM_NAMES) + list(EXTRA_ALGORITHM_NAMES)
    }

    def canonical(name: Any) -> str | None:
        if not isinstance(name, str):
            return None
        mapped = ALGORITHM_ALIASES.get(name)
        if mapped in found:
            return mapped
        return name if name in found else None

    def add(name: str, value: Any) -> None:
        if isinstance(value, list):
            found[name].extend(item for item in value if isinstance(item, Mapping))
        elif isinstance(value, Mapping):
            vectors = _algo_vectors_from_container(value)
            if vectors:
                found[name].extend(vectors)
            else:
                named = [v for v in value.values() if isinstance(v, Mapping)]
                if named and name == "session-key":
                    found[name].extend(named)
                elif any(
                    key in value
                    for key in (
                        "input",
                        "input_hex",
                        "input_utf16le_hex",
                        "raw_bytes_hex",
                        "key_bytes_hex",
                        "script_bytes_hex",
                        "args",
                        "argv_hex",
                        "reply",
                        "expected",
                        "sha256",
                        "session_key",
                    )
                ):
                    found[name].append(value)

    def walk(obj: Any) -> None:
        if isinstance(obj, Mapping):
            for ident_key in (
                "id",
                "algorithm",
                "norm_version",
                "normalization_version",
                "name",
                "version",
            ):
                ident_raw = obj.get(ident_key)
                ident = canonical(ident_raw)
                if ident is not None and _algo_vectors_from_container(obj):
                    add(ident, obj)
                    break
            for key, value in obj.items():
                key_canonical = canonical(key)
                if key_canonical is not None:
                    add(key_canonical, value)
                walk(value)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(payload)
    return found


def _get_first(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> tuple[str | None, Any]:
    for key in keys:
        if key in mapping:
            return key, mapping[key]
    return None, None


def _verify_sql_vector(vector: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    _, expected_reason = _get_first(
        vector, ("reason_code", "expected_reason_code", "expected_reason", "error")
    )
    _, expected_state = _get_first(vector, ("expected_state", "state"))
    # Decode-failure vectors (invalid/unsupported charset bytes).
    if "bytes_hex" in vector and "charset" in vector:
        try:
            raw = bytes.fromhex(str(vector["bytes_hex"]))
        except ValueError:
            return ["sql-template-v1 decode vector invalid bytes_hex"]
        charset = str(vector.get("charset", "")).upper().replace("_", "-")
        computed_reason = None
        if charset in {"UTF-8", "UTF8"}:
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                computed_reason = "R_MALFORMED_RECORD"
        else:
            computed_reason = "R_FIELD_DECODE_UNSUPPORTED"
        if (
            isinstance(expected_reason, str)
            and expected_reason.startswith("R_")
            and computed_reason != expected_reason
        ):
            issues.append(
                f"sql-template-v1 decode failure {computed_reason} != expected {expected_reason}"
            )
        return issues
    sql_text: str | None = None
    _, value = _get_first(
        vector,
        ("input", "input_sql", "sql", "sql_text", "raw_sql", "input_unicode", "sql_unicode"),
    )
    if isinstance(value, str):
        sql_text = value
    if sql_text is None and "input_code_points" in vector and "input_fill" in vector:
        try:
            sql_text = str(vector["input_fill"]) * int(vector["input_code_points"])
        except (TypeError, ValueError):
            return ["sql-template-v1 overlong vector invalid input_code_points/input_fill"]
    if sql_text is None:
        _, hex_text = _get_first(vector, ("input_hex", "sql_hex", "input_utf8_hex"))
        if isinstance(hex_text, str):
            try:
                sql_text = bytes.fromhex(hex_text).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                issues.append("sql-template-v1 vector has invalid input hex/utf-8")
                return issues
    if not isinstance(sql_text, str):
        issues.append("sql-template-v1 vector lacks Unicode SQL input")
        return issues
    _, exp_template = _get_first(
        vector, ("template", "sql_template", "expected_template", "output", "expected_output")
    )
    _, exp_sha = _get_first(
        vector, ("sha256", "sql_sha256", "expected_sha256", "output_sha256")
    )
    fail_flag = bool(
        vector.get("expected_fail") is True
        or vector.get("should_fail") is True
        or vector.get("fail") is True
        or (isinstance(expected_state, str) and expected_state in {"not_observed", "absent"})
        or (isinstance(expected_reason, str) and expected_reason.startswith("R_"))
        or ("expected_template" in vector and exp_template is None)
    )
    if "expected" in vector and vector["expected"] is None and exp_template is None:
        fail_flag = True
    try:
        result = norm.sql_template_v1(sql_text)
    except norm.NormalizationError as exc:
        if not fail_flag:
            issues.append(f"sql-template-v1 unexpectedly failed with {exc.reason_code}")
        elif isinstance(expected_reason, str) and expected_reason.startswith("R_") and expected_reason != exc.reason_code:
            issues.append(
                f"sql-template-v1 failure reason {exc.reason_code} != expected {expected_reason}"
            )
        if exp_sha not in (None, ""):
            issues.append("sql-template-v1 failure vector must not carry a partial hash")
        return issues
    if fail_flag:
        issues.append("sql-template-v1 expected failure but normalization succeeded")
        return issues
    expected_template = exp_template if isinstance(exp_template, str) else None
    expected_sha = exp_sha if isinstance(exp_sha, str) else None
    if expected_template is None and expected_sha is None:
        issues.append("sql-template-v1 vector has no template or sha256 expectation")
        return issues
    if expected_template is not None and expected_template != result.value:
        issues.append(
            f"sql-template-v1 template mismatch: {result.value!r} != {expected_template!r}"
        )
    computed_sha = norm.sha256_text(str(result.value))
    if expected_sha is not None and expected_sha.lower() != computed_sha:
        issues.append(
            f"sql-template-v1 sha256 mismatch: {computed_sha} != {expected_sha.lower()}"
        )
    return issues


def _verify_proc_name_vector(vector: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    _, expected_sha = _get_first(
        vector, ("sha256", "proc_name_sha256", "expected_sha256", "output_sha256")
    )
    _, expected_name = _get_first(
        vector, ("proc_name", "emitted", "expected_name", "output", "expected_output")
    )
    _, expected_reason = _get_first(
        vector, ("reason_code", "expected_reason_code", "expected_reason", "error")
    )
    if "proc_id" in vector and "expected_reason" in vector:
        if expected_reason != "R_FIELD_DECODE_UNSUPPORTED":
            return [
                f"proc-name-v1 unmapped ProcID expected_reason {expected_reason!r} != R_FIELD_DECODE_UNSUPPORTED"
            ]
        return []
    if "packet_type" in vector and "expected_reason" in vector:
        if expected_reason not in REGISTERED_REASON_CODES:
            return [f"proc-name-v1 negative vector unregistered reason {expected_reason!r}"]
        return []
    hex_key, hex_value = _get_first(
        vector, ("input_utf16le_hex", "utf16le_hex", "proc_name_utf16le_hex", "input_hex")
    )
    if hex_key is not None:
        try:
            raw = bytes.fromhex(hex_value)
        except (ValueError, TypeError):
            issues.append("proc-name-v1 vector has invalid UTF-16LE hex input")
            return issues
        pair = norm.proc_name_from_utf16le(raw)
        field = pair["proc_name"]
        field_sha = pair["proc_name_sha256"]
        if field.state != "present":
            if expected_reason in (None, field.reason_code):
                if expected_sha not in (None, ""):
                    issues.append("proc-name-v1 failure vector must not carry partial sha")
                return issues
            issues.append(
                f"proc-name-v1 decode failure {field.reason_code} != expected {expected_reason}"
            )
            return issues
        computed_name = field.value
        computed_sha = field_sha.value
    else:
        _, text = _get_first(
            vector, ("input", "proc_name_input", "input_text", "name", "text", "unicode")
        )
        if not isinstance(text, str):
            issues.append("proc-name-v1 vector lacks Unicode or UTF-16LE input")
            return issues
        result = norm.proc_name_v1(text)
        if result.state != "present":
            if expected_reason in (None, result.reason_code):
                return issues
            issues.append(
                f"proc-name-v1 failure {result.reason_code} != expected {expected_reason}"
            )
            return issues
        computed_name = result.value
        computed_sha = norm.sha256_text(str(result.value))
    if isinstance(expected_name, str) and expected_name != computed_name:
        issues.append(f"proc-name-v1 emitted name mismatch: {computed_name!r} != {expected_name!r}")
    if isinstance(expected_sha, str):
        if expected_sha.lower() != computed_sha:
            issues.append(f"proc-name-v1 sha256 mismatch: {computed_sha} != {expected_sha.lower()}")
    elif expected_name is None:
        issues.append("proc-name-v1 vector has no name or sha256 expectation")
    return issues


def _extract_bytes(vector: Mapping[str, Any], hex_keys: tuple[str, ...], text_keys: tuple[str, ...]) -> tuple[bytes | None, str | None]:
    key, value = _get_first(vector, hex_keys)
    if key is not None:
        if not isinstance(value, str):
            return None, f"{key} must be hex string"
        try:
            return bytes.fromhex(value), None
        except ValueError:
            return None, f"{key} contains invalid hex"
    key, value = _get_first(vector, text_keys)
    if key is not None:
        if isinstance(value, str):
            return value.encode("utf-8"), None
        return None, f"{key} must be string"
    return None, "vector lacks byte/hex input"


def _verify_redis_key_vector(vector: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    raw, err = _extract_bytes(
        vector,
        ("raw_bytes_hex", "key_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "input_bytes_hex"),
        ("input_utf8", "key", "input"),
    )
    if raw is None:
        return [f"redis-key-v1 vector input invalid: {err}"]
    _, expected_sha = _get_first(
        vector,
        (
            "sha256",
            "key_sha256",
            "expected_key_sha256",
            "expected_sha256",
            "output_sha256",
        ),
    )
    computed = norm.sha256_bytes(raw)
    if not isinstance(expected_sha, str):
        issues.append("redis-key-v1 vector lacks sha256 expectation")
    elif expected_sha.lower() != computed:
        issues.append(f"redis-key-v1 sha256 mismatch: {computed} != {expected_sha.lower()}")
    _, expected_len = _get_first(
        vector,
        ("key_bytes", "expected_key_bytes", "bytes", "length", "len"),
    )
    if isinstance(expected_len, int) and expected_len != len(raw):
        issues.append(f"redis-key-v1 key_bytes mismatch: {len(raw)} != {expected_len}")
    return issues


def _verify_redis_script_vector(vector: Mapping[str, Any]) -> list[str]:
    if vector.get("command") in {"EVALSHA", "EVALSHA_RO"} and "raw_bytes_hex" not in vector and "script_bytes_hex" not in vector:
        if vector.get("expected_state") == "absent" and vector.get("expected_reason") == "R_FIELD_STRUCTURALLY_ABSENT":
            return []
        return ["redis-script-v1 EVALSHA vector must declare absent+R_FIELD_STRUCTURALLY_ABSENT"]
    raw, err = _extract_bytes(
        vector,
        ("raw_bytes_hex", "script_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "script_hex"),
        ("script_utf8", "script", "input_utf8", "input"),
    )
    if raw is None:
        return [f"redis-script-v1 vector input invalid: {err}"]
    _, expected_sha = _get_first(
        vector,
        (
            "sha256",
            "script_sha256",
            "eval_script_sha256",
            "expected_sha256",
            "output_sha256",
        ),
    )
    computed = norm.sha256_bytes(raw)
    if not isinstance(expected_sha, str):
        return ["redis-script-v1 vector lacks sha256 expectation"]
    if expected_sha.lower() != computed:
        return [f"redis-script-v1 sha256 mismatch: {computed} != {expected_sha.lower()}"]
    return []


def _verify_error_message_vector(vector: Mapping[str, Any]) -> list[str]:
    key, hex_value = _get_first(
        vector,
        (
            "raw_bytes_hex",
            "raw_bytes_hex",
            "input_hex",
            "bytes_hex",
            "message_bytes_hex",
            "input_bytes_hex",
        ),
    )
    raw: bytes | None = None
    if key is not None:
        if not isinstance(hex_value, str):
            return ["error-message-v1 hex input must be string"]
        try:
            raw = bytes.fromhex(hex_value)
        except ValueError:
            return ["error-message-v1 hex input invalid"]
    else:
        key, value = _get_first(vector, ("input_utf16le", "utf16le_text"))
        if key is not None and isinstance(value, str):
            raw = value.encode("utf-16-le")
        else:
            key, value = _get_first(vector, ("input_utf8", "input", "message", "text"))
            if key is not None and isinstance(value, str):
                raw = value.encode("utf-8")
    if raw is None:
        return ["error-message-v1 vector lacks byte/text input"]
    _, expected_sha = _get_first(
        vector,
        (
            "sha256",
            "error_message_sha256",
            "expected_sha256",
            "output_sha256",
        ),
    )
    computed = norm.sha256_bytes(raw)
    if not isinstance(expected_sha, str):
        return ["error-message-v1 vector lacks sha256 expectation"]
    if expected_sha.lower() != computed:
        return [f"error-message-v1 sha256 mismatch: {computed} != {expected_sha.lower()}"]
    return []


def _verify_session_key_vector(vector: Mapping[str, Any]) -> list[str]:
    _, expected = _get_first(
        vector, ("session_key", "expected_session_key", "expected", "sha256", "expected_sha256")
    )
    if not isinstance(expected, str):
        return ["session-key vector lacks expected session_key/sha256"]
    method = vector.get("method")
    args = None
    for list_key in ("args", "components", "inputs", "values_list"):
        if isinstance(vector.get(list_key), list):
            args = list(vector[list_key])
            break
    if args is not None:
        if method in {"uid", "tuple"} and not (args and args[0] == "dbk-v1"):
            args = ["dbk-v1", str(method)] + args
    else:
        values = vector.get("fields") or vector.get("values") or vector
        if not isinstance(values, Mapping):
            return ["session-key vector lacks args or fields"]
        method = values.get("method", vector.get("method"))
        if method == "uid":
            keys = ("engine_id", "analyzer_component", "capture_scope_id", "zeek_uid")
            if not all(k in values for k in keys):
                return ["session-key uid vector lacks required fields"]
            args = ["dbk-v1", "uid"] + [values[k] for k in keys]
        elif method == "tuple":
            keys = (
                "engine_id",
                "analyzer_component",
                "capture_scope_id",
                "transport",
                "orig_h",
                "orig_p",
                "resp_h",
                "resp_p",
                "first_packet_ts_ns",
            )
            if not all(k in values for k in keys):
                return ["session-key tuple vector lacks required fields"]
            args = ["dbk-v1", "tuple"] + [values[k] for k in keys]
        else:
            return ["session-key vector lacks method uid/tuple or args list"]
    if not isinstance(args, list) or not args:
        return ["session-key args must be non-empty list"]
    computed = norm.session_key_from_args(args)
    if expected.startswith("dbk1:"):
        if expected != computed:
            return [f"session-key mismatch: {computed} != {expected}"]
    elif expected.lower() != computed.split(":", 1)[1]:
        return [f"session-key sha256 mismatch: {computed} != {expected}"]
    return []


def _reply_payload_bytes(node: Any) -> int:
    if not isinstance(node, Mapping):
        return 0
    kind = node.get("type")
    if kind in {"bulk", "verbatim"}:
        raw_hex = node.get("bytes_hex")
        if isinstance(raw_hex, str):
            try:
                return len(bytes.fromhex(raw_hex))
            except ValueError:
                return 0
        return 0
    if kind in {"array", "set", "push", "map"}:
        items = node.get("items")
        if isinstance(items, list):
            return sum(_reply_payload_bytes(item) for item in items)
        return 0
    return 0


def _verify_redis_payload_bytes_vector(vector: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    if isinstance(vector.get("argv_hex"), list):
        try:
            argv = [bytes.fromhex(str(item)) for item in vector["argv_hex"]]
        except ValueError:
            return ["redis-payload-bytes-v1 invalid argv_hex"]
        expected_argc = vector.get("expected_argc")
        if expected_argc is not None and expected_argc != len(argv):
            issues.append(
                f"redis-payload-bytes-v1 argc mismatch: {len(argv)} != {expected_argc}"
            )
        computed_payload = sum(len(arg) for arg in argv[1:])
        expected_payload = vector.get("expected_payload_bytes")
        if expected_payload is not None and expected_payload != computed_payload:
            issues.append(
                f"redis-payload-bytes-v1 request payload mismatch: {computed_payload} != {expected_payload}"
            )
        if expected_argc is None and expected_payload is None:
            issues.append("redis-payload-bytes-v1 request vector lacks expectations")
        return issues
    if "reply" in vector:
        computed_reply = _reply_payload_bytes(vector.get("reply"))
        expected_reply = vector.get("expected_reply_payload_bytes")
        if not isinstance(expected_reply, int):
            issues.append("redis-payload-bytes-v1 reply vector lacks expected_reply_payload_bytes")
        elif expected_reply != computed_reply:
            issues.append(
                f"redis-payload-bytes-v1 reply payload mismatch: {computed_reply} != {expected_reply}"
            )
        return issues
    return ["redis-payload-bytes-v1 vector lacks argv_hex/reply input"]

EXPECTED_RECORD_KINDS = frozenset(
    {"db.session", "db.statement", "db.command", "db.result_set"}
)
EXPECTED_VISIBILITIES = frozenset(
    {"clear", "encrypted", "truncated", "capture_loss", "malformed", "analyzer_unavailable"}
)
EXPECTED_BUNDLE_ANALYZER_COMPONENTS = frozenset(
    {
        "xbits/db/postgresql",
        "xbits/db/redis",
        "xbits/db/mysql",
        "xbits/db/mssql",
        "xbits/db/oracle",
    }
)


def _schema_pointer_get(root: Any, ref: str) -> tuple[bool, Any]:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return False, None
    current = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, Mapping):
            if part not in current:
                return False, None
            current = current[part]
        elif isinstance(current, list):
            try:
                index = int(part)
            except ValueError:
                return False, None
            if index < 0 or index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _schema_collect_refs(obj: Any, path: str = "") -> list[tuple[str, str]]:
    refs: list[tuple[str, str]] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            child = f"{path}/{key}"
            if key == "$ref":
                refs.append((child, value))
            refs.extend(_schema_collect_refs(value, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            refs.extend(_schema_collect_refs(item, f"{path}/{idx}"))
    return refs


def _node_enum_values(node: Any) -> set[str] | None:
    if not isinstance(node, Mapping):
        return None
    values: set[str] = set()
    found = False
    enum_value = node.get("enum")
    if isinstance(enum_value, list):
        found = True
        values.update(str(item) for item in enum_value if isinstance(item, str))
    const_value = node.get("const")
    if isinstance(const_value, str):
        found = True
        values.add(const_value)
    for combiner in ("anyOf", "oneOf", "allOf"):
        sub = node.get(combiner)
        if isinstance(sub, list):
            for item in sub:
                sub_values = _node_enum_values(item)
                if sub_values:
                    found = True
                    values.update(sub_values)
    return values if found else None


def _allows_only_null(node: Any) -> bool:
    if not isinstance(node, Mapping):
        return False
    if "const" in node:
        return node.get("const") is None
    enum_value = node.get("enum")
    if isinstance(enum_value, list):
        return all(item is None for item in enum_value) and bool(enum_value)
    type_value = node.get("type")
    if type_value == "null":
        return True
    if isinstance(type_value, list):
        return bool(type_value) and set(type_value) == {"null"}
    for combiner in ("oneOf", "anyOf"):
        sub = node.get(combiner)
        if isinstance(sub, list) and sub:
            return all(_allows_only_null(item) for item in sub)
    ref_value = node.get("$ref")
    return False if ref_value else False


def _present_value_constrained(node: Any) -> bool:
    if not isinstance(node, Mapping) or not node:
        return False
    if "$ref" in node:
        return True
    if "const" in node:
        return node.get("const") is not None
    if isinstance(node.get("enum"), list):
        return any(item is not None for item in node["enum"])
    type_value = node.get("type")
    if isinstance(type_value, str):
        if type_value == "null":
            return False
        return type_value in {"boolean", "integer", "string", "number"}
    if isinstance(type_value, list):
        types = set(type_value)
        if "null" in types:
            return False
        return bool(types & {"boolean", "integer", "string", "number"})
    for combiner in ("oneOf", "anyOf"):
        sub = node.get(combiner)
        if isinstance(sub, list) and sub:
            return any(_present_value_constrained(item) for item in sub)
    sub = node.get("allOf")
    if isinstance(sub, list) and sub:
        return all(_present_value_constrained(item) for item in sub)
    return False


def _schema_types(node: Any) -> set[str]:
    if not isinstance(node, Mapping):
        return set()
    type_value = node.get("type")
    if isinstance(type_value, str):
        return {type_value}
    if isinstance(type_value, list):
        return {str(x) for x in type_value if isinstance(x, str)}
    types: set[str] = set()
    for combiner in ("anyOf", "oneOf", "allOf"):
        sub = node.get(combiner)
        if isinstance(sub, list):
            for item in sub:
                types.update(_schema_types(item))
    return types


def _cell_branches(cell: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    branches: list[Mapping[str, Any]] = []
    all_of = cell.get("allOf")
    if isinstance(all_of, list):
        for item in all_of:
            if isinstance(item, Mapping) and isinstance(item.get("oneOf"), list):
                branches.extend(x for x in item["oneOf"] if isinstance(x, Mapping))
    if not branches and isinstance(cell.get("oneOf"), list):
        branches.extend(x for x in cell["oneOf"] if isinstance(x, Mapping))
    return branches


def validate_schema_payload(payload: Any) -> list[Finding]:
    """Strict structural validation of xbits.db-observation/v1 JSON Schema.

    Rejects token-only / loose toy schemas: root required+additionalProperties,
    resolvable local $refs, field-cell required/additionalProperties/state enum
    and four-state value/reason-code mutual-exclusion branches, db_session
    required/oneOf/fallback constraints, health/security shapes, and exact
    registered DB reason-code sets at the proper schema layers.
    """

    findings: list[Finding] = []

    def err(kind: str, message: str) -> None:
        findings.append(Finding(kind, message))

    if not isinstance(payload, Mapping) or not payload:
        return [Finding("schema_invalid_structure", "observation schema must be a non-empty JSON object")]

    # 1. Root JSON Schema envelope.
    if not isinstance(payload.get("$schema"), str) or not payload.get("$schema", "").startswith("http"):
        err("schema_invalid_structure", "schema must declare a JSON Schema $schema URI")
    if payload.get("type") != "object":
        err("schema_invalid_structure", "schema root type must be object")
    if payload.get("additionalProperties") is not False:
        err("schema_root_additional_properties", "schema root must set additionalProperties=false")
    root_required = payload.get("required")
    required_root_keys = {
        "schema",
        "db_session",
        "protocol",
        "record_kind",
        "capture_ts_ns",
        "visibility",
        "fields",
        "health",
        "security",
    }
    if not isinstance(root_required, list):
        err("schema_root_required_missing", "schema root must declare required list")
        root_required = []
    missing_root_required = required_root_keys - set(map(str, root_required))
    if missing_root_required:
        err(
            "schema_root_required_missing",
            f"schema root required lacks {sorted(missing_root_required)}",
        )
    root_props = payload.get("properties")
    if not isinstance(root_props, Mapping) or not root_props:
        err("schema_invalid_structure", "schema root must declare a non-empty properties object")
        root_props = {}
    for key in required_root_keys:
        if key not in root_props:
            err(
                "schema_required_property_missing",
                f"schema root properties lacks required property {key!r}",
            )

    # 2. All local $refs must resolve; external refs forbidden.
    for ref_path, ref in _schema_collect_refs(payload):
        if not isinstance(ref, str) or not ref.startswith("#/"):
            err("schema_ref_external", f"schema {ref_path} uses non-local/forbidden $ref {ref!r}")
            continue
        ok, _ = _schema_pointer_get(payload, ref)
        if not ok:
            err("schema_ref_unresolved", f"schema {ref_path} $ref {ref!r} does not resolve")
    defs = payload.get("$defs")
    if not isinstance(defs, Mapping) or not defs:
        err("schema_defs_missing", "schema must declare non-empty $defs")
        defs = {}

    # 3. Root enum/const constraints.
    schema_prop = root_props.get("schema")
    if not isinstance(schema_prop, Mapping) or schema_prop.get("const") != "xbits.db-observation/v1":
        err(
            "schema_contract_token_missing",
            "schema.properties.schema must const constrain xbits.db-observation/v1",
        )
    protocol_prop = root_props.get("protocol")
    protocol_values = _node_enum_values(protocol_prop)
    if protocol_values != set(PROTOCOLS):
        err(
            "schema_protocol_enum_missing",
            f"schema.properties.protocol enum must be exactly {sorted(PROTOCOLS)}",
        )
    record_kind_prop = root_props.get("record_kind")
    record_kind_values = _node_enum_values(record_kind_prop)
    if record_kind_values != set(EXPECTED_RECORD_KINDS):
        err(
            "schema_record_kind_enum_missing",
            f"schema.properties.record_kind enum must be exactly {sorted(EXPECTED_RECORD_KINDS)}",
        )
    visibility_prop = root_props.get("visibility")
    visibility_values = _node_enum_values(visibility_prop)
    if visibility_values != set(EXPECTED_VISIBILITIES):
        err(
            "schema_visibility_enum_missing",
            f"schema.properties.visibility enum must be exactly {sorted(EXPECTED_VISIBILITIES)}",
        )
    fields_prop = root_props.get("fields")
    if not isinstance(fields_prop, Mapping) or not fields_prop:
        err("schema_invalid_structure", "schema.properties.fields must be a non-empty schema object")
    elif not (fields_prop.get("type") == "object" or "$ref" in fields_prop or "allOf" in fields_prop):
        err("schema_invalid_structure", "schema.properties.fields must be an object schema/ref")

    # Resolve root $ref properties to their definitions.
    def resolve_prop(name: str) -> Mapping[str, Any] | None:
        node = root_props.get(name)
        if not isinstance(node, Mapping):
            return None
        seen: set[str] = set()
        while isinstance(node, Mapping) and isinstance(node.get("$ref"), str):
            ref = str(node["$ref"])
            if ref in seen:
                return None
            seen.add(ref)
            ok, resolved = _schema_pointer_get(payload, ref)
            if not ok or not isinstance(resolved, Mapping):
                return None
            node = resolved
        return node

    # 4. db_session structure, required/additionalProperties, method/fallback coupling.
    db_session = resolve_prop("db_session")
    if not isinstance(db_session, Mapping):
        err("schema_session_key_missing", "db_session $ref/direct definition missing or unresolved")
    else:
        if db_session.get("type") != "object":
            err("schema_invalid_structure", "db_session must have type object")
        if db_session.get("additionalProperties") is not False:
            err("schema_db_session_additional_properties", "db_session must set additionalProperties=false")
        ds_required = db_session.get("required")
        mandatory_ds = {
            "schema",
            "engine_id",
            "capture_scope_id",
            "analyzer_component",
            "analyzer_version",
            "session_start_ts_ns",
            "method",
            "session_key",
        }
        if not isinstance(ds_required, list):
            err("schema_session_required_missing", "db_session must declare required list")
            ds_required = []
        missing_ds = mandatory_ds - set(map(str, ds_required))
        if missing_ds:
            err("schema_session_required_missing", f"db_session.required lacks {sorted(missing_ds)}")
        ds_props = db_session.get("properties")
        if not isinstance(ds_props, Mapping):
            ds_props = {}
        for key in (
            "schema",
            "engine_id",
            "capture_scope_id",
            "analyzer_component",
            "analyzer_version",
            "session_start_ts_ns",
            "method",
            "zeek_uid",
            "fallback",
            "session_key",
        ):
            if key not in ds_props:
                err("schema_session_key_missing", f"db_session.properties lacks required key {key!r}")
        if not isinstance(ds_props.get("schema"), Mapping) or ds_props.get("schema", {}).get("const") != "xbits.db-session/v1":
            err("schema_contract_token_missing", "db_session.schema must const constrain xbits.db-session/v1")
        method_values = _node_enum_values(ds_props.get("method"))
        if method_values != {"uid", "tuple"}:
            err("schema_session_key_missing", "db_session.method enum must be exactly uid|tuple")
        analyzer_values = _node_enum_values(ds_props.get("analyzer_component"))
        if analyzer_values != set(EXPECTED_BUNDLE_ANALYZER_COMPONENTS):
            err(
                "schema_session_key_missing",
                "db_session.analyzer_component enum must be exactly five analyzer components",
            )
        session_key_schema = ds_props.get("session_key")
        if not isinstance(session_key_schema, Mapping):
            err("schema_session_key_missing", "db_session.session_key definition missing")
        else:
            sk_text = json.dumps(session_key_schema, ensure_ascii=False)
            if "^dbk1:" not in sk_text and "dbk1:" not in sk_text:
                err("schema_session_key_missing", "db_session.session_key must constrain dbk1: format")
            if session_key_schema.get("pattern") != "^dbk1:[0-9a-f]{64}$":
                err("schema_session_key_missing", "db_session.session_key pattern must be ^dbk1:[0-9a-f]{64}$")
        # fallback definition (locally referenced)
        fallback_ok = False
        fallback_ref = None
        fallback_prop = ds_props.get("fallback")
        if isinstance(fallback_prop, Mapping):
            for sub in fallback_prop.get("oneOf", []) if isinstance(fallback_prop.get("oneOf"), list) else []:
                if isinstance(sub, Mapping) and isinstance(sub.get("$ref"), str):
                    fallback_ref = sub["$ref"]
            if isinstance(fallback_prop.get("$ref"), str):
                fallback_ref = fallback_prop["$ref"]
        if fallback_ref:
            ok, resolved = _schema_pointer_get(payload, fallback_ref)
            if ok and isinstance(resolved, Mapping):
                if resolved.get("type") == "object" and resolved.get("additionalProperties") is False:
                    fb_props = resolved.get("properties")
                    fb_req = resolved.get("required")
                    fb_mandatory = {
                        "transport",
                        "orig_h",
                        "orig_p",
                        "resp_h",
                        "resp_p",
                        "first_packet_ts_ns",
                    }
                    if isinstance(fb_props, Mapping) and fb_mandatory.issubset(fb_props) and isinstance(fb_req, list) and fb_mandatory.issubset(set(map(str, fb_req))):
                        fallback_ok = True
        if not fallback_ok:
            err(
                "schema_session_key_missing",
                "db_session.fallback must resolve to an object with additionalProperties=false, required/properties transport/orig_h/orig_p/resp_h/resp_p/first_packet_ts_ns",
            )
        db_oneof = db_session.get("oneOf")
        if not isinstance(db_oneof, list) or not db_oneof:
            err("schema_session_required_missing", "db_session must declare oneOf method=uid/tuple branches")
        else:
            branch_methods: set[str] = set()
            for branch in db_oneof:
                if not isinstance(branch, Mapping):
                    continue
                props = branch.get("properties", {})
                req = branch.get("required", [])
                if isinstance(props, Mapping) and isinstance(req, list):
                    m_const = props.get("method", {}).get("const") if isinstance(props.get("method"), Mapping) else None
                    if m_const in {"uid", "tuple"}:
                        needed = "zeek_uid" if m_const == "uid" else "fallback"
                        if "method" in req and needed in req:
                            branch_methods.add(m_const)
            if branch_methods != {"uid", "tuple"}:
                err(
                    "schema_session_required_missing",
                    "db_session.oneOf must couple method=uid with zeek_uid and method=tuple with fallback",
                )

    # 5. health/security structures and reason-code layer restrictions.
    health = resolve_prop("health")
    if not isinstance(health, Mapping):
        err("schema_invalid_structure", "health definition missing/unresolved")
    else:
        if health.get("type") != "object" or health.get("additionalProperties") is not False:
            err("schema_invalid_structure", "health must be object with additionalProperties=false")
        h_req = health.get("required")
        if not isinstance(h_req, list) or not {"primary_reason_code", "reason_codes"}.issubset(set(map(str, h_req))):
            err("schema_required_property_missing", "health.required must include primary_reason_code and reason_codes")
        h_props = health.get("properties")
        if not isinstance(h_props, Mapping):
            h_props = {}
        rc_prop = h_props.get("reason_codes")
        items = rc_prop.get("items") if isinstance(rc_prop, Mapping) else None
        rc_values = _node_enum_values(items)
        if rc_values != set(NOT_OBSERVED_REASONS):
            err(
                "schema_reason_codes_missing",
                f"health.reason_codes items enum must be exactly the 10 not_observed codes; got {sorted(rc_values) if rc_values else None}",
            )
        if not isinstance(rc_prop, Mapping) or rc_prop.get("uniqueItems") is not True:
            err("schema_reason_codes_missing", "health.reason_codes must set uniqueItems=true")
        primary_values = _node_enum_values(h_props.get("primary_reason_code"))
        if primary_values is not None and (
            not set(NOT_OBSERVED_REASONS).issubset(primary_values)
            or not primary_values.issubset(set(NOT_OBSERVED_REASONS) | {"null"})
        ):
            # primary_reason_code is anyOf null + enum(10)
            err("schema_reason_codes_missing", "health.primary_reason_code enum must only contain the 10 not_observed codes")

    security = resolve_prop("security")
    if not isinstance(security, Mapping):
        err("schema_invalid_structure", "security definition missing/unresolved")
    else:
        if security.get("type") != "object" or security.get("additionalProperties") is not False:
            err("schema_invalid_structure", "security must be object with additionalProperties=false")
        sec_req = security.get("required")
        if not isinstance(sec_req, list) or not {"contains_raw_payload", "redaction_policy"}.issubset(set(map(str, sec_req))):
            err("schema_required_property_missing", "security.required must include contains_raw_payload and redaction_policy")
        sec_props = security.get("properties")
        if not isinstance(sec_props, Mapping):
            sec_props = {}
        if sec_props.get("contains_raw_payload", {}).get("const") is not False:
            err("schema_invalid_structure", "security.contains_raw_payload must const false")
        if sec_props.get("redaction_policy", {}).get("const") != "xbits.db-safe-observation-v1":
            err("schema_invalid_structure", "security.redaction_policy must const xbits.db-safe-observation-v1")

    # 6. field_cells: structure, four-state branches, value/reason coupling, reason registry completeness.
    field_cells = defs.get("field_cells")
    if not isinstance(field_cells, Mapping) or not field_cells:
        err("schema_field_cell_missing", "schema $defs.field_cells must be a non-empty object")
        field_cells = {}
    referenced_reason_codes: set[str] = set()
    for cell_name, cell in field_cells.items():
        if not isinstance(cell, Mapping):
            err("schema_field_cell_missing", f"field cell {cell_name} must be an object")
            continue
        if cell.get("type") != "object" or cell.get("additionalProperties") is not False:
            err(
                "schema_field_cell_missing",
                f"field cell {cell_name} must be object with additionalProperties=false",
            )
        cell_required = cell.get("required")
        if not isinstance(cell_required, list) or not {"state", "value", "reason_code", "witness_type"}.issubset(set(map(str, cell_required))):
            err(
                "schema_field_cell_missing",
                f"field cell {cell_name} required must include state/value/reason_code/witness_type",
            )
        cprops = cell.get("properties")
        if not isinstance(cprops, Mapping):
            err("schema_field_cell_missing", f"field cell {cell_name} lacks properties")
            continue
        for key in ("state", "value", "reason_code", "witness_type"):
            if key not in cprops:
                err("schema_field_cell_missing", f"field cell {cell_name} properties lacks {key}")
        state_schema = cprops.get("state")
        state_values = _node_enum_values(state_schema)
        if (
            not state_values
            or not state_values.issubset(set(STATES))
            or not {"present", "not_observed"}.issubset(state_values)
        ):
            err(
                "schema_field_state_enum_missing",
                f"field cell {cell_name} state enum must be subset of four states incl present/not_observed",
            )
        if not _present_value_constrained({"type": ["boolean", "integer", "string"]}):
            pass
        value_schema = cprops.get("value")
        if not isinstance(value_schema, Mapping) or not value_schema or not (
            _schema_types(value_schema) or "const" in value_schema or "enum" in value_schema or "$ref" in value_schema or any(k in value_schema for k in ("oneOf", "anyOf", "allOf"))
        ):
            err("schema_field_cell_missing", f"field cell {cell_name} value schema must declare type/const/enum/ref")
        reason_schema = cprops.get("reason_code")
        reason_types = _schema_types(reason_schema)
        if not isinstance(reason_schema, Mapping) or not reason_schema or not {"string", "null"}.issubset(reason_types):
            err("schema_field_cell_missing", f"field cell {cell_name} reason_code must allow string|null")
        witness_schema = cprops.get("witness_type")
        witness_values = _node_enum_values(witness_schema)
        if not witness_values or not witness_values.issubset(set(WITNESS_TYPES)):
            err("schema_field_cell_missing", f"field cell {cell_name} witness_type must const/enum registered witness type")
        branches = _cell_branches(cell)
        if len(branches) < 2:
            err("schema_field_cell_missing", f"field cell {cell_name} must define present/not_observed oneOf branches")
            continue
        seen_states: set[str] = set()
        for branch in branches:
            bprops = branch.get("properties")
            breq = branch.get("required")
            if not isinstance(bprops, Mapping) or not isinstance(breq, list):
                err("schema_field_cell_missing", f"field cell {cell_name} branch lacks properties/required")
                continue
            if not {"state", "value", "reason_code"}.issubset(set(map(str, breq))):
                err(
                    "schema_field_cell_missing",
                    f"field cell {cell_name} branch required must couple state/value/reason_code",
                )
            state_node = bprops.get("state")
            state_const = state_node.get("const") if isinstance(state_node, Mapping) else None
            if state_const not in STATES:
                err("schema_field_cell_missing", f"field cell {cell_name} branch state const invalid")
                continue
            if state_const in seen_states:
                err("schema_field_cell_missing", f"field cell {cell_name} duplicate branch state {state_const}")
            seen_states.add(state_const)
            value_node = bprops.get("value")
            reason_node = bprops.get("reason_code")
            if state_const == "present":
                if not _present_value_constrained(value_node):
                    err(
                        "schema_field_cell_missing",
                        f"field cell {cell_name} present branch value must constrain non-null type/const/enum",
                    )
                if not _allows_only_null(reason_node):
                    err(
                        "schema_field_cell_missing",
                        f"field cell {cell_name} present branch reason_code must be null",
                    )
            elif state_const == "not_observed":
                if not _allows_only_null(value_node):
                    err(
                        "schema_field_cell_missing",
                        f"field cell {cell_name} not_observed branch value must be null",
                    )
                reason_values = _node_enum_values(reason_node)
                if not reason_values:
                    err(
                        "schema_reason_codes_missing",
                        f"field cell {cell_name} not_observed branch reason_code must enum registered not_observed codes",
                    )
                else:
                    referenced_reason_codes.update(reason_values)
                    bad = reason_values - set(NOT_OBSERVED_REASONS)
                    if bad:
                        err(
                            "schema_reason_codes_missing",
                            f"field cell {cell_name} not_observed branch has non-not_observed/unregistered reason codes {sorted(bad)}",
                        )
            elif state_const == "absent":
                if not _allows_only_null(value_node):
                    err(
                        "schema_field_cell_missing",
                        f"field cell {cell_name} absent branch value must be null",
                    )
                reason_values = _node_enum_values(reason_node)
                if reason_values != {"R_FIELD_STRUCTURALLY_ABSENT"}:
                    err(
                        "schema_reason_codes_missing",
                        f"field cell {cell_name} absent branch reason_code must be R_FIELD_STRUCTURALLY_ABSENT",
                    )
                referenced_reason_codes.update(reason_values or set())
            elif state_const == "not_applicable":
                if not _allows_only_null(value_node):
                    err(
                        "schema_field_cell_missing",
                        f"field cell {cell_name} not_applicable branch value must be null",
                    )
                reason_values = _node_enum_values(reason_node)
                if reason_values != {"R_FIELD_NOT_APPLICABLE"}:
                    err(
                        "schema_reason_codes_missing",
                        f"field cell {cell_name} not_applicable branch reason_code must be R_FIELD_NOT_APPLICABLE",
                    )
                referenced_reason_codes.update(reason_values or set())
        if not {"present", "not_observed"}.issubset(seen_states):
            err(
                "schema_field_cell_missing",
                f"field cell {cell_name} must cover present and not_observed branches",
            )
        if state_values and seen_states != state_values:
            err(
                "schema_field_cell_missing",
                f"field cell {cell_name} branch states {sorted(seen_states)} must equal state enum {sorted(state_values)}",
            )
    unknown_reason_codes = referenced_reason_codes - REGISTERED_REASON_CODES
    if unknown_reason_codes:
        err(
            "schema_reason_codes_missing",
            f"schema uses unregistered reason codes {sorted(unknown_reason_codes)}",
        )
    missing_reason_codes = REGISTERED_REASON_CODES - referenced_reason_codes
    if missing_reason_codes:
        err(
            "schema_reason_codes_missing",
            f"schema field cells are missing registered reason codes {sorted(missing_reason_codes)}",
        )

    # 7. fields_by_protocol references all field cells per protocol.
    fields_by_protocol = defs.get("fields_by_protocol")
    if not isinstance(fields_by_protocol, Mapping) or not fields_by_protocol:
        err("schema_field_cell_missing", "schema $defs.fields_by_protocol must be a non-empty object")
    else:
        if set(fields_by_protocol) != set(PROTOCOLS):
            err("schema_field_cell_missing", "fields_by_protocol must contain exactly five protocols")
        referenced_cells: set[str] = set()
        for proto, proto_schema in fields_by_protocol.items():
            if not isinstance(proto_schema, Mapping):
                err("schema_field_cell_missing", f"fields_by_protocol.{proto} must be object")
                continue
            if proto_schema.get("type") != "object" or proto_schema.get("additionalProperties") is not False:
                err("schema_field_cell_missing", f"fields_by_protocol.{proto} must be object with additionalProperties=false")
            p_props = proto_schema.get("properties")
            if not isinstance(p_props, Mapping) or not p_props:
                err("schema_field_cell_missing", f"fields_by_protocol.{proto} must declare non-empty properties")
                continue
            for fname, fref in p_props.items():
                if not isinstance(fref, Mapping) or not isinstance(fref.get("$ref"), str):
                    err("schema_field_cell_missing", f"fields_by_protocol.{proto}.{fname} must use $ref to field_cells")
                    continue
                ref = str(fref["$ref"])
                expected_prefix = "#/$defs/field_cells/"
                if not ref.startswith(expected_prefix):
                    err("schema_field_cell_missing", f"fields_by_protocol.{proto}.{fname} ref must target field_cells")
                    continue
                cell_key = ref[len(expected_prefix):]
                if cell_key not in field_cells:
                    err("schema_ref_unresolved", f"fields_by_protocol.{proto}.{fname} references missing field cell {cell_key}")
                referenced_cells.add(cell_key)
        unreferenced = set(field_cells) - referenced_cells
        if unreferenced:
            err(
                "schema_field_cell_missing",
                f"field_cells not referenced by fields_by_protocol: {sorted(unreferenced)[:5]}",
            )

    # 8. Root oneOf branches must cover protocols/record kinds and reference fields_by_protocol.
    root_oneof = payload.get("oneOf")
    if not isinstance(root_oneof, list) or not root_oneof:
        err("schema_invalid_structure", "schema root must declare non-empty oneOf coupling branches")
    else:
        seen_protocols: set[str] = set()
        seen_record_kinds: set[str] = set()
        for branch in root_oneof:
            if not isinstance(branch, Mapping):
                err("schema_invalid_structure", "root oneOf branch must be object")
                continue
            bprops = branch.get("properties")
            if not isinstance(bprops, Mapping):
                err("schema_invalid_structure", "root oneOf branch lacks properties")
                continue
            proto_const = bprops.get("protocol", {}).get("const") if isinstance(bprops.get("protocol"), Mapping) else None
            kind_const = bprops.get("record_kind", {}).get("const") if isinstance(bprops.get("record_kind"), Mapping) else None
            if proto_const not in PROTOCOLS:
                err("schema_invalid_structure", f"root oneOf branch protocol const invalid: {proto_const!r}")
            else:
                seen_protocols.add(str(proto_const))
            if kind_const not in EXPECTED_RECORD_KINDS:
                err("schema_invalid_structure", f"root oneOf branch record_kind const invalid: {kind_const!r}")
            else:
                seen_record_kinds.add(str(kind_const))
            fields_branch = bprops.get("fields")
            fields_ref_ok = False
            if isinstance(fields_branch, Mapping):
                node_text = json.dumps(fields_branch, ensure_ascii=False)
                if "#/$defs/fields_by_protocol/" in node_text:
                    fields_ref_ok = True
            if not fields_ref_ok:
                err("schema_invalid_structure", "root oneOf branch fields must reference fields_by_protocol")
        if seen_protocols != set(PROTOCOLS):
            err("schema_invalid_structure", "root oneOf branches must cover all five protocols")
        if seen_record_kinds != set(EXPECTED_RECORD_KINDS):
            err("schema_invalid_structure", "root oneOf branches must cover all four record kinds")

    return findings

def _sql_text_of(vector: Mapping[str, Any]) -> str | None:
    _, value = _get_first(
        vector,
        ("input", "input_sql", "sql", "sql_text", "raw_sql", "input_unicode", "sql_unicode"),
    )
    if isinstance(value, str):
        return value
    _, hex_value = _get_first(vector, ("input_hex", "sql_hex", "input_utf8_hex"))
    if isinstance(hex_value, str):
        try:
            return bytes.fromhex(hex_value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _proc_text_of(vector: Mapping[str, Any]) -> str | None:
    _, text = _get_first(
        vector, ("input", "proc_name_input", "input_text", "name", "text", "unicode")
    )
    if isinstance(text, str):
        return text
    _, hex_value = _get_first(
        vector, ("input_utf16le_hex", "utf16le_hex", "proc_name_utf16le_hex", "input_hex")
    )
    if isinstance(hex_value, str):
        try:
            return bytes.fromhex(hex_value).decode("utf-16-le")
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _frozen_self_check() -> list[Finding]:
    findings: list[Finding] = []
    for sql, template, sha in FROZEN_SQL_SUCCESS:
        try:
            fields = norm.sql_template_fields(sql)
            if fields["sql_template"].value != template or fields["sql_sha256"].value != sha:
                findings.append(
                    Finding(
                        "frozen_golden_impl_mismatch",
                        f"independent sql-template-v1 diverges from frozen vector {sql[:32]!r}",
                        field="sql-template-v1",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    f"independent sql-template-v1 raised on frozen vector: {exc}",
                    field="sql-template-v1",
                )
            )
    for sql, reason in FROZEN_SQL_FAIL:
        fields = norm.sql_template_fields(sql)
        if fields["sql_template"].state != "not_observed" or fields["sql_template"].reason_code != reason:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    f"independent sql-template-v1 fail vector mismatch {sql!r}",
                    field="sql-template-v1",
                )
            )
    for text, emitted, sha in FROZEN_PROC:
        result = norm.proc_name_v1(text)
        if result.value != emitted or norm.sha256_text(str(result.value)) != sha:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    f"independent proc-name-v1 diverges from frozen vector {text[:24]!r}",
                    field="proc-name-v1",
                )
            )
    for hex_raw, length, sha in FROZEN_REDIS_KEY:
        result = norm.redis_key_v1(bytes.fromhex(hex_raw))
        if result["key_bytes"].value != length or result["key_sha256"].value != sha:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    f"independent redis-key-v1 diverges on {hex_raw}",
                    field="redis-key-v1",
                )
            )
    for hex_raw, sha in FROZEN_REDIS_SCRIPT:
        if norm.sha256_bytes(bytes.fromhex(hex_raw)) != sha:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    f"independent redis-script-v1 diverges on {hex_raw}",
                    field="redis-script-v1",
                )
            )
    for hex_raw, sha in FROZEN_ERROR_MESSAGE:
        if norm.error_message_v1(bytes.fromhex(hex_raw)).value != sha:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    "independent error-message-v1 diverges from frozen vector",
                    field="error-message-v1",
                )
            )
    for args, key in FROZEN_SESSION_KEY:
        if norm.session_key_from_args(args) != key:
            findings.append(
                Finding(
                    "frozen_golden_impl_mismatch",
                    "independent session-key diverges from frozen vector",
                    field="session-key",
                )
            )
    return findings


def _verify_frozen_coverage(vectors_by_algo: Mapping[str, list[Mapping[str, Any]]]) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(_frozen_self_check())

    def missing(algo: str, ident: str) -> None:
        findings.append(
            Finding(
                "frozen_golden_missing",
                f"algorithms artifact is missing frozen v0.3.1 golden vector {ident}",
                field=algo,
            )
        )

    # sql-template-v1: 5 success + 4 failure frozen vectors.
    sql_vectors = vectors_by_algo.get("sql-template-v1", [])
    sql_by_input: dict[str, list[Mapping[str, Any]]] = {}
    for vec in sql_vectors:
        text = _sql_text_of(vec)
        if text is not None:
            sql_by_input.setdefault(text, []).append(vec)
    for sql, template, sha in FROZEN_SQL_SUCCESS:
        candidates = sql_by_input.get(sql, [])
        if not candidates:
            missing("sql-template-v1", sql[:40])
            continue
        ok = False
        for vec in candidates:
            _, exp_template = _get_first(
                vec, ("template", "sql_template", "expected_template", "output", "expected_output")
            )
            _, exp_sha = _get_first(
                vec, ("sha256", "sql_sha256", "expected_sha256", "output_sha256")
            )
            if exp_template == template and isinstance(exp_sha, str) and exp_sha.lower() == sha:
                ok = True
        if not ok:
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"sql-template-v1 frozen vector {sql[:40]!r} does not carry expected template+sha {sha}",
                    field="sql-template-v1",
                )
            )
    for sql, reason in FROZEN_SQL_FAIL:
        candidates = sql_by_input.get(sql, [])
        if not candidates:
            missing("sql-template-v1", sql)
            continue
        ok = False
        for vec in candidates:
            fail_flag = bool(
                vec.get("expected_fail") is True
                or vec.get("should_fail") is True
                or vec.get("fail") is True
            )
            _, exp_reason = _get_first(
                vec, ("reason_code", "expected_reason_code", "expected_reason", "error")
            )
            if (fail_flag or (isinstance(exp_reason, str) and exp_reason.startswith("R_"))) and (
                exp_reason in (None, reason)
            ):
                ok = True
        if not ok:
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"sql-template-v1 frozen failure vector {sql!r} does not carry expected failure expectation",
                    field="sql-template-v1",
                )
            )

    proc_by_input: dict[str, list[Mapping[str, Any]]] = {}
    for vec in vectors_by_algo.get("proc-name-v1", []):
        text = _proc_text_of(vec)
        if text is not None:
            proc_by_input.setdefault(text, []).append(vec)
    for text, emitted, sha in FROZEN_PROC:
        candidates = proc_by_input.get(text, [])
        if not candidates:
            missing("proc-name-v1", text[:40])
            continue
        ok = False
        for vec in candidates:
            _, exp_sha = _get_first(
                vec, ("sha256", "proc_name_sha256", "expected_sha256", "output_sha256")
            )
            _, exp_name = _get_first(
                vec, ("proc_name", "emitted", "expected_name", "output", "expected_output")
            )
            if (
                isinstance(exp_sha, str)
                and exp_sha.lower() == sha
                and exp_name in (None, emitted)
            ):
                ok = True
        if not ok:
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"proc-name-v1 frozen vector {text[:40]!r} does not carry expected sha {sha}",
                    field="proc-name-v1",
                )
            )

    def raw_bytes_set(
        vectors: list[Mapping[str, Any]],
        hex_keys: tuple[str, ...],
        text_keys: tuple[str, ...],
    ) -> dict[bytes, list[Mapping[str, Any]]]:
        result: dict[bytes, list[Mapping[str, Any]]] = {}
        for vec in vectors:
            raw, _ = _extract_bytes(vec, hex_keys, text_keys)
            if raw is not None:
                result.setdefault(raw, []).append(vec)
        return result

    key_map = raw_bytes_set(
        vectors_by_algo.get("redis-key-v1", []),
        ("raw_bytes_hex", "key_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "input_bytes_hex"),
        ("input_utf8", "key", "input"),
    )
    for hex_raw, length, sha in FROZEN_REDIS_KEY:
        raw = bytes.fromhex(hex_raw)
        candidates = key_map.get(raw, [])
        if not candidates:
            missing("redis-key-v1", hex_raw)
            continue
        ok = False
        for vec in candidates:
            _, exp_sha = _get_first(
                vec,
                (
                    "sha256",
                    "key_sha256",
                    "expected_key_sha256",
                    "expected_sha256",
                    "output_sha256",
                ),
            )
            _, exp_len = _get_first(
                vec, ("key_bytes", "expected_key_bytes", "bytes", "length", "len")
            )
            if (
                isinstance(exp_sha, str)
                and exp_sha.lower() == sha
                and exp_len in (None, length)
            ):
                ok = True
        if not ok:
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"redis-key-v1 frozen vector {hex_raw} does not carry expected sha {sha}",
                    field="redis-key-v1",
                )
            )

    script_map = raw_bytes_set(
        vectors_by_algo.get("redis-script-v1", []),
        ("raw_bytes_hex", "script_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "script_hex"),
        ("script_utf8", "script", "input_utf8", "input"),
    )
    for hex_raw, sha in FROZEN_REDIS_SCRIPT:
        raw = bytes.fromhex(hex_raw)
        candidates = script_map.get(raw, [])
        if not candidates:
            missing("redis-script-v1", hex_raw)
            continue
        if not any(
            isinstance(
                _get_first(
                    vec, ("sha256", "script_sha256", "eval_script_sha256", "expected_sha256", "output_sha256")
                )[1],
                str,
            )
            and str(
                _get_first(
                    vec, ("sha256", "script_sha256", "eval_script_sha256", "expected_sha256", "output_sha256")
                )[1]
            ).lower()
            == sha
            for vec in candidates
        ):
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"redis-script-v1 frozen vector {hex_raw} does not carry expected sha {sha}",
                    field="redis-script-v1",
                )
            )

    err_map = raw_bytes_set(
        vectors_by_algo.get("error-message-v1", []),
        ("raw_bytes_hex", "input_hex", "bytes_hex", "message_bytes_hex", "input_bytes_hex"),
        ("input_utf8", "input", "message", "text"),
    )
    # Also accept utf16le text vectors by explicit key.
    for vec in vectors_by_algo.get("error-message-v1", []):
        _, text = _get_first(vec, ("input_utf16le", "utf16le_text"))
        if isinstance(text, str):
            err_map.setdefault(text.encode("utf-16-le"), []).append(vec)
    for hex_raw, sha in FROZEN_ERROR_MESSAGE:
        raw = bytes.fromhex(hex_raw)
        candidates = err_map.get(raw, [])
        if not candidates:
            missing("error-message-v1", hex_raw or "empty")
            continue
        if not any(
            isinstance(
                _get_first(
                    vec, ("sha256", "error_message_sha256", "expected_sha256", "output_sha256")
                )[1],
                str,
            )
            and str(
                _get_first(
                    vec, ("sha256", "error_message_sha256", "expected_sha256", "output_sha256")
                )[1]
            ).lower()
            == sha
            for vec in candidates
        ):
            findings.append(
                Finding(
                    "frozen_golden_mismatch",
                    f"error-message-v1 frozen vector {hex_raw[:16]} does not carry expected sha {sha}",
                    field="error-message-v1",
                )
            )

    session_expected: set[str] = set()
    for vec in vectors_by_algo.get("session-key", []):
        _, expected = _get_first(
            vec, ("session_key", "expected_session_key", "expected", "sha256", "expected_sha256")
        )
        if isinstance(expected, str):
            normalized = expected if expected.startswith("dbk1:") else "dbk1:" + expected.lower()
            session_expected.add(normalized)
    for _args, key in FROZEN_SESSION_KEY:
        if key not in session_expected:
            missing("session-key", key)
    return findings


def verify_algorithms_vectors(payload: Any, *, require_frozen: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    vectors_by_algo = _collect_algorithm_vectors(payload)
    verifiers = {
        "sql-template-v1": _verify_sql_vector,
        "proc-name-v1": _verify_proc_name_vector,
        "redis-key-v1": _verify_redis_key_vector,
        "redis-script-v1": _verify_redis_script_vector,
        "error-message-v1": _verify_error_message_vector,
        "session-key": _verify_session_key_vector,
        "redis-payload-bytes-v1": _verify_redis_payload_bytes_vector,
    }
    for algo in ALGORITHM_NAMES:
        vectors = vectors_by_algo.get(algo, [])
        if not vectors:
            findings.append(
                Finding(
                    "algorithm_vectors_missing",
                    f"algorithms artifact has no golden vectors for {algo}",
                    field=algo,
                )
            )
            continue
        for idx, vector in enumerate(vectors):
            try:
                issues = verifiers[algo](vector)
            except Exception as exc:  # noqa: BLE001 - fail closed on malformed vectors
                issues = [f"vector verification raised {type(exc).__name__}: {exc}"]
            for issue in issues:
                findings.append(
                    Finding(
                        "algorithm_vector_mismatch" if "mismatch" in issue or "unexpected" in issue or "!= expected" in issue else "algorithm_vector_invalid",
                        f"{algo} vector #{idx}: {issue}",
                        field=algo,
                    )
                )
    payload_text = json.dumps(payload, ensure_ascii=False)
    for extra_algo in EXTRA_ALGORITHM_NAMES:
        vectors = vectors_by_algo.get(extra_algo, [])
        if not vectors:
            if extra_algo in payload_text:
                findings.append(
                    Finding(
                        "algorithm_vectors_missing",
                        f"algorithms artifact declares {extra_algo} but has no vectors",
                        field=extra_algo,
                    )
                )
            continue
        for idx, vector in enumerate(vectors):
            try:
                issues = verifiers[extra_algo](vector)
            except Exception as exc:  # noqa: BLE001
                issues = [f"vector verification raised {type(exc).__name__}: {exc}"]
            for issue in issues:
                findings.append(
                    Finding(
                        "algorithm_vector_mismatch" if "mismatch" in issue or "unexpected" in issue or "!= expected" in issue else "algorithm_vector_invalid",
                        f"{extra_algo} vector #{idx}: {issue}",
                        field=extra_algo,
                    )
                )
    if require_frozen:
        findings.extend(_verify_frozen_coverage(vectors_by_algo))
    return findings


def validate_predicate(
    predicate: Any,
    *,
    protocol: str,
    field_name: str,
    fields_by_name: Mapping[str, Mapping[str, Any]],
    path: str,
    refs_graph: dict[str, set[str]] | None = None,
    strict_structured: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []

    def err(kind: str, message: str) -> None:
        findings.append(Finding(kind, message, path=path, field=field_name))

    if not isinstance(predicate, Mapping):
        err("predicate_invalid", "applicability_predicate must be an object")
        return findings
    if "schema" in predicate and predicate.get("schema") != PREDICATE_SCHEMA:
        err("predicate_schema", f"predicate schema must be {PREDICATE_SCHEMA!r}, got {predicate.get('schema')!r}")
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
            if target_spec.get("field_role") != "observation":
                if strict_structured or "field_role" in target_spec:
                    err(
                        "predicate_target_field_role",
                        f"predicate target field {target!r} must have field_role=observation",
                    )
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
                if isinstance(enum_values, list) and enum_values and value not in enum_values:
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
        findings.append(
            Finding("forbidden_field", "db.encrypted/db.* is not a registered DB field", path=path, field=name)
        )
        if name == "db.encrypted":
            findings.append(
                Finding(
                    "forbidden_db_encrypted",
                    "db.encrypted must not appear in catalog/overlay",
                    path=path,
                    field=name,
                )
            )
    if not name.startswith(protocol + "."):
        findings.append(
            Finding("field_protocol_prefix", f"canonical_name {name!r} does not match protocol {protocol!r}", path=path, field=name)
        )

    if strict_structured:
        for column in REQUIRED_STRUCTURED_COLUMNS:
            if column not in entry or entry.get(column) is None:
                findings.append(
                    Finding("structured_column_missing", f"{column} is required", path=path, field=name)
                )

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
    if "field_role" in entry and entry.get("field_role") != "observation":
        findings.append(
            Finding("field_role_non_observation", f"field_role must be observation, got {entry.get('field_role')!r}", path=path, field=name)
        )
    if "nullable" in entry and entry.get("nullable") is not False:
        findings.append(Finding("nullable_must_be_false", "nullable must be false for all DB fields", path=path, field=name))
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
            if not reason_map:
                findings.append(
                    Finding("reason_map_empty", "allowed_reason_codes_per_state must not be empty", path=path, field=name)
                )
            if isinstance(allowed_states, list):
                for state in allowed_states:
                    if state not in reason_map:
                        findings.append(
                            Finding(
                                "reason_map_state_missing",
                                f"allowed_reason_codes_per_state lacks list for allowed state {state!r}",
                                path=path,
                                field=name,
                            )
                        )
                    elif state != "present":
                        reasons = reason_map.get(state)
                        if not isinstance(reasons, list) or not reasons:
                            findings.append(
                                Finding(
                                    "reason_map_state_empty",
                                    f"allowed_reason_codes_per_state for non-present state {state!r} must be non-empty",
                                    path=path,
                                    field=name,
                                )
                            )
                extra_states = set(reason_map) - set(allowed_states)
                if extra_states:
                    findings.append(
                        Finding(
                            "reason_state_not_allowed",
                            f"reason map lists states not in allowed_states: {sorted(extra_states)}",
                            path=path,
                            field=name,
                        )
                    )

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
    if "output_location" in entry:
        loc = entry.get("output_location")
        if (
            not isinstance(loc, str)
            or not loc.startswith("/")
            or any(ch in " \t\n\r\f\v" for ch in loc)
            or len(loc) < 2
        ):
            findings.append(
                Finding("output_location_invalid", f"output_location must be a non-empty JSON Pointer, got {loc!r}", path=path, field=name)
            )
    if "type" in entry:
        typ = entry.get("type")
        if typ is None or (isinstance(typ, str) and not typ.strip()) or (isinstance(typ, (list, dict)) and not typ):
            findings.append(Finding("type_invalid", f"type must be declared, got {typ!r}", path=path, field=name))
    if "analyzer_version_state" in entry:
        state = entry.get("analyzer_version_state")
        if not isinstance(state, str) or state.strip() == "":
            findings.append(Finding("analyzer_version_state_invalid", f"analyzer_version_state must be a non-empty string, got {state!r}", path=path, field=name))
    if "python_kind" in entry:
        kind_value = entry.get("python_kind")
        if strict_structured and kind_value not in PYTHON_KINDS:
            findings.append(
                Finding("python_kind_invalid", f"invalid python_kind {kind_value!r}; expected one of {sorted(PYTHON_KINDS)}", path=path, field=name)
            )
        elif kind_value is not None and not isinstance(kind_value, str):
            findings.append(Finding("python_kind_invalid", f"python_kind must be string, got {kind_value!r}", path=path, field=name))
    if "delivery_state" in entry:
        state = entry["delivery_state"]
        if not isinstance(state, str) or state.strip() == "":
            findings.append(Finding("delivery_state_invalid", f"delivery_state must be non-empty string, got {state!r}", path=path, field=name))
        if state in VERIFIED_STRINGS and entry.get("planned") is True:
            findings.append(Finding("planned_marked_verified", "planned field cannot have verified delivery_state", path=path, field=name))
    if "overlay_severity" in entry:
        sev = entry.get("overlay_severity")
        if not isinstance(sev, str) or sev not in {"must", "should"}:
            findings.append(Finding("overlay_severity_invalid", f"overlay_severity must be must|should, got {sev!r}", path=path, field=name))
    return findings

def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_db_session(binding: Any, protocol: str | None, fields_by_name: Mapping[str, Mapping[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []

    def err(kind: str, message: str) -> None:
        findings.append(Finding(kind, message, field="db_session"))

    if not isinstance(binding, Mapping):
        err("session_key_invalid", "db_session must be an object")
        return findings
    if binding.get("schema") != "xbits.db-session/v1":
        err("session_key_invalid", f"db_session.schema must be xbits.db-session/v1, got {binding.get('schema')!r}")
    for key in ("engine_id", "analyzer_component", "capture_scope_id", "analyzer_version"):
        value = binding.get(key)
        if not isinstance(value, str) or value == "" or len(value) > 128:
            err("session_key_invalid", f"db_session.{key} must be non-empty string <=128")
    if protocol and isinstance(binding.get("analyzer_component"), str):
        expected_component = f"xbits/db/{protocol}"
        if binding["analyzer_component"] != expected_component:
            err(
                "session_key_invalid",
                f"db_session.analyzer_component must equal {expected_component} for protocol {protocol}",
            )
    start_ts = binding.get("session_start_ts_ns")
    if not _is_positive_int(start_ts):
        err("session_key_invalid", "db_session.session_start_ts_ns must be positive UTC epoch ns integer")
    method = binding.get("method")
    session_key_value = binding.get("session_key")
    if not isinstance(session_key_value, str) or re.fullmatch(r"dbk1:[0-9a-f]{64}", session_key_value) is None:
        err("session_key_invalid", f"db_session.session_key must match dbk1:[0-9a-f]{{64}}, got {session_key_value!r}")
    zeek_uid = binding.get("zeek_uid")
    fallback = binding.get("fallback")
    if method == "uid":
        if not isinstance(zeek_uid, str) or zeek_uid == "":
            err("session_key_invalid", "method=uid requires non-empty string zeek_uid")
        if fallback is not None:
            err("session_key_invalid", "method=uid must not provide tuple fallback")
        if (
            isinstance(session_key_value, str)
            and isinstance(binding.get("engine_id"), str)
            and isinstance(binding.get("analyzer_component"), str)
            and isinstance(binding.get("capture_scope_id"), str)
            and isinstance(zeek_uid, str)
        ):
            computed = norm.session_key_uid(
                binding["engine_id"],
                binding["analyzer_component"],
                binding["capture_scope_id"],
                zeek_uid,
            )
            if computed != session_key_value:
                err("session_key_mismatch", f"session_key does not match uid formula: {computed} != {session_key_value}")
    elif method == "tuple":
        if zeek_uid is not None:
            err("session_key_invalid", "method=tuple must not provide non-null zeek_uid")
        if not isinstance(fallback, Mapping):
            err("session_key_invalid", "method=tuple requires fallback object")
        else:
            if fallback.get("transport") != "tcp":
                err("session_key_invalid", "fallback.transport must be 'tcp'")
            for key in ("orig_h", "resp_h"):
                if not isinstance(fallback.get(key), str) or fallback.get(key) == "":
                    err("session_key_invalid", f"fallback.{key} must be non-empty IP string")
            for key in ("orig_p", "resp_p"):
                port = fallback.get(key)
                if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
                    err("session_key_invalid", f"fallback.{key} must be uint16 1..65535")
            first_ts = fallback.get("first_packet_ts_ns")
            if not _is_positive_int(first_ts) or first_ts != start_ts:
                err("session_key_invalid", "fallback.first_packet_ts_ns must be positive and equal session_start_ts_ns")
            if (
                isinstance(session_key_value, str)
                and isinstance(binding.get("engine_id"), str)
                and isinstance(binding.get("analyzer_component"), str)
                and isinstance(binding.get("capture_scope_id"), str)
                and isinstance(fallback.get("transport"), str)
                and isinstance(fallback.get("orig_h"), str)
                and isinstance(fallback.get("orig_p"), int)
                and not isinstance(fallback.get("orig_p"), bool)
                and isinstance(fallback.get("resp_h"), str)
                and isinstance(fallback.get("resp_p"), int)
                and not isinstance(fallback.get("resp_p"), bool)
                and isinstance(first_ts, int)
                and not isinstance(first_ts, bool)
            ):
                computed = norm.session_key_tuple(
                    binding["engine_id"],
                    binding["analyzer_component"],
                    binding["capture_scope_id"],
                    fallback["transport"],
                    fallback["orig_h"],
                    fallback["orig_p"],
                    fallback["resp_h"],
                    fallback["resp_p"],
                    first_ts,
                )
                if computed != session_key_value:
                    err("session_key_mismatch", f"session_key does not match tuple formula: {computed} != {session_key_value}")
    else:
        err("session_key_invalid", f"db_session.method must be uid|tuple, got {method!r}")
    return findings


def validate_observation_record(record: Mapping[str, Any], fields_by_name: Mapping[str, Mapping[str, Any]]) -> list[Finding]:
    """Validate one sanitized observation/event record against catalog rules."""

    findings: list[Finding] = []

    def walk_forbidden(obj: Any, pointer: str) -> None:
        if isinstance(obj, Mapping):
            for key, value in obj.items():
                if key == "db.encrypted":
                    findings.append(Finding("forbidden_db_encrypted", f"db.encrypted appears at {pointer}/{key}"))
                if value == "db.encrypted":
                    findings.append(Finding("forbidden_db_encrypted", f"db.encrypted value appears at {pointer}/{key}"))
                walk_forbidden(value, f"{pointer}/{key}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                walk_forbidden(item, f"{pointer}/{idx}")

    walk_forbidden(record, "")
    fields = record.get("fields")
    if fields is None and isinstance(record.get("field_states"), Mapping):
        fields = record["field_states"]
    protocol: str | None = record.get("protocol") if isinstance(record.get("protocol"), str) else None
    if protocol is None and isinstance(fields, Mapping):
        for candidate_name in fields:
            if isinstance(candidate_name, str) and "." in candidate_name:
                prefix = candidate_name.split(".", 1)[0]
                if prefix in PROTOCOLS:
                    protocol = prefix
                    break
    if "db_session" in record:
        findings.extend(_validate_db_session(record.get("db_session"), protocol, fields_by_name))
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
            allowed_states = spec.get("allowed_states")
            if isinstance(allowed_states, list) and allowed_states and state not in allowed_states:
                findings.append(
                    Finding(
                        "state_not_allowed_by_catalog",
                        f"state {state!r} is not in catalog allowed_states {allowed_states!r}",
                        field=str(name),
                    )
                )
            reason_map = spec.get("allowed_reason_codes_per_state")
            if isinstance(reason_map, Mapping):
                if state not in reason_map:
                    findings.append(
                        Finding(
                            "reason_map_missing_state",
                            f"catalog reason map has no entry for state {state!r}",
                            field=str(name),
                        )
                    )
                else:
                    allowed_reasons = reason_map.get(state)
                    if not isinstance(allowed_reasons, list):
                        findings.append(
                            Finding(
                                "catalog_reason_list_invalid",
                                f"catalog reasons for {state!r} must be a list",
                                field=str(name),
                            )
                        )
                    elif state == "present":
                        if allowed_reasons:
                            findings.append(
                                Finding(
                                    "catalog_present_reasons_nonempty",
                                    "catalog present state must not allow reason codes",
                                    field=str(name),
                                )
                            )
                    elif reason not in allowed_reasons:
                        findings.append(
                            Finding(
                                "reason_not_allowed_by_catalog",
                                f"reason {reason!r} is not allowed by catalog for state {state!r}: {allowed_reasons!r}",
                                field=str(name),
                            )
                        )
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
            # Present value type/range/pattern checks from the machine catalog.
            if state == "present":
                python_kind = spec.get("python_kind")
                if python_kind == "boolean" and not isinstance(value, bool):
                    findings.append(Finding("present_value_type_invalid", f"expected boolean, got {type(value).__name__}", field=str(name)))
                elif python_kind == "integer":
                    if not isinstance(value, int) or isinstance(value, bool):
                        findings.append(Finding("present_value_type_invalid", f"expected integer, got {type(value).__name__}", field=str(name)))
                    else:
                        min_v = spec.get("min")
                        max_v = spec.get("max")
                        if isinstance(min_v, int) and value < min_v:
                            findings.append(Finding("present_value_range_invalid", f"value {value} < min {min_v}", field=str(name)))
                        if isinstance(max_v, int) and value > max_v:
                            findings.append(Finding("present_value_range_invalid", f"value {value} > max {max_v}", field=str(name)))
                elif python_kind == "string":
                    if not isinstance(value, str) or value == "":
                        findings.append(Finding("present_value_type_invalid", "expected non-empty string", field=str(name)))
                    else:
                        max_chars = spec.get("max_chars")
                        if isinstance(max_chars, int) and len(value) > max_chars:
                            findings.append(Finding("present_value_range_invalid", f"string length {len(value)} > max_chars {max_chars}", field=str(name)))
                elif python_kind == "enum":
                    if not isinstance(value, str):
                        findings.append(Finding("present_value_type_invalid", "enum value must be string", field=str(name)))
                if str(name).endswith("_sha256") and (
                    not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{60,64}", value) is None or len(value) != 64
                ):
                    findings.append(Finding("present_sha256_invalid", "sha256 fields must be 64 lowercase hex chars", field=str(name)))
        # Encrypted sessions: only the protocol's pre-encryption whitelist
        # (plus connection_outcome result) may remain present.
        visibility = record.get("visibility")
        outcome_cell = fields.get(f"{protocol}.connection_outcome") if protocol else None
        encrypted_session = visibility == "encrypted" or (
            isinstance(outcome_cell, Mapping)
            and outcome_cell.get("state") == "present"
            and outcome_cell.get("value") == "encrypted"
        )
        if encrypted_session and protocol in REQUIRED_PRE_ENCRYPTION_FIELDS:
            allowed_present = set(REQUIRED_PRE_ENCRYPTION_FIELDS[protocol]) | {"connection_outcome"}
            for name, cell in fields.items():
                if not isinstance(name, str) or not name.startswith(protocol + "."):
                    continue
                if isinstance(cell, Mapping) and cell.get("state") == "present":
                    local_name = name.split(".", 1)[1]
                    if local_name not in allowed_present:
                        findings.append(
                            Finding(
                                "encrypted_inner_field_present",
                                f"encrypted session must not present non-whitelisted field {name}",
                                field=name,
                            )
                        )
        # RPC proc-name / sha pair must stay synchronized and match sha256.
        if protocol == "mssql":
            rpc_name = fields.get("mssql.rpc_proc_name")
            rpc_sha = fields.get("mssql.rpc_proc_name_sha256")
            if rpc_name is not None or rpc_sha is not None:
                if not isinstance(rpc_name, Mapping) or not isinstance(rpc_sha, Mapping):
                    findings.append(Finding("rpc_proc_name_sha_sync", "rpc_proc_name and rpc_proc_name_sha256 must both be emitted", field="mssql.rpc_proc_name"))
                else:
                    if rpc_name.get("state") != rpc_sha.get("state") or rpc_name.get("reason_code") != rpc_sha.get("reason_code"):
                        findings.append(Finding("rpc_proc_name_sha_sync", "rpc_proc_name and sha must share state/reason_code", field="mssql.rpc_proc_name"))
                    if rpc_name.get("state") == "present" and rpc_sha.get("state") == "present":
                        if not isinstance(rpc_name.get("value"), str) or rpc_sha.get("value") != norm.sha256_text(rpc_name["value"]):
                            findings.append(Finding("rpc_proc_name_sha_mismatch", "rpc_proc_name_sha256 must equal SHA-256 of emitted rpc_proc_name", field="mssql.rpc_proc_name_sha256"))
        # resultset_index unique mode: present result set requires statement_index
        for name, cell in fields.items():
            if not isinstance(name, str) or not name.endswith(".resultset_index"):
                continue
            if isinstance(cell, Mapping) and cell.get("state") == "present":
                if not isinstance(cell.get("value"), int) or isinstance(cell.get("value"), bool) or cell["value"] < 1:
                    findings.append(Finding("resultset_index_invalid", "resultset_index present must be integer >= 1", field=name))
                statement_key = name.rsplit(".", 1)[0] + ".statement_index"
                if statement_key in fields and fields[statement_key].get("state") != "present":
                    findings.append(Finding("resultset_index_requires_statement", "resultset_index present requires statement_index present", field=name))
    # Health reason codes: ranked, no structural/not-applicable, derived from
    # emitted not_observed cells plus record_reason_codes.
    health = record.get("health_reason_codes")
    if isinstance(health, list):
        allowed_health = set()
        if isinstance(fields, Mapping):
            for cell in fields.values():
                if isinstance(cell, Mapping) and cell.get("state") == "not_observed" and isinstance(cell.get("reason_code"), str):
                    allowed_health.add(cell["reason_code"])
        for code in record.get("record_reason_codes", []) or []:
            if isinstance(code, str) and code in NOT_OBSERVED_REASONS:
                allowed_health.add(code)
        ranks = []
        for code in health:
            if code in ("R_FIELD_STRUCTURALLY_ABSENT", "R_FIELD_NOT_APPLICABLE"):
                findings.append(Finding("health_reason_codes_invalid", f"health must not include {code}", field="health_reason_codes"))
            if not isinstance(code, str) or code not in REASON_PRECEDENCE:
                findings.append(Finding("health_reason_codes_invalid", f"unregistered health code {code!r}", field="health_reason_codes"))
                continue
            ranks.append(REASON_PRECEDENCE[code])
            if isinstance(fields, Mapping) and code not in allowed_health:
                findings.append(Finding("health_reason_codes_invalid", f"health code {code!r} is not emitted by any field/record reason", field="health_reason_codes"))
        if ranks != sorted(ranks):
            findings.append(Finding("health_reason_codes_invalid", "health_reason_codes must be sorted by 12-code rank", field="health_reason_codes"))
        missing_health = allowed_health - set(health)
        if missing_health:
            findings.append(Finding("health_reason_codes_incomplete", f"health_reason_codes missing emitted reasons {sorted(missing_health)}", field="health_reason_codes"))
    return findings

REQUIRED_COVERAGE_COLUMNS = (
    "canonical_name",
    "field_role",
    "producer",
    "output_location",
    "python_kind",
    "type",
    "nullable",
    "allowed_states",
    "allowed_reason_codes_per_state",
    "witness_type",
    "scope",
    "applicability_predicate",
    "sensitivity",
    "persistence_boundary",
    "analyzer_version_state",
    "delivery_state",
)
COVERAGE_EVIDENCE_KEYS = (
    "witness",
    "witnesses",
    "evidence",
    "evidence_ref",
    "evidence_path",
    "verified_evidence",
    "verified_witness",
    "evidence_refs",
)
_PLACEHOLDER_WITNESS_VALUES = frozenset(
    {
        "x",
        "todo",
        "tbd",
        "n/a",
        "na",
        "none",
        "null",
        "verified",
        "pass",
        "ok",
        "placeholder",
        "example",
        "sample",
        "test",
        "unknown",
    }
)
_VERIFIED_WITNESS_PATTERNS = (
    re.compile(r"^restricted-pcap:[A-Za-z0-9][A-Za-z0-9._-]{2,}(?:@sha256:[0-9a-f]{64})?$"),
    re.compile(r"^pr1-evidence:[A-Za-z0-9][A-Za-z0-9._/-]{2,}(?:@sha256:[0-9a-f]{64})?$"),
    re.compile(r"^evidence:[A-Za-z0-9][A-Za-z0-9._/-]{2,}$"),
    re.compile(r"^(?:pcap-sha256|manifest-sha256|sha256):[0-9a-f]{64}$"),
)


def _valid_witness_value(value: Any) -> bool:
    if isinstance(value, str):
        candidate = value.strip()
        if not candidate or candidate.lower() in _PLACEHOLDER_WITNESS_VALUES:
            return False
        return any(pattern.fullmatch(candidate) for pattern in _VERIFIED_WITNESS_PATTERNS)
    if isinstance(value, Mapping):
        kind = value.get("type", value.get("kind"))
        if not isinstance(kind, str) or kind not in {
            "restricted-pcap",
            "pr1-evidence",
            "evidence",
            "pcap-sha256",
            "manifest-sha256",
            "sha256",
        }:
            return False
        sha = value.get("sha256")
        if sha is not None and (
            not isinstance(sha, str) or re.fullmatch(r"[0-9a-f]{64}", sha) is None
        ):
            return False
        if kind in {"pcap-sha256", "manifest-sha256", "sha256"}:
            return isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) is not None
        ref = value.get("ref", value.get("case_id", value.get("id", value.get("path"))))
        if not isinstance(ref, str):
            return False
        candidate = ref.strip()
        if (
            len(candidate) < 3
            or candidate.lower() in _PLACEHOLDER_WITNESS_VALUES
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{2,}", candidate) is None
        ):
            return False
        return True
    if isinstance(value, list):
        return bool(value) and all(_valid_witness_value(item) for item in value)
    return False


def _valid_verified_evidence(entry: Mapping[str, Any]) -> bool:
    any_present = False
    for key in COVERAGE_EVIDENCE_KEYS:
        if key not in entry:
            continue
        value = entry.get(key)
        if value in (None, "", [], {}):
            continue
        any_present = True
        if not _valid_witness_value(value):
            return False
    return any_present


def validate_coverage_map(
    overlay_fields: Mapping[str, Mapping[str, Any]],
    coverage_payload: Any,
    *,
    path: str,
    strict: bool = False,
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
        if strict:
            missing_columns = [
                column
                for column in REQUIRED_COVERAGE_COLUMNS
                if column not in entry or entry.get(column) is None
            ]
            if not any(
                key in entry for key in ("severity", "overlay_severity", "priority", "overlay_priority")
            ):
                missing_columns.append("severity/overlay_severity/priority")
            for column in missing_columns:
                findings.append(
                    Finding(
                        "coverage_structured_column_missing",
                        f"coverage entry lacks required structured column {column!r}",
                        path=path,
                        field=name,
                    )
                )
            protocol_prefix = name.split(".", 1)[0]
            if protocol_prefix in PROTOCOLS:
                findings.extend(
                    validate_field_entry(
                        entry,
                        protocol=protocol_prefix,
                        path=path,
                        strict_structured=False,
                    )
                )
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
        is_verified = verified_flag or (
            isinstance(state, str) and state.strip().lower() in VERIFIED_STRINGS
        )
        if is_verified and not _valid_verified_evidence(entry):
            findings.append(
                Finding(
                    "verified_witness_invalid",
                    "verified coverage item requires explicitly formatted verifiable witness/evidence (restricted-pcap:<case_id>, pr1-evidence:<ref>, or sha256:<64hex>); untyped/placeholder values rejected",
                    path=path,
                    field=name,
                )
            )
    # Recursively reject nested db.encrypted keys/values and planned+verified
    # anywhere in the coverage payload, independent of validate_artifacts.
    for hit in _find_db_encrypted_paths(coverage_payload):
        findings.append(
            Finding(
                "forbidden_db_encrypted",
                f"coverage contains nested db.encrypted at {hit}",
                path=path,
            )
        )
    for hit in _find_planned_verified_paths(coverage_payload):
        findings.append(
            Finding(
                "planned_marked_verified",
                f"coverage contains nested planned+verified flag at {hit}",
                path=path,
            )
        )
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
    output_locations: dict[str, str] = {}
    for proto in PROTOCOLS:
        entries = protocols.get(proto, [])
        per_protocol_entries[proto] = entries
        must_names = declaration.get("protocol_must_fields", {}).get(proto)
        must_entries = [
            str(e.get("canonical_name", ""))
            for e in entries
            if e.get("overlay_severity") == "must" or e.get("severity") == "must"
        ]
        must_count = len(must_entries)
        if isinstance(must_names, list):
            declared_must = [str(x) for x in must_names]
            canonical_names = [str(e.get("canonical_name", "")) for e in entries]
            if len(declared_must) != len(set(declared_must)):
                findings.append(
                    Finding(
                        "overlay_must_fields_mismatch",
                        f"{proto} overlay_must_fields contains duplicate entries",
                        path=str(path),
                    )
                )
            unknown_must = set(declared_must) - set(canonical_names)
            non_must_declared = set(declared_must) - set(must_entries)
            undeclared_must = set(must_entries) - set(declared_must)
            if unknown_must or non_must_declared or undeclared_must:
                findings.append(
                    Finding(
                        "overlay_must_fields_mismatch",
                        (
                            f"{proto} overlay_must_fields must exactly match fields with "
                            f"overlay_severity=must; unknown={sorted(unknown_must)}, "
                                                       f"declared_non_must={sorted(non_must_declared)}, "
                            f"undeclared_must={sorted(undeclared_must)}"
                        ),
                        path=str(path),
                    )
                )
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
            loc = entry.get("output_location")
            if isinstance(loc, str) and loc:
                if loc in output_locations and output_locations[loc] != name:
                    findings.append(
                        Finding(
                            "output_location_duplicate",
                            f"output_location {loc!r} is shared by {output_locations[loc]!r} and {name!r}",
                            path=str(path),
                            field=name,
                        )
                    )
                output_locations.setdefault(loc, name)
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

    # Non-synthetic overlay/candidate must match approved fixed totals and
    # protocol distributions; PR1 approval/priority counts are also fixed.
    schema_label = str(overlay.get("schema", ""))
    if "synthetic" not in schema_label:
        if (computed["fields"], computed["must"], computed["should"]) != (130, 90, 40):
            findings.append(
                Finding(
                    "gate0_target_totals_mismatch",
                    f"overlay computed totals {computed['fields']}/{computed['must']}/{computed['should']} != approved 130/90/40",
                    path=str(path),
                )
            )
        for proto, expected in APPROVED_TARGET_PROTOCOL_COUNTS.items():
            actual = computed["protocols"].get(proto)
            if actual and (actual["fields"], actual["must"], actual["should"]) != (
                expected["fields"],
                expected["must"],
                expected["should"],
            ):
                findings.append(
                    Finding(
                        "gate0_target_protocol_counts_mismatch",
                        f"overlay computed {proto} counts {actual} != approved {expected}",
                        path=str(path),
                    )
                )
        priority_counts = overlay.get("priority_counts")
        if isinstance(priority_counts, Mapping):
            for code, expected_value in (("P0", 90), ("P1", 36), ("P2", 4)):
                if priority_counts.get(code) != expected_value:
                    findings.append(
                        Finding(
                            "gate0_target_totals_mismatch",
                            f"overlay priority_counts.{code} must equal approved {expected_value}",
                            path=str(path),
                        )
                    )
    # Pre-encryption retained values (connection_outcome=encrypted retention).
    retained = overlay.get("pre_encryption_retained_values")
    if isinstance(retained, Mapping):
        for proto in PROTOCOLS:
            key = f"{proto}.connection_outcome"
            values = retained.get(key)
            if not isinstance(values, list) or "encrypted" not in values:
                findings.append(
                    Finding(
                        "pre_encryption_retained_values_mismatch",
                        f"pre_encryption_retained_values.{key} must retain encrypted",
                        path=str(path),
                    )
                )
    elif "synthetic" not in schema_label and schema_label != "xbits.db-five-protocols-field-overlay/v0.3.4-candidate":
        if schema_label == "xbits.db-field-overlay/v0.7-r4":
            findings.append(
                Finding(
                    "pre_encryption_retained_values_missing",
                    "PR-1 overlay must declare pre_encryption_retained_values with encrypted connection_outcome",
                    path=str(path),
                )
            )

    # db.encrypted forbidden anywhere (keys and nested values).
    for hit in _find_db_encrypted_paths(overlay):
        findings.append(Finding("forbidden_db_encrypted", f"db.encrypted appears at {hit}", path=str(path)))
    for hit in _find_planned_verified_paths(overlay):
        findings.append(Finding("planned_marked_verified", f"planned artifact marked verified at {hit}", path=str(path)))

    # Baseline binding if available.
    base = declaration.get("base_catalog", {})
    base_sha = declaration.get("base_catalog_sha256") or (base.get("sha256") if isinstance(base, Mapping) else None)
    if baseline_path is None:
        candidate = Path(__file__).resolve().parents[4] / "src" / "xbits_ntm" / "db" / "field_catalog_v0.7.json"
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

    # 12-code total order (ranked) and allowed states.
    expected_reason_order = [
        ("R_ANALYZER_UNAVAILABLE", 1, ["not_observed"]),
        ("R_ANALYZER_RECORD_MISSING", 2, ["not_observed"]),
        ("R_OBJECT_MISSING", 3, ["not_observed"]),
        ("R_ENCRYPTED_CONTENT", 4, ["not_observed"]),
        ("R_OBJECT_TRUNCATED", 5, ["not_observed"]),
        ("R_CAPTURE_LOSS", 6, ["not_observed"]),
        ("R_REASSEMBLY_INCOMPLETE", 7, ["not_observed"]),
        ("R_MALFORMED_RECORD", 8, ["not_observed"]),
        ("R_FIELD_DECODE_UNSUPPORTED", 9, ["not_observed"]),
        ("R_FIELD_ENUM_UNKNOWN", 10, ["not_observed"]),
        ("R_FIELD_STRUCTURALLY_ABSENT", 11, ["absent"]),
        ("R_FIELD_NOT_APPLICABLE", 12, ["not_applicable"]),
    ]
    order_copies = _collect_key_values(overlay, "db_reason_code_total_order")
    if not order_copies:
        reason_delta = overlay.get("reason_code_delta")
        if isinstance(reason_delta, Mapping) and isinstance(reason_delta.get("full_effective_registry"), list):
            registry: list[dict[str, Any]] = []
            for item in reason_delta["full_effective_registry"]:
                if isinstance(item, Mapping):
                    registry.append(
                        {
                            "code": item.get("code"),
                            "rank": item.get("rank"),
                            "allowed_states": item.get("allowed_states")
                            or item.get("allowed_field_states"),
                        }
                    )
            if registry:
                order_copies = [registry]
    if not order_copies:
        findings.append(
            Finding("reason_order_missing", "db_reason_code_total_order or PR-1 reason_code_delta.full_effective_registry is required", path=str(path))
        )
    for order in order_copies:
        if not isinstance(order, list) or len(order) != len(expected_reason_order):
            findings.append(
                Finding("reason_order_mismatch", f"db_reason_code_total_order must have 12 ranked codes, got {order!r}", path=str(path))
            )
            continue
        normalized = []
        for item in order:
            if not isinstance(item, Mapping):
                normalized.append(None)
            else:
                normalized.append(
                    (
                        str(item.get("code")),
                        item.get("rank"),
                        list(item.get("allowed_states") or []),
                    )
                )
        expected = [(code, rank, states) for code, rank, states in expected_reason_order]
        if normalized != expected:
            findings.append(
                Finding("reason_order_mismatch", "db_reason_code_total_order does not match frozen 12-code order/states", path=str(path))
            )

    # Gate0 approval/doc/inputs bindings and frozen target totals/counts.
    gate_copies = _collect_key_values(overlay, "gate0_bindings")
    approval = overlay.get("approval")
    if not gate_copies and isinstance(approval, Mapping):
        approved_totals = approval.get("approved_totals")
        approval_priority = approval.get("priority_counts")
        combined_totals: dict[str, Any] = {}
        if isinstance(approved_totals, Mapping):
            combined_totals.update(approved_totals)
        if isinstance(approval_priority, Mapping):
            combined_totals.update(approval_priority)
        gate_copies = [
            {
                "approval_record": {"sha256": approval.get("approval_record_sha256")},
                "gate0_doc": {"sha256": approval.get("gate0_document_sha256")},
                "gate0_inputs": {"sha256": approval.get("gate0_inputs_sha256")},
                "target_totals": combined_totals,
                "target_protocol_counts": approval.get("protocol_counts"),
            }
        ]
        # Optional advisor binding checks when declared by PR-1 approval.
        if approval.get("advisor_overlay_sha256") not in (None, "dc60f67e9dd60722eebf6c06b087c7b2c43b2a7ccedab1d2554e51941f3f1566"):
            findings.append(
                Finding("approval_advisor_sha_mismatch", "approval.advisor_overlay_sha256 must equal v0.3.4 JSON sha", path=str(path))
            )
        if approval.get("advisor_overlay_md_sha256") not in (None, "aa1947b57c45e66decc30918b7bbf66b56937ef3e4b7c6ce3decc4283edb1c09"):
            findings.append(
                Finding("approval_advisor_sha_mismatch", "approval.advisor_overlay_md_sha256 must equal v0.3.4 MD sha", path=str(path))
            )
    if not gate_copies:
        findings.append(Finding("gate0_bindings_missing", "gate0_bindings or PR-1 approval SHA bindings are required", path=str(path)))
    for binding in gate_copies:
        if not isinstance(binding, Mapping):
            findings.append(Finding("gate0_bindings_invalid", "gate0_bindings must be an object", path=str(path)))
            continue
        for key in ("approval_record", "gate0_doc", "gate0_inputs"):
            item = binding.get(key)
            expected_sha = GATE0_BINDINGS_SHA256[key]
            if not isinstance(item, Mapping) or item.get("sha256") != expected_sha:
                findings.append(
                    Finding(
                        "gate0_binding_mismatch",
                        f"gate0_bindings.{key}.sha256 must equal {expected_sha}",
                        path=str(path),
                    )
                )
        target_totals = binding.get("target_totals")
        if not isinstance(target_totals, Mapping):
            findings.append(
                Finding(
                    "gate0_target_totals_missing",
                    "gate0_bindings.target_totals is required (must equal approved 130/90/40; P0 90/P1 36/P2 4)",
                    path=str(path),
                )
            )
        else:
            for key, expected_value in APPROVED_TARGET_TOTALS.items():
                if target_totals.get(key) != expected_value:
                    findings.append(
                        Finding(
                            "gate0_target_totals_mismatch",
                            f"gate0_bindings.target_totals.{key} must equal approved fixed value {expected_value}, got {target_totals.get(key)!r}",
                            path=str(path),
                        )
                    )
        target_counts = binding.get("target_protocol_counts")
        if not isinstance(target_counts, Mapping):
            findings.append(
                Finding(
                    "gate0_target_protocol_counts_missing",
                    "gate0_bindings.target_protocol_counts is required (five approved protocol counts)",
                    path=str(path),
                )
            )
        else:
            for proto, expected in APPROVED_TARGET_PROTOCOL_COUNTS.items():
                declared = target_counts.get(proto)
                if not isinstance(declared, Mapping):
                    findings.append(
                        Finding(
                            "gate0_target_protocol_counts_mismatch",
                            f"gate0_bindings.target_protocol_counts.{proto} missing or invalid; expected {expected}",
                            path=str(path),
                        )
                    )
                    continue
                for key, expected_value in expected.items():
                    if declared.get(key) != expected_value:
                        findings.append(
                            Finding(
                                "gate0_target_protocol_counts_mismatch",
                                f"gate0_bindings.target_protocol_counts.{proto}.{key} must equal approved fixed value {expected_value}, got {declared.get(key)!r}",
                                path=str(path),
                            )
                        )
            extra_protos = set(target_counts) - set(APPROVED_TARGET_PROTOCOL_COUNTS)
            if extra_protos:
                findings.append(
                    Finding(
                        "gate0_target_protocol_counts_mismatch",
                        f"gate0_bindings.target_protocol_counts has unexpected protocols {sorted(extra_protos)}",
                        path=str(path),
                    )
                )
    final_ref = overlay.get("final_decisions_ref")
    if final_ref is not None:
        if not isinstance(final_ref, Mapping) or final_ref.get("sha256") != GATE0_BINDINGS_SHA256["v0_3_1_final_decisions"]:
            findings.append(
                Finding(
                    "final_decisions_ref_mismatch",
                    f"final_decisions_ref.sha256 must equal {GATE0_BINDINGS_SHA256['v0_3_1_final_decisions']}",
                    path=str(path),
                )
            )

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
                        strict_structured=strict_structured,
                    )
                )
            elif strict_structured:
                findings.append(Finding("structured_column_missing", "applicability_predicate is required", path=str(path), field=name))

    # parse_blind_B must be derived from the ranked not_observed codes minus
    # R_ENCRYPTED_CONTENT, and every copy in the overlay must agree.
    rank_entries = order_copies[0] if order_copies else overlay.get("db_reason_code_total_order")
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
    if not parse_blind_copies:
        findings.append(Finding("parse_blind_missing", "parse_blind_B is required", path=str(path)))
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

    # Pre-encryption preserved fields are required and must match the frozen
    # five-protocol whitelist (protocol-local or canonical names accepted;
    # connection_outcome=encrypted is an allowed optional entry).
    pre_copies: list[Any] = []
    if "pre_encryption_preserved_fields" in overlay:
        pre_copies.append(overlay.get("pre_encryption_preserved_fields"))
    semantics = overlay.get("semantics_decisions")
    if isinstance(semantics, Mapping):
        removed = semantics.get("3_db_encrypted_removed")
        if isinstance(removed, Mapping) and "pre_encryption_preserved_fields" in removed:
            pre_copies.append(removed.get("pre_encryption_preserved_fields"))
    raw_protocols = overlay.get("protocols")
    if isinstance(raw_protocols, Mapping):
        for protocol_value in raw_protocols.values():
            if isinstance(protocol_value, Mapping) and "pre_encryption_preserved_fields" in protocol_value:
                protocol_pre = protocol_value.get("pre_encryption_preserved_fields")
                if isinstance(protocol_pre, Mapping):
                    pre_copies.append(protocol_pre)
    if not pre_copies:
        pre_copies = _collect_key_values(overlay, "pre_encryption_preserved_fields")
    if not pre_copies:
        findings.append(
            Finding("pre_encryption_missing", "pre_encryption_preserved_fields is required", path=str(path))
        )
    else:
        for pre in pre_copies:
            if not isinstance(pre, Mapping):
                findings.append(
                    Finding("pre_encryption_invalid", "pre_encryption_preserved_fields must be an object", path=str(path))
                )
                continue
            seen_findings: set[tuple[str, str]] = set()
            for required_proto, required_fields in REQUIRED_PRE_ENCRYPTION_FIELDS.items():
                if required_proto not in pre:
                    findings.append(
                        Finding(
                            "pre_encryption_protocol_missing",
                            f"pre-encryption whitelist is missing protocol {required_proto}",
                            path=str(path),
                        )
                    )
            for proto, names in pre.items():
                if not isinstance(names, list):
                    findings.append(
                        Finding("pre_encryption_invalid", f"{proto} pre-encryption whitelist must be list", path=str(path))
                    )
                    continue
                resolved_names: set[str] = set()
                for item in names:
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
                        continue
                    if not canonical.startswith(str(proto) + "."):
                        key = (str(proto), raw_item)
                        if key not in seen_findings:
                            seen_findings.add(key)
                            findings.append(
                                Finding("pre_encryption_cross_protocol", f"{proto} whitelist references {canonical}", path=str(path))
                            )
                        continue
                    if "=" in raw_item:
                        expected_value = raw_item.split("=", 1)[1]
                        spec = all_fields[canonical]
                        enum_values = spec.get("enum")
                        if isinstance(enum_values, list) and enum_values and expected_value not in enum_values:
                            findings.append(
                                Finding("pre_encryption_enum_value", f"{proto} whitelist value {raw_item!r} not in frozen enum", path=str(path))
                            )
                        if canonical.endswith(".connection_outcome"):
                            resolved_names.add("connection_outcome=encrypted" if expected_value == "encrypted" else "connection_outcome")
                            continue
                    local_name = canonical.split(".", 1)[1]
                    resolved_names.add(local_name)
                required = REQUIRED_PRE_ENCRYPTION_FIELDS.get(str(proto))
                if required is not None:
                    missing = required - resolved_names
                    if missing:
                        key = (str(proto), "missing:" + ",".join(sorted(missing)))
                        if key not in seen_findings:
                            seen_findings.add(key)
                            findings.append(
                                Finding(
                                    "pre_encryption_whitelist_mismatch",
                                    f"{proto} pre-encryption whitelist missing required fields {sorted(missing)}",
                                    path=str(path),
                                )
                            )
                    allowed = set(required) | {"connection_outcome", "connection_outcome=encrypted"}
                    extras = resolved_names - allowed
                    if extras:
                        findings.append(
                            Finding(
                                "pre_encryption_whitelist_extra",
                                f"{proto} pre-encryption whitelist has non-whitelisted fields {sorted(extras)}",
                                path=str(path),
                            )
                        )
        # All top-level/nested copies must be identical after resolving names.
        canonical_copies: list[dict[str, list[str]]] = []
        for pre in pre_copies:
            if not isinstance(pre, Mapping):
                canonical_copies.append({})
                continue
            canonical_map: dict[str, list[str]] = {}
            for proto, names in pre.items():
                resolved: list[str] = []
                for item in names if isinstance(names, list) else []:
                    raw_item = str(item)
                    field_part = raw_item.split("=", 1)[0]
                    canonical = field_part
                    if canonical not in all_fields and not canonical.startswith(str(proto) + "."):
                        candidate = f"{proto}.{field_part}"
                        if candidate in all_fields:
                            canonical = candidate
                    resolved.append(canonical)
                canonical_map[str(proto)] = sorted(resolved)
            canonical_copies.append(canonical_map)
        if len(canonical_copies) > 1 and any(copy != canonical_copies[0] for copy in canonical_copies[1:]):
            findings.append(
                Finding(
                    "pre_encryption_copy_mismatch",
                    "top-level and nested pre_encryption_preserved_fields copies differ",
                    path=str(path),
                )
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


def _coverage_entry_map(coverage_payload: Any) -> dict[str, Mapping[str, Any]]:
    raw = coverage_payload
    if isinstance(raw, Mapping):
        for key in ("fields", "field_coverage", "coverage", "effective_fields"):
            if key in raw:
                raw = raw[key]
                break
    entries: dict[str, Mapping[str, Any]] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if isinstance(value, Mapping):
                entries[str(key)] = value
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, Mapping) and item.get("canonical_name"):
                entries[str(item["canonical_name"])] = item
    return entries


def _cross_check_overlay_coverage(
    overlay_fields: Mapping[str, Mapping[str, Any]],
    coverage_payload: Any,
    *,
    overlay_payload: Mapping[str, Any] | None,
    coverage_path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    coverage_entries = _coverage_entry_map(coverage_payload)
    compare_columns = (
        "field_role",
        "producer",
        "output_location",
        "python_kind",
        "nullable",
        "allowed_states",
        "allowed_reason_codes_per_state",
        "witness_type",
        "scope",
        "applicability_predicate",
        "sensitivity",
        "persistence_boundary",
        "analyzer_version_state",
        "delivery_state",
    )
    for name, overlay_entry in overlay_fields.items():
        coverage_entry = coverage_entries.get(name)
        if coverage_entry is None:
            continue
        for column in compare_columns:
            if column not in overlay_entry or column not in coverage_entry:
                continue
            left = overlay_entry.get(column)
            right = coverage_entry.get(column)
            if column == "allowed_reason_codes_per_state" and isinstance(left, Mapping) and isinstance(right, Mapping):
                left_norm = {k: sorted(v) if isinstance(v, list) else v for k, v in left.items()}
                right_norm = {k: sorted(v) if isinstance(v, list) else v for k, v in right.items()}
                equal = left_norm == right_norm
            elif column == "allowed_states" and isinstance(left, list) and isinstance(right, list):
                equal = set(left) == set(right)
            else:
                equal = left == right
            if not equal:
                findings.append(
                    Finding(
                        "overlay_coverage_mismatch",
                        f"overlay field {column} differs from effective coverage entry: overlay={left!r} coverage={right!r}",
                        path=coverage_path,
                        field=name,
                    )
                )
    if isinstance(overlay_payload, Mapping) and isinstance(coverage_payload, Mapping):
        overlay_pre = overlay_payload.get("pre_encryption_preserved_fields")
        coverage_pre = coverage_payload.get("pre_encryption_preserved_fields")
        if isinstance(overlay_pre, Mapping) and isinstance(coverage_pre, Mapping):
            for proto in PROTOCOLS:
                left = overlay_pre.get(proto)
                right = coverage_pre.get(proto)
                if isinstance(left, list) and isinstance(right, list):
                    if {str(x) for x in left} != {str(x) for x in right}:
                        findings.append(
                            Finding(
                                "overlay_coverage_mismatch",
                                f"pre_encryption_preserved_fields.{proto} differs between overlay and coverage",
                                path=coverage_path,
                            )
                        )
    return findings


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
    overlay_payload: Mapping[str, Any] | None = None
    if overlay is not None:
        overlay_report = validate_overlay_file(
            overlay,
            baseline_path=baseline,
            strict_structured=strict_structured,
            expected_totals=expected_totals,
        )
        findings.extend(overlay_report["findings"])
        try:
            raw = _load_json(overlay)
        except ValueError:
            raw = None
        if isinstance(raw, Mapping):
            overlay_payload = raw
            protocols, _ = extract_overlay_fields(raw)
            for entries in protocols.values():
                for entry in entries:
                    if entry.get("canonical_name"):
                        overlay_fields[str(entry["canonical_name"])] = entry
    coverage_payload: Any = None
    if coverage is not None:
        if not overlay_fields:
            findings.append(Finding("coverage_requires_overlay", "coverage validation requires --overlay", path=str(coverage)))
        else:
            try:
                coverage_payload = _load_json(coverage)
            except ValueError as exc:
                coverage_payload = None
                findings.append(Finding("coverage_invalid_json", f"coverage artifact is invalid JSON: {exc}", path=str(coverage)))
            if coverage_payload is not None:
                found = validate_coverage_map(
                    overlay_fields,
                    coverage_payload,
                    path=str(coverage),
                    strict=strict_structured,
                )
                findings.extend(found)
                findings.extend(
                    _cross_check_overlay_coverage(
                        overlay_fields,
                        coverage_payload,
                        overlay_payload=overlay_payload,
                        coverage_path=str(coverage),
                    )
                )
                # Also reject db.encrypted (keys and nested values) and
                # planned+verified anywhere in coverage.
                for hit in _find_db_encrypted_paths(coverage_payload):
                    findings.append(Finding("forbidden_db_encrypted", f"coverage contains db.encrypted at {hit}", path=str(coverage)))
                for hit in _find_planned_verified_paths(coverage_payload):
                    findings.append(Finding("planned_marked_verified", f"coverage planned artifact marked verified at {hit}", path=str(coverage)))
    observation_binding = (
        overlay_payload.get("observation_schema")
        if isinstance(overlay_payload, Mapping)
        else None
    )
    algorithms_binding = (
        overlay_payload.get("normalization_algorithms")
        if isinstance(overlay_payload, Mapping)
        else None
    )
    formal_pr1_overlay = (
        isinstance(overlay_payload, Mapping)
        and overlay_payload.get("schema") == "xbits.db-field-overlay/v0.7-r4"
    )
    if schema_path is not None:
        if not schema_path.is_file():
            findings.append(Finding("schema_missing", "PR-1 observation schema artifact is missing", path=str(schema_path)))
        else:
            text = schema_path.read_text(encoding="utf-8")
            try:
                schema_payload = json.loads(text)
            except ValueError as exc:
                findings.append(Finding("schema_invalid_json", f"observation schema is invalid JSON: {exc}", path=str(schema_path)))
                schema_payload = None
            if isinstance(observation_binding, Mapping):
                declared_sha = observation_binding.get("sha256")
                if not isinstance(declared_sha, str) or re.fullmatch(r"[0-9a-f]{64}", declared_sha) is None:
                    findings.append(Finding("schema_binding_missing", "overlay observation_schema.sha256 is missing/invalid", path=str(schema_path)))
                else:
                    actual_schema_sha = _sha256_file(schema_path)
                    if actual_schema_sha != declared_sha:
                        findings.append(
                            Finding(
                                "schema_sha_mismatch",
                                f"observation schema sha256 {actual_schema_sha} != overlay-declared {declared_sha}",
                                path=str(schema_path),
                            )
                        )
                declared_path = observation_binding.get("path")
                if isinstance(declared_path, str) and Path(declared_path).name != schema_path.name:
                    findings.append(
                        Finding(
                            "schema_path_mismatch",
                            f"schema artifact filename {schema_path.name!r} != overlay-declared {Path(declared_path).name!r}",
                            path=str(schema_path),
                        )
                    )
            elif formal_pr1_overlay:
                findings.append(Finding("schema_binding_missing", "PR-1 overlay must declare observation_schema.sha256 binding", path=str(schema_path)))
            if schema_payload is not None:
                for hit in _find_db_encrypted_paths(schema_payload):
                    findings.append(Finding("forbidden_db_encrypted", f"observation schema contains db.encrypted at {hit}", path=str(schema_path)))
                if isinstance(observation_binding, Mapping):
                    declared_id = observation_binding.get("id")
                    actual_id = schema_payload.get("$id") if isinstance(schema_payload, Mapping) else None
                    if isinstance(declared_id, str) and isinstance(actual_id, str) and declared_id != actual_id:
                        findings.append(
                            Finding(
                                "schema_id_mismatch",
                                f"schema $id {actual_id!r} != overlay-declared observation_schema.id {declared_id!r}",
                                path=str(schema_path),
                            )
                        )
                for finding in validate_schema_payload(schema_payload):
                    finding["path"] = str(schema_path)
                    findings.append(finding)
    if algorithms_path is not None:
        if not algorithms_path.is_file():
            findings.append(Finding("algorithms_missing", "PR-1 algorithms golden artifact is missing", path=str(algorithms_path)))
        else:
            try:
                payload = _load_json(algorithms_path)
            except ValueError as exc:
                findings.append(Finding("algorithms_invalid_json", f"algorithms artifact is invalid JSON: {exc}", path=str(algorithms_path)))
                payload = None
            if isinstance(algorithms_binding, Mapping):
                declared_algo_sha = algorithms_binding.get("sha256")
                if not isinstance(declared_algo_sha, str) or re.fullmatch(r"[0-9a-f]{64}", declared_algo_sha) is None:
                    findings.append(Finding("algorithms_binding_missing", "overlay normalization_algorithms.sha256 is missing/invalid", path=str(algorithms_path)))
                else:
                    actual_algo_sha = _sha256_file(algorithms_path)
                    if actual_algo_sha != declared_algo_sha:
                        findings.append(
                            Finding(
                                "algorithms_sha_mismatch",
                                f"algorithms artifact sha256 {actual_algo_sha} != overlay-declared {declared_algo_sha}",
                                path=str(algorithms_path),
                            )
                        )
                declared_path = algorithms_binding.get("path")
                if isinstance(declared_path, str) and Path(declared_path).name != algorithms_path.name:
                    findings.append(
                        Finding(
                            "algorithms_path_mismatch",
                            f"algorithms artifact filename {algorithms_path.name!r} != overlay-declared {Path(declared_path).name!r}",
                            path=str(algorithms_path),
                        )
                    )
            elif formal_pr1_overlay:
                findings.append(Finding("algorithms_binding_missing", "PR-1 overlay must declare normalization_algorithms.sha256 binding", path=str(algorithms_path)))
            if payload is not None:
                text = json.dumps(payload, ensure_ascii=False)
                for algo_name in ALGORITHM_NAMES:
                    aliases = [algo_name] + [k for k, v in ALGORITHM_ALIASES.items() if v == algo_name]
                    if not any(alias in text for alias in aliases):
                        findings.append(Finding("algorithm_missing", f"algorithms artifact lacks {algo_name}", path=str(algorithms_path)))
                if "golden" not in text.lower() and "vector" not in text.lower():
                    findings.append(Finding("golden_vectors_missing", "algorithms artifact lacks golden vectors", path=str(algorithms_path)))
                findings.extend(verify_algorithms_vectors(payload))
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
