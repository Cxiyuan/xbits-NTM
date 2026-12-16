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
    for key in (
        "golden_vectors",
        "vectors",
        "cases",
        "examples",
        "test_vectors",
        "vectors_golden",
        "tests",
    ):
        value = container.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, Mapping)]
        if isinstance(value, Mapping):
            nested = [v for v in value.values() if isinstance(v, Mapping)]
            if nested:
                return nested
    return []


def _collect_algorithm_vectors(payload: Any) -> dict[str, list[Mapping[str, Any]]]:
    found: dict[str, list[Mapping[str, Any]]] = {name: [] for name in ALGORITHM_NAMES}

    def add(name: str, value: Any) -> None:
        if isinstance(value, list):
            found[name].extend(item for item in value if isinstance(item, Mapping))
        elif isinstance(value, Mapping):
            vectors = _algo_vectors_from_container(value)
            if vectors:
                found[name].extend(vectors)
            else:
                named = [
                    v
                    for v in value.values()
                    if isinstance(v, Mapping)
                ]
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
                        "expected",
                        "sha256",
                        "session_key",
                    )
                ):
                    found[name].append(value)

    def walk(obj: Any) -> None:
        if isinstance(obj, Mapping):
            for ident_key in ("algorithm", "norm_version", "name", "id", "version"):
                ident = obj.get(ident_key)
                if isinstance(ident, str) and ident in found:
                    add(ident, obj)
                    break
            for key, value in obj.items():
                if key in found:
                    add(key, value)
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
    _, sql_text = _get_first(
        vector,
        ("input", "input_sql", "sql", "sql_text", "raw_sql", "input_unicode", "sql_unicode"),
    )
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
        or vector.get("expected_fail") is True
    )
    _, expected_reason = _get_first(
        vector, ("reason_code", "expected_reason_code", "error")
    )
    if expected_reason is not None and not fail_flag:
        fail_flag = True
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
    if expected_template is not None and expected_sha is None:
        pass
    return issues


def _verify_proc_name_vector(vector: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    _, expected_sha = _get_first(
        vector, ("sha256", "proc_name_sha256", "expected_sha256", "output_sha256")
    )
    _, expected_name = _get_first(
        vector, ("proc_name", "emitted", "expected_name", "output", "expected_output")
    )
    _, expected_reason = _get_first(vector, ("reason_code", "expected_reason_code", "error"))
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
        ("key_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "input_bytes_hex"),
        ("input_utf8", "key", "input"),
    )
    if raw is None:
        return [f"redis-key-v1 vector input invalid: {err}"]
    _, expected_sha = _get_first(
        vector, ("sha256", "key_sha256", "expected_sha256", "output_sha256")
    )
    computed = norm.sha256_bytes(raw)
    if not isinstance(expected_sha, str):
        issues.append("redis-key-v1 vector lacks sha256 expectation")
    elif expected_sha.lower() != computed:
        issues.append(f"redis-key-v1 sha256 mismatch: {computed} != {expected_sha.lower()}")
    _, expected_len = _get_first(vector, ("key_bytes", "bytes", "length", "len"))
    if expected_len is not None and expected_len != len(raw):
        issues.append(f"redis-key-v1 key_bytes mismatch: {len(raw)} != {expected_len}")
    return issues


def _verify_redis_script_vector(vector: Mapping[str, Any]) -> list[str]:
    raw, err = _extract_bytes(
        vector,
        ("script_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "script_hex"),
        ("script_utf8", "script", "input_utf8", "input"),
    )
    if raw is None:
        return [f"redis-script-v1 vector input invalid: {err}"]
    _, expected_sha = _get_first(
        vector, ("sha256", "script_sha256", "eval_script_sha256", "expected_sha256", "output_sha256")
    )
    computed = norm.sha256_bytes(raw)
    if not isinstance(expected_sha, str):
        return ["redis-script-v1 vector lacks sha256 expectation"]
    if expected_sha.lower() != computed:
        return [f"redis-script-v1 sha256 mismatch: {computed} != {expected_sha.lower()}"]
    return []


def _verify_error_message_vector(vector: Mapping[str, Any]) -> list[str]:
    key, hex_value = _get_first(
        vector, ("raw_bytes_hex", "input_hex", "bytes_hex", "message_bytes_hex", "input_bytes_hex")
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
        vector, ("sha256", "error_message_sha256", "expected_sha256", "output_sha256")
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
    args = None
    for list_key in ("args", "components", "inputs", "values_list"):
        if isinstance(vector.get(list_key), list):
            args = vector[list_key]
            break
    if args is None:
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


def _schema_walk(obj: Any, key: str | None = None):
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            yield k, v
            yield from _schema_walk(v, str(k))
    elif isinstance(obj, list):
        for item in obj:
            yield key or "", item
            yield from _schema_walk(item, key)


def _schema_collect_enum_sets(payload: Any) -> list[set[str]]:
    sets: list[set[str]] = []
    for k, v in _schema_walk(payload):
        if k == "enum" and isinstance(v, list):
            values = {str(x) for x in v if isinstance(x, str)}
            if values:
                sets.append(values)
        if k == "const" and isinstance(v, str):
            sets.append({v})
    return sets


def _schema_collect_strings(payload: Any) -> set[str]:
    return {v for _, v in _schema_walk(payload) if isinstance(v, str)}


def _schema_properties(payload: Any) -> dict[str, Any]:
    props: dict[str, Any] = {}
    for k, v in _schema_walk(payload):
        if k == "properties" and isinstance(v, Mapping):
            for name, value in v.items():
                props.setdefault(str(name), value)
    return props


def _schema_find_mapping(payload: Any, target_key: str) -> Mapping[str, Any] | None:
    for k, v in _schema_walk(payload):
        if k == target_key and isinstance(v, Mapping):
            return v
    return None


def validate_schema_payload(payload: Any) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(payload, Mapping) or not payload:
        return [Finding("schema_invalid_structure", "observation schema must be a non-empty JSON object")]

    if not isinstance(payload.get("$schema"), str) or not payload.get("$schema", "").startswith("http"):
        findings.append(
            Finding("schema_invalid_structure", "schema must declare a JSON Schema $schema URI")
        )
    root_props = payload.get("properties")
    if not isinstance(root_props, Mapping) or not root_props:
        findings.append(Finding("schema_invalid_structure", "schema root must declare a properties object"))
        root_props = {}
    if payload.get("type") not in (None, "object"):
        findings.append(Finding("schema_invalid_structure", "schema root type must be object"))
    required_root_props = ("schema", "protocol", "record_kind", "fields", "db_session")
    for prop in required_root_props:
        if prop not in root_props:
            findings.append(
                Finding(
                    "schema_required_property_missing",
                    f"schema root properties lacks required property {prop!r}",
                )
            )

    enum_sets = _schema_collect_enum_sets(payload)
    strings = _schema_collect_strings(payload)
    props = _schema_properties(payload)

    # Root schema identifier must be structurally constrained to observation v1.
    schema_prop = root_props.get("schema")
    schema_prop_ok = False
    if schema_prop is not None:
        for enum_set in _schema_collect_enum_sets(schema_prop):
            if "xbits.db-observation/v1" in enum_set:
                schema_prop_ok = True
    if not schema_prop_ok:
        findings.append(
            Finding(
                "schema_contract_token_missing",
                "schema.properties.schema must const/enum constrain xbits.db-observation/v1",
            )
        )

    def enum_contains(prop_name: str, required_values: set[str], kind: str) -> None:
        prop = root_props.get(prop_name)
        found = any(required_values.issubset(enum_set) for enum_set in _schema_collect_enum_sets(prop))
        if not found:
            findings.append(
                Finding(kind, f"schema.properties.{prop_name} enum must contain {sorted(required_values)}")
            )

    enum_contains("protocol", set(PROTOCOLS), "schema_protocol_enum_missing")
    enum_contains("record_kind", {"session", "statement", "result_set"}, "schema_record_kind_enum_missing")
    enum_contains("fields", set(STATES), "schema_field_state_enum_missing")
    # reason code enum must carry all 12 registered DB reason codes.
    if not any(REGISTERED_REASON_CODES.issubset(enum_set) for enum_set in enum_sets):
        findings.append(
            Finding(
                "schema_reason_codes_missing",
                "schema must define an enum/const set containing all 12 registered DB reason codes",
            )
        )

    # Field cell structure must define state/value/reason_code and field names.
    for required_prop in ("state", "value", "reason_code"):
        if required_prop not in props:
            findings.append(
                Finding(
                    "schema_field_cell_missing",
                    f"schema lacks field cell property {required_prop!r}",
                )
            )
    for required_field in (
        "sql_template",
        "sql_sha256",
        "rpc_proc_name",
        "rpc_proc_name_sha256",
        "resultset_index",
    ):
        if not any(
            key == required_field or key.endswith("." + required_field)
            for key in props
        ):
            findings.append(
                Finding(
                    "schema_required_field_missing",
                    f"observation schema lacks field/property for {required_field!r}",
                )
            )

    # db_session block structure and session_key formula constraints.
    db_session = root_props.get("db_session")
    if not isinstance(db_session, Mapping):
        db_session = _schema_find_mapping(payload, "db_session")
    if not isinstance(db_session, Mapping):
        findings.append(Finding("schema_session_key_missing", "schema lacks db_session object definition"))
    else:
        ds_props = db_session.get("properties")
        if not isinstance(ds_props, Mapping):
            ds_props = {}
        required_ds = (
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
        )
        for key in required_ds:
            if key not in ds_props:
                findings.append(
                    Finding(
                        "schema_session_key_missing",
                        f"db_session.properties lacks required key {key!r}",
                    )
                )
        required_list = db_session.get("required")
        if not isinstance(required_list, list):
            findings.append(
                Finding(
                    "schema_session_required_missing",
                    "db_session must declare required fields list",
                )
            )
        else:
            mandatory = {
                "schema",
                "engine_id",
                "capture_scope_id",
                "analyzer_component",
                "analyzer_version",
                "session_start_ts_ns",
                "method",
                "session_key",
            }
            missing_required = mandatory - set(map(str, required_list))
            if missing_required:
                findings.append(
                    Finding(
                        "schema_session_required_missing",
                        f"db_session.required lacks {sorted(missing_required)}",
                    )
                )
        db_session_strings = _schema_collect_strings(db_session)
        db_session_enums = _schema_collect_enum_sets(db_session)
        if "xbits.db-session/v1" not in db_session_strings:
            findings.append(
                Finding(
                    "schema_contract_token_missing",
                    "db_session schema must constrain xbits.db-session/v1",
                )
            )
        if not any({"uid", "tuple"}.issubset(enum_set) for enum_set in db_session_enums):
            findings.append(
                Finding(
                    "schema_session_key_missing",
                    "db_session.method must enum constrain uid|tuple",
                )
            )
        session_key_schema = ds_props.get("session_key")
        if not isinstance(session_key_schema, Mapping):
            findings.append(Finding("schema_session_key_missing", "db_session.session_key definition missing"))
        else:
            sk_text = json.dumps(session_key_schema, ensure_ascii=False)
            if "dbk1:" not in sk_text and "^dbk1" not in sk_text:
                findings.append(
                    Finding(
                        "schema_session_key_missing",
                        "db_session.session_key must constrain dbk1: formula format",
                    )
                )
        fallback_schema = ds_props.get("fallback")
        if isinstance(fallback_schema, Mapping):
            fb_props = fallback_schema.get("properties")
            if not isinstance(fb_props, Mapping):
                fb_props = _schema_properties(fallback_schema)
            for key in ("transport", "orig_h", "orig_p", "resp_h", "resp_p", "first_packet_ts_ns"):
                if key not in fb_props:
                    findings.append(
                        Finding(
                            "schema_session_key_missing",
                            f"db_session.fallback.properties lacks {key!r}",
                        )
                    )
        else:
            findings.append(
                Finding("schema_session_key_missing", "db_session.fallback object definition missing")
            )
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
                vec, ("reason_code", "expected_reason_code", "error")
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
        ("key_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "input_bytes_hex"),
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
                vec, ("sha256", "key_sha256", "expected_sha256", "output_sha256")
            )
            _, exp_len = _get_first(vec, ("key_bytes", "bytes", "length", "len"))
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
        ("script_bytes_hex", "input_hex", "raw_hex", "bytes_hex", "script_hex"),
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
    if predicate.get("schema") != PREDICATE_SCHEMA:
        if strict_structured or predicate.get("schema") is not None:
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

def _has_verified_evidence(entry: Mapping[str, Any]) -> bool:
    for key in (
        "witness",
        "witnesses",
        "evidence",
        "evidence_ref",
        "evidence_path",
        "verified_evidence",
        "verified_witness",
        "source_anchor",
        "provenance",
    ):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return True
        if isinstance(value, (list, dict)) and value:
            return True
    return False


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
        is_verified = verified_flag or (
            isinstance(state, str) and state.strip().lower() in VERIFIED_STRINGS
        )
        if is_verified and not _has_verified_evidence(entry):
            findings.append(
                Finding(
                    "verified_without_evidence",
                    "coverage item marked verified must carry witness/evidence reference",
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
        findings.append(
            Finding("reason_order_missing", "db_reason_code_total_order is required", path=str(path))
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
    if not gate_copies:
        findings.append(Finding("gate0_bindings_missing", "gate0_bindings SHA bindings are required", path=str(path)))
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
                pre_copies.append(protocol_value.get("pre_encryption_preserved_fields"))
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
            # Also reject db.encrypted (keys and nested values) and
            # planned+verified anywhere in coverage.
            for hit in _find_db_encrypted_paths(payload):
                findings.append(Finding("forbidden_db_encrypted", f"coverage contains db.encrypted at {hit}", path=str(coverage)))
            for hit in _find_planned_verified_paths(payload):
                findings.append(Finding("planned_marked_verified", f"coverage planned artifact marked verified at {hit}", path=str(coverage)))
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
            if schema_payload is not None:
                for hit in _find_db_encrypted_paths(schema_payload):
                    findings.append(Finding("forbidden_db_encrypted", f"observation schema contains db.encrypted at {hit}", path=str(schema_path)))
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
            if payload is not None:
                text = json.dumps(payload, ensure_ascii=False)
                for algo_name in ALGORITHM_NAMES:
                    if algo_name not in text:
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
