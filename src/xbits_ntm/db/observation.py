"""Strict validation and deterministic finalization for DB observations."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from jsonschema import Draft202012Validator, FormatChecker

from .common import (
    DB_FIELD_ALLOWED_REASONS,
    DB_FIELD_ALLOWED_STATES,
    DB_FIELD_PREDICATES,
    DB_FIELD_SPECS,
    DB_MUST_FIELDS,
    DB_PROTOCOL_FIELDS,
    PRE_ENCRYPTION_FIELDS,
    PARSE_BLIND_B,
    NOT_OBSERVED_REASON_PRIORITY,
    normalize_rpc_proc_name,
    normalize_sql_template,
    validate_present_value,
)
from .session import SessionBindingError, validate_session_binding

OBSERVATION_SCHEMA_PATH = Path(__file__).with_name("db_observation_v1.schema.json")
OBSERVATION_SCHEMA = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
OBSERVATION_SCHEMA_ID = "xbits.db-observation/v1"
DB_SESSION_SCHEMA = "xbits.db-session/v1"
REDACTION_POLICY = "xbits.db-safe-observation-v1"
_MAX_JSON_DEPTH = 128
_SCHEMA_VALIDATOR = Draft202012Validator(
    OBSERVATION_SCHEMA,
    format_checker=FormatChecker(),
)


def _collect_schema_properties(node: Any, out: set[str]) -> None:
    if isinstance(node, Mapping):
        properties = node.get("properties")
        if isinstance(properties, Mapping):
            out.update(key for key in properties if isinstance(key, str))
        for child in node.values():
            _collect_schema_properties(child, out)
    elif isinstance(node, list):
        for child in node:
            _collect_schema_properties(child, out)


_SAFE_POINTER_SEGMENTS: set[str] = set(DB_FIELD_SPECS)
_collect_schema_properties(OBSERVATION_SCHEMA, _SAFE_POINTER_SEGMENTS)
_SAFE_SCHEMA_KEYWORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_SCHEMA_VALIDATOR_MESSAGES: Mapping[str, str] = {
    "additionalProperties": "object contains an unexpected property",
    "allOf": "value does not satisfy every required schema branch",
    "anyOf": "value does not match any allowed schema branch",
    "const": "value does not match the required constant",
    "enum": "value is not in the allowed enum",
    "exclusiveMaximum": "number violates the exclusive maximum",
    "exclusiveMinimum": "number violates the exclusive minimum",
    "format": "string does not match the required format",
    "items": "array item violates the required schema",
    "maxItems": "array has too many items",
    "maxLength": "string is longer than allowed",
    "maximum": "number exceeds the allowed maximum",
    "minItems": "array has too few items",
    "minLength": "string is shorter than allowed",
    "minimum": "number is below the allowed minimum",
    "multipleOf": "number does not satisfy the required multiple",
    "oneOf": "value does not match exactly one allowed schema branch",
    "pattern": "string does not match the required pattern",
    "required": "object is missing a required property",
    "type": "value has an invalid JSON type",
    "uniqueItems": "array items must be unique",
}


def _safe_pointer(path: Sequence[Any]) -> str:
    """Render a JSON pointer without ever echoing untrusted instance data."""

    segments: list[str] = []
    for part in path:
        if isinstance(part, int) and not isinstance(part, bool):
            segments.append(str(part))
        elif isinstance(part, str) and part in _SAFE_POINTER_SEGMENTS:
            segments.append(part)
        else:
            segments.append("<redacted>")
    return "/".join(segments) if segments else "<root>"


def _safe_field_path(name: str) -> str:
    return f"fields/{name}" if name in DB_FIELD_SPECS else "fields/<redacted>"


def _schema_validator_message(validator: Any) -> str:
    if isinstance(validator, str):
        fixed = _SCHEMA_VALIDATOR_MESSAGES.get(validator)
        if fixed is not None:
            return fixed
        if _SAFE_SCHEMA_KEYWORD_RE.fullmatch(validator):
            return f"value violates schema constraint {validator}"
    return "value violates the required schema constraint"


_REASON_RANK = {
    reason: rank for rank, reason in enumerate(NOT_OBSERVED_REASON_PRIORITY)
}
_FAULT_REASONS = frozenset(
    {
        "R_OBJECT_TRUNCATED",
        "R_CAPTURE_LOSS",
        "R_REASSEMBLY_INCOMPLETE",
        "R_MALFORMED_RECORD",
    }
)
_PREDELIVERY_REASONS = frozenset(
    {
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_OBJECT_MISSING",
    }
)
_FAULT_VISIBILITY = {
    "R_OBJECT_TRUNCATED": "truncated",
    "R_CAPTURE_LOSS": "capture_loss",
    "R_REASSEMBLY_INCOMPLETE": "truncated",
    "R_MALFORMED_RECORD": "malformed",
}
_ENCRYPTION_PREDELIVERY_REASONS = frozenset(
    {
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_OBJECT_MISSING",
    }
)
_MSSQL_ERROR_FIELDS = (
    "mssql.error_number",
    "mssql.error_message_sha256",
    "mssql.error_phase",
    "mssql.error_severity",
    "mssql.error_state",
    "mssql.error_line",
)
_MSSQL_ERROR_ATTACHMENT_REASONS = frozenset(
    {
        "R_OBJECT_TRUNCATED",
        "R_CAPTURE_LOSS",
        "R_REASSEMBLY_INCOMPLETE",
        "R_MALFORMED_RECORD",
        "R_FIELD_DECODE_UNSUPPORTED",
    }
)
_MSSQL_0X0F_AFFECTED_FIELDS = (
    "mssql.rpc_proc_name",
    "mssql.rpc_proc_name_sha256",
    "mssql.sql_template",
    "mssql.sql_sha256",
    "mssql.sql_class",
)
_ERROR_RESPONSE_FIELDS: Mapping[str, frozenset[str]] = {
    "postgresql": frozenset(
        {
            "postgresql.sqlstate",
            "postgresql.error_message_sha256",
            "postgresql.error_phase",
        }
    ),
    "redis": frozenset(
        {
            "redis.error_code",
            "redis.error_message_sha256",
            "redis.error_phase",
        }
    ),
    "mysql": frozenset({"mysql.errno", "mysql.sqlstate", "mysql.error_phase"}),
    "mssql": frozenset(_MSSQL_ERROR_FIELDS),
    "oracle": frozenset(
        {
            "oracle.error_code",
            "oracle.error_phase",
            "oracle.error_message_sha256",
        }
    ),
}
_ORACLE_DESCRIPTOR_FIELDS = frozenset(
    {
        "oracle.service_name",
        "oracle.sid",
        "oracle.username",
        "oracle.client_program",
        "oracle.client_machine",
        "oracle.terminal",
    }
)
_ORACLE_PARSER_GAP_FIELDS = frozenset(
    {"oracle.statement_kind", "oracle.sql_class"}
)
_ORACLE_PARSER_GAP_ALLOWED_REASONS = frozenset(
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
    }
)
_NEGATIVE_ENCRYPTION_CELLS = frozenset(
    {
        "postgresql.ssl_negotiated",
        "mysql.ssl_negotiated",
        "redis.tls_detected",
        "mssql.tls_negotiated",
        "mssql.session_encryption",
        "oracle.tls_negotiated",
        "oracle.native_encryption",
    }
)
_REDIS_COUNTER_MIRRORS = frozenset(
    {"statement_index", "pipeline_index", "resultset_index"}
)


class DBObservationError(ValueError):
    """Raised when an observation fails schema or semantic validation."""

    def __init__(self, issues: Sequence[str]) -> None:
        self.issues = tuple(issues)
        super().__init__("; ".join(self.issues))


def _add(issues: list[str], path: str, message: str) -> None:
    issues.append(f"{path}: {message}")


def _require_unicode_scalar(value: str, *, label: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise DBObservationError(
            (f"{label}: contains an invalid Unicode scalar sequence",)
        ) from None


def _json_safe_copy(
    value: Any,
    *,
    path: str = "<root>",
    active: set[int] | None = None,
    depth: int = 0,
) -> Any:
    """Return a strict JSON-compatible copy or fail closed."""

    if depth > _MAX_JSON_DEPTH:
        raise DBObservationError((f"{path}: exceeds maximum JSON nesting depth",))
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DBObservationError((f"{path}: non-finite JSON number",))
        return float(value)
    if isinstance(value, str):
        _require_unicode_scalar(value, label=path)
        return str(value)
    if isinstance(value, (list, tuple)):
        seen = active if active is not None else set()
        identity = id(value)
        if identity in seen:
            raise DBObservationError((f"{path}: cyclic JSON container",))
        seen.add(identity)
        try:
            return [
                _json_safe_copy(
                    item,
                    path=f"{path}/{index}",
                    active=seen,
                    depth=depth + 1,
                )
                for index, item in enumerate(value)
            ]
        finally:
            seen.remove(identity)
    if isinstance(value, Mapping):
        seen = active if active is not None else set()
        identity = id(value)
        if identity in seen:
            raise DBObservationError((f"{path}: cyclic JSON container",))
        seen.add(identity)
        try:
            result: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise DBObservationError(
                        (f"{path}: object keys must be strings",)
                    )
                _require_unicode_scalar(key, label=f"{path} object key")
                safe_segment = (
                    key if key in _SAFE_POINTER_SEGMENTS else "<redacted>"
                )
                result[key] = _json_safe_copy(
                    item,
                    path=f"{path}/{safe_segment}",
                    active=seen,
                    depth=depth + 1,
                )
            return result
        finally:
            seen.remove(identity)
    raise DBObservationError(
        (f"{path}: unsupported JSON value type",)
    )


def _canonical_json_text(value: Any) -> str | None:
    try:
        compatible = _json_safe_copy(value)
        return json.dumps(
            compatible,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (DBObservationError, TypeError, ValueError, RecursionError):
        return None


def _present_string(cell: Mapping[str, Any] | None) -> str | None:
    if not isinstance(cell, Mapping) or cell.get("state") != "present":
        return None
    value = cell.get("value")
    return value if isinstance(value, str) else None


def _present_int(cell: Mapping[str, Any] | None) -> int | None:
    if not isinstance(cell, Mapping) or cell.get("state") != "present":
        return None
    value = cell.get("value")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _sorted_reasons(reasons: Sequence[str]) -> list[str]:
    valid = {
        reason
        for reason in reasons
        if isinstance(reason, str) and reason in _REASON_RANK
    }
    return sorted(valid, key=lambda reason: _REASON_RANK[reason])


def compute_record_reason_codes(observation: Mapping[str, Any]) -> list[str]:
    """Return the ranked unique union of field and record observations."""

    raw_record = observation.get("record_reason_codes", ())
    reasons: list[str] = []
    if isinstance(raw_record, Sequence) and not isinstance(raw_record, (str, bytes)):
        reasons.extend(
            item
            for item in raw_record
            if isinstance(item, str) and item in _REASON_RANK
        )
    fields = observation.get("fields", {})
    if isinstance(fields, Mapping):
        for cell in fields.values():
            if not isinstance(cell, Mapping) or cell.get("state") != "not_observed":
                continue
            reason = cell.get("reason_code")
            if isinstance(reason, str) and reason in _REASON_RANK:
                reasons.append(reason)
    return _sorted_reasons(reasons)


def compute_health(observation: Mapping[str, Any]) -> dict[str, Any]:
    reasons = compute_record_reason_codes(observation)
    raw_health = observation.get("health")
    capture_loss_pct = (
        raw_health.get("capture_loss_pct")
        if isinstance(raw_health, Mapping)
        else None
    )
    return {
        "primary_reason_code": reasons[0] if reasons else None,
        "reason_codes": reasons,
        "capture_loss_pct": capture_loss_pct,
    }


def parse_blind_reasons(observation: Mapping[str, Any]) -> list[str]:
    """Compute parse blindness from applicable must-field cells.

    Predicate ``false`` excludes a field entirely; predicate ``unknown`` is
    conservatively treated as applicable.  ``R_ENCRYPTED_CONTENT`` is not in
    ``parse_blind_B`` and therefore never contributes.
    """

    protocol = observation.get("protocol")
    must_fields = DB_MUST_FIELDS.get(str(protocol), ())
    fields = observation.get("fields", {})
    if not isinstance(fields, Mapping):
        return []
    emitted: set[str] = set()
    for name in must_fields:
        cell = fields.get(name)
        if not isinstance(cell, Mapping) or cell.get("state") != "not_observed":
            continue
        predicate = DB_FIELD_PREDICATES.get(name)
        if predicate and _predicate_truth(observation, predicate) is False:
            continue
        reason = cell.get("reason_code")
        if isinstance(reason, str) and reason in PARSE_BLIND_B:
            emitted.add(reason)
    return [reason for reason in PARSE_BLIND_B if reason in emitted]


def _validate_schema(observation: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    try:
        errors = sorted(
            _SCHEMA_VALIDATOR.iter_errors(observation),
            key=lambda error: (
                _safe_pointer(error.absolute_path),
                error.validator if isinstance(error.validator, str) else "",
                tuple(str(part) for part in error.schema_path),
            ),
        )
    except (TypeError, ValueError, KeyError, RecursionError, UnicodeError):
        _add(issues, "<root>", "observation cannot be schema-validated safely")
        return issues
    for error in errors:
        # jsonschema's ``error.message`` can embed the full instance repr
        # (notably for oneOf/anyOf). Emit only a fixed constraint diagnostic
        # and a pointer restricted to schema-defined segments.
        _add(
            issues,
            _safe_pointer(error.absolute_path),
            _schema_validator_message(error.validator),
        )
    return issues


def _validate_cell(
    protocol: str,
    name: str,
    cell: Mapping[str, Any],
    issues: list[str],
) -> None:
    path = _safe_field_path(name)
    if name not in DB_FIELD_SPECS:
        _add(issues, path, "field is not in the effective catalog")
        return
    if not name.startswith(protocol + "."):
        _add(issues, path, "field protocol does not match the observation")
        return

    spec = DB_FIELD_SPECS[name]
    state = cell.get("state")
    reason = cell.get("reason_code")
    if not isinstance(state, str) or state not in DB_FIELD_ALLOWED_STATES[name]:
        _add(issues, path + "/state", "state is not allowed by the effective catalog")
    if isinstance(state, str):
        allowed = DB_FIELD_ALLOWED_REASONS[name].get(state, ())
        if reason is not None and (
            not isinstance(reason, str) or reason not in allowed
        ):
            _add(issues, path + "/reason_code", "reason is not allowed for this field and state")
        if state == "present" and reason is not None:
            _add(issues, path + "/reason_code", "present forbids a reason code")
        if state != "present" and reason is None:
            _add(issues, path + "/reason_code", "non-present state requires a reason code")
    if cell.get("witness_type") != spec.get("witness_type"):
        _add(issues, path + "/witness_type", "must equal the effective catalog witness type")

    expected_version = spec.get("normalization_version")
    actual_version = cell.get("normalization_version")
    if expected_version is None:
        if actual_version is not None:
            _add(issues, path + "/normalization_version", "must be null for this field")
    else:
        if state == "present" and actual_version != expected_version:
            _add(
                issues,
                path + "/normalization_version",
                "present normalized fields require the catalog normalization version",
            )
        elif actual_version is not None and actual_version != expected_version:
            _add(issues, path + "/normalization_version", "must equal the catalog normalization version")

    if name in _ORACLE_PARSER_GAP_FIELDS:
        if (
            state != "not_observed"
            or not isinstance(reason, str)
            or reason not in _ORACLE_PARSER_GAP_ALLOWED_REASONS
        ):
            _add(
                issues,
                path + "/state",
                "Oracle parser-gap field must remain not_observed with a context reason",
            )

    if state != "present" or "value" not in cell:
        return
    normalized, invalid_reason = validate_present_value(
        name,
        cell.get("value"),
        strict=True,
        truncate_identifier=False,
    )
    if invalid_reason is not None or normalized != cell.get("value"):
        _add(issues, path + "/value", "value violates the effective type, range, enum or pattern")
    if name == "mssql.tds_packet_type" and normalized in {
        "rpc_batch",
        "federated_auth",
    }:
        _add(issues, path + "/value", "reserved 0x0F enum must not be emitted as present")


def _predicate_truth(
    observation: Mapping[str, Any],
    predicate: Mapping[str, Any],
) -> bool | None:
    op = predicate.get("op")
    fields = observation.get("fields")
    if not isinstance(fields, Mapping):
        return None
    if op == "always":
        return True
    if op in {"present", "eq", "in"}:
        reference = fields.get(str(predicate.get("field")))
        if not isinstance(reference, Mapping):
            return None
        state = reference.get("state")
        if isinstance(state, str) and state in {"absent", "not_applicable"}:
            return False
        if state != "present":
            return None
        value = reference.get("value")
        if op == "present":
            return True
        if op == "eq":
            return value == predicate.get("value")
        values = predicate.get("values")
        return isinstance(values, list) and value in values
    if op == "not":
        arg = predicate.get("arg")
        if not isinstance(arg, Mapping):
            return None
        value = _predicate_truth(observation, arg)
        return None if value is None else not value
    if op in {"and", "or"}:
        args = predicate.get("args")
        if not isinstance(args, list) or not args:
            return None
        values = [
            _predicate_truth(observation, arg)
            for arg in args
            if isinstance(arg, Mapping)
        ]
        if len(values) != len(args):
            return None
        if op == "and":
            if False in values:
                return False
            if all(value is True for value in values):
                return True
            return None
        if True in values:
            return True
        if all(value is False for value in values):
            return False
        return None
    return None


def predicate_truth(
    observation: Mapping[str, Any],
    predicate: Mapping[str, Any],
) -> bool | None:
    """Public three-valued applicability evaluator used by metrics/adapter."""

    return _predicate_truth(observation, predicate)


def _validate_hash_pair(
    fields: Mapping[str, Any],
    plain_name: str,
    hash_name: str,
    normalization: str,
    issues: list[str],
) -> None:
    plain = fields.get(plain_name)
    hashed = fields.get(hash_name)
    if plain is None and hashed is None:
        return
    if not isinstance(plain, Mapping) or not isinstance(hashed, Mapping):
        _add(issues, "fields", f"{plain_name} and {hash_name} must be emitted together")
        return
    if (
        plain.get("state") != hashed.get("state")
        or plain.get("reason_code") != hashed.get("reason_code")
    ):
        _add(issues, "fields", f"{plain_name} and {hash_name} must have identical state and reason")
        return
    if plain.get("state") != "present":
        return
    plain_value = _present_string(plain)
    hash_value = _present_string(hashed)
    if plain_value is None or hash_value is None:
        return
    try:
        plain_bytes = plain_value.encode("utf-8")
    except UnicodeEncodeError:
        _add(
            issues,
            "fields",
            f"{plain_name} must contain only valid Unicode scalar values",
        )
        return
    if normalization == "sql-template-v1":
        normalized = normalize_sql_template(plain_value)
        if normalized != plain_value:
            _add(
                issues,
                "fields",
                f"{plain_name} must equal the exact sql-template-v1 output",
            )
    elif normalization == "proc-name-v1":
        normalized = normalize_rpc_proc_name(plain_value)
        if normalized != plain_value:
            _add(
                issues,
                "fields",
                f"{plain_name} must equal the exact proc-name-v1 output",
            )
    else:
        _add(issues, "fields", "field normalization requirement is not supported")
    actual = hashlib.sha256(plain_bytes).hexdigest()
    if actual != hash_value:
        _add(issues, "fields", f"{hash_name} must equal SHA-256 of emitted {plain_name}")


def _merged_field_cell(
    field_name: str,
    state: str,
    value: Any = None,
    reason: str | None = None,
) -> dict[str, Any]:
    spec = DB_FIELD_SPECS[field_name]
    cell: dict[str, Any] = {
        "state": state,
        "value": value,
        "reason_code": reason,
        "witness_type": spec.get("witness_type"),
    }
    version = spec.get("normalization_version")
    if state == "present" and isinstance(version, str) and version:
        cell["normalization_version"] = version
    return cell


def merge_multi_error_fields(
    field_names: Sequence[str],
    blocks: Sequence[Mapping[str, Mapping[str, Any]]],
) -> dict[str, dict[str, Any]]:
    """Merge repeated error observations one field at a time.

    Identical present values remain present.  Any value difference, missing
    cell, or mixed structural state fails that field closed.  When higher
    precedence fault/pre-delivery/encryption evidence exists, the lowest-rank
    reason is retained; otherwise a conflict degrades to
    ``R_FIELD_DECODE_UNSUPPORTED``.  Other fields are never affected by a
    conflict in this field.
    """

    names = list(dict.fromkeys(field_names))
    for name in names:
        if name not in DB_FIELD_SPECS:
            raise ValueError("unknown DB field")
    block_list = list(blocks)
    merged: dict[str, dict[str, Any]] = {}
    for name in names:
        cells: list[Mapping[str, Any]] = []
        missing = not block_list
        for block in block_list:
            if not isinstance(block, Mapping) or name not in block:
                missing = True
                break
            cell = block[name]
            if not isinstance(cell, Mapping):
                missing = True
                break
            cells.append(cell)
        if missing:
            merged[name] = _merged_field_cell(
                name, "not_observed", reason="R_FIELD_DECODE_UNSUPPORTED"
            )
            continue

        states = [cell.get("state") for cell in cells]
        if all(state == "present" for state in states):
            values = [cell.get("value") for cell in cells]
            encodings = {_canonical_json_text(value) for value in values}
            if len(encodings) == 1 and None not in encodings:
                merged[name] = _merged_field_cell(name, "present", value=values[0])
            else:
                merged[name] = _merged_field_cell(
                    name, "not_observed", reason="R_FIELD_DECODE_UNSUPPORTED"
                )
            continue
        if all(state == "absent" for state in states):
            merged[name] = _merged_field_cell(
                name,
                "absent",
                reason="R_FIELD_STRUCTURALLY_ABSENT",
            )
            continue
        if all(state == "not_applicable" for state in states):
            merged[name] = _merged_field_cell(
                name,
                "not_applicable",
                reason="R_FIELD_NOT_APPLICABLE",
            )
            continue

        reasons: list[str] = []
        present_values: list[Any] = []
        invalid = False
        for cell in cells:
            state = cell.get("state")
            if state == "present":
                present_values.append(cell.get("value"))
            elif state == "not_observed":
                reason = cell.get("reason_code")
                reasons.append(
                    reason if isinstance(reason, str) and reason in _REASON_RANK
                    else "R_FIELD_DECODE_UNSUPPORTED"
                )
            elif isinstance(state, str) and state in {"absent", "not_applicable"}:
                reasons.append("R_FIELD_DECODE_UNSUPPORTED")
            else:
                invalid = True
        if invalid:
            reason = "R_FIELD_DECODE_UNSUPPORTED"
        else:
            encodings = {_canonical_json_text(value) for value in present_values}
            if None in encodings or len(encodings) > 1:
                reasons.append("R_FIELD_DECODE_UNSUPPORTED")
            if not reasons:
                reasons.append("R_FIELD_DECODE_UNSUPPORTED")
            reason = min(reasons, key=lambda item: _REASON_RANK[item])
        merged[name] = _merged_field_cell(name, "not_observed", reason=reason)
    return merged


def _validate_mssql_error_ownership(
    observation: Mapping[str, Any],
    fields: Mapping[str, Any],
    issues: list[str],
) -> None:
    # A lone error_phase=protocol is protocol metadata and may accompany a
    # decode fault without proving that an ERROR token was attached.  Any of
    # the other five cells in a present or attached-fault state proves that a
    # token exists and makes all six cells mandatory.
    attached = False
    for name in _MSSQL_ERROR_FIELDS:
        if name == "mssql.error_phase":
            continue
        cell = fields.get(name)
        if not isinstance(cell, Mapping):
            continue
        if cell.get("state") == "present":
            attached = True
            break
        if (
            cell.get("state") == "not_observed"
            and isinstance(cell.get("reason_code"), str)
            and cell.get("reason_code") in _MSSQL_ERROR_ATTACHMENT_REASONS
        ):
            attached = True
            break
    phase = _present_string(fields.get("mssql.error_phase"))
    if not attached:
        if phase is None or phase == "protocol":
            return
        # A lone auth/statement (or invalid) phase proves that an ERROR token
        # is being referenced, so all six token-owned cells are mandatory.
        attached = True
    allowed_not_observed = _MSSQL_ERROR_ATTACHMENT_REASONS | {"R_FIELD_ENUM_UNKNOWN"}
    for name in _MSSQL_ERROR_FIELDS:
        cell = fields.get(name)
        if not isinstance(cell, Mapping):
            _add(issues, "fields", f"{name} cell is required when a TDS ERROR token is attached")
            continue
        state = cell.get("state")
        if (
            state == "not_observed"
            and isinstance(cell.get("reason_code"), str)
            and cell.get("reason_code") in allowed_not_observed
        ):
            continue
        if state != "present":
            _add(
                issues,
                f"fields/{name}",
                "attached TDS ERROR token requires present or not_observed with DFU/malformed/fault evidence",
            )
    record_kind = observation.get("record_kind")
    has_statement = _present_int(fields.get("mssql.statement_index")) is not None
    has_result = _present_int(fields.get("mssql.resultset_index")) is not None
    if phase is None:
        if record_kind == "db.session" and (has_statement or has_result):
            _add(issues, "record_kind", "session-owned TDS error must not carry child indices")
        elif record_kind == "db.statement" and has_result:
            _add(issues, "fields", "statement-owned TDS error must not carry resultset_index")
        elif record_kind == "db.result_set" and not (has_statement and has_result):
            _add(issues, "fields", "resultset-owned TDS error requires statement_index and resultset_index")
        return
    if phase == "auth":
        if record_kind != "db.session" or has_statement or has_result:
            _add(issues, "record_kind", "auth-phase TDS error must attach to a session without child indices")
    elif phase == "statement":
        if record_kind == "db.statement" and has_result:
            _add(issues, "fields", "statement-owned TDS error must not carry resultset_index")
        elif record_kind == "db.result_set":
            if not (has_statement and has_result):
                _add(issues, "fields", "resultset-owned TDS error requires statement_index and resultset_index")
        elif record_kind != "db.statement":
            _add(issues, "record_kind", "statement-phase TDS error must attach to statement or result_set")
    elif phase == "protocol":
        return
    else:
        _add(issues, "fields/mssql.error_phase", "must be auth, statement, or protocol")


def _validate_0x0f(
    fields: Mapping[str, Any],
    issues: list[str],
) -> None:
    packet = fields.get("mssql.tds_packet_type")
    if not isinstance(packet, Mapping):
        return
    packet_value = packet.get("value")
    if packet.get("state") == "present" and isinstance(packet_value, str) and packet_value in {
        "rpc_batch",
        "federated_auth",
    }:
        _add(issues, "fields/mssql.tds_packet_type", "0x0F is ambiguous and must not be guessed")
    if (
        packet.get("state") == "not_observed"
        and packet.get("reason_code") == "R_FIELD_DECODE_UNSUPPORTED"
    ):
        for name in _MSSQL_0X0F_AFFECTED_FIELDS:
            cell = fields.get(name)
            if cell is None:
                continue
            if (
                not isinstance(cell, Mapping)
                or cell.get("state") != "not_observed"
                or cell.get("reason_code") != "R_FIELD_DECODE_UNSUPPORTED"
            ):
                _add(
                    issues,
                    f"fields/{name}",
                    "0x0F-affected SQL/RPC field must fail closed with R_FIELD_DECODE_UNSUPPORTED",
                )
        phase = fields.get("mssql.error_phase")
        if (
            isinstance(phase, Mapping)
            and phase.get("state") == "present"
            and phase.get("value") != "protocol"
        ):
            _add(
                issues,
                "fields/mssql.error_phase",
                "ambiguous 0x0F packet requires error_phase=protocol when emitted",
            )


def _present_bool(cell: Mapping[str, Any] | None) -> bool | None:
    if not isinstance(cell, Mapping) or cell.get("state") != "present":
        return None
    value = cell.get("value")
    return value if isinstance(value, bool) else None


def _encryption_context(
    protocol: str, fields: Mapping[str, Any]
) -> tuple[str, bool]:
    """Return ``(mode, contradiction)`` from observed encryption evidence.

    ``mode`` is ``full``, ``login_only``, or ``none``.  Request/capability/port
    values never establish encryption; only negotiated wire state does.
    """

    if protocol in {"postgresql", "mysql"}:
        negotiated = _present_bool(fields.get(f"{protocol}.ssl_negotiated"))
        requested = _present_bool(fields.get(f"{protocol}.ssl_requested"))
        if negotiated is True:
            return "full", requested is False
        return "none", False
    if protocol == "redis":
        return (
            (
                "full",
                False,
            )
            if _present_bool(fields.get("redis.tls_detected")) is True
            else ("none", False)
        )
    if protocol == "mssql":
        session = _present_string(fields.get("mssql.session_encryption"))
        tls_negotiated = _present_bool(fields.get("mssql.tls_negotiated"))
        if session == "full":
            return "full", tls_negotiated is False
        if session == "login_only":
            return "login_only", tls_negotiated is False
        if session == "none":
            return "none", tls_negotiated is True
        if tls_negotiated is True:
            return "full", False
        return "none", False
    if protocol == "oracle":
        tls_negotiated = _present_bool(fields.get("oracle.tls_negotiated"))
        native_encryption = _present_bool(fields.get("oracle.native_encryption"))
        if tls_negotiated is True and native_encryption is True:
            return "full", True
        if tls_negotiated is True or native_encryption is True:
            return "full", False
        return "none", False
    return "none", False


def _protocol_decode_fault(
    observation: Mapping[str, Any], fields: Mapping[str, Any]
) -> bool:
    # error_phase=protocol is also the phase of a decodable protocol ERROR
    # response.  A decode fault needs explicit fault evidence: a record-level
    # R_FIELD_DECODE_UNSUPPORTED or the ambiguous MSSQL 0x0F packet marker.
    record_reasons = observation.get("record_reason_codes", [])
    if isinstance(record_reasons, list) and "R_FIELD_DECODE_UNSUPPORTED" in record_reasons:
        return True
    packet = fields.get("mssql.tds_packet_type")
    return (
        isinstance(packet, Mapping)
        and packet.get("state") == "not_observed"
        and packet.get("reason_code") == "R_FIELD_DECODE_UNSUPPORTED"
    )


def _fault_visibility(reasons: Sequence[str]) -> str | None:
    for reason in reasons:
        visibility = _FAULT_VISIBILITY.get(reason)
        if visibility is not None:
            return visibility
    return None


def _validate_encrypted_fields(
    protocol: str,
    fields: Mapping[str, Any],
    mode: str,
    record_kind: Any,
    visibility: Any,
    issues: list[str],
) -> None:
    """Enforce the ciphertext boundary for observed encryption evidence."""

    if record_kind != "db.session" and visibility == "encrypted":
        _add(
            issues,
            "visibility",
            "encrypted visibility is only allowed on db.session; encrypted child record keys are inner content",
        )
        return
    if mode == "none":
        # Encryption evidence is session-scoped and therefore lives on the
        # db.session record.  An encrypted session emits only that record; a
        # child key (statement/result index) would itself expose inner
        # content that the contract requires to stay R_ENCRYPTED_CONTENT.
        for name, cell in fields.items():
            if not isinstance(cell, Mapping):
                continue
            if (
                cell.get("state") == "not_observed"
                and cell.get("reason_code") == "R_ENCRYPTED_CONTENT"
            ):
                _add(
                    issues,
                    _safe_field_path(name),
                    "R_ENCRYPTED_CONTENT requires established wire encryption evidence",
                )
        return
    if mode == "login_only":
        # Only the MSSQL login exchange is encrypted.  Login-layer cells may
        # be hidden with R_ENCRYPTED_CONTENT while post-login clear cells may
        # still be present, so the full-session whitelist does not apply.
        return
    if mode != "full":
        return

    outcome_name = f"{protocol}.connection_outcome"
    tcps = (
        protocol == "oracle"
        and _present_bool(fields.get("oracle.tls_negotiated")) is True
    )
    if tcps:
        # TCPS starts before TNS CONNECT: only the real TLS handshake result
        # and connection outcome survive; native encryption and CONNECT
        # descriptors are hidden inside TLS.
        whitelist = {"oracle.tls_negotiated", outcome_name}
    else:
        whitelist = set(PRE_ENCRYPTION_FIELDS[protocol]) | {outcome_name}
    for name, cell in fields.items():
        if not isinstance(cell, Mapping) or name in whitelist:
            continue
        field_path = _safe_field_path(name)
        state = cell.get("state")
        if state == "present":
            _add(
                issues,
                field_path,
                "non-whitelisted field cannot be present in an encrypted session",
            )
            continue
        if state == "not_observed":
            reason = cell.get("reason_code")
            if (
                not isinstance(reason, str)
                or (
                    reason not in _ENCRYPTION_PREDELIVERY_REASONS
                    and reason != "R_ENCRYPTED_CONTENT"
                )
            ):
                _add(
                    issues,
                    field_path,
                    "hidden inner field must use R_ENCRYPTED_CONTENT unless a higher-precedence pre-delivery reason applies",
                )
        else:
            _add(
                issues,
                field_path,
                "hidden inner field must be not_observed rather than absent/not_applicable",
            )


def _validate_negative_encryption_fault(
    protocol: str,
    fields: Mapping[str, Any],
    issues: list[str],
) -> None:
    for name in _NEGATIVE_ENCRYPTION_CELLS:
        if not name.startswith(protocol + "."):
            continue
        cell = fields.get(name)
        if not isinstance(cell, Mapping) or cell.get("state") != "present":
            continue
        value = cell.get("value")
        negative = value is False or (
            name == "mssql.session_encryption" and value == "none"
        )
        if negative:
            _add(
                issues,
                f"fields/{name}",
                "negative encryption state cannot be present when fault evidence exists",
            )


def _validate_oracle_parser_gap_context(
    protocol: str,
    fields: Mapping[str, Any],
    expected_health: Sequence[str],
    encryption_mode: str,
    record_kind: Any,
    visibility: Any,
    protocol_decode_fault: bool,
    issues: list[str],
) -> None:
    if protocol != "oracle":
        return
    predelivery = [
        reason for reason in expected_health if reason in _PREDELIVERY_REASONS
    ]
    active_faults = [
        reason for reason in expected_health if reason in _FAULT_REASONS
    ]
    if protocol_decode_fault and "R_FIELD_DECODE_UNSUPPORTED" not in active_faults:
        active_faults.append("R_FIELD_DECODE_UNSUPPORTED")
    for name in _ORACLE_PARSER_GAP_FIELDS:
        cell = fields.get(name)
        if not isinstance(cell, Mapping):
            continue
        reason = cell.get("reason_code")
        if predelivery:
            valid = isinstance(reason, str) and reason in _PREDELIVERY_REASONS
        elif encryption_mode == "full" or (
            record_kind != "db.session" and visibility == "encrypted"
        ):
            valid = isinstance(reason, str) and (
                reason == "R_ENCRYPTED_CONTENT"
                or reason in _PREDELIVERY_REASONS
            )
        elif active_faults:
            valid = isinstance(reason, str) and (
                reason in active_faults or reason in _PREDELIVERY_REASONS
            )
        else:
            valid = reason == "R_FIELD_DECODE_UNSUPPORTED"
        if not valid:
            _add(
                issues,
                f"fields/{name}/reason_code",
                "Oracle parser-gap field must use the context-appropriate ranked reason",
            )


def _expected_normalization_versions(
    fields: Mapping[str, Any],
) -> dict[str, str]:
    versions: dict[str, str] = {}
    for name, cell in fields.items():
        if not isinstance(name, str) or not isinstance(cell, Mapping):
            continue
        if cell.get("state") != "present":
            continue
        spec = DB_FIELD_SPECS.get(name)
        if spec is None:
            continue
        version = spec.get("normalization_version")
        if isinstance(version, str) and version:
            versions[name] = version
    return versions


def _validate_outcome(
    observation: Mapping[str, Any],
    fields: Mapping[str, Any],
    expected_health: Sequence[str],
    issues: list[str],
) -> None:
    protocol = str(observation.get("protocol"))
    outcome_name = f"{protocol}.connection_outcome"
    outcome = fields.get(outcome_name)
    outcome_value = _present_string(outcome)
    fault_present = any(reason in _FAULT_REASONS for reason in expected_health)
    protocol_decode_fault = _protocol_decode_fault(observation, fields)
    encryption_mode, encryption_contradiction = _encryption_context(protocol, fields)
    has_predelivery = any(reason in _PREDELIVERY_REASONS for reason in expected_health)
    primary_predelivery = bool(expected_health) and expected_health[0] in _PREDELIVERY_REASONS
    causes_incomplete = fault_present or protocol_decode_fault
    record_kind = observation.get("record_kind")
    is_session_record = record_kind == "db.session"
    visibility = observation.get("visibility")

    if encryption_contradiction:
        _add(
            issues,
            "fields",
            "negotiated encryption state contradicts a present negative or conflicting value",
        )
    _validate_encrypted_fields(
        protocol,
        fields,
        encryption_mode,
        record_kind,
        visibility,
        issues,
    )
    if causes_incomplete:
        _validate_negative_encryption_fault(protocol, fields, issues)

    if visibility == "analyzer_unavailable" and not has_predelivery:
        _add(
            issues,
            "visibility",
            "analyzer_unavailable requires a pre-delivery reason",
        )
    if (
        expected_health
        and expected_health[0] == "R_ANALYZER_UNAVAILABLE"
        and visibility != "analyzer_unavailable"
    ):
        _add(
            issues,
            "visibility",
            "R_ANALYZER_UNAVAILABLE requires analyzer_unavailable visibility",
        )

    if primary_predelivery:
        if isinstance(outcome, Mapping) and outcome.get("state") == "present":
            _add(
                issues,
                f"fields/{outcome_name}",
                "pre-delivery evidence outranks a present connection outcome",
            )
        elif (
            isinstance(outcome, Mapping)
            and outcome.get("state") == "not_observed"
            and (
                not isinstance(outcome.get("reason_code"), str)
                or outcome.get("reason_code") not in _PREDELIVERY_REASONS
            )
        ):
            _add(
                issues,
                f"fields/{outcome_name}",
                "pre-delivery evidence requires a pre-delivery reason on connection_outcome",
            )
        _validate_oracle_parser_gap_context(
            protocol,
            fields,
            expected_health,
            encryption_mode,
            record_kind,
            visibility,
            protocol_decode_fault,
            issues,
        )
        return

    if causes_incomplete:
        if is_session_record and outcome_value != "incomplete":
            _add(
                issues,
                f"fields/{outcome_name}",
                "fault evidence requires present connection_outcome=incomplete",
            )
        expected_fault_visibility = _fault_visibility(expected_health)
        if protocol_decode_fault and expected_fault_visibility is None:
            expected_fault_visibility = "malformed"
        if expected_fault_visibility is not None and visibility != expected_fault_visibility:
            _add(
                issues,
                "visibility",
                "must reflect the highest-precedence fault (truncated, capture_loss, or malformed)",
            )
    else:
        if outcome_value == "incomplete":
            _add(
                issues,
                f"fields/{outcome_name}",
                "incomplete requires a fault or protocol decode-failure reason",
            )
        if isinstance(visibility, str) and visibility in {
            "truncated",
            "capture_loss",
            "malformed",
        }:
            _add(
                issues,
                "visibility",
                "fault visibility requires a matching fault or decode-failure reason",
            )

    if outcome_value == "encrypted":
        if causes_incomplete:
            _add(issues, f"fields/{outcome_name}", "encrypted is forbidden when fault evidence exists")
        if encryption_mode != "full":
            _add(
                issues,
                f"fields/{outcome_name}",
                "encrypted requires established full-session wire encryption evidence",
            )
    elif is_session_record and encryption_mode == "full" and not causes_incomplete:
        if outcome_value != "encrypted":
            _add(
                issues,
                f"fields/{outcome_name}",
                "established encryption requires present connection_outcome=encrypted",
            )
        if visibility != "encrypted":
            _add(
                issues,
                "visibility",
                "established complete encryption requires encrypted visibility",
            )

    if is_session_record and visibility == "encrypted" and encryption_mode != "full":
        _add(issues, "visibility", "encrypted visibility requires full-session encryption evidence")
    if is_session_record and visibility == "encrypted":
        if causes_incomplete:
            _add(issues, f"fields/{outcome_name}", "encrypted visibility is forbidden for a fault")
        if outcome_value != "encrypted":
            _add(issues, f"fields/{outcome_name}", "encrypted visibility requires encrypted outcome")
    if outcome_value == "ok":
        if has_predelivery or encryption_mode == "full" or visibility != "clear":
            _add(
                issues,
                f"fields/{outcome_name}",
                "ok requires a complete clear observation with no unresolved protocol fault",
            )
    if encryption_mode == "login_only":
        if outcome_value == "encrypted":
            _add(
                issues,
                f"fields/{outcome_name}",
                "MSSQL login_only cannot emit encrypted connection_outcome",
            )
        if visibility == "encrypted":
            _add(
                issues,
                "visibility",
                "MSSQL login_only follows the post-login clear visibility",
            )
    _validate_oracle_parser_gap_context(
        protocol,
        fields,
        expected_health,
        encryption_mode,
        record_kind,
        visibility,
        protocol_decode_fault,
        issues,
    )


def _validate_record_scope(
    protocol: str,
    record_kind: Any,
    fields: Mapping[str, Any],
    issues: list[str],
) -> None:
    """Keep session/statement/result cells on their owning record.

    Error-response fields are the one explicit cross-cut: auth/protocol error
    tokens may attach to a session record and no-result-set statement errors
    may attach to a statement record.  Every other statement- or result-scoped
    cell belongs on its child record and must not be duplicated on the session.
    """

    error_fields = _ERROR_RESPONSE_FIELDS.get(protocol, frozenset())
    error_phase = _present_string(fields.get(f"{protocol}.error_phase"))
    has_resultset_index = _present_int(fields.get(f"{protocol}.resultset_index")) is not None
    if protocol == "redis":
        result_keys = {"redis.pipeline_index"}
    else:
        result_keys = {f"{protocol}.statement_index"}

    for name, cell in fields.items():
        if not isinstance(name, str) or not isinstance(cell, Mapping):
            continue
        spec = DB_FIELD_SPECS.get(name)
        if spec is None:
            continue
        scope = spec.get("scope")
        field_path = _safe_field_path(name)
        if record_kind == "db.session":
            if scope == "session":
                continue
            if name in error_fields and error_phase in {None, "auth", "protocol"}:
                continue
            _add(
                issues,
                field_path,
                "session record may contain session-scoped fields and auth/protocol error response cells only",
            )
        elif isinstance(record_kind, str) and record_kind in {
            "db.statement",
            "db.command",
        }:
            if scope == "statement":
                continue
            if (
                name in error_fields
                and not has_resultset_index
                and error_phase in {None, "statement", "protocol"}
            ):
                continue
            _add(
                issues,
                field_path,
                "statement record may contain statement-scoped fields and no-result-set error response cells only",
            )
        elif record_kind == "db.result_set":
            if scope == "result" or name in result_keys:
                continue
            _add(
                issues,
                field_path,
                "result-set record may contain result-scoped fields and its record key only",
            )


def _validate_semantics(observation: Mapping[str, Any]) -> list[str]:
    issues: list[str] = []
    protocol = observation.get("protocol")
    if not isinstance(protocol, str) or protocol not in DB_PROTOCOL_FIELDS:
        _add(issues, "protocol", "unsupported DB protocol")
        return issues
    if observation.get("schema") != OBSERVATION_SCHEMA_ID:
        _add(issues, "schema", "must equal xbits.db-observation/v1")
    session_raw = observation.get("db_session")
    if isinstance(session_raw, Mapping):
        try:
            normalized_session = validate_session_binding(
                session_raw,
                protocol=protocol,
                require_session_key=True,
            )
        except SessionBindingError as exc:
            _add(issues, "db_session", str(exc))
        else:
            # Reject fields the validator intentionally normalizes away.
            if normalized_session.get("method") == "uid" and session_raw.get("fallback") not in (None,):
                _add(issues, "db_session/fallback", "uid method forbids a fallback identity")

    security = observation.get("security")
    if not isinstance(security, Mapping):
        _add(issues, "security", "must be an object")
    else:
        if security.get("contains_raw_payload") is not False:
            _add(issues, "security/contains_raw_payload", "must be false")
        if security.get("redaction_policy") != REDACTION_POLICY:
            _add(issues, "security/redaction_policy", "must equal xbits.db-safe-observation-v1")

    health = observation.get("health")
    if isinstance(health, Mapping):
        pct = health.get("capture_loss_pct")
        if pct is not None:
            pct_valid = isinstance(pct, (int, float)) and not isinstance(pct, bool)
            if pct_valid:
                try:
                    pct_float = float(pct)
                except (OverflowError, ValueError):
                    pct_valid = False
                else:
                    pct_valid = math.isfinite(pct_float) and 0 <= pct_float <= 100
            if not pct_valid:
                _add(issues, "health/capture_loss_pct", "must be finite and in 0..100")

    record_reasons = observation.get("record_reason_codes", [])
    if isinstance(record_reasons, list):
        previous_rank = -1
        seen_record: set[str] = set()
        for reason in record_reasons:
            if not isinstance(reason, str) or reason not in _REASON_RANK:
                _add(issues, "record_reason_codes", "must contain precedence 1..10 reasons")
                continue
            rank = _REASON_RANK[reason]
            if reason in seen_record or rank <= previous_rank:
                _add(issues, "record_reason_codes", "must be unique and ordered by full precedence")
            seen_record.add(reason)
            previous_rank = rank

    fields = observation.get("fields")
    if not isinstance(fields, Mapping):
        _add(issues, "fields", "must be an object")
        return issues
    for name, cell in fields.items():
        if not isinstance(name, str):
            _add(issues, "fields", "field names must be strings")
            continue
        field_path = _safe_field_path(name)
        if not isinstance(cell, Mapping):
            _add(issues, field_path, "field cell must be an object")
            continue
        _validate_cell(protocol, name, cell, issues)
        predicate = DB_FIELD_PREDICATES.get(name)
        if predicate and predicate.get("op") != "always":
            truth = _predicate_truth(observation, predicate)
            if truth is False and cell.get("state") != "not_applicable":
                _add(issues, field_path, "must be not_applicable when its predicate is false")
            if truth is True and cell.get("state") == "not_applicable":
                _add(issues, field_path, "cannot be not_applicable unless its predicate is false")
            if truth is None and cell.get("state") != "not_observed":
                _add(
                    issues,
                    field_path,
                    "must be not_observed when its applicability predicate is unknown",
                )

    expected_versions = _expected_normalization_versions(fields)
    if "normalization_versions" in observation:
        if observation.get("normalization_versions") != expected_versions:
            _add(
                issues,
                "normalization_versions",
                "must list exactly the normalization versions of present normalized cells",
            )
    elif expected_versions:
        _add(
            issues,
            "normalization_versions",
            "is required when present cells carry normalization versions",
        )

    _validate_hash_pair(
        fields,
        f"{protocol}.sql_template",
        f"{protocol}.sql_sha256",
        "sql-template-v1",
        issues,
    )
    if protocol == "mssql":
        _validate_hash_pair(
            fields,
            "mssql.rpc_proc_name",
            "mssql.rpc_proc_name_sha256",
            "proc-name-v1",
            issues,
        )
        _validate_mssql_error_ownership(observation, fields, issues)
        _validate_0x0f(fields, issues)

    record_kind = observation.get("record_kind")
    allowed_record_kinds = (
        {"db.session", "db.command", "db.result_set"}
        if protocol == "redis"
        else {"db.session", "db.statement", "db.result_set"}
    )
    if not isinstance(record_kind, str) or record_kind not in allowed_record_kinds:
        _add(
            issues,
            "record_kind",
            f"{protocol} does not allow the requested record_kind",
        )
    child_indices = {
        "statement": _present_int(fields.get(f"{protocol}.statement_index")),
        "resultset": _present_int(fields.get(f"{protocol}.resultset_index")),
        "pipeline": _present_int(fields.get("redis.pipeline_index")),
    }
    if record_kind == "db.session":
        for label, value in child_indices.items():
            if value is not None:
                _add(issues, "record_kind", f"session record must not carry present {label} index")
    if (
        protocol == "redis"
        and isinstance(record_kind, str)
        and record_kind in {"db.command", "db.result_set"}
    ):
        pipeline = _present_int(fields.get("redis.pipeline_index"))
        if pipeline is None or pipeline < 1:
            _add(issues, "fields/redis.pipeline_index", "must be present and >= 1")
    elif isinstance(record_kind, str) and record_kind in {
        "db.statement",
        "db.result_set",
    }:
        statement = _present_int(fields.get(f"{protocol}.statement_index"))
        if statement is None or statement < 1:
            _add(issues, f"fields/{protocol}.statement_index", "must be present and >= 1")
        if record_kind == "db.statement" and child_indices["resultset"] is not None:
            _add(issues, f"fields/{protocol}.resultset_index", "statement record must not carry resultset_index")
        if record_kind == "db.result_set":
            result = _present_int(fields.get(f"{protocol}.resultset_index"))
            if result is None or result < 1:
                _add(issues, f"fields/{protocol}.resultset_index", "must be present and >= 1")
    if protocol != "redis" and child_indices["pipeline"] is not None:
        _add(issues, "record_kind", "pipeline_index is reserved for Redis")
    _validate_record_scope(protocol, record_kind, fields, issues)

    expected_health = compute_record_reason_codes(observation)
    if isinstance(health, Mapping):
        if health.get("reason_codes") != expected_health:
            _add(
                issues,
                "health/reason_codes",
                "must equal the ranked unique union of emitted field and record reasons",
            )
        expected_primary = expected_health[0] if expected_health else None
        if health.get("primary_reason_code") != expected_primary:
            _add(issues, "health/primary_reason_code", "must equal the first ranked health reason")
    _validate_outcome(observation, fields, expected_health, issues)
    return issues


def validate_observation(observation: Mapping[str, Any]) -> tuple[str, ...]:
    """Return all schema and semantic issues; an empty tuple means valid."""

    if not isinstance(observation, Mapping):
        return ("<root>: observation must be an object",)
    issues = _validate_schema(observation)
    try:
        issues.extend(_validate_semantics(observation))
    except (TypeError, ValueError, KeyError, OverflowError, RecursionError, UnicodeError):
        _add(
            issues,
            "<root>",
            "observation cannot be semantically validated safely",
        )
    # Preserve order while removing duplicate messages raised by overlapping
    # schema and semantic checks.
    return tuple(dict.fromkeys(issues))


def validate_or_raise(observation: Mapping[str, Any]) -> dict[str, Any]:
    issues = validate_observation(observation)
    if issues:
        raise DBObservationError(issues)
    return dict(observation)


def finalize_observation(observation: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministically ordered copy with computed health/security."""

    if not isinstance(observation, Mapping):
        raise DBObservationError(("<root>: observation must be an object",))
    try:
        result = copy.deepcopy(dict(observation))
    except (TypeError, ValueError, RecursionError):
        raise DBObservationError(
            ("<root>: observation cannot be copied safely",)
        ) from None
    raw_record = result.get("record_reason_codes", [])
    valid_record = [
        reason
        for reason in raw_record
        if isinstance(reason, str) and reason in _REASON_RANK
    ] if isinstance(raw_record, list) else []
    result["record_reason_codes"] = _sorted_reasons(valid_record)
    fields = result.get("fields")
    if isinstance(fields, Mapping):
        result["fields"] = {
            name: copy.deepcopy(fields[name])
            for name in sorted(name for name in fields if isinstance(name, str))
        }
        result["normalization_versions"] = _expected_normalization_versions(
            result["fields"]
        )
    else:
        result["normalization_versions"] = {}
    result["health"] = compute_health(result)
    result["security"] = {
        "contains_raw_payload": False,
        "redaction_policy": REDACTION_POLICY,
    }
    return result


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DBObservationError(("<root>: duplicate JSON object key",))
        result[key] = value
    return result


def _reject_json_constant(token: str) -> None:
    raise DBObservationError(
        ("<root>: non-standard JSON constant is forbidden",)
    )


def parse_observation(payload: str | bytes | bytearray) -> dict[str, Any]:
    """Parse one JSON observation and fail closed on schema/semantic issues."""

    if isinstance(payload, (bytes, bytearray)):
        try:
            text = bytes(payload).decode("utf-8")
        except UnicodeDecodeError:
            raise DBObservationError(("<root>: invalid UTF-8",)) from None
    elif isinstance(payload, str):
        text = payload
    else:
        raise DBObservationError(("<root>: payload must be JSON text or bytes",))
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except DBObservationError:
        raise
    except json.JSONDecodeError:
        raise DBObservationError(("<root>: invalid JSON",)) from None
    except (ValueError, UnicodeError, RecursionError):
        raise DBObservationError(("<root>: invalid JSON",)) from None
    decoded = _json_safe_copy(decoded)
    if not isinstance(decoded, Mapping):
        raise DBObservationError(("<root>: observation must be a JSON object",))
    return validate_or_raise(decoded)


def observation_to_json(observation: Mapping[str, Any]) -> str:
    """Validate and serialize one observation in deterministic compact JSON."""

    validated = validate_or_raise(observation)
    safe = _json_safe_copy(validated)
    return json.dumps(
        safe,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
