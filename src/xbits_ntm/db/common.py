"""Shared v0.7 Z2 database protocol field catalog and mapping helpers.

Catalog, counts, canonical names and enum families are loaded from the
machine-readable ``field_catalog_v0.7.json`` generated from the read-only r3
delta and DB/TLS field spec + Redis erratum 01.  The probe-layer mapping for
PostgreSQL, Redis and MySQL lives in ``postgres.py``/``redis.py``/``mysql.py``;
MSSQL and Oracle have no delivered parser in this batch and always return the
contract blind state (``not_observed`` + ``R_ANALYZER_UNAVAILABLE``).

Security boundary enforced here:
- passwords/tokens/cookies/auth material/result values are dropped;
- raw SQL becomes ``sql_template`` (literals -> ?) + ``sql_sha256`` only;
- raw DB error text becomes ``*.error_message_sha256`` only;
- encrypted/truncated/malformed/unavailable observations never synthesize a
  present value or a clean ``ok`` outcome.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

BASELINE_CATALOG_PATH = Path(__file__).with_name("field_catalog_v0.7.json")
OVERLAY_PATH = Path(__file__).with_name("field_overlay_v0.7_r4.json")
BASELINE_CATALOG_BYTES = BASELINE_CATALOG_PATH.read_bytes()
BASELINE_CATALOG_SHA256 = hashlib.sha256(BASELINE_CATALOG_BYTES).hexdigest()
BASELINE_CATALOG = json.loads(BASELINE_CATALOG_BYTES)
OVERLAY = json.loads(OVERLAY_PATH.read_text(encoding="utf-8"))
EXPECTED_BASELINE_SHA256 = (
    "c64f58dc0365f50db83d7739340dd9ef308a84648c39a076441857d1330a683f"
)
if BASELINE_CATALOG_SHA256 != EXPECTED_BASELINE_SHA256:
    raise ValueError("frozen DB baseline catalog SHA-256 drift")
if OVERLAY.get("base_catalog_sha256") != EXPECTED_BASELINE_SHA256:
    raise ValueError("DB overlay no longer binds the frozen baseline catalog")


def _field_runtime_metadata(
    protocol: str, protocol_overlay: Mapping[str, Any], field: dict[str, Any]
) -> dict[str, Any]:
    """Add the planned effective-catalog metadata without inventing evidence."""

    field["analyzer_component"] = str(protocol_overlay["analyzer_component"])
    field["analyzer_version"] = (
        f"0.1-{protocol_overlay['analyzer_version_state']}-{protocol}"
    )
    field["source_anchor"] = str(protocol_overlay["source_anchor"])
    field["source_anchor_state"] = str(protocol_overlay["source_anchor_state"])
    field["implementation_state"] = "planned"
    field["verification_state"] = "not_verified"
    field["evidence_refs"] = []
    if protocol == "oracle":
        field["pre_delivery_state"] = "not_observed"
        field["pre_delivery_reason"] = (
            "R_FIELD_DECODE_UNSUPPORTED"
            if field["canonical_name"] in {"oracle.statement_kind", "oracle.sql_class"}
            else "R_ANALYZER_UNAVAILABLE"
        )
    return field


def _build_effective_catalog() -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    baseline_protocols = BASELINE_CATALOG.get("protocols")
    overlay_protocols = OVERLAY.get("protocols")
    if not isinstance(baseline_protocols, dict) or not isinstance(overlay_protocols, dict):
        raise ValueError("DB baseline/overlay protocols are missing")
    if list(baseline_protocols) != list(overlay_protocols):
        raise ValueError("DB baseline/overlay protocol order drifted")

    effective_protocols: dict[str, Any] = {}
    effective_fields: list[dict[str, Any]] = []
    for protocol, base_spec in baseline_protocols.items():
        op = overlay_protocols[protocol]
        base_fields = base_spec.get("fields")
        patch = op.get("metadata_patch")
        additions = op.get("field_additions")
        if not isinstance(base_fields, list) or not isinstance(patch, dict) or not isinstance(additions, list):
            raise ValueError(f"DB overlay structure drift for {protocol}")
        base_by_name = {field["canonical_name"]: field for field in base_fields}
        if list(patch) != list(base_by_name):
            raise ValueError(f"DB metadata_patch order/coverage drift for {protocol}")

        protocol_fields: list[dict[str, Any]] = []
        for base_name, base_field in base_by_name.items():
            merged = copy.deepcopy(base_field)
            changes = patch[base_name]
            if not isinstance(changes, dict):
                raise ValueError(f"DB metadata patch is not an object for {base_name}")
            merged.update(copy.deepcopy(changes))
            merged["baseline_severity"] = base_field.get("severity")
            merged["severity"] = "must" if merged.get("priority") == "P0" else "should"
            protocol_fields.append(_field_runtime_metadata(protocol, op, merged))

        for addition in additions:
            merged = copy.deepcopy(addition)
            merged["severity"] = "must" if merged.get("priority") == "P0" else "should"
            merged.pop("baseline_severity", None)
            protocol_fields.append(_field_runtime_metadata(protocol, op, merged))

        field_names = [field["canonical_name"] for field in protocol_fields]
        must_fields = [
            field["canonical_name"]
            for field in protocol_fields
            if field["severity"] == "must"
        ]
        should_fields = [
            field["canonical_name"]
            for field in protocol_fields
            if field["severity"] == "should"
        ]
        effective_protocol = copy.deepcopy(op)
        effective_protocol.update(
            {
                "fields": protocol_fields,
                "contract_event_fields": field_names,
                "must_fields": must_fields,
                "should_fields": should_fields,
                "field_count": len(protocol_fields),
                "must_count": len(must_fields),
                "should_count": len(should_fields),
                "analyzer_version": f"0.1-{op['analyzer_version_state']}-{protocol}",
            }
        )
        effective_protocols[protocol] = effective_protocol
        effective_fields.extend(copy.deepcopy(protocol_fields))

    totals = copy.deepcopy(OVERLAY["totals"])
    catalog = {
        "schema": "xbits.db-protocol-fields/v0.7-r4",
        "version": OVERLAY["version"],
        "status": OVERLAY["status"],
        # Keep the historical source object available to callers that audit
        # the immutable baseline inputs; all counts below are effective r4.
        "source": copy.deepcopy(BASELINE_CATALOG["source"]),
        "overlay": {
            "schema": OVERLAY["schema"],
            "version": OVERLAY["version"],
            "approval": copy.deepcopy(OVERLAY.get("approval")),
            "sources": copy.deepcopy(OVERLAY.get("sources")),
            "policy": copy.deepcopy(OVERLAY.get("policy")),
            "parse_blind_B": copy.deepcopy(OVERLAY.get("parse_blind_B")),
            "pre_encryption_preserved_fields": copy.deepcopy(
                OVERLAY.get("pre_encryption_preserved_fields")
            ),
        },
        "totals": {
            "protocols": len(effective_protocols),
            "fields": len(effective_fields),
            "must_fields": int(totals["must_fields"]),
            "should_fields": int(totals["should_fields"]),
            "base_fields": int(totals["base_fields"]),
            "base_must_fields": int(totals["base_must_fields"]),
            "field_additions": int(totals["field_additions"]),
        },
        "protocols": effective_protocols,
        "fields": effective_fields,
    }
    return catalog, effective_fields, effective_protocols


CATALOG, _EFFECTIVE_FIELDS, _EFFECTIVE_PROTOCOLS = _build_effective_catalog()
CATALOG_SCHEMA = str(CATALOG["schema"])
TOTAL_FIELDS = int(CATALOG["totals"]["fields"])
TOTAL_MUST_FIELDS = int(CATALOG["totals"]["must_fields"])
TOTAL_SHOULD_FIELDS = int(CATALOG["totals"]["should_fields"])

DB_PROTOCOL_NAMES: tuple[str, ...] = tuple(CATALOG["protocols"].keys())
DB_PROTOCOL_SPECS: Mapping[str, Mapping[str, Any]] = CATALOG["protocols"]
DB_PROTOCOL_FIELDS: Mapping[str, tuple[str, ...]] = {
    protocol: tuple(spec["contract_event_fields"])
    for protocol, spec in DB_PROTOCOL_SPECS.items()
}
DB_MUST_FIELDS: Mapping[str, tuple[str, ...]] = {
    protocol: tuple(spec["must_fields"]) for protocol, spec in DB_PROTOCOL_SPECS.items()
}
DB_SHOULD_FIELDS: Mapping[str, tuple[str, ...]] = {
    protocol: tuple(spec["should_fields"]) for protocol, spec in DB_PROTOCOL_SPECS.items()
}
DB_FIELD_SPECS: dict[str, Mapping[str, Any]] = {
    field["canonical_name"]: field
    for spec in DB_PROTOCOL_SPECS.values()
    for field in spec["fields"]
}
ALL_DB_FIELDS: tuple[str, ...] = tuple(DB_FIELD_SPECS.keys())
DB_ENUM_FAMILIES: Mapping[str, tuple[str, ...]] = {
    name: tuple(str(value) for value in field["type"]["enum"])
    for name, field in DB_FIELD_SPECS.items()
    if isinstance(field.get("type"), Mapping)
    and isinstance(field["type"].get("enum"), list)
}
DB_FIELD_ALLOWED_STATES: Mapping[str, frozenset[str]] = {
    name: frozenset(field.get("allowed_states", ()))
    for name, field in DB_FIELD_SPECS.items()
}
DB_FIELD_ALLOWED_REASONS: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    name: {
        state: tuple(reasons)
        for state, reasons in (field.get("allowed_reason_codes_per_state") or {}).items()
    }
    for name, field in DB_FIELD_SPECS.items()
}
DB_FIELD_PREDICATES: Mapping[str, Mapping[str, Any]] = {
    name: dict(field.get("applicability_predicate") or {"op": "always"})
    for name, field in DB_FIELD_SPECS.items()
}

# Exact canonical-name matcher generated from the catalog; normalization uses
# this overlay without touching the frozen v0.6.1 field registry.
DB_FIELD_PATTERN = "^(?:" + "|".join(
    re.escape(name) for name in sorted(DB_FIELD_SPECS)
) + ")$"
DB_FIELD_PATTERNS: tuple[str, ...] = (DB_FIELD_PATTERN,)

ANALYZER_COMPONENTS: Mapping[str, str] = {
    protocol: str(spec["analyzer_component"])
    for protocol, spec in DB_PROTOCOL_SPECS.items()
}
ANALYZER_VERSIONS: Mapping[str, str] = {
    protocol: str(spec["analyzer_version"])
    for protocol, spec in DB_PROTOCOL_SPECS.items()
}

VISIBILITY_STATES = frozenset(
    {
        "clear",
        "encrypted",
        "truncated",
        "capture_loss",
        "malformed",
        "analyzer_unavailable",
    }
)
# Internal mapper input only; it is normalized to persisted visibility
# ``malformed`` and must never be serialized as a wire visibility value.
INTERNAL_VISIBILITY_STATES = VISIBILITY_STATES | {"protocol_decode_failure"}

# This batch implements probe-layer parsers only for PostgreSQL, Redis, MySQL.
# MSSQL/TDS and Oracle/TNS have no delivered parser and stay blind.
IMPLEMENTED_PROTOCOLS = frozenset({"postgresql", "redis", "mysql"})
BLIND_PROTOCOLS = frozenset({"mssql", "oracle"})

PRE_ENCRYPTION_FIELDS: Mapping[str, frozenset[str]] = {
    protocol: frozenset(
        name
        for name in OVERLAY["pre_encryption_preserved_fields"][protocol]
        if name in DB_FIELD_SPECS
    )
    for protocol in DB_PROTOCOL_NAMES
}
PARSE_BLIND_B: tuple[str, ...] = tuple(OVERLAY["parse_blind_B"])

SENSITIVE_INPUT_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "auth_password",
        "auth_material",
        "auth_response",
        "auth_token",
        "token",
        "access_token",
        "refresh_token",
        "ntlm",
        "ntlm_token",
        "kerberos_token",
        "o5logon",
        "o5logon_key",
        "cached_sha2",
        "caching_sha2",
        "caching_sha2_password",
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "proxy_authorization",
        "secret",
        "client_secret",
        "private_key",
        "tls_key",
        "value",
        "values",
        "payload",
        "result",
        "results",
        "rows",
        "result_rows",
        "parameters",
        "params",
        "bind_values",
    }
)
RAW_SQL_KEYS = frozenset({"sql", "sql_text", "raw_sql", "query"})
RAW_KEY_KEYS = frozenset({"key", "raw_key", "redis_key", "redis.raw_key"})
RAW_EVAL_KEYS = frozenset({"eval_script", "script", "raw_script"})
RAW_ERROR_KEYS = frozenset({"error_message", "raw_error"})
METADATA_KEYS = frozenset(
    {
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "protocol",
        "_path",
        "service",
        "analyzer_component",
        "analyzer_version",
        "visibility",
        "analyzer_available",
        "oracle_parser_delivered",
        "encrypted",
        "truncated",
        "malformed",
        "capture_loss",
        "protocol_decode_failure",
        "auth_failed",
        "auth_observed",
        "protocol_missing",
    }
)
HEALTH_REASON_PRIORITY: tuple[str, ...] = (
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
)
NOT_OBSERVED_REASON_PRIORITY: tuple[str, ...] = HEALTH_REASON_PRIORITY[:10]
HEALTH_REASON_CODES = frozenset(NOT_OBSERVED_REASON_PRIORITY)
_HEALTH_REASON_RANK = {
    code: rank for rank, code in enumerate(NOT_OBSERVED_REASON_PRIORITY)
}

SQLSTATE_RE = re.compile(r"^[0-9A-Z]{5}$")
RAW_SQL_REF_RE = re.compile(r"^raw-sql-ref:v1:sha256:[0-9a-f]{64}$")

# Boolean metadata flags accepted on flat value maps / nested ``flags`` maps.
# Any non-boolean value (including the string "false") is fail-closed.
BOOLEAN_FLAG_KEYS = frozenset(
    {
        "encrypted",
        "truncated",
        "malformed",
        "capture_loss",
        "protocol_decode_failure",
        "analyzer_available",
        "protocol_missing",
        "auth_failed",
        "auth_observed",
    }
)

# Redis error_code is restricted to safe, known protocol prefixes/enums.  Full
# error text (which may contain usernames/keys/passwords) is never emitted.
REDIS_ERROR_CODE_WHITELIST = frozenset(
    {
        "ERR",
        "ERR invalid password",
        "WRONGPASS",
        "NOAUTH",
        "NOPERM",
        "EXECABORT",
        "BUSY",
        "BUSYKEY",
        "BUSYGROUP",
        "LOADING",
        "MISCONF",
        "MASTERDOWN",
        "READONLY",
        "NOQUOTA",
        "CROSSSLOT",
        "TRYAGAIN",
        "MOVED",
        "ASK",
        "CLUSTERDOWN",
        "NOSCRIPT",
        "NOTBUSY",
        "UNKILLABLE",
        "WRONGTYPE",
        "OOM",
        "NOGROUP",
        "NOHELLO",
        "NOPROTO",
    }
)
REDIS_AUTH_FAILURE_ERROR_CODES = frozenset(
    {"WRONGPASS", "NOAUTH", "ERR invalid password"}
)


@dataclass(frozen=True)
class DbMapResult:
    protocol: str
    analyzer_component: str
    analyzer_version: str
    fields: Mapping[str, Mapping[str, Any]]
    refused_fields: tuple[str, ...] = ()
    dropped_sensitive_keys: tuple[str, ...] = ()
    health_reason_codes: tuple[str, ...] = ()
    visibility: str = "clear"

    def to_json(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "analyzer_component": self.analyzer_component,
            "analyzer_version": self.analyzer_version,
            "visibility": self.visibility,
            "fields": {name: dict(state) for name, state in sorted(self.fields.items())},
            "refused_fields": list(self.refused_fields),
            "dropped_sensitive_keys": list(self.dropped_sensitive_keys),
            "health_reason_codes": list(self.health_reason_codes),
        }


def validate_catalog() -> None:
    expected_protocol_counts = {
        "postgresql": (27, 17, 10),
        "redis": (21, 16, 5),
        "mysql": (26, 20, 6),
        "mssql": (30, 20, 10),
        "oracle": (26, 17, 9),
    }
    if tuple(DB_PROTOCOL_NAMES) != tuple(expected_protocol_counts):
        raise ValueError("DB protocol order drift")
    if len(DB_PROTOCOL_SPECS) != 5:
        raise ValueError("DB protocol catalog protocol count drift")
    if TOTAL_FIELDS != 130 or TOTAL_MUST_FIELDS != 90 or TOTAL_SHOULD_FIELDS != 40:
        raise ValueError("DB effective catalog totals drift")
    if len(DB_FIELD_SPECS) != TOTAL_FIELDS:
        raise ValueError("DB protocol catalog field count drift")
    if (
        int(BASELINE_CATALOG["totals"]["fields"]) != 80
        or int(BASELINE_CATALOG["totals"]["must_fields"]) != 34
        or len(BASELINE_CATALOG["totals"]) != 3
    ):
        raise ValueError("DB frozen baseline totals drift")
    if len(DB_PROTOCOL_NAMES) != int(CATALOG["totals"]["protocols"]):
        raise ValueError("DB protocol total drift")
    field_count = sum(len(spec["fields"]) for spec in DB_PROTOCOL_SPECS.values())
    must_count = sum(len(spec["must_fields"]) for spec in DB_PROTOCOL_SPECS.values())
    should_count = sum(len(spec["should_fields"]) for spec in DB_PROTOCOL_SPECS.values())
    if (
        field_count != TOTAL_FIELDS
        or must_count != TOTAL_MUST_FIELDS
        or should_count != TOTAL_SHOULD_FIELDS
    ):
        raise ValueError("DB protocol catalog totals drift")
    if len(DB_FIELD_SPECS) != len(set(DB_FIELD_SPECS)):
        raise ValueError("DB protocol catalog has duplicate fields")

    valid_states = {"present", "not_observed", "absent", "not_applicable"}
    allowed_predicate_ops = {"always", "present", "eq", "in", "and", "or", "not"}
    required_columns = {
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
        "derivation",
        "normalization_version",
        "analyzer_version_state",
        "delivery_state",
    }
    for protocol, spec in DB_PROTOCOL_SPECS.items():
        canonical = [field["canonical_name"] for field in spec["fields"]]
        if canonical != list(spec["contract_event_fields"]):
            raise ValueError(f"{protocol} canonical names drift from contract_event_fields")
        if len(canonical) != int(spec["field_count"]):
            raise ValueError(f"{protocol} field count drift")
        if len(spec["must_fields"]) != int(spec["must_count"]):
            raise ValueError(f"{protocol} must count drift")
        if len(spec["should_fields"]) != int(spec["should_count"]):
            raise ValueError(f"{protocol} should count drift")
        expected = expected_protocol_counts[protocol]
        if (len(canonical), len(spec["must_fields"]), len(spec["should_fields"])) != expected:
            raise ValueError(f"{protocol} effective counts drifted")
        if set(spec["must_fields"]) | set(spec["should_fields"]) != set(canonical):
            raise ValueError(f"{protocol} severity partition drift")
        if set(spec["must_fields"]) & set(spec["should_fields"]):
            raise ValueError(f"{protocol} severity overlap")
        for field in spec["fields"]:
            name = field["canonical_name"]
            if not name.startswith(protocol + "."):
                raise ValueError(f"cross-protocol field {name} in {protocol}")
            missing = required_columns - set(field)
            if missing:
                raise ValueError(f"field {name} missing structured columns: {sorted(missing)}")
            type_spec = field["type"]
            if not isinstance(type_spec, Mapping) or type_spec.get("kind") not in {
                "string",
                "integer",
                "enum",
                "boolean",
            }:
                raise ValueError(f"field {name} has malformed type")
            states = field["allowed_states"]
            if not isinstance(states, list) or not set(states) <= valid_states:
                raise ValueError(f"field {name} has invalid allowed_states")
            reasons_by_state = field["allowed_reason_codes_per_state"]
            if not isinstance(reasons_by_state, Mapping) or set(reasons_by_state) != set(states):
                raise ValueError(f"field {name} reason-state map drift")
            if reasons_by_state.get("present") != []:
                raise ValueError(f"field {name} present state must carry no reason")
            if "not_observed" in reasons_by_state and not set(
                reasons_by_state["not_observed"]
            ) <= HEALTH_REASON_CODES:
                raise ValueError(f"field {name} has unknown not_observed reason")
            if "absent" in reasons_by_state and set(reasons_by_state["absent"]) != {
                "R_FIELD_STRUCTURALLY_ABSENT"
            }:
                raise ValueError(f"field {name} absent reason drift")
            if "not_applicable" in reasons_by_state and set(
                reasons_by_state["not_applicable"]
            ) != {"R_FIELD_NOT_APPLICABLE"}:
                raise ValueError(f"field {name} not_applicable reason drift")
            predicate = field["applicability_predicate"]
            if not isinstance(predicate, Mapping) or predicate.get("op") not in allowed_predicate_ops:
                raise ValueError(f"field {name} predicate is malformed")

    expected_blind = [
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
    if list(PARSE_BLIND_B) != expected_blind:
        raise ValueError("DB parse_blind_B must contain the ranked nine reasons")
    if "R_ENCRYPTED_CONTENT" in PARSE_BLIND_B:
        raise ValueError("DB parse_blind_B must exclude R_ENCRYPTED_CONTENT")
    for protocol, names in PRE_ENCRYPTION_FIELDS.items():
        overlay_names = set(OVERLAY["pre_encryption_preserved_fields"][protocol])
        if set(names) != overlay_names or not set(names) <= set(DB_PROTOCOL_FIELDS[protocol]):
            raise ValueError(f"{protocol} pre-encryption whitelist drift")
    if "oracle.command_code" in PRE_ENCRYPTION_FIELDS["oracle"]:
        raise ValueError("oracle.command_code must remain excluded from pre-encryption whitelist")


validate_catalog()


def present_state(value: Any) -> dict[str, Any]:
    return {
        "value": value,
        "state": "present",
        "source": "zeek",
        "derived": False,
        "reason_code": None,
        "loss_window_pct": None,
    }


def missing_state(state: str, reason_code: str) -> dict[str, Any]:
    return {
        "value": None,
        "state": state,
        "source": "zeek",
        "derived": False,
        "reason_code": reason_code,
        "loss_window_pct": None,
    }


def all_missing(protocol: str, *, state: str, reason_code: str) -> dict[str, dict[str, Any]]:
    return {
        name: missing_state(state, reason_code) for name in DB_PROTOCOL_FIELDS[protocol]
    }


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _has_valid_unicode_scalars(value: str) -> bool:
    """Return True only for well-formed Unicode scalar sequences."""

    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class _MalformedSQL(ValueError):
    """Internal signal that SQL cannot be safely normalized (fail-closed)."""


_SQL_IDENT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$"
)
_SQL_DIGIT_CHARS = frozenset("0123456789")
_SQL_WS_CHARS = frozenset(" \t\n\r\f\v")
_SQL_INTRODUCERS = frozenset("EeNnBbXx")
_DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", re.ASCII)
_HEX_NUMERIC_RE = re.compile(r"0x[0-9A-Fa-f]+", re.ASCII)
_DEC_NUMERIC_RE = re.compile(
    r"(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?",
    re.ASCII,
)


def _scan_quoted(sql: str, start: int, quote: str) -> int:
    """Return index just past a closed quoted token, or raise fail-closed."""

    i = start + 1
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "\\":
            if i + 1 >= n:
                raise _MalformedSQL("unterminated escape")
            i += 2
            continue
        if ch == quote:
            if i + 1 < n and sql[i + 1] == quote:
                i += 2
                continue
            return i + 1
        i += 1
    raise _MalformedSQL("unterminated quoted token")


def _normalize_sql_template(sql: str) -> tuple[str | None, str | None]:
    """Implement sql-template-v1 and return ``(template, failure_reason)``."""

    if (
        not isinstance(sql, str)
        or "\x00" in sql
        or not _has_valid_unicode_scalars(sql)
    ):
        return None, "R_MALFORMED_RECORD"

    out: list[str] = []
    i = 0
    n = len(sql)
    try:
        while i < n:
            ch = sql[i]
            nxt = sql[i + 1] if i + 1 < n else ""
            prev = sql[i - 1] if i else None
            if (
                ch in _SQL_INTRODUCERS
                and nxt == "'"
                and (prev is None or prev not in _SQL_IDENT_CHARS)
            ):
                i = _scan_quoted(sql, i + 1, "'")
                out.append("?")
                continue
            if ch in ("'", '"', "`"):
                i = _scan_quoted(sql, i, ch)
                out.append("?")
                continue
            if ch == "$":
                match = _DOLLAR_TAG_RE.match(sql, i)
                if match:
                    tag = match.group(0)
                    end = sql.find(tag, match.end())
                    if end == -1:
                        raise _MalformedSQL("unterminated dollar quote")
                    out.append("?")
                    i = end + len(tag)
                    continue
                out.append(ch)
                i += 1
                continue
            if ch == "-" and nxt == "-":
                newline = sql.find("\n", i + 2)
                out.append(" ")
                i = n if newline == -1 else newline
                continue
            if ch == "#":
                raise _MalformedSQL("hash comment")
            if ch == "/" and nxt == "*":
                j = i + 2
                closed = False
                while j < n:
                    if sql.startswith("/*", j):
                        raise _MalformedSQL("nested block comment")
                    if sql.startswith("*/", j):
                        out.append(" ")
                        i = j + 2
                        closed = True
                        break
                    j += 1
                if not closed:
                    raise _MalformedSQL("unterminated block comment")
                continue
            if (
                ch in _SQL_DIGIT_CHARS
                or (ch == "." and nxt in _SQL_DIGIT_CHARS)
            ) and (prev is None or prev not in _SQL_IDENT_CHARS):
                if ch == "0" and nxt == "x":
                    match = _HEX_NUMERIC_RE.match(sql, i)
                else:
                    match = _DEC_NUMERIC_RE.match(sql, i)
                if match is not None:
                    end = match.end()
                    after = sql[end] if end < n else None
                    if after is None or after not in _SQL_IDENT_CHARS:
                        out.append("?")
                        i = end
                        continue
            out.append(ch)
            i += 1
    except _MalformedSQL:
        return None, "R_MALFORMED_RECORD"

    collapsed: list[str] = []
    previous_ws = False
    for ch in out:
        if ch in _SQL_WS_CHARS:
            if not previous_ws:
                collapsed.append(" ")
            previous_ws = True
        else:
            collapsed.append(ch)
            previous_ws = False
    text = "".join(collapsed).strip(" ")
    if text.endswith(";"):
        text = text[:-1].rstrip(" ")
    if not text:
        return None, "R_MALFORMED_RECORD"
    if len(text) > 4096:
        return None, "R_FIELD_DECODE_UNSUPPORTED"
    return text, None


def normalize_sql_template(sql: str) -> str | None:
    """Return the sql-template-v1 template, or ``None`` on any failure."""

    if not isinstance(sql, str):
        raise ValueError("SQL text must be a string")
    template, _ = _normalize_sql_template(sql)
    return template


def normalize_rpc_proc_name(name: str) -> str | None:
    """Return the proc-name-v1 emitted name, or ``None`` on failure.

    The wire decoder applies this to strict UTF-16LE code units.  Observation
    validation also re-applies it to the already emitted UTF-8 string so a
    decoder cannot bypass the shared normalization contract.
    """

    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return name[:256]


def normalize_redis_error_code(value: Any) -> str | None:
    """Map raw Redis error text to a safe whitelisted code; return None otherwise."""

    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith("err invalid password"):
        return "ERR invalid password"
    token = re.split(r"[\s:]", text, maxsplit=1)[0].upper()
    if token in REDIS_ERROR_CODE_WHITELIST:
        return token
    return None


# The exact redacted-key expression is carried by the effective catalog.  It
# deliberately has no free-standing "redacted" or "<redacted>" aliases.
_FIELD_PATTERN_RE: dict[str, re.Pattern[str]] = {
    name: re.compile(str(field["type"]["pattern"]))
    for name, field in DB_FIELD_SPECS.items()
    if isinstance(field.get("type"), Mapping) and field["type"].get("pattern")
}


def is_redacted_key(value: Any) -> bool:
    """Accept only explicit placeholder or fixed-prefix-plus-terminal-mask forms."""

    if not isinstance(value, str):
        return False
    pattern = _FIELD_PATTERN_RE.get("redis.key_redacted")
    if pattern is None:
        return False
    return pattern.fullmatch(value) is not None


def prepare_flag_inputs(
    values: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], bool]:
    """Copy values, merge a nested ``flags`` map, and flag non-boolean flags."""

    if values is None:
        return {}, False
    if not isinstance(values, Mapping):
        raise ValueError("DB values must be an object")
    data = dict(values)
    invalid = False
    if "flags" in data:
        flags = data.pop("flags")
        if not isinstance(flags, Mapping):
            invalid = True
        else:
            for key, flag_value in flags.items():
                if key not in BOOLEAN_FLAG_KEYS:
                    continue
                if not isinstance(flag_value, bool):
                    invalid = True
                    continue
                if key in data:
                    if not isinstance(data[key], bool) or data[key] != flag_value:
                        invalid = True
                else:
                    data[key] = flag_value
    for key in BOOLEAN_FLAG_KEYS:
        if key in data and not isinstance(data[key], bool):
            invalid = True
    return data, invalid


def _safe_refused_key(key: Any) -> str:
    """Return a printable, UTF-8-safe diagnostic label without emitting raw input."""

    if isinstance(key, str):
        try:
            key.encode("utf-8")
        except UnicodeEncodeError:
            return key.encode("utf-8", "backslashreplace").decode("ascii")
        return key
    try:
        text = str(key)
    except Exception:
        return f"<{type(key).__name__}>"
    return text.encode("utf-8", "backslashreplace").decode("ascii")


def extract_values(
    protocol: str,
    values: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[str], list[str]]:
    """Split flat protocol values into canonical fields, raw helpers and drops."""

    canonical: dict[str, Any] = {}
    raw: dict[str, Any] = {}
    refused: list[str] = []
    dropped_sensitive: list[str] = []
    contract_fields = set(DB_PROTOCOL_FIELDS[protocol])

    for key, value in values.items():
        if not isinstance(key, str):
            refused.append(_safe_refused_key(key))
            continue
        if not _has_valid_unicode_scalars(key):
            refused.append(_safe_refused_key(key))
            continue
        if key in METADATA_KEYS:
            continue
        if key in SENSITIVE_INPUT_KEYS:
            dropped_sensitive.append(key)
            continue
        if key in RAW_SQL_KEYS:
            raw.setdefault("sql", value)
            continue
        if key in RAW_KEY_KEYS and protocol == "redis":
            raw.setdefault("key", value)
            continue
        if key in RAW_EVAL_KEYS and protocol == "redis":
            raw.setdefault("eval_script", value)
            continue
        if key in RAW_ERROR_KEYS and protocol in {"postgresql", "mysql"}:
            raw.setdefault("error_message", value)
            continue
        if key in contract_fields:
            canonical[key] = value
            continue
        short = key[len(protocol) + 1 :] if key.startswith(protocol + ".") else key
        if short != key:
            if short in SENSITIVE_INPUT_KEYS:
                dropped_sensitive.append(key)
                continue
            if short in RAW_SQL_KEYS:
                raw.setdefault("sql", value)
                continue
            if short in RAW_KEY_KEYS and protocol == "redis":
                raw.setdefault("key", value)
                continue
            if short in RAW_EVAL_KEYS and protocol == "redis":
                raw.setdefault("eval_script", value)
                continue
            if short in RAW_ERROR_KEYS and protocol in {"postgresql", "mysql"}:
                raw.setdefault("error_message", value)
                continue
        candidate = f"{protocol}.{key}"
        if candidate in contract_fields:
            canonical[candidate] = value
            continue
        refused.append(key)
    return canonical, raw, refused, dropped_sensitive


def field_type_spec(name: str) -> Mapping[str, Any]:
    """Return the structured type definition for one effective catalog field."""

    return DB_FIELD_SPECS[name]["type"]


def field_enum_values(name: str) -> tuple[str, ...]:
    """Return normalized string enum values, or empty for a non-enum field."""

    spec = field_type_spec(name)
    values = spec.get("enum")
    if not isinstance(values, list):
        return ()
    return tuple(str(value) for value in values)


def field_allowed_states(name: str) -> frozenset[str]:
    return DB_FIELD_ALLOWED_STATES[name]


def field_allowed_reasons(name: str, state: str) -> tuple[str, ...]:
    return DB_FIELD_ALLOWED_REASONS[name].get(state, ())


def field_predicate(name: str) -> Mapping[str, Any]:
    return DB_FIELD_PREDICATES[name]


def validate_present_value(
    name: str,
    value: Any,
    *,
    strict: bool = True,
    truncate_identifier: bool = False,
) -> tuple[Any | None, str | None]:
    """Validate/normalize one present value against the effective catalog.

    ``strict=True`` is the observation-schema path: values must already be in
    their emitted form.  ``strict=False`` preserves the older flat mapper's
    documented ingest conveniences (integer capability flags and RESP
    versions, plus raw Redis error-code reduction).  No invalid value is
    repaired into a fabricated present value.
    """

    spec = DB_FIELD_SPECS[name]
    type_spec = spec.get("type")
    if not isinstance(type_spec, Mapping):
        return None, "R_FIELD_DECODE_UNSUPPORTED"
    kind = type_spec.get("kind") or spec.get("python_kind")

    if not strict and name == "redis.error_code":
        canonical_code = normalize_redis_error_code(value)
        if canonical_code is None:
            return None, "R_FIELD_ENUM_UNKNOWN"
        return canonical_code, None

    if not strict and name == "mysql.capability_flags":
        if isinstance(value, int) and not isinstance(value, bool):
            if 0 <= value <= 0xFFFFFFFFFFFFFFFF:
                return f"0x{value:x}", None
        elif isinstance(value, str):
            hex_match = re.fullmatch(r"0[xX]([0-9a-fA-F]{1,16})", value)
            if hex_match is not None:
                return f"0x{int(hex_match.group(1), 16):x}", None
        return None, "R_MALFORMED_RECORD"

    if not strict and name in {"redis.command", "redis.subcommand"} and isinstance(value, str):
        value = value.upper()

    if kind == "boolean":
        if not isinstance(value, bool):
            return None, "R_MALFORMED_RECORD"
        return value, None

    if kind == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            return None, "R_MALFORMED_RECORD"
        range_spec = type_spec.get("range")
        if isinstance(range_spec, Mapping):
            minimum = range_spec.get("minimum")
            maximum = range_spec.get("maximum")
            if minimum is not None and value < int(minimum):
                return None, "R_MALFORMED_RECORD"
            if maximum is not None and value > int(maximum):
                return None, "R_MALFORMED_RECORD"
        return value, None

    if kind == "enum":
        enum_values = field_enum_values(name)
        if not enum_values:
            return None, "R_FIELD_DECODE_UNSUPPORTED"
        candidate = value
        if (
            not strict
            and name == "redis.resp_version"
            and isinstance(candidate, int)
            and not isinstance(candidate, bool)
        ):
            candidate = str(candidate)
        if isinstance(candidate, str) and (
            not candidate
            or "\x00" in candidate
            or not _has_valid_unicode_scalars(candidate)
        ):
            return None, "R_MALFORMED_RECORD"
        if not isinstance(candidate, str) or candidate not in enum_values:
            return None, "R_FIELD_ENUM_UNKNOWN"
        return candidate, None

    if (
        not isinstance(value, str)
        or value == ""
        or "\x00" in value
        or not _has_valid_unicode_scalars(value)
    ):
        return None, "R_MALFORMED_RECORD"

    min_chars = type_spec.get("min_chars")
    max_chars = type_spec.get("max_chars")
    if truncate_identifier and (
        spec.get("persistence_boundary") == "identifier_truncate_no_secret"
        and isinstance(max_chars, int)
    ):
        value = value[:max_chars]
        if value == "":
            return None, "R_MALFORMED_RECORD"
    char_count = len(value)
    if isinstance(min_chars, int) and char_count < min_chars:
        return None, "R_MALFORMED_RECORD"
    if isinstance(max_chars, int) and char_count > max_chars:
        return None, "R_MALFORMED_RECORD"
    if char_count > 4096:
        return None, "R_FIELD_DECODE_UNSUPPORTED"
    pattern = _FIELD_PATTERN_RE.get(name)
    if pattern is not None and pattern.fullmatch(value) is None:
        if name == "redis.error_code":
            return None, "R_FIELD_ENUM_UNKNOWN"
        return None, "R_MALFORMED_RECORD"
    return value, None


def validate_value(
    name: str,
    value: Any,
    *,
    reason_if_invalid: str,
    health_reasons: list[str],
) -> dict[str, Any]:
    if name.endswith(".sql_template"):
        # The mapper normalizes this value through sql-template-v1.  Keep the
        # raw candidate intact so an overlong normalized result fails as
        # R_FIELD_DECODE_UNSUPPORTED instead of being silently truncated.
        if (
            not isinstance(value, str)
            or value == ""
            or "\x00" in value
            or not _has_valid_unicode_scalars(value)
        ):
            health_reasons.append(reason_if_invalid)
            return missing_state("not_observed", reason_if_invalid)
        return present_state(value)
    normalized, reason = validate_present_value(
        name,
        value,
        strict=False,
        truncate_identifier=True,
    )
    if reason is not None:
        effective_reason = (
            reason
            if reason in {"R_FIELD_ENUM_UNKNOWN", "R_FIELD_DECODE_UNSUPPORTED"}
            else reason_if_invalid
        )
        health_reasons.append(effective_reason)
        return missing_state("not_observed", effective_reason)
    return present_state(normalized)


def _result(
    protocol: str,
    *,
    fields: Mapping[str, Mapping[str, Any]],
    refused: list[str] | tuple[str, ...] = (),
    dropped_sensitive: list[str] | tuple[str, ...] = (),
    health_reasons: list[str] | tuple[str, ...] = (),
    visibility: str,
) -> DbMapResult:
    # ``protocol_decode_failure`` is an internal fault classifier used while
    # deriving outcome and reasons.  Persisted observations use the closed
    # schema visibility enum; malformed is the schema state for a protocol
    # decode fault, while error_phase/reason_code preserve the exact cause.
    output_visibility = (
        "malformed" if visibility == "protocol_decode_failure" else visibility
    )
    emitted = {
        state.get("reason_code")
        for state in fields.values()
        if state.get("state") == "not_observed"
        and state.get("reason_code") in HEALTH_REASON_CODES
    }
    health = tuple(
        sorted(
            (set(health_reasons) | emitted) & HEALTH_REASON_CODES,
            key=lambda code: _HEALTH_REASON_RANK[code],
        )
    )
    return DbMapResult(
        protocol=protocol,
        analyzer_component=ANALYZER_COMPONENTS[protocol],
        analyzer_version=ANALYZER_VERSIONS[protocol],
        fields=fields,
        refused_fields=tuple(dict.fromkeys(refused)),
        dropped_sensitive_keys=tuple(dict.fromkeys(dropped_sensitive)),
        health_reason_codes=health,
        visibility=output_visibility,
    )


def malformed_result(protocol: str, *, visibility: str = "malformed") -> DbMapResult:
    # MSSQL/Oracle are not delivered in this batch.  Their ranked
    # analyzer-unavailable evidence outranks malformed-record evidence, so
    # even malformed wrapper input must stay fully blind for those protocols.
    if protocol in BLIND_PROTOCOLS:
        return blind_result(protocol)
    fields = all_missing(
        protocol, state="not_observed", reason_code="R_MALFORMED_RECORD"
    )
    # B7: when the final outcome cannot be proven because the record is
    # malformed, the outcome cell still records that defined state.  All
    # affected payload/field cells stay null and fail closed.
    fields[f"{protocol}.connection_outcome"] = present_state("incomplete")
    return _result(
        protocol,
        fields=fields,
        health_reasons=["R_MALFORMED_RECORD"],
        visibility=visibility,
    )


def blind_result(protocol: str, *, reason: str = "R_ANALYZER_UNAVAILABLE") -> DbMapResult:
    """Return the contract blind state, never a fabricated or clean record."""

    if protocol not in DB_PROTOCOL_SPECS:
        raise ValueError(f"unsupported database protocol {protocol!r}")
    return _result(
        protocol,
        fields=all_missing(protocol, state="not_observed", reason_code=reason),
        health_reasons=[reason],
        visibility="analyzer_unavailable",
    )


_FAULT_STATE_REASONS: Mapping[str, str] = {
    "truncated": "R_REASSEMBLY_INCOMPLETE",
    "capture_loss": "R_CAPTURE_LOSS",
    "malformed": "R_MALFORMED_RECORD",
    "protocol_decode_failure": "R_FIELD_DECODE_UNSUPPORTED",
}
_FAULT_REASON_STATES: Mapping[str, str] = {
    "R_REASSEMBLY_INCOMPLETE": "truncated",
    "R_CAPTURE_LOSS": "capture_loss",
    "R_MALFORMED_RECORD": "malformed",
    # A protocol decode failure is persisted as malformed; the internal
    # classifier is carried by the specific reason code, not by visibility.
    "R_FIELD_DECODE_UNSUPPORTED": "malformed",
}
_ENCRYPTION_HANDSHAKE_FIELDS: Mapping[str, tuple[str, ...]] = {
    "postgresql": ("ssl_negotiated",),
    "redis": ("tls_detected",),
    "mysql": ("ssl_negotiated",),
    "mssql": ("tls_negotiated",),
    "oracle": ("tls_negotiated", "native_encryption"),
}
_FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS = frozenset(
    {
        "postgresql.ssl_negotiated",
        "mysql.ssl_negotiated",
        "mssql.tls_negotiated",
        "mssql.session_encryption",
        "redis.tls_detected",
        "oracle.native_encryption",
        "oracle.tls_negotiated",
    }
)


def _input_value(values: Mapping[str, Any], protocol: str, short_name: str) -> Any:
    for key in (short_name, f"{protocol}.{short_name}"):
        if key in values:
            return values[key]
    return None


def fault_reason_codes(
    values: Mapping[str, Any], visibility: str
) -> tuple[str, ...]:
    """Return every active fault reason in the contract's ranked order."""

    reasons: set[str] = set()
    if visibility in _FAULT_STATE_REASONS:
        reasons.add(_FAULT_STATE_REASONS[visibility])
    for flag, reason in _FAULT_STATE_REASONS.items():
        if values.get(flag) is True:
            reasons.add(reason)
    return tuple(sorted(reasons, key=lambda code: _HEALTH_REASON_RANK[code]))


def protocol_decode_failure_active(
    values: Mapping[str, Any], visibility: str
) -> bool:
    return (
        visibility == "protocol_decode_failure"
        or values.get("protocol_decode_failure") is True
    )


def _encryption_status(
    protocol: str,
    values: Mapping[str, Any],
    visibility: str,
) -> tuple[bool, bool]:
    """Return ``(established, contradictory)`` from explicit wire evidence."""

    handshake_true = any(
        _input_value(values, protocol, field) is True
        for field in _ENCRYPTION_HANDSHAKE_FIELDS[protocol]
    )
    if protocol == "mssql":
        session_encryption = _input_value(values, protocol, "session_encryption")
        handshake_true = handshake_true or session_encryption in {
            "login_only",
            "full",
        }

    explicit_encrypted = values.get("encrypted")
    established = (
        visibility == "encrypted"
        or explicit_encrypted is True
        or handshake_true
    )
    contradiction = False
    if explicit_encrypted is False and (visibility == "encrypted" or handshake_true):
        contradiction = True

    if established:
        if protocol in {"postgresql", "mysql"}:
            contradiction = contradiction or any(
                _input_value(values, protocol, field) is False
                for field in ("ssl_requested", "ssl_negotiated")
            )
        elif protocol == "redis":
            contradiction = contradiction or (
                _input_value(values, protocol, "tls_detected") is False
            )
        elif protocol == "mssql":
            contradiction = contradiction or (
                _input_value(values, protocol, "tls_negotiated") is False
                or _input_value(values, protocol, "session_encryption") == "none"
            )
        elif protocol == "oracle":
            contradiction = contradiction or (
                _input_value(values, protocol, "tls_negotiated") is False
                and _input_value(values, protocol, "native_encryption") is False
            )

    if contradiction:
        return False, True
    return established, False


def resolve_visibility(
    values: Mapping[str, Any],
    visibility: str,
    analyzer_available: bool,
) -> str:
    if visibility not in INTERNAL_VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    for key in BOOLEAN_FLAG_KEYS:
        if key in values and not isinstance(values[key], bool):
            return "malformed"
    if not isinstance(analyzer_available, bool):
        return "malformed"
    if analyzer_available is False or values.get("analyzer_available") is False:
        return "analyzer_unavailable"
    faults = fault_reason_codes(values, visibility)
    if faults:
        return _FAULT_REASON_STATES[faults[0]]
    if visibility == "encrypted" or values.get("encrypted") is True:
        return "encrypted"
    return visibility if visibility in VISIBILITY_STATES else "malformed"


def _present_field_value(fields: Mapping[str, Mapping[str, Any]], name: str) -> Any:
    state = fields.get(name)
    if state is not None and state.get("state") == "present":
        return state.get("value")
    return None


def _sql_auth_failure_evidence(
    protocol: str, fields: Mapping[str, Mapping[str, Any]]
) -> bool:
    sqlstate = _present_field_value(fields, f"{protocol}.sqlstate")
    if isinstance(sqlstate, str) and sqlstate.startswith("28"):
        return True
    if protocol == "mysql":
        errno = _present_field_value(fields, "mysql.errno")
        if isinstance(errno, int) and not isinstance(errno, bool) and errno == 1045:
            return True
    return False


def _sql_error_evidence(
    protocol: str, fields: Mapping[str, Mapping[str, Any]]
) -> bool:
    sqlstate = _present_field_value(fields, f"{protocol}.sqlstate")
    if isinstance(sqlstate, str) and sqlstate != "00000":
        return True
    if protocol == "mysql":
        errno = _present_field_value(fields, "mysql.errno")
        if isinstance(errno, int) and not isinstance(errno, bool) and errno != 0:
            return True
    return False


def _ensure_sql_auth_success_false(
    protocol: str, fields: dict[str, dict[str, Any]]
) -> None:
    """Derive auth_success=false only when the protocol has that field."""

    auth_name = f"{protocol}.auth_success"
    if auth_name not in DB_PROTOCOL_FIELDS[protocol]:
        return
    state = fields.get(auth_name)
    if state is None:
        fields[auth_name] = present_state(False)
        return
    if state.get("state") == "present":
        return
    if state.get("reason_code") in {
        "R_FIELD_STRUCTURALLY_ABSENT",
        "R_ANALYZER_RECORD_MISSING",
    }:
        fields[auth_name] = present_state(False)


def _resolve_sql_outcome(
    protocol: str,
    fields: dict[str, dict[str, Any]],
    values: Mapping[str, Any],
    health: list[str],
    *,
    aux_auth_observed: bool = False,
    aux_auth_success: Any = None,
    has_observation: bool = True,
) -> None:
    outcome_name = f"{protocol}.connection_outcome"
    auth_name = f"{protocol}.auth_success"
    auth_state = fields.get(auth_name)
    auth_present = auth_state is not None and auth_state.get("state") == "present"
    auth_value = auth_state.get("value") if auth_present else None
    auth_malformed = auth_state is not None and not auth_present
    aux_auth_present = aux_auth_observed and isinstance(aux_auth_success, bool)
    aux_auth_value = aux_auth_success if aux_auth_present else None
    aux_auth_malformed = aux_auth_observed and not aux_auth_present

    sql_auth_failure = _sql_auth_failure_evidence(protocol, fields)
    has_error = _sql_error_evidence(protocol, fields)
    auth_failed_flag = values.get("auth_failed") is True

    conflict = aux_auth_malformed
    if auth_present and auth_value is True and (sql_auth_failure or auth_failed_flag):
        fields[auth_name] = missing_state("not_observed", "R_MALFORMED_RECORD")
        health.append("R_MALFORMED_RECORD")
        auth_present = False
        auth_value = None
        auth_malformed = True
        conflict = True
    if aux_auth_present and aux_auth_value is True and (
        sql_auth_failure or auth_failed_flag
    ):
        conflict = True

    auth_failure_signal = (
        (auth_present and auth_value is False)
        or (aux_auth_present and aux_auth_value is False)
        or sql_auth_failure
        or auth_failed_flag
    )

    outcome_supplied = outcome_name in fields
    outcome_state = fields.get(outcome_name)
    outcome_present = outcome_state is not None and outcome_state.get("state") == "present"
    explicit = outcome_state.get("value") if outcome_present else None

    def mark_conflict() -> None:
        if "R_MALFORMED_RECORD" not in health:
            health.append("R_MALFORMED_RECORD")
        fields[outcome_name] = missing_state("not_observed", "R_MALFORMED_RECORD")

    # Explicitly supplied but invalid enum/type outcome already carries its
    # active reason code; keep it fail-closed without re-deriving.
    if outcome_supplied and not outcome_present:
        return

    if not outcome_supplied:
        if not has_observation:
            fields[outcome_name] = missing_state(
                "not_observed", "R_ANALYZER_RECORD_MISSING"
            )
            if "R_ANALYZER_RECORD_MISSING" not in health:
                health.append("R_ANALYZER_RECORD_MISSING")
            return
        if conflict or auth_malformed:
            mark_conflict()
            return
        if auth_failure_signal:
            fields[outcome_name] = present_state("auth_failed")
            _ensure_sql_auth_success_false(protocol, fields)
        elif has_error:
            fields[outcome_name] = present_state("error")
        else:
            fields[outcome_name] = present_state("ok")
        return

    if explicit == "ok":
        if conflict or auth_malformed or auth_failure_signal or has_error:
            mark_conflict()
    elif explicit == "auth_failed":
        if (
            conflict
            or auth_malformed
            or (auth_present and auth_value is True)
            or (aux_auth_present and aux_auth_value is True)
        ):
            mark_conflict()
        else:
            _ensure_sql_auth_success_false(protocol, fields)
    elif explicit == "error":
        if conflict or auth_malformed:
            mark_conflict()
        elif auth_failure_signal:
            fields[outcome_name] = present_state("auth_failed")
            _ensure_sql_auth_success_false(protocol, fields)
    elif explicit == "incomplete":
        if conflict or auth_malformed or auth_failure_signal:
            mark_conflict()


def map_sql_protocol(
    protocol: str,
    values: Mapping[str, Any] | None,
    *,
    visibility: str = "clear",
    analyzer_available: bool = True,
    protocol_missing: bool = False,
) -> DbMapResult:
    """Shared mapper for the PostgreSQL and MySQL SQL protocols."""

    if protocol not in {"postgresql", "mysql"}:
        raise ValueError(f"unsupported SQL protocol {protocol!r}")
    data, invalid_flags = prepare_flag_inputs(values)
    if visibility not in INTERNAL_VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    if not isinstance(analyzer_available, bool) or not isinstance(protocol_missing, bool):
        invalid_flags = True
    if invalid_flags:
        return malformed_result(protocol)
    resolved = resolve_visibility(data, visibility, analyzer_available)
    if protocol_missing:
        return _result(
            protocol,
            fields=all_missing(
                protocol, state="not_observed", reason_code="R_ANALYZER_RECORD_MISSING"
            ),
            health_reasons=["R_ANALYZER_RECORD_MISSING"],
            visibility="analyzer_unavailable",
        )
    if resolved == "analyzer_unavailable":
        return blind_result(protocol)

    fault_reasons = list(fault_reason_codes(data, visibility))
    encryption_established, encryption_contradiction = _encryption_status(
        protocol, data, visibility
    )
    if encryption_contradiction:
        if not fault_reasons:
            return malformed_result(protocol)
        fault_reasons.append("R_MALFORMED_RECORD")
        fault_reasons = sorted(
            set(fault_reasons), key=lambda code: _HEALTH_REASON_RANK[code]
        )
    canonical, raw, refused, dropped = extract_values(protocol, data)
    health: list[str] = []

    if encryption_established:
        allow = PRE_ENCRYPTION_FIELDS[protocol]
        retained: dict[str, dict[str, Any]] = {}
        for name in allow.intersection(DB_PROTOCOL_FIELDS[protocol]):
            if name not in canonical:
                continue
            state = validate_value(
                name,
                canonical[name],
                reason_if_invalid="R_MALFORMED_RECORD",
                health_reasons=health,
            )
            retained[name] = state
            if state.get("reason_code") == "R_MALFORMED_RECORD":
                fault_reasons.append("R_MALFORMED_RECORD")
        fault_reasons = sorted(
            set(fault_reasons), key=lambda code: _HEALTH_REASON_RANK[code]
        )
        field_fault_reason = fault_reasons[0] if fault_reasons else None

        fields: dict[str, dict[str, Any]] = {}
        for name in DB_PROTOCOL_FIELDS[protocol]:
            if name in retained:
                state = retained[name]
                if (
                    field_fault_reason is not None
                    and name in _FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS
                    and (
                        state.get("state") != "present"
                        or state.get("value") is False
                        or state.get("value") == "none"
                    )
                ):
                    fields[name] = missing_state(
                        "not_observed", field_fault_reason
                    )
                else:
                    fields[name] = state
            elif name in allow:
                # A flat encrypted observation does not tell us whether the
                # whitelist descriptor was fully parsed.  Never claim a field
                # is structurally absent when only "not observed" is known.
                fields[name] = missing_state(
                    "not_observed",
                    field_fault_reason or "R_ENCRYPTED_CONTENT",
                )
            else:
                fields[name] = missing_state("not_observed", "R_ENCRYPTED_CONTENT")
        fields[f"{protocol}.connection_outcome"] = present_state(
            "incomplete" if field_fault_reason is not None else "encrypted"
        )
        health.extend(fault_reasons)
        health.append("R_ENCRYPTED_CONTENT")
        return _result(
            protocol,
            fields=fields,
            refused=refused,
            dropped_sensitive=dropped,
            health_reasons=health,
            visibility=(
                _FAULT_REASON_STATES[field_fault_reason]
                if field_fault_reason is not None
                else "encrypted"
            ),
        )

    has_fault = bool(fault_reasons)
    field_fault_reason = fault_reasons[0] if fault_reasons else None

    fields = {}
    for name in DB_PROTOCOL_FIELDS[protocol]:
        if name in canonical:
            fields[name] = validate_value(
                name,
                canonical[name],
                reason_if_invalid="R_MALFORMED_RECORD",
                health_reasons=health,
            )

    # SQL original-text boundary: only normalized template and digest survive.
    # Truncated observations never derive a template/digest from a partial SQL
    # fragment; unclosed/commented SQL fails closed before any output.
    sql_template_name = f"{protocol}.sql_template"
    sql_sha_name = f"{protocol}.sql_sha256"
    sql_template_value: str | None = None
    sql_failure_reason: str | None = None
    if not has_fault:
        if "sql" in raw:
            raw_sql = raw["sql"]
            if isinstance(raw_sql, str):
                sql_template_value, sql_failure_reason = _normalize_sql_template(raw_sql)
            else:
                sql_failure_reason = "R_MALFORMED_RECORD"
        elif sql_template_name in canonical:
            template_state = fields.get(sql_template_name)
            if template_state is not None and template_state.get("state") == "present":
                sql_template_value, sql_failure_reason = _normalize_sql_template(
                    str(template_state["value"])
                )
            elif template_state is not None:
                sql_failure_reason = (
                    template_state.get("reason_code") or "R_MALFORMED_RECORD"
                )
        elif sql_sha_name in canonical:
            sha_state = fields.get(sql_sha_name)
            if sha_state is not None and sha_state.get("state") != "present":
                sql_failure_reason = (
                    sha_state.get("reason_code") or "R_MALFORMED_RECORD"
                )
            else:
                sql_failure_reason = "R_ANALYZER_RECORD_MISSING"
        if sql_failure_reason is not None:
            health.append(sql_failure_reason)
            fields[sql_template_name] = missing_state(
                "not_observed", sql_failure_reason
            )
            fields[sql_sha_name] = missing_state("not_observed", sql_failure_reason)
        elif sql_template_value is not None:
            fields[sql_template_name] = present_state(sql_template_value)
            fields[sql_sha_name] = present_state(_sha256_text(sql_template_value))

    # Raw DB error text is never emitted; PostgreSQL hashes it into the
    # contract field error_message_sha256.
    error_sha_name = f"{protocol}.error_message_sha256"
    if error_sha_name in DB_FIELD_SPECS and "error_message" in raw:
        raw_error = raw["error_message"]
        if isinstance(raw_error, str):
            try:
                error_bytes = raw_error.encode("utf-8")
            except UnicodeEncodeError:
                error_bytes = None
        elif isinstance(raw_error, bytes):
            error_bytes = raw_error
        else:
            error_bytes = None
        if error_bytes is None:
            health.append("R_MALFORMED_RECORD")
            fields[error_sha_name] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
        else:
            fields[error_sha_name] = present_state(
                hashlib.sha256(error_bytes).hexdigest()
            )

    # connection_outcome derivation/contradiction validation.
    outcome_name = f"{protocol}.connection_outcome"
    _resolve_sql_outcome(
        protocol,
        fields,
        data,
        health,
        has_observation=bool(canonical) or bool(raw),
    )

    if has_fault:
        assert field_fault_reason is not None
        # A wire fault makes the outcome incomplete and overwrites every
        # unresolved payload cell with the highest-precedence fault reason.
        # Drop derivation-only health reasons that no longer belong to an
        # emitted cell; retained present fields remain intact.
        health[:] = list(fault_reasons)
        withheld = {sql_template_name, sql_sha_name}
        if error_sha_name in DB_FIELD_SPECS:
            withheld.add(error_sha_name)
        for name in withheld:
            fields[name] = missing_state("not_observed", field_fault_reason)
        for name in DB_PROTOCOL_FIELDS[protocol]:
            if name == outcome_name:
                continue
            state = fields.get(name)
            if (
                name in _FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS
                and state is not None
                and state.get("state") == "present"
                and (
                    state.get("value") is False
                    or state.get("value") == "none"
                )
            ):
                fields[name] = missing_state(
                    "not_observed", field_fault_reason
                )
            elif state is None or state["state"] != "present":
                fields[name] = missing_state(
                    "not_observed", field_fault_reason
                )
        phase_name = f"{protocol}.error_phase"
        if (
            protocol_decode_failure_active(data, visibility)
            and phase_name in DB_PROTOCOL_FIELDS[protocol]
        ):
            phase_state = fields.get(phase_name)
            if phase_state is None or phase_state.get("state") != "present":
                fields[phase_name] = present_state("protocol")
            elif phase_state.get("value") != "protocol":
                fields[phase_name] = missing_state(
                    "not_observed", "R_FIELD_DECODE_UNSUPPORTED"
                )
                health.append("R_FIELD_DECODE_UNSUPPORTED")
        fields[outcome_name] = present_state("incomplete")

    # Fill structural absence / not-applicable states for complete clear
    # observations; never coerce to empty strings, zeros, or a clean outcome.
    for name in DB_PROTOCOL_FIELDS[protocol]:
        if name in fields:
            continue
        if name.endswith(".raw_sql_ref"):
            fields[name] = missing_state("not_applicable", "R_FIELD_NOT_APPLICABLE")
        else:
            fields[name] = missing_state("absent", "R_FIELD_STRUCTURALLY_ABSENT")

    return _result(
        protocol,
        fields=fields,
        refused=refused,
        dropped_sensitive=dropped,
        health_reasons=health,
        visibility=resolved,
    )


def map_values(
    protocol: str,
    values: Mapping[str, Any] | None,
    *,
    visibility: str = "clear",
    analyzer_available: bool = True,
    protocol_missing: bool = False,
) -> DbMapResult:
    """Map flat protocol values; blind for MSSQL/Oracle in this batch."""

    if protocol not in DB_PROTOCOL_SPECS:
        raise ValueError(f"unsupported database protocol {protocol!r}")
    if protocol in BLIND_PROTOCOLS:
        data, invalid_flags = prepare_flag_inputs(values)
        if visibility not in INTERNAL_VISIBILITY_STATES:
            raise ValueError(f"unsupported DB visibility {visibility!r}")
        if not isinstance(analyzer_available, bool) or not isinstance(protocol_missing, bool):
            invalid_flags = True
        if invalid_flags:
            return malformed_result(protocol)
        return blind_result(protocol)
    if protocol == "postgresql":
        from .postgres import map_values as map_postgresql
        return map_postgresql(
            values,
            visibility=visibility,
            analyzer_available=analyzer_available,
            protocol_missing=protocol_missing,
        )
    if protocol == "mysql":
        from .mysql import map_values as map_mysql
        return map_mysql(
            values,
            visibility=visibility,
            analyzer_available=analyzer_available,
            protocol_missing=protocol_missing,
        )
    from .redis import map_values as map_redis
    return map_redis(
        values,
        visibility=visibility,
        analyzer_available=analyzer_available,
        protocol_missing=protocol_missing,
    )


def map_observation(observation: Mapping[str, Any]) -> DbMapResult:
    """Map a structured probe-layer observation object with strict flags."""

    if not isinstance(observation, Mapping):
        raise ValueError("DB observation must be an object")
    protocol = observation.get("protocol")
    if not isinstance(protocol, str) or protocol not in DB_PROTOCOL_SPECS:
        raise ValueError(f"unsupported database protocol {protocol!r}")
    visibility = observation.get("visibility", "clear")
    if not isinstance(visibility, str) or visibility not in INTERNAL_VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    fields = observation.get("fields", {})
    if fields is None:
        fields = {}
    if not isinstance(fields, Mapping):
        raise ValueError("DB observation fields must be an object")
    values = dict(fields)
    invalid_flags = False

    flag_maps: list[Mapping[str, Any]] = []
    if "flags" in observation:
        nested = observation["flags"]
        if not isinstance(nested, Mapping):
            invalid_flags = True
        else:
            flag_maps.append(nested)
    flag_maps.append(
        {key: observation[key] for key in BOOLEAN_FLAG_KEYS if key in observation}
    )
    merged_flags: dict[str, Any] = {}
    for flag_map in flag_maps:
        for key, flag_value in flag_map.items():
            if key not in BOOLEAN_FLAG_KEYS:
                continue
            if not isinstance(flag_value, bool):
                invalid_flags = True
                continue
            if key in merged_flags and merged_flags[key] != flag_value:
                invalid_flags = True
            merged_flags[key] = flag_value
    for key, flag_value in merged_flags.items():
        if key in values:
            if not isinstance(values[key], bool) or values[key] != flag_value:
                invalid_flags = True
        else:
            values[key] = flag_value

    analyzer_available = values.get("analyzer_available", True)
    protocol_missing = values.get("protocol_missing", False)
    if not isinstance(analyzer_available, bool) or not isinstance(protocol_missing, bool):
        invalid_flags = True
    prepared, nested_invalid = prepare_flag_inputs(values)
    if nested_invalid:
        invalid_flags = True
    if invalid_flags:
        return malformed_result(protocol)
    return map_values(
        protocol,
        prepared,
        visibility=visibility,
        analyzer_available=analyzer_available,
        protocol_missing=protocol_missing,
    )


def protocol_for_field(name: str) -> str | None:
    prefix, _, _ = name.partition(".")
    return prefix if prefix in DB_PROTOCOL_SPECS else None


def db_enum_family(name: str) -> tuple[str, ...] | None:
    return DB_ENUM_FAMILIES.get(name)
