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

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

CATALOG_PATH = Path(__file__).with_name("field_catalog_v0.7.json")
CATALOG = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
CATALOG_SCHEMA = str(CATALOG["schema"])
TOTAL_FIELDS = int(CATALOG["totals"]["fields"])
TOTAL_MUST_FIELDS = int(CATALOG["totals"]["must_fields"])

DB_PROTOCOL_NAMES: tuple[str, ...] = tuple(CATALOG["protocols"].keys())
DB_PROTOCOL_SPECS: Mapping[str, Mapping[str, Any]] = CATALOG["protocols"]
DB_PROTOCOL_FIELDS: Mapping[str, tuple[str, ...]] = {
    protocol: tuple(spec["contract_event_fields"])
    for protocol, spec in DB_PROTOCOL_SPECS.items()
}
DB_MUST_FIELDS: Mapping[str, tuple[str, ...]] = {
    protocol: tuple(spec["must_fields"]) for protocol, spec in DB_PROTOCOL_SPECS.items()
}
DB_FIELD_SPECS: dict[str, Mapping[str, Any]] = {
    field["canonical_name"]: field
    for spec in DB_PROTOCOL_SPECS.values()
    for field in spec["fields"]
}
ALL_DB_FIELDS: tuple[str, ...] = tuple(DB_FIELD_SPECS.keys())
DB_ENUM_FAMILIES: Mapping[str, tuple[str, ...]] = {
    name: tuple(field["enum"])
    for name, field in DB_FIELD_SPECS.items()
    if isinstance(field.get("enum"), list)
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

# This batch implements probe-layer parsers only for PostgreSQL, Redis, MySQL.
# MSSQL/TDS and Oracle/TNS have no delivered parser and stay blind.
IMPLEMENTED_PROTOCOLS = frozenset({"postgresql", "redis", "mysql"})
BLIND_PROTOCOLS = frozenset({"mssql", "oracle"})

PRE_ENCRYPTION_FIELDS: Mapping[str, frozenset[str]] = {
    "postgresql": frozenset({"postgresql.ssl_requested"}),
    "redis": frozenset(),
    "mysql": frozenset({"mysql.ssl_requested", "mysql.capability_flags"}),
    "mssql": frozenset(),
    "oracle": frozenset(),
}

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
        "auth_failed",
        "auth_observed",
        "protocol_missing",
    }
)
HEALTH_REASON_CODES = frozenset(
    {
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_ENCRYPTED_CONTENT",
        "R_REASSEMBLY_INCOMPLETE",
        "R_CAPTURE_LOSS",
        "R_MALFORMED_RECORD",
        "R_FIELD_ENUM_UNKNOWN",
    }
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
    if len(DB_PROTOCOL_SPECS) != int(CATALOG["totals"]["protocols"]):
        raise ValueError("DB protocol catalog protocol count drift")
    if len(DB_FIELD_SPECS) != TOTAL_FIELDS:
        raise ValueError("DB protocol catalog field count drift")
    field_count = sum(len(spec["fields"]) for spec in DB_PROTOCOL_SPECS.values())
    must_count = sum(len(spec["must_fields"]) for spec in DB_PROTOCOL_SPECS.values())
    if field_count != TOTAL_FIELDS or must_count != TOTAL_MUST_FIELDS:
        raise ValueError("DB protocol catalog totals drift")
    for protocol, spec in DB_PROTOCOL_SPECS.items():
        canonical = [field["canonical_name"] for field in spec["fields"]]
        if canonical != list(spec["contract_event_fields"]):
            raise ValueError(f"{protocol} canonical names drift from contract_event_fields")
        if len(canonical) != int(spec["field_count"]):
            raise ValueError(f"{protocol} field count drift")
        if len(spec["must_fields"]) != int(spec["must_count"]):
            raise ValueError(f"{protocol} must count drift")
        if not set(spec["must_fields"]) <= set(canonical):
            raise ValueError(f"{protocol} must field not in contract events")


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


def normalize_sql_template(sql: str) -> str:
    """Parameterize SQL literals and collapse whitespace deterministically.

    Single/double-quoted values, PostgreSQL dollar-quoted strings, numeric
    literals and comments are replaced/removed so PII and literal values never
    reach ``sql_template`` or its digest.
    """

    if not isinstance(sql, str):
        raise ValueError("SQL text must be a string")
    text = sql
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"--[^\r\n]*", " ", text)
    text = re.sub(
        r"\$[A-Za-z_][A-Za-z0-9_]*\$.*?\$[A-Za-z_][A-Za-z0-9_]*\$",
        "?",
        text,
        flags=re.DOTALL,
    )
    text = re.sub(r"\$\$.*?\$\$", "?", text, flags=re.DOTALL)
    text = re.sub(r"(?i)(?<![A-Za-z0-9_])(?:e|n|b|x)?'(?:''|\\.|[^'])*'", "?", text)
    text = re.sub(r'"(?:""|\\.|[^"])*"', "?", text)
    text = re.sub(
        r"(?<![A-Za-z0-9_$])(?:0x[0-9A-Fa-f]+|(?:\d+\.\d*|\.\d+|\d+))(?:[eE][+-]?\d+)?(?![A-Za-z0-9_$])",
        "?",
        text,
    )
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r";\s*$", "", text)
    return text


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
            refused.append(str(key))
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


def _truncate_field(name: str, value: str) -> str:
    limit = DB_FIELD_SPECS[name].get("max_chars")
    if isinstance(limit, int) and len(value) > limit:
        return value[:limit]
    return value


def validate_value(
    name: str,
    value: Any,
    *,
    reason_if_invalid: str,
    health_reasons: list[str],
) -> dict[str, Any]:
    spec = DB_FIELD_SPECS[name]
    kind = spec["python_kind"]
    if kind == "boolean":
        if not isinstance(value, bool):
            health_reasons.append(reason_if_invalid)
            return missing_state("not_observed", reason_if_invalid)
        return present_state(value)
    if kind == "integer":
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < int(spec["min"])
            or value > int(spec["max"])
        ):
            health_reasons.append(reason_if_invalid)
            return missing_state("not_observed", reason_if_invalid)
        return present_state(value)
    if kind == "enum":
        enum_values = spec["enum"]
        if name == "redis.resp_version" and isinstance(value, int) and not isinstance(value, bool):
            if str(value) in enum_values:
                return present_state(value)
            health_reasons.append("R_FIELD_ENUM_UNKNOWN")
            return missing_state("not_observed", "R_FIELD_ENUM_UNKNOWN")
        if not isinstance(value, str) or value not in enum_values:
            health_reasons.append("R_FIELD_ENUM_UNKNOWN")
            return missing_state("not_observed", "R_FIELD_ENUM_UNKNOWN")
        return present_state(value)
    if name == "mysql.capability_flags" and isinstance(value, int) and not isinstance(value, bool):
        if value >= 0:
            return present_state(f"0x{value:x}")
        health_reasons.append(reason_if_invalid)
        return missing_state("not_observed", reason_if_invalid)
    if not isinstance(value, str) or value == "":
        health_reasons.append(reason_if_invalid)
        return missing_state("not_observed", reason_if_invalid)
    value = _truncate_field(name, value)
    if name.endswith("_sha256") and re.fullmatch(r"[0-9a-f]{64}", value) is None:
        health_reasons.append(reason_if_invalid)
        return missing_state("not_observed", reason_if_invalid)
    if len(value) > 4096:
        value = value[:4096]
    return present_state(value)


def _result(
    protocol: str,
    *,
    fields: Mapping[str, Mapping[str, Any]],
    refused: list[str] | tuple[str, ...] = (),
    dropped_sensitive: list[str] | tuple[str, ...] = (),
    health_reasons: list[str] | tuple[str, ...] = (),
    visibility: str,
) -> DbMapResult:
    health = tuple(
        dict.fromkeys(code for code in health_reasons if code in HEALTH_REASON_CODES)
    )
    return DbMapResult(
        protocol=protocol,
        analyzer_component=ANALYZER_COMPONENTS[protocol],
        analyzer_version=ANALYZER_VERSIONS[protocol],
        fields=fields,
        refused_fields=tuple(dict.fromkeys(refused)),
        dropped_sensitive_keys=tuple(dict.fromkeys(dropped_sensitive)),
        health_reason_codes=health,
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


def resolve_visibility(
    values: Mapping[str, Any],
    visibility: str,
    analyzer_available: bool,
) -> str:
    if visibility not in VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    if analyzer_available is False or values.get("analyzer_available") is False:
        return "analyzer_unavailable"
    if values.get("malformed") is True:
        return "malformed"
    if visibility == "clear" and values.get("encrypted") is True:
        return "encrypted"
    if visibility == "clear" and values.get("truncated") is True:
        return "truncated"
    if visibility == "clear" and values.get("capture_loss") is True:
        return "capture_loss"
    return visibility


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
    values = dict(values or {})
    resolved = resolve_visibility(values, visibility, analyzer_available)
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
    if resolved == "malformed":
        return _result(
            protocol,
            fields=all_missing(protocol, state="not_observed", reason_code="R_MALFORMED_RECORD"),
            health_reasons=["R_MALFORMED_RECORD"],
            visibility=resolved,
        )

    canonical, raw, refused, dropped = extract_values(protocol, values)
    health: list[str] = []

    if resolved == "encrypted":
        allow = PRE_ENCRYPTION_FIELDS[protocol]
        fields: dict[str, dict[str, Any]] = {}
        for name in DB_PROTOCOL_FIELDS[protocol]:
            if name in allow and name in canonical:
                fields[name] = validate_value(
                    name,
                    canonical[name],
                    reason_if_invalid="R_MALFORMED_RECORD",
                    health_reasons=health,
                )
            else:
                fields[name] = missing_state("not_observed", "R_ENCRYPTED_CONTENT")
        health.append("R_ENCRYPTED_CONTENT")
        return _result(
            protocol,
            fields=fields,
            refused=refused,
            dropped_sensitive=dropped,
            health_reasons=health,
            visibility=resolved,
        )

    truncated = resolved in {"truncated", "capture_loss"}
    trunc_reason = "R_REASSEMBLY_INCOMPLETE" if resolved == "truncated" else "R_CAPTURE_LOSS"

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
    sql_template_name = f"{protocol}.sql_template"
    sql_sha_name = f"{protocol}.sql_sha256"
    sql_template_value: str | None = None
    if "sql" in raw and isinstance(raw["sql"], str) and raw["sql"].strip():
        sql_template_value = normalize_sql_template(raw["sql"])
    elif sql_template_name in fields and fields[sql_template_name]["state"] == "present":
        sql_template_value = normalize_sql_template(str(fields[sql_template_name]["value"]))
    if sql_template_value:
        fields[sql_template_name] = present_state(sql_template_value)
        fields[sql_sha_name] = present_state(_sha256_text(sql_template_value))
    elif sql_sha_name in canonical and sql_sha_name not in fields:
        fields[sql_sha_name] = validate_value(
            sql_sha_name,
            canonical[sql_sha_name],
            reason_if_invalid="R_MALFORMED_RECORD",
            health_reasons=health,
        )

    if protocol == "mysql" and "mysql.capability_flags" in fields:
        state = fields["mysql.capability_flags"]
        if state["state"] == "present" and isinstance(state["value"], int) and not isinstance(state["value"], bool):
            fields["mysql.capability_flags"] = present_state(f"0x{state['value']:x}")

    # Raw DB error text is never emitted; PostgreSQL hashes it into the
    # contract field error_message_sha256.
    error_sha_name = f"{protocol}.error_message_sha256"
    if error_sha_name in DB_FIELD_SPECS and "error_message" in raw:
        raw_error = raw["error_message"]
        if isinstance(raw_error, str) and raw_error != "":
            fields[error_sha_name] = present_state(_sha256_text(raw_error))

    # connection_outcome derivation/validation.
    outcome_name = f"{protocol}.connection_outcome"
    if outcome_name not in fields:
        auth_state = fields.get(f"{protocol}.auth_success")
        auth_success = (
            auth_state["value"]
            if auth_state is not None and auth_state["state"] == "present"
            else None
        )
        has_error = False
        for name in DB_PROTOCOL_FIELDS[protocol]:
            state = fields.get(name)
            if state is None or state["state"] != "present":
                continue
            if name.endswith(("sqlstate", ".errno")):
                if name.endswith("sqlstate") and state["value"] == "00000":
                    continue
                has_error = True
        if auth_success is False or values.get("auth_failed") is True:
            outcome = "auth_failed"
        elif has_error:
            outcome = "error"
        else:
            outcome = "ok"
        fields[outcome_name] = present_state(outcome)

    if truncated:
        health.append(trunc_reason)
        fields[outcome_name] = present_state("incomplete")
        for name in DB_PROTOCOL_FIELDS[protocol]:
            if name == outcome_name:
                continue
            state = fields.get(name)
            if state is None or state["state"] != "present":
                fields[name] = missing_state("not_observed", trunc_reason)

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
    """Map a structured probe-layer observation object."""

    if not isinstance(observation, Mapping):
        raise ValueError("DB observation must be an object")
    protocol = observation.get("protocol")
    if not isinstance(protocol, str) or protocol not in DB_PROTOCOL_SPECS:
        raise ValueError(f"unsupported database protocol {protocol!r}")
    visibility = observation.get("visibility", "clear")
    if not isinstance(visibility, str) or visibility not in VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    values = observation.get("fields", {})
    if values is None:
        values = {}
    if not isinstance(values, Mapping):
        raise ValueError("DB observation fields must be an object")
    return map_values(
        protocol,
        values,
        visibility=visibility,
        analyzer_available=bool(observation.get("analyzer_available", True)),
        protocol_missing=bool(observation.get("protocol_missing", False)),
    )


def protocol_for_field(name: str) -> str | None:
    prefix, _, _ = name.partition(".")
    return prefix if prefix in DB_PROTOCOL_SPECS else None


def db_enum_family(name: str) -> tuple[str, ...] | None:
    return DB_ENUM_FAMILIES.get(name)
