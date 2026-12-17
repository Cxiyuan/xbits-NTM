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
        "protocol_decode_failure",
        "analyzer_unavailable",
    }
)

# This batch implements probe-layer parsers only for PostgreSQL, Redis, MySQL.
# MSSQL/TDS and Oracle/TNS have no delivered parser and stay blind.
IMPLEMENTED_PROTOCOLS = frozenset({"postgresql", "redis", "mysql"})
BLIND_PROTOCOLS = frozenset({"mssql", "oracle"})

PRE_ENCRYPTION_FIELDS: Mapping[str, frozenset[str]] = {
    "postgresql": frozenset(
        {"postgresql.ssl_requested", "postgresql.ssl_negotiated"}
    ),
    "redis": frozenset({"redis.tls_detected"}),
    "mysql": frozenset(
        {
            "mysql.server_version",
            "mysql.ssl_requested",
            "mysql.capability_flags",
            "mysql.ssl_negotiated",
        }
    ),
    "mssql": frozenset(
        {
            "mssql.tds_version",
            "mssql.prelogin_encryption",
            "mssql.tls_negotiated",
            "mssql.session_encryption",
        }
    ),
    "oracle": frozenset(
        {
            "oracle.native_encryption",
            "oracle.tls_negotiated",
            "oracle.service_name",
            "oracle.sid",
            "oracle.username",
            "oracle.client_program",
            "oracle.client_machine",
            "oracle.terminal",
        }
    ),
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


# A fixed, non-identifying prefix (letters and safe separators only, max 8
# chars) may survive before a terminal mask.  Digits, mixed suffixes and short
# two-char masks are rejected so a partially recoverable raw key cannot pass
# as a redaction.
_REDACTED_KEY_RE = re.compile(
    r"(?:(?:[A-Za-z][A-Za-z_.:/@-]{0,7})?)(?:\*{3,}|\u2026{1,3})"
)


def is_redacted_key(value: Any) -> bool:
    """Accept only explicit placeholder or fixed-prefix-plus-terminal-mask forms."""

    if not isinstance(value, str):
        return False
    candidate = value.strip()
    if not candidate or len(candidate) > 128:
        return False
    if candidate.lower() in {"redacted", "[redacted]", "<redacted>"}:
        return True
    if candidate in {"***", "\u2026"}:
        return True
    return _REDACTED_KEY_RE.fullmatch(candidate) is not None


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
    if name == "redis.error_code":
        canonical_code = normalize_redis_error_code(value)
        if canonical_code is None:
            health_reasons.append("R_FIELD_ENUM_UNKNOWN")
            return missing_state("not_observed", "R_FIELD_ENUM_UNKNOWN")
        return present_state(canonical_code)
    if name == "redis.key_redacted":
        if not is_redacted_key(value):
            health_reasons.append("R_MALFORMED_RECORD")
            return missing_state("not_observed", "R_MALFORMED_RECORD")
        return present_state(_truncate_field(name, value.strip()))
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
        enum_values = spec.get("enum")
        if not isinstance(enum_values, (list, tuple)) or not enum_values:
            health_reasons.append("R_FIELD_DECODE_UNSUPPORTED")
            return missing_state("not_observed", "R_FIELD_DECODE_UNSUPPORTED")
        if name == "redis.resp_version" and isinstance(value, int) and not isinstance(value, bool):
            if str(value) in enum_values:
                return present_state(str(value))
            health_reasons.append("R_FIELD_ENUM_UNKNOWN")
            return missing_state("not_observed", "R_FIELD_ENUM_UNKNOWN")
        if not isinstance(value, str) or value not in enum_values:
            health_reasons.append("R_FIELD_ENUM_UNKNOWN")
            return missing_state("not_observed", "R_FIELD_ENUM_UNKNOWN")
        return present_state(value)
    if name == "mysql.capability_flags":
        if isinstance(value, int) and not isinstance(value, bool):
            if 0 <= value <= 0xFFFFFFFFFFFFFFFF:
                return present_state(f"0x{value:x}")
        elif isinstance(value, str):
            hex_match = re.fullmatch(r"0[xX]([0-9a-fA-F]{1,16})", value)
            if hex_match is not None:
                return present_state(f"0x{int(hex_match.group(1), 16):x}")
        health_reasons.append(reason_if_invalid)
        return missing_state("not_observed", reason_if_invalid)
    if not isinstance(value, str) or value == "":
        health_reasons.append(reason_if_invalid)
        return missing_state("not_observed", reason_if_invalid)
    if name.endswith(".sqlstate"):
        if SQLSTATE_RE.fullmatch(value) is None:
            health_reasons.append(reason_if_invalid)
            return missing_state("not_observed", reason_if_invalid)
        return present_state(value)
    if name.endswith(".raw_sql_ref"):
        if RAW_SQL_REF_RE.fullmatch(value) is None:
            health_reasons.append(reason_if_invalid)
            return missing_state("not_observed", reason_if_invalid)
        return present_state(value)
    if name.endswith(".sql_template"):
        # The mapper normalizes this value through sql-template-v1.  Keep the
        # raw candidate intact so an overlong normalized result fails as
        # R_FIELD_DECODE_UNSUPPORTED instead of being silently truncated.
        return present_state(value)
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
    reason: state for state, reason in _FAULT_STATE_REASONS.items()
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
    if visibility not in VISIBILITY_STATES:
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
    return visibility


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
    if visibility not in VISIBILITY_STATES:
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
    if resolved == "malformed" and not encryption_established:
        return malformed_result(protocol)

    # mysql has no catalog auth_success field, but an explicit probe-layer
    # auth_success signal must still drive/validate connection_outcome instead
    # of being silently dropped and yielding a clean "ok".
    aux_auth_observed = False
    aux_auth_success: Any = None
    if protocol == "mysql":
        aux_values: list[Any] = []
        for key in ("auth_success", "mysql.auth_success"):
            if key in data:
                aux_values.append(data.pop(key))
        if aux_values:
            aux_auth_observed = True
            first = aux_values[0]
            if isinstance(first, bool) and all(
                isinstance(item, bool) and item == first for item in aux_values[1:]
            ):
                aux_auth_success = first
            else:
                # Invalid or contradictory explicit auth signal fails closed via
                # the outcome conflict path below.
                aux_auth_success = None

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
                if field_fault_reason is not None:
                    fields[name] = missing_state(
                        "not_observed", field_fault_reason
                    )
                else:
                    fields[name] = missing_state(
                        "absent", "R_FIELD_STRUCTURALLY_ABSENT"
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
            error_bytes = raw_error.encode("utf-8")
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
        aux_auth_observed=aux_auth_observed,
        aux_auth_success=aux_auth_success,
        has_observation=bool(canonical) or bool(raw) or aux_auth_observed,
    )

    if has_fault:
        assert field_fault_reason is not None
        health.extend(fault_reasons)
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
        if visibility not in VISIBILITY_STATES:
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
    if not isinstance(visibility, str) or visibility not in VISIBILITY_STATES:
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
