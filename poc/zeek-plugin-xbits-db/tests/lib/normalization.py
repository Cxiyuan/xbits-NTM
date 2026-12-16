"""Independent ASCII-strict reference normalizers for xbits-db test fixtures.

Lives in tests/ only; never imported by production/runtime code.  Implements
the frozen v0.3.1/v0.3.4 specs for fixture expectations and independent golden
vector verification:

- sql-template-v1: ASCII-only IDENT=[A-Za-z0-9_$], DIGIT=[0-9],
  WS=[ \\t\\n\\r\\f\\v]; no Unicode isalnum/isdigit/\\d/\\s/strip behavior;
  4096 Unicode scalar cap; fail-closed malformed/unsupported.
- proc-name-v1: UTF-16LE decode/odd-length/unpaired-surrogate fail-closed,
  no normalization/case-folding, truncate to 256 code points, SHA-256 of the
  emitted Unicode string's UTF-8 bytes.
- redis-key-v1 / redis-script-v1 / error-message-v1: raw wire bytes SHA-256.
- session-key (dbk-v1): canonical JSON array formula and dbk1: hash.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

SQL_TEMPLATE_MAX_SCALARS = 4096
PROC_NAME_MAX_CODEPOINTS = 256
R_FIELD_DECODE_UNSUPPORTED = "R_FIELD_DECODE_UNSUPPORTED"
R_MALFORMED_RECORD = "R_MALFORMED_RECORD"

ASCII_IDENT_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$"
)
ASCII_DIGITS = frozenset("0123456789")
ASCII_WS = frozenset(" \t\n\r\f\v")
INTRODUCERS = frozenset("EeNnBbXx")

_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_NUMERIC = re.compile(
    r"(?:0x[0-9A-Fa-f]+|(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?)"
)


class NormalizationError(ValueError):
    """Fail-closed normalization error carrying the contract reason code."""

    def __init__(self, reason_code: str, detail: str) -> None:
        super().__init__(f"{reason_code}: {detail}")
        self.reason_code = reason_code
        self.detail = detail


@dataclass(frozen=True)
class NormalizedField:
    state: str
    value: Any
    reason_code: str | None = None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def _is_ident_char(ch: str) -> bool:
    return ch in ASCII_IDENT_CHARS


def _is_ascii_digit(ch: str) -> bool:
    return ch in ASCII_DIGITS


def _scan_quoted(sql: str, start: int, quote: str) -> int:
    i = start + 1
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "\\":
            if i + 1 >= n:
                raise NormalizationError(R_MALFORMED_RECORD, "unterminated escape")
            i += 2
            continue
        if ch == quote:
            if i + 1 < n and sql[i + 1] == quote:
                i += 2
                continue
            return i + 1
        i += 1
    raise NormalizationError(R_MALFORMED_RECORD, "unterminated quoted token")


def _collapse_and_trim_ascii(text: str) -> str:
    out: list[str] = []
    in_ws = False
    for ch in text:
        if ch in ASCII_WS:
            if not in_ws:
                out.append(" ")
                in_ws = True
        else:
            out.append(ch)
            in_ws = False
    collapsed = "".join(out)
    start = 0
    end = len(collapsed)
    while start < end and collapsed[start] == " ":
        start += 1
    while end > start and collapsed[end - 1] == " ":
        end -= 1
    return collapsed[start:end]


def sql_template_v1(sql: str) -> NormalizedField:
    """Return sql-template-v1 normalized template (success only)."""

    if not isinstance(sql, str):
        raise NormalizationError(R_MALFORMED_RECORD, "input is not a Unicode string")
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        # 1. introducer E/e/N/n/B/b/X/x immediately before a single quote, at
        # string start or after a non-ASCII-IDENT character.
        if (
            ch in INTRODUCERS
            and nxt == "'"
            and (i == 0 or not _is_ident_char(sql[i - 1]))
        ):
            out.append("?")
            i = _scan_quoted(sql, i + 1, "'")
            continue
        # 2. quoted tokens (' " `)
        if ch in ("'", '"', "`"):
            out.append("?")
            i = _scan_quoted(sql, i, ch)
            continue
        # 3. PostgreSQL dollar-quoted token
        if ch == "$":
            match = _DOLLAR_TAG.match(sql, i)
            if match:
                tag = match.group(0)
                end = sql.find(tag, match.end())
                if end == -1:
                    raise NormalizationError(R_MALFORMED_RECORD, "unterminated dollar quote")
                out.append("?")
                i = end + len(tag)
                continue
            out.append(ch)
            i += 1
            continue
        # 4. -- line comment (does not consume newline)
        if ch == "-" and nxt == "-":
            newline = sql.find("\n", i + 2)
            out.append(" ")
            i = n if newline == -1 else newline
            continue
        # 5. # outside quotes fail closed
        if ch == "#":
            raise NormalizationError(R_MALFORMED_RECORD, "hash comment")
        # 6. single-level /* ... */ comment
        if ch == "/" and nxt == "*":
            j = i + 2
            closed = False
            while j < n:
                if sql.startswith("/*", j):
                    raise NormalizationError(R_MALFORMED_RECORD, "nested block comment")
                if sql.startswith("*/", j):
                    out.append(" ")
                    i = j + 2
                    closed = True
                    break
                j += 1
            if not closed:
                raise NormalizationError(R_MALFORMED_RECORD, "unterminated block comment")
            continue
        # 7. ASCII numeric literal boundary
        if (
            (_is_ascii_digit(ch) or (ch == "." and _is_ascii_digit(nxt)))
            and (i == 0 or not _is_ident_char(sql[i - 1]))
        ):
            match = _NUMERIC.match(sql, i)
            if match:
                end = match.end()
                if end == n or not _is_ident_char(sql[end]):
                    out.append("?")
                    i = end
                    continue
        # 8. everything else verbatim (including non-ASCII chars/spaces/digits)
        out.append(ch)
        i += 1

    text = _collapse_and_trim_ascii("".join(out))
    if text.endswith(";"):
        text = text[:-1]
        end = len(text)
        while end > 0 and text[end - 1] == " ":
            end -= 1
        text = text[:end]
    if text == "":
        raise NormalizationError(R_MALFORMED_RECORD, "empty template")
    if len(text) > SQL_TEMPLATE_MAX_SCALARS:
        raise NormalizationError(
            R_FIELD_DECODE_UNSUPPORTED, "sql_template exceeds 4096 Unicode scalars"
        )
    return NormalizedField("present", text, None)


def sql_template_fields(sql: str) -> dict[str, NormalizedField]:
    """Return sql_template and sql_sha256 states with same state/reason."""

    try:
        result = sql_template_v1(sql)
    except NormalizationError as exc:
        return {
            "sql_template": NormalizedField("not_observed", None, exc.reason_code),
            "sql_sha256": NormalizedField("not_observed", None, exc.reason_code),
        }
    digest = sha256_text(str(result.value))
    return {
        "sql_template": result,
        "sql_sha256": NormalizedField("present", digest, None),
    }


def proc_name_v1(name: str) -> NormalizedField:
    """Truncate decoded RPC proc name to 256 Unicode code points."""

    if not isinstance(name, str):
        return NormalizedField("not_observed", None, R_MALFORMED_RECORD)
    truncated = name[:PROC_NAME_MAX_CODEPOINTS]
    if truncated == "":
        return NormalizedField("not_observed", None, R_FIELD_DECODE_UNSUPPORTED)
    return NormalizedField("present", truncated, None)


def _proc_pair_error(reason: str) -> dict[str, NormalizedField]:
    return {
        "proc_name": NormalizedField("not_observed", None, reason),
        "proc_name_sha256": NormalizedField("not_observed", None, reason),
    }


def proc_name_from_utf16le(raw: bytes) -> dict[str, NormalizedField]:
    """Decode UTF-16LE proc name, fail closed on odd length/unpaired surrogate."""

    if len(raw) % 2 != 0:
        return _proc_pair_error(R_MALFORMED_RECORD)
    try:
        text = raw.decode("utf-16-le", errors="strict")
    except UnicodeDecodeError:
        return _proc_pair_error(R_MALFORMED_RECORD)
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return _proc_pair_error(R_MALFORMED_RECORD)
    result = proc_name_v1(text)
    if result.state != "present":
        return _proc_pair_error(str(result.reason_code))
    digest = sha256_text(str(result.value))
    return {
        "proc_name": result,
        "proc_name_sha256": NormalizedField("present", digest, None),
    }


def proc_id_unmapped() -> dict[str, NormalizedField]:
    return {
        "proc_name": NormalizedField("not_observed", None, R_FIELD_DECODE_UNSUPPORTED),
        "proc_name_sha256": NormalizedField("not_observed", None, R_FIELD_DECODE_UNSUPPORTED),
    }


def redis_key_v1(raw_key: bytes) -> dict[str, NormalizedField]:
    """Binary-safe raw RESP bulk-string key length/hash states."""

    if not isinstance(raw_key, (bytes, bytearray)):
        return {
            "key_bytes": NormalizedField("not_observed", None, R_MALFORMED_RECORD),
            "key_sha256": NormalizedField("not_observed", None, R_MALFORMED_RECORD),
        }
    data = bytes(raw_key)
    return {
        "key_bytes": NormalizedField("present", len(data), None),
        "key_sha256": NormalizedField("present", sha256_bytes(data), None),
    }


def redis_eval_script_sha256(raw_script: bytes) -> NormalizedField:
    if not isinstance(raw_script, (bytes, bytearray)):
        return NormalizedField("not_observed", None, R_MALFORMED_RECORD)
    return NormalizedField("present", sha256_bytes(bytes(raw_script)), None)


def redis_error_message_sha256(raw_error_payload: bytes) -> NormalizedField:
    """SHA-256 of exact RESP error payload bytes (without '-' or CRLF)."""

    if not isinstance(raw_error_payload, (bytes, bytearray)):
        return NormalizedField("not_observed", None, R_MALFORMED_RECORD)
    return NormalizedField("present", sha256_bytes(bytes(raw_error_payload)), None)


def error_message_v1(raw_payload_bytes: bytes) -> NormalizedField:
    """error-message-v1: SHA-256 of exact raw protocol error payload bytes."""

    if not isinstance(raw_payload_bytes, (bytes, bytearray)):
        return NormalizedField("not_observed", None, R_MALFORMED_RECORD)
    return NormalizedField("present", sha256_bytes(bytes(raw_payload_bytes)), None)


def canonical_session_json(items: list[Any]) -> str:
    return json.dumps(items, ensure_ascii=False, separators=(",", ":"))


def session_key_from_args(args: list[Any]) -> str:
    return "dbk1:" + sha256_text(canonical_session_json(args))


def session_key_uid(
    engine_id: str,
    analyzer_component: str,
    capture_scope_id: str,
    zeek_uid: str,
) -> str:
    return session_key_from_args(
        ["dbk-v1", "uid", engine_id, analyzer_component, capture_scope_id, zeek_uid]
    )


def session_key_tuple(
    engine_id: str,
    analyzer_component: str,
    capture_scope_id: str,
    transport: str,
    orig_h: str,
    orig_p: int,
    resp_h: str,
    resp_p: int,
    first_packet_ts_ns: int,
) -> str:
    return session_key_from_args(
        [
            "dbk-v1",
            "tuple",
            engine_id,
            analyzer_component,
            capture_scope_id,
            transport,
            orig_h,
            orig_p,
            resp_h,
            resp_p,
            first_packet_ts_ns,
        ]
    )


def field_json(field: NormalizedField) -> dict[str, Any]:
    return {
        "state": field.state,
        "value": field.value,
        "reason_code": field.reason_code,
    }
