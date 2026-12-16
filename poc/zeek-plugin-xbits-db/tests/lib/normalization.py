"""Independent reference normalizers for xbits-db test fixtures.

This module intentionally lives in tests/ and is used to compute expected
values for synthetic parser unit-test fixtures.  It is NOT production code and
must never be imported by the runtime adapter.  It mirrors the frozen public
specifications:

- sql-template-v1 (including the 4096 Unicode scalar cap)
- proc-name-v1 (UTF-16LE decode, 256 code point truncation, UTF-8 SHA-256)
- redis-key-v1 (raw byte key hashing, binary-safe)
- Redis RESP error raw-byte hashing
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

SQL_TEMPLATE_MAX_SCALARS = 4096
PROC_NAME_MAX_CODEPOINTS = 256
R_FIELD_DECODE_UNSUPPORTED = "R_FIELD_DECODE_UNSUPPORTED"
R_MALFORMED_RECORD = "R_MALFORMED_RECORD"

_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_NUMERIC = re.compile(
    r"(?:0x[0-9A-Fa-f]+|(?:\d+\.\d*|\.\d+|\d+))(?:[eE][+-]?\d+)?(?![A-Za-z0-9_$])"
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


def _ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_$"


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


def sql_template_v1(sql: str) -> NormalizedField:
    """Return sql_template/sql_sha256 state per sql-template-v1."""

    if not isinstance(sql, str):
        return NormalizedField(
            "not_observed", None, R_MALFORMED_RECORD
        )
    out: list[str] = []
    i = 0
    n = len(sql)
    try:
        while i < n:
            ch = sql[i]
            nxt = sql[i + 1] if i + 1 < n else ""
            if (
                ch in "eEnNbBxX"
                and nxt == "'"
                and (i == 0 or not _ident_char(sql[i - 1]))
            ):
                out.append("?")
                i = _scan_quoted(sql, i + 1, "'")
                continue
            if ch in ("'", '"', "`"):
                out.append("?")
                i = _scan_quoted(sql, i, ch)
                continue
            if ch == "$":
                match = _DOLLAR_TAG.match(sql, i)
                if match:
                    tag = match.group(0)
                    end = sql.find(tag, match.end())
                    if end == -1:
                        raise NormalizationError(
                            R_MALFORMED_RECORD, "unterminated dollar quote"
                        )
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
                raise NormalizationError(R_MALFORMED_RECORD, "hash comment")
            if ch == "/" and nxt == "*":
                j = i + 2
                closed = False
                while j < n:
                    if sql.startswith("/*", j):
                        raise NormalizationError(
                            R_MALFORMED_RECORD, "nested block comment"
                        )
                    if sql.startswith("*/", j):
                        out.append(" ")
                        i = j + 2
                        closed = True
                        break
                    j += 1
                if not closed:
                    raise NormalizationError(
                        R_MALFORMED_RECORD, "unterminated block comment"
                    )
                continue
            if (ch.isdigit() or (ch == "." and nxt.isdigit())) and (
                i == 0 or not _ident_char(sql[i - 1])
            ):
                match = _NUMERIC.match(sql, i)
                if match:
                    out.append("?")
                    i = match.end()
                    continue
            out.append(ch)
            i += 1
    except NormalizationError:
        raise
    text = "".join(out)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r";\s*$", "", text)
    if not text:
        raise NormalizationError(R_MALFORMED_RECORD, "empty template")
    if len(text) > SQL_TEMPLATE_MAX_SCALARS:
        raise NormalizationError(
            R_FIELD_DECODE_UNSUPPORTED, "sql_template exceeds 4096 Unicode scalars"
        )
    return NormalizedField("present", text, None)


def sql_template_fields(sql: str) -> dict[str, NormalizedField]:
    """Convenience helper returning both sql_template and sql_sha256 states."""

    try:
        result = sql_template_v1(sql)
    except NormalizationError as exc:
        return {
            "sql_template": NormalizedField(
                "not_observed", None, exc.reason_code
            ),
            "sql_sha256": NormalizedField("not_observed", None, exc.reason_code),
        }
    digest = sha256_text(str(result.value))
    return {
        "sql_template": result,
        "sql_sha256": NormalizedField("present", digest, None),
    }


def proc_name_v1(name: str) -> NormalizedField:
    """Normalize an already-decoded RPC proc name to at most 256 code points."""

    if not isinstance(name, str):
        return NormalizedField("not_observed", None, R_MALFORMED_RECORD)
    truncated = name[:PROC_NAME_MAX_CODEPOINTS]
    if truncated == "":
        return NormalizedField("not_observed", None, R_FIELD_DECODE_UNSUPPORTED)
    return NormalizedField("present", truncated, None)


def proc_name_from_utf16le(raw: bytes) -> dict[str, NormalizedField]:
    """Decode TDS RPC proc name UTF-16LE and emit proc_name + sha256 states."""

    if len(raw) % 2 != 0:
        return _proc_pair_error(R_MALFORMED_RECORD)
    try:
        text = raw.decode("utf-16-le", errors="strict")
    except UnicodeDecodeError:
        return _proc_pair_error(R_MALFORMED_RECORD)
    # Reject unpaired surrogates explicitly (strict decoder already does for
    # UTF-16 but keep the invariant visible and fail-closed).
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return _proc_pair_error(R_MALFORMED_RECORD)
    result = proc_name_v1(text)
    if result.state != "present":
        return {
            "proc_name": result,
            "proc_name_sha256": NormalizedField(
                "not_observed", None, result.reason_code
            ),
        }
    digest = sha256_text(str(result.value))
    return {
        "proc_name": result,
        "proc_name_sha256": NormalizedField("present", digest, None),
    }


def _proc_pair_error(reason: str) -> dict[str, NormalizedField]:
    return {
        "proc_name": NormalizedField("not_observed", None, reason),
        "proc_name_sha256": NormalizedField("not_observed", None, reason),
    }


def proc_id_unmapped() -> dict[str, NormalizedField]:
    return {
        "proc_name": NormalizedField(
            "not_observed", None, R_FIELD_DECODE_UNSUPPORTED
        ),
        "proc_name_sha256": NormalizedField(
            "not_observed", None, R_FIELD_DECODE_UNSUPPORTED
        ),
    }


def redis_key_v1(raw_key: bytes) -> dict[str, NormalizedField]:
    """Binary-safe raw RESP bulk-string key hash/length/redacted states."""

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


def field_json(field: NormalizedField) -> dict[str, Any]:
    return {
        "state": field.state,
        "value": field.value,
        "reason_code": field.reason_code,
    }
