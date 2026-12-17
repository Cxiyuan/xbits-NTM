"""Strict Zeek DB typed-log reader, mapper, and blind-metric adapter.

The Zeek plugin emits only safe ``xbits.db-observation/v1`` records on the five
typed logs.  This module never repairs an untrusted record: invalid UTF-8,
duplicate JSON keys, schema/semantic errors, invalid session identity, and
canary hits fail closed and never produce a ``SecurityEvent``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from xbits_ntm.contracts import ContractBundle
from xbits_ntm.normalize.normalizer import Normalizer

from .common import (
    ANALYZER_COMPONENTS,
    DB_FIELD_PREDICATES,
    DB_FIELD_SPECS,
    DB_MUST_FIELDS,
    DB_PROTOCOL_NAMES,
)
from .observation import (
    predicate_truth,
    parse_blind_reasons,
    validate_observation,
)
from .session import SessionBindingError, validate_session_binding

TYPED_LOG_PATHS: Mapping[str, str] = {
    "xbits_db_postgresql": "postgresql",
    "xbits_db_mysql": "mysql",
    "xbits_db_redis": "redis",
    "xbits_db_mssql": "mssql",
    "xbits_db_oracle": "oracle",
}
ALLOWED_LOG_PATHS: tuple[str, ...] = tuple(TYPED_LOG_PATHS)
DB_FACT_NAMESPACE = uuid.UUID("7f276cc2-3c97-5e84-bf62-18b3805de3e7")
SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")
_SESSION_KEY_RE = re.compile(r"^dbk1:[0-9a-f]{64}$")
_MAX_JSON_DEPTH = 128


class DBAdapterError(ValueError):
    """Fail-closed adapter error with a stable code and message."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _require_utf8_scalar(value: str, *, label: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DBAdapterError(
            "E_MALFORMED_RECORD", f"{label} contains an invalid Unicode scalar sequence"
        ) from exc


def _json_compatible_copy(
    value: Any,
    *,
    path: str = "$",
    active: set[int] | None = None,
    depth: int = 0,
) -> Any:
    """Return a plain JSON value or reject it without coercing unsafe input."""

    if depth > _MAX_JSON_DEPTH:
        raise DBAdapterError(
            "E_MALFORMED_RECORD", f"{path} exceeds maximum JSON nesting depth"
        )
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DBAdapterError(
                "E_MALFORMED_RECORD", f"{path} contains a non-finite JSON number"
            )
        return float(value)
    if isinstance(value, str):
        _require_utf8_scalar(value, label=path)
        return str(value)
    if isinstance(value, (list, tuple)):
        seen = active if active is not None else set()
        identity = id(value)
        if identity in seen:
            raise DBAdapterError(
                "E_MALFORMED_RECORD", f"{path} contains a cyclic JSON container"
            )
        seen.add(identity)
        try:
            return [
                _json_compatible_copy(
                    item,
                    path=f"{path}/{index}",
                    active=seen,
                    depth=depth + 1,
                )
                for index, item in enumerate(value)
            ]
        except (TypeError, ValueError, RecursionError) as exc:
            if isinstance(exc, DBAdapterError):
                raise
            raise DBAdapterError(
                "E_MALFORMED_RECORD", f"{path} is not JSON-compatible: {exc}"
            ) from exc
        finally:
            seen.remove(identity)
    if isinstance(value, Mapping):
        seen = active if active is not None else set()
        identity = id(value)
        if identity in seen:
            raise DBAdapterError(
                "E_MALFORMED_RECORD", f"{path} contains a cyclic JSON container"
            )
        seen.add(identity)
        try:
            result: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise DBAdapterError(
                        "E_MALFORMED_RECORD", f"{path} contains a non-string object key"
                    )
                _require_utf8_scalar(key, label=f"{path} object key")
                result[str(key)] = _json_compatible_copy(
                    item,
                    path=f"{path}/{key}",
                    active=seen,
                    depth=depth + 1,
                )
            return result
        except DBAdapterError:
            raise
        except (TypeError, ValueError, RecursionError) as exc:
            raise DBAdapterError(
                "E_MALFORMED_RECORD", f"{path} is not JSON-compatible: {exc}"
            ) from exc
        finally:
            seen.remove(identity)
    raise DBAdapterError(
        "E_MALFORMED_RECORD", f"{path} contains unsupported JSON value type {type(value).__name__}"
    )


def _checked_canary_sentinels(sentinels: Sequence[str]) -> tuple[str, ...]:
    if isinstance(sentinels, str) or not isinstance(sentinels, Sequence):
        raise DBAdapterError(
            "E_CONTRACT_INVALID", "canary_sentinels must be a sequence of strings"
        )
    result: list[str] = []
    for sentinel in sentinels:
        if not isinstance(sentinel, str) or not sentinel:
            raise DBAdapterError(
                "E_CONTRACT_INVALID", "canary sentinel must be a non-empty string"
            )
        try:
            sentinel.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise DBAdapterError(
                "E_CONTRACT_INVALID",
                "canary sentinel contains an invalid Unicode scalar sequence",
            ) from exc
        if sentinel not in result:
            result.append(sentinel)
    return tuple(result)


@dataclass(frozen=True)
class DBAdapterContext:
    run_marker: str
    cid_seed: int
    engine_version: str
    binary_sha256: str
    config_sha256: str
    expected_engine_instance_id: str | None = None
    analyzer_versions: Mapping[str, str] = field(default_factory=dict)
    analyzer_available: bool = True
    canary_sentinels: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.run_marker, str) or not self.run_marker:
            raise DBAdapterError("E_CONTRACT_INVALID", "run_marker is required")
        for name in (
            "run_marker",
            "engine_version",
            "expected_engine_instance_id",
        ):
            value = getattr(self, name)
            if isinstance(value, str):
                try:
                    value.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise DBAdapterError(
                        "E_CONTRACT_INVALID", f"{name} contains an invalid Unicode scalar sequence"
                    ) from exc
        if (
            not isinstance(self.cid_seed, int)
            or isinstance(self.cid_seed, bool)
            or not 0 <= self.cid_seed <= 65535
        ):
            raise DBAdapterError("E_CONTRACT_INVALID", "cid_seed must be in 0..65535")
        if not isinstance(self.engine_version, str) or not self.engine_version or len(self.engine_version) > 128:
            raise DBAdapterError("E_CONTRACT_INVALID", "engine_version is required and must be <=128 chars")
        for name in ("binary_sha256", "config_sha256"):
            value = getattr(self, name)
            if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
                raise DBAdapterError("E_CONTRACT_INVALID", f"{name} must be a nonzero lowercase SHA-256")
        if not isinstance(self.analyzer_available, bool):
            raise DBAdapterError("E_CONTRACT_INVALID", "analyzer_available must be boolean")
        if self.expected_engine_instance_id is not None:
            if (
                not isinstance(self.expected_engine_instance_id, str)
                or not self.expected_engine_instance_id
                or len(self.expected_engine_instance_id) > 128
            ):
                raise DBAdapterError("E_CONTRACT_INVALID", "expected_engine_instance_id is invalid")
        if not isinstance(self.analyzer_versions, Mapping):
            raise DBAdapterError("E_CONTRACT_INVALID", "analyzer_versions must be a mapping")
        checked_versions: dict[str, str] = {}
        for protocol, version in self.analyzer_versions.items():
            if not isinstance(protocol, str) or protocol not in ANALYZER_COMPONENTS:
                raise DBAdapterError("E_CONTRACT_INVALID", f"unknown protocol in analyzer_versions: {protocol!r}")
            if not isinstance(version, str) or not version or len(version) > 128:
                raise DBAdapterError("E_CONTRACT_INVALID", f"invalid analyzer version for {protocol}")
            try:
                version.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise DBAdapterError(
                    "E_CONTRACT_INVALID",
                    f"analyzer version for {protocol} contains an invalid Unicode scalar sequence",
                ) from exc
            checked_versions[str(protocol)] = version
        if isinstance(self.canary_sentinels, str) or not isinstance(self.canary_sentinels, (tuple, list)):
            raise DBAdapterError("E_CONTRACT_INVALID", "canary_sentinels must be a sequence of strings")
        sentinels: list[str] = []
        for sentinel in self.canary_sentinels:
            if not isinstance(sentinel, str) or not sentinel:
                raise DBAdapterError("E_CONTRACT_INVALID", "canary sentinel must be a non-empty string")
            try:
                sentinel.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise DBAdapterError(
                    "E_CONTRACT_INVALID",
                    "canary sentinel contains an invalid Unicode scalar sequence",
                ) from exc
            if sentinel not in sentinels:
                sentinels.append(sentinel)
        object.__setattr__(self, "analyzer_versions", checked_versions)
        object.__setattr__(self, "canary_sentinels", tuple(sentinels))


@dataclass(frozen=True)
class DBAdapterFailure:
    source_path: str
    record_line: int | None
    byte_offset: int | None
    code: str
    message: str
    protocol: str | None = None
    session_key: str | None = None
    identity_invalid: bool = False
    raw_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "record_line": self.record_line,
            "byte_offset": self.byte_offset,
            "code": self.code,
            "message": self.message,
            "protocol": self.protocol,
            "session_key": self.session_key,
            "identity_invalid": self.identity_invalid,
            "raw_sha256": self.raw_sha256,
        }


@dataclass(frozen=True)
class TypedLogLine:
    source_path: str
    record_line: int
    byte_offset: int
    raw_sha256: str
    raw_text: str
    observation: Mapping[str, Any]


@dataclass(frozen=True)
class TypedLogReadResult:
    source_path: str
    lines: tuple[TypedLogLine, ...]
    failures: tuple[DBAdapterFailure, ...]
    total_lines: int
    canary_hit_count: int = 0


@dataclass(frozen=True)
class DBAdapterBatch:
    events: tuple[dict[str, Any], ...]
    drafts: tuple[dict[str, Any], ...]
    failures: tuple[DBAdapterFailure, ...]
    metrics: Mapping[str, Any]
    processed_records: int
    accepted_records: int
    deduplicated_records: int
    skipped_outside_window: int
    identity_invalid_count: int
    canary_hit_count: int

    @property
    def unknown_or_uncovered_count(self) -> int:
        return int(self.metrics["unknown_or_uncovered_count"])


@dataclass(frozen=True)
class _Candidate:
    observation: Mapping[str, Any]
    source_path: str
    record_line: int | None
    byte_offset: int | None
    raw_sha256: str
    raw_text: str
    protocol: str | None
    binding: Mapping[str, Any] | None

    @property
    def session_key(self) -> str | None:
        if self.binding is None:
            return None
        key = self.binding.get("session_key")
        return key if isinstance(key, str) else None


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_source_label(source: str | Path) -> str:
    if not isinstance(source, (str, Path)):
        raise DBAdapterError(
            "E_CONTRACT_INVALID", "source_path must be a string or pathlib.Path"
        )
    path = Path(source)
    try:
        raw_path = path.as_posix()
        raw_path.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise DBAdapterError(
            "E_CONTRACT_INVALID", "source_path contains an invalid Unicode scalar sequence"
        ) from exc
    if "\x00" in raw_path:
        raise DBAdapterError("E_CONTRACT_INVALID", "source_path contains a NUL byte")
    if path.is_absolute():
        return path.name or "<typed-log>"
    label = path.as_posix()
    return label if label and label != "." else "<typed-log>"


def protocol_for_log_path(path: str | Path | None) -> str | None:
    """Return the protocol for one allowed typed-log basename, else ``None``."""

    if path is None:
        return None
    if not isinstance(path, (str, Path)):
        raise DBAdapterError(
            "E_CONTRACT_INVALID", "log path must be a string or pathlib.Path"
        )
    _safe_source_label(path)
    name = Path(path).name
    if name.endswith(".log"):
        name = name[:-4]
    return TYPED_LOG_PATHS.get(name)


def _first_canary_hit(raw_bytes: bytes, raw_text: str | None, sentinels: Sequence[str]) -> str | None:
    for sentinel in sentinels:
        try:
            encoded = sentinel.encode("utf-8")
        except UnicodeEncodeError:
            encoded = b""
        if (encoded and encoded in raw_bytes) or (raw_text is not None and sentinel in raw_text):
            return sentinel
    return None


def _first_canary_hit_value(
    value: Any,
    sentinels: Sequence[str],
    *,
    active: set[int] | None = None,
    depth: int = 0,
) -> str | None:
    """Find a canary in decoded JSON keys/strings, including escaped input."""

    if not sentinels or depth > _MAX_JSON_DEPTH:
        return None
    if isinstance(value, str):
        for sentinel in sentinels:
            if sentinel in value:
                return sentinel
        return None
    if not isinstance(value, Mapping) and not isinstance(value, (list, tuple)):
        return None
    seen = active if active is not None else set()
    identity = id(value)
    if identity in seen:
        return None
    seen.add(identity)
    try:
        items: Iterable[Any]
        if isinstance(value, Mapping):
            items = (item for pair in value.items() for item in pair)
        else:
            items = value
        for item in items:
            hit = _first_canary_hit_value(
                item,
                sentinels,
                active=seen,
                depth=depth + 1,
            )
            if hit is not None:
                return hit
        return None
    finally:
        seen.remove(identity)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DBAdapterError("E_MALFORMED_RECORD", f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(token: str) -> None:
    raise DBAdapterError(
        "E_MALFORMED_RECORD", f"non-standard JSON constant {token!r} is forbidden"
    )


def _json_loads_strict(text: str) -> Any:
    if not isinstance(text, str):
        raise DBAdapterError("E_MALFORMED_RECORD", "JSON input must be text")
    if text.startswith("\ufeff"):
        raise DBAdapterError("E_MALFORMED_RECORD", "UTF-8 BOM is forbidden")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except DBAdapterError:
        raise
    except json.JSONDecodeError as exc:
        raise DBAdapterError("E_MALFORMED_RECORD", f"invalid JSON: {exc}") from exc
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DBAdapterError("E_MALFORMED_RECORD", f"invalid JSON: {exc}") from exc
    try:
        return _json_compatible_copy(value)
    except DBAdapterError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise DBAdapterError(
            "E_MALFORMED_RECORD", f"invalid JSON value: {exc}"
        ) from exc


def _parse_wrapper_or_observation(text: str) -> dict[str, Any]:
    value = _json_loads_strict(text)
    if not isinstance(value, dict):
        raise DBAdapterError("E_MALFORMED_RECORD", "typed log line must be a JSON object")
    if "json" in value:
        if set(value) != {"json"}:
            raise DBAdapterError(
                "E_MALFORMED_RECORD",
                "wrapped typed log line must contain exactly the json field",
            )
        inner = value["json"]
        if not isinstance(inner, str):
            raise DBAdapterError("E_MALFORMED_RECORD", "wrapped json field must be a string")
        value = _json_loads_strict(inner)
        if not isinstance(value, dict):
            raise DBAdapterError("E_MALFORMED_RECORD", "wrapped observation must be a JSON object")
    return value


def decode_typed_log_line(line: bytes | bytearray | str) -> dict[str, Any]:
    """Decode one wrapped or unwrapped typed log line without repairing it."""

    if isinstance(line, (bytes, bytearray)):
        payload = bytes(line).rstrip(b"\r\n")
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DBAdapterError("E_MALFORMED_RECORD", f"invalid UTF-8: {exc}") from exc
    elif isinstance(line, str):
        text = line.rstrip("\r\n")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise DBAdapterError("E_MALFORMED_RECORD", f"invalid Unicode scalar sequence: {exc}") from exc
    else:
        raise DBAdapterError("E_MALFORMED_RECORD", "typed log line must be bytes or str")
    if not text.strip():
        raise DBAdapterError("E_MALFORMED_RECORD", "empty typed log line")
    return _parse_wrapper_or_observation(text)


def read_typed_log_bytes(
    data: bytes,
    *,
    source_path: str = "<memory>",
    canary_sentinels: Sequence[str] = (),
) -> TypedLogReadResult:
    """Read JSONL typed-log bytes with strict UTF-8, duplicate-key and canary checks."""

    if not isinstance(data, (bytes, bytearray)):
        raise DBAdapterError("E_CONTRACT_INVALID", "typed log data must be bytes")
    sentinels = _checked_canary_sentinels(canary_sentinels)
    source = _safe_source_label(source_path)
    lines: list[TypedLogLine] = []
    failures: list[DBAdapterFailure] = []
    payload_data = bytes(data)
    raw_lines: list[bytes] = []
    start = 0
    while start < len(payload_data):
        newline = payload_data.find(b"\n", start)
        if newline < 0:
            raw_lines.append(payload_data[start:])
            break
        raw_lines.append(payload_data[start : newline + 1])
        start = newline + 1
    offset = 0
    canary_hits = 0
    for line_no, raw_line in enumerate(raw_lines, start=1):
        start_offset = offset
        offset += len(raw_line)
        payload = raw_line[:-1] if raw_line.endswith(b"\n") else raw_line
        if payload.endswith(b"\r"):
            payload = payload[:-1]
        if not payload.strip():
            continue
        raw_sha = _sha256_bytes(payload)
        decoded_text: str | None = None
        try:
            decoded_text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            hit = _first_canary_hit(payload, None, sentinels)
            if hit is not None:
                canary_hits += 1
                failures.append(
                    DBAdapterFailure(
                        source, line_no, start_offset, "E_CANARY_LEAK",
                        "canary sentinel appeared in raw typed log bytes", raw_sha256=raw_sha,
                    )
                )
            else:
                failures.append(
                    DBAdapterFailure(
                        source, line_no, start_offset, "E_MALFORMED_RECORD",
                        f"invalid UTF-8: {exc}", raw_sha256=raw_sha,
                    )
                )
            continue
        hit = _first_canary_hit(payload, decoded_text, sentinels)
        if hit is not None:
            canary_hits += 1
            failures.append(
                DBAdapterFailure(
                    source, line_no, start_offset, "E_CANARY_LEAK",
                    "canary sentinel appeared in typed log line", raw_sha256=raw_sha,
                )
            )
            continue
        try:
            observation = decode_typed_log_line(decoded_text)
        except DBAdapterError as exc:
            failures.append(
                DBAdapterFailure(
                    source, line_no, start_offset, exc.code, exc.message, raw_sha256=raw_sha
                )
            )
            continue
        hit = _first_canary_hit_value(observation, sentinels)
        if hit is not None:
            canary_hits += 1
            failures.append(
                DBAdapterFailure(
                    source, line_no, start_offset, "E_CANARY_LEAK",
                    "canary sentinel appeared after JSON decoding", raw_sha256=raw_sha,
                )
            )
            continue
        lines.append(
            TypedLogLine(
                source_path=source,
                record_line=line_no,
                byte_offset=start_offset,
                raw_sha256=raw_sha,
                raw_text=decoded_text,
                observation=observation,
            )
        )
    return TypedLogReadResult(
        source_path=source,
        lines=tuple(lines),
        failures=tuple(failures),
        total_lines=len(raw_lines),
        canary_hit_count=canary_hits,
    )


def read_typed_log_text(
    text: str,
    *,
    source_path: str = "<memory>",
    canary_sentinels: Sequence[str] = (),
) -> TypedLogReadResult:
    if not isinstance(text, str):
        raise DBAdapterError("E_CONTRACT_INVALID", "typed log text must be str")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DBAdapterError("E_MALFORMED_RECORD", f"invalid Unicode scalar sequence: {exc}") from exc
    return read_typed_log_bytes(data, source_path=source_path, canary_sentinels=canary_sentinels)


def read_typed_log_file(
    path: str | Path,
    *,
    canary_sentinels: Sequence[str] = (),
) -> TypedLogReadResult:
    _safe_source_label(path)
    source = Path(path)
    try:
        data = source.read_bytes()
    except (OSError, TypeError, ValueError) as exc:
        raise DBAdapterError("E_ENVELOPE_INCOMPLETE", f"cannot read typed log: {exc}") from exc
    return read_typed_log_bytes(
        data, source_path=source.as_posix(), canary_sentinels=canary_sentinels
    )


def _ratio(numerator: int, denominator: int, *, analyzer_available: bool) -> dict[str, Any]:
    if denominator == 0:
        return {
            "numerator": 0,
            "denominator": 0,
            "value": None,
            "state": "not_observed",
            "reason_code": (
                "R_ANALYZER_UNAVAILABLE"
                if not analyzer_available
                else "R_ANALYZER_RECORD_MISSING"
            ),
        }
    value = numerator / denominator
    if not math.isfinite(value):
        raise DBAdapterError("E_CONTRACT_INVALID", "metric ratio is not finite")
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": value,
        "state": "present",
        "reason_code": None,
    }


def _present_value(observation: Mapping[str, Any], name: str) -> Any:
    fields = observation.get("fields")
    if not isinstance(fields, Mapping):
        return None
    cell = fields.get(name)
    if not isinstance(cell, Mapping) or cell.get("state") != "present":
        return None
    return cell.get("value")


def _session_encryption_established(observation: Mapping[str, Any]) -> bool:
    """Return whether this session record carries real encryption evidence."""

    if observation.get("record_kind") != "db.session":
        return False
    protocol = observation.get("protocol")
    if protocol not in DB_PROTOCOL_NAMES:
        return False
    if _present_value(observation, f"{protocol}.connection_outcome") == "encrypted":
        return True
    if protocol in {"postgresql", "mysql"}:
        return _present_value(observation, f"{protocol}.ssl_negotiated") is True
    if protocol == "redis":
        return _present_value(observation, "redis.tls_detected") is True
    if protocol == "mssql":
        return (
            _present_value(observation, "mssql.tls_negotiated") is True
            or _present_value(observation, "mssql.session_encryption") in {"login_only", "full"}
        )
    if protocol == "oracle":
        return (
            _present_value(observation, "oracle.tls_negotiated") is True
            or _present_value(observation, "oracle.native_encryption") is True
        )
    return False


def _full_session_encryption_established(observation: Mapping[str, Any]) -> bool:
    """Return true only when encryption hides the session's inner content.

    MSSQL ``login_only`` deliberately follows the clear post-login exchange
    and therefore keeps its statement/result child records.
    """

    if observation.get("record_kind") != "db.session":
        return False
    protocol = observation.get("protocol")
    if protocol not in DB_PROTOCOL_NAMES:
        return False
    if _present_value(observation, f"{protocol}.connection_outcome") == "encrypted":
        return True
    if protocol in {"postgresql", "mysql"}:
        return _present_value(observation, f"{protocol}.ssl_negotiated") is True
    if protocol == "redis":
        return _present_value(observation, "redis.tls_detected") is True
    if protocol == "mssql":
        mode = _present_value(observation, "mssql.session_encryption")
        if mode in {"login_only", "none"}:
            return False
        return (
            mode == "full"
            or _present_value(observation, "mssql.tls_negotiated") is True
        )
    if protocol == "oracle":
        return (
            _present_value(observation, "oracle.tls_negotiated") is True
            or _present_value(observation, "oracle.native_encryption") is True
        )
    return False


def _cell_completeness(
    protocol: str,
    field_name: str,
    scope: str,
    records: Sequence[Mapping[str, Any]],
) -> tuple[int, int]:
    """Return (present, applicable) for one (session_key, must-field) cell."""

    if not records:
        return 0, 1
    predicate = DB_FIELD_PREDICATES.get(field_name, {"op": "always"})
    applicable_cells: list[Mapping[str, Any] | None] = []
    excluded_count = 0
    for record in records:
        clear = record.get("visibility") == "clear"
        truth = predicate_truth(record, predicate)
        fields = record.get("fields")
        cell = fields.get(field_name) if isinstance(fields, Mapping) else None
        state = cell.get("state") if isinstance(cell, Mapping) else None
        if clear and (truth is False or state in {"absent", "not_applicable"}):
            excluded_count += 1
            continue
        applicable_cells.append(cell if isinstance(cell, Mapping) else None)
    if not applicable_cells:
        if excluded_count == len(records):
            return 0, 0
        return 0, 1
    present = int(
        all(
            isinstance(cell, Mapping) and cell.get("state") == "present"
            for cell in applicable_cells
        )
    )
    return present, 1


def compute_blind_metrics(
    observations: Sequence[Mapping[str, Any]],
    *,
    unknown_or_uncovered_count: int = 0,
    identity_invalid_count: int = 0,
    analyzer_available: bool = True,
) -> dict[str, Any]:
    """Compute per-protocol blind, encryption and must-field completeness metrics."""

    if (
        not isinstance(unknown_or_uncovered_count, int)
        or isinstance(unknown_or_uncovered_count, bool)
        or unknown_or_uncovered_count < 0
    ):
        raise DBAdapterError("E_CONTRACT_INVALID", "unknown_or_uncovered_count must be >= 0")
    if (
        not isinstance(identity_invalid_count, int)
        or isinstance(identity_invalid_count, bool)
        or identity_invalid_count < 0
    ):
        raise DBAdapterError("E_CONTRACT_INVALID", "identity_invalid_count must be >= 0")

    grouped: dict[str, dict[str, Any]] = {}
    for observation in observations:
        if not isinstance(observation, Mapping):
            raise DBAdapterError("E_CONTRACT_INVALID", "observations must be mappings")
        protocol = observation.get("protocol")
        if protocol not in DB_PROTOCOL_NAMES:
            raise DBAdapterError("E_CONTRACT_INVALID", f"unsupported protocol {protocol!r}")
        session = observation.get("db_session")
        if not isinstance(session, Mapping):
            raise DBAdapterError("E_CONTRACT_INVALID", "observation is missing db_session")
        key = session.get("session_key")
        if not isinstance(key, str):
            raise DBAdapterError("E_CONTRACT_INVALID", "observation is missing session_key")
        group = grouped.get(key)
        if group is None:
            group = {"protocol": protocol, "records": []}
            grouped[key] = group
        elif group["protocol"] != protocol:
            raise DBAdapterError("E_AUTHORITY_CONFLICT", "one session_key spans multiple protocols")
        group["records"].append(observation)

    totals = {
        "S_p": 0,
        "encrypted": 0,
        "parse_blind": 0,
        "overlap": 0,
        "present": 0,
        "applicable": 0,
    }
    per_protocol: dict[str, dict[str, Any]] = {}
    for protocol in DB_PROTOCOL_NAMES:
        per_protocol[protocol] = {
            "S_p": 0,
            "encrypted_session_count": 0,
            "parse_blind_session_count": 0,
            "blind_overlap_count": 0,
            "required_field_breakdown": {},
        }

    for key in sorted(grouped):
        protocol = grouped[key]["protocol"]
        records = grouped[key]["records"]
        item = per_protocol[protocol]
        item["S_p"] += 1
        totals["S_p"] += 1

        encrypted = any(_session_encryption_established(record) for record in records)
        parse_blind = any(bool(parse_blind_reasons(record)) for record in records)
        if encrypted:
            item["encrypted_session_count"] += 1
            totals["encrypted"] += 1
        if parse_blind:
            item["parse_blind_session_count"] += 1
            totals["parse_blind"] += 1
        if encrypted and parse_blind:
            item["blind_overlap_count"] += 1
            totals["overlap"] += 1

        for field_name in DB_MUST_FIELDS[protocol]:
            spec = DB_FIELD_SPECS[field_name]
            scope = spec.get("scope")
            if scope == "session":
                selected = [r for r in records if r.get("record_kind") == "db.session"]
            elif scope == "statement":
                selected = [
                    r for r in records
                    if r.get("record_kind") in {"db.statement", "db.command"}
                ]
            else:
                selected = [r for r in records if r.get("record_kind") == "db.result_set"]
            numerator, denominator = _cell_completeness(
                protocol, field_name, str(scope), selected
            )
            item["required_field_breakdown"][field_name] = {
                "numerator": numerator,
                "denominator": denominator,
            }
            totals["present"] += numerator
            totals["applicable"] += denominator

    for protocol, item in per_protocol.items():
        item["encrypted_session_ratio"] = _ratio(
            item["encrypted_session_count"], item["S_p"], analyzer_available=analyzer_available
        )
        item["parse_blind_ratio"] = _ratio(
            item["parse_blind_session_count"], item["S_p"], analyzer_available=analyzer_available
        )
        numerator = sum(
            value["numerator"] for value in item["required_field_breakdown"].values()
        )
        denominator = sum(
            value["denominator"] for value in item["required_field_breakdown"].values()
        )
        item["required_field_completeness"] = _ratio(
            numerator, denominator, analyzer_available=analyzer_available
        )
        item["encrypted"] = {
            "session_count": item["encrypted_session_count"],
            "ratio": copy.deepcopy(item["encrypted_session_ratio"]),
        }
        item["parse_blind"] = {
            "session_count": item["parse_blind_session_count"],
            "ratio": copy.deepcopy(item["parse_blind_ratio"]),
        }

    total_c = totals["S_p"] + unknown_or_uncovered_count
    encrypted_ratio = _ratio(
        totals["encrypted"], totals["S_p"], analyzer_available=analyzer_available
    )
    parse_blind_ratio = _ratio(
        totals["parse_blind"], totals["S_p"], analyzer_available=analyzer_available
    )
    completeness = _ratio(
        totals["present"], totals["applicable"], analyzer_available=analyzer_available
    )
    return {
        "C": total_c,
        "U": unknown_or_uncovered_count,
        "S_p": totals["S_p"],
        "S_p_by_protocol": {
            protocol: per_protocol[protocol]["S_p"] for protocol in DB_PROTOCOL_NAMES
        },
        "identity_invalid_count": identity_invalid_count,
        "unknown_or_uncovered_count": unknown_or_uncovered_count,
        "unknown_or_uncovered_ratio": _ratio(
            unknown_or_uncovered_count, total_c, analyzer_available=analyzer_available
        ),
        "encrypted_session_count": totals["encrypted"],
        "encrypted_session_ratio": encrypted_ratio,
        "parse_blind_session_count": totals["parse_blind"],
        "parse_blind_ratio": parse_blind_ratio,
        "blind_overlap_count": totals["overlap"],
        "required_field_completeness": completeness,
        "encrypted": {
            "session_count": totals["encrypted"],
            "ratio": copy.deepcopy(encrypted_ratio),
        },
        "parse_blind": {
            "session_count": totals["parse_blind"],
            "ratio": copy.deepcopy(parse_blind_ratio),
        },
        "per_protocol": per_protocol,
    }


def _record_key(observation: Mapping[str, Any]) -> tuple[Any, ...]:
    protocol = str(observation.get("protocol"))
    record_kind = str(observation.get("record_kind"))
    session = observation.get("db_session")
    session_key = session.get("session_key") if isinstance(session, Mapping) else None
    fields = observation.get("fields")
    fields = fields if isinstance(fields, Mapping) else {}

    def value(name: str) -> Any:
        cell = fields.get(name)
        if isinstance(cell, Mapping) and cell.get("state") == "present":
            return cell.get("value")
        return None

    if record_kind == "db.session":
        return (protocol, "db.session", session_key)
    if protocol == "redis":
        return (
            protocol,
            record_kind,
            session_key,
            value("redis.pipeline_index"),
        )
    if record_kind == "db.statement":
        return (protocol, record_kind, session_key, value(f"{protocol}.statement_index"))
    return (
        protocol,
        record_kind,
        session_key,
        value(f"{protocol}.statement_index"),
        value(f"{protocol}.resultset_index"),
    )


def _natural_identity_keys(binding: Mapping[str, Any]) -> tuple[tuple[Any, ...], ...]:
    """Return the stable transport/native identities carried by one binding."""

    method = binding.get("method")
    if method == "uid":
        zeek_uid = binding.get("zeek_uid")
        if isinstance(zeek_uid, str):
            return (("uid", zeek_uid),)
        return ()
    if method == "tuple":
        fallback = binding.get("fallback")
        if not isinstance(fallback, Mapping):
            return ()
        return (
            (
                "tuple",
                fallback.get("transport"),
                fallback.get("orig_h"),
                fallback.get("orig_p"),
                fallback.get("resp_h"),
                fallback.get("resp_p"),
                fallback.get("first_packet_ts_ns"),
            ),
        )
    return ()


def _normalized_window(window: tuple[int, int] | None) -> tuple[int, int] | None:
    if window is None:
        return None
    if (
        isinstance(window, (str, bytes))
        or not isinstance(window, Sequence)
        or len(window) != 2
    ):
        raise DBAdapterError("E_CONTRACT_INVALID", "window must be a (t0, t1) pair")
    t0, t1 = window
    if (
        not isinstance(t0, int)
        or isinstance(t0, bool)
        or not isinstance(t1, int)
        or isinstance(t1, bool)
        or t0 < 0
        or t1 <= t0
    ):
        raise DBAdapterError(
            "E_CONTRACT_INVALID", "window bounds must be non-negative integers with t0 < t1"
        )
    return t0, t1


def _metrics_observation(
    candidate: _Candidate,
    event: Mapping[str, Any],
) -> dict[str, Any]:
    """Build the post-normalization observation used for blind metrics."""

    fields = event.get("fields")
    if not isinstance(fields, Mapping):
        raise DBAdapterError("E_CONTRACT_INVALID", "normalized event is missing fields")
    session = event.get("db_session")
    if not isinstance(session, Mapping):
        session = candidate.binding
    raw_health = candidate.observation.get("health")
    capture_loss_pct = (
        raw_health.get("capture_loss_pct")
        if isinstance(raw_health, Mapping)
        else None
    )
    return {
        "protocol": candidate.protocol,
        "record_kind": candidate.observation.get("record_kind"),
        "visibility": candidate.observation.get("visibility"),
        "db_session": copy.deepcopy(dict(session)) if isinstance(session, Mapping) else None,
        "fields": copy.deepcopy(dict(fields)),
        "health": {"capture_loss_pct": capture_loss_pct},
    }


class DBAdapter:
    """Map strict DB typed-log records into frozen SecurityEvents."""

    def __init__(
        self,
        bundle: ContractBundle | DBAdapterContext,
        context: DBAdapterContext | ContractBundle | None = None,
        *,
        run_marker: str | None = None,
        cid_seed: int | None = None,
        engine_version: str | None = None,
        binary_sha256: str | None = None,
        config_sha256: str | None = None,
        expected_engine_instance_id: str | None = None,
        analyzer_versions: Mapping[str, str] | None = None,
        analyzer_available: bool | None = None,
        canary_sentinels: Sequence[str] = (),
        normalizer: Normalizer | None = None,
    ) -> None:
        if isinstance(bundle, DBAdapterContext):
            if isinstance(context, ContractBundle):
                bundle, context = context, bundle
            else:
                raise DBAdapterError(
                    "E_CONTRACT_INVALID", "DBAdapter requires both context and ContractBundle"
                )
        if not isinstance(bundle, ContractBundle):
            raise DBAdapterError("E_CONTRACT_INVALID", "bundle must be a ContractBundle")
        if context is not None and not isinstance(context, DBAdapterContext):
            raise DBAdapterError("E_CONTRACT_INVALID", "context must be a DBAdapterContext")
        checked_sentinels = _checked_canary_sentinels(canary_sentinels)
        overrides = {
            "run_marker": run_marker,
            "cid_seed": cid_seed,
            "engine_version": engine_version,
            "binary_sha256": binary_sha256,
            "config_sha256": config_sha256,
            "expected_engine_instance_id": expected_engine_instance_id,
            "analyzer_versions": analyzer_versions,
            "analyzer_available": analyzer_available,
        }
        if context is None:
            missing = [name for name, value in overrides.items() if value is None and name not in {"expected_engine_instance_id", "analyzer_versions", "analyzer_available"}]
            if missing:
                raise DBAdapterError(
                    "E_CONTRACT_INVALID", "missing adapter context fields: " + ", ".join(missing)
                )
            context = DBAdapterContext(
                run_marker=run_marker,  # type: ignore[arg-type]
                cid_seed=cid_seed,  # type: ignore[arg-type]
                engine_version=engine_version,  # type: ignore[arg-type]
                binary_sha256=binary_sha256,  # type: ignore[arg-type]
                config_sha256=config_sha256,  # type: ignore[arg-type]
                expected_engine_instance_id=expected_engine_instance_id,
                analyzer_versions=analyzer_versions or {},
                analyzer_available=True if analyzer_available is None else analyzer_available,
                canary_sentinels=checked_sentinels,
            )
        else:
            conflicting = {
                name: value for name, value in overrides.items() if value is not None
            }
            if conflicting:
                raise DBAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    "context cannot be combined with keyword overrides: "
                    + ", ".join(sorted(conflicting)),
                )
            if checked_sentinels:
                raise DBAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    "canary_sentinels must be supplied on DBAdapterContext",
                )
        self.bundle = bundle
        self.context = context
        self.normalizer = normalizer or Normalizer(
            bundle,
            run_marker=context.run_marker,
            cid_seed=context.cid_seed,
        )
        self._provenance_base = self._build_provenance()

    @classmethod
    def from_bundle(cls, bundle: ContractBundle, **kwargs: Any) -> "DBAdapter":
        return cls(bundle, **kwargs)

    def _build_provenance(self) -> dict[str, Any]:
        records = {record.logical_name: record.sha256 for record in self.bundle.records}
        reason_version = str(self.bundle.registries["reason"]["registry_version"])
        field_version = str(self.bundle.registries["field"]["registry_version"])
        return {
            "reason_registry_version": (
                reason_version
                if reason_version.startswith("xbits.reason-codes/")
                else "xbits.reason-codes/" + reason_version
            ),
            "field_registry_version": (
                field_version
                if field_version.startswith("xbits.field-registry/")
                else "xbits.field-registry/" + field_version
            ),
            "rule_set_id": None,
            "enabled_list_sha256": None,
            "load_set_sha256": None,
            "effective_at": None,
            "ca_bundle_date": None,
            "risk_bitmap_version": None,
            "model_version": None,
            "reason_registry_sha256": records["reason-codes-v1.json"],
            "field_registry_sha256": records["field-registry-v1.json"],
        }

    @staticmethod
    def _utc_from_ns(timestamp_ns: int) -> str:
        seconds, remainder_ns = divmod(timestamp_ns, 1_000_000_000)
        microsecond = remainder_ns // 1000
        value = datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=microsecond)
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _validate_raw_candidate(
        self,
        raw_observation: Mapping[str, Any],
        *,
        source_path: str,
        record_line: int | None,
        byte_offset: int | None,
        raw_sha256: str,
        raw_text: str,
        log_protocol: str | None,
    ) -> tuple[_Candidate | None, DBAdapterFailure | None]:
        protocol_raw = raw_observation.get("protocol")
        protocol = protocol_raw if isinstance(protocol_raw, str) else None
        binding_raw = raw_observation.get("db_session")
        claimed_key: str | None = None
        if isinstance(binding_raw, Mapping):
            raw_key = binding_raw.get("session_key")
            if isinstance(raw_key, str) and _SESSION_KEY_RE.fullmatch(raw_key):
                claimed_key = raw_key

        if protocol is None or protocol not in DB_PROTOCOL_NAMES:
            return None, DBAdapterFailure(
                source_path,
                record_line,
                byte_offset,
                "E_CONTRACT_INVALID",
                f"unsupported DB protocol {protocol_raw!r}",
                protocol=protocol,
                session_key=claimed_key,
                raw_sha256=raw_sha256,
            )

        binding: dict[str, Any] | None = None
        try:
            binding = validate_session_binding(
                binding_raw,  # type: ignore[arg-type]
                protocol=protocol,
                require_session_key=True,
            )
        except SessionBindingError as exc:
            return None, DBAdapterFailure(
                source_path, record_line, byte_offset, "E_MALFORMED_RECORD",
                f"db_session identity invalid: {exc}", protocol=protocol,
                session_key=claimed_key, identity_invalid=True, raw_sha256=raw_sha256,
            )

        if self.context.expected_engine_instance_id is not None and (
            binding["engine_id"] != self.context.expected_engine_instance_id
        ):
            return None, DBAdapterFailure(
                source_path, record_line, byte_offset, "E_AUTHORITY_CONFLICT",
                "db_session/engine_id differs from configured engine instance id",
                protocol=protocol, session_key=binding["session_key"],
                identity_invalid=True, raw_sha256=raw_sha256,
            )
        expected_analyzer = self.context.analyzer_versions.get(protocol or "")
        if expected_analyzer is not None and binding["analyzer_version"] != expected_analyzer:
            return None, DBAdapterFailure(
                source_path, record_line, byte_offset, "E_AUTHORITY_CONFLICT",
                "db_session/analyzer_version differs from configured analyzer version",
                protocol=protocol, session_key=binding["session_key"],
                identity_invalid=True, raw_sha256=raw_sha256,
            )
        if log_protocol is not None and protocol != log_protocol:
            return None, DBAdapterFailure(
                source_path, record_line, byte_offset, "E_AUTHORITY_CONFLICT",
                f"observation protocol {protocol!r} does not match typed log {log_protocol!r}",
                protocol=protocol, session_key=binding["session_key"], raw_sha256=raw_sha256,
            )
        issues = validate_observation(raw_observation)
        if issues:
            return None, DBAdapterFailure(
                source_path, record_line, byte_offset, "E_CONTRACT_INVALID",
                "; ".join(issues), protocol=protocol,
                session_key=binding["session_key"], raw_sha256=raw_sha256,
            )
        return _Candidate(
            observation=copy.deepcopy(dict(raw_observation)),
            source_path=source_path,
            record_line=record_line,
            byte_offset=byte_offset,
            raw_sha256=raw_sha256,
            raw_text=raw_text,
            protocol=protocol,
            binding=binding,
        ), None

    def _process_candidates(
        self,
        candidates: Sequence[tuple[Mapping[str, Any], str, int | None, int | None, str, str]],
        *,
        log_protocol: str | None,
        window: tuple[int, int] | None,
        initial_failures: Sequence[DBAdapterFailure] = (),
        initial_canary_hits: int = 0,
        processed_records: int | None = None,
    ) -> DBAdapterBatch:
        failures: list[DBAdapterFailure] = list(initial_failures)
        canary_hits = initial_canary_hits
        valid: list[_Candidate] = []
        skipped_window = 0
        source_sentinels = self.context.canary_sentinels
        normalized_window = _normalized_window(window)
        if log_protocol is not None and log_protocol not in DB_PROTOCOL_NAMES:
            raise DBAdapterError(
                "E_CONTRACT_INVALID", f"unsupported log_protocol {log_protocol!r}"
            )

        for obs, source, line, offset, raw_sha, raw_text in candidates:
            hit = _first_canary_hit(raw_text.encode("utf-8"), raw_text, source_sentinels)
            if hit is None:
                hit = _first_canary_hit_value(obs, source_sentinels)
            if hit is not None:
                canary_hits += 1
                failures.append(
                    DBAdapterFailure(
                        source, line, offset, "E_CANARY_LEAK",
                        "canary sentinel appeared in typed log input", raw_sha256=raw_sha,
                    )
                )
                continue
            candidate, failure = self._validate_raw_candidate(
                obs,
                source_path=source,
                record_line=line,
                byte_offset=offset,
                raw_sha256=raw_sha,
                raw_text=raw_text,
                log_protocol=log_protocol,
            )
            if failure is not None:
                failures.append(failure)
                continue
            assert candidate is not None
            if normalized_window is not None:
                t0, t1 = normalized_window
                start = int(candidate.binding["session_start_ts_ns"])  # type: ignore[index]
                if not t0 <= start < t1:
                    skipped_window += 1
                    continue
            valid.append(candidate)

        # One natural uid/tuple identity must never map to two session keys.
        identity_sessions: dict[tuple[Any, ...], set[str]] = {}
        for candidate in valid:
            assert candidate.binding is not None
            assert candidate.session_key is not None
            for identity in _natural_identity_keys(candidate.binding):
                identity_sessions.setdefault(identity, set()).add(candidate.session_key)
        conflicting_identities = {
            identity for identity, keys in identity_sessions.items() if len(keys) > 1
        }
        remaining: list[_Candidate] = []
        for candidate in valid:
            assert candidate.binding is not None
            if any(
                identity in conflicting_identities
                for identity in _natural_identity_keys(candidate.binding)
            ):
                failures.append(
                    DBAdapterFailure(
                        candidate.source_path,
                        candidate.record_line,
                        candidate.byte_offset,
                        "E_AUTHORITY_CONFLICT",
                        "one natural session identity maps to multiple session_keys",
                        protocol=candidate.protocol,
                        session_key=candidate.session_key,
                        identity_invalid=True,
                        raw_sha256=candidate.raw_sha256,
                    )
                )
            else:
                remaining.append(candidate)

        # Every record of one session_key carries the identical full db_session.
        # A conflicting db.session record invalidates the whole session group,
        # including clear children, so no partial session enters S_p.
        groups: dict[str, list[_Candidate]] = {}
        for candidate in remaining:
            assert candidate.session_key is not None
            groups.setdefault(candidate.session_key, []).append(candidate)
        survivors: list[_Candidate] = []
        dedup_count = 0
        for key in sorted(groups):
            members = groups[key]
            session_records = [
                member
                for member in members
                if member.observation.get("record_kind") == "db.session"
            ]
            bindings = {_canonical_json_bytes(member.binding) for member in members}
            if len(bindings) > 1:
                session_bindings = {
                    _canonical_json_bytes(member.binding) for member in session_records
                }
                if len(session_bindings) != 1:
                    for member in members:
                        failures.append(
                            DBAdapterFailure(
                                member.source_path,
                                member.record_line,
                                member.byte_offset,
                                "E_MALFORMED_RECORD",
                                "conflicting db_session bindings share one session_key",
                                protocol=member.protocol,
                                session_key=key,
                                identity_invalid=True,
                                raw_sha256=member.raw_sha256,
                            )
                        )
                    continue
                reference = next(iter(session_bindings))
                consistent_members: list[_Candidate] = []
                for member in members:
                    if _canonical_json_bytes(member.binding) == reference:
                        consistent_members.append(member)
                    else:
                        failures.append(
                            DBAdapterFailure(
                                member.source_path,
                                member.record_line,
                                member.byte_offset,
                                "E_MALFORMED_RECORD",
                                "child db_session differs from its session db_session",
                                protocol=member.protocol,
                                session_key=key,
                                identity_invalid=True,
                                raw_sha256=member.raw_sha256,
                            )
                        )
                members = consistent_members

            session_records = [
                member
                for member in members
                if member.observation.get("record_kind") == "db.session"
            ]
            distinct_sessions: dict[bytes, _Candidate] = {}
            for session_record in session_records:
                distinct_sessions.setdefault(
                    _canonical_json_bytes(session_record.observation),
                    session_record,
                )
            if len(distinct_sessions) > 1:
                for member in members:
                    failures.append(
                        DBAdapterFailure(
                            member.source_path,
                            member.record_line,
                            member.byte_offset,
                            "E_AUTHORITY_CONFLICT",
                            "conflicting db.session records share one session_key",
                            protocol=member.protocol,
                            session_key=key,
                            raw_sha256=member.raw_sha256,
                        )
                    )
                continue

            chosen_session = next(iter(distinct_sessions.values()), None)
            children = [
                member
                for member in members
                if member.observation.get("record_kind") != "db.session"
            ]
            if chosen_session is not None:
                dedup_count += max(0, len(session_records) - 1)
                if _full_session_encryption_established(chosen_session.observation):
                    for child in children:
                        failures.append(
                            DBAdapterFailure(
                                child.source_path,
                                child.record_line,
                                child.byte_offset,
                                "E_AUTHORITY_CONFLICT",
                                "established encrypted session cannot emit child records with inner record keys",
                                protocol=child.protocol,
                                session_key=key,
                                raw_sha256=child.raw_sha256,
                            )
                        )
                    survivors.append(chosen_session)
                else:
                    survivors.append(chosen_session)
                    survivors.extend(children)
            else:
                survivors.extend(children)

        # Replay is idempotent for every record key.  Any conflicting duplicate
        # rejects the whole collision group rather than retaining an arbitrary first.
        by_record_key: dict[tuple[Any, ...], list[_Candidate]] = {}
        for candidate in survivors:
            by_record_key.setdefault(_record_key(candidate.observation), []).append(candidate)
        unique_candidates: list[_Candidate] = []
        for key in sorted(by_record_key, key=repr):
            members = by_record_key[key]
            contents = {
                _canonical_json_bytes(member.observation) for member in members
            }
            if len(contents) == 1:
                unique_candidates.append(members[0])
                dedup_count += len(members) - 1
                continue
            for member in members:
                failures.append(
                    DBAdapterFailure(
                        member.source_path,
                        member.record_line,
                        member.byte_offset,
                        "E_AUTHORITY_CONFLICT",
                        "duplicate record key has conflicting observation contents",
                        protocol=member.protocol,
                        session_key=member.session_key,
                        raw_sha256=member.raw_sha256,
                    )
                )

        drafts: list[dict[str, Any]] = []
        candidate_by_draft: dict[str, _Candidate] = {}
        candidate_by_event_id: dict[str, _Candidate] = {}
        for candidate in unique_candidates:
            draft = self._build_draft(candidate)
            drafts.append(draft)
            candidate_by_draft[str(draft["draft_id"])] = candidate
            candidate_by_event_id[self.normalizer.assign_event_id(draft)] = candidate

        normalized = self.normalizer.normalize_batch(drafts)
        events: list[dict[str, Any]] = []
        emitted_observations: list[Mapping[str, Any]] = []
        emitted_draft_ids: set[str] = set()
        for failure in normalized.failures:
            candidate = candidate_by_draft.get(str(failure.draft_id)) if failure.draft_id else None
            failures.append(
                DBAdapterFailure(
                    candidate.source_path if candidate else "<normalizer>",
                    candidate.record_line if candidate else None,
                    candidate.byte_offset if candidate else None,
                    failure.code,
                    failure.message,
                    protocol=candidate.protocol if candidate else None,
                    session_key=candidate.session_key if candidate else None,
                    raw_sha256=candidate.raw_sha256 if candidate else None,
                )
            )
        for event in normalized.events:
            candidate = candidate_by_event_id.get(str(event.get("event_id")))
            if candidate is None:
                failures.append(
                    DBAdapterFailure(
                        "<adapter>", None, None, "E_CONTRACT_INVALID",
                        "normalized event could not be correlated to a typed-log record",
                    )
                )
                continue
            try:
                emitted_event = _json_compatible_copy(event)
            except DBAdapterError as exc:
                failures.append(
                    DBAdapterFailure(
                        candidate.source_path,
                        candidate.record_line,
                        candidate.byte_offset,
                        "E_CONTRACT_INVALID",
                        f"normalized event is not safe JSON: {exc.message}",
                        protocol=candidate.protocol,
                        session_key=candidate.session_key,
                        raw_sha256=candidate.raw_sha256,
                    )
                )
                continue
            if source_sentinels and _first_canary_hit_value(
                emitted_event, source_sentinels
            ) is not None:
                canary_hits += 1
                failures.append(
                    DBAdapterFailure(
                        candidate.source_path, candidate.record_line, candidate.byte_offset,
                        "E_CANARY_LEAK",
                        "canary sentinel appeared in emitted SecurityEvent",
                        protocol=candidate.protocol, session_key=candidate.session_key,
                        raw_sha256=candidate.raw_sha256,
                    )
                )
                continue
            events.append(emitted_event)
            emitted_observations.append(_metrics_observation(candidate, emitted_event))
            emitted_draft_ids.add(self._draft_id_for(candidate))

        accepted_sessions = {
            str(obs["db_session"]["session_key"])
            for obs in emitted_observations
            if isinstance(obs.get("db_session"), Mapping)
        }
        identity_invalid_count = sum(1 for failure in failures if failure.identity_invalid)
        unknown_candidates: set[str] = set()
        unknown_anon = 0
        for failure in failures:
            if failure.session_key is None:
                unknown_anon += 1
            elif failure.session_key not in accepted_sessions:
                unknown_candidates.add(failure.session_key)
        # ``C`` is the disjoint union of accepted session keys ``S_p`` and
        # uncovered/unknown session identities ``U``.  A rejected child whose
        # key still belongs to an accepted session is tracked by
        # ``identity_invalid_count`` but must not be counted again in ``U``.
        # Multiple rejected records claiming the same uncovered key likewise
        # contribute one unknown session identity.
        unknown_count = len(unknown_candidates) + unknown_anon
        metrics = compute_blind_metrics(
            emitted_observations,
            unknown_or_uncovered_count=unknown_count,
            identity_invalid_count=identity_invalid_count,
            analyzer_available=self.context.analyzer_available,
        )
        emitted_drafts = tuple(
            copy.deepcopy(draft)
            for draft in drafts
            if str(draft["draft_id"]) in emitted_draft_ids
        )
        return DBAdapterBatch(
            events=tuple(events),
            drafts=emitted_drafts,
            failures=tuple(failures),
            metrics=metrics,
            processed_records=(
                processed_records
                if processed_records is not None
                else len(candidates) + len(initial_failures)
            ),
            accepted_records=len(events),
            deduplicated_records=dedup_count,
            skipped_outside_window=skipped_window,
            identity_invalid_count=identity_invalid_count,
            canary_hit_count=canary_hits,
        )

    @staticmethod
    def _draft_id_for(candidate: _Candidate) -> str:
        basis = {
            "protocol": candidate.protocol,
            "record_key": list(_record_key(candidate.observation)),
            "observation": candidate.observation,
        }
        return str(uuid.uuid5(DB_FACT_NAMESPACE, _canonical_json_bytes(basis).decode("utf-8")))

    def _build_draft(self, candidate: _Candidate) -> dict[str, Any]:
        observation = candidate.observation
        binding = candidate.binding
        assert binding is not None
        protocol = str(observation["protocol"])
        timestamp_ns = int(observation["capture_ts_ns"])
        utc = self._utc_from_ns(timestamp_ns)
        fallback = binding.get("fallback")
        if isinstance(fallback, Mapping):
            tuple_value: dict[str, Any] | None = {
                "src_ip": fallback["orig_h"],
                "src_port": fallback["orig_p"],
                "dst_ip": fallback["resp_h"],
                "dst_port": fallback["resp_p"],
                "protocol": "tcp",
            }
            direction = "client_to_server"
        else:
            tuple_value = None
            direction = "unknown"

        fields: dict[str, dict[str, Any]] = {}
        raw_fields = observation.get("fields")
        if not isinstance(raw_fields, Mapping):
            raise DBAdapterError("E_CONTRACT_INVALID", "validated observation is missing fields")
        for name in sorted(raw_fields):
            cell = raw_fields[name]
            if not isinstance(cell, Mapping):
                raise DBAdapterError("E_CONTRACT_INVALID", f"field {name!r} is not an object")
            fields[name] = {
                "value": copy.deepcopy(cell.get("value")),
                "state": cell.get("state"),
                "source": "zeek",
                "derived": False,
                "reason_code": cell.get("reason_code"),
                "loss_window_pct": None,
            }

        raw_health = observation.get("health")
        raw_health = raw_health if isinstance(raw_health, Mapping) else {}
        capture_loss_pct = raw_health.get("capture_loss_pct")
        if capture_loss_pct is None:
            loss_domain = "unknown"
            loss_window_pct = None
        elif capture_loss_pct == 0:
            loss_domain = "none"
            loss_window_pct = 0.0
        else:
            loss_domain = "app"
            loss_window_pct = capture_loss_pct
        raw_reasons = raw_health.get("reason_codes")
        reason_codes = list(raw_reasons) if isinstance(raw_reasons, list) else []
        visibility = observation.get("visibility")
        engine_state = (
            "UNAVAILABLE"
            if not self.context.analyzer_available
            else ("DEGRADED" if visibility in {"analyzer_unavailable", "truncated", "capture_loss", "malformed"} else "RUNNING")
        )

        raw_ref = {
            "source_path": candidate.source_path,
            "record_line": candidate.record_line,
            "byte_offset": candidate.byte_offset,
            "raw_sha256": candidate.raw_sha256,
            "rotation_id": None,
            "rotation_state": "not_rotated",
        }
        draft = {
            "draft_id": self._draft_id_for(candidate),
            "event_kind": "protocol_observation",
            "producer": {
                "engine": "zeek",
                "engine_version": self.context.engine_version,
                "instance_id": binding["engine_id"],
                "binary_sha256": self.context.binary_sha256,
                "config_sha256": self.context.config_sha256,
            },
            "observed_at": {
                "start": utc,
                "end": utc,
                "utc": utc,
                "monotonic_ns": 0,
                "clock_offset_ms": 0.0,
                "precision": "microsecond",
            },
            "correlation": {
                "level": "L3",
                "algorithm": "community-id-v1",
                "seed": self.context.cid_seed,
                "community_id_source": "zeek_policy",
                "community_id": None,
                "direction": direction,
                "tuple": tuple_value,
                "instance_id": binding["engine_id"],
                "local_flow_id": binding["session_key"],
                "cid_split": "unknown",
                "level_reason": "asset_bucket_only",
                "time_delta_ms": None,
            },
            "fields": fields,
            "evidence_key": {
                "run_marker": self.context.run_marker,
                "community_id": None,
                "cid_seed": self.context.cid_seed,
                "direction": direction,
                "flow_time": {"start": utc, "end": utc},
                "local_flow_id": binding["session_key"],
            },
            "provenance": copy.deepcopy(self._provenance_base),
            "health": {
                "loss_domain": loss_domain,
                "loss_window_pct": loss_window_pct,
                "engine_state": engine_state,
                "clock_state": "ok",
                "evidence_status": "not_applicable",
                "reason_codes": reason_codes,
            },
            "raw_ref": raw_ref,
            "db_session": copy.deepcopy(dict(binding)),
        }
        return draft

    def process_observations(
        self,
        observations: Iterable[Mapping[str, Any]],
        *,
        source_path: str = "<memory>",
        window: tuple[int, int] | None = None,
        log_protocol: str | None = None,
    ) -> DBAdapterBatch:
        source = _safe_source_label(source_path)
        candidates = []
        initial_failures: list[DBAdapterFailure] = []
        processed = 0
        for index, observation in enumerate(observations, start=1):
            processed += 1
            if not isinstance(observation, Mapping):
                initial_failures.append(
                    DBAdapterFailure(
                        source, index, 0, "E_CONTRACT_INVALID",
                        "observation must be an object",
                        raw_sha256=_sha256_bytes(b"<non-object>"),
                    )
                )
                continue
            try:
                canonical = _json_compatible_copy(observation)
                raw_text = json.dumps(
                    canonical,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                )
                raw_bytes = raw_text.encode("utf-8")
            except (DBAdapterError, TypeError, ValueError, UnicodeError, RecursionError) as exc:
                code = exc.code if isinstance(exc, DBAdapterError) else "E_MALFORMED_RECORD"
                message = (
                    exc.message
                    if isinstance(exc, DBAdapterError)
                    else f"observation is not safe JSON: {exc}"
                )
                initial_failures.append(
                    DBAdapterFailure(
                        source,
                        index,
                        0,
                        code,
                        message,
                        raw_sha256=_sha256_bytes(b"<invalid-json>"),
                    )
                )
                continue
            candidates.append(
                (canonical, source, index, 0, _sha256_bytes(raw_bytes), raw_text)
            )
        return self._process_candidates(
            candidates,
            log_protocol=log_protocol,
            window=window,
            initial_failures=initial_failures,
            processed_records=processed,
        )

    def process_text(
        self,
        text: str,
        *,
        source_path: str = "<memory>",
        window: tuple[int, int] | None = None,
        log_path: str | None = None,
        log_protocol: str | None = None,
    ) -> DBAdapterBatch:
        if log_protocol is None:
            log_protocol = protocol_for_log_path(log_path or source_path)
        read = read_typed_log_text(
            text, source_path=source_path, canary_sentinels=self.context.canary_sentinels
        )
        candidates = [
            (
                line.observation,
                line.source_path,
                line.record_line,
                line.byte_offset,
                line.raw_sha256,
                line.raw_text,
            )
            for line in read.lines
        ]
        return self._process_candidates(
            candidates,
            log_protocol=log_protocol,
            window=window,
            initial_failures=read.failures,
            initial_canary_hits=read.canary_hit_count,
            processed_records=read.total_lines,
        )

    def process_bytes(
        self,
        data: bytes,
        *,
        source_path: str = "<memory>",
        window: tuple[int, int] | None = None,
        log_path: str | None = None,
        log_protocol: str | None = None,
    ) -> DBAdapterBatch:
        if log_protocol is None:
            log_protocol = protocol_for_log_path(log_path or source_path)
        read = read_typed_log_bytes(
            data, source_path=source_path, canary_sentinels=self.context.canary_sentinels
        )
        candidates = [
            (
                line.observation,
                line.source_path,
                line.record_line,
                line.byte_offset,
                line.raw_sha256,
                line.raw_text,
            )
            for line in read.lines
        ]
        return self._process_candidates(
            candidates,
            log_protocol=log_protocol,
            window=window,
            initial_failures=read.failures,
            initial_canary_hits=read.canary_hit_count,
            processed_records=read.total_lines,
        )

    def process_file(
        self,
        path: str | Path,
        *,
        window: tuple[int, int] | None = None,
        log_path: str | None = None,
        log_protocol: str | None = None,
    ) -> DBAdapterBatch:
        read = read_typed_log_file(path, canary_sentinels=self.context.canary_sentinels)
        file_path = Path(path)
        if log_protocol is None:
            log_protocol = protocol_for_log_path(log_path or file_path.name)
        candidates = [
            (
                line.observation,
                line.source_path,
                line.record_line,
                line.byte_offset,
                line.raw_sha256,
                line.raw_text,
            )
            for line in read.lines
        ]
        return self._process_candidates(
            candidates,
            log_protocol=log_protocol,
            window=window,
            initial_failures=read.failures,
            initial_canary_hits=read.canary_hit_count,
            processed_records=read.total_lines,
        )

    def process_observation(
        self,
        observation: Mapping[str, Any],
        *,
        source_path: str = "<memory>",
        record_line: int | None = 1,
        byte_offset: int | None = 0,
        raw_sha256: str | None = None,
        raw_bytes: bytes | None = None,
        log_path: str | None = None,
        log_protocol: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(observation, Mapping):
            raise DBAdapterError("E_CONTRACT_INVALID", "observation must be an object")
        if record_line is not None and (
            not isinstance(record_line, int)
            or isinstance(record_line, bool)
            or record_line < 0
        ):
            raise DBAdapterError(
                "E_CONTRACT_INVALID", "record_line must be a non-negative integer or null"
            )
        if byte_offset is not None and (
            not isinstance(byte_offset, int)
            or isinstance(byte_offset, bool)
            or byte_offset < 0
        ):
            raise DBAdapterError(
                "E_CONTRACT_INVALID", "byte_offset must be a non-negative integer or null"
            )
        if raw_bytes is not None and not isinstance(raw_bytes, (bytes, bytearray)):
            raise DBAdapterError(
                "E_CONTRACT_INVALID", "raw_bytes must be bytes when provided"
            )
        if raw_sha256 is not None and (
            not isinstance(raw_sha256, str) or SHA256_RE.fullmatch(raw_sha256) is None
        ):
            raise DBAdapterError(
                "E_CONTRACT_INVALID", "raw_sha256 must be a nonzero lowercase SHA-256"
            )
        if raw_sha256 is not None and raw_bytes is None:
            raise DBAdapterError(
                "E_CONTRACT_INVALID",
                "raw_sha256 requires raw_bytes so the digest can be verified",
            )
        canonical = _json_compatible_copy(observation)
        raw_text = json.dumps(
            canonical,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        raw_text_bytes = raw_text.encode("utf-8")
        if raw_bytes is not None:
            encoded = bytes(raw_bytes)
            if raw_sha256 is not None and raw_sha256 != _sha256_bytes(encoded):
                raise DBAdapterError(
                    "E_CONTRACT_INVALID",
                    "raw_sha256 does not match the supplied raw_bytes",
                )
            if _first_canary_hit(
                encoded, None, self.context.canary_sentinels
            ) is not None:
                raise DBAdapterError(
                    "E_CANARY_LEAK",
                    "canary sentinel appeared in supplied raw_bytes",
                )
            digest = raw_sha256 or _sha256_bytes(encoded)
        else:
            digest = _sha256_bytes(raw_text_bytes)
        source = _safe_source_label(source_path)
        if log_protocol is None:
            log_protocol = protocol_for_log_path(log_path or source_path)
        batch = self._process_candidates(
            [(canonical, source, record_line, byte_offset, digest, raw_text)],
            log_protocol=log_protocol,
            window=None,
            processed_records=1,
        )
        if batch.failures:
            first = batch.failures[0]
            raise DBAdapterError(first.code, first.message)
        if len(batch.events) != 1:
            raise DBAdapterError("E_CONTRACT_INVALID", "observation did not produce exactly one event")
        return batch.events[0]

    def process_line(
        self,
        line: bytes | bytearray | str,
        *,
        source_path: str = "<memory>",
        record_line: int = 1,
        byte_offset: int = 0,
        log_path: str | None = None,
        log_protocol: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(line, (bytes, bytearray)):
            raw_bytes = bytes(line)
        elif isinstance(line, str):
            try:
                raw_bytes = line.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise DBAdapterError("E_MALFORMED_RECORD", f"invalid Unicode scalar sequence: {exc}") from exc
        else:
            raise DBAdapterError("E_MALFORMED_RECORD", "typed log line must be bytes or str")
        if _first_canary_hit(
            raw_bytes, None, self.context.canary_sentinels
        ) is not None:
            raise DBAdapterError(
                "E_CANARY_LEAK",
                "canary sentinel appeared in typed log line bytes",
            )
        payload = bytes(raw_bytes).rstrip(b"\r\n")
        try:
            decoded_text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DBAdapterError("E_MALFORMED_RECORD", f"invalid UTF-8: {exc}") from exc
        observation = decode_typed_log_line(decoded_text)
        return self.process_observation(
            observation,
            source_path=source_path,
            record_line=record_line,
            byte_offset=byte_offset,
            raw_sha256=_sha256_bytes(payload),
            raw_bytes=payload,
            log_path=log_path,
            log_protocol=log_protocol,
        )

    def map_observation(self, observation: Mapping[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self.process_observation(observation, **kwargs)


# Descriptive alias for callers that prefer the full noun.
DatabaseAdapter = DBAdapter


__all__ = [
    "ALLOWED_LOG_PATHS",
    "DBAdapter",
    "DBAdapterBatch",
    "DBAdapterContext",
    "DBAdapterError",
    "DBAdapterFailure",
    "DatabaseAdapter",
    "TYPED_LOG_PATHS",
    "TypedLogLine",
    "TypedLogReadResult",
    "compute_blind_metrics",
    "decode_typed_log_line",
    "protocol_for_log_path",
    "read_typed_log_bytes",
    "read_typed_log_file",
    "read_typed_log_text",
]
