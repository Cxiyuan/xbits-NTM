"""Typed boundary objects for the Suricata adapter.

The adapter emits FactDraft records, never final SecurityEvent records: the
recorder, not Suricata, owns ``evidence_ref`` and PCAP offsets.  The frozen
FactDraft object is the adapter-to-normalize boundary defined by
``module-objects-v1.schema.json``.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

UTC_MICROSECOND_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
DIRECTIONS = ("client_to_server", "server_to_client", "unknown")
EVE_DIRECTION_ALIASES = {
    "to_server": "client_to_server",
    "to_client": "server_to_client",
}
PROTOCOLS = ("tcp", "udp", "icmp", "sctp", "other")
RULE_ACTIONS = ("alert", "drop", "reject", "pass")


def normalize_eve_direction(value: Any) -> str:
    """Normalize Suricata EVE direction values to the frozen canonical domain.

    Suricata 8 emits ``to_server`` and ``to_client`` in EVE records. The
    contract stores only ``client_to_server`` / ``server_to_client`` (or
    ``unknown`` when direction is unavailable). Invalid or missing values are
    collapsed to ``unknown`` so alert mapping can still fail closed.
    """

    if not isinstance(value, str):
        return "unknown"
    mapped = EVE_DIRECTION_ALIASES.get(value)
    if mapped is not None:
        return mapped
    if value in DIRECTIONS:
        return value
    return "unknown"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


_OFFSET_SUFFIX_RE = re.compile(r"(Z|[+-]\d{2}:?\d{2})$")


@dataclass(frozen=True)
class EveTimestamp:
    """One EVE timestamp with its original text and offset preserved.

    ``utc`` is the contract's normalized microsecond UTC form used by
    ``observed_at``/``evidence_key``; ``raw`` and ``offset`` keep the exact
    engine text so callers never lose the per-line timezone fact.
    """

    raw: str
    offset: str
    utc: str

    def as_dict(self) -> dict[str, str]:
        return {"raw": self.raw, "offset": self.offset, "utc": self.utc}


def parse_eve_timestamp(value: Any) -> EveTimestamp:
    """Parse a Suricata EVE timestamp using its actual per-line offset.

    Suricata may emit UTC (``+0000`` on this image) or a local offset such as
    ``+0800``; neither is assumed.  The raw string and original offset are
    retained and only the normalized value is converted to UTC.
    """

    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty string")
    raw = value
    text = value.strip()
    match = _OFFSET_SUFFIX_RE.search(text)
    if match is None:
        raise ValueError(f"timestamp must carry an explicit timezone: {value!r}")
    suffix = match.group(1)
    if suffix == "Z":
        offset = "+0000"
    elif ":" in suffix:
        offset = suffix.replace(":", "")
    else:
        offset = suffix
    utc = utc_microseconds(text)
    return EveTimestamp(raw=raw, offset=offset, utc=utc)


def utc_microseconds(value: str) -> str:
    """Normalize an ISO-8601 timestamp to the contract's UTC microsecond form."""

    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"timestamp is not ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must carry an explicit timezone: {value!r}")
    return parsed.astimezone(timezone.utc).strftime(UTC_MICROSECOND_FORMAT)


def parse_utc_microseconds(value: str) -> datetime:
    try:
        parsed = datetime.strptime(value, UTC_MICROSECOND_FORMAT)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"timestamp is not UTC microseconds: {value!r}") from exc
    return parsed.replace(tzinfo=timezone.utc)


def stable_draft_id(*parts: object) -> str:
    """Return a deterministic UUIDv5 for an adapter fact."""

    name = "item63/suricata/" + "|".join(str(part) for part in parts)
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


@dataclass(frozen=True)
class ParseFailure:
    """One line or record that could not be converted into contract data."""

    source: str
    line_no: int
    message: str
    raw_sha256: str | None = None
    kind: str = "parse"

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "line_no": self.line_no,
            "kind": self.kind,
            "message": self.message,
            "raw_sha256": self.raw_sha256,
        }


@dataclass(frozen=True)
class RuleIdentity:
    """Frozen identity for one loaded Suricata rule."""

    sid: int
    rev: int
    action: str
    noalert: bool
    message: str | None = None
    source_path: str | None = None
    line_no: int | None = None
    raw_sha256: str | None = None
    rule_set_id: str | None = None

    def key(self) -> tuple[int, int]:
        return (self.sid, self.rev)

    def as_dict(self) -> dict[str, Any]:
        return {
            "sid": self.sid,
            "rev": self.rev,
            "action": self.action,
            "noalert": self.noalert,
            "message": self.message,
            "source_path": self.source_path,
            "line_no": self.line_no,
            "raw_sha256": self.raw_sha256,
            "rule_set_id": self.rule_set_id,
        }


@dataclass(frozen=True)
class RuleLoadReport:
    """Parsed Suricata rule-load trace with deterministic identities."""

    source: str
    loaded_files: tuple[str, ...] = ()
    rules_loaded: int | None = None
    rules_failed: int | None = None
    errors: tuple[str, ...] = ()
    identities: tuple[RuleIdentity, ...] = ()
    parse_failures: tuple[ParseFailure, ...] = ()
    total_lines: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "loaded_files": list(self.loaded_files),
            "rules_loaded": self.rules_loaded,
            "rules_failed": self.rules_failed,
            "errors": list(self.errors),
            "identities": [item.as_dict() for item in self.identities],
            "parse_failures": [item.as_dict() for item in self.parse_failures],
            "total_lines": self.total_lines,
        }


@dataclass(frozen=True)
class StatsSnapshot:
    """One Suricata stats snapshot with flattened integer counters."""

    source: str
    timestamp: str | None
    counters: Mapping[str, int]

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "timestamp": self.timestamp,
            "counters": dict(sorted(self.counters.items())),
        }


@dataclass(frozen=True)
class StatsReadResult:
    snapshots: tuple[StatsSnapshot, ...]
    parse_failures: tuple[ParseFailure, ...]
    total_lines: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "snapshots": [item.as_dict() for item in self.snapshots],
            "parse_failures": [item.as_dict() for item in self.parse_failures],
            "total_lines": self.total_lines,
        }


@dataclass(frozen=True)
class ConfigCheck:
    path: str
    expected: Any
    actual: Any
    ok: bool

    def as_dict(self) -> dict[str, Any]:
        return {"path": self.path, "expected": self.expected, "actual": self.actual, "ok": self.ok}


@dataclass(frozen=True)
class ConfigVerification:
    source: str
    checks: tuple[ConfigCheck, ...]

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(check.ok for check in self.checks)

    @property
    def failures(self) -> tuple[ConfigCheck, ...]:
        return tuple(check for check in self.checks if not check.ok)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "ok": self.ok,
            "checks": [check.as_dict() for check in self.checks],
        }


@dataclass(frozen=True)
class SignatureHit:
    """Suricata alert fact with rule identity preserved explicitly."""

    draft_id: str
    sid: int
    rev: int
    action: str
    noalert: bool
    rule_set_id: str
    enabled_list_sha256: str
    load_set_sha256: str
    signature: str | None
    category: str | None
    severity: int | None
    producer: Mapping[str, Any]
    observed_at: Mapping[str, Any]
    correlation: Mapping[str, Any]
    fields: Mapping[str, Mapping[str, Any]]
    evidence_key: Mapping[str, Any]
    provenance: Mapping[str, Any]
    health: Mapping[str, Any]
    raw_ref: Mapping[str, Any]

    def to_fact_draft(self) -> dict[str, Any]:
        provenance = dict(self.provenance)
        provenance["signature"] = {
            "sid": self.sid,
            "rev": self.rev,
            "action": self.action,
            "noalert": self.noalert,
            "signature": self.signature,
            "category": self.category,
            "severity": self.severity,
        }
        return {
            "draft_id": self.draft_id,
            "event_kind": "signature_hit",
            "producer": dict(self.producer),
            "observed_at": dict(self.observed_at),
            "correlation": dict(self.correlation),
            "fields": {name: dict(state) for name, state in self.fields.items()},
            "evidence_key": dict(self.evidence_key),
            "provenance": provenance,
            "health": dict(self.health),
            "raw_ref": dict(self.raw_ref),
        }


@dataclass(frozen=True)
class ProtocolObservation:
    """Suricata protocol fact, limited to fields Suricata may establish."""

    draft_id: str
    producer: Mapping[str, Any]
    observed_at: Mapping[str, Any]
    correlation: Mapping[str, Any]
    fields: Mapping[str, Mapping[str, Any]]
    evidence_key: Mapping[str, Any]
    provenance: Mapping[str, Any]
    health: Mapping[str, Any]
    raw_ref: Mapping[str, Any]

    def to_fact_draft(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "event_kind": "protocol_observation",
            "producer": dict(self.producer),
            "observed_at": dict(self.observed_at),
            "correlation": dict(self.correlation),
            "fields": {name: dict(state) for name, state in self.fields.items()},
            "evidence_key": dict(self.evidence_key),
            "provenance": dict(self.provenance),
            "health": dict(self.health),
            "raw_ref": dict(self.raw_ref),
        }


@dataclass(frozen=True)
class MappedEveResult:
    source: str
    signature_hits: tuple[SignatureHit, ...]
    observations: tuple[ProtocolObservation, ...]
    parse_failures: tuple[ParseFailure, ...]
    total_lines: int
    ignored_lines: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "signature_hits": [item.to_fact_draft() for item in self.signature_hits],
            "observations": [item.to_fact_draft() for item in self.observations],
            "parse_failures": [item.as_dict() for item in self.parse_failures],
            "total_lines": self.total_lines,
            "ignored_lines": self.ignored_lines,
        }
