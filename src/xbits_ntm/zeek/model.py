"""Deterministic value objects shared by the Zeek adapter."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable, Mapping

FIELD_STATES = frozenset({"present", "absent", "not_observed", "not_applicable"})
OBSERVED_STATES = frozenset({"complete", "partial", "unavailable"})


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_utc_microseconds(epoch_seconds: Any) -> str:
    """Render a Zeek ``time`` value as a contract-format UTC microsecond string."""

    if epoch_seconds is None:
        raise ValueError("timestamp is unset")
    try:
        value = Decimal(str(epoch_seconds))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"invalid Zeek timestamp {epoch_seconds!r}") from exc
    whole = int(value)
    micros = int((value - whole) * Decimal(1_000_000))
    if micros < 0:
        whole -= 1
        micros += 1_000_000
    moment = datetime.fromtimestamp(whole, tz=timezone.utc).replace(microsecond=micros)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True)
class RawRecordRef:
    """Stable anchor back to an engine record."""

    engine: str
    instance_id: str
    source_path: str
    rotation_state: str
    rotation_id: str | None
    record_line: int
    byte_offset: int
    raw_sha256: str

    def to_json(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "instance_id": self.instance_id,
            "source_path": self.source_path,
            "rotation_state": self.rotation_state,
            "rotation_id": self.rotation_id,
            "record_line": self.record_line,
            "byte_offset": self.byte_offset,
            "raw_sha256": self.raw_sha256,
        }


@dataclass(frozen=True)
class BadLine:
    """A record that could not be decoded without guessing."""

    line_number: int
    byte_offset: int
    reason: str
    detail: str
    raw_sha256: str

    def to_json(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "byte_offset": self.byte_offset,
            "reason": self.reason,
            "detail": self.detail,
            "raw_sha256": self.raw_sha256,
        }


@dataclass(frozen=True)
class ZeekRecord:
    """One decoded Zeek ASCII data row."""

    log_path: str
    line_number: int
    byte_offset: int
    values: Mapping[str, Any]
    raw_sha256: str

    def get(self, name: str, default: Any = None) -> Any:
        return self.values.get(name, default)

    def raw_ref(
        self,
        *,
        instance_id: str,
        source_path: str,
        rotation_state: str = "not_rotated",
        rotation_id: str | None = None,
    ) -> RawRecordRef:
        return RawRecordRef(
            engine="zeek",
            instance_id=instance_id,
            source_path=source_path,
            rotation_state=rotation_state,
            rotation_id=rotation_id,
            record_line=self.line_number,
            byte_offset=self.byte_offset,
            raw_sha256=self.raw_sha256,
        )


@dataclass(frozen=True)
class ZeekLog:
    """A decoded Zeek log, including its completeness and parse failures."""

    requested_path: str
    log_path: str | None
    source_path: str
    instance_id: str
    fields: tuple[str, ...]
    separator: str
    records: tuple[ZeekRecord, ...]
    bad_lines: tuple[BadLine, ...]
    opened_at: str | None
    closed_at: str | None
    complete: bool
    incomplete_reason: str | None
    rotation_state: str = "not_rotated"
    rotation_id: str | None = None

    @property
    def attempts(self) -> int:
        return len(self.records) + len(self.bad_lines)

    @property
    def failures(self) -> int:
        return len(self.bad_lines)

    @property
    def failure_ratio(self) -> float | None:
        return None if self.attempts == 0 else self.failures / self.attempts

    def raw_ref_for(self, record: ZeekRecord) -> RawRecordRef:
        return record.raw_ref(
            instance_id=self.instance_id,
            source_path=self.source_path,
            rotation_state=self.rotation_state,
            rotation_id=self.rotation_id,
        )


@dataclass(frozen=True)
class ZeekLogSet:
    """All required logs for one Zeek instance."""

    instance_id: str
    logs: Mapping[str, tuple[ZeekLog, ...]]
    missing: tuple[str, ...]

    def iter_logs(self) -> Iterable[ZeekLog]:
        for group in self.logs.values():
            yield from group

    def iter_records(self, path: str) -> Iterable[tuple[ZeekLog, ZeekRecord]]:
        for log in self.logs.get(path, ()):
            for record in log.records:
                yield log, record

    @property
    def bad_line_count(self) -> int:
        return sum(len(log.bad_lines) for log in self.iter_logs())

    @property
    def incomplete_logs(self) -> tuple[ZeekLog, ...]:
        return tuple(log for log in self.iter_logs() if not log.complete)

    def to_parse_health(
        self,
        *,
        sampled_at: str,
        sample_interval_ms: int | None,
        run_marker: str,
        epoch: int,
    ) -> "ParseHealth":
        return ParseHealth.from_log_set(
            self,
            sampled_at=sampled_at,
            sample_interval_ms=sample_interval_ms,
            run_marker=run_marker,
            epoch=epoch,
        )


@dataclass(frozen=True)
class ParseHealth:
    """A metrics-schema-shaped parse_failures group plus Zeek health reasons."""

    group: Mapping[str, Any]
    health_reason_codes: tuple[str, ...]

    @classmethod
    def from_log_set(
        cls,
        log_set: ZeekLogSet,
        *,
        sampled_at: str,
        sample_interval_ms: int | None,
        run_marker: str,
        epoch: int,
    ) -> "ParseHealth":
        parsers: list[dict[str, Any]] = []
        health_reasons: list[str] = []
        failures_total = 0
        incomplete = False
        unavailable = False
        for path in sorted(log_set.logs):
            for log in log_set.logs[path]:
                reason_counts: dict[str, int] = {}
                if log.failures:
                    reason_counts["M_PARSE_FAILURES"] = log.failures
                    health_reasons.append("R_DERIVED_UNAVAILABLE")
                    failures_total += log.failures
                if not log.complete:
                    incomplete = True
                    health_reasons.append("R_CAPTURE_STARTED_MIDWAY")
                    if not log.records:
                        unavailable = True
                parsers.append(
                    {
                        "protocol": log.log_path or log.requested_path,
                        "parser": "zeek",
                        "attempts": log.attempts,
                        "failures": log.failures,
                        "ratio": log.failure_ratio,
                        "reason_counts": reason_counts,
                    }
                )
        for missing in log_set.missing:
            parsers.append(
                {
                    "protocol": missing,
                    "parser": "zeek",
                    "attempts": None,
                    "failures": None,
                    "ratio": None,
                    "reason_counts": {},
                }
            )
            health_reasons.append("R_ENGINE_UNAVAILABLE")
            unavailable = True

        if not parsers:
            parsers.append(
                {
                    "protocol": "zeek",
                    "parser": "zeek",
                    "attempts": 0,
                    "failures": 0,
                    "ratio": None,
                    "reason_counts": {},
                }
            )
            unavailable = True

        reasons: list[str] = []
        if failures_total:
            reasons.append("M_PARSE_FAILURES")
        if unavailable or log_set.missing:
            reasons.append("M_PARSER_UNAVAILABLE")
        if incomplete and "M_PARSE_FAILURES" not in reasons:
            reasons.append("M_PARSE_FAILURES")
        if sample_interval_ms is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        observed_state = "unavailable" if unavailable else ("partial" if reasons else "complete")
        group = {
            "source": "zeek",
            "sampled_at": sampled_at,
            "sample_interval_ms": sample_interval_ms,
            "observed_state": observed_state,
            "reason_codes": reasons,
            "run_marker": run_marker,
            "epoch": epoch,
            "parsers": parsers,
        }
        return cls(group=group, health_reason_codes=tuple(dict.fromkeys(health_reasons)))


@dataclass(frozen=True)
class FieldState:
    """A contract FieldState with deterministic JSON projection."""

    value: Any
    state: str
    source: str
    derived: bool
    reason_code: str | None
    loss_window_pct: float | None
    derivation_ref: str | None = None

    def to_json(self) -> dict[str, Any]:
        payload = {
            "value": self.value,
            "state": self.state,
            "source": self.source,
            "derived": self.derived,
            "reason_code": self.reason_code,
            "loss_window_pct": self.loss_window_pct,
        }
        if self.derivation_ref is not None:
            payload["derivation_ref"] = self.derivation_ref
        return payload


@dataclass(frozen=True)
class CommunityIdPolicy:
    """Resolved Zeek Community ID policy binding."""

    state: str
    source: str
    seed: int
    policy_path: str
    script_sha256: str | None
    reason_code: str | None
    loaded: bool

    @property
    def usable(self) -> bool:
        return self.loaded and self.state == "present" and self.reason_code is None

    def to_json(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "source": self.source,
            "seed": self.seed,
            "policy_path": self.policy_path,
            "script_sha256": self.script_sha256,
            "reason_code": self.reason_code,
            "loaded": self.loaded,
        }


@dataclass(frozen=True)
class SessionFact:
    """Merged Zeek session plus protocol observations."""

    uid: str
    started_at: str | None
    tuple: Mapping[str, Any]
    fields: Mapping[str, FieldState]
    protocols: tuple[str, ...]
    raw_ref: RawRecordRef
    health_reason_codes: tuple[str, ...]
    complete: bool
    community_id: str | None
    community_id_source: str
    community_id_state: str
    capture_loss: Any = None

    def finding_conclusion(self) -> str:
        """Only a complete session may support a normal business finding."""

        return "TRUE" if self.complete else "UNDETERMINED"

    def to_json(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "started_at": self.started_at,
            "tuple": dict(self.tuple),
            "fields": {name: state.to_json() for name, state in sorted(self.fields.items())},
            "protocols": list(self.protocols),
            "raw_ref": self.raw_ref.to_json(),
            "health_reason_codes": list(self.health_reason_codes),
            "complete": self.complete,
            "community_id": self.community_id,
            "community_id_source": self.community_id_source,
            "community_id_state": self.community_id_state,
            "capture_loss": None if self.capture_loss is None else self.capture_loss.to_json(),
        }

