"""Unified timeline/evidence record helper utilities (r3 + r3.1 K2).

HELPER/TOOL ONLY: these Python functions are offline utility/test helpers.
They are NOT K2 acceptance evidence, do NOT establish K2 verification, and
AC-K-28 remains unverified.  Passing the offline vectors below never claims a
runtime K2/AC-K-28 pass.

This module lives outside ``xbits.event.v1``: the event envelope keeps its 16
required fields and optional capture block.  Timeline records carry four
independent time fields, authoritative capture_ts, engine event_ts (nDPI ms
floor bucket), diagnostic process/delivery times, candidate frame sets and the
community_id + capture_ts + canonical five-tuple alignment key.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_FLOOR
from typing import Any, Iterable, Mapping, Sequence

UTC_NS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z$")
OFFSET_RE = re.compile(r"^[+-]\d{4}$")

TP_STATUS_TS_SOFTWARE = 0x20000000
TP_STATUS_TS_RAW_HARDWARE = 0x80000000
TP_STATUS_TS_SYS_HARDWARE = 0x40000000
TP_STATUS_TS_PHCDRIFT = 0x10000000

TIMESTAMP_SOURCES = ("SW", "HW", "fallback")
PRECISION_STEP_NS = {"ns": 1, "us": 1000, "ms": 1000000}
PRECISION_DIGITS = {"ns": 9, "us": 6, "ms": 3}

TIMELINE_STATES = ("present", "missing", "unknown", "not_observed")
FORBIDDEN_SENTINELS = (
    "1970-01-01T00:00:00Z",
    "0001-01-01T00:00:00Z",
    "9999-12-31T23:59:59Z",
    "0",
    "0.0",
    "-1",
    "unknown",
    "N/A",
)

FOUR_TIMES = (
    ("capture", "capture_ts_utc_ns", "capture_ts_state", "capture_ts_reason_code"),
    ("event", "event_ts_utc_ns", "event_ts_state", "event_ts_reason_code"),
    ("process", "process_ts_utc_ns", "process_ts_state", "process_ts_reason_code"),
    ("delivery", "delivery_ts_utc_ns", "delivery_ts_state", "delivery_ts_reason_code"),
)
ALLOWED_TIME_REASONS = {
    "capture": frozenset({"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING", "R_CAPTURE_LOSS", "R_MALFORMED_RECORD"}),
    "event": frozenset({"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING", "R_ANALYZER_UNAVAILABLE", "R_CAPTURE_LOSS", "R_MALFORMED_RECORD"}),
    "process": frozenset({"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING", "R_ANALYZER_UNAVAILABLE", "R_MALFORMED_RECORD"}),
    "delivery": frozenset({"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING", "R_OBJECT_MISSING", "R_MALFORMED_RECORD"}),
}
# r3 active registry codes only; retired codes (for example
# R_HEADER_REDACTION_FAILED / R_FILE_CONTENT_DECISION_PENDING) must never be
# accepted as timeline reasons.  The normalizer registry performs the same
# active/retired enforcement for event fields.
TIMELINE_ACTIVE_REASON_CODES = frozenset().union(*ALLOWED_TIME_REASONS.values())
TIMELINE_RETIRED_REASON_CODES = frozenset(
    {"R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"}
)
WALLCLOCK_EXCLUDED_SOURCES = frozenset(
    {
        "suricata.stats.timestamp",
        "suricata.stats",
        "zeek.packet_filter.ts",
        "zeek.packet_filter",
        "stats.timestamp",
        "packet_filter.ts",
        "processing_completion",
        "processing_completion_timestamp",
    }
)
ENGINE_EVENT_TS_SOURCES = {
    "ndpi": frozenset({"ndpi_first_seen_ms_floor"}),
    "suricata": frozenset({"suricata_eve_timestamp"}),
    "zeek": frozenset({"zeek_epoch"}),
}
ALLOWED_CAPTURE_TS_SOURCES = frozenset({"pcap_frame"})
PROCESS_TIME_SOURCE_ALIASES = frozenset(
    {
        "process_ts",
        "processing_ts",
        "process_ts_utc_ns",
        "processing_time",
        "processing_completion",
        "processing_completion_timestamp",
        "delivery_ts",
        "gateway_ts",
        "inferred_event_ts",
        "worker_clock",
        "worker_time",
        "stats_wallclock",
    }
)
TP_STATUS_SOURCE_MASK = (
    TP_STATUS_TS_SOFTWARE
    | TP_STATUS_TS_RAW_HARDWARE
    | TP_STATUS_TS_SYS_HARDWARE
    | TP_STATUS_TS_PHCDRIFT
)


@dataclass(frozen=True)
class PrecisionMeta:
    precision: str
    precision_step_ns: int
    precision_fraction_digits: int
    precision_tail_zero_digits: int
    precision_evidence: str | None = None

    def to_mapping(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "precision": self.precision,
            "precision_step_ns": self.precision_step_ns,
            "precision_fraction_digits": self.precision_fraction_digits,
            "precision_tail_zero_digits": self.precision_tail_zero_digits,
        }
        if self.precision_evidence is not None:
            result["precision_evidence"] = self.precision_evidence
        return result


def validate_precision(meta: PrecisionMeta | Mapping[str, Any]) -> None:
    if isinstance(meta, Mapping):
        try:
            meta = PrecisionMeta(
                precision=meta["precision"],
                precision_step_ns=meta["precision_step_ns"],
                precision_fraction_digits=meta["precision_fraction_digits"],
                precision_tail_zero_digits=meta["precision_tail_zero_digits"],
                precision_evidence=meta.get("precision_evidence"),
            )
        except KeyError as exc:
            raise ValueError(f"precision metadata is missing {exc.args[0]}") from exc
    step = PRECISION_STEP_NS.get(meta.precision)
    if step is None:
        raise ValueError(f"precision enum invalid: {meta.precision!r}")
    if meta.precision_step_ns != step:
        raise ValueError(f"precision_step_ns={meta.precision_step_ns} want {step} for {meta.precision}")
    digits = PRECISION_DIGITS[meta.precision]
    if meta.precision_fraction_digits != digits:
        raise ValueError(
            f"precision_fraction_digits={meta.precision_fraction_digits} want {digits} for {meta.precision}"
        )
    if not 0 <= meta.precision_tail_zero_digits <= digits:
        raise ValueError(f"precision_tail_zero_digits out of range: {meta.precision_tail_zero_digits}")


def timestamp_source_from_tp_status(tp_status: int | None) -> str:
    if not isinstance(tp_status, int) or isinstance(tp_status, bool):
        raise ValueError("tp_status is required to derive timestamp_source")
    if tp_status < 0 or tp_status > 0xFFFFFFFF:
        raise ValueError(f"tp_status is outside the 32-bit mask: {tp_status!r}")
    if tp_status & TP_STATUS_SOURCE_MASK == 0:
        raise ValueError(f"tp_status has no known timestamp source bit: 0x{tp_status:x}")
    hw = tp_status & (TP_STATUS_TS_RAW_HARDWARE | TP_STATUS_TS_PHCDRIFT) != 0
    sys_hw = tp_status & TP_STATUS_TS_SYS_HARDWARE != 0
    sw = tp_status & TP_STATUS_TS_SOFTWARE != 0
    classes = sum((hw, sys_hw, sw))
    if classes > 1:
        raise ValueError(f"conflicting tp_status source bits 0x{tp_status:x}")
    if hw:
        return "HW"
    if sys_hw:
        return "fallback"
    if sw:
        return "SW"
    raise ValueError(f"tp_status has no known timestamp source bit: 0x{tp_status:x}")


def validate_capture_timestamp_source(timestamp_source: str, tp_status: int | None) -> None:
    if timestamp_source not in TIMESTAMP_SOURCES:
        raise ValueError(f"timestamp_source invalid: {timestamp_source!r}")
    if tp_status is None:
        raise ValueError("missing tp_status: timestamp_source cannot be bound")
    derived = timestamp_source_from_tp_status(tp_status)
    if timestamp_source == "HW" and derived != "HW":
        raise ValueError("HW claimed without TPACKET_V3 hardware tp_status bit")
    if timestamp_source != derived:
        raise ValueError(
            f"timestamp_source {timestamp_source} conflicts with tp_status-derived {derived}"
        )


def is_excluded_stats_wallclock(source: Any) -> bool:
    """Return True for engine stats/packet-filter wall clocks excluded from packet alignment."""

    if not isinstance(source, str):
        return False
    lowered = source.strip().lower()
    if lowered in WALLCLOCK_EXCLUDED_SOURCES:
        return True
    return any(token in lowered for token in ("stats.timestamp", "packet_filter"))


def format_utc_ns(epoch_ns: int) -> str:
    if not isinstance(epoch_ns, int) or isinstance(epoch_ns, bool):
        raise ValueError("epoch_ns must be an integer")
    seconds, nanos = divmod(epoch_ns, 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=nanos // 1000)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + f".{nanos:09d}Z"


def parse_utc_ns(value: str) -> int:
    if not isinstance(value, str) or UTC_NS_RE.fullmatch(value) is None:
        raise ValueError(f"timestamp must be UTC+ns: {value!r}")
    try:
        parsed = datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f"invalid UTC+ns timestamp {value!r}") from exc
    nanos_part = int(value[20:29])
    return int(parsed.timestamp()) * 1_000_000_000 + nanos_part


def floor_to_millisecond(ts_ns: int) -> int:
    if ts_ns < 0:
        return -((-ts_ns + 999_999) // 1_000_000)
    return ts_ns // 1_000_000


def normalize_ndpi_epoch_ms_floor(raw: Any) -> tuple[str, str, int]:
    """Normalize nDPI first_seen/last_seen epoch seconds to its ms-floor bucket."""

    text = str(raw)
    try:
        value = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError(f"invalid nDPI epoch timestamp {raw!r}") from exc
    if not value.is_finite():
        raise ValueError(f"invalid nDPI epoch timestamp {raw!r}")
    ns = int((value * Decimal(1_000_000_000)).to_integral_value(rounding=ROUND_FLOOR))
    bucket_ms = floor_to_millisecond(ns)
    return format_utc_ns(bucket_ms * 1_000_000), text, bucket_ms


def normalize_suricata_eve(raw: str) -> tuple[str, str]:
    if not isinstance(raw, str) or not raw:
        raise ValueError("Suricata timestamp is missing")
    raw_offset = raw[-5:] if OFFSET_RE.fullmatch(raw[-5:] or "") else ""
    candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"invalid Suricata EVE timestamp {raw!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"Suricata EVE timestamp lacks an explicit offset: {raw!r}")
    nanos = int(parsed.strftime("%f")) * 1000
    seconds = int(parsed.timestamp())
    # adjust because timestamp() includes microseconds
    seconds_only = int(parsed.replace(microsecond=0).timestamp())
    if not raw_offset:
        offset = parsed.utcoffset()
        total_minutes = int(offset.total_seconds() // 60) if offset is not None else 0
        sign = "+" if total_minutes >= 0 else "-"
        total_minutes = abs(total_minutes)
        raw_offset = f"{sign}{total_minutes // 60:02d}{total_minutes % 60:02d}"
    return format_utc_ns(seconds_only * 1_000_000_000 + nanos), raw_offset


def normalize_zeek_epoch(raw: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise ValueError("Zeek timestamp is missing")
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise ValueError(f"invalid Zeek epoch timestamp {raw!r}") from exc
    if not value.is_finite():
        raise ValueError(f"invalid Zeek epoch timestamp {raw!r}")
    # Zeek precision is microseconds; truncate ns digits to zero.
    micros = int((value * Decimal(1_000_000)).to_integral_value(rounding=ROUND_FLOOR))
    return format_utc_ns(micros * 1000)


@dataclass(frozen=True)
class FrameTime:
    frame: int
    ts_ns: int
    flow: str
    frame_fingerprint_sha256: str | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "FrameTime":
        ts = value.get("ts_ns")
        if ts is None and "capture_ts_utc_ns" in value:
            ts = parse_utc_ns(str(value["capture_ts_utc_ns"]))
        if not isinstance(ts, int) or isinstance(ts, bool):
            raise ValueError("frame timestamp is missing")
        frame = value.get("frame", value.get("frame_seq"))
        if not isinstance(frame, int) or isinstance(frame, bool):
            raise ValueError("frame sequence is missing")
        flow = value.get("flow", value.get("five_tuple"))
        if not isinstance(flow, str) or not flow:
            raise ValueError("frame flow key is missing")
        fingerprint = value.get("frame_fingerprint_sha256")
        if fingerprint is not None and (
            not isinstance(fingerprint, str)
            or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
        ):
            raise ValueError("frame fingerprint must be a lowercase SHA-256")
        return cls(
            frame=frame,
            ts_ns=ts,
            flow=flow,
            frame_fingerprint_sha256=fingerprint,
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "frame": self.frame,
            "ts_ns": self.ts_ns,
            "capture_ts_utc_ns": format_utc_ns(self.ts_ns),
            "flow": self.flow,
            "frame_fingerprint_sha256": self.frame_fingerprint_sha256,
        }


def candidate_frames_for_ms(
    frames: Iterable[FrameTime | Mapping[str, Any]], bucket_ms: int, flow_key: str
) -> tuple[FrameTime, ...]:
    start = bucket_ms * 1_000_000
    end = start + 1_000_000
    result: list[FrameTime] = []
    for item in frames:
        frame = item if isinstance(item, FrameTime) else FrameTime.from_mapping(item)
        if frame.flow != flow_key:
            continue
        if start <= frame.ts_ns < end:
            result.append(frame)
    return tuple(sorted(result, key=lambda frame: (frame.ts_ns, frame.frame)))


def select_bucket_frames(
    frames: Iterable[FrameTime | Mapping[str, Any]], bucket_ms: int, flow_key: str
) -> dict[str, Any]:
    candidates = candidate_frames_for_ms(frames, bucket_ms, flow_key)
    if not candidates:
        return {
            "candidate_set": [],
            "first": None,
            "last": None,
            "unique": False,
        }
    return {
        "candidate_set": list(candidates),
        "first": candidates[0],
        "last": candidates[-1],
        "unique": len(candidates) == 1,
    }


def resolve_bucket_disambiguation(
    frames: Iterable[FrameTime | Mapping[str, Any]],
    bucket_ms: int,
    flow_key: str,
    *,
    replay_id: str | None = None,
) -> dict[str, Any]:
    """Resolve one half-open ms bucket into retained candidates plus first/last frames.

    All frames must belong to ``flow_key`` and fall in ``[bucket_ms, bucket_ms+1)``.
    When more than one candidate exists the selection is explicitly non-unique;
    callers must keep the full candidate set and the frame sequence/fingerprint
    identity instead of pretending the bucket identifies one packet.
    """

    selection = select_bucket_frames(frames, bucket_ms, flow_key)
    candidate_set = [
        frame.to_mapping() for frame in selection["candidate_set"]
    ]
    if replay_id is not None:
        if not isinstance(replay_id, str) or not replay_id:
            raise ValueError("replay_id must be a non-empty string")
        for candidate in candidate_set:
            fingerprint = candidate.get("frame_fingerprint_sha256")
            if not isinstance(fingerprint, str):
                raise ValueError(
                    "replay_id requires frame_fingerprint_sha256 for every candidate frame"
                )
            logical_frame_key(replay_id, int(candidate["frame"]), fingerprint)
            candidate["replay_id"] = replay_id
    return {
        "bucket_ms": bucket_ms,
        "bucket_start_ns": bucket_ms * 1_000_000,
        "bucket_end_ns": (bucket_ms + 1) * 1_000_000,
        "flow_key": flow_key,
        "candidate_set": candidate_set,
        "first": candidate_set[0] if candidate_set else None,
        "last": candidate_set[-1] if candidate_set else None,
        "unique": selection["unique"],
    }


def logical_frame_key(replay_id: str, frame_seq: int, frame_fingerprint_sha256: str) -> tuple[str, int, str]:
    if not replay_id or not isinstance(frame_seq, int) or frame_seq < 0:
        raise ValueError("logical frame key requires replay_id and nonnegative frame_seq")
    if not isinstance(frame_fingerprint_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", frame_fingerprint_sha256) is None:
        raise ValueError("logical frame key requires a lowercase SHA-256 fingerprint")
    return (replay_id, frame_seq, frame_fingerprint_sha256)


def cross_replay_matches(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Cross-replay equality uses only runtime_id/frame_seq/fingerprint, never absolute capture_ts."""

    left_key = logical_frame_key(
        str(left.get("replay_id")),
        left.get("frame_seq"),
        str(left.get("frame_fingerprint_sha256")),
    )
    right_key = logical_frame_key(
        str(right.get("replay_id")),
        right.get("frame_seq"),
        str(right.get("frame_fingerprint_sha256")),
    )
    return left_key == right_key


def _time_state(value: Any, state: Any, reason: Any, allowed: frozenset[str]) -> list[str]:
    errors: list[str] = []
    if state not in TIMELINE_STATES:
        errors.append(f"K2_TIME_STATE_INVALID:{state!r}")
        return errors
    if state == "present":
        if not isinstance(value, str) or UTC_NS_RE.fullmatch(value) is None:
            errors.append("K2_TIME_PRESENT_INVALID")
        else:
            try:
                parse_utc_ns(value)
            except ValueError:
                errors.append("K2_TIME_PRESENT_INVALID")
        if reason is not None:
            errors.append("K2_TIME_PRESENT_HAS_REASON")
        return errors
    if value is not None:
        errors.append("K2_NEG_03_FAKE_BACKFILL")
    if not isinstance(reason, str) or reason not in allowed:
        errors.append("K2_TIME_NONPRESENT_REASON_INVALID")
    return errors


def normalize_record_source_path(source_file: str) -> str:
    """Normalize relative POSIX source paths by collapsing empty/``.`` segments."""

    if not isinstance(source_file, str) or not source_file:
        return source_file
    if source_file.startswith("/") or "\\" in source_file:
        return source_file
    parts: list[str] = []
    for part in source_file.split("/"):
        if part in ("", "."):
            continue
        parts.append(part)
    if not parts:
        return source_file
    return "/".join(parts)


def _base_timeline_record(
    *,
    engine: str,
    precision: Mapping[str, Any],
    capture_ts_utc_ns: str | None,
    timestamp_source: str,
    tp_status: int | None,
    process_ts_utc_ns: str | None,
    process_ts_reason_code: str | None,
    delivery_ts_utc_ns: str | None,
    delivery_ts_reason_code: str | None,
    community_id: str | None,
    canonical_five_tuple: Sequence[Any] | None,
    event_source_file: str | None,
    engine_field: str,
    capture_ts_source: str,
    event_ts_source: str,
) -> dict[str, Any]:
    if capture_ts_utc_ns is not None:
        try:
            parse_utc_ns(capture_ts_utc_ns)
        except ValueError as exc:
            raise ValueError(f"capture_ts_utc_ns must be UTC+ns: {capture_ts_utc_ns!r}") from exc
    for label, value in (
        ("process_ts_utc_ns", process_ts_utc_ns),
        ("delivery_ts_utc_ns", delivery_ts_utc_ns),
    ):
        if value is not None:
            try:
                parse_utc_ns(value)
            except ValueError as exc:
                raise ValueError(f"{label} must be UTC+ns: {value!r}") from exc
    return {
        "engine": engine,
        "engine_field": engine_field,
        "precision": precision["precision"],
        "precision_step_ns": precision["precision_step_ns"],
        "precision_fraction_digits": precision["precision_fraction_digits"],
        "precision_tail_zero_digits": precision["precision_tail_zero_digits"],
        "timestamp_source": timestamp_source,
        "tp_status": tp_status,
        "process_ts_participates_in_event_time_consistency": False,
        "capture_ts_source": capture_ts_source,
        "event_ts_source": event_ts_source,
        "capture_ts_utc_ns": capture_ts_utc_ns,
        "capture_ts_state": "present" if capture_ts_utc_ns is not None else "unknown",
        "capture_ts_reason_code": None if capture_ts_utc_ns is not None else "R_CAPTURE_LOSS",
        "process_ts_utc_ns": process_ts_utc_ns,
        "process_ts_state": "present" if process_ts_utc_ns is not None else "not_observed",
        "process_ts_reason_code": None if process_ts_utc_ns is not None else process_ts_reason_code,
        "delivery_ts_utc_ns": delivery_ts_utc_ns,
        "delivery_ts_state": "present" if delivery_ts_utc_ns is not None else "not_observed",
        "delivery_ts_reason_code": None if delivery_ts_utc_ns is not None else delivery_ts_reason_code,
        "community_id": community_id,
        "community_id_state": "present" if community_id is not None else "unknown",
        "community_id_reason_code": None if community_id is not None else "R_FIELD_STRUCTURALLY_ABSENT",
        "canonical_five_tuple": list(canonical_five_tuple) if canonical_five_tuple is not None else None,
        "event_source_file": (
            normalize_record_source_path(event_source_file)
            if event_source_file is not None
            else None
        ),
    }


def build_ndpi_timeline_record(
    *,
    engine: str = "ndpi",
    first_seen_raw: Any | None,
    last_seen_raw: Any | None = None,
    capture_ts_utc_ns: str | None,
    timestamp_source: str,
    tp_status: int | None,
    process_ts_utc_ns: str | None = None,
    process_ts_reason_code: str | None = "R_FIELD_STRUCTURALLY_ABSENT",
    process_ts_raw_value: str | None = None,
    process_ts_raw_offset: str | None = None,
    delivery_ts_utc_ns: str | None = None,
    delivery_ts_reason_code: str | None = "R_OBJECT_MISSING",
    delivery_ts_raw_value: str | None = None,
    delivery_ts_raw_offset: str | None = None,
    community_id: str | None = None,
    canonical_five_tuple: Sequence[Any] | None = None,
    event_source_file: str | None = None,
    replay_id: str | None = None,
    frame_seq: int | None = None,
    frame_fingerprint_sha256: str | None = None,
    event_raw_offset: str | None = None,
    candidate_frames: Iterable[FrameTime | Mapping[str, Any]] | None = None,
    flow_key: str | None = None,
) -> dict[str, Any]:
    """Build one nDPI timeline record with four independent time fields."""

    validate_capture_timestamp_source(timestamp_source, tp_status)
    precision = PrecisionMeta("ms", 1_000_000, 3, 3).to_mapping()
    record = _base_timeline_record(
        engine=engine,
        precision=precision,
        capture_ts_utc_ns=capture_ts_utc_ns,
        timestamp_source=timestamp_source,
        tp_status=tp_status,
        process_ts_utc_ns=process_ts_utc_ns,
        process_ts_reason_code=process_ts_reason_code,
        delivery_ts_utc_ns=delivery_ts_utc_ns,
        delivery_ts_reason_code=delivery_ts_reason_code,
        community_id=community_id,
        canonical_five_tuple=canonical_five_tuple,
        event_source_file=event_source_file,
        engine_field="first_seen",
        capture_ts_source="pcap_frame",
        event_ts_source="ndpi_first_seen_ms_floor",
    )
    first_bucket_ms: int | None = None
    last_bucket_ms: int | None = None
    if first_seen_raw is None:
        record["event_ts_utc_ns"] = None
        record["event_ts_state"] = "unknown"
        record["event_ts_reason_code"] = "R_ANALYZER_RECORD_MISSING"
    else:
        event_ts, raw_value, first_bucket_ms = normalize_ndpi_epoch_ms_floor(first_seen_raw)
        record["event_ts_utc_ns"] = event_ts
        record["event_ts_state"] = "present"
        record["event_ts_reason_code"] = None
        record["event_raw_value"] = raw_value
        record["event_ts_precision"] = "ms"
        if event_raw_offset is not None:
            record["event_raw_offset"] = event_raw_offset
    if last_seen_raw is not None:
        last_ts, last_raw, last_bucket_ms = normalize_ndpi_epoch_ms_floor(last_seen_raw)
        record["last_seen_ts_utc_ns"] = last_ts
        record["last_seen_state"] = "present"
        record["last_seen_reason_code"] = None
        record["last_seen_raw_value"] = last_raw
    if process_ts_raw_value is not None:
        record["process_ts_raw_value"] = process_ts_raw_value
    if process_ts_raw_offset is not None:
        record["process_ts_raw_offset"] = process_ts_raw_offset
    if delivery_ts_raw_value is not None:
        record["delivery_ts_raw_value"] = delivery_ts_raw_value
    if delivery_ts_raw_offset is not None:
        record["delivery_ts_raw_offset"] = delivery_ts_raw_offset
    if replay_id is not None and frame_seq is not None and frame_fingerprint_sha256 is not None:
        replay_key = logical_frame_key(replay_id, frame_seq, frame_fingerprint_sha256)
        record["replay_id"] = replay_key[0]
        record["frame_seq"] = replay_key[1]
        record["frame_fingerprint_sha256"] = replay_key[2]
    if candidate_frames is not None:
        if not isinstance(flow_key, str) or not flow_key:
            raise ValueError("candidate_frames requires a canonical flow_key")
        frames = list(candidate_frames)
        record["flow_key"] = flow_key
        if first_bucket_ms is not None:
            first_selection = resolve_bucket_disambiguation(
                frames, first_bucket_ms, flow_key, replay_id=replay_id
            )
            record["candidate_set"] = first_selection["candidate_set"]
            record["first_candidate"] = first_selection["first"]
            record["last_candidate"] = first_selection["last"]
            record["candidate_set_unique"] = first_selection["unique"]
        if last_bucket_ms is not None:
            last_selection = resolve_bucket_disambiguation(
                frames, last_bucket_ms, flow_key, replay_id=replay_id
            )
            record["last_seen_candidate_set"] = last_selection["candidate_set"]
            record["last_seen_first_candidate"] = last_selection["first"]
            record["last_seen_last_candidate"] = last_selection["last"]
            record["last_seen_candidate_set_unique"] = last_selection["unique"]
    return record


def build_engine_timeline_record(
    *,
    engine: str,
    event_raw: Any | None,
    capture_ts_utc_ns: str | None,
    timestamp_source: str,
    tp_status: int | None,
    last_event_raw: Any | None = None,
    process_ts_utc_ns: str | None = None,
    process_ts_reason_code: str | None = "R_FIELD_STRUCTURALLY_ABSENT",
    delivery_ts_utc_ns: str | None = None,
    delivery_ts_reason_code: str | None = "R_OBJECT_MISSING",
    community_id: str | None = None,
    canonical_five_tuple: Sequence[Any] | None = None,
    event_source_file: str | None = None,
) -> dict[str, Any]:
    """Build a four-time timeline record for nDPI, Suricata EVE or Zeek.

    ``capture_ts_utc_ns`` is always authoritative and is only accepted from the
    pcap frame header; engine timestamps populate ``event_ts_utc_ns`` only.
    """

    if engine == "ndpi":
        return build_ndpi_timeline_record(
            engine=engine,
            first_seen_raw=event_raw,
            last_seen_raw=last_event_raw,
            capture_ts_utc_ns=capture_ts_utc_ns,
            timestamp_source=timestamp_source,
            tp_status=tp_status,
            process_ts_utc_ns=process_ts_utc_ns,
            process_ts_reason_code=process_ts_reason_code,
            delivery_ts_utc_ns=delivery_ts_utc_ns,
            delivery_ts_reason_code=delivery_ts_reason_code,
            community_id=community_id,
            canonical_five_tuple=canonical_five_tuple,
            event_source_file=event_source_file,
        )
    if engine == "suricata":
        precision = PrecisionMeta("us", 1000, 6, 6).to_mapping()
        base_event_source = "suricata_eve_timestamp"
        engine_field = "timestamp"
    elif engine == "zeek":
        precision = PrecisionMeta("us", 1000, 6, 6).to_mapping()
        base_event_source = "zeek_epoch"
        engine_field = "ts"
    else:
        raise ValueError(f"unsupported timeline engine: {engine!r}")
    validate_capture_timestamp_source(timestamp_source, tp_status)
    record = _base_timeline_record(
        engine=engine,
        precision=precision,
        capture_ts_utc_ns=capture_ts_utc_ns,
        timestamp_source=timestamp_source,
        tp_status=tp_status,
        process_ts_utc_ns=process_ts_utc_ns,
        process_ts_reason_code=process_ts_reason_code,
        delivery_ts_utc_ns=delivery_ts_utc_ns,
        delivery_ts_reason_code=delivery_ts_reason_code,
        community_id=community_id,
        canonical_five_tuple=canonical_five_tuple,
        event_source_file=event_source_file,
        engine_field=engine_field,
        capture_ts_source="pcap_frame",
        event_ts_source=base_event_source,
    )
    if event_raw is None:
        record["event_ts_utc_ns"] = None
        record["event_ts_state"] = "not_observed"
        record["event_ts_reason_code"] = "R_ANALYZER_RECORD_MISSING"
        return record
    if engine == "suricata":
        event_ts, raw_offset = normalize_suricata_eve(str(event_raw))
        record["event_raw_value"] = str(event_raw)
        record["event_raw_offset"] = raw_offset
    else:
        event_ts = normalize_zeek_epoch(str(event_raw))
        record["event_raw_value"] = str(event_raw)
        record["event_raw_offset"] = "+0000"
    record["event_ts_utc_ns"] = event_ts
    record["event_ts_state"] = "present"
    record["event_ts_reason_code"] = None
    record["event_ts_precision"] = precision["precision"]
    if last_event_raw is not None:
        if engine == "suricata":
            last_ts, last_offset = normalize_suricata_eve(str(last_event_raw))
            record["last_event_raw_value"] = str(last_event_raw)
            record["last_event_raw_offset"] = last_offset
        else:
            last_ts = normalize_zeek_epoch(str(last_event_raw))
            record["last_event_raw_value"] = str(last_event_raw)
            record["last_event_raw_offset"] = "+0000"
        record["last_seen_ts_utc_ns"] = last_ts
        record["last_seen_state"] = "present"
        record["last_seen_reason_code"] = None
    return record


def _validate_candidate_set(
    record: Mapping[str, Any],
    *,
    candidate_key: str,
    timestamp_value_key: str,
    timestamp_state_key: str,
    first_key: str,
    last_key: str,
    unique_key: str,
    errors: list[str],
) -> None:
    candidate_set = record.get(candidate_key)
    if candidate_set is None:
        return
    if not isinstance(candidate_set, list):
        errors.append("CANDIDATE_SET_INVALID")
        return
    if not candidate_set and record.get(timestamp_state_key) == "present":
        errors.append("CANDIDATE_SET_EMPTY")
    flow_key = record.get("flow_key")
    previous_key: tuple[int, int] | None = None
    bucket_ms: int | None = None
    if record.get(timestamp_state_key) == "present" and isinstance(
        record.get(timestamp_value_key), str
    ):
        try:
            bucket_ms = parse_utc_ns(str(record[timestamp_value_key])) // 1_000_000
        except ValueError:
            bucket_ms = None
    for item in candidate_set:
        if not isinstance(item, Mapping):
            errors.append("CANDIDATE_SET_INVALID")
            continue
        if flow_key is not None and item.get("flow") != flow_key:
            errors.append("CANDIDATE_INCLUDES_OTHER_FLOW")
        ts_ns = item.get("ts_ns")
        frame = item.get("frame")
        if (
            not isinstance(ts_ns, int)
            or isinstance(ts_ns, bool)
            or not isinstance(frame, int)
            or isinstance(frame, bool)
        ):
            errors.append("CANDIDATE_SET_INVALID")
            continue
        current_key = (ts_ns, frame)
        if previous_key is not None and current_key < previous_key:
            errors.append("CANDIDATE_SET_NOT_SORTED")
        previous_key = current_key
        if bucket_ms is not None and not (
            bucket_ms * 1_000_000 <= ts_ns < (bucket_ms + 1) * 1_000_000
        ):
            errors.append("CANDIDATE_OUTSIDE_EVENT_TS_BUCKET")
    if candidate_set:
        if record.get(first_key) != candidate_set[0] or record.get(last_key) != candidate_set[-1]:
            errors.append("CANDIDATE_SET_NOT_PRESERVED")
        expected_unique = len(candidate_set) == 1
        if record.get(unique_key) != expected_unique:
            errors.append("CANDIDATE_SET_NOT_PRESERVED")
    else:
        if (
            record.get(first_key) is not None
            or record.get(last_key) is not None
            or record.get(unique_key) is not False
        ):
            errors.append("CANDIDATE_SET_NOT_PRESERVED")


def _validate_last_seen_not_before_capture(
    record: Mapping[str, Any], errors: list[str]
) -> None:
    if record.get("last_seen_state") != "present" or record.get("capture_ts_state") != "present":
        return
    last_value = record.get("last_seen_ts_utc_ns")
    capture_value = record.get("capture_ts_utc_ns")
    if not isinstance(last_value, str) or not isinstance(capture_value, str):
        return
    try:
        last_ns = parse_utc_ns(last_value)
        capture_ns = parse_utc_ns(capture_value)
    except ValueError:
        return
    precision = record.get("precision")
    step_ns = PRECISION_STEP_NS.get(precision if isinstance(precision, str) else "", 1)
    # last_seen is floored to the engine precision bucket, so the real engine
    # timestamp may still be inside [last_seen, last_seen + step_ns).  It is
    # only provably earlier than the capture frame once that whole bucket ends
    # before capture.
    if last_ns + step_ns <= capture_ns:
        errors.append("K2_LAST_SEEN_BEFORE_CAPTURE")


def validate_timeline_record(record: Mapping[str, Any], *, allow_synthetic: bool = False) -> tuple[str, ...]:
    errors: list[str] = []
    if not isinstance(record, Mapping):
        return ("K2_RECORD_NOT_OBJECT",)
    if "ts" in record and any(name not in record for _, name, _, _ in FOUR_TIMES):
        errors.append("K2_NEG_02_FOUR_TIMES_MERGED")
    for label, value_field, state_field, reason_field in FOUR_TIMES:
        if value_field not in record or state_field not in record or reason_field not in record:
            errors.append("K2_NEG_02_FOUR_TIMES_MERGED")
            continue
        errors.extend(
            _time_state(
                record.get(value_field),
                record.get(state_field),
                record.get(reason_field),
                ALLOWED_TIME_REASONS[label],
            )
        )
    if record.get("process_ts_participates_in_event_time_consistency") is True:
        errors.append("K2_NEG_01_PROCESS_TIME_SUBSTITUTION")
    engine_name = str(record.get("engine"))
    source_rules = (
        ("event_ts_source", ENGINE_EVENT_TS_SOURCES.get(engine_name, frozenset())),
        ("capture_ts_source", ALLOWED_CAPTURE_TS_SOURCES),
    )
    for source_key, allowed_sources in source_rules:
        value = record.get(source_key)
        if is_excluded_stats_wallclock(value):
            errors.append("K2_NEG_STATS_WALLCLOCK")
            continue
        if (
            not isinstance(value, str)
            or not value
            or value in PROCESS_TIME_SOURCE_ALIASES
            or value not in allowed_sources
        ):
            errors.append("K2_NEG_01_PROCESS_TIME_SUBSTITUTION")
    if record.get("engine") in {"ndpi", "suricata", "zeek"} and "precision" in record:
        try:
            validate_precision(
                PrecisionMeta(
                    record.get("precision"),
                    record.get("precision_step_ns"),
                    record.get("precision_fraction_digits"),
                    record.get("precision_tail_zero_digits"),
                )
            )
        except (TypeError, ValueError) as exc:
            errors.append(f"K2_PRECISION_INVALID:{exc}")
    if "timestamp_source" not in record:
        errors.append("K3_TIMESTAMP_SOURCE_MISSING")
    else:
        timestamp_source = record.get("timestamp_source")
        if record.get("hw_claimed_without_tp_status") is True:
            errors.append("K2_TIMESTAMP_SOURCE_INVALID:HW without tp_status")
        if "tp_status" not in record or record.get("tp_status") is None:
            errors.append("K3_TP_STATUS_MISSING")
        else:
            try:
                validate_capture_timestamp_source(str(timestamp_source), record.get("tp_status"))
            except ValueError as exc:
                errors.append(f"K2_TIMESTAMP_SOURCE_INVALID:{exc}")
    _validate_candidate_set(
        record,
        candidate_key="candidate_set",
        timestamp_value_key="event_ts_utc_ns",
        timestamp_state_key="event_ts_state",
        first_key="first_candidate",
        last_key="last_candidate",
        unique_key="candidate_set_unique",
        errors=errors,
    )
    _validate_candidate_set(
        record,
        candidate_key="last_seen_candidate_set",
        timestamp_value_key="last_seen_ts_utc_ns",
        timestamp_state_key="last_seen_state",
        first_key="last_seen_first_candidate",
        last_key="last_seen_last_candidate",
        unique_key="last_seen_candidate_set_unique",
        errors=errors,
    )
    _validate_last_seen_not_before_capture(record, errors)
    if record.get("event_source_file") is not None:
        try:
            validate_record_path(
                str(record.get("event_source_file")),
                allow_synthetic=allow_synthetic,
            )
        except ValueError as exc:
            errors.append(f"K2_PATH_INVALID:{exc}")
    return tuple(dict.fromkeys(errors))


def validate_record_path(source_file: str, *, allow_synthetic: bool = False) -> None:
    if not isinstance(source_file, str) or not source_file:
        raise ValueError("event_source_file is required")
    if source_file.startswith("/") or "\\" in source_file:
        raise ValueError("event_source_file must be relative POSIX path")
    parts = source_file.split("/")
    if any(part == ".." for part in parts):
        raise ValueError("event_source_file path traversal rejected")
    normalized = normalize_record_source_path(source_file)
    if not normalized or "\\" in normalized or normalized.startswith("/"):
        raise ValueError("event_source_file must be relative POSIX path")
    if any(part in {"", ".", ".."} for part in normalized.split("/")):
        raise ValueError("event_source_file must be a normalized relative POSIX path")
    if normalized.startswith("helpers/fixtures/synthetic/"):
        if not allow_synthetic:
            raise ValueError("synthetic source requires --allow-synthetic")
        return
    if normalized.startswith("raw/"):
        return
    raise ValueError(f"event_source_file outside raw/ or synthetic root: {source_file}")


def _canonical_alignment_tuple(value: Any) -> tuple[Any, ...] | None:
    try:
        from xbits_ntm.normalize.identity import canonical_five_tuple_from_sequence

        return canonical_five_tuple_from_sequence(value)
    except Exception:
        return None


def _alignment_key_present(
    record: Mapping[str, Any], value_key: str, state_key: str, reason_key: str
) -> bool:
    return (
        record.get(state_key) == "present"
        and record.get(value_key) is not None
        and record.get(reason_key) is None
    )


def validate_alignment_key(
    record: Mapping[str, Any],
    *,
    expected_community_id: str,
    expected_five_tuple: Sequence[Any],
    expected_capture_ts_utc_ns: str,
    peer_record: Mapping[str, Any] | None = None,
    claimed_flow_key: str | None = None,
    expected_flow_key: str | None = None,
) -> tuple[str, ...]:
    """Validate the K2 alignment key: community_id + capture_ts + five-tuple.

    Both the record and optional peer must carry all three contract keys as
    present with null reason codes and equal canonical values; any missing,
    degraded, drifting or non-canonical key fails closed.
    """

    errors: list[str] = []
    expected_tuple = _canonical_alignment_tuple(expected_five_tuple)
    record_community_present = _alignment_key_present(
        record, "community_id", "community_id_state", "community_id_reason_code"
    )
    if not record_community_present:
        errors.append("K2_NEG_04_COMMUNITY_ID_MISSING")
    if record.get("community_id") is not None and record.get("community_id") != expected_community_id:
        errors.append("K2_NEG_05_COMMUNITY_ID_MISMATCH")
    record_capture_present = _alignment_key_present(
        record, "capture_ts_utc_ns", "capture_ts_state", "capture_ts_reason_code"
    )
    if (
        not record_capture_present
        or record.get("capture_ts_utc_ns") != expected_capture_ts_utc_ns
    ):
        errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
    record_tuple = _canonical_alignment_tuple(record.get("canonical_five_tuple"))
    if record_tuple is None or expected_tuple is None or record_tuple != expected_tuple:
        errors.append("K2_NEG_05_FIVE_TUPLE_MISMATCH")
    if peer_record is not None:
        peer_community_present = _alignment_key_present(
            peer_record, "community_id", "community_id_state", "community_id_reason_code"
        )
        if not peer_community_present:
            errors.append("K2_NEG_04_COMMUNITY_ID_MISSING")
        if peer_record.get("community_id") is not None and (
            peer_record.get("community_id") != record.get("community_id")
            or peer_record.get("community_id") != expected_community_id
        ):
            errors.append("K2_NEG_05_COMMUNITY_ID_MISMATCH")
        peer_capture_present = _alignment_key_present(
            peer_record, "capture_ts_utc_ns", "capture_ts_state", "capture_ts_reason_code"
        )
        if (
            not peer_capture_present
            or peer_record.get("capture_ts_utc_ns") != record.get("capture_ts_utc_ns")
            or peer_record.get("capture_ts_utc_ns") != expected_capture_ts_utc_ns
        ):
            errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
        peer_tuple = _canonical_alignment_tuple(peer_record.get("canonical_five_tuple"))
        if peer_tuple is None:
            errors.append("K2_NEG_05_FIVE_TUPLE_MISMATCH")
        else:
            if record_tuple is not None and peer_tuple != record_tuple:
                errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
            if expected_tuple is not None and peer_tuple != expected_tuple:
                errors.append("K2_NEG_05_FIVE_TUPLE_MISMATCH")
    if claimed_flow_key is not None and record.get("flow_key") not in (None, claimed_flow_key):
        errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
    if expected_flow_key is not None and claimed_flow_key is not None and expected_flow_key != claimed_flow_key:
        errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
    return tuple(dict.fromkeys(errors))

def validate_bucket_selection(
    frames: Iterable[FrameTime | Mapping[str, Any]],
    *,
    bucket_ms: int,
    flow_key: str,
    selected_first_frame: int | None,
    selected_last_frame: int | None,
    retained_frames: Sequence[int] | None = None,
) -> tuple[str, ...]:
    """Validate first/last selection and candidate-set preservation for one ms bucket."""

    errors: list[str] = []
    frames_list = list(frames)
    candidates = candidate_frames_for_ms(frames_list, bucket_ms, flow_key)
    expected_frames = [frame.frame for frame in candidates]
    if not candidates:
        return ("K2_CANDIDATE_SET_EMPTY",)
    if selected_first_frame != candidates[0].frame:
        errors.append("WRONG_FRAME_FIRST_SEEN")
    if selected_last_frame is not None and selected_last_frame != candidates[-1].frame:
        errors.append("WRONG_FRAME_LAST_SEEN")
    if selected_last_frame is not None and candidates[0].frame != candidates[-1].frame:
        if selected_first_frame == candidates[-1].frame and selected_last_frame == candidates[0].frame:
            errors.append("FIRST_LAST_SWAPPED")
    if retained_frames is not None:
        if list(retained_frames) != expected_frames:
            errors.append("CANDIDATE_SET_NOT_PRESERVED")
        for frame_no in retained_frames:
            matching = [
                item
                for item in frames_list
                if (item.frame if isinstance(item, FrameTime) else item.get("frame")) == frame_no
            ]
            if matching:
                item = matching[0]
                if isinstance(item, Mapping):
                    candidate = FrameTime.from_mapping(item)
                else:
                    candidate = item
                if candidate.flow != flow_key:
                    errors.append("CANDIDATE_INCLUDES_OTHER_FLOW")
    return tuple(dict.fromkeys(errors))
