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
    return "fallback"


def validate_capture_timestamp_source(timestamp_source: str, tp_status: int | None) -> None:
    if timestamp_source not in TIMESTAMP_SOURCES:
        raise ValueError(f"timestamp_source invalid: {timestamp_source!r}")
    if tp_status is None:
        raise ValueError("missing tp_status: timestamp_source cannot be bound")
    derived = timestamp_source_from_tp_status(tp_status)
    if timestamp_source == "HW" and derived != "HW":
        raise ValueError("HW claimed without TPACKET_V3 hardware tp_status bit")
    if timestamp_source != derived and not (timestamp_source == "fallback" and derived == "fallback"):
        raise ValueError(
            f"timestamp_source {timestamp_source} conflicts with tp_status-derived {derived}"
        )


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
        frame = value.get("frame")
        if not isinstance(frame, int) or isinstance(frame, bool):
            raise ValueError("frame sequence is missing")
        flow = value.get("flow", value.get("five_tuple"))
        if not isinstance(flow, str) or not flow:
            raise ValueError("frame flow key is missing")
        return cls(
            frame=frame,
            ts_ns=ts,
            flow=flow,
            frame_fingerprint_sha256=value.get("frame_fingerprint_sha256"),
        )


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
    delivery_ts_utc_ns: str | None = None,
    delivery_ts_reason_code: str | None = "R_OBJECT_MISSING",
    community_id: str | None = None,
    canonical_five_tuple: Sequence[Any] | None = None,
    event_source_file: str | None = None,
    replay_id: str | None = None,
    frame_seq: int | None = None,
    frame_fingerprint_sha256: str | None = None,
) -> dict[str, Any]:
    """Build one nDPI timeline record with four independent time fields."""

    validate_capture_timestamp_source(timestamp_source, tp_status)
    precision = PrecisionMeta("ms", 1_000_000, 3, 3).to_mapping()
    record: dict[str, Any] = {
        "engine": engine,
        "engine_field": "first_seen",
        "precision": precision["precision"],
        "precision_step_ns": precision["precision_step_ns"],
        "precision_fraction_digits": precision["precision_fraction_digits"],
        "precision_tail_zero_digits": precision["precision_tail_zero_digits"],
        "timestamp_source": timestamp_source,
        "process_ts_participates_in_event_time_consistency": False,
        "capture_ts_source": "pcap_frame",
        "event_ts_source": "ndpi_first_seen_ms_floor",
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
        "event_source_file": event_source_file,
    }
    if first_seen_raw is None:
        record["event_ts_utc_ns"] = None
        record["event_ts_state"] = "unknown"
        record["event_ts_reason_code"] = "R_ANALYZER_RECORD_MISSING"
    else:
        event_ts, raw_value, _ = normalize_ndpi_epoch_ms_floor(first_seen_raw)
        record["event_ts_utc_ns"] = event_ts
        record["event_ts_state"] = "present"
        record["event_ts_reason_code"] = None
        record["event_raw_value"] = raw_value
        record["event_ts_precision"] = "ms"
    if last_seen_raw is not None:
        last_ts, last_raw, _ = normalize_ndpi_epoch_ms_floor(last_seen_raw)
        record["last_seen_ts_utc_ns"] = last_ts
        record["last_seen_state"] = "present"
        record["last_seen_reason_code"] = None
        record["last_seen_raw_value"] = last_raw
    if replay_id is not None and frame_seq is not None and frame_fingerprint_sha256 is not None:
        replay_key = logical_frame_key(replay_id, frame_seq, frame_fingerprint_sha256)
        record["replay_id"] = replay_key[0]
        record["frame_seq"] = replay_key[1]
        record["frame_fingerprint_sha256"] = replay_key[2]
    return record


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
    for source_key in ("event_ts_source", "capture_ts_source"):
        if record.get(source_key) in {"process_ts", "delivery_ts"}:
            errors.append("K2_NEG_01_PROCESS_TIME_SUBSTITUTION")
    if record.get("event_ts_source") in {"process_ts", "delivery_ts"}:
        errors.append("K2_NEG_01_PROCESS_TIME_SUBSTITUTION")
    if record.get("engine") == "ndpi":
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
    if "timestamp_source" in record:
        try:
            validate_capture_timestamp_source(
                str(record.get("timestamp_source")),
                record.get("tp_status") if "tp_status" in record else record.get("_derived_tp_status"),
            )
        except ValueError as exc:
            # Negative HW-without-tp-status vector intentionally supplies no
            # tp_status; only flag when the defect is requested via field.
            if record.get("hw_claimed_without_tp_status") is True or record.get("timestamp_source") not in TIMESTAMP_SOURCES:
                errors.append(f"K2_TIMESTAMP_SOURCE_INVALID:{exc}")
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
    if not source_file:
        raise ValueError("event_source_file is required")
    if source_file.startswith("/") or "\\" in source_file:
        raise ValueError("event_source_file must be relative POSIX path")
    parts = source_file.split("/")
    if any(part == ".." for part in parts):
        raise ValueError("event_source_file path traversal rejected")
    if source_file.startswith("helpers/fixtures/synthetic/"):
        if not allow_synthetic:
            raise ValueError("synthetic source requires --allow-synthetic")
        return
    if source_file.startswith("raw/"):
        return
    raise ValueError(f"event_source_file outside raw/ or synthetic root: {source_file}")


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
    """Validate the K2 alignment key: community_id + capture_ts + five-tuple."""

    errors: list[str] = []
    if record.get("community_id_state") != "present" or record.get("community_id") is None:
        errors.append("K2_NEG_04_COMMUNITY_ID_MISSING")
    elif record.get("community_id_reason_code") is not None:
        errors.append("K2_NEG_04_COMMUNITY_ID_MISSING")
    if record.get("community_id") != expected_community_id:
        errors.append("K2_NEG_05_COMMUNITY_ID_MISMATCH")
    if peer_record is not None:
        if peer_record.get("community_id") is not None and peer_record.get("community_id") != record.get("community_id"):
            errors.append("K2_NEG_05_COMMUNITY_ID_MISMATCH")
        if record.get("capture_ts_state") != "present" or record.get("capture_ts_utc_ns") != expected_capture_ts_utc_ns:
            errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
        if peer_record.get("capture_ts_utc_ns") != record.get("capture_ts_utc_ns"):
            errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
        if peer_record.get("canonical_five_tuple") != record.get("canonical_five_tuple"):
            errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
    if list(record.get("canonical_five_tuple") or []) != list(expected_five_tuple):
        errors.append("K2_NEG_05_FIVE_TUPLE_MISMATCH")
    if record.get("capture_ts_state") != "present" or record.get("capture_ts_utc_ns") != expected_capture_ts_utc_ns:
        errors.append("K2_NEG_06_CROSS_FLOW_REUSE")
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
