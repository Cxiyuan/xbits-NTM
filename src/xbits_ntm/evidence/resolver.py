"""Resolve EvidenceKey records against a recorder-owned PCAP index."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping

from .errors import EvidenceGateError, EvidenceIndexError, EvidenceResolutionError
from .index import load_index, validate_index
from .projection import validate_projection
from .replay import build_replay_command, replay_command_binds_evidence
from .timeutil import parse_utc_microseconds, utc_microseconds
from .types import EvidenceResolution, EvidenceViolation, _has_offset

EVIDENCE_UNRESOLVED = "E_EVIDENCE_UNRESOLVED"
EVIDENCE_EXPIRED = "E_EVIDENCE_EXPIRED"
DIRECTIONS = ("client_to_server", "server_to_client", "unknown")
COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/=_-]{3,124}$")
LOCATOR_CODES = {
    "L_PCAP_WINDOW_TOO_WIDE",
    "L_RECORD_STARTED_MIDWAY",
    "L_RECORD_ROTATED",
    "L_PACKET_INDEX_UNAVAILABLE",
    "L_BYTE_OFFSET_UNAVAILABLE",
    "L_RECORDER_INDEX_PARTIAL",
}
WINDOW_LOCATOR_CODES = {"L_PCAP_WINDOW_TOO_WIDE", "L_RECORD_ROTATED", "L_RECORDER_INDEX_PARTIAL"}


def _failure(key: Mapping[str, Any], event_id: str, code: str, detail: str) -> EvidenceResolution:
    result = {
        "run_marker": key.get("run_marker") if isinstance(key, Mapping) else None,
        "event_id": event_id,
        "evidence_status": "unresolved",
        "reason_codes": [code],
        "evidence_ref": None,
    }
    return EvidenceResolution(result=result, evidence_ref=None, detail=detail, matched_flow=None)


def _validate_key(key: Mapping[str, Any]) -> None:
    if not isinstance(key, Mapping):
        raise EvidenceResolutionError("evidence key must be an object")
    required = {"run_marker", "community_id", "cid_seed", "direction", "flow_time", "local_flow_id"}
    if set(key) != required:
        raise EvidenceResolutionError(f"evidence key must contain exactly {sorted(required)}")
    if not isinstance(key["run_marker"], str) or not key["run_marker"]:
        raise EvidenceResolutionError("evidence key run_marker is empty")
    community_id = key["community_id"]
    if community_id is not None and (not isinstance(community_id, str) or COMMUNITY_ID_RE.fullmatch(community_id) is None):
        raise EvidenceResolutionError("evidence key community_id is not a canonical Community ID v1 string")
    if not isinstance(key["cid_seed"], int) or isinstance(key["cid_seed"], bool) or not 0 <= key["cid_seed"] <= 65535:
        raise EvidenceResolutionError("evidence key cid_seed is outside 0..65535")
    if key["direction"] not in DIRECTIONS:
        raise EvidenceResolutionError("evidence key direction is invalid")
    local_flow_id = key["local_flow_id"]
    if local_flow_id is not None and (not isinstance(local_flow_id, str) or not local_flow_id):
        raise EvidenceResolutionError("evidence key local_flow_id is invalid")
    if community_id is None and local_flow_id is None:
        raise EvidenceResolutionError("evidence key needs a community_id or local_flow_id")
    flow_time = key["flow_time"]
    if not isinstance(flow_time, Mapping) or set(flow_time) != {"start", "end"}:
        raise EvidenceResolutionError("evidence key flow_time must contain start and end")
    try:
        start = parse_utc_microseconds(flow_time["start"])
        end = parse_utc_microseconds(flow_time["end"])
    except (TypeError, ValueError) as exc:
        raise EvidenceResolutionError(str(exc)) from exc
    if start > end:
        raise EvidenceResolutionError("evidence key flow_time start is after end")


def _flow_matches(flow: Mapping[str, Any], key: Mapping[str, Any]) -> bool:
    if flow.get("community_id") != key["community_id"]:
        return False
    if flow.get("cid_seed") != key["cid_seed"]:
        return False
    if flow.get("direction") != key["direction"]:
        return False
    if key["local_flow_id"] is not None and flow.get("local_flow_id") != key["local_flow_id"]:
        return False
    flow_time = flow.get("flow_time")
    if not isinstance(flow_time, Mapping):
        return False
    try:
        return (
            parse_utc_microseconds(flow_time["start"]) <= parse_utc_microseconds(key["flow_time"]["end"])
            and parse_utc_microseconds(key["flow_time"]["start"]) <= parse_utc_microseconds(flow_time["end"])
        )
    except (KeyError, TypeError, ValueError):
        return False


def _contains(flow: Mapping[str, Any], key: Mapping[str, Any]) -> bool:
    flow_time = flow.get("flow_time")
    if not isinstance(flow_time, Mapping):
        return False
    try:
        return (
            parse_utc_microseconds(flow_time["start"]) <= parse_utc_microseconds(key["flow_time"]["start"])
            and parse_utc_microseconds(key["flow_time"]["end"]) <= parse_utc_microseconds(flow_time["end"])
        )
    except (KeyError, TypeError, ValueError):
        return False


def _normalized_span(span: Mapping[str, Any]) -> dict[str, Any]:
    normalized = {
        "start_packet_no": span.get("start_packet_no"),
        "end_packet_no": span.get("end_packet_no"),
        "packet_index": span.get("packet_index"),
        "byte_offset": span.get("byte_offset"),
        "locator_reason_code": span.get("locator_reason_code"),
    }
    for name in ("start_packet_no", "end_packet_no", "packet_index", "byte_offset"):
        value = normalized[name]
        if value is not None and (not isinstance(value, int) or value < 0):
            raise EvidenceResolutionError(f"packet_span.{name} is not a non-negative integer")
    start = normalized["start_packet_no"]
    end = normalized["end_packet_no"]
    if isinstance(start, int) and isinstance(end, int) and start > end:
        raise EvidenceResolutionError("packet_span start_packet_no is after end_packet_no")
    return normalized


def _deadline_ok(deadline: str, now: str, evaluation_end: str | None) -> bool:
    deadline_dt = parse_utc_microseconds(deadline)
    if parse_utc_microseconds(now) > deadline_dt:
        return False
    if evaluation_end is not None and deadline_dt < parse_utc_microseconds(evaluation_end):
        return False
    return True


def _expired(deadline: str, now: str, evaluation_end: str | None, require_true: bool) -> bool:
    if require_true:
        return evaluation_end is not None and parse_utc_microseconds(evaluation_end) > parse_utc_microseconds(deadline)
    return not _deadline_ok(deadline, now, evaluation_end)


def _build_evidence_ref(
    key: Mapping[str, Any],
    index: Mapping[str, Any],
    shard: Mapping[str, Any],
    *,
    span: Mapping[str, Any],
    replayable: bool,
    replay_command: str | None,
) -> dict[str, Any]:
    return {
        "recorder_instance_id": index["recorder_instance_id"],
        "pcap_id": shard["pcap_id"],
        "pcap_uri": shard["pcap_uri"],
        "pcap_sha256": shard["pcap_sha256"],
        "interface": shard["interface"],
        "filter_revision": shard["filter_revision"],
        "pcap_shard_seq": shard["pcap_shard_seq"],
        "run_marker": key["run_marker"],
        "capture_window": {
            "start": shard["capture_window"]["start"],
            "end": shard["capture_window"]["end"],
        },
        "packet_span": dict(span),
        "community_id": key["community_id"],
        "cid_seed": key["cid_seed"],
        "retention_deadline": shard["retention_deadline"],
        "replayable": replayable,
        "replay_command": replay_command,
        "produced_by": "recorder",
    }


def _coverage_failure(
    key: Mapping[str, Any],
    event_id: str,
    *,
    index: Mapping[str, Any],
    shard: Mapping[str, Any],
    flow: Mapping[str, Any],
    locator: str,
    detail: str,
) -> EvidenceResolution:
    try:
        span = _normalized_span(flow["packet_span"])
    except (EvidenceResolutionError, KeyError):
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, f"{detail}; replayable=false; {locator}")
    if not _has_offset(span) and locator not in WINDOW_LOCATOR_CODES:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, f"{detail}; replayable=false; {locator}")
    span["locator_reason_code"] = locator
    evidence_ref = _build_evidence_ref(key, index, shard, span=span, replayable=False, replay_command=None)
    result = {
        "run_marker": key["run_marker"],
        "event_id": event_id,
        "evidence_status": "unresolved",
        "reason_codes": [EVIDENCE_UNRESOLVED],
        "evidence_ref": None,
    }
    return EvidenceResolution(
        result=result,
        evidence_ref=evidence_ref,
        detail=f"{detail}; replayable=false; {locator}",
        matched_flow=flow,
    )


def resolve_evidence(
    key: Mapping[str, Any],
    *,
    event_id: str,
    index: Mapping[str, Any],
    now: str,
    evaluation_end: str | None = None,
    require_true: bool = False,
    correlation: Mapping[str, Any] | None = None,
) -> EvidenceResolution:
    """Resolve one key only from recorder output, failing closed otherwise."""

    try:
        _validate_key(key)
    except EvidenceResolutionError as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, str(exc))
    if correlation is not None:
        if (
            key["community_id"] != correlation.get("community_id")
            or key["cid_seed"] != correlation.get("seed")
            or key["direction"] != correlation.get("direction")
        ):
            return _failure(key, event_id, EVIDENCE_UNRESOLVED, "evidence key is not the correlation projection")
    try:
        validate_index(index)
    except EvidenceIndexError as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, str(exc))
    if index.get("run_marker") != key["run_marker"]:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "recorder index run_marker differs from evidence key")
    if index.get("index_status") != "complete":
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "recorder index is partial")
    try:
        now = utc_microseconds(now)
        evaluation_end = utc_microseconds(evaluation_end) if evaluation_end is not None else None
    except ValueError as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, str(exc))
    if require_true and evaluation_end is None:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "require_true requires evaluation_end")
    if _expired(index["retention_deadline"], now, evaluation_end, require_true):
        return _failure(key, event_id, EVIDENCE_EXPIRED, "recorder index retention deadline is expired")

    candidates = [flow for flow in index.get("flows", []) if _flow_matches(flow, key)]
    if not candidates:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "no recorder flow matches the evidence key")
    exact = [flow for flow in candidates if _contains(flow, key)]
    if len(exact) > 1:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "recorder index match is ambiguous")
    if len(exact) == 1:
        flow = exact[0]
        covered = True
    elif len(candidates) == 1:
        flow = candidates[0]
        covered = False
    else:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "recorder index match is ambiguous")

    shards = [
        shard
        for shard in index.get("shards", [])
        if shard.get("pcap_id") == flow.get("pcap_id") and shard.get("pcap_shard_seq") == flow.get("pcap_shard_seq")
    ]
    if len(shards) != 1:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "recorder index has no unique shard for the matched flow")
    shard = shards[0]
    if shard.get("index_status") != "complete":
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "matched recorder shard index is partial")
    if _expired(shard["retention_deadline"], now, evaluation_end, require_true):
        return _failure(key, event_id, EVIDENCE_EXPIRED, "matched recorder shard retention deadline is expired")
    try:
        capture_start = parse_utc_microseconds(shard["capture_window"]["start"])
        capture_end = parse_utc_microseconds(shard["capture_window"]["end"])
        flow_start = parse_utc_microseconds(flow["flow_time"]["start"])
        flow_end = parse_utc_microseconds(flow["flow_time"]["end"])
        key_start = parse_utc_microseconds(key["flow_time"]["start"])
        key_end = parse_utc_microseconds(key["flow_time"]["end"])
    except (KeyError, TypeError, ValueError) as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, f"recorder shard/flow time is invalid: {exc}")
    if not (capture_start <= flow_start <= flow_end <= capture_end):
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, "matched flow_time is outside the recorder capture window")
    if not covered:
        locator = "L_RECORD_STARTED_MIDWAY" if flow_start > key_start else "L_RECORD_ROTATED"
        return _coverage_failure(
            key,
            event_id,
            index=index,
            shard=shard,
            flow=flow,
            locator=locator,
            detail="recorder flow coverage does not fully contain the event window",
        )
    if not (capture_start <= key_start and key_end <= capture_end):
        locator = "L_RECORD_STARTED_MIDWAY" if capture_start > key_start else "L_RECORD_ROTATED"
        return _coverage_failure(
            key,
            event_id,
            index=index,
            shard=shard,
            flow=flow,
            locator=locator,
            detail="recorder capture window does not fully contain the event window",
        )

    try:
        span = _normalized_span(flow["packet_span"])
    except (EvidenceResolutionError, KeyError) as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, str(exc))
    if _has_offset(span):
        span["locator_reason_code"] = None
        replayable = True
        replay_command = build_replay_command(
            pcap_uri=shard["pcap_uri"],
            interface=shard["interface"],
        )
    else:
        locator = span.get("locator_reason_code")
        if locator not in WINDOW_LOCATOR_CODES:
            return _failure(key, event_id, EVIDENCE_UNRESOLVED, "time-window evidence has no valid L_* locator reason")
        span = {
            "start_packet_no": None,
            "end_packet_no": None,
            "packet_index": None,
            "byte_offset": None,
            "locator_reason_code": locator,
        }
        replayable = False
        replay_command = None

    evidence_ref = _build_evidence_ref(
        key, index, shard, span=span, replayable=replayable, replay_command=replay_command
    )
    result = {
        "run_marker": key["run_marker"],
        "event_id": event_id,
        "evidence_status": "resolved",
        "reason_codes": [],
        "evidence_ref": {
            "produced_by": "recorder",
            "pcap_sha256": shard["pcap_sha256"],
            "replayable": replayable,
        },
    }
    detail = "resolved recorder evidence with packet offsets" if replayable else f"resolved time-window evidence via {span['locator_reason_code']}"
    resolution = EvidenceResolution(result=result, evidence_ref=evidence_ref, detail=detail, matched_flow=flow)
    if require_true and not resolution.supports_true:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, f"resolved evidence cannot support TRUE: {detail}")
    return resolution


def resolve_from_path(
    key: Mapping[str, Any],
    *,
    event_id: str,
    index_path: Path,
    now: str,
    evaluation_end: str | None = None,
    require_true: bool = False,
    correlation: Mapping[str, Any] | None = None,
) -> EvidenceResolution:
    try:
        index = load_index(index_path)
    except EvidenceIndexError as exc:
        return _failure(key, event_id, EVIDENCE_UNRESOLVED, str(exc))
    return resolve_evidence(
        key,
        event_id=event_id,
        index=index,
        now=now,
        evaluation_end=evaluation_end,
        require_true=require_true,
        correlation=correlation,
    )


def validate_true_evidence(event: Mapping[str, Any]) -> tuple[EvidenceViolation, ...]:
    finding = event.get("finding")
    if not isinstance(finding, Mapping) or finding.get("conclusion") != "TRUE":
        return ()
    violations: list[EvidenceViolation] = []
    health = event.get("health")
    evidence = event.get("evidence_ref")
    if not isinstance(event.get("evidence_key"), Mapping):
        violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "TRUE finding has no evidence_key"))
    if not isinstance(event.get("correlation"), Mapping):
        violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "TRUE finding has no correlation"))
    if not isinstance(health, Mapping) or health.get("evidence_status") != "resolved":
        violations.append(EvidenceViolation("E_EVIDENCE_NOT_RESOLVED", "TRUE finding requires resolved evidence_status"))
    if not isinstance(evidence, Mapping):
        violations.append(EvidenceViolation("E_EVIDENCE_NOT_RESOLVED", "TRUE finding has no evidence_ref"))
        return tuple(violations)
    if evidence.get("produced_by") != "recorder":
        violations.append(EvidenceViolation("E_EVIDENCE_PRODUCER", "evidence_ref produced_by is not recorder"))
    if evidence.get("replayable") is not True:
        violations.append(EvidenceViolation("E_EVIDENCE_NOT_REPLAYABLE", "TRUE finding requires replayable evidence"))
    digest = evidence.get("pcap_sha256")
    command = evidence.get("replay_command")
    if not isinstance(digest, str) or not replay_command_binds_evidence(command, evidence):
        violations.append(
            EvidenceViolation(
                "E_EVIDENCE_UNBOUND_REPLAY",
                "replay_command is not a real tcpreplay command bound to the exact pcap_sha256/pcap_uri/interface",
            )
        )
    span = evidence.get("packet_span")
    if not isinstance(span, Mapping) or not _has_offset(span):
        violations.append(EvidenceViolation("E_EVIDENCE_NO_OFFSET", "TRUE finding requires a packet or byte offset"))
    violations.extend(validate_projection(event))
    return tuple(violations)


def assert_true_evidence(event: Mapping[str, Any]) -> None:
    violations = validate_true_evidence(event)
    if violations:
        raise EvidenceGateError("; ".join(f"{item.code}: {item.message}" for item in violations))


def supports_true_evidence(event: Mapping[str, Any]) -> bool:
    return not validate_true_evidence(event)
