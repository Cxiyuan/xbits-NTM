"""Project and verify evidence identity against the correlation context."""

from __future__ import annotations

from typing import Any, Mapping

from .timeutil import parse_utc_microseconds
from .types import EvidenceViolation

DIRECTIONS = ("client_to_server", "server_to_client", "unknown")


def project_evidence_key(correlation: Mapping[str, Any], run_marker: str, flow_time: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(run_marker, str) or not run_marker:
        raise ValueError("run_marker must be a non-empty string")
    direction = correlation.get("direction")
    if direction not in DIRECTIONS:
        raise ValueError(f"correlation direction is not valid: {direction!r}")
    return {
        "run_marker": run_marker,
        "community_id": correlation.get("community_id"),
        "cid_seed": correlation.get("seed"),
        "direction": direction,
        "flow_time": {"start": flow_time["start"], "end": flow_time["end"]},
        "local_flow_id": correlation.get("local_flow_id"),
    }


def validate_projection(event: Mapping[str, Any]) -> tuple[EvidenceViolation, ...]:
    violations: list[EvidenceViolation] = []
    correlation = event.get("correlation")
    key = event.get("evidence_key")
    evidence = event.get("evidence_ref")
    observed = event.get("observed_at")

    if isinstance(correlation, Mapping) and isinstance(key, Mapping):
        if key.get("community_id") != correlation.get("community_id"):
            violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_key community_id differs from correlation"))
        if key.get("cid_seed") != correlation.get("seed"):
            violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_key cid_seed differs from correlation seed"))
        if key.get("direction") != correlation.get("direction"):
            violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_key direction differs from correlation"))
        flow_time = key.get("flow_time")
        if isinstance(flow_time, Mapping) and isinstance(observed, Mapping):
            try:
                flow_start = parse_utc_microseconds(flow_time["start"])
                flow_end = parse_utc_microseconds(flow_time["end"])
                observed_start = parse_utc_microseconds(observed["start"])
                observed_end = parse_utc_microseconds(observed["end"])
            except (KeyError, TypeError, ValueError) as exc:
                violations.append(EvidenceViolation("E_EVIDENCE_TIME", f"flow/observed time is invalid: {exc}"))
            else:
                if not (observed_start <= flow_start <= flow_end <= observed_end):
                    violations.append(EvidenceViolation("E_EVIDENCE_TIME", "evidence_key flow_time is outside observed_at"))

    if isinstance(evidence, Mapping):
        if isinstance(correlation, Mapping):
            if evidence.get("community_id") != correlation.get("community_id"):
                violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_ref community_id differs from correlation"))
            if evidence.get("cid_seed") != correlation.get("seed"):
                violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_ref cid_seed differs from correlation seed"))
        if isinstance(key, Mapping) and evidence.get("run_marker") != key.get("run_marker"):
            violations.append(EvidenceViolation("E_EVIDENCE_PROJECTION", "evidence_ref run_marker differs from evidence_key"))
        if evidence.get("produced_by") != "recorder":
            violations.append(EvidenceViolation("E_EVIDENCE_PRODUCER", "evidence_ref produced_by is not recorder"))
    return tuple(violations)


def validate_manifest_projection(event: Mapping[str, Any], *, seed: int, run_marker: str) -> tuple[EvidenceViolation, ...]:
    violations: list[EvidenceViolation] = []
    correlation = event.get("correlation")
    key = event.get("evidence_key")
    evidence = event.get("evidence_ref")
    if isinstance(correlation, Mapping) and correlation.get("seed") != seed:
        violations.append(EvidenceViolation("E_EVIDENCE_MANIFEST", "correlation seed differs from run manifest"))
    if isinstance(key, Mapping):
        if key.get("cid_seed") != seed:
            violations.append(EvidenceViolation("E_EVIDENCE_MANIFEST", "evidence_key cid_seed differs from run manifest"))
        if key.get("run_marker") != run_marker:
            violations.append(EvidenceViolation("E_EVIDENCE_MANIFEST", "evidence_key run_marker differs from run manifest"))
    if isinstance(evidence, Mapping):
        if evidence.get("cid_seed") != seed:
            violations.append(EvidenceViolation("E_EVIDENCE_MANIFEST", "evidence_ref cid_seed differs from run manifest"))
        if evidence.get("run_marker") != run_marker:
            violations.append(EvidenceViolation("E_EVIDENCE_MANIFEST", "evidence_ref run_marker differs from run manifest"))
    return tuple(violations)
