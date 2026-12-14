"""Zeek capture_loss evaluation.

Zeek's capture_loss.log is an application/ACK-domain observation.  It is not
an interface kernel drop counter.  UDP/QUIC sessions without a reliable ACK
denominator are reported as ``not_observed`` with a reason code, never as 0%.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .errors import ZeekParseError
from .model import ZeekLog, ZeekLogSet, ZeekRecord, format_utc_microseconds


@dataclass(frozen=True)
class CaptureLossObservation:
    sampled_at: str | None
    peer_count: int
    observed_state: str
    loss_domain: str
    app_gaps: int | None
    app_acks: int | None
    app_loss_pct: float | None
    app_denominator: dict[str, Any] | None
    kernel_loss_pct: None
    kernel_denominator: None
    reported_loss_pct: float | None
    loss_reconciled: bool
    reason_codes: tuple[str, ...]
    health_reason_codes: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "sampled_at": self.sampled_at,
            "peer_count": self.peer_count,
            "observed_state": self.observed_state,
            "loss_domain": self.loss_domain,
            "app": {
                "gaps": self.app_gaps,
                "acks": self.app_acks,
                "loss_pct": self.app_loss_pct,
                "denominator": self.app_denominator,
            },
            "kernel": {
                "loss_pct": self.kernel_loss_pct,
                "denominator": self.kernel_denominator,
            },
            "reported_loss_pct": self.reported_loss_pct,
            "loss_reconciled": self.loss_reconciled,
            "reason_codes": list(self.reason_codes),
            "health_reason_codes": list(self.health_reason_codes),
        }


def _records(log_set: ZeekLogSet) -> Iterable[tuple[ZeekLog, ZeekRecord]]:
    paths = [path for path in log_set.logs if path == "capture_loss"]
    if not paths:
        paths = [path for path in log_set.logs if path.endswith("capture_loss")]
    for path in paths:
        yield from log_set.iter_records(path)


def evaluate_capture_loss(log_set: ZeekLogSet) -> CaptureLossObservation:
    """Aggregate capture_loss rows without inventing a denominator."""

    gaps_total = 0
    acks_total = 0
    peers = 0
    latest_ts: Any = None
    reported_values: list[float] = []
    saw_incomplete = False
    for log, record in _records(log_set):
        if not log.complete:
            saw_incomplete = True
        gaps = record.get("gaps")
        acks = record.get("acks")
        percent = record.get("percent_lost")
        if gaps is None or acks is None:
            raise ZeekParseError("capture_loss row lacks gaps/acks")
        if not isinstance(gaps, int) or isinstance(gaps, bool) or gaps < 0:
            raise ZeekParseError("capture_loss gaps must be a non-negative integer")
        if not isinstance(acks, int) or isinstance(acks, bool) or acks < 0:
            raise ZeekParseError("capture_loss acks must be a non-negative integer")
        gaps_total += gaps
        acks_total += acks
        peers += 1
        if percent is not None:
            reported_values.append(float(percent))
        ts = record.get("ts")
        if ts is not None and (latest_ts is None or float(ts) >= float(latest_ts)):
            latest_ts = ts

    sampled_at = None if latest_ts is None else format_utc_microseconds(latest_ts)
    if peers == 0:
        return CaptureLossObservation(
            sampled_at=sampled_at,
            peer_count=0,
            observed_state="unavailable",
            loss_domain="unknown",
            app_gaps=None,
            app_acks=None,
            app_loss_pct=None,
            app_denominator=None,
            kernel_loss_pct=None,
            kernel_denominator=None,
            reported_loss_pct=None,
            loss_reconciled=False,
            reason_codes=("M_CAPTURE_UNAVAILABLE",),
            health_reason_codes=("R_ENGINE_UNAVAILABLE",),
        )
    if acks_total == 0:
        return CaptureLossObservation(
            sampled_at=sampled_at,
            peer_count=peers,
            observed_state="partial",
            loss_domain="unknown",
            app_gaps=gaps_total,
            app_acks=0,
            app_loss_pct=None,
            app_denominator={"kind": "bidirectional_ack_sum", "value": 0},
            kernel_loss_pct=None,
            kernel_denominator=None,
            reported_loss_pct=reported_values[-1] if reported_values else None,
            loss_reconciled=False,
            reason_codes=("M_CAPTURE_PARTIAL",),
            health_reason_codes=("R_UDP_NO_LOSS_OBS",),
        )

    computed = 100.0 * gaps_total / acks_total
    reported = reported_values[-1] if reported_values else None
    reconciled = reported is None or abs(reported - computed) <= 1e-6
    reasons: list[str] = []
    health: list[str] = []
    if saw_incomplete:
        reasons.append("M_CAPTURE_PARTIAL")
        health.append("R_CAPTURE_STARTED_MIDWAY")
    if not reconciled:
        reasons.append("M_CAPTURE_PARTIAL")
        health.append("R_DERIVED_UNAVAILABLE")
    observed_state = "partial" if reasons else "complete"
    loss_domain = "app" if gaps_total > 0 else "none"
    return CaptureLossObservation(
        sampled_at=sampled_at,
        peer_count=peers,
        observed_state=observed_state,
        loss_domain=loss_domain,
        app_gaps=gaps_total,
        app_acks=acks_total,
        app_loss_pct=computed,
        app_denominator={"kind": "bidirectional_ack_sum", "value": acks_total},
        kernel_loss_pct=None,
        kernel_denominator=None,
        reported_loss_pct=reported,
        loss_reconciled=reconciled,
        reason_codes=tuple(reasons),
        health_reason_codes=tuple(health),
    )


def evaluate_flow_loss(
    protocol: str,
    *,
    gaps: int | None = None,
    acks: int | None = None,
) -> CaptureLossObservation:
    """Evaluate one flow without downgrading interface loss to the flow."""

    if not isinstance(protocol, str) or not protocol:
        raise ZeekParseError("protocol is required")
    normalized = protocol.lower()
    if normalized in {"udp", "quic"}:
        return CaptureLossObservation(
            sampled_at=None,
            peer_count=1,
            observed_state="partial",
            loss_domain="unknown",
            app_gaps=gaps,
            app_acks=acks,
            app_loss_pct=None,
            app_denominator=None,
            kernel_loss_pct=None,
            kernel_denominator=None,
            reported_loss_pct=None,
            loss_reconciled=False,
            reason_codes=("M_CAPTURE_PARTIAL",),
            health_reason_codes=("R_UDP_NO_LOSS_OBS",),
        )
    if gaps is None or acks is None or acks == 0:
        return CaptureLossObservation(
            sampled_at=None,
            peer_count=1,
            observed_state="partial",
            loss_domain="unknown",
            app_gaps=gaps,
            app_acks=acks,
            app_loss_pct=None,
            app_denominator={"kind": "bidirectional_ack_sum", "value": acks} if acks is not None else None,
            kernel_loss_pct=None,
            kernel_denominator=None,
            reported_loss_pct=None,
            loss_reconciled=False,
            reason_codes=("M_CAPTURE_PARTIAL",),
            health_reason_codes=("R_UDP_NO_LOSS_OBS",),
        )
    computed = 100.0 * gaps / acks
    return CaptureLossObservation(
        sampled_at=None,
        peer_count=1,
        observed_state="complete",
        loss_domain="app" if gaps > 0 else "none",
        app_gaps=gaps,
        app_acks=acks,
        app_loss_pct=computed,
        app_denominator={"kind": "bidirectional_ack_sum", "value": acks},
        kernel_loss_pct=None,
        kernel_denominator=None,
        reported_loss_pct=None,
        loss_reconciled=True,
        reason_codes=(),
        health_reason_codes=(),
    )
