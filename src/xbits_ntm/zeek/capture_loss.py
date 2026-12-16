"""Zeek capture_loss evaluation.

Zeek's capture_loss.log is an application/ACK-domain observation.  It is not
an interface kernel drop counter.  A zero app gap therefore proves only that
the app side was zero; it cannot prove that the interface side was zero unless
a kernel observation is supplied explicitly.

Reconciliation is performed per (peer, interval) bucket.  Row-wise agreement
is not equivalent to agreement of the weighted window.  ``reconcile_basis``
tells callers which claim was actually proven.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .errors import ZeekParseError
from .model import ZeekLog, ZeekLogSet, ZeekRecord, format_utc_microseconds

_EPSILON = 1e-6


@dataclass(frozen=True)
class KernelLossObservation:
    """An explicit kernel-side observation supplied by a capture authority."""

    observed: bool
    loss_pct: float | None = None
    denominator: Mapping[str, Any] | None = None
    authority: str = "kernel"


@dataclass(frozen=True)
class LossBucket:
    peer: str | None
    interval: str | None
    row_count: int
    gaps: int
    acks: int
    computed_pct: float | None
    reported_pct: float | None
    status: str
    detail: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "peer": self.peer,
            "interval": self.interval,
            "ts": self.interval,
            "loss": self.computed_pct,
            "intervals": self.row_count,
            "row_count": self.row_count,
            "gaps": self.gaps,
            "acks": self.acks,
            "computed_pct": self.computed_pct,
            "reported_pct": self.reported_pct,
            "status": self.status,
            "detail": self.detail,
        }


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
    app_observed: bool
    app_authority: str
    app_zero_proven: bool
    kernel_loss_pct: float | None
    kernel_denominator: dict[str, Any] | None
    kernel_observed: bool
    kernel_authority: str | None
    kernel_zero_proven: bool
    aggregate_gaps: int | None
    aggregate_acks: int | None
    aggregate_loss_pct: float | None
    aggregate_denominator: dict[str, Any] | None
    reported_loss_pct: float | None
    window_reported_loss_pct: float | None
    loss_reconciled: bool
    reconciliation_state: str
    reconcile_basis: str
    reconciliation: tuple[LossBucket, ...]
    reason_codes: tuple[str, ...]
    health_reason_codes: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "sampled_at": self.sampled_at,
            "peer_count": self.peer_count,
            "observed_state": self.observed_state,
            "loss_domain": self.loss_domain,
            "observation": {
                "app": {
                    "observed": self.app_observed,
                    "authority": self.app_authority,
                    "zero_proven": self.app_zero_proven,
                },
                "kernel": {
                    "observed": self.kernel_observed,
                    "authority": self.kernel_authority,
                    "zero_proven": self.kernel_zero_proven,
                },
            },
            "app": {
                "gaps": self.app_gaps,
                "acks": self.app_acks,
                "loss_pct": self.app_loss_pct,
                "denominator": self.app_denominator,
                "observed": self.app_observed,
                "authority": self.app_authority,
                "zero_proven": self.app_zero_proven,
            },
            "kernel": {
                "loss_pct": self.kernel_loss_pct,
                "denominator": self.kernel_denominator,
                "observed": self.kernel_observed,
                "authority": self.kernel_authority,
                "zero_proven": self.kernel_zero_proven,
            },
            "aggregate": {
                "gaps": self.aggregate_gaps,
                "acks": self.aggregate_acks,
                "loss_pct": self.aggregate_loss_pct,
                "denominator": self.aggregate_denominator,
            },
            "reported_loss_pct": self.reported_loss_pct,
            "window_reported_loss_pct": self.window_reported_loss_pct,
            "loss_reconciled": self.loss_reconciled,
            "reconciliation_state": self.reconciliation_state,
            "reconcile_basis": self.reconcile_basis,
            "reconciliation": [bucket.to_json() for bucket in self.reconciliation],
            "reason_codes": list(self.reason_codes),
            "health_reason_codes": list(self.health_reason_codes),
        }


def _records(log_set: ZeekLogSet) -> Iterable[tuple[ZeekLog, ZeekRecord]]:
    paths = [path for path in log_set.logs if path == "capture_loss"]
    if not paths:
        paths = [path for path in log_set.logs if path.endswith("capture_loss")]
    for path in paths:
        yield from log_set.iter_records(path)


def _close(actual: float, expected: float) -> bool:
    return abs(actual - expected) <= _EPSILON


def _combine(states: Iterable[str]) -> str:
    values = tuple(states)
    if "mismatch" in values:
        return "mismatch"
    if "unverifiable" in values:
        return "unverifiable"
    if "verified" in values:
        return "verified"
    return "unavailable"


def _loss_domain(
    *,
    app_observed: bool,
    app_gaps: int | None,
    kernel_observed: bool,
    kernel_loss_pct: float | None,
    kernel_zero_proven: bool,
) -> str:
    app_positive = app_observed and app_gaps is not None and app_gaps > 0
    app_zero = app_observed and app_gaps == 0
    kernel_positive = kernel_observed and kernel_loss_pct is not None and kernel_loss_pct > 0
    if app_positive and kernel_positive:
        return "both"
    if app_positive:
        return "app"
    if kernel_positive:
        return "kernel"
    if app_zero and kernel_zero_proven:
        return "none"
    return "unknown"


def _kernel_view(
    kernel: KernelLossObservation | None,
) -> tuple[bool, float | None, dict[str, Any] | None, str | None, bool]:
    if kernel is None:
        return False, None, None, None, False
    if not kernel.observed:
        if kernel.loss_pct is not None or kernel.denominator is not None:
            raise ZeekParseError("unobserved kernel loss cannot carry values")
        return False, None, None, kernel.authority or "kernel", False
    loss_pct = kernel.loss_pct
    if not isinstance(loss_pct, (int, float)) or isinstance(loss_pct, bool) or not 0 <= float(loss_pct) <= 100:
        raise ZeekParseError("observed kernel loss requires a percentage in 0..100")
    denominator = None
    zero_proven = False
    if kernel.denominator is not None:
        denominator = dict(kernel.denominator)
        if denominator.get("kind") != "interface_rx":
            raise ZeekParseError("kernel loss denominator kind must be interface_rx")
        value = denominator.get("value")
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ZeekParseError("kernel loss denominator value must be a non-negative integer")
        zero_proven = float(loss_pct) == 0 and value > 0
    return True, float(loss_pct), denominator, kernel.authority or "kernel", zero_proven


def evaluate_capture_loss(
    log_set: ZeekLogSet,
    *,
    kernel: KernelLossObservation | None = None,
    window_reported_loss_pct: float | None = None,
) -> CaptureLossObservation:
    """Aggregate capture_loss rows without inventing a denominator."""

    rows: list[tuple[str | None, str | None, int, int, float | None]] = []
    latest_ts: Any = None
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
        peer = record.get("peer")
        peer_key = peer if isinstance(peer, str) and peer else None
        ts = record.get("ts")
        interval_key = None
        if ts is not None:
            interval_key = format_utc_microseconds(ts)
            if latest_ts is None or float(ts) >= float(latest_ts):
                latest_ts = ts
        if percent is None:
            reported = None
        else:
            try:
                reported = float(percent)
            except (TypeError, ValueError) as exc:
                raise ZeekParseError("capture_loss percent_lost must be numeric") from exc
            if not math.isfinite(reported) or not 0 <= reported <= 100:
                raise ZeekParseError("capture_loss percent_lost must be in 0..100")
        rows.append((peer_key, interval_key, gaps, acks, reported))

    kernel_observed, kernel_loss_pct, kernel_denominator, kernel_authority, kernel_zero_proven = _kernel_view(kernel)
    sampled_at = None if latest_ts is None else format_utc_microseconds(latest_ts)
    peer_count = len(rows)
    gaps_total = sum(row[2] for row in rows)
    acks_total = sum(row[3] for row in rows)
    aggregate_loss_pct = 100.0 * gaps_total / acks_total if acks_total > 0 else None
    aggregate_denominator = {"kind": "bidirectional_ack_sum", "value": acks_total} if peer_count > 0 else None
    app_observed = peer_count > 0 and acks_total > 0
    app_zero_proven = app_observed and gaps_total == 0
    last_reported = next((row[4] for row in reversed(rows) if row[4] is not None), None)

    buckets: list[LossBucket] = []
    grouped: dict[tuple[str | None, str | None], list[tuple[int, int, float | None]]] = {}
    for peer, interval, gaps, acks, reported in rows:
        grouped.setdefault((peer, interval), []).append((gaps, acks, reported))
    for (peer, interval), values in sorted(grouped.items(), key=lambda item: (str(item[0][0]), str(item[0][1]))):
        gaps = sum(value[0] for value in values)
        acks = sum(value[1] for value in values)
        reported_values = sorted({round(value[2], 9) for value in values if value[2] is not None})
        status = "verified"
        detail = None
        if peer is None or interval is None:
            status = "unverifiable"
            detail = "peer/interval key cannot be aligned"
        elif len(reported_values) > 1:
            status = "unverifiable"
            detail = "bucket carries conflicting reported percentages"
        elif not reported_values:
            status = "unverifiable"
            detail = "bucket has no reported percentage"
        elif acks == 0:
            status = "unverifiable"
            detail = "zero ACK denominator cannot prove loss"
        else:
            computed = 100.0 * gaps / acks
            if not _close(computed, reported_values[0]):
                status = "mismatch"
                detail = "reported percentage does not match bucket gaps/acks"
        computed_pct = 100.0 * gaps / acks if acks > 0 else None
        buckets.append(
            LossBucket(
                peer=peer,
                interval=interval,
                row_count=len(values),
                gaps=gaps,
                acks=acks,
                computed_pct=computed_pct,
                reported_pct=reported_values[0] if len(reported_values) == 1 else None,
                status=status,
                detail=detail,
            )
        )

    rowwise_state = "unavailable" if not buckets else _combine(bucket.status for bucket in buckets)
    weighted_state = "unavailable"
    if window_reported_loss_pct is not None:
        if not isinstance(window_reported_loss_pct, (int, float)) or isinstance(window_reported_loss_pct, bool):
            raise ZeekParseError("window_reported_loss_pct must be numeric")
        if aggregate_loss_pct is None:
            weighted_state = "unverifiable"
        elif _close(float(window_reported_loss_pct), aggregate_loss_pct):
            weighted_state = "verified"
        else:
            weighted_state = "mismatch"
    reconciliation_state = rowwise_state if window_reported_loss_pct is None else _combine((rowwise_state, weighted_state))
    if peer_count == 0:
        reconcile_basis = "unavailable"
    elif window_reported_loss_pct is None:
        reconcile_basis = "rowwise"
    else:
        reconcile_basis = "weighted"

    reasons: list[str] = []
    health: list[str] = []
    if peer_count == 0:
        reasons.append("M_CAPTURE_UNAVAILABLE")
        health.append("R_ENGINE_UNAVAILABLE")
    if app_observed and acks_total == 0:
        reasons.append("M_CAPTURE_PARTIAL")
        health.append("R_UDP_NO_LOSS_OBS")
    if peer_count > 0 and not app_observed:
        reasons.append("M_CAPTURE_PARTIAL")
        health.append("R_UDP_NO_LOSS_OBS")
    if saw_incomplete:
        reasons.append("M_CAPTURE_PARTIAL")
        health.append("R_CAPTURE_STARTED_MIDWAY")
    if reconciliation_state in {"mismatch", "unverifiable"}:
        reasons.append("M_CAPTURE_PARTIAL")
    reason_codes = tuple(dict.fromkeys(reasons))
    health_reason_codes = tuple(dict.fromkeys(health))
    if peer_count == 0:
        observed_state = "unavailable"
    else:
        observed_state = "partial" if reason_codes else "complete"
    loss_domain = _loss_domain(
        app_observed=app_observed,
        app_gaps=gaps_total,
        kernel_observed=kernel_observed,
        kernel_loss_pct=kernel_loss_pct,
        kernel_zero_proven=kernel_zero_proven,
    )
    return CaptureLossObservation(
        sampled_at=sampled_at,
        peer_count=peer_count,
        observed_state=observed_state,
        loss_domain=loss_domain,
        app_gaps=gaps_total if peer_count > 0 else None,
        app_acks=acks_total if peer_count > 0 else None,
        app_loss_pct=aggregate_loss_pct,
        app_denominator=aggregate_denominator,
        app_observed=app_observed,
        app_authority="zeek_capture_loss",
        app_zero_proven=app_zero_proven,
        kernel_loss_pct=kernel_loss_pct,
        kernel_denominator=kernel_denominator,
        kernel_observed=kernel_observed,
        kernel_authority=kernel_authority,
        kernel_zero_proven=kernel_zero_proven,
        aggregate_gaps=gaps_total if peer_count > 0 else None,
        aggregate_acks=acks_total if peer_count > 0 else None,
        aggregate_loss_pct=aggregate_loss_pct,
        aggregate_denominator=aggregate_denominator,
        reported_loss_pct=last_reported,
        window_reported_loss_pct=float(window_reported_loss_pct) if window_reported_loss_pct is not None else None,
        loss_reconciled=reconciliation_state == "verified",
        reconciliation_state=reconciliation_state,
        reconcile_basis=reconcile_basis,
        reconciliation=tuple(buckets),
        reason_codes=reason_codes,
        health_reason_codes=health_reason_codes,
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
            app_observed=False,
            app_authority="zeek_capture_loss",
            app_zero_proven=False,
            kernel_loss_pct=None,
            kernel_denominator=None,
            kernel_observed=False,
            kernel_authority=None,
            kernel_zero_proven=False,
            aggregate_gaps=None,
            aggregate_acks=None,
            aggregate_loss_pct=None,
            aggregate_denominator=None,
            reported_loss_pct=None,
            window_reported_loss_pct=None,
            loss_reconciled=False,
            reconciliation_state="unavailable",
            reconcile_basis="unavailable",
            reconciliation=(),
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
            app_observed=False,
            app_authority="zeek_capture_loss",
            app_zero_proven=False,
            kernel_loss_pct=None,
            kernel_denominator=None,
            kernel_observed=False,
            kernel_authority=None,
            kernel_zero_proven=False,
            aggregate_gaps=None,
            aggregate_acks=None,
            aggregate_loss_pct=None,
            aggregate_denominator={"kind": "bidirectional_ack_sum", "value": acks} if acks is not None else None,
            reported_loss_pct=None,
            window_reported_loss_pct=None,
            loss_reconciled=False,
            reconciliation_state="unavailable",
            reconcile_basis="unavailable",
            reconciliation=(),
            reason_codes=("M_CAPTURE_PARTIAL",),
            health_reason_codes=("R_UDP_NO_LOSS_OBS",),
        )
    computed = 100.0 * gaps / acks
    return CaptureLossObservation(
        sampled_at=None,
        peer_count=1,
        observed_state="complete",
        loss_domain="app" if gaps > 0 else "unknown",
        app_gaps=gaps,
        app_acks=acks,
        app_loss_pct=computed,
        app_denominator={"kind": "bidirectional_ack_sum", "value": acks},
        app_observed=True,
        app_authority="zeek_capture_loss",
        app_zero_proven=gaps == 0,
        kernel_loss_pct=None,
        kernel_denominator=None,
        kernel_observed=False,
        kernel_authority=None,
        kernel_zero_proven=False,
        aggregate_gaps=gaps,
        aggregate_acks=acks,
        aggregate_loss_pct=computed,
        aggregate_denominator={"kind": "bidirectional_ack_sum", "value": acks},
        reported_loss_pct=None,
        window_reported_loss_pct=None,
        loss_reconciled=False,
        reconciliation_state="unavailable",
        reconcile_basis="unavailable",
        reconciliation=(),
        reason_codes=(),
        health_reason_codes=(),
    )
