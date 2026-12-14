"""Collector that renders the frozen five-group SecurityDataMetrics v1 shape."""

from __future__ import annotations

import uuid
from typing import Any, Iterable

from .errors import MetricsBuildError
from .model import (
    CaptureInput,
    Counter,
    FragmentInput,
    MetricsProvenance,
    OBSERVED_STATES,
    ParseInput,
    QueueInput,
    SessionInput,
    worst_state,
)

_METRIC_ID_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
_CAPTURE_REASONS = frozenset(
    {"M_SAMPLE_INTERVAL_UNSET", "M_CAPTURE_PARTIAL", "M_CAPTURE_UNAVAILABLE", "M_CLOCK_UNTRUSTED", "M_SOURCE_UNAVAILABLE"}
)
_SESSION_REASONS = frozenset(
    {"M_SAMPLE_INTERVAL_UNSET", "M_SESSION_INCOMPLETE", "M_CLOCK_UNTRUSTED", "M_SOURCE_UNAVAILABLE"}
)
_QUEUE_REASONS = frozenset(
    {"M_SAMPLE_INTERVAL_UNSET", "M_QUEUE_PARTIAL", "M_QUEUE_FULL", "M_QUEUE_DROPPED", "M_CLOCK_UNTRUSTED", "M_SOURCE_UNAVAILABLE"}
)
_PARSE_REASONS = frozenset(
    {"M_SAMPLE_INTERVAL_UNSET", "M_PARSE_FAILURES", "M_PARSER_UNAVAILABLE", "M_CLOCK_UNTRUSTED", "M_SOURCE_UNAVAILABLE"}
)
_FRAGMENT_REASONS = frozenset(
    {"M_SAMPLE_INTERVAL_UNSET", "M_FRAGMENT_GAP", "M_FRAGMENT_OVERLAP", "M_CLOCK_UNTRUSTED", "M_SOURCE_UNAVAILABLE"}
)


def _dedupe(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _counter_or_none(value: Counter) -> int | None:
    return value.to_json()


def _positive_interval(value: int | None) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _finalize_state(explicit: str | None, *, can_complete: bool, auto_partial: bool, auto_unavailable: bool, reasons: list[str], partial_code: str, unavailable_code: str) -> str:
    if explicit is not None and explicit not in OBSERVED_STATES:
        raise MetricsBuildError(f"invalid observed_state {explicit!r}")
    if explicit == "complete":
        if not can_complete:
            raise MetricsBuildError("cannot report complete: required values are missing or invalid")
        return "complete"
    if explicit is not None:
        if explicit == "partial" and partial_code not in reasons:
            reasons.append(partial_code)
        if explicit == "unavailable" and unavailable_code not in reasons:
            reasons.append(unavailable_code)
        return explicit
    if auto_unavailable:
        if unavailable_code not in reasons:
            reasons.append(unavailable_code)
        return "unavailable"
    if auto_partial:
        if partial_code not in reasons:
            reasons.append(partial_code)
        return "partial"
    return "complete"


class MetricsCollector:
    """Allocate strictly increasing seq values and render snapshots."""

    def __init__(self, *, run_marker: str, epoch: int, provenance: MetricsProvenance):
        if not isinstance(run_marker, str) or not run_marker:
            raise MetricsBuildError("run_marker must be non-empty")
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise MetricsBuildError("epoch must be a non-negative integer")
        self.run_marker = run_marker
        self.epoch = epoch
        self.provenance = provenance
        self._last_seq = 0

    def next_seq(self) -> int:
        self._last_seq += 1
        return self._last_seq

    def metrics_id(self, seq: int) -> str:
        return str(uuid.uuid5(_METRIC_ID_NAMESPACE, f"{self.run_marker}:{self.epoch}:{seq}"))

    def snapshot(
        self,
        *,
        sampled_at: str,
        sample_interval_ms: int | None,
        capture: CaptureInput,
        session: SessionInput,
        queues: QueueInput,
        parse: ParseInput,
        fragment: FragmentInput,
        source: str = "platform",
        metrics_id: str | None = None,
    ) -> dict[str, Any]:
        seq = self.next_seq()
        groups = [
            self._capture(capture, sampled_at=sampled_at, interval=sample_interval_ms),
            self._session(session, sampled_at=sampled_at, interval=sample_interval_ms),
            self._queues(queues, sampled_at=sampled_at, interval=sample_interval_ms),
            self._parse(parse, sampled_at=sampled_at, interval=sample_interval_ms),
            self._fragment(fragment, sampled_at=sampled_at, interval=sample_interval_ms),
        ]
        observed_state = worst_state([group["observed_state"] for group in groups])
        document = {
            "schema": "xbits.security.metrics/v1",
            "metrics_id": metrics_id or self.metrics_id(seq),
            "run_marker": self.run_marker,
            "source": source,
            "sampled_at": sampled_at,
            "sample_interval_ms": sample_interval_ms,
            "observed_state": observed_state,
            "epoch": self.epoch,
            "capture": groups[0],
            "session_completeness": groups[1],
            "queues": groups[2],
            "parse_failures": groups[3],
            "fragment_boundary": groups[4],
            "seq": seq,
            "provenance": self.provenance.to_json(),
        }
        from .validation import validate_metrics

        validate_metrics(document)
        return document

    def _capture(self, capture: CaptureInput, *, sampled_at: str, interval: int | None) -> dict[str, Any]:
        if capture.source not in {"gateway", "recorder", "platform"}:
            raise MetricsBuildError(f"invalid capture source {capture.source!r}")
        reasons = _dedupe(capture.reason_codes)
        for code in reasons:
            if code not in _CAPTURE_REASONS:
                raise MetricsBuildError(f"{code} is not allowed in capture")
        if interval is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        if capture.clock_untrusted:
            reasons.append("M_CLOCK_UNTRUSTED")

        offered = capture.offered.to_json()
        app_drops = capture.app_drops.to_json()
        kernel_drops = capture.kernel_drops.to_json()
        app_den = capture.app_denominator.to_json()
        kernel_den = capture.kernel_denominator.to_json()
        if app_den is None and offered is not None:
            app_den = offered
        if app_den is not None and app_den > 0 and app_drops is not None:
            app_pct = 100.0 * app_drops / app_den
        elif app_den == 0:
            if app_drops not in (None, 0):
                raise MetricsBuildError("zero app denominator cannot explain a positive drop count")
            app_pct = None
        else:
            app_pct = None
        if kernel_den is not None and kernel_den > 0 and kernel_drops is not None:
            kernel_pct = 100.0 * kernel_drops / kernel_den
        elif kernel_den == 0:
            if kernel_drops not in (None, 0):
                raise MetricsBuildError("zero kernel denominator cannot explain a positive drop count")
            kernel_pct = None
        else:
            kernel_pct = None

        offered_zero = offered == 0
        if app_drops is None or kernel_drops is None or offered_zero:
            loss_domain = "unknown"
        elif app_drops > 0 and kernel_drops > 0:
            loss_domain = "both"
        elif app_drops > 0:
            loss_domain = "app"
        elif kernel_drops > 0:
            loss_domain = "kernel"
        elif app_den is not None and kernel_den is not None and app_den > 0 and kernel_den > 0:
            loss_domain = "none"
        else:
            loss_domain = "unknown"

        if loss_domain == "none":
            app_pct = 0
            kernel_pct = 0
        if loss_domain == "unknown":
            app_pct = None
            kernel_pct = None
            if "M_CAPTURE_PARTIAL" not in reasons and "M_CAPTURE_UNAVAILABLE" not in reasons:
                reasons.append("M_CAPTURE_PARTIAL")
        if offered_zero and "M_CAPTURE_PARTIAL" not in reasons:
            reasons.append("M_CAPTURE_PARTIAL")

        all_known = all(
            item.known
            for item in (
                capture.packets,
                capture.bytes,
                capture.offered,
                capture.ingested,
                capture.app_drops,
                capture.kernel_drops,
            )
        )
        all_unknown = not any(
            item.known
            for item in (
                capture.packets,
                capture.bytes,
                capture.offered,
                capture.ingested,
                capture.app_drops,
                capture.kernel_drops,
            )
        )
        can_complete = (
            _positive_interval(interval)
            and all_known
            and loss_domain != "unknown"
            and app_den is not None
            and kernel_den is not None
            and app_den > 0
            and kernel_den > 0
            and app_pct is not None
            and kernel_pct is not None
            and not offered_zero
        )
        if not all_known and "M_CAPTURE_PARTIAL" not in reasons and "M_CAPTURE_UNAVAILABLE" not in reasons:
            reasons.append("M_CAPTURE_PARTIAL")
        state = _finalize_state(
            capture.observed_state,
            can_complete=can_complete,
            auto_partial=not all_known or offered_zero or loss_domain == "unknown",
            auto_unavailable=all_unknown,
            reasons=reasons,
            partial_code="M_CAPTURE_PARTIAL",
            unavailable_code="M_CAPTURE_UNAVAILABLE",
        )
        if state == "complete" and not can_complete:
            raise MetricsBuildError("capture complete state is not supportable")
        return {
            "source": capture.source,
            "sampled_at": sampled_at,
            "sample_interval_ms": interval,
            "observed_state": state,
            "interface": capture.interface.to_json(),
            "packets": capture.packets.to_json(),
            "bytes": capture.bytes.to_json(),
            "offered": offered,
            "ingested": capture.ingested.to_json(),
            "drops": {"app": app_drops, "kernel": kernel_drops},
            "loss_domain": loss_domain,
            "run_marker": self.run_marker,
            "epoch": self.epoch,
            "reason_codes": _dedupe(reasons),
            "app_loss_pct": app_pct,
            "kernel_loss_pct": kernel_pct,
            "app_loss_denominator": None if app_den is None else {"kind": "offered_packets", "value": app_den},
            "kernel_loss_denominator": None if kernel_den is None else {"kind": "interface_rx", "value": kernel_den},
        }

    def _session(self, session: SessionInput, *, sampled_at: str, interval: int | None) -> dict[str, Any]:
        if session.source not in {"zeek", "platform"}:
            raise MetricsBuildError(f"invalid session source {session.source!r}")
        reasons = _dedupe(session.reason_codes)
        for code in reasons:
            if code not in _SESSION_REASONS:
                raise MetricsBuildError(f"{code} is not allowed in session_completeness")
        if interval is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        rows = []
        can_complete = _positive_interval(interval) and bool(session.protocols)
        for protocol in session.protocols:
            seen = protocol.sessions_seen.to_json()
            complete = protocol.sessions_complete.to_json()
            incomplete = protocol.sessions_incomplete.to_json()
            if None not in (seen, complete, incomplete):
                if seen != complete + incomplete:
                    raise MetricsBuildError(f"{protocol.protocol} session totals do not reconcile")
                ratio = None if seen == 0 else complete / seen
            else:
                ratio = None
            if ratio is None:
                can_complete = False
                if "M_SESSION_INCOMPLETE" not in reasons:
                    reasons.append("M_SESSION_INCOMPLETE")
            rows.append(
                {
                    "protocol": protocol.protocol,
                    "sessions_seen": seen,
                    "sessions_complete": complete,
                    "sessions_incomplete": incomplete,
                    "ratio": ratio,
                    "completeness_definition_version": protocol.completeness_definition_version,
                }
            )
        state = _finalize_state(
            session.observed_state,
            can_complete=can_complete,
            auto_partial=not can_complete,
            auto_unavailable=False,
            reasons=reasons,
            partial_code="M_SESSION_INCOMPLETE",
            unavailable_code="M_SOURCE_UNAVAILABLE",
        )
        if state == "complete" and not can_complete:
            raise MetricsBuildError("session complete state is not supportable")
        return {
            "source": session.source,
            "sampled_at": sampled_at,
            "sample_interval_ms": interval,
            "observed_state": state,
            "protocols": rows,
            "reason_codes": _dedupe(reasons),
            "run_marker": self.run_marker,
            "epoch": self.epoch,
        }

    def _queues(self, queues: QueueInput, *, sampled_at: str, interval: int | None) -> dict[str, Any]:
        if queues.source not in {"gateway", "recorder", "suricata", "zeek", "ndpi", "platform"}:
            raise MetricsBuildError(f"invalid queue source {queues.source!r}")
        reasons = _dedupe(queues.reason_codes)
        for code in reasons:
            if code not in _QUEUE_REASONS:
                raise MetricsBuildError(f"{code} is not allowed in queues")
        if interval is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        rows = []
        can_complete = _positive_interval(interval) and bool(queues.modules)
        any_unknown = False
        for module in queues.modules:
            values = {name: getattr(module, name) for name in ("depth", "high_watermark", "enqueued", "dequeued", "dropped", "full_events")}
            if not all(item.known for item in values.values()):
                any_unknown = True
                can_complete = False
            depth = values["depth"].to_json()
            high_watermark = values["high_watermark"].to_json()
            enqueued = values["enqueued"].to_json()
            dequeued = values["dequeued"].to_json()
            dropped = values["dropped"].to_json()
            full_events = values["full_events"].to_json()
            if depth is not None and high_watermark is not None and depth > high_watermark:
                raise MetricsBuildError(f"{module.module} depth exceeds high watermark")
            if None not in (enqueued, dequeued, dropped) and dequeued + dropped > enqueued:
                raise MetricsBuildError(f"{module.module} cumulative queue accounting is impossible")
            if dropped and dropped > 0:
                reasons.append("M_QUEUE_DROPPED")
            if full_events and full_events > 0:
                reasons.append("M_QUEUE_FULL")
            rows.append(
                {
                    "module": module.module,
                    "depth": depth,
                    "high_watermark": high_watermark,
                    "enqueued": enqueued,
                    "dequeued": dequeued,
                    "dropped": dropped,
                    "full_events": full_events,
                }
            )
        if any_unknown and "M_QUEUE_PARTIAL" not in reasons:
            reasons.append("M_QUEUE_PARTIAL")
        state = _finalize_state(
            queues.observed_state,
            can_complete=can_complete,
            auto_partial=not can_complete,
            auto_unavailable=False,
            reasons=reasons,
            partial_code="M_QUEUE_PARTIAL",
            unavailable_code="M_SOURCE_UNAVAILABLE",
        )
        if state == "complete" and not can_complete:
            raise MetricsBuildError("queue complete state is not supportable")
        return {
            "source": queues.source,
            "sampled_at": sampled_at,
            "sample_interval_ms": interval,
            "observed_state": state,
            "modules": rows,
            "reason_codes": _dedupe(reasons),
            "run_marker": self.run_marker,
            "epoch": self.epoch,
        }

    def _parse(self, parse: ParseInput, *, sampled_at: str, interval: int | None) -> dict[str, Any]:
        if parse.source not in {"suricata", "zeek", "ndpi", "platform"}:
            raise MetricsBuildError(f"invalid parse source {parse.source!r}")
        reasons = _dedupe(parse.reason_codes)
        for code in reasons:
            if code not in _PARSE_REASONS:
                raise MetricsBuildError(f"{code} is not allowed in parse_failures")
        if interval is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        rows = []
        can_complete = _positive_interval(interval) and bool(parse.parsers)
        for parser in parse.parsers:
            attempts = parser.attempts.to_json()
            failures = parser.failures.to_json()
            if attempts is not None and failures is not None:
                if failures > attempts:
                    raise MetricsBuildError(f"{parser.protocol}/{parser.parser} failures exceed attempts")
                ratio = None if attempts == 0 else failures / attempts
                if sum(parser.reason_counts.values()) != failures:
                    raise MetricsBuildError(f"{parser.protocol}/{parser.parser} reason_counts do not reconcile")
            else:
                ratio = None
            if ratio is None:
                can_complete = False
                if "M_PARSER_UNAVAILABLE" not in reasons:
                    reasons.append("M_PARSER_UNAVAILABLE")
            if failures and failures > 0 and "M_PARSE_FAILURES" not in reasons:
                reasons.append("M_PARSE_FAILURES")
            rows.append(
                {
                    "protocol": parser.protocol,
                    "parser": parser.parser,
                    "attempts": attempts,
                    "failures": failures,
                    "ratio": ratio,
                    "reason_counts": dict(parser.reason_counts),
                }
            )
        state = _finalize_state(
            parse.observed_state,
            can_complete=can_complete,
            auto_partial=not can_complete,
            auto_unavailable=False,
            reasons=reasons,
            partial_code="M_PARSER_UNAVAILABLE",
            unavailable_code="M_SOURCE_UNAVAILABLE",
        )
        if state == "complete" and not can_complete:
            raise MetricsBuildError("parse complete state is not supportable")
        return {
            "source": parse.source,
            "sampled_at": sampled_at,
            "sample_interval_ms": interval,
            "observed_state": state,
            "parsers": rows,
            "reason_codes": _dedupe(reasons),
            "run_marker": self.run_marker,
            "epoch": self.epoch,
        }

    def _fragment(self, fragment: FragmentInput, *, sampled_at: str, interval: int | None) -> dict[str, Any]:
        if fragment.source not in {"recorder", "gateway", "platform"}:
            raise MetricsBuildError(f"invalid fragment source {fragment.source!r}")
        reasons = _dedupe(fragment.reason_codes)
        for code in reasons:
            if code not in _FRAGMENT_REASONS:
                raise MetricsBuildError(f"{code} is not allowed in fragment_boundary")
        if interval is None:
            reasons.append("M_SAMPLE_INTERVAL_UNSET")
        values = {
            "roll": fragment.capture_shard_roll_period_s.to_json(),
            "sequence": fragment.capture_fragment_sequence.to_json(),
            "first": fragment.capture_first_packet_index.to_json(),
            "last": fragment.capture_last_packet_index.to_json(),
            "ip_gaps": fragment.ip_gaps.to_json(),
            "ip_overlaps": fragment.ip_overlaps.to_json(),
            "flow_gaps": fragment.flow_gaps.to_json(),
            "flow_overlaps": fragment.flow_overlaps.to_json(),
        }
        if values["first"] is not None and values["last"] is not None and values["first"] > values["last"]:
            raise MetricsBuildError("capture shard packet indexes are reversed")
        for name, code in (
            ("ip_gaps", "M_FRAGMENT_GAP"),
            ("flow_gaps", "M_FRAGMENT_GAP"),
            ("ip_overlaps", "M_FRAGMENT_OVERLAP"),
            ("flow_overlaps", "M_FRAGMENT_OVERLAP"),
        ):
            if values[name] is not None and values[name] > 0:
                reasons.append(code)
        unknown = any(value is None for value in values.values()) or fragment.capture_latest_shard_boundary is None
        can_complete = _positive_interval(interval) and not unknown and values["roll"] > 0
        if unknown and "M_SOURCE_UNAVAILABLE" not in reasons:
            reasons.append("M_SOURCE_UNAVAILABLE")
        state = _finalize_state(
            fragment.observed_state,
            can_complete=can_complete,
            auto_partial=not can_complete,
            auto_unavailable=False,
            reasons=reasons,
            partial_code="M_SOURCE_UNAVAILABLE",
            unavailable_code="M_SOURCE_UNAVAILABLE",
        )
        if state == "complete" and not can_complete:
            raise MetricsBuildError("fragment complete state is not supportable")
        return {
            "source": fragment.source,
            "sampled_at": sampled_at,
            "sample_interval_ms": interval,
            "observed_state": state,
            "capture_shard_roll_period_s": values["roll"],
            "capture_latest_shard_boundary": fragment.capture_latest_shard_boundary,
            "capture_fragment_sequence": values["sequence"],
            "capture_first_packet_index": values["first"],
            "capture_last_packet_index": values["last"],
            "reassembly": {
                "ip": {"gaps": values["ip_gaps"], "overlaps": values["ip_overlaps"]},
                "flow": {"gaps": values["flow_gaps"], "overlaps": values["flow_overlaps"]},
            },
            "reason_codes": _dedupe(reasons),
            "run_marker": self.run_marker,
            "epoch": self.epoch,
        }
