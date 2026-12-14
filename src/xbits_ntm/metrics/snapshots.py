"""Deterministic start/during/end snapshots and fault-injection pairs."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .collector import MetricsCollector
from .model import (
    CaptureInput,
    Counter,
    FragmentInput,
    InterfaceInput,
    MetricsProvenance,
    ParseInput,
    ParserInput,
    QueueInput,
    QueueModuleInput,
    SessionInput,
    SessionProtocolInput,
)
from .validation import explain_injection, validate_metrics_stream

_START = "2026-12-14T00:00:00.000000Z"
_DURING = "2026-12-14T00:00:01.000000Z"
_END = "2026-12-14T00:00:02.000000Z"
_INJECTED = "2026-12-14T00:00:03.000000Z"


def counter(value: int | None) -> Counter:
    return Counter.from_optional(value)


def _capture(
    *,
    offered: int,
    ingested: int,
    app_drops: int,
    kernel_drops: int,
    app_denominator: int,
    kernel_denominator: int,
    packets: int | None = None,
    bytes_: int | None = None,
) -> CaptureInput:
    return CaptureInput(
        interface=InterfaceInput(name="poc1", bpf_filter="tcp or udp", filter_revision="r1"),
        packets=counter(packets if packets is not None else offered),
        bytes=counter(bytes_ if bytes_ is not None else offered * 64),
        offered=counter(offered),
        ingested=counter(ingested),
        app_drops=counter(app_drops),
        kernel_drops=counter(kernel_drops),
        app_denominator=counter(app_denominator),
        kernel_denominator=counter(kernel_denominator),
        source="gateway",
    )


def _session(seen: int, complete: int, incomplete: int) -> SessionInput:
    return SessionInput(
        protocols=(
            SessionProtocolInput(
                protocol="tcp",
                sessions_seen=counter(seen),
                sessions_complete=counter(complete),
                sessions_incomplete=counter(incomplete),
            ),
        )
    )


def _queues(*, enqueued: int, dequeued: int, depth: int, dropped: int = 0, full_events: int = 0) -> QueueInput:
    return QueueInput(
        modules=(
            QueueModuleInput(
                module="capture",
                depth=counter(depth),
                high_watermark=counter(max(depth, 2)),
                enqueued=counter(enqueued),
                dequeued=counter(dequeued),
                dropped=counter(dropped),
                full_events=counter(full_events),
            ),
        )
    )


def _parse(*, attempts: int, failures: int) -> ParseInput:
    return ParseInput(
        parsers=(
            ParserInput(
                protocol="tls",
                parser="suricata",
                attempts=counter(attempts),
                failures=counter(failures),
                reason_counts={} if failures == 0 else {"M_PARSE_FAILURES": failures},
            ),
        )
    )


def _fragment(*, sequence: int, first: int, last: int, gaps: int = 0, overlaps: int = 0) -> FragmentInput:
    return FragmentInput(
        capture_shard_roll_period_s=counter(60),
        capture_latest_shard_boundary="2026-12-14T00:00:00.000000Z",
        capture_fragment_sequence=counter(sequence),
        capture_first_packet_index=counter(first),
        capture_last_packet_index=counter(last),
        ip_gaps=counter(gaps),
        ip_overlaps=counter(overlaps),
        flow_gaps=counter(gaps),
        flow_overlaps=counter(overlaps),
    )


@dataclass(frozen=True)
class SnapshotSeries:
    start: dict[str, Any]
    during: dict[str, Any]
    end: dict[str, Any]

    def as_list(self) -> list[dict[str, Any]]:
        return [self.start, self.during, self.end]

    def validate(self) -> None:
        validate_metrics_stream(self.as_list())


@dataclass(frozen=True)
class InjectionComparison:
    before: dict[str, Any]
    after: dict[str, Any]
    zero_offered: dict[str, Any]
    explanations: tuple[dict[str, Any], ...]
    injections: tuple[dict[str, Any], ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "before": self.before,
            "after": self.after,
            "zero_offered": self.zero_offered,
            "explanations": list(self.explanations),
            "injections": list(self.injections),
        }


def build_deterministic_series(
    *,
    run_marker: str,
    epoch: int,
    provenance: MetricsProvenance,
) -> SnapshotSeries:
    collector = MetricsCollector(run_marker=run_marker, epoch=epoch, provenance=provenance)
    start = collector.snapshot(
        sampled_at=_START,
        sample_interval_ms=1000,
        capture=_capture(offered=1000, ingested=1000, app_drops=0, kernel_drops=0, app_denominator=1000, kernel_denominator=1000),
        session=_session(10, 10, 0),
        queues=_queues(enqueued=10, dequeued=10, depth=0),
        parse=_parse(attempts=10, failures=0),
        fragment=_fragment(sequence=0, first=0, last=9),
    )
    during = collector.snapshot(
        sampled_at=_DURING,
        sample_interval_ms=1000,
        capture=_capture(offered=2000, ingested=1999, app_drops=1, kernel_drops=0, app_denominator=2000, kernel_denominator=2000),
        session=_session(20, 20, 0),
        queues=_queues(enqueued=20, dequeued=19, depth=1),
        parse=_parse(attempts=20, failures=0),
        fragment=_fragment(sequence=1, first=10, last=19),
    )
    end = collector.snapshot(
        sampled_at=_END,
        sample_interval_ms=1000,
        capture=_capture(offered=3000, ingested=2997, app_drops=3, kernel_drops=0, app_denominator=3000, kernel_denominator=3000),
        session=_session(30, 29, 1),
        queues=_queues(enqueued=30, dequeued=28, depth=2),
        parse=_parse(attempts=30, failures=0),
        fragment=_fragment(sequence=2, first=20, last=29),
    )
    series = SnapshotSeries(start=start, during=during, end=end)
    series.validate()
    return series


def build_injection_comparison(
    *,
    run_marker: str,
    epoch: int,
    provenance: MetricsProvenance,
) -> InjectionComparison:
    collector = MetricsCollector(run_marker=run_marker, epoch=epoch, provenance=provenance)
    before = collector.snapshot(
        sampled_at=_START,
        sample_interval_ms=1000,
        capture=_capture(offered=1000, ingested=1000, app_drops=0, kernel_drops=0, app_denominator=1000, kernel_denominator=1000),
        session=_session(10, 10, 0),
        queues=_queues(enqueued=10, dequeued=10, depth=0),
        parse=_parse(attempts=10, failures=0),
        fragment=_fragment(sequence=0, first=0, last=9),
    )
    after = collector.snapshot(
        sampled_at=_INJECTED,
        sample_interval_ms=1000,
        capture=_capture(offered=1000, ingested=900, app_drops=100, kernel_drops=50, app_denominator=1000, kernel_denominator=5000),
        session=_session(10, 6, 4),
        queues=_queues(enqueued=100, dequeued=90, depth=7, dropped=3, full_events=2),
        parse=_parse(attempts=100, failures=5),
        fragment=_fragment(sequence=1, first=10, last=19, gaps=2, overlaps=1),
    )
    zero_offered = collector.snapshot(
        sampled_at=_INJECTED,
        sample_interval_ms=1000,
        capture=_capture(offered=0, ingested=0, app_drops=0, kernel_drops=0, app_denominator=0, kernel_denominator=0),
        session=_session(10, 10, 0),
        queues=_queues(enqueued=10, dequeued=10, depth=0),
        parse=_parse(attempts=10, failures=0),
        fragment=_fragment(sequence=1, first=10, last=19),
    )
    validate_metrics_stream([before, after, zero_offered])
    injections = (
        {"kind": "capture_app_and_kernel_loss", "expected": ["loss_domain=both"]},
        {"kind": "queue_full_and_dropped", "expected": ["M_QUEUE_FULL", "M_QUEUE_DROPPED"]},
        {"kind": "parse_failures", "expected": ["M_PARSE_FAILURES"]},
        {"kind": "fragment_gap_and_overlap", "expected": ["M_FRAGMENT_GAP", "M_FRAGMENT_OVERLAP"]},
        {"kind": "zero_offered", "expected": ["M_CAPTURE_PARTIAL"]},
    )
    return InjectionComparison(
        before=before,
        after=after,
        zero_offered=zero_offered,
        explanations=tuple(explain_injection(before, after)),
        injections=injections,
    )
