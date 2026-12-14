"""Value objects for the five-group SecurityDataMetrics snapshot."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

OBSERVED_STATES = frozenset({"complete", "partial", "unavailable"})
_SEVERITY = {"complete": 0, "partial": 1, "unavailable": 2}


def worst_state(states: list[str] | tuple[str, ...]) -> str:
    if not states:
        raise ValueError("at least one observed_state is required")
    for state in states:
        if state not in OBSERVED_STATES:
            raise ValueError(f"invalid observed_state {state!r}")
    return max(states, key=lambda state: _SEVERITY[state])


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Counter:
    """A counter that is either measured (including a real zero) or unknown."""

    known: bool
    value: int | None

    @classmethod
    def known_value(cls, value: int) -> "Counter":
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("counter value must be a non-negative integer")
        return cls(True, value)

    @classmethod
    def unknown(cls) -> "Counter":
        return cls(False, None)

    @classmethod
    def from_optional(cls, value: int | None) -> "Counter":
        return cls.unknown() if value is None else cls.known_value(value)

    def to_json(self) -> int | None:
        return self.value if self.known else None

    def __int__(self) -> int:
        if not self.known or self.value is None:
            raise ValueError("unknown counter has no integer value")
        return self.value


def counter(value: int | None) -> Counter:
    return Counter.from_optional(value)


@dataclass(frozen=True)
class MetricsProvenance:
    metric_registry_version: str
    metric_registry_sha256: str
    contract_invariants_version: str
    contract_invariants_sha256: str

    def to_json(self) -> dict[str, str]:
        return {
            "metric_registry_version": self.metric_registry_version,
            "metric_registry_sha256": self.metric_registry_sha256,
            "contract_invariants_version": self.contract_invariants_version,
            "contract_invariants_sha256": self.contract_invariants_sha256,
        }


@dataclass(frozen=True)
class InterfaceInput:
    name: str
    bpf_filter: str | None = None
    filter_revision: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "bpf_filter": self.bpf_filter, "filter_revision": self.filter_revision}


@dataclass(frozen=True)
class CaptureInput:
    interface: InterfaceInput
    packets: Counter = field(default_factory=Counter.unknown)
    bytes: Counter = field(default_factory=Counter.unknown)
    offered: Counter = field(default_factory=Counter.unknown)
    ingested: Counter = field(default_factory=Counter.unknown)
    app_drops: Counter = field(default_factory=Counter.unknown)
    kernel_drops: Counter = field(default_factory=Counter.unknown)
    app_denominator: Counter = field(default_factory=Counter.unknown)
    kernel_denominator: Counter = field(default_factory=Counter.unknown)
    source: str = "gateway"
    observed_state: str | None = None
    reason_codes: tuple[str, ...] = ()
    clock_untrusted: bool = False


@dataclass(frozen=True)
class SessionProtocolInput:
    protocol: str
    sessions_seen: Counter
    sessions_complete: Counter
    sessions_incomplete: Counter
    completeness_definition_version: str = "v1"


@dataclass(frozen=True)
class SessionInput:
    protocols: tuple[SessionProtocolInput, ...]
    source: str = "zeek"
    observed_state: str | None = None
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class QueueModuleInput:
    module: str
    depth: Counter
    high_watermark: Counter
    enqueued: Counter
    dequeued: Counter
    dropped: Counter
    full_events: Counter


@dataclass(frozen=True)
class QueueInput:
    modules: tuple[QueueModuleInput, ...]
    source: str = "gateway"
    observed_state: str | None = None
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParserInput:
    protocol: str
    parser: str
    attempts: Counter
    failures: Counter
    reason_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class ParseInput:
    parsers: tuple[ParserInput, ...]
    source: str = "suricata"
    observed_state: str | None = None
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class FragmentInput:
    capture_shard_roll_period_s: Counter
    capture_latest_shard_boundary: str | None
    capture_fragment_sequence: Counter
    capture_first_packet_index: Counter
    capture_last_packet_index: Counter
    ip_gaps: Counter = field(default_factory=Counter.unknown)
    ip_overlaps: Counter = field(default_factory=Counter.unknown)
    flow_gaps: Counter = field(default_factory=Counter.unknown)
    flow_overlaps: Counter = field(default_factory=Counter.unknown)
    source: str = "recorder"
    observed_state: str | None = None
    reason_codes: tuple[str, ...] = ()
