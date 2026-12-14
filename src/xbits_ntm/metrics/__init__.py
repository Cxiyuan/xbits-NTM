"""Deterministic SecurityDataMetrics collection for item 63.

The collector distinguishes an unmeasured value (``None``) from a real zero
(``0``), always emits all five required groups, and never promotes a partial
snapshot to ``observed_state=complete``.
"""

from .errors import MetricsBuildError, MetricsValidationError
from .model import (
    OBSERVED_STATES,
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
    worst_state,
)
from .collector import MetricsCollector
from .snapshots import InjectionComparison, SnapshotSeries, build_deterministic_series, build_injection_comparison
from .validation import explain_injection, validate_metrics, validate_metrics_stream
from .adapter import FrozenContractAdapter

__all__ = [
    "OBSERVED_STATES",
    "CaptureInput",
    "Counter",
    "FragmentInput",
    "FrozenContractAdapter",
    "InjectionComparison",
    "InterfaceInput",
    "MetricsBuildError",
    "MetricsCollector",
    "MetricsProvenance",
    "MetricsValidationError",
    "ParseInput",
    "ParserInput",
    "QueueInput",
    "QueueModuleInput",
    "SessionInput",
    "SessionProtocolInput",
    "SnapshotSeries",
    "build_deterministic_series",
    "build_injection_comparison",
    "explain_injection",
    "validate_metrics",
    "validate_metrics_stream",
    "worst_state",
]
