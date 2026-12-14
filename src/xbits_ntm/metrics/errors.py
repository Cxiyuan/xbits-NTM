"""Error boundaries for the metrics collector and validator adapter."""

from __future__ import annotations


class MetricsBuildError(RuntimeError):
    """The caller supplied a combination that cannot be represented."""


class MetricsValidationError(RuntimeError):
    """A snapshot or stream violates a frozen metrics invariant."""

    def __init__(self, invariant: str, message: str):
        super().__init__(f"{invariant}: {message}")
        self.invariant = invariant
        self.message = message

