"""Liveness probing that never fabricates classification or risk results."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable


class LivenessState(str, Enum):
    RUNNING = "RUNNING"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class LivenessResult:
    state: LivenessState
    checked_at: str
    detail: str
    classification_events: tuple[dict[str, Any], ...] = ()


def probe_liveness(checker: Callable[[], bool], *, checked_at: str) -> LivenessResult:
    """Report process liveness only; this function has no classification path."""

    try:
        alive = bool(checker())
    except Exception as exc:  # liveness must not crash the adapter pipeline
        return LivenessResult(LivenessState.UNAVAILABLE, checked_at, f"probe failed: {exc}")
    if alive:
        return LivenessResult(LivenessState.RUNNING, checked_at, "process probe succeeded")
    return LivenessResult(LivenessState.UNAVAILABLE, checked_at, "process probe failed")
