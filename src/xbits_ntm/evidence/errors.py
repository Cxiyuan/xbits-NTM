"""Errors raised by the item 63 evidence resolver (M1-05)."""

from __future__ import annotations


class EvidenceError(RuntimeError):
    """Base class for deterministic evidence failures."""


class EvidenceIndexError(EvidenceError):
    """The recorder index is malformed or claims a non-recorder producer."""


class EvidenceResolutionError(EvidenceError):
    """An evidence key cannot be resolved without weakening the gate."""


class EvidenceGateError(EvidenceError):
    """A TRUE finding lacks resolved, replayable, hash-bound recorder evidence."""
