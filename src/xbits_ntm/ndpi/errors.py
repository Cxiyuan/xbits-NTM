"""Deterministic nDPI adapter failures."""

from __future__ import annotations


class NdpiAdapterError(ValueError):
    """A deterministic adapter failure with a contract-level error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
