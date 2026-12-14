"""Deterministic delivery failures and their contract error codes."""

from __future__ import annotations


class DeliveryError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class SinkUnavailable(DeliveryError):
    def __init__(self, message: str) -> None:
        super().__init__("E_SINK_UNAVAILABLE", message)


class SinkRejected(DeliveryError):
    def __init__(self, message: str) -> None:
        super().__init__("E_SINK_REJECTED", message)


class ReceiptValidationError(DeliveryError):
    def __init__(self, message: str) -> None:
        super().__init__("E_CONTRACT_INVALID", message)
