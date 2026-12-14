"""DeliveryReceipt schema adapter.

The receipt is a transport acknowledgement only.  It deliberately has no
finding, conclusion, or semantic status field, so a successful receipt can
never substitute for a semantic PASS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from xbits_ntm.delivery.errors import ReceiptValidationError
from xbits_ntm.delivery.model import SHA256_RE, STABLE_ID_RE, UTC_RE


RECEIPT_FIELDS = frozenset({"event_id", "sink", "accepted_at", "status", "retry_count", "content_sha256"})
RECEIPT_STATUSES = frozenset({"accepted", "duplicate", "rejected"})


@dataclass(frozen=True)
class SinkAck:
    event_id: str
    sink: str
    accepted_at: str
    status: str
    content_sha256: str


def _parse_utc(value: Any, label: str) -> None:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        raise ReceiptValidationError(f"{label} must be UTC with microsecond precision")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as exc:
        raise ReceiptValidationError(f"{label} is not a valid UTC timestamp") from exc


def make_receipt(
    *,
    event_id: str,
    sink: str,
    accepted_at: str,
    status: str,
    retry_count: int,
    content_sha256: str,
) -> dict[str, Any]:
    receipt = {
        "event_id": event_id,
        "sink": sink,
        "accepted_at": accepted_at,
        "status": status,
        "retry_count": retry_count,
        "content_sha256": content_sha256,
    }
    validate_receipt(receipt)
    return receipt


def validate_receipt(receipt: Mapping[str, Any], *, schema: Mapping[str, Any] | None = None) -> None:
    if not isinstance(receipt, Mapping):
        raise ReceiptValidationError("receipt must be an object")
    if set(receipt) != RECEIPT_FIELDS:
        missing = sorted(RECEIPT_FIELDS - set(receipt))
        extra = sorted(set(receipt) - RECEIPT_FIELDS)
        raise ReceiptValidationError(f"receipt fields differ; missing={missing}, extra={extra}")
    if not isinstance(receipt["event_id"], str) or STABLE_ID_RE.fullmatch(receipt["event_id"]) is None:
        raise ReceiptValidationError("receipt.event_id must be a stable UUID")
    if not isinstance(receipt["sink"], str) or not receipt["sink"]:
        raise ReceiptValidationError("receipt.sink must be a non-empty string")
    _parse_utc(receipt["accepted_at"], "receipt.accepted_at")
    if receipt["status"] not in RECEIPT_STATUSES:
        raise ReceiptValidationError(f"receipt.status must be one of {sorted(RECEIPT_STATUSES)}")
    retry_count = receipt["retry_count"]
    if not isinstance(retry_count, int) or isinstance(retry_count, bool) or retry_count < 0:
        raise ReceiptValidationError("receipt.retry_count must be a nonnegative integer")
    if not isinstance(receipt["content_sha256"], str) or SHA256_RE.fullmatch(receipt["content_sha256"]) is None:
        raise ReceiptValidationError("receipt.content_sha256 must be a nonzero lowercase SHA-256")
    if schema is not None:
        try:
            from jsonschema import Draft202012Validator
        except ImportError as exc:  # pragma: no cover - CI installs jsonschema
            raise ReceiptValidationError(f"jsonschema is required for schema validation: {exc}") from exc
        errors = sorted(Draft202012Validator(schema).iter_errors(dict(receipt)), key=lambda error: list(error.path))
        if errors:
            raise ReceiptValidationError("receipt fails the frozen module-objects schema: " + "; ".join(error.message for error in errors))


def receipt_is_semantic_pass(receipt: Mapping[str, Any]) -> bool:
    """A delivery receipt never carries or implies a semantic PASS."""

    return False
