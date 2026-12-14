"""Event validation and canonicalization at the delivery boundary."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from xbits_ntm.delivery.errors import ReceiptValidationError


STABLE_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")


def canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReceiptValidationError(f"event is not canonical-JSON serializable: {exc}") from exc


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _parse_utc(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        raise ReceiptValidationError(f"{label} must be UTC with microsecond precision")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as exc:
        raise ReceiptValidationError(f"{label} is not a valid UTC timestamp") from exc


@dataclass(frozen=True)
class ValidatedEvent:
    event: Mapping[str, Any]
    event_id: str
    payload: bytes
    content_sha256: str
    semantic_sha256: str
    observed_at: Mapping[str, Any]
    finding: Any


def validate_event(event: Mapping[str, Any]) -> ValidatedEvent:
    if not isinstance(event, Mapping):
        raise ReceiptValidationError("delivery input must be a mapping")
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or STABLE_ID_RE.fullmatch(event_id) is None:
        raise ReceiptValidationError("event_id must be a stable UUID in versions 1..8")
    observed_at = event.get("observed_at")
    if not isinstance(observed_at, Mapping):
        raise ReceiptValidationError("observed_at must be an object")
    start = _parse_utc(observed_at.get("start"), "observed_at.start")
    end = _parse_utc(observed_at.get("end"), "observed_at.end")
    utc = _parse_utc(observed_at.get("utc"), "observed_at.utc")
    if not start <= end <= utc:
        raise ReceiptValidationError("observed_at must satisfy start <= end <= utc")
    if "finding" not in event:
        raise ReceiptValidationError("finding key is required at the delivery boundary")
    payload = canonical_json_bytes(event)
    semantic = canonical_json_bytes(
        {"event_id": event_id, "observed_at": event["observed_at"], "finding": event.get("finding")}
    )
    return ValidatedEvent(
        event=event,
        event_id=event_id,
        payload=payload,
        content_sha256=sha256_bytes(payload),
        semantic_sha256=sha256_bytes(semantic),
        observed_at=observed_at,
        finding=event.get("finding"),
    )
