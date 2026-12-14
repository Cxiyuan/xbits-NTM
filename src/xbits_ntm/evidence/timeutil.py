"""UTC microsecond helpers shared inside the evidence package."""

from __future__ import annotations

from datetime import datetime, timezone

UTC_MICROSECOND_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def utc_microseconds(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"timestamp is not ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp must carry an explicit timezone: {value!r}")
    return parsed.astimezone(timezone.utc).strftime(UTC_MICROSECOND_FORMAT)


def parse_utc_microseconds(value: str) -> datetime:
    try:
        parsed = datetime.strptime(value, UTC_MICROSECOND_FORMAT)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"timestamp is not UTC microseconds: {value!r}") from exc
    return parsed.replace(tzinfo=timezone.utc)
