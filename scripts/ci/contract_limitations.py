"""Shared validation for contract-attestation limitation entries."""

from __future__ import annotations

import re
from typing import Any


REQUIRED_LIMITATION_IDS = frozenset(
    {
        "D2-SCOPE-MACHINE-GATE",
        "SCENARIO-MANIFEST-RULES-UNREAD",
    }
)
ALLOWED_LIMITATION_STATUSES = frozenset({"resolved", "unresolved"})
RESOLUTION_EVIDENCE_PATTERN = re.compile(
    r"\bevidence\s*:\s*[\"'<“‘]?(?:"
    r"https?://\S+"
    r"|(?:sha256:)?[0-9a-f]{12,64}"
    r"|(?:PR\s*#\d+|commit\s+[0-9a-f]{7,40})"
    r"|(?:\.{0,2}/)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.~-]+"
    r"|[A-Za-z0-9_.-]+\.(?:json|md|txt|log|html)"
    r")",
    re.IGNORECASE,
)
NO_RESOLUTION_EVIDENCE_PATTERN = re.compile(r"\bno\s+evidence\b|\bevidence\s*:\s*(?:none|null|n/?a)\b", re.IGNORECASE)


def normalize_limitations(value: object, *, label: str) -> list[dict[str, str]]:
    """Validate required limitations while allowing additional entries.

    Required IDs are independent of status so a real resolution remains
    auditable. Every entry's status must still be explicit and closed-set.
    Evidence pointers are shape-checked only; reachability and content are
    outside this module's validation boundary.
    """

    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")

    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise ValueError(f"{label}[{index}] must be an object")
        limitation_id = item.get("id")
        status = item.get("status")
        detail = item.get("detail")
        if not isinstance(limitation_id, str) or not limitation_id:
            raise ValueError(f"{label}[{index}].id must be a non-empty string")
        if limitation_id in seen:
            raise ValueError(f"{label} contains duplicate id {limitation_id}")
        if status not in ALLOWED_LIMITATION_STATUSES:
            allowed = ", ".join(sorted(ALLOWED_LIMITATION_STATUSES))
            raise ValueError(f"{label}[{index}].status must be one of: {allowed}")
        if not isinstance(detail, str) or not detail.strip():
            raise ValueError(f"{label}[{index}].detail must be a non-empty string")
        if status == "resolved" and (
            NO_RESOLUTION_EVIDENCE_PATTERN.search(detail) is not None
            or RESOLUTION_EVIDENCE_PATTERN.search(detail) is None
        ):
            raise ValueError(
                f"{label}[{index}].detail must contain an Evidence: path, URL, SHA, PR, or commit pointer when resolved"
            )
        seen.add(limitation_id)
        normalized.append({"id": limitation_id, "status": status, "detail": detail})

    missing = sorted(REQUIRED_LIMITATION_IDS - seen)
    if missing:
        raise ValueError(f"{label} is missing required ids: {', '.join(missing)}")
    return normalized
