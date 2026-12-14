"""Boundary objects returned by the evidence resolver."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class EvidenceViolation:
    code: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class EvidenceResolution:
    """A module-object EvidenceResult plus the full event evidence reference."""

    result: Mapping[str, Any]
    evidence_ref: Mapping[str, Any] | None
    detail: str
    matched_flow: Mapping[str, Any] | None = None

    @property
    def status(self) -> str:
        return str(self.result.get("evidence_status"))

    @property
    def resolved(self) -> bool:
        return self.status == "resolved" and self.evidence_ref is not None

    @property
    def reason_codes(self) -> tuple[str, ...]:
        codes = self.result.get("reason_codes", ())
        return tuple(str(code) for code in codes)

    @property
    def supports_true(self) -> bool:
        if not self.resolved or self.evidence_ref is None:
            return False
        ref = self.evidence_ref
        if ref.get("produced_by") != "recorder" or ref.get("replayable") is not True:
            return False
        command = ref.get("replay_command")
        digest = ref.get("pcap_sha256")
        if not isinstance(command, str) or not isinstance(digest, str):
            return False
        if digest not in command and "{pcap_sha256}" not in command:
            return False
        span = ref.get("packet_span")
        if not isinstance(span, Mapping):
            return False
        return _has_offset(span)

    def as_dict(self) -> dict[str, Any]:
        return {
            "result": dict(self.result),
            "evidence_ref": dict(self.evidence_ref) if self.evidence_ref is not None else None,
            "detail": self.detail,
            "supports_true": self.supports_true,
            "matched_flow": dict(self.matched_flow) if self.matched_flow is not None else None,
        }


def _has_offset(span: Mapping[str, Any]) -> bool:
    start = span.get("start_packet_no")
    end = span.get("end_packet_no")
    if isinstance(start, int) and isinstance(end, int):
        return True
    return isinstance(span.get("packet_index"), int) or isinstance(span.get("byte_offset"), int)
