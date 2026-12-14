"""Deterministic failures raised by the M1 normalization boundary."""

from __future__ import annotations


class NormalizationError(ValueError):
    """A contract-level normalization failure with a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class EnvelopeError(NormalizationError):
    """The FactDraft envelope is incomplete or internally inconsistent."""


class FieldNormalizationError(NormalizationError):
    """A field, state, reason, or authority binding is invalid."""


class IdentityNormalizationError(NormalizationError):
    """A correlation or evidence identity projection is invalid."""


E_AUTHORITY_CONFLICT = "E_AUTHORITY_CONFLICT"
E_CID_CONFLICT = "E_CID_CONFLICT"
E_CID_UNRESOLVED = "E_CID_UNRESOLVED"
E_CONTRACT_INVALID = "E_CONTRACT_INVALID"
E_ENVELOPE_INCOMPLETE = "E_ENVELOPE_INCOMPLETE"
E_EVIDENCE_NOT_RESOLVED = "E_EVIDENCE_NOT_RESOLVED"
E_EVIDENCE_PROJECTION = "E_EVIDENCE_PROJECTION"
E_FIELD_UNKNOWN = "E_FIELD_UNKNOWN"
