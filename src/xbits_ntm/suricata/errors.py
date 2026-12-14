"""Errors raised while mapping Suricata engine output (M1-03A)."""

from __future__ import annotations


class SuricataAdapterError(RuntimeError):
    """Base class for deterministic Suricata adapter failures."""


class SuricataMappingError(SuricataAdapterError):
    """The engine record cannot be mapped without inventing contract data."""


class RuleIdentityError(SuricataAdapterError):
    """A rule identity is missing, malformed, or internally inconsistent."""


class FieldAuthorityError(SuricataAdapterError):
    """A field name or source is not allowed by the frozen field registry."""


class ConfigVerificationError(SuricataAdapterError):
    """The Suricata configuration cannot be verified as required."""
