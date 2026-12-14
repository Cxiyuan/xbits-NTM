"""Error boundaries for the Zeek adapter."""

from __future__ import annotations


class ZeekError(RuntimeError):
    """Base class for Zeek adapter failures."""


class ZeekParseError(ZeekError):
    """A single record or a whole log could not be decoded."""


class ZeekContractError(ZeekError):
    """The supplied inventory, manifest, or field policy is inconsistent."""

