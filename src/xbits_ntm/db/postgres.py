"""PostgreSQL probe-layer field mapping for v0.7 Z2 batch 1."""

from __future__ import annotations

from typing import Any, Mapping

from .common import DbMapResult, map_observation as _map_observation, map_sql_protocol

PROTOCOL = "postgresql"


def map_values(
    values: Mapping[str, Any] | None,
    *,
    visibility: str = "clear",
    analyzer_available: bool = True,
    protocol_missing: bool = False,
) -> DbMapResult:
    return map_sql_protocol(
        PROTOCOL,
        values,
        visibility=visibility,
        analyzer_available=analyzer_available,
        protocol_missing=protocol_missing,
    )


def map_observation(observation: Mapping[str, Any]) -> DbMapResult:
    return _map_observation(observation)
