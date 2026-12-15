"""PostgreSQL probe-layer field mapping for v0.7 Z2 batch 1."""

from __future__ import annotations

from typing import Any, Mapping

from .common import DbMapResult, map_sql_protocol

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
    if not isinstance(observation, Mapping):
        raise ValueError("DB observation must be an object")
    return map_values(
        observation.get("fields", {}),
        visibility=observation.get("visibility", "clear"),
        analyzer_available=bool(observation.get("analyzer_available", True)),
        protocol_missing=bool(observation.get("protocol_missing", False)),
    )
