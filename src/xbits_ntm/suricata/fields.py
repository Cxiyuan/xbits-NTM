"""Field-state projection driven by the frozen field registry."""

from __future__ import annotations

import re
from typing import Any, Mapping

from .errors import FieldAuthorityError

FIELD_SOURCES = ("suricata", "zeek", "ndpi", "gateway", "platform", "recorder", "unknown")
FIELD_STATES = ("present", "absent", "not_observed", "not_applicable")


def _value_kind(value: Any) -> str:
    if isinstance(value, list):
        return "scalar_array"
    if isinstance(value, (str, int, float, bool)):
        return "scalar"
    return "invalid"


def _valid_scalar(value: Any) -> bool:
    if isinstance(value, str):
        return 0 < len(value) <= 4096
    return isinstance(value, (int, float, bool))


def _valid_value(value: Any) -> bool:
    if isinstance(value, list):
        return 0 < len(value) <= 4096 and all(_valid_scalar(item) for item in value) and len(set(map(str, value))) == len(value)
    return _valid_scalar(value)


class FieldRegistryIndex:
    """Match field names to registry rules and emit contract field states."""

    def __init__(self, registry: Mapping[str, Any]) -> None:
        fields = registry.get("fields")
        if not isinstance(fields, list) or not fields:
            raise FieldAuthorityError("field registry has no fields")
        self._rules: list[tuple[re.Pattern[str], Mapping[str, Any]]] = []
        for entry in fields:
            pattern = entry.get("name_pattern")
            if not isinstance(pattern, str):
                raise FieldAuthorityError("field registry entry has no name pattern")
            self._rules.append((re.compile(pattern), entry))

    def rule_for(self, name: str) -> Mapping[str, Any] | None:
        for pattern, entry in self._rules:
            if pattern.match(name):
                return entry
        return None

    def make_present(self, name: str, value: Any, source: str) -> dict[str, Any]:
        entry = self.rule_for(name)
        if entry is None:
            raise FieldAuthorityError(f"field {name!r} is not present in the frozen field registry")
        if source not in FIELD_SOURCES or source == "unknown":
            raise FieldAuthorityError(f"field {name!r} has an unknown source {source!r}")
        if source not in entry["compatible_sources"]:
            raise FieldAuthorityError(f"source {source!r} may not establish {name!r}")
        kind = _value_kind(value)
        if kind not in entry["value_kinds"]:
            raise FieldAuthorityError(f"value kind {kind!r} is not allowed for {name!r}")
        if not _valid_value(value):
            raise FieldAuthorityError(f"value for {name!r} is empty or contains a non-scalar item")
        return {
            "value": value,
            "state": "present",
            "source": source,
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }

    def make_nonpresent(
        self,
        name: str,
        state: str,
        source: str,
        reason_code: str,
        *,
        loss_window_pct: float | None = None,
        derivation_ref: str | None = None,
    ) -> dict[str, Any]:
        if self.rule_for(name) is None:
            raise FieldAuthorityError(f"field {name!r} is not present in the frozen field registry")
        if state not in FIELD_STATES or state == "present":
            raise FieldAuthorityError(f"non-present state {state!r} is invalid")
        result = {
            "value": None,
            "state": state,
            "source": source,
            "derived": derivation_ref is not None,
            "reason_code": reason_code,
            "loss_window_pct": loss_window_pct,
        }
        if derivation_ref is not None:
            result["derivation_ref"] = derivation_ref
        return result


def assert_tls_fingerprint_authority(field_name: str, source: str) -> None:
    """TLS fingerprints are Suricata-only in contract v1."""

    fingerprints = {
        "tls.ja3",
        "tls.ja3s",
        "tls.ja4",
        "tls.client_alpns",
        "tls.server_alpns",
    }
    if field_name in fingerprints and source != "suricata":
        raise FieldAuthorityError(f"{field_name} is authoritative only from Suricata, not {source!r}")
