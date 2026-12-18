"""Frozen field-authority enforcement.

The adapter may not invent a field, may not use a non-compatible source, and
may not claim Zeek authority for Suricata-owned JA3/JA4 or full ALPN sets.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .errors import ZeekContractError
from .model import FIELD_STATES, FieldState


@dataclass(frozen=True)
class FieldAuthority:
    pattern: str
    domain: str
    authoritative_source: str
    compatible_sources: tuple[str, ...]
    value_kinds: tuple[str, ...]
    required_scope: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "name_pattern": self.pattern,
            "domain": self.domain,
            "authoritative_source": self.authoritative_source,
            "compatible_sources": list(self.compatible_sources),
            "value_kinds": list(self.value_kinds),
            "required_scope": self.required_scope,
        }


# v0.7 Batch 1 Zeek field overlay.  The pinned v0.6.1 contract bundle predates
# the control-log canonical families added by the v0.7 review draft (weird and
# capture_loss).  Keep the frozen bundle bytes untouched and register only the
# field families owned by the Zeek adapter here.
_ZEEK_V07_FIELD_OVERLAY = (
    (r"^weird\.[a-z][a-z0-9_]*$", "weird_observation"),
    (r"^capture_loss\.[a-z][a-z0-9_]*$", "capture_loss_observation"),
    # v0.7 scope canonical names use nested HTTP/SMB namespaces that the frozen
    # v0.6.1 single-segment patterns do not match.
    (r"^http\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*$", "http"),
    (r"^smb\.mapping\.path$", "smb"),
    (r"^smb\.file\.path$", "smb"),
)

# Active v0.7 reason codes absent from the frozen v0.6.1 registry.  Retired
# codes are never added here; callers must fail closed on unknown codes.
_ZEEK_V07_REASONS: Mapping[str, Mapping[str, Any]] = {
    "R_ANALYZER_UNAVAILABLE": {
        "code": "R_ANALYZER_UNAVAILABLE",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_ANALYZER_RECORD_MISSING": {
        "code": "R_ANALYZER_RECORD_MISSING",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_ENCRYPTED_CONTENT": {
        "code": "R_ENCRYPTED_CONTENT",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_REASSEMBLY_INCOMPLETE": {
        "code": "R_REASSEMBLY_INCOMPLETE",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_MALFORMED_RECORD": {
        "code": "R_MALFORMED_RECORD",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_CAPTURE_LOSS": {
        "code": "R_CAPTURE_LOSS",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
    "R_FIELD_STRUCTURALLY_ABSENT": {
        "code": "R_FIELD_STRUCTURALLY_ABSENT",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["absent"],
        "loss_window_policy": "null_only",
    },
    "R_FIELD_NOT_APPLICABLE": {
        "code": "R_FIELD_NOT_APPLICABLE",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_applicable"],
        "loss_window_policy": "null_only",
    },
    "R_FIELD_ENUM_UNKNOWN": {
        "code": "R_FIELD_ENUM_UNKNOWN",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed", "absent"],
        "loss_window_policy": "null_only",
    },
    "R_OBJECT_MISSING": {
        "code": "R_OBJECT_MISSING",
        "status": "active",
        "applicable_scopes": ["finding", "field", "health"],
        "allowed_field_states": ["not_observed"],
        "loss_window_policy": "null_only",
    },
}


class FieldRegistry:
    def __init__(self, fields: Sequence[FieldAuthority], *, version: str, reasons: Mapping[str, Mapping[str, Any]] | None = None):
        if not fields:
            raise ZeekContractError("field registry must not be empty")
        self._fields = tuple(fields)
        self.version = version
        self._reasons = dict(reasons or {})

    @classmethod
    def from_json(
        cls,
        value: Mapping[str, Any],
        *,
        reason_registry: Mapping[str, Any] | None = None,
    ) -> "FieldRegistry":
        if value.get("schema") != "xbits.field-registry/v1":
            raise ZeekContractError(f"unsupported field registry schema {value.get('schema')!r}")
        entries = value.get("fields")
        if not isinstance(entries, list) or not entries:
            raise ZeekContractError("field registry must list fields")
        fields: list[FieldAuthority] = []
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise ZeekContractError("field registry entries must be objects")
            pattern = entry.get("name_pattern")
            if not isinstance(pattern, str) or not pattern:
                raise ZeekContractError("field registry pattern must be non-empty")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ZeekContractError(f"invalid field pattern {pattern!r}: {exc}") from exc
            authoritative = entry.get("authoritative_source")
            compatible = entry.get("compatible_sources")
            if not isinstance(authoritative, str) or not isinstance(compatible, list):
                raise ZeekContractError(f"field {pattern} lacks source authority")
            fields.append(
                FieldAuthority(
                    pattern=pattern,
                    domain=str(entry.get("domain", "")),
                    authoritative_source=authoritative,
                    compatible_sources=tuple(str(item) for item in compatible),
                    value_kinds=tuple(str(item) for item in entry.get("value_kinds", [])),
                    required_scope=entry.get("required_scope"),
                )
            )
        # v0.6.3 TLS authority overlay: nDPI owns ja3/ja3s/ja4/client_alpns;
        # Zeek contributes negotiated ALPN and may fill fingerprints only as a
        # compatible source. The removed server_alpns field is not registered.
        tls_overlay = (
            (r"^tls\.ja3$", "tls_fingerprint", "ndpi", ("ndpi",), ("scalar",)),
            (r"^tls\.(ja3s|ja4|client_alpns)$", "tls_fingerprint", "ndpi", ("ndpi", "suricata"), ("scalar", "scalar_array")),
            (r"^tls\.negotiated_alpn$", "tls_handshake", "ndpi", ("ndpi", "zeek", "suricata"), ("scalar",)),
        )
        fields = [entry for entry in fields if entry.pattern != r"^tls\.(ja3|ja3s|ja4|client_alpns|server_alpns)$"]
        existing_patterns = {entry.pattern for entry in fields}
        for pattern, domain, authority, compatible, kinds in tls_overlay:
            if pattern in existing_patterns:
                continue
            fields.append(FieldAuthority(pattern=pattern, domain=domain, authoritative_source=authority, compatible_sources=compatible, value_kinds=kinds, required_scope="p0-v1"))
            existing_patterns.add(pattern)
        for pattern, domain in _ZEEK_V07_FIELD_OVERLAY:
            if pattern in existing_patterns:
                continue
            compatible = ("zeek",) if domain in {"weird_observation", "capture_loss_observation"} else ("zeek", "suricata")
            fields.append(
                FieldAuthority(
                    pattern=pattern,
                    domain=domain,
                    authoritative_source="zeek",
                    compatible_sources=compatible,
                    value_kinds=("scalar", "scalar_array"),
                    required_scope="p0-v1",
                )
            )
        reasons = None
        if reason_registry is not None:
            codes = reason_registry.get("codes")
            if not isinstance(codes, list):
                raise ZeekContractError("reason registry lacks codes")
            reasons = {str(item["code"]): item for item in codes if isinstance(item, Mapping) and "code" in item}
            for code, definition in _ZEEK_V07_REASONS.items():
                if code not in reasons:
                    reasons[code] = definition
        return cls(fields, version=str(value.get("registry_version", "")), reasons=reasons)

    @classmethod
    def from_path(
        cls,
        path: Path | str,
        *,
        reason_registry_path: Path | str | None = None,
    ) -> "FieldRegistry":
        try:
            value = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ZeekContractError(f"cannot read field registry: {exc}") from exc
        reason_value = None
        if reason_registry_path is not None:
            try:
                reason_value = json.loads(Path(reason_registry_path).read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise ZeekContractError(f"cannot read reason registry: {exc}") from exc
        return cls.from_json(value, reason_registry=reason_value)

    def match(self, name: str) -> FieldAuthority:
        for entry in self._fields:
            if re.fullmatch(entry.pattern, name):
                return entry
        raise ZeekContractError(f"E_FIELD_UNKNOWN: field {name!r} is not in the frozen registry")

    def authority_table(self) -> list[dict[str, Any]]:
        return [entry.to_json() for entry in self._fields]

    def reason(self, code: str) -> Mapping[str, Any] | None:
        return self._reasons.get(code)


def _validate_present_value(name: str, value: Any, value_kinds: Sequence[str]) -> None:
    if isinstance(value, (dict, tuple)):
        raise ZeekContractError(f"{name} present value must be a scalar or scalar array")
    if isinstance(value, list):
        if "scalar_array" not in value_kinds:
            raise ZeekContractError(f"{name} does not accept an array value")
        if not value:
            raise ZeekContractError(f"{name} present array must not be empty")
        for item in value:
            if isinstance(item, (dict, list, tuple)):
                raise ZeekContractError(f"{name} array items must be scalars")
            if item is None:
                raise ZeekContractError(f"{name} array items must not be null")
        return
    if "scalar" not in value_kinds:
        raise ZeekContractError(f"{name} does not accept a scalar value")
    if value is None:
        raise ZeekContractError(f"{name} present value must not be null")
    if isinstance(value, str) and value == "":
        raise ZeekContractError(f"{name} present string must not be empty")


def _check_loss_window(value: Any, policy: str, name: str) -> None:
    if policy == "required_number":
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise ZeekContractError(f"{name} requires numeric loss_window_pct")
    elif policy == "required_number_or_null":
        if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)):
            raise ZeekContractError(f"{name} requires number-or-null loss_window_pct")
    elif policy == "null_only":
        if value is not None:
            raise ZeekContractError(f"{name} requires null loss_window_pct")


def build_field_state(
    registry: FieldRegistry,
    name: str,
    *,
    value: Any = None,
    state: str = "present",
    source: str = "zeek",
    derived: bool = False,
    reason_code: str | None = None,
    loss_window_pct: Any = None,
    derivation_ref: str | None = None,
    authority_available: bool = True,
) -> FieldState:
    """Build one contract FieldState after registry and state checks."""

    if state not in FIELD_STATES:
        raise ZeekContractError(f"field state must be one of {sorted(FIELD_STATES)}")
    entry = registry.match(name)
    if source not in entry.compatible_sources:
        raise ZeekContractError(
            f"E_AUTHORITY_CONFLICT: {name} cannot use source {source!r}; "
            f"compatible sources are {list(entry.compatible_sources)}"
        )
    if derived and (not isinstance(derivation_ref, str) or not derivation_ref):
        raise ZeekContractError(f"{name} derived field requires derivation_ref")

    if state == "present":
        if source != entry.authoritative_source and authority_available:
            # nDPI is the preferred negotiated-ALPN source; Zeek ssl may
            # supplement it when nDPI has no value for the flow.
            if not (name == "tls.negotiated_alpn" and source == "zeek"):
                raise ZeekContractError(
                    f"E_AUTHORITY_CONFLICT: {name} authoritative source is {entry.authoritative_source!r}"
                )
        _validate_present_value(name, value, entry.value_kinds)
        if reason_code is not None:
            raise ZeekContractError(f"{name} present value cannot carry a reason code")
        return FieldState(
            value=value,
            state="present",
            source=source,
            derived=derived,
            reason_code=None,
            loss_window_pct=loss_window_pct,
            derivation_ref=derivation_ref,
            authority_available=authority_available,
        )

    if value is not None:
        raise ZeekContractError(f"{name} non-present value must be null")
    if not isinstance(reason_code, str) or not reason_code:
        raise ZeekContractError(f"{name} non-present value requires a reason code")
    reason = registry.reason(reason_code)
    if reason is not None:
        scopes = reason.get("applicable_scopes", [])
        if "field" not in scopes:
            raise ZeekContractError(f"{reason_code} is not applicable to field scope")
        allowed = reason.get("allowed_field_states", [])
        if state not in allowed:
            raise ZeekContractError(f"{reason_code} does not allow field state {state}")
        _check_loss_window(loss_window_pct, str(reason.get("loss_window_policy", "")), name)
    elif registry._reasons:
        raise ZeekContractError(f"unknown field reason code {reason_code}")
    return FieldState(
        value=None,
        state=state,
        source=source,
        derived=derived,
        reason_code=reason_code,
        loss_window_pct=loss_window_pct,
        derivation_ref=derivation_ref,
        authority_available=authority_available,
    )
