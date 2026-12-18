"""Frozen field/reason registry enforcement used by normalization."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from copy import deepcopy

from xbits_ntm.contracts import ContractBundle
from xbits_ntm.ndpi.risk import Z8_REASON_CODES
from xbits_ntm.db.common import (
    DB_FIELD_ALLOWED_REASONS,
    DB_FIELD_ALLOWED_STATES,
    DB_FIELD_PATTERNS,
    DB_FIELD_SPECS,
    NOT_OBSERVED_REASON_PRIORITY,
    validate_present_value,
)
from xbits_ntm.suricata.fields import SURICATA_V07_FIELD_RULES

from .errors import (
    E_AUTHORITY_CONFLICT,
    E_CONTRACT_INVALID,
    E_ENVELOPE_INCOMPLETE,
    E_FIELD_UNKNOWN,
    FieldNormalizationError,
)

FIELD_STATES = frozenset({"present", "absent", "not_observed", "not_applicable"})
# External engine inputs sometimes call an un-evaluated field "unevaluable";
# the frozen event contract only registers four states, so this alias is
# normalized to not_observed with an active reason code before event output.
FIELD_STATE_ALIASES = {"unevaluable": "not_observed"}
FIELD_SOURCES = frozenset(
    {"suricata", "zeek", "ndpi", "gateway", "platform", "recorder", "unknown"}
)
FIELD_STATE_REQUIRED = frozenset(
    {"value", "state", "source", "derived", "reason_code", "loss_window_pct"}
)
FIELD_STATE_ALLOWED = FIELD_STATE_REQUIRED | {"derivation_ref"}
NONFALLBACK_FIELD_REASONS = frozenset({"R_DERIVED_UNAVAILABLE", "R_OUT_OF_SCOPE"})
RETIRED_REASON_CODES = frozenset(
    {"R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"}
)
LEGACY_NDPI_FIELD_ALIASES = {
    "ndpi.proto_app": "ndpi.application",
    "ndpi.proto_master": "ndpi.master_protocol",
    "ndpi.proto_app_by_port": "ndpi.protocol_by_port",
    "ndpi.model_version": "ndpi.risk.model_version",
    "ndpi.risk_bitmap_version": "ndpi.risk.bitmap_version",
    "ndpi.risk_bits": "ndpi.risk.bits",
    "ndpi.risk_bit_ids": "ndpi.risk.bit_ids",
    "ndpi.exporter_version": "ndpi.exporter.version",
    "ndpi.exporter_binary_sha256": "ndpi.exporter.binary_sha256",
    "ndpi.exporter_config_sha256": "ndpi.exporter.config_sha256",
    "ndpi.license_mode": "ndpi.license.mode",
    "ndpi.license_sha256": "ndpi.license.sha256",
}
DB_FIELD_PREFIXES = ("postgresql", "redis", "mysql", "mssql", "oracle")
PLATFORM_ADDRESS_KEYS = frozenset(
    {
        "platform_addr",
        "platform_address",
        "platform_ip",
        "platform_host",
        "platform_url",
        "platform_endpoint",
        "target_addr",
        "target_address",
        "target_ip",
        "target_host",
        "target_url",
        "target_endpoint",
        "broker",
        "brokers",
        "kafka_broker",
        "kafka_brokers",
        "ingest_endpoint",
    }
)
SHA256_RE = re.compile(r"^(?!0{64}$)[a-f0-9]{64}$")


@dataclass(frozen=True)
class ConfigSnapshot:
    """D4 configuration/version baseline injected into provenance.

    Pending D3 wiring: the concrete source is the MySQL configuration
    snapshot provider.  D4 only consumes this injectable value object; it does
    not define or change the D3 storage/API contract.  Platform endpoint
    addresses are intentionally not part of this boundary and must never be
    copied into nDPI hints or event payloads.  All version/binary/license
    identity fields are required and non-empty; missing or drifting values
    fail closed.
    """

    config_sha256: str
    exporter_config_sha256: str
    risk_bitmap_version: str
    model_version: str
    ndpi_version: str
    binary_sha256: str
    exporter_version: str
    exporter_binary_sha256: str
    license_mode: str
    license_sha256: str
    snapshot_id: str = "pending-d3-wiring"
    effective_at: str | None = None
    source: str = "mysql_config_snapshot"

    def __post_init__(self) -> None:
        required_strings = (
            "config_sha256",
            "exporter_config_sha256",
            "risk_bitmap_version",
            "model_version",
            "ndpi_version",
            "binary_sha256",
            "exporter_version",
            "exporter_binary_sha256",
            "license_mode",
            "license_sha256",
            "snapshot_id",
            "source",
        )
        for name in required_strings:
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise FieldNormalizationError(
                    E_CONTRACT_INVALID, f"config snapshot {name} is required and must be non-empty"
                )
        for name in (
            "config_sha256",
            "exporter_config_sha256",
            "binary_sha256",
            "exporter_binary_sha256",
            "license_sha256",
        ):
            value = getattr(self, name)
            if SHA256_RE.fullmatch(value) is None:
                raise FieldNormalizationError(
                    E_CONTRACT_INVALID, f"config snapshot {name} must be a nonzero SHA-256"
                )
        value = self.effective_at
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, "config snapshot effective_at must be a non-empty string or null"
            )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "ConfigSnapshot":
        if not isinstance(raw, Mapping):
            raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, "config snapshot must be an object")
        forbidden = sorted(PLATFORM_ADDRESS_KEYS & set(raw))
        if forbidden:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                "platform address keys must not enter nDPI hint/provenance: "
                + ", ".join(forbidden),
            )
        allowed = {
            "config_sha256",
            "exporter_config_sha256",
            "risk_bitmap_version",
            "model_version",
            "snapshot_id",
            "ndpi_version",
            "binary_sha256",
            "exporter_version",
            "exporter_binary_sha256",
            "license_mode",
            "license_sha256",
            "effective_at",
            "source",
        }
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                "config snapshot carries non-provenance keys: " + ", ".join(unknown),
            )
        required = (
            "config_sha256",
            "exporter_config_sha256",
            "risk_bitmap_version",
            "model_version",
            "ndpi_version",
            "binary_sha256",
            "exporter_version",
            "exporter_binary_sha256",
            "license_mode",
            "license_sha256",
        )
        missing = [name for name in required if name not in raw]
        if missing:
            raise FieldNormalizationError(
                E_ENVELOPE_INCOMPLETE,
                "config snapshot is missing required fields: " + ", ".join(missing),
            )
        try:
            return cls(**{key: raw[key] for key in allowed if key in raw})
        except TypeError as exc:
            raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, f"config snapshot invalid: {exc}") from exc

    def provenance_updates(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "config_sha256": self.config_sha256,
            "exporter_config_sha256": self.exporter_config_sha256,
            "risk_bitmap_version": self.risk_bitmap_version,
            "model_version": self.model_version,
            "ndpi_version": self.ndpi_version,
            "binary_sha256": self.binary_sha256,
            "exporter_version": self.exporter_version,
            "exporter_binary_sha256": self.exporter_binary_sha256,
            "license_mode": self.license_mode,
            "license_sha256": self.license_sha256,
        }
        if self.effective_at is not None:
            result["effective_at"] = self.effective_at
        return result

def resolve_config_snapshot(provider: Any) -> ConfigSnapshot | None:
    """Resolve an injectable D3 config snapshot provider.

    Supports ConfigSnapshot, a mapping, a callable returning either, or an
    object exposing ``current_snapshot()`` / ``snapshot()``.  ``None`` means
    the D3 provider is not wired yet (tests and current runs remain unchanged).
    """

    if provider is None:
        return None
    value = provider
    if not isinstance(provider, (ConfigSnapshot, Mapping)):
        supplier = None
        if hasattr(provider, "current_snapshot"):
            supplier = provider.current_snapshot
        elif hasattr(provider, "snapshot"):
            supplier = provider.snapshot
        if callable(supplier):
            value = supplier()
        elif callable(provider):
            value = provider()
        else:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, "config snapshot provider must be callable or expose snapshot()"
            )
    if value is None:
        return None
    if isinstance(value, ConfigSnapshot):
        return value
    if isinstance(value, Mapping):
        return ConfigSnapshot.from_mapping(value)
    raise FieldNormalizationError(
        E_CONTRACT_INVALID, "config snapshot provider returned an unsupported value"
    )


def apply_config_snapshot_to_provenance(
    provenance: Any, snapshot: ConfigSnapshot | Mapping[str, Any] | None
) -> dict[str, Any]:
    """Inject config_sha256/version fields from a snapshot into source provenance.

    Existing non-null values must agree with the snapshot; any drift fails
    closed instead of silently mixing configuration generations.
    """

    if not isinstance(provenance, Mapping):
        raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, "provenance must be an object")
    forbidden = sorted(PLATFORM_ADDRESS_KEYS & set(provenance))
    if forbidden:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            "platform address keys must not enter nDPI hint/provenance: " + ", ".join(forbidden),
        )
    resolved = snapshot
    if isinstance(snapshot, Mapping):
        resolved = ConfigSnapshot.from_mapping(snapshot)
    if resolved is not None and not isinstance(resolved, ConfigSnapshot):
        raise FieldNormalizationError(E_CONTRACT_INVALID, "snapshot must be ConfigSnapshot or mapping")
    result = dict(provenance)
    if resolved is None:
        return result
    updates = resolved.provenance_updates()
    for key, value in updates.items():
        existing = result.get(key)
        if existing is not None and existing != value:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"provenance.{key} {existing!r} conflicts with config snapshot {value!r}",
            )
        result[key] = value
    return result


def apply_config_snapshot_to_event_provenance(
    provenance: Mapping[str, Any], snapshot: ConfigSnapshot | Mapping[str, Any]
) -> dict[str, Any]:
    """Apply only event-schema provenance baseline fields from the snapshot.

    The frozen event provenance has no config_sha256 property (additional
    properties are forbidden); config_sha256 is validated against producer and
    nDPI field states while risk_bitmap_version/model_version are filled from
    the snapshot baseline.  This keeps xbits.event.v1 byte-contract unchanged.
    """

    if not isinstance(provenance, Mapping):
        raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, "provenance must be an object")
    forbidden = sorted(PLATFORM_ADDRESS_KEYS & set(provenance))
    if forbidden:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            "platform address keys must not enter nDPI hint/provenance: " + ", ".join(forbidden),
        )
    if isinstance(snapshot, Mapping):
        snapshot = ConfigSnapshot.from_mapping(snapshot)
    if not isinstance(snapshot, ConfigSnapshot):
        raise FieldNormalizationError(E_CONTRACT_INVALID, "snapshot must be ConfigSnapshot or mapping")
    result = dict(provenance)
    for key in ("risk_bitmap_version", "model_version"):
        snapshot_value = getattr(snapshot, key)
        existing = result.get(key)
        if existing is not None and existing != snapshot_value:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"provenance.{key} {existing!r} conflicts with config snapshot baseline {snapshot_value!r}",
            )
        if existing is None:
            result[key] = snapshot_value
    effective_at = snapshot.effective_at
    if effective_at is not None:
        existing = result.get("effective_at")
        if existing is not None and existing != effective_at:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"provenance.effective_at {existing!r} conflicts with config snapshot baseline {effective_at!r}",
            )
        if existing is None:
            result["effective_at"] = effective_at
    return result


def canonical_field_name(engine: str, name: str, *, raw_input: bool = False) -> str:
    """Map engine raw aliases to canonical names; legacy names die at the event boundary."""

    if not isinstance(name, str) or not name:
        raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, "field name must be a non-empty string")
    if engine not in {"zeek", "suricata", "ndpi", "db"}:
        raise FieldNormalizationError(E_AUTHORITY_CONFLICT, f"unsupported engine {engine!r}")
    if name in LEGACY_NDPI_FIELD_ALIASES:
        if engine == "ndpi" and raw_input:
            return LEGACY_NDPI_FIELD_ALIASES[name]
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            f"legacy nDPI field name {name!r} is forbidden in canonical events; use "
            f"{LEGACY_NDPI_FIELD_ALIASES[name]!r}",
        )
    if engine == "db":
        if name not in DB_FIELD_SPECS:
            raise FieldNormalizationError(E_FIELD_UNKNOWN, f"DB field {name!r} is not a Z2 canonical name")
    return name


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


@dataclass(frozen=True)
class FieldRule:
    name_pattern: str
    domain: str
    authoritative_source: str
    compatible_sources: tuple[str, ...]
    value_kinds: tuple[str, ...]
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class ReasonRule:
    code: str
    applicable_scopes: tuple[str, ...]
    allowed_conclusions: tuple[str, ...]
    allowed_field_states: tuple[str, ...]
    loss_window_policy: str
    missing_fields_policy: str


class FrozenRegistry:
    """The loaded field and reason registries, without copied enum tables."""

    def __init__(self, bundle: ContractBundle) -> None:
        field_registry = bundle.registries.get("field")
        reason_registry = bundle.registries.get("reason")
        if not isinstance(field_registry, Mapping) or not isinstance(reason_registry, Mapping):
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, "contract bundle must include field and reason registries"
            )

        rules: list[FieldRule] = []
        for item in field_registry.get("fields", ()):
            if not isinstance(item, Mapping):
                raise FieldNormalizationError(E_CONTRACT_INVALID, "field registry entry is not an object")
            try:
                pattern = re.compile(item["name_pattern"])
                rule = FieldRule(
                    name_pattern=item["name_pattern"],
                    domain=item["domain"],
                    authoritative_source=item["authoritative_source"],
                    compatible_sources=tuple(item["compatible_sources"]),
                    value_kinds=tuple(item["value_kinds"]),
                    pattern=pattern,
                )
            except (KeyError, TypeError, re.error) as exc:
                raise FieldNormalizationError(
                    E_CONTRACT_INVALID, f"field registry entry is malformed: {exc}"
                ) from exc
            rules.append(rule)
        # v0.6.3 TLS authority overlay: the frozen v0.6.1 rule made Suricata the
        # only TLS fingerprint source. nDPI now emits canonical ja3/ja3s/ja4 and
        # client ALPNs; server ALPNs are replaced by the negotiated single ALPN.
        tls_overlay = (
            (r"^tls\.ja3$", "tls_fingerprint", "ndpi", ("ndpi",), ("scalar",)),
            (r"^tls\.(ja3s|ja4|client_alpns)$", "tls_fingerprint", "ndpi", ("ndpi", "suricata"), ("scalar", "scalar_array")),
            (r"^tls\.negotiated_alpn$", "tls_handshake", "ndpi", ("ndpi", "zeek", "suricata"), ("scalar",)),
        )
        replaced = []
        for rule in rules:
            if rule.name_pattern == r"^tls\.(ja3|ja3s|ja4|client_alpns|server_alpns)$":
                continue
            replaced.append(rule)
        existing = {rule.name_pattern for rule in replaced}
        for pattern_text, domain, authority, compatible, kinds in tls_overlay:
            if pattern_text in existing:
                continue
            replaced.append(FieldRule(name_pattern=pattern_text, domain=domain, authoritative_source=authority, compatible_sources=compatible, value_kinds=kinds, pattern=re.compile(pattern_text)))
        rules = replaced
        # Z8 v0.7 overlay: the frozen v0.6.1 registry does not know the nested
        # ndpi.* field families added by the v0.7 review draft.  Keep the
        # frozen bundle untouched and register only the Z8 ndpi patterns here.
        z8_patterns = (
            r"^ndpi\.(?:tls|quic|flow|risk|engine|exporter|license|config)\.[a-z][a-z0-9_.]*$",
        )
        existing_patterns = {rule.name_pattern for rule in rules}
        for pattern_text in z8_patterns:
            if pattern_text not in existing_patterns:
                rules.append(
                    FieldRule(
                        name_pattern=pattern_text,
                        domain="application_classification" if pattern_text.startswith("^ndpi") else "risk_observation",
                        authoritative_source="ndpi",
                        compatible_sources=("ndpi",),
                        value_kinds=("scalar", "scalar_array"),
                        pattern=re.compile(pattern_text),
                    )
                )
        # v0.7 Z2 overlay: register the exact machine-generated canonical
        # database protocol field names on top of the frozen v0.6.1 registry.
        for pattern_text in DB_FIELD_PATTERNS:
            if pattern_text not in existing_patterns:
                existing_patterns.add(pattern_text)
                rules.append(
                    FieldRule(
                        name_pattern=pattern_text,
                        domain="database_protocol",
                        authoritative_source="zeek",
                        compatible_sources=("zeek",),
                        value_kinds=("scalar", "scalar_array"),
                        pattern=re.compile(pattern_text),
                    )
                )
        # v0.7 Suricata overlay: signature identity and passive payload-slice
        # facts.  The frozen v0.6.1 registry bytes are untouched; only the
        # in-memory rule set is extended in the same way as the Z8 nDPI
        # overlay above.
        for item in SURICATA_V07_FIELD_RULES:
            pattern_text = str(item["name_pattern"])
            if pattern_text in existing_patterns:
                continue
            existing_patterns.add(pattern_text)
            rules.append(
                FieldRule(
                    name_pattern=pattern_text,
                    domain=str(item["domain"]),
                    authoritative_source=str(item["authoritative_source"]),
                    compatible_sources=tuple(item["compatible_sources"]),
                    value_kinds=tuple(item["value_kinds"]),
                    pattern=re.compile(pattern_text),
                )
            )
        # v0.7 Zeek overlay: weird.*, capture_loss.* and nested HTTP canonical
        # families from the Batch 1 review draft are unknown to the frozen
        # v0.6.1 registry.  Keep the frozen bundle untouched and add only these
        # Zeek-owned families.
        for pattern_text, domain in (
            (r"^weird\.[a-z][a-z0-9_]*$", "weird_observation"),
            (r"^capture_loss\.[a-z][a-z0-9_]*$", "capture_loss_observation"),
            (r"^http\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*$", "http"),
            (r"^smb\.mapping\.path$", "smb"),
            (r"^smb\.file\.path$", "smb"),
        ):
            if pattern_text in existing_patterns:
                continue
            existing_patterns.add(pattern_text)
            compatible = ("zeek",) if domain in {"weird_observation", "capture_loss_observation"} else ("zeek", "suricata")
            rules.append(
                FieldRule(
                    name_pattern=pattern_text,
                    domain=domain,
                    authoritative_source="zeek",
                    compatible_sources=compatible,
                    value_kinds=("scalar", "scalar_array"),
                    pattern=re.compile(pattern_text),
                )
            )
        if not rules:
            raise FieldNormalizationError(E_CONTRACT_INVALID, "field registry has no entries")
        self.fields = tuple(rules)

        reasons: dict[str, ReasonRule] = {}
        for item in reason_registry.get("codes", ()):
            if not isinstance(item, Mapping):
                raise FieldNormalizationError(E_CONTRACT_INVALID, "reason registry entry is not an object")
            try:
                rule = ReasonRule(
                    code=item["code"],
                    applicable_scopes=tuple(item["applicable_scopes"]),
                    allowed_conclusions=tuple(item["allowed_conclusions"]),
                    allowed_field_states=tuple(item["allowed_field_states"]),
                    loss_window_policy=item["loss_window_policy"],
                    missing_fields_policy=item["missing_fields_policy"],
                )
            except (KeyError, TypeError) as exc:
                raise FieldNormalizationError(
                    E_CONTRACT_INVALID, f"reason registry entry is malformed: {exc}"
                ) from exc
            if rule.code in reasons:
                raise FieldNormalizationError(E_CONTRACT_INVALID, f"duplicate reason code: {rule.code}")
            reasons[rule.code] = rule
        if not reasons:
            raise FieldNormalizationError(E_CONTRACT_INVALID, "reason registry has no entries")
        z8_reason_defs = {
            "R_ANALYZER_UNAVAILABLE": (("any",), ("not_observed",), "null_only"),
            "R_ENCRYPTED_CONTENT": (("any",), ("not_observed",), "null_only"),
            "R_REASSEMBLY_INCOMPLETE": (("any",), ("not_observed",), "null_only"),
            "R_MALFORMED_RECORD": (("any",), ("not_observed",), "null_only"),
            "R_ANALYZER_RECORD_MISSING": (("any",), ("not_observed",), "null_only"),
            "R_CAPTURE_LOSS": (("any",), ("not_observed",), "null_only"),
            "R_FIELD_STRUCTURALLY_ABSENT": (("any",), ("absent",), "null_only"),
            "R_FIELD_NOT_APPLICABLE": (("any",), ("not_applicable",), "null_only"),
            "R_FIELD_ENUM_UNKNOWN": (("any",), ("not_observed", "absent"), "null_only"),
            "R_OBJECT_MISSING": (("any",), ("not_observed",), "null_only"),
            "R_FIELD_DECODE_UNSUPPORTED": (("any",), ("not_observed",), "null_only"),
            # v0.7 Suricata payload field-size cap reason (active overlay;
            # frozen v0.6.1 registry bytes are untouched, same DB/Z8 pattern).
            "R_OBJECT_TRUNCATED": (("any",), ("not_observed",), "null_only"),
        }
        for code, (conclusions, field_states, loss_policy) in z8_reason_defs.items():
            if code in reasons:
                continue
            reasons[code] = ReasonRule(
                code=code,
                applicable_scopes=(
                    ("field", "health")
                    if code == "R_FIELD_DECODE_UNSUPPORTED"
                    else ("finding", "field", "health")
                ),
                allowed_conclusions=tuple(item for item in conclusions if item != "any") or ("UNDETERMINED",),
                allowed_field_states=field_states,
                loss_window_policy=loss_policy,
                missing_fields_policy="when_field_driven",
            )
        self.reasons = reasons
        self.retired_reasons = RETIRED_REASON_CODES & set(reasons) | RETIRED_REASON_CODES
        self.active_reasons = frozenset(
            code for code in reasons if code not in RETIRED_REASON_CODES
        )

    def active_reason_codes(self) -> frozenset[str]:
        return self.active_reasons

    def field_rule(self, name: str) -> FieldRule:
        if name in LEGACY_NDPI_FIELD_ALIASES:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"legacy nDPI field name {name!r} is forbidden in canonical events; use "
                f"{LEGACY_NDPI_FIELD_ALIASES[name]!r}",
            )
        matches = [rule for rule in self.fields if rule.pattern.fullmatch(name)]
        if not matches:
            raise FieldNormalizationError(E_FIELD_UNKNOWN, f"field {name!r} is not registered")
        if len(matches) != 1:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, f"field {name!r} matches multiple registry entries"
            )
        return matches[0]

    def reason_rule(self, code: str) -> ReasonRule:
        if code in RETIRED_REASON_CODES:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"reason code {code!r} is retired and cannot be emitted"
            )
        rule = self.reasons.get(code)
        if rule is None:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, f"reason code {code!r} is not in the active frozen registry"
            )
        return rule

    def validate_reason_scope(self, code: str, scope: str) -> ReasonRule:
        rule = self.reason_rule(code)
        if scope not in rule.applicable_scopes:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"reason {code} is not applicable to {scope} scope"
            )
        return rule

    def validate_field_state(self, name: str, raw: Any) -> dict[str, Any]:
        if name in DB_FIELD_SPECS:
            return _validate_db_field_state(self, name, raw)
        rule = self.field_rule(name)
        if not isinstance(raw, Mapping):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} state must be an object"
            )
        if set(raw) - FIELD_STATE_ALLOWED or not FIELD_STATE_REQUIRED <= set(raw):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} state has missing or non-registry keys"
            )

        state = raw["state"]
        if isinstance(state, str) and state in FIELD_STATE_ALIASES:
            state = FIELD_STATE_ALIASES[state]
        source = raw["source"]
        derived = raw["derived"]
        reason_code = raw["reason_code"]
        loss_window_pct = raw["loss_window_pct"]
        if state not in FIELD_STATES:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} has unknown state {state!r}"
            )
        if source not in FIELD_SOURCES:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} has unknown source {source!r}"
            )
        if not isinstance(derived, bool):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} derived flag must be boolean"
            )
        if loss_window_pct is not None and (
            not _is_number(loss_window_pct) or not 0 <= float(loss_window_pct) <= 100
        ):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} has invalid loss_window_pct"
            )

        if state == "present":
            if source == "unknown" or source not in rule.compatible_sources:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"field {name!r} source {source!r} is not compatible with {rule.domain}",
                )
            derived_reason_allowed = (
                name == "ndpi.risk.unevaluable_bits"
                and derived is True
                and reason_code == "R_ENCRYPTED_CONTENT"
            )
            if reason_code is not None and not derived_reason_allowed:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"present field {name!r} cannot carry a reason code"
                )
            self._validate_present_value(name, raw["value"], rule)
            if name == "asset_scope" and raw["value"] not in {
                "internal",
                "external",
                "unknown",
            }:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT,
                    "asset_scope must be internal, external, or unknown",
                )
        else:
            if raw["value"] is not None:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"non-present field {name!r} must have a null value"
                )
            if not isinstance(reason_code, str):
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"non-present field {name!r} requires a reason code"
                )
            reason = self.validate_reason_scope(reason_code, "field")
            if "any" not in reason.allowed_field_states and state not in reason.allowed_field_states:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"reason {reason_code} cannot produce field state {state}",
                )
            if reason_code in NONFALLBACK_FIELD_REASONS:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"reason {reason_code} cannot be used as a field fallback",
                )
            if source != "unknown" and source not in rule.compatible_sources:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"field {name!r} source {source!r} is not compatible with {rule.domain}",
                )
            self._validate_loss_policy(name, reason.loss_window_policy, loss_window_pct)

        if derived:
            derivation_ref = raw.get("derivation_ref")
            if not isinstance(derivation_ref, str) or not derivation_ref:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"derived field {name!r} requires derivation_ref"
                )
            if source == "unknown":
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"derived field {name!r} needs a concrete source"
                )

        result = {
            "value": raw["value"],
            "state": state,
            "source": source,
            "derived": derived,
            "reason_code": reason_code,
            "loss_window_pct": loss_window_pct,
        }
        if "derivation_ref" in raw:
            result["derivation_ref"] = raw["derivation_ref"]
        return result

    def validate_health_reasons(self, codes: Iterable[str]) -> tuple[str, ...]:
        normalized: list[str] = []
        seen: set[str] = set()
        for code in codes:
            if not isinstance(code, str):
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, "health reason codes must be strings"
                )
            self.validate_reason_scope(code, "health")
            if code not in seen:
                normalized.append(code)
                seen.add(code)
        return tuple(normalized)

    def validate_conclusion(self, reason_code: str, conclusion: str) -> ReasonRule:
        rule = self.validate_reason_scope(reason_code, "finding")
        if conclusion not in rule.allowed_conclusions:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"reason {reason_code} cannot produce conclusion {conclusion}",
            )
        return rule

    @staticmethod
    def _validate_loss_policy(name: str, policy: str, value: Any) -> None:
        if policy == "null_only":
            valid = value is None
        elif policy == "required_number":
            valid = _is_number(value) and 0 <= float(value) <= 100
        elif policy in {"required_number_or_null", "optional"}:
            valid = value is None or (_is_number(value) and 0 <= float(value) <= 100)
        else:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, f"unknown loss-window policy {policy!r}"
            )
        if not valid:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"field {name!r} loss_window_pct violates policy {policy}",
            )

    @staticmethod
    def _validate_present_value(name: str, value: Any, rule: FieldRule) -> None:
        def scalar(item: Any) -> bool:
            if isinstance(item, bool):
                return True
            if isinstance(item, str):
                return bool(item) and len(item) <= 4096
            return _is_number(item)

        if isinstance(value, dict):
            if not (name == "ndpi.risk.details" or name.startswith("ndpi.risk.details.")):
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"field {name!r} does not accept an object value"
                )
            if len(value) > 4096:
                raise FieldNormalizationError(E_AUTHORITY_CONFLICT, f"field {name!r} object is too large")
            return
        if isinstance(value, list):
            minimum = 0 if name in {"ndpi.risk.bits", "ndpi.risk.bit_ids"} else 1
            if "scalar_array" not in rule.value_kinds or not minimum <= len(value) <= 4096:
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"field {name!r} requires a scalar array"
                )
            if not all(scalar(item) for item in value):
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"field {name!r} array contains a non-scalar value"
                )
            encoded = {_canonical(item) for item in value}
            if len(encoded) != len(value):
                raise FieldNormalizationError(
                    E_AUTHORITY_CONFLICT, f"field {name!r} array contains duplicate values"
                )
            return
        if "scalar" not in rule.value_kinds or not scalar(value):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"field {name!r} requires a non-empty scalar value"
            )


def _validate_db_present_value(
    name: str, value: Any, spec: Mapping[str, Any]
) -> str | None:
    """Validate a present DB value and return a fail-closed downgrade reason.

    Missing enum metadata degrades to ``R_FIELD_DECODE_UNSUPPORTED`` while an
    unlisted value for a closed enum degrades to ``R_FIELD_ENUM_UNKNOWN``.
    Structural type/range defects remain authority conflicts.
    """

    type_spec = spec.get("type")
    if not isinstance(type_spec, Mapping):
        return "R_FIELD_DECODE_UNSUPPORTED"
    kind = type_spec.get("kind")
    if kind not in {"boolean", "integer", "enum", "string"}:
        raise FieldNormalizationError(
            E_CONTRACT_INVALID,
            f"DB field {name!r} has unsupported effective catalog type {kind!r}",
        )
    if kind == "enum" and not type_spec.get("enum"):
        return "R_FIELD_DECODE_UNSUPPORTED"

    candidate = value
    if (
        name == "redis.resp_version"
        and isinstance(candidate, int)
        and not isinstance(candidate, bool)
    ):
        # Preserve the documented mapper ingest convenience while validating
        # the resulting string against the effective closed enum.
        candidate = str(candidate)

    normalized, downgrade_reason = validate_present_value(
        name, candidate, strict=True, truncate_identifier=False
    )
    if downgrade_reason == "R_FIELD_ENUM_UNKNOWN":
        return downgrade_reason
    if downgrade_reason == "R_FIELD_DECODE_UNSUPPORTED":
        return downgrade_reason
    if downgrade_reason is not None or normalized != candidate:
        # Type, range and pattern violations remain authority conflicts.
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            f"DB field {name!r} value violates the effective catalog type, range, enum or pattern",
        )
    return None


def _validate_db_field_state(
    registry: FrozenRegistry,
    name: str,
    raw: Any,
    *,
    default_source: str | None = None,
) -> dict[str, Any]:
    """Validate a Z2 database field state against DB_FIELD_SPECS and the frozen registry.

    DB field names must exist in the v0.7 Z2 catalog; source policy is unified
    with the frozen-registry draft path (the DB field authority is Zeek, so a
    platform source is rejected for both present and non-present states).
    Unknown enum values fail closed as ``not_observed`` + R_FIELD_ENUM_UNKNOWN.
    """

    if name not in DB_FIELD_SPECS:
        raise FieldNormalizationError(E_FIELD_UNKNOWN, f"DB field {name!r} is not a Z2 canonical name")
    spec = DB_FIELD_SPECS[name]
    rule = registry.field_rule(name)
    if not isinstance(raw, Mapping):
        raise FieldNormalizationError(E_AUTHORITY_CONFLICT, f"field {name!r} state must be an object")
    required = set(FIELD_STATE_REQUIRED)
    if default_source is not None:
        required.discard("source")
    if set(raw) - FIELD_STATE_ALLOWED or not required <= set(raw):
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT, f"field {name!r} state has missing or non-registry keys"
        )
    state = raw["state"]
    if isinstance(state, str) and state in FIELD_STATE_ALIASES:
        state = FIELD_STATE_ALIASES[state]
    if state not in FIELD_STATES:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT, f"field {name!r} has unknown state {state!r}"
        )
    source = raw["source"] if default_source is None else default_source
    if source not in FIELD_SOURCES:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT, f"field {name!r} has unknown source {source!r}"
        )
    derived = raw["derived"]
    if not isinstance(derived, bool):
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT, f"field {name!r} derived flag must be boolean"
        )
    reason_code = raw["reason_code"]
    loss_window_pct = raw["loss_window_pct"]
    if loss_window_pct is not None and (
        not _is_number(loss_window_pct) or not 0 <= float(loss_window_pct) <= 100
    ):
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT, f"field {name!r} has invalid loss_window_pct"
        )
    value: Any = raw["value"]
    if state not in DB_FIELD_ALLOWED_STATES[name]:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            f"field {name!r} state {state!r} is not allowed by the effective catalog",
        )
    if state == "present":
        if source == "unknown" or source not in rule.compatible_sources:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"field {name!r} source {source!r} is not compatible with {rule.domain}",
            )
        if value is None:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"present field {name!r} cannot have a null value"
            )
        if reason_code is not None:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"present field {name!r} cannot carry a reason code"
            )
        if DB_FIELD_ALLOWED_REASONS[name].get("present", ()):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"effective catalog must not allow reasons for present field {name!r}",
            )
        downgrade_reason = _validate_db_present_value(name, value, spec)
        if downgrade_reason is not None:
            state = "not_observed"
            value = None
            reason_code = downgrade_reason
            loss_window_pct = None
        elif name == "redis.resp_version" and isinstance(value, int) and not isinstance(value, bool):
            value = str(value)
    else:
        if value is not None:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"non-present field {name!r} must have a null value"
            )
        if not isinstance(reason_code, str):
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"non-present field {name!r} requires a reason code"
            )
        allowed_reasons = DB_FIELD_ALLOWED_REASONS[name].get(state, ())
        if reason_code not in allowed_reasons:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"reason {reason_code} is not allowed for field {name!r} state {state!r}",
            )
        reason = registry.validate_reason_scope(reason_code, "field")
        if "any" not in reason.allowed_field_states and state not in reason.allowed_field_states:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"reason {reason_code} cannot produce field state {state}",
            )
        if reason_code in NONFALLBACK_FIELD_REASONS:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"reason {reason_code} cannot be used as a field fallback",
            )
        if source != "unknown" and source not in rule.compatible_sources:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"field {name!r} source {source!r} is not compatible with {rule.domain}",
            )
        registry._validate_loss_policy(name, reason.loss_window_policy, loss_window_pct)
    if derived:
        derivation_ref = raw.get("derivation_ref")
        if not isinstance(derivation_ref, str) or not derivation_ref:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"derived field {name!r} requires derivation_ref"
            )
        if source == "unknown":
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"derived field {name!r} needs a concrete source"
            )
    result = {
        "value": value,
        "state": state,
        "source": source,
        "derived": derived,
        "reason_code": reason_code,
        "loss_window_pct": loss_window_pct,
    }
    if "derivation_ref" in raw:
        result["derivation_ref"] = raw["derivation_ref"]
    return result

def normalize_engine_field_states(
    registry: FrozenRegistry,
    engine: str,
    raw_fields: Mapping[str, Any],
    *,
    raw_input: bool = False,
    default_source: str | None = None,
    health_reasons: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Unify Zeek/Suricata/nDPI/DB field mapping and four-state normalization.

    Legacy nDPI names are translated only when ``raw_input=True``; canonical
    event ingestion rejects legacy names and duplicate dual-writes.
    """

    if not isinstance(raw_fields, Mapping):
        raise FieldNormalizationError(E_ENVELOPE_INCOMPLETE, "fields must be an object")
    normalized: dict[str, dict[str, Any]] = {}
    for name, raw_state in raw_fields.items():
        canonical = canonical_field_name(engine, name, raw_input=raw_input)
        if canonical in normalized:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT,
                f"duplicate/dual-written field {canonical!r} in {engine} field map",
            )
        state_input = raw_state
        if isinstance(raw_state, Mapping) and default_source is not None:
            state_input = dict(raw_state)
            state_input.setdefault("source", default_source)
        if engine == "db":
            normalized_state = _validate_db_field_state(
                registry, canonical, state_input, default_source=None
            )
            normalized[canonical] = normalized_state
            reason_code = normalized_state.get("reason_code")
            if (
                health_reasons is not None
                and normalized_state.get("state") == "not_observed"
                and reason_code in NOT_OBSERVED_REASON_PRIORITY
                and reason_code not in health_reasons
            ):
                health_reasons.append(reason_code)
        else:
            normalized[canonical] = registry.validate_field_state(canonical, state_input)
    if engine == "db" and health_reasons is not None:
        seen = [code for code in health_reasons if code in NOT_OBSERVED_REASON_PRIORITY]
        ordered = [code for code in NOT_OBSERVED_REASON_PRIORITY if code in set(seen)]
        ordered.extend(code for code in health_reasons if code not in ordered)
        health_reasons[:] = ordered
    return normalized


def missing_fields(fields: Mapping[str, Mapping[str, Any]]) -> tuple[str, ...]:
    """Return the exact concrete fields whose state is not present."""

    return tuple(sorted(name for name, state in fields.items() if state.get("state") != "present"))
