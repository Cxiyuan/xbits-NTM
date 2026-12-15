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
from xbits_ntm.db.common import DB_FIELD_PATTERNS

from .errors import (
    E_AUTHORITY_CONFLICT,
    E_CONTRACT_INVALID,
    E_FIELD_UNKNOWN,
    FieldNormalizationError,
)

FIELD_STATES = frozenset({"present", "absent", "not_observed", "not_applicable"})
FIELD_SOURCES = frozenset(
    {"suricata", "zeek", "ndpi", "gateway", "platform", "recorder", "unknown"}
)
FIELD_STATE_REQUIRED = frozenset(
    {"value", "state", "source", "derived", "reason_code", "loss_window_pct"}
)
FIELD_STATE_ALLOWED = FIELD_STATE_REQUIRED | {"derivation_ref"}
NONFALLBACK_FIELD_REASONS = frozenset({"R_DERIVED_UNAVAILABLE", "R_OUT_OF_SCOPE"})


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
        }
        for code, (conclusions, field_states, loss_policy) in z8_reason_defs.items():
            if code in reasons:
                continue
            reasons[code] = ReasonRule(
                code=code,
                applicable_scopes=("finding", "field", "health"),
                allowed_conclusions=tuple(item for item in conclusions if item != "any") or ("UNDETERMINED",),
                allowed_field_states=field_states,
                loss_window_policy=loss_policy,
                missing_fields_policy="when_field_driven",
            )
        self.reasons = reasons

    def field_rule(self, name: str) -> FieldRule:
        matches = [rule for rule in self.fields if rule.pattern.fullmatch(name)]
        if not matches:
            raise FieldNormalizationError(E_FIELD_UNKNOWN, f"field {name!r} is not registered")
        if len(matches) != 1:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, f"field {name!r} matches multiple registry entries"
            )
        return matches[0]

    def reason_rule(self, code: str) -> ReasonRule:
        rule = self.reasons.get(code)
        if rule is None:
            raise FieldNormalizationError(
                E_CONTRACT_INVALID, f"reason code {code!r} is not in the frozen registry"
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


def missing_fields(fields: Mapping[str, Mapping[str, Any]]) -> tuple[str, ...]:
    """Return the exact concrete fields whose state is not present."""

    return tuple(sorted(name for name, state in fields.items() if state.get("state") != "present"))
