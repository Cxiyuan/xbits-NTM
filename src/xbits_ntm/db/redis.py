"""Redis RESP probe-layer field mapping with erratum 01 semantics."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .common import (
    DB_PROTOCOL_FIELDS,
    DbMapResult,
    _result,
    all_missing,
    extract_values,
    missing_state,
    present_state,
    resolve_visibility,
    validate_value,
)

PROTOCOL = "redis"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _derive_redis_fields(
    fields: dict[str, dict[str, Any]],
    canonical: dict[str, Any],
    raw: dict[str, Any],
    health_reasons: list[str],
) -> None:
    # Raw key/script/auth values are hashed or dropped; never emitted.
    if "key" in raw and isinstance(raw["key"], (str, bytes)):
        raw_key = raw["key"]
        data = raw_key.encode("utf-8") if isinstance(raw_key, str) else raw_key
        fields["redis.key_sha256"] = present_state(_sha256_bytes(data))
        fields["redis.key_bytes"] = present_state(len(data))
    if "eval_script" in raw and isinstance(raw["eval_script"], str):
        fields["redis.eval_script_sha256"] = present_state(_sha256_text(raw["eval_script"]))
    for name in ("redis.command", "redis.subcommand"):
        state = fields.get(name)
        if state is not None and state["state"] == "present":
            fields[name] = present_state(str(state["value"]).upper())

    mechanism_supplied = "redis.auth_mechanism" in fields
    mechanism_state = fields.get("redis.auth_mechanism")
    if not mechanism_supplied:
        # Erratum 01: no AUTH/HELLO AUTH observed -> mechanism=none and
        # auth_success absent with R_FIELD_STRUCTURALLY_ABSENT.
        fields["redis.auth_mechanism"] = present_state("none")
        if "redis.auth_success" not in fields:
            fields["redis.auth_success"] = missing_state(
                "absent", "R_FIELD_STRUCTURALLY_ABSENT"
            )
    elif mechanism_state is None or mechanism_state["state"] != "present":
        # Explicit unknown/invalid mechanism stays fail-closed.
        pass
    else:
        mechanism = mechanism_state["value"]
        if mechanism == "none":
            auth_state = fields.get("redis.auth_success")
            if auth_state is not None and auth_state["state"] == "present":
                fields["redis.auth_success"] = missing_state(
                    "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                )
        else:
            auth_state = fields.get("redis.auth_success")
            if auth_state is None:
                fields["redis.auth_success"] = missing_state(
                    "not_observed", "R_ANALYZER_RECORD_MISSING"
                )
                health_reasons.append("R_ANALYZER_RECORD_MISSING")

    error_state = fields.get("redis.error_code")
    error_code = (
        error_state["value"]
        if error_state is not None and error_state["state"] == "present"
        else None
    )
    auth_state = fields.get("redis.auth_success")
    auth_success = (
        auth_state["value"]
        if auth_state is not None and auth_state["state"] == "present"
        else None
    )

    outcome_supplied = "redis.connection_outcome" in fields
    outcome_state = fields.get("redis.connection_outcome")
    if not outcome_supplied:
        if auth_success is False or error_code in {"WRONGPASS", "NOAUTH"}:
            outcome = "auth_failed"
        elif error_code is not None:
            outcome = "error"
        else:
            outcome = "ok"
        fields["redis.connection_outcome"] = present_state(outcome)
    elif outcome_state is None or outcome_state["state"] != "present":
        # Explicit invalid outcome enum stays fail-closed.
        return
    else:
        outcome = outcome_state["value"]

    if outcome == "auth_failed":
        auth_state = fields.get("redis.auth_success")
        if auth_state is not None and auth_state["state"] == "present":
            if auth_state["value"] is not False:
                fields["redis.auth_success"] = missing_state(
                    "not_observed", "R_MALFORMED_RECORD"
                )
                health_reasons.append("R_MALFORMED_RECORD")
        if error_code is None and "redis.error_code" not in fields:
            fields["redis.error_code"] = missing_state(
                "not_observed", "R_ANALYZER_RECORD_MISSING"
            )
            health_reasons.append("R_ANALYZER_RECORD_MISSING")


def map_values(
    values: Mapping[str, Any] | None,
    *,
    visibility: str = "clear",
    analyzer_available: bool = True,
    protocol_missing: bool = False,
) -> DbMapResult:
    values = dict(values or {})
    resolved = resolve_visibility(values, visibility, analyzer_available)
    if protocol_missing:
        return _result(
            PROTOCOL,
            fields=all_missing(
                PROTOCOL, state="not_observed", reason_code="R_ANALYZER_RECORD_MISSING"
            ),
            health_reasons=["R_ANALYZER_RECORD_MISSING"],
            visibility="analyzer_unavailable",
        )
    if resolved == "analyzer_unavailable":
        return _result(
            PROTOCOL,
            fields=all_missing(
                PROTOCOL, state="not_observed", reason_code="R_ANALYZER_UNAVAILABLE"
            ),
            health_reasons=["R_ANALYZER_UNAVAILABLE"],
            visibility=resolved,
        )
    if resolved == "malformed":
        return _result(
            PROTOCOL,
            fields=all_missing(PROTOCOL, state="not_observed", reason_code="R_MALFORMED_RECORD"),
            health_reasons=["R_MALFORMED_RECORD"],
            visibility=resolved,
        )

    canonical, raw, refused, dropped = extract_values(PROTOCOL, values)
    health: list[str] = []

    if resolved == "encrypted":
        return _result(
            PROTOCOL,
            fields=all_missing(
                PROTOCOL, state="not_observed", reason_code="R_ENCRYPTED_CONTENT"
            ),
            refused=refused,
            dropped_sensitive=dropped,
            health_reasons=["R_ENCRYPTED_CONTENT"],
            visibility=resolved,
        )

    truncated = resolved in {"truncated", "capture_loss"}
    trunc_reason = "R_REASSEMBLY_INCOMPLETE" if resolved == "truncated" else "R_CAPTURE_LOSS"

    fields: dict[str, dict[str, Any]] = {}
    for name in DB_PROTOCOL_FIELDS[PROTOCOL]:
        if name in canonical:
            fields[name] = validate_value(
                name,
                canonical[name],
                reason_if_invalid="R_MALFORMED_RECORD",
                health_reasons=health,
            )

    _derive_redis_fields(fields, canonical, raw, health)

    if truncated:
        health.append(trunc_reason)
        outcome_name = "redis.connection_outcome"
        fields[outcome_name] = present_state("incomplete")
        for name in DB_PROTOCOL_FIELDS[PROTOCOL]:
            if name == outcome_name:
                continue
            state = fields.get(name)
            if state is None or state["state"] != "present":
                fields[name] = missing_state("not_observed", trunc_reason)

    for name in DB_PROTOCOL_FIELDS[PROTOCOL]:
        if name in fields:
            continue
        fields[name] = missing_state("absent", "R_FIELD_STRUCTURALLY_ABSENT")

    return _result(
        PROTOCOL,
        fields=fields,
        refused=refused,
        dropped_sensitive=dropped,
        health_reasons=health,
        visibility=resolved,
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
