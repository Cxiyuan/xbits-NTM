"""Redis RESP probe-layer field mapping with erratum 01 semantics."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .common import (
    DB_PROTOCOL_FIELDS,
    REDIS_AUTH_FAILURE_ERROR_CODES,
    VISIBILITY_STATES,
    DbMapResult,
    _result,
    all_missing,
    extract_values,
    is_redacted_key,
    malformed_result,
    map_observation as _map_observation,
    missing_state,
    present_state,
    prepare_flag_inputs,
    resolve_visibility,
    validate_value,
)

PROTOCOL = "redis"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _raw_key_text(raw: Mapping[str, Any]) -> str | None:
    if "key" not in raw:
        return None
    value = raw["key"]
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return None


def _auth_state_malformed(state: Mapping[str, Any] | None) -> bool:
    return (
        state is not None
        and state.get("state") != "present"
        and state.get("reason_code")
        in {"R_MALFORMED_RECORD", "R_FIELD_ENUM_UNKNOWN"}
    )


def _derive_redis_fields(
    fields: dict[str, dict[str, Any]],
    canonical: dict[str, Any],
    raw: dict[str, Any],
    health_reasons: list[str],
) -> None:
    raw_key_text: str | None = None
    # Raw key/script/auth values are hashed or dropped; never emitted.
    if "key" in raw:
        raw_key = raw["key"]
        if isinstance(raw_key, (str, bytes)):
            data = raw_key.encode("utf-8") if isinstance(raw_key, str) else raw_key
            raw_key_text = (
                raw_key.decode("utf-8", "replace")
                if isinstance(raw_key, bytes)
                else raw_key
            )
            fields["redis.key_sha256"] = present_state(_sha256_bytes(data))
            fields["redis.key_bytes"] = present_state(len(data))
        else:
            health_reasons.append("R_MALFORMED_RECORD")
    if "eval_script" in raw and isinstance(raw["eval_script"], str):
        fields["redis.eval_script_sha256"] = present_state(
            _sha256_text(raw["eval_script"])
        )
    for name in ("redis.command", "redis.subcommand"):
        state = fields.get(name)
        if state is not None and state["state"] == "present":
            fields[name] = present_state(str(state["value"]).upper())

    # B5: key_redacted may only be a masked/redacted form; raw key text (or a
    # redacted value embedding the observed raw key) is rejected.
    redacted_state = fields.get("redis.key_redacted")
    if redacted_state is not None and redacted_state["state"] == "present":
        redacted_value = redacted_state["value"]
        leaks_raw_key = False
        if raw_key_text:
            if redacted_value == raw_key_text:
                leaks_raw_key = True
            elif len(raw_key_text) >= 4 and raw_key_text in redacted_value:
                leaks_raw_key = True
        if not is_redacted_key(redacted_value) or leaks_raw_key:
            fields["redis.key_redacted"] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
            health_reasons.append("R_MALFORMED_RECORD")

    error_state = fields.get("redis.error_code")
    error_code = (
        error_state["value"]
        if error_state is not None and error_state["state"] == "present"
        else None
    )
    error_code_invalid = error_state is not None and error_state["state"] != "present"
    auth_failure_error = error_code in REDIS_AUTH_FAILURE_ERROR_CODES

    username_state = fields.get("redis.username")
    username_present = (
        username_state is not None and username_state["state"] == "present"
    )
    auth_state = fields.get("redis.auth_success")
    auth_present = auth_state is not None and auth_state["state"] == "present"
    auth_malformed = _auth_state_malformed(auth_state)
    auth_evidence = (
        auth_failure_error or auth_present or auth_malformed or username_present
    )

    mechanism_conflict = False
    mechanism_state = fields.get("redis.auth_mechanism")
    if mechanism_state is None:
        if auth_evidence:
            # AUTH/HELLO AUTH evidence exists: mechanism cannot be "none".
            fields["redis.auth_mechanism"] = missing_state(
                "not_observed", "R_ANALYZER_RECORD_MISSING"
            )
            health_reasons.append("R_ANALYZER_RECORD_MISSING")
            if auth_failure_error:
                pass
            elif "redis.auth_success" not in fields:
                fields["redis.auth_success"] = missing_state(
                    "not_observed", "R_ANALYZER_RECORD_MISSING"
                )
                health_reasons.append("R_ANALYZER_RECORD_MISSING")
        else:
            # Erratum 01: no AUTH/HELLO AUTH observed -> mechanism=none and
            # auth_success absent with R_FIELD_STRUCTURALLY_ABSENT.
            fields["redis.auth_mechanism"] = present_state("none")
            if "redis.auth_success" not in fields:
                fields["redis.auth_success"] = missing_state(
                    "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                )
    elif mechanism_state["state"] == "present":
        mechanism = mechanism_state["value"]
        if mechanism == "none":
            if auth_evidence:
                fields["redis.auth_mechanism"] = missing_state(
                    "not_observed", "R_MALFORMED_RECORD"
                )
                health_reasons.append("R_MALFORMED_RECORD")
                mechanism_conflict = True
            else:
                fields["redis.auth_success"] = missing_state(
                    "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                )
        else:
            if "redis.auth_success" not in fields:
                fields["redis.auth_success"] = missing_state(
                    "not_observed", "R_ANALYZER_RECORD_MISSING"
                )
                health_reasons.append("R_ANALYZER_RECORD_MISSING")

    auth_state = fields.get("redis.auth_success")
    auth_present = auth_state is not None and auth_state["state"] == "present"
    auth_value = auth_state["value"] if auth_present else None
    auth_malformed = _auth_state_malformed(auth_state)
    auth_conflict = False

    # B2: observed auth failure error codes establish auth_success=false and
    # outcome=auth_failed; missing auth_success is never guessed false unless
    # an auth failure error response was actually observed.
    if auth_failure_error:
        if auth_present and auth_value is True:
            fields["redis.auth_success"] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
            health_reasons.append("R_MALFORMED_RECORD")
            auth_malformed = True
            auth_conflict = True
        elif auth_present and auth_value is False:
            pass
        elif auth_malformed:
            pass
        else:
            fields["redis.auth_success"] = present_state(False)
            auth_present = True
            auth_value = False
        auth_failure_signal = True
    elif auth_present and auth_value is False:
        auth_failure_signal = True
    else:
        auth_failure_signal = False

    auth_state = fields.get("redis.auth_success")
    auth_present = auth_state is not None and auth_state["state"] == "present"
    auth_value = auth_state["value"] if auth_present else None
    auth_malformed = _auth_state_malformed(auth_state)
    auth_unresolved_reason: str | None = None
    if auth_malformed:
        auth_unresolved_reason = auth_state.get("reason_code") or "R_MALFORMED_RECORD"
    elif (
        auth_state is not None
        and auth_state.get("state") != "present"
        and auth_state.get("reason_code") == "R_ANALYZER_RECORD_MISSING"
    ):
        auth_unresolved_reason = "R_ANALYZER_RECORD_MISSING"
    outcome_conflict = mechanism_conflict or auth_conflict or auth_malformed

    outcome_name = "redis.connection_outcome"
    outcome_state = fields.get(outcome_name)
    outcome_supplied = outcome_name in fields
    outcome_present = (
        outcome_state is not None and outcome_state["state"] == "present"
    )
    explicit = outcome_state["value"] if outcome_present else None

    def mark_outcome_missing(reason: str) -> None:
        if reason not in health_reasons:
            health_reasons.append(reason)
        fields[outcome_name] = missing_state("not_observed", reason)

    def ensure_auth_false() -> None:
        state = fields.get("redis.auth_success")
        if state is None or (
            state["state"] != "present"
            and state.get("reason_code")
            in {"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING"}
        ):
            fields["redis.auth_success"] = present_state(False)

    def require_error_code() -> None:
        state = fields.get("redis.error_code")
        if state is None or (
            state["state"] != "present"
            and state.get("reason_code")
            in {"R_FIELD_STRUCTURALLY_ABSENT", "R_ANALYZER_RECORD_MISSING"}
        ):
            fields["redis.error_code"] = missing_state(
                "not_observed", "R_ANALYZER_RECORD_MISSING"
            )
            if "R_ANALYZER_RECORD_MISSING" not in health_reasons:
                health_reasons.append("R_ANALYZER_RECORD_MISSING")

    if outcome_supplied and not outcome_present:
        # Explicit invalid outcome enum/type stays fail-closed.
        return

    if not outcome_supplied:
        if outcome_conflict:
            mark_outcome_missing("R_MALFORMED_RECORD")
            return
        if auth_failure_signal:
            fields[outcome_name] = present_state("auth_failed")
            ensure_auth_false()
            require_error_code()
            return
        if error_code_invalid:
            reason = (
                fields["redis.error_code"].get("reason_code")
                or "R_FIELD_ENUM_UNKNOWN"
            )
            mark_outcome_missing(reason)
            return
        if auth_unresolved_reason == "R_ANALYZER_RECORD_MISSING":
            mark_outcome_missing("R_ANALYZER_RECORD_MISSING")
            return
        if error_code is not None:
            fields[outcome_name] = present_state("error")
        else:
            fields[outcome_name] = present_state("ok")
        return

    # Explicit outcome consistency checks (B3).
    if explicit == "ok":
        if (
            outcome_conflict
            or auth_failure_signal
            or error_code is not None
            or error_code_invalid
            or auth_unresolved_reason
        ):
            reason = (
                "R_FIELD_ENUM_UNKNOWN"
                if error_code_invalid and not outcome_conflict
                else "R_MALFORMED_RECORD"
            )
            mark_outcome_missing(reason)
    elif explicit == "auth_failed":
        if outcome_conflict or (auth_present and auth_value is True):
            mark_outcome_missing("R_MALFORMED_RECORD")
        elif auth_malformed:
            mark_outcome_missing("R_MALFORMED_RECORD")
        else:
            ensure_auth_false()
            require_error_code()
    elif explicit == "error":
        if outcome_conflict:
            mark_outcome_missing("R_MALFORMED_RECORD")
        elif auth_failure_signal:
            fields[outcome_name] = present_state("auth_failed")
            ensure_auth_false()
            require_error_code()
        elif error_code_invalid:
            reason = (
                fields["redis.error_code"].get("reason_code")
                or "R_FIELD_ENUM_UNKNOWN"
            )
            mark_outcome_missing(reason)
        elif auth_unresolved_reason:
            mark_outcome_missing(auth_unresolved_reason)
    elif explicit == "incomplete":
        if outcome_conflict or auth_failure_signal or error_code_invalid:
            mark_outcome_missing("R_MALFORMED_RECORD")


def map_values(
    values: Mapping[str, Any] | None,
    *,
    visibility: str = "clear",
    analyzer_available: bool = True,
    protocol_missing: bool = False,
) -> DbMapResult:
    data, invalid_flags = prepare_flag_inputs(values)
    if visibility not in VISIBILITY_STATES:
        raise ValueError(f"unsupported DB visibility {visibility!r}")
    if not isinstance(analyzer_available, bool) or not isinstance(protocol_missing, bool):
        invalid_flags = True
    if invalid_flags:
        return malformed_result(PROTOCOL)
    resolved = resolve_visibility(data, visibility, analyzer_available)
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

    canonical, raw, refused, dropped = extract_values(PROTOCOL, data)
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
        withheld = {
            "redis.key_sha256",
            "redis.key_bytes",
            "redis.key_redacted",
            "redis.eval_script_sha256",
        }
        for name in withheld:
            fields[name] = missing_state("not_observed", trunc_reason)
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
    return _map_observation(observation)
