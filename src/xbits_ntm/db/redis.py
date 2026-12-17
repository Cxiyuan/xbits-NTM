"""Redis RESP probe-layer field mapping with erratum 01 semantics."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .common import (
    DB_PROTOCOL_FIELDS,
    PRE_ENCRYPTION_FIELDS,
    REDIS_AUTH_FAILURE_ERROR_CODES,
    INTERNAL_VISIBILITY_STATES,
    DbMapResult,
    _FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS,
    _FAULT_REASON_STATES,
    _HEALTH_REASON_RANK,
    _encryption_status,
    _result,
    all_missing,
    extract_values,
    fault_reason_codes,
    is_redacted_key,
    malformed_result,
    map_observation as _map_observation,
    missing_state,
    present_state,
    prepare_flag_inputs,
    protocol_decode_failure_active,
    resolve_visibility,
    validate_value,
)

PROTOCOL = "redis"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _valid_unicode_scalars(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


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
        data: bytes | None = None
        if isinstance(raw_key, str) and _valid_unicode_scalars(raw_key):
            data = raw_key.encode("utf-8")
        elif isinstance(raw_key, bytes):
            data = raw_key
        if data is not None:
            raw_key_text = (
                raw_key.decode("utf-8", "replace")
                if isinstance(raw_key, bytes)
                else raw_key
            )
            fields["redis.key_sha256"] = present_state(_sha256_bytes(data))
            fields["redis.key_bytes"] = present_state(len(data))
        else:
            fields["redis.key_sha256"] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
            fields["redis.key_bytes"] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
            health_reasons.append("R_MALFORMED_RECORD")
    if "eval_script" in raw:
        raw_script = raw["eval_script"]
        if isinstance(raw_script, str) and _valid_unicode_scalars(raw_script):
            fields["redis.eval_script_sha256"] = present_state(
                _sha256_text(raw_script)
            )
        elif isinstance(raw_script, bytes):
            fields["redis.eval_script_sha256"] = present_state(
                _sha256_bytes(raw_script)
            )
        else:
            fields["redis.eval_script_sha256"] = missing_state(
                "not_observed", "R_MALFORMED_RECORD"
            )
            health_reasons.append("R_MALFORMED_RECORD")
    for name in ("redis.command", "redis.subcommand"):
        state = fields.get(name)
        if state is not None and state["state"] == "present":
            fields[name] = present_state(str(state["value"]).upper())

    command_state = fields.get("redis.command")
    interaction_witness = any(
        fields.get(name) is not None
        and fields[name].get("state") == "present"
        for name in (
            "redis.argc",
            "redis.reply_type",
            "redis.key_sha256",
            "redis.key_redacted",
            "redis.key_bytes",
            "redis.error_code",
            "redis.pipeline_index",
        )
    )
    normal_interaction = (
        command_state is not None
        and command_state.get("state") == "present"
        and isinstance(command_state.get("value"), str)
        and bool(command_state["value"])
        and command_state["value"].upper() != "AUTH"
        and interaction_witness
    )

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
            if normal_interaction:
                # A complete clear normal interaction with no AUTH/HELLO AUTH
                # evidence establishes mechanism=none and structural absence.
                fields["redis.auth_mechanism"] = present_state("none")
                if "redis.auth_success" not in fields:
                    fields["redis.auth_success"] = missing_state(
                        "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                    )
            else:
                # Empty or partial observations are not sufficient proof of a
                # clean/no-auth Redis session.
                fields["redis.auth_mechanism"] = missing_state(
                    "not_observed", "R_ANALYZER_RECORD_MISSING"
                )
                health_reasons.append("R_ANALYZER_RECORD_MISSING")
                if "redis.auth_success" not in fields:
                    fields["redis.auth_success"] = missing_state(
                        "not_observed", "R_ANALYZER_RECORD_MISSING"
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
    mechanism_state = fields.get("redis.auth_mechanism")
    mechanism_present = (
        mechanism_state is not None and mechanism_state.get("state") == "present"
    )
    mechanism_value = mechanism_state.get("value") if mechanism_present else None
    mechanism_none = mechanism_value == "none"
    authenticated_ok = mechanism_value in {"auth", "acl"} and auth_present and auth_value is True
    no_auth_established = normal_interaction or mechanism_none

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
        elif no_auth_established or authenticated_ok:
            fields[outcome_name] = present_state("ok")
        else:
            mark_outcome_missing("R_ANALYZER_RECORD_MISSING")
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
            if (
                auth_unresolved_reason == "R_ANALYZER_RECORD_MISSING"
                and not outcome_conflict
                and not auth_failure_signal
                and error_code is None
                and not error_code_invalid
            ):
                reason = "R_ANALYZER_RECORD_MISSING"
            else:
                reason = (
                    "R_FIELD_ENUM_UNKNOWN"
                    if error_code_invalid and not outcome_conflict
                    else "R_MALFORMED_RECORD"
                )
            mark_outcome_missing(reason)
        elif not no_auth_established and not authenticated_ok:
            mark_outcome_missing("R_ANALYZER_RECORD_MISSING")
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
    if visibility not in INTERNAL_VISIBILITY_STATES:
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

    fault_reasons = list(fault_reason_codes(data, visibility))
    encryption_established, encryption_contradiction = _encryption_status(
        PROTOCOL, data, visibility
    )
    if encryption_contradiction:
        if not fault_reasons:
            return malformed_result(PROTOCOL)
        fault_reasons.append("R_MALFORMED_RECORD")
        fault_reasons = sorted(
            set(fault_reasons),
            key=lambda code: _HEALTH_REASON_RANK[code],
        )
    canonical, raw, refused, dropped = extract_values(PROTOCOL, data)
    health: list[str] = []

    if encryption_established:
        allow = PRE_ENCRYPTION_FIELDS[PROTOCOL]
        retained: dict[str, dict[str, Any]] = {}
        for name in allow.intersection(DB_PROTOCOL_FIELDS[PROTOCOL]):
            if name not in canonical:
                continue
            state = validate_value(
                name,
                canonical[name],
                reason_if_invalid="R_MALFORMED_RECORD",
                health_reasons=health,
            )
            retained[name] = state
            if state.get("reason_code") == "R_MALFORMED_RECORD":
                fault_reasons.append("R_MALFORMED_RECORD")
        fault_reasons = sorted(
            set(fault_reasons),
            key=lambda code: _HEALTH_REASON_RANK[code],
        )
        field_fault_reason = fault_reasons[0] if fault_reasons else None

        fields: dict[str, dict[str, Any]] = {}
        for name in DB_PROTOCOL_FIELDS[PROTOCOL]:
            if name in retained:
                state = retained[name]
                if (
                    field_fault_reason is not None
                    and name in _FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS
                    and (
                        state.get("state") != "present"
                        or state.get("value") is False
                        or state.get("value") == "none"
                    )
                ):
                    fields[name] = missing_state(
                        "not_observed", field_fault_reason
                    )
                else:
                    fields[name] = state
            elif name in allow:
                fields[name] = missing_state(
                    "not_observed",
                    field_fault_reason or "R_ENCRYPTED_CONTENT",
                )
            else:
                fields[name] = missing_state("not_observed", "R_ENCRYPTED_CONTENT")
        fields["redis.connection_outcome"] = present_state(
            "incomplete" if field_fault_reason is not None else "encrypted"
        )
        health.extend(fault_reasons)
        health.append("R_ENCRYPTED_CONTENT")
        return _result(
            PROTOCOL,
            fields=fields,
            refused=refused,
            dropped_sensitive=dropped,
            health_reasons=health,
            visibility=(
                _FAULT_REASON_STATES[field_fault_reason]
                if field_fault_reason is not None
                else "encrypted"
            ),
        )

    has_fault = bool(fault_reasons)
    field_fault_reason = fault_reasons[0] if fault_reasons else None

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

    if has_fault:
        assert field_fault_reason is not None
        # Fault handling replaces all unresolved cells with the ranked fault
        # reason below, so derivation-only reasons must not remain in health.
        health[:] = list(fault_reasons)
        outcome_name = "redis.connection_outcome"
        withheld = {
            "redis.key_sha256",
            "redis.key_bytes",
            "redis.key_redacted",
            "redis.eval_script_sha256",
        }
        for name in withheld:
            fields[name] = missing_state("not_observed", field_fault_reason)
        fields[outcome_name] = present_state("incomplete")
        for name in DB_PROTOCOL_FIELDS[PROTOCOL]:
            if name == outcome_name:
                continue
            state = fields.get(name)
            if (
                name in _FAULT_HIDDEN_ENCRYPTION_STATE_FIELDS
                and state is not None
                and state.get("state") == "present"
                and (
                    state.get("value") is False
                    or state.get("value") == "none"
                )
            ):
                fields[name] = missing_state(
                    "not_observed", field_fault_reason
                )
            elif state is None or state["state"] != "present":
                fields[name] = missing_state(
                    "not_observed", field_fault_reason
                )
        phase_name = "redis.error_phase"
        if (
            protocol_decode_failure_active(data, visibility)
            and phase_name in DB_PROTOCOL_FIELDS[PROTOCOL]
        ):
            phase_state = fields.get(phase_name)
            if phase_state is None or phase_state.get("state") != "present":
                fields[phase_name] = present_state("protocol")
            elif phase_state.get("value") != "protocol":
                fields[phase_name] = missing_state(
                    "not_observed", "R_FIELD_DECODE_UNSUPPORTED"
                )
                health.append("R_FIELD_DECODE_UNSUPPORTED")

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
