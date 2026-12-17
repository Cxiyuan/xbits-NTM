"""Deterministic ``db_session`` identity and ``session-key-v1`` helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any, Mapping

from .common import ANALYZER_COMPONENTS

DB_SESSION_SCHEMA = "xbits.db-session/v1"
SESSION_KEY_PREFIX = "dbk1:"
MAX_TIMESTAMP_NS = (1 << 64) - 1


class SessionBindingError(ValueError):
    """Raised when a DB session binding cannot be represented safely."""


def _is_event_id(value: Any) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        return False
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/@+-"
    return all(character in allowed for character in value)


def _safe_token(value: Any, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= maximum
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    )


def _valid_ip_text(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > 45:
        return False
    if "%" in value or "\x00" in value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _valid_timestamp(value: Any) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 1 <= value <= MAX_TIMESTAMP_NS
    )


def validate_session_binding(
    binding: Mapping[str, Any],
    *,
    protocol: str | None = None,
    require_session_key: bool = True,
) -> dict[str, Any]:
    """Validate and return a normalized copy of a ``db_session`` object.

    The normalized object is deterministic and contains no fields outside the
    schema contract.  Invalid or contradictory identity evidence fails closed.
    """

    if not isinstance(binding, Mapping):
        raise SessionBindingError("db_session must be an object")
    if any(not isinstance(key, str) for key in binding):
        raise SessionBindingError("db_session keys must be strings")
    allowed = {
        "schema",
        "engine_id",
        "capture_scope_id",
        "analyzer_component",
        "analyzer_version",
        "session_start_ts_ns",
        "method",
        "zeek_uid",
        "fallback",
        "session_key",
    }
    extra = sorted(set(binding) - allowed)
    if extra:
        raise SessionBindingError("db_session carries non-contract keys: " + ", ".join(extra))
    if binding.get("schema") != DB_SESSION_SCHEMA:
        raise SessionBindingError("db_session/schema must equal xbits.db-session/v1")
    engine_id = binding.get("engine_id")
    capture_scope_id = binding.get("capture_scope_id")
    if not _is_event_id(engine_id):
        raise SessionBindingError("db_session/engine_id is missing or invalid")
    if not _is_event_id(capture_scope_id):
        raise SessionBindingError("db_session/capture_scope_id is missing or invalid")

    component = binding.get("analyzer_component")
    if not isinstance(component, str) or component not in set(ANALYZER_COMPONENTS.values()):
        raise SessionBindingError("db_session/analyzer_component is not approved")
    if protocol is not None and component != ANALYZER_COMPONENTS.get(protocol):
        raise SessionBindingError(
            "db_session/analyzer_component does not match the observation protocol"
        )
    analyzer_version = binding.get("analyzer_version")
    if not _safe_token(analyzer_version, 128):
        raise SessionBindingError("db_session/analyzer_version is missing or invalid")
    session_start_ts_ns = binding.get("session_start_ts_ns")
    if not _valid_timestamp(session_start_ts_ns):
        raise SessionBindingError("db_session/session_start_ts_ns is missing or invalid")

    method = binding.get("method")
    zeek_uid = binding.get("zeek_uid")
    fallback = binding.get("fallback")
    normalized_fallback: dict[str, Any] | None = None
    if method == "uid":
        if not _safe_token(zeek_uid, 256):
            raise SessionBindingError("uid method requires a safe non-empty zeek_uid")
        if fallback is not None:
            raise SessionBindingError("uid method forbids tuple fallback")
    elif method == "tuple":
        if zeek_uid is not None:
            raise SessionBindingError("tuple method requires zeek_uid to be absent or null")
        if not isinstance(fallback, Mapping):
            raise SessionBindingError("tuple method requires fallback identity")
        fallback_keys = {
            "transport",
            "orig_h",
            "orig_p",
            "resp_h",
            "resp_p",
            "first_packet_ts_ns",
        }
        if any(not isinstance(key, str) for key in fallback):
            raise SessionBindingError("fallback identity keys must be strings")
        if set(fallback) != fallback_keys:
            raise SessionBindingError("fallback identity keys drifted")
        if fallback.get("transport") != "tcp":
            raise SessionBindingError("db_session/fallback/transport must equal tcp")
        orig_h = fallback.get("orig_h")
        resp_h = fallback.get("resp_h")
        orig_p = fallback.get("orig_p")
        resp_p = fallback.get("resp_p")
        first_packet_ts_ns = fallback.get("first_packet_ts_ns")
        if not _valid_ip_text(orig_h) or not _valid_ip_text(resp_h):
            raise SessionBindingError("db_session/fallback requires valid IP text")
        for port in (orig_p, resp_p):
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise SessionBindingError("db_session/fallback ports must be 1..65535")
        if not _valid_timestamp(first_packet_ts_ns) or first_packet_ts_ns != session_start_ts_ns:
            raise SessionBindingError(
                "db_session/fallback/first_packet_ts_ns must equal session_start_ts_ns"
            )
        normalized_fallback = {
            "transport": "tcp",
            "orig_h": orig_h,
            "orig_p": orig_p,
            "resp_h": resp_h,
            "resp_p": resp_p,
            "first_packet_ts_ns": first_packet_ts_ns,
        }
    else:
        raise SessionBindingError("db_session/method must be uid or tuple")

    normalized: dict[str, Any] = {
        "schema": DB_SESSION_SCHEMA,
        "engine_id": engine_id,
        "capture_scope_id": capture_scope_id,
        "analyzer_component": component,
        "analyzer_version": analyzer_version,
        "session_start_ts_ns": session_start_ts_ns,
        "method": method,
        "zeek_uid": zeek_uid,
        "fallback": normalized_fallback,
    }
    expected_key = compute_session_key(normalized)
    provided_key = binding.get("session_key")
    if require_session_key and provided_key != expected_key:
        raise SessionBindingError("db_session/session_key does not match session-key-v1")
    if provided_key is not None and provided_key != expected_key:
        raise SessionBindingError("db_session/session_key does not match session-key-v1")
    normalized["session_key"] = expected_key
    return normalized


def compute_session_key(binding: Mapping[str, Any]) -> str:
    """Compute ``session-key-v1`` from an already validated binding body."""

    if not isinstance(binding, Mapping):
        raise SessionBindingError("session binding must be an object")
    method = binding.get("method")
    engine_id = binding.get("engine_id")
    component = binding.get("analyzer_component")
    capture_scope_id = binding.get("capture_scope_id")
    if method == "uid":
        canonical: list[Any] = [
            "dbk-v1",
            "uid",
            engine_id,
            component,
            capture_scope_id,
            binding.get("zeek_uid"),
        ]
    elif method == "tuple":
        fallback = binding.get("fallback")
        if not isinstance(fallback, Mapping):
            raise SessionBindingError("tuple session requires fallback")
        canonical = [
            "dbk-v1",
            "tuple",
            engine_id,
            component,
            capture_scope_id,
            fallback.get("transport"),
            fallback.get("orig_h"),
            fallback.get("orig_p"),
            fallback.get("resp_h"),
            fallback.get("resp_p"),
            fallback.get("first_packet_ts_ns"),
        ]
    else:
        raise SessionBindingError("unsupported session method")
    try:
        encoded = json.dumps(
            canonical,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SessionBindingError(
            "session key input is not safe canonical JSON"
        ) from exc
    return SESSION_KEY_PREFIX + hashlib.sha256(encoded).hexdigest()


def build_uid_session(
    *,
    engine_id: str,
    capture_scope_id: str,
    analyzer_component: str,
    analyzer_version: str,
    zeek_uid: str,
    session_start_ts_ns: int,
) -> dict[str, Any]:
    binding = {
        "schema": DB_SESSION_SCHEMA,
        "engine_id": engine_id,
        "capture_scope_id": capture_scope_id,
        "analyzer_component": analyzer_component,
        "analyzer_version": analyzer_version,
        "session_start_ts_ns": session_start_ts_ns,
        "method": "uid",
        "zeek_uid": zeek_uid,
        "fallback": None,
    }
    binding["session_key"] = compute_session_key(binding)
    return validate_session_binding(binding)


def build_tuple_session(
    *,
    engine_id: str,
    capture_scope_id: str,
    analyzer_component: str,
    analyzer_version: str,
    transport: str,
    orig_h: str,
    orig_p: int,
    resp_h: str,
    resp_p: int,
    first_packet_ts_ns: int,
) -> dict[str, Any]:
    binding = {
        "schema": DB_SESSION_SCHEMA,
        "engine_id": engine_id,
        "capture_scope_id": capture_scope_id,
        "analyzer_component": analyzer_component,
        "analyzer_version": analyzer_version,
        "session_start_ts_ns": first_packet_ts_ns,
        "method": "tuple",
        "zeek_uid": None,
        "fallback": {
            "transport": transport,
            "orig_h": orig_h,
            "orig_p": orig_p,
            "resp_h": resp_h,
            "resp_p": resp_p,
            "first_packet_ts_ns": first_packet_ts_ns,
        },
    }
    binding["session_key"] = compute_session_key(binding)
    return validate_session_binding(binding)


def session_key_for_uid(
    *,
    engine_id: str,
    capture_scope_id: str,
    analyzer_component: str,
    zeek_uid: str,
) -> str:
    return compute_session_key(
        {
            "method": "uid",
            "engine_id": engine_id,
            "analyzer_component": analyzer_component,
            "capture_scope_id": capture_scope_id,
            "zeek_uid": zeek_uid,
        }
    )


def session_key_for_tuple(
    *,
    engine_id: str,
    capture_scope_id: str,
    analyzer_component: str,
    transport: str,
    orig_h: str,
    orig_p: int,
    resp_h: str,
    resp_p: int,
    first_packet_ts_ns: int,
) -> str:
    return compute_session_key(
        {
            "method": "tuple",
            "engine_id": engine_id,
            "analyzer_component": analyzer_component,
            "capture_scope_id": capture_scope_id,
            "fallback": {
                "transport": transport,
                "orig_h": orig_h,
                "orig_p": orig_p,
                "resp_h": resp_h,
                "resp_p": resp_p,
                "first_packet_ts_ns": first_packet_ts_ns,
            },
        }
    )
