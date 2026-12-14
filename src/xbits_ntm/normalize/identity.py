"""Correlation identity validation and L1/L2/L3 recomputation."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Mapping

from .envelope import parse_utc
from .errors import (
    E_CID_CONFLICT,
    E_CID_UNRESOLVED,
    E_EVIDENCE_PROJECTION,
    E_ENVELOPE_INCOMPLETE,
    IdentityNormalizationError,
)

COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/]{27}=$")
DIRECTIONS = frozenset({"client_to_server", "server_to_client", "unknown"})
PROTOCOLS = frozenset({"tcp", "udp", "icmp", "sctp", "other"})
ENGINE_COMMUNITY_SOURCE = {
    "suricata": "suricata_native",
    "zeek": "zeek_policy",
    "ndpi": "ndpi_adapter",
    "platform": "platform_native",
    "recorder": "recorder_native",
}


@dataclass(frozen=True)
class IdentityResult:
    correlation: Mapping[str, Any]
    evidence_key: Mapping[str, Any]
    issues: tuple[str, ...]
    tuple_value: Mapping[str, Any] | None
    flow_start: datetime
    flow_end: datetime


def canonical_community_id(value: Any) -> bool:
    return isinstance(value, str) and COMMUNITY_ID_RE.fullmatch(value) is not None


def _valid_port(value: Any) -> bool:
    return value is None or (
        isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535
    )


def normalize_tuple(raw: Any) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise IdentityNormalizationError(E_ENVELOPE_INCOMPLETE, "correlation.tuple must be an object or null")
    required = {"src_ip", "src_port", "dst_ip", "dst_port", "protocol"}
    if set(raw) != required:
        raise IdentityNormalizationError(
            E_ENVELOPE_INCOMPLETE, "correlation.tuple must contain exactly five fields"
        )
    src_ip = raw["src_ip"]
    dst_ip = raw["dst_ip"]
    if not isinstance(src_ip, str) or len(src_ip) < 2 or not isinstance(dst_ip, str) or len(dst_ip) < 2:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation tuple has incomplete IP endpoints")
    try:
        ip_address(src_ip)
        ip_address(dst_ip)
    except ValueError as exc:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation tuple has an invalid IP endpoint") from exc
    if not _valid_port(raw["src_port"]) or not _valid_port(raw["dst_port"]):
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation tuple has an invalid port")
    protocol = raw["protocol"]
    if protocol not in PROTOCOLS:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation tuple has an invalid protocol")
    if protocol in {"tcp", "udp", "sctp"} and (
        raw["src_port"] is None or raw["dst_port"] is None
    ):
        raise IdentityNormalizationError(
            E_CID_UNRESOLVED, f"{protocol} correlation requires both ports"
        )
    return {
        "src_ip": src_ip,
        "src_port": raw["src_port"],
        "dst_ip": dst_ip,
        "dst_port": raw["dst_port"],
        "protocol": protocol,
    }


def normalize_correlation(
    raw: Any,
    *,
    engine: str,
    producer_instance_id: str,
    run_seed: int,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    if not isinstance(raw, Mapping):
        raise IdentityNormalizationError(E_ENVELOPE_INCOMPLETE, "correlation must be an object")
    required = {
        "level",
        "algorithm",
        "seed",
        "community_id_source",
        "community_id",
        "direction",
        "tuple",
        "instance_id",
        "local_flow_id",
        "cid_split",
        "level_reason",
        "time_delta_ms",
    }
    if set(raw) != required:
        raise IdentityNormalizationError(
            E_ENVELOPE_INCOMPLETE, "correlation must contain exactly the frozen properties"
        )
    if raw["algorithm"] != "community-id-v1":
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation algorithm is not Community ID v1")
    seed = raw["seed"]
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed <= 65535:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation seed is invalid")
    if seed != run_seed:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation seed differs from the run manifest")
    expected_source = ENGINE_COMMUNITY_SOURCE.get(engine)
    if expected_source is None:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, f"engine {engine!r} has no Community ID policy")
    if raw["community_id_source"] != expected_source:
        raise IdentityNormalizationError(
            E_CID_UNRESOLVED,
            f"{engine} must use {expected_source}, not {raw['community_id_source']!r}",
        )
    direction = raw["direction"]
    if direction not in DIRECTIONS:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation direction is invalid")
    instance_id = raw["instance_id"]
    if instance_id != producer_instance_id:
        raise IdentityNormalizationError(
            E_CID_UNRESOLVED, "correlation instance_id differs from producer.instance_id"
        )
    local_flow_id = raw["local_flow_id"]
    if local_flow_id is not None and (
        not isinstance(local_flow_id, str) or not local_flow_id or len(local_flow_id) > 256
    ):
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation local_flow_id is invalid")
    cid_split = raw["cid_split"]
    if cid_split not in {"none", "cross_domain", "unknown"}:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation cid_split is invalid")

    tuple_value = normalize_tuple(raw["tuple"])
    raw_cid = raw["community_id"]
    issues: list[str] = []
    community_id = raw_cid if canonical_community_id(raw_cid) else None
    if community_id is None:
        cid_split = "unknown"
    if raw_cid is not None and community_id is None:
        issues.append(f"{E_CID_UNRESOLVED}: community_id is not canonical Community ID v1")
    if community_id is not None and tuple_value is None:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "a Community ID requires a complete tuple")
    if raw["level"] not in {"L1", "L2", "L3"}:
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "correlation level is invalid")
    if raw["level"] == "L1" and community_id is None:
        issues.append(f"{E_CID_UNRESOLVED}: L1 was requested without a canonical Community ID")
    if raw["level"] == "L1" and tuple_value is None:
        issues.append(f"{E_CID_UNRESOLVED}: L1 was requested without a complete tuple")
    if raw["level"] == "L1" and direction == "unknown":
        issues.append(f"{E_CID_UNRESOLVED}: L1 requires an explicit flow direction")

    if (
        community_id is not None
        and tuple_value is not None
        and direction != "unknown"
    ):
        level = "L1"
        level_reason = "community_id_match"
        time_delta_ms = None
    else:
        level = "L3"
        level_reason = "asset_bucket_only"
        time_delta_ms = None
    result = {
        "level": level,
        "algorithm": "community-id-v1",
        "seed": seed,
        "community_id_source": expected_source,
        "community_id": community_id,
        "direction": direction,
        "tuple": tuple_value,
        "instance_id": instance_id,
        "local_flow_id": local_flow_id,
        "cid_split": cid_split,
        "level_reason": level_reason,
        "time_delta_ms": time_delta_ms,
    }
    return result, tuple(issues)


def normalize_evidence_key(
    raw: Any,
    *,
    correlation: Mapping[str, Any],
    run_marker: str,
    original_community_id: Any,
) -> tuple[dict[str, Any], datetime, datetime]:
    if not isinstance(raw, Mapping):
        raise IdentityNormalizationError(E_ENVELOPE_INCOMPLETE, "evidence_key must be an object")
    required = {"run_marker", "community_id", "cid_seed", "direction", "flow_time", "local_flow_id"}
    if set(raw) != required:
        raise IdentityNormalizationError(
            E_ENVELOPE_INCOMPLETE, "evidence_key must contain exactly the frozen properties"
        )
    if raw["run_marker"] != run_marker:
        raise IdentityNormalizationError(E_EVIDENCE_PROJECTION, "evidence_key run_marker differs from the run")
    if raw["cid_seed"] != correlation["seed"]:
        raise IdentityNormalizationError(E_EVIDENCE_PROJECTION, "evidence_key cid_seed differs from correlation")
    if raw["direction"] != correlation["direction"]:
        raise IdentityNormalizationError(E_EVIDENCE_PROJECTION, "evidence_key direction differs from correlation")
    if raw["local_flow_id"] != correlation["local_flow_id"]:
        raise IdentityNormalizationError(E_EVIDENCE_PROJECTION, "evidence_key local_flow_id differs from correlation")
    if raw["community_id"] != correlation["community_id"]:
        if raw["community_id"] != original_community_id:
            raise IdentityNormalizationError(
                E_CID_CONFLICT, "evidence_key community_id differs from correlation"
            )
        if original_community_id is not None and canonical_community_id(original_community_id):
            raise IdentityNormalizationError(
                E_CID_CONFLICT, "evidence_key community_id differs from a valid correlation CID"
            )
    flow_time = raw["flow_time"]
    if not isinstance(flow_time, Mapping) or set(flow_time) != {"start", "end"}:
        raise IdentityNormalizationError(
            E_ENVELOPE_INCOMPLETE, "evidence_key.flow_time must contain start and end"
        )
    try:
        start = parse_utc(flow_time["start"])
        end = parse_utc(flow_time["end"])
    except (TypeError, ValueError) as exc:
        raise IdentityNormalizationError(E_ENVELOPE_INCOMPLETE, str(exc)) from exc
    if start > end:
        raise IdentityNormalizationError(E_ENVELOPE_INCOMPLETE, "evidence_key flow_time start exceeds end")
    result = {
        "run_marker": run_marker,
        "community_id": correlation["community_id"],
        "cid_seed": correlation["seed"],
        "direction": correlation["direction"],
        "flow_time": {"start": flow_time["start"], "end": flow_time["end"]},
        "local_flow_id": correlation["local_flow_id"],
    }
    if result["community_id"] is None and result["local_flow_id"] is None:
        raise IdentityNormalizationError(
            E_CID_UNRESOLVED, "evidence_key needs a Community ID or local_flow_id"
        )
    return result, start, end


def tuple_key(tuple_value: Mapping[str, Any] | None, direction: str) -> tuple[Any, ...] | None:
    if tuple_value is None:
        return None
    return (
        tuple_value["src_ip"],
        tuple_value["src_port"],
        tuple_value["dst_ip"],
        tuple_value["dst_port"],
        tuple_value["protocol"],
        direction,
    )


def temporal_gap_ms(
    left_start: datetime, left_end: datetime, right_start: datetime, right_end: datetime
) -> float:
    if left_end < right_start:
        gap = right_start - left_end
    elif right_end < left_start:
        gap = left_start - right_end
    else:
        gap = left_end - left_end
    return max(0.0, gap.total_seconds() * 1000.0)


def finite_delta(value: float) -> float:
    if not math.isfinite(value):
        raise IdentityNormalizationError(E_CID_UNRESOLVED, "time delta is not finite")
    return round(value, 3)


def cid_conflict_message(left_level: str, right_level: str) -> str:
    return (
        f"{E_CID_CONFLICT}: overlapping {left_level}/{right_level} facts carry different "
        "canonical Community IDs; both are downgraded"
    )
