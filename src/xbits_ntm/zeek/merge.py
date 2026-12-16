"""Merge conn/protocol/x509/SMB/auth/capture-loss logs into session facts."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any, Mapping

from .authority import FieldRegistry, build_field_state
from .capture_loss import CaptureLossObservation, evaluate_capture_loss
from .errors import ZeekContractError
from .inventory import ZeekInventory, resolve_community_id_policy
from .mapping import MappedRecord, map_record, normalize_log_path
from .model import (
    CommunityIdPolicy,
    FieldState,
    ParseHealth,
    SessionFact,
    ZeekLogSet,
    format_utc_microseconds,
)

_PROTOCOL_LOGS = (
    "ssl",
    "x509",
    "http",
    "dns",
    "smb_mapping",
    "smb_files",
    "smtp",
    "ftp",
    "kerberos",
)

_COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/=_-]{3,124}$")


@dataclass(frozen=True)
class MergeResult:
    sessions: tuple[SessionFact, ...]
    unmerged: tuple[MappedRecord, ...]
    mapping_failures: tuple[MappedRecord, ...]
    parse_health: ParseHealth
    capture_loss: CaptureLossObservation
    community_id_policy: CommunityIdPolicy
    conflicts: tuple[str, ...]
    health_reason_codes: tuple[str, ...]
    inventory_digest: str
    run_marker: str
    epoch: int
    weird_observations: tuple[MappedRecord, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "sessions": [session.to_json() for session in self.sessions],
            "unmerged": [record.to_json() for record in self.unmerged],
            "weird_observations": [record.to_json() for record in self.weird_observations],
            "mapping_failures": [record.to_json() for record in self.mapping_failures],
            "parse_health": dict(self.parse_health.group),
            "parse_health_reason_codes": list(self.parse_health.health_reason_codes),
            "capture_loss": self.capture_loss.to_json(),
            "community_id_policy": self.community_id_policy.to_json(),
            "conflicts": list(self.conflicts),
            "health_reason_codes": list(self.health_reason_codes),
            "inventory_digest": self.inventory_digest,
            "run_marker": self.run_marker,
            "epoch": self.epoch,
        }


def _field_value(fields: Mapping[str, FieldState], name: str) -> Any:
    state = fields.get(name)
    return None if state is None or state.state != "present" else state.value


def _tuple(fields: Mapping[str, FieldState]) -> dict[str, Any]:
    protocol = _field_value(fields, "conn.proto")
    protocol_name = str(protocol).lower() if protocol is not None else "other"
    if protocol_name not in {"tcp", "udp", "icmp", "sctp"}:
        protocol_name = "other"
    return {
        "src_ip": _field_value(fields, "conn.id_orig_h"),
        "src_port": _field_value(fields, "conn.id_orig_p"),
        "dst_ip": _field_value(fields, "conn.id_resp_h"),
        "dst_port": _field_value(fields, "conn.id_resp_p"),
        "protocol": protocol_name,
    }


def _validate_conn_projection(fields: Mapping[str, FieldState]) -> str | None:
    src_ip = _field_value(fields, "conn.id_orig_h")
    dst_ip = _field_value(fields, "conn.id_resp_h")
    if not isinstance(src_ip, str) or not src_ip or not isinstance(dst_ip, str) or not dst_ip:
        return "conn record has no complete five-tuple (missing id.orig_h/id.resp_h)"
    protocol = _field_value(fields, "conn.proto")
    protocol_name = str(protocol).lower() if protocol is not None else "other"
    src_port = _field_value(fields, "conn.id_orig_p")
    dst_port = _field_value(fields, "conn.id_resp_p")
    for name, value in (("conn.id_orig_p", src_port), ("conn.id_resp_p", dst_port)):
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535
        ):
            return f"{name} is not a valid port"
    if protocol_name in {"tcp", "udp", "sctp"} and (src_port is None or dst_port is None):
        return "conn record has no complete five-tuple (missing port)"
    community_id = _field_value(fields, "conn.community_id")
    if community_id is not None and (
        not isinstance(community_id, str) or _COMMUNITY_ID_RE.fullmatch(community_id) is None
    ):
        return "community_id is not a canonical Community ID v1 string"
    return None


def _merge_field(target: dict[str, FieldState], name: str, state: FieldState, conflicts: list[str]) -> None:
    existing = target.get(name)
    if existing is None:
        target[name] = state
        return
    if existing.state == "present" and state.state == "present" and existing.value != state.value:
        conflicts.append(f"{name}: {existing.value!r} != {state.value!r}")
        return
    if existing.state != "present" and state.state == "present":
        target[name] = state


def merge_log_set(
    log_set: ZeekLogSet,
    registry: FieldRegistry,
    inventory: ZeekInventory,
    run_manifest: Mapping[str, Any],
    *,
    sampled_at: str | None = None,
    sample_interval_ms: int | None = None,
    epoch: int = 0,
) -> MergeResult:
    """Build one deterministic session per conn.log uid."""

    run_marker = run_manifest.get("run_marker")
    if not isinstance(run_marker, str) or not run_marker:
        raise ZeekContractError("run manifest must declare run_marker")
    policy = resolve_community_id_policy(inventory, run_manifest)
    capture_loss = evaluate_capture_loss(log_set)
    conflicts: list[str] = []

    conn_logs = log_set.logs.get("conn", ())
    conn_complete = bool(conn_logs) and all(log.complete for log in conn_logs)

    sessions: dict[str, dict[str, Any]] = {}
    unmerged: list[MappedRecord] = []
    mapping_failures: list[MappedRecord] = []
    for log in conn_logs:
        for record in log.records:
            mapped = map_record("conn", record, registry)
            if mapped.uid is None:
                mapped = replace(mapped, mapping_error="conn row has no uid")
                unmerged.append(mapped)
                mapping_failures.append(mapped)
                conflicts.append(f"conn row {record.line_number} has no uid")
                continue
            validation_error = _validate_conn_projection(mapped.fields)
            if validation_error is not None:
                mapped = replace(mapped, mapping_error=validation_error)
                unmerged.append(mapped)
                mapping_failures.append(mapped)
                conflicts.append(f"conn uid {mapped.uid}: {validation_error}")
                continue
            if mapped.uid in sessions:
                previous_sha = sessions[mapped.uid]["record"].raw_sha256
                if previous_sha != record.raw_sha256:
                    conflicts.append(f"duplicate conn uid {mapped.uid} with different content")
                continue
            sessions[mapped.uid] = {
                "log": log,
                "record": record,
                "mapped": mapped,
                "fields": dict(mapped.fields),
                "protocols": [],
                "health": list(mapped.health_reason_codes),
            }

    weird_observations: list[MappedRecord] = []
    for requested_log, logs in log_set.logs.items():
        if requested_log == "weird":
            for log in logs:
                for record in log.records:
                    mapped = map_record("weird", record, registry)
                    weird_observations.append(mapped)
            continue
        if requested_log in {"conn", "capture_loss"}:
            continue
        for log in logs:
            protocol_log = normalize_log_path(log.log_path or requested_log)
            if protocol_log not in _PROTOCOL_LOGS:
                continue
            for record in log.records:
                mapped = map_record(protocol_log, record, registry)
                session = sessions.get(mapped.uid) if mapped.uid else None
                if session is None:
                    unmerged.append(mapped)
                    continue
                for name, state in mapped.fields.items():
                    _merge_field(session["fields"], name, state, conflicts)
                if protocol_log == "x509":
                    # An x509 record proves certificate visibility; keep the
                    # frozen scalar-array contract shape by omitting SAN fields
                    # that the certificate did not contain (PR #59 behavior)
                    # rather than carrying TLS1.3 blind-spot placeholders.
                    for name in list(session["fields"]):
                        if name.startswith("tls.san.") and session["fields"][name].state != "present":
                            del session["fields"][name]
                session["protocols"].append(protocol_log)
                session["health"].extend(mapped.health_reason_codes)

    latest_ts: Any = None
    for log in conn_logs:
        for record in log.records:
            ts = record.get("ts")
            if ts is not None and (latest_ts is None or float(ts) >= float(latest_ts)):
                latest_ts = ts
    effective_sampled_at = sampled_at
    if effective_sampled_at is None and latest_ts is not None:
        effective_sampled_at = format_utc_microseconds(latest_ts)
    if effective_sampled_at is None:
        effective_sampled_at = str(run_manifest.get("created_at"))

    parse_health = log_set.to_parse_health(
        sampled_at=effective_sampled_at,
        sample_interval_ms=sample_interval_ms,
        run_marker=run_marker,
        epoch=epoch,
    )

    facts: list[SessionFact] = []
    for uid in sorted(sessions):
        session = sessions[uid]
        fields = session["fields"]
        log = session["log"]
        record = session["record"]
        tuple_value = _tuple(fields)
        health = list(session["health"])
        if not conn_complete:
            health.append("R_CAPTURE_STARTED_MIDWAY")
        if not policy.loaded:
            health.append("R_ENGINE_UNAVAILABLE")
        health.extend(parse_health.health_reason_codes)
        health.extend(capture_loss.health_reason_codes)
        community_id: str | None = None
        raw_cid = _field_value(fields, "conn.community_id")
        if policy.usable:
            if isinstance(raw_cid, str) and raw_cid:
                community_id = raw_cid
            else:
                health.append("R_ENGINE_UNAVAILABLE")
        elif raw_cid is not None:
            # A CID value without the loaded policy is a contradiction.  It is
            # never promoted; the session is downgraded instead.
            health.append("R_ENGINE_UNAVAILABLE")
            fields["conn.community_id"] = build_field_state(
                registry,
                "conn.community_id",
                state="not_observed",
                source="zeek",
                reason_code="R_ENGINE_UNAVAILABLE",
                loss_window_pct=None,
            )
            conflicts.append(f"conn uid {uid} carries community_id without loaded policy")
        cid_field = fields.get("conn.community_id")
        cid_state = cid_field.state if cid_field is not None else "not_observed"
        started_at = None
        ts = record.get("ts")
        if ts is not None:
            started_at = format_utc_microseconds(ts)
        complete = conn_complete
        facts.append(
            SessionFact(
                uid=uid,
                started_at=started_at,
                tuple={key: value for key, value in tuple_value.items() if key != "protocol"}
                | {"protocol": tuple_value["protocol"]},
                fields=fields,
                protocols=tuple(sorted(set(session["protocols"]))),
                raw_ref=log.raw_ref_for(record),
                health_reason_codes=tuple(dict.fromkeys(health)),
                complete=complete,
                community_id=community_id,
                community_id_source="zeek_policy",
                community_id_state=cid_state,
                capture_loss=capture_loss,
            )
        )

    all_health = list(parse_health.health_reason_codes)
    all_health.extend(capture_loss.health_reason_codes)
    if not conn_complete:
        all_health.append("R_CAPTURE_STARTED_MIDWAY")
    if not policy.loaded:
        all_health.append("R_ENGINE_UNAVAILABLE")
    for fact in facts:
        all_health.extend(fact.health_reason_codes)
    for observation in weird_observations:
        all_health.extend(observation.health_reason_codes)
    return MergeResult(
        sessions=tuple(facts),
        unmerged=tuple(unmerged),
        mapping_failures=tuple(mapping_failures),
        parse_health=parse_health,
        capture_loss=capture_loss,
        community_id_policy=policy,
        conflicts=tuple(dict.fromkeys(conflicts)),
        health_reason_codes=tuple(dict.fromkeys(all_health)),
        inventory_digest=inventory.digest(),
        run_marker=run_marker,
        epoch=epoch,
        weird_observations=tuple(weird_observations),
    )
