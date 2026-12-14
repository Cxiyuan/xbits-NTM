"""Project the existing Zeek SessionFact into the frozen FactDraft boundary."""

from __future__ import annotations

import json
import math
import uuid
from typing import Any, Mapping

from xbits_ntm.zeek.model import SessionFact

from .envelope import add_microseconds, normalize_utc
from .errors import E_ENVELOPE_INCOMPLETE, EnvelopeError

ZEEK_DRAFT_NAMESPACE = uuid.UUID("22e17611-a5e9-5c5e-97a5-9f34d2f55d98")


def _health(session: SessionFact) -> dict[str, Any]:
    loss = session.capture_loss
    if loss is not None and loss.loss_domain == "app" and loss.app_loss_pct is not None:
        loss_domain = "app"
        loss_window_pct = loss.app_loss_pct
    elif loss is not None and loss.loss_domain == "none":
        loss_domain = "none"
        loss_window_pct = 0.0
    else:
        loss_domain = "unknown"
        loss_window_pct = None
    return {
        "loss_domain": loss_domain,
        "loss_window_pct": loss_window_pct,
        "engine_state": "RUNNING",
        "clock_state": "ok",
        "evidence_status": "not_applicable",
        "reason_codes": list(dict.fromkeys(session.health_reason_codes)),
    }


def session_fact_to_draft(
    session: SessionFact,
    *,
    run_marker: str,
    cid_seed: int,
    direction: str,
    producer: Mapping[str, Any],
    provenance: Mapping[str, Any],
    monotonic_ns: int,
    clock_offset_ms: float = 0.0,
    observed_utc: str | None = None,
) -> dict[str, Any]:
    """Build one session FactDraft without computing or replacing Zeek's CID."""

    if not isinstance(run_marker, str) or not run_marker:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "run_marker is required")
    if not isinstance(cid_seed, int) or isinstance(cid_seed, bool) or not 0 <= cid_seed <= 65535:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "cid_seed is invalid")
    if direction not in {"client_to_server", "server_to_client", "unknown"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "direction is invalid")
    if not isinstance(monotonic_ns, int) or isinstance(monotonic_ns, bool) or monotonic_ns < 0:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "monotonic_ns is invalid")
    if not session.started_at:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "Zeek session has no conn.start time")
    start = normalize_utc(session.started_at, "session.started_at")
    duration_state = session.fields.get("conn.duration")
    duration = duration_state.value if duration_state is not None and duration_state.state == "present" else 0
    if (
        not isinstance(duration, (int, float))
        or isinstance(duration, bool)
        or not math.isfinite(float(duration))
        or duration < 0
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "session conn.duration is invalid")
    end = add_microseconds(start, float(duration))
    utc = normalize_utc(observed_utc, "observed_utc") if observed_utc is not None else end
    raw = session.raw_ref.to_json()
    raw_ref = {
        "source_path": raw["source_path"],
        "record_line": raw["record_line"],
        "byte_offset": raw["byte_offset"],
        "raw_sha256": raw["raw_sha256"],
        "rotation_id": raw["rotation_id"],
        "rotation_state": raw["rotation_state"],
    }
    draft_id = str(
        uuid.uuid5(
            ZEEK_DRAFT_NAMESPACE,
            json.dumps(
                {
                    "run_marker": run_marker,
                    "instance_id": session.raw_ref.instance_id,
                    "uid": session.uid,
                    "raw_sha256": session.raw_ref.raw_sha256,
                    "event_kind": "session",
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
        )
    )
    community_id = session.community_id
    level = "L1" if community_id is not None else "L3"
    correlation = {
        "level": level,
        "algorithm": "community-id-v1",
        "seed": cid_seed,
        "community_id_source": "zeek_policy",
        "community_id": community_id,
        "direction": direction,
        "tuple": dict(session.tuple),
        "instance_id": session.raw_ref.instance_id,
        "local_flow_id": session.uid,
        "cid_split": "unknown",
        "level_reason": "community_id_match" if level == "L1" else "asset_bucket_only",
        "time_delta_ms": None,
    }
    evidence_key = {
        "run_marker": run_marker,
        "community_id": community_id,
        "cid_seed": cid_seed,
        "direction": direction,
        "flow_time": {"start": start, "end": end},
        "local_flow_id": session.uid,
    }
    return {
        "draft_id": draft_id,
        "event_kind": "session",
        "producer": dict(producer),
        "observed_at": {
            "start": start,
            "end": end,
            "utc": utc,
            "monotonic_ns": monotonic_ns,
            "clock_offset_ms": clock_offset_ms,
            "precision": "microsecond",
        },
        "correlation": correlation,
        "fields": {name: state.to_json() for name, state in sorted(session.fields.items())},
        "evidence_key": evidence_key,
        "provenance": dict(provenance),
        "health": _health(session),
        "raw_ref": raw_ref,
    }
