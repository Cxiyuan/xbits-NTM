"""Canonical SecurityEvent envelope construction and checks."""

from __future__ import annotations

import json
import math
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from xbits_ntm.contracts import ContractBundle

from .errors import (
    E_AUTHORITY_CONFLICT,
    E_CONTRACT_INVALID,
    E_ENVELOPE_INCOMPLETE,
    EnvelopeError,
    FieldNormalizationError,
)
from .registry import FIELD_SOURCES, PLATFORM_ADDRESS_KEYS, FrozenRegistry, missing_fields

UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
SHA256_RE = re.compile(r"^(?!0{64}$)[a-f0-9]{64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
EVENT_NAMESPACE = uuid.UUID("84b2f1eb-ec10-5a03-bef7-9c37e680f9b5")
FLOW_EVENT_KINDS = frozenset(
    {"signature_hit", "session", "protocol_observation", "flow_classification", "derived_finding"}
)


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def normalize_utc(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{label} must be a non-empty timestamp")
    text = value.strip()
    parse_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(parse_text)
    except ValueError as exc:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{label} is not ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{label} must carry an explicit timezone")
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str) -> datetime:
    if UTC_RE.fullmatch(value) is None:
        raise ValueError(f"timestamp is not UTC microseconds: {value!r}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def add_microseconds(value: str, seconds: float) -> str:
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not math.isfinite(seconds) or seconds < 0:
        raise ValueError("duration must be a finite non-negative number")
    return (parse_utc(value) + timedelta(microseconds=round(float(seconds) * 1_000_000))).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


def stable_event_id(
    draft: Mapping[str, Any], *, run_marker: str, raw_ref: Mapping[str, Any], event_kind: str
) -> str:
    producer = draft.get("producer")
    if not isinstance(producer, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "draft producer is missing")
    engine = producer.get("engine")
    instance_id = producer.get("instance_id")
    draft_id = draft.get("draft_id")
    identity = {
        "run_marker": run_marker,
        "engine": engine,
        "instance_id": instance_id,
        "event_kind": event_kind,
        "draft_id": draft_id,
        "raw": {
            "source_path": raw_ref.get("source_path"),
            "record_line": raw_ref.get("record_line"),
            "byte_offset": raw_ref.get("byte_offset"),
            "raw_sha256": raw_ref.get("raw_sha256"),
            "rotation_id": raw_ref.get("rotation_id"),
            "rotation_state": raw_ref.get("rotation_state"),
        },
    }
    return str(uuid.uuid5(EVENT_NAMESPACE, canonical_json_bytes(identity).decode("utf-8")))


def normalize_producer(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "producer must be an object")
    forbidden = sorted(PLATFORM_ADDRESS_KEYS & set(raw))
    if forbidden:
        raise EnvelopeError(
            E_AUTHORITY_CONFLICT,
            "platform address keys must not enter nDPI hint/provenance: " + ", ".join(forbidden),
        )
    required = ("engine", "engine_version", "instance_id", "binary_sha256", "config_sha256")
    result: dict[str, Any] = {}
    for key in required:
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"producer.{key} is required")
        result[key] = value
    if result["engine"] not in {"suricata", "zeek", "ndpi", "platform", "recorder"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "producer.engine is not registered")
    for key in ("binary_sha256", "config_sha256"):
        if SHA256_RE.fullmatch(result[key]) is None:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"producer.{key} is not a nonzero SHA-256")
    if len(result["engine_version"]) > 128 or len(result["instance_id"]) > 256:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "producer version or instance id is too long")
    return result


def normalize_observed_at(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at must be an object")
    required = {"start", "end", "utc", "monotonic_ns", "clock_offset_ms"}
    if not required <= set(raw) or set(raw) - (required | {"precision"}):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at has missing or unknown properties")
    result = {
        "start": normalize_utc(raw["start"], "observed_at.start"),
        "end": normalize_utc(raw["end"], "observed_at.end"),
        "utc": normalize_utc(raw["utc"], "observed_at.utc"),
    }
    monotonic_ns = raw["monotonic_ns"]
    if not isinstance(monotonic_ns, int) or isinstance(monotonic_ns, bool) or monotonic_ns < 0:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at.monotonic_ns is invalid")
    clock_offset_ms = raw["clock_offset_ms"]
    if (
        not isinstance(clock_offset_ms, (int, float))
        or isinstance(clock_offset_ms, bool)
        or not math.isfinite(float(clock_offset_ms))
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at.clock_offset_ms is invalid")
    result["monotonic_ns"] = monotonic_ns
    result["clock_offset_ms"] = clock_offset_ms
    if raw.get("precision") == "microsecond":
        result["precision"] = "microsecond"
    elif "precision" in raw:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at.precision must be microsecond")
    if not parse_utc(result["start"]) <= parse_utc(result["end"]) <= parse_utc(result["utc"]):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "observed_at.start <= end <= utc is required")
    return result


def normalize_raw_ref(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref must be an object")
    required = {
        "source_path",
        "record_line",
        "byte_offset",
        "raw_sha256",
        "rotation_id",
        "rotation_state",
    }
    if set(raw) != required:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref must contain exactly the frozen properties")
    source_path = raw["source_path"]
    raw_sha256 = raw["raw_sha256"]
    if not isinstance(source_path, str) or not source_path:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref.source_path is empty")
    if not isinstance(raw_sha256, str) or SHA256_RE.fullmatch(raw_sha256) is None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref.raw_sha256 is invalid")
    record_line = raw["record_line"]
    byte_offset = raw["byte_offset"]
    for name, value in (("record_line", record_line), ("byte_offset", byte_offset)):
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool) or value < 0
        ):
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"raw_ref.{name} is invalid")
    if record_line is None and byte_offset is None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref needs record_line or byte_offset")
    rotation_state = raw["rotation_state"]
    rotation_id = raw["rotation_id"]
    if rotation_state not in {"not_rotated", "rotated", "unknown"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "raw_ref.rotation_state is invalid")
    if rotation_state == "rotated" and (not isinstance(rotation_id, str) or not rotation_id):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "rotated raw_ref requires rotation_id")
    if rotation_state == "not_rotated" and rotation_id is not None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "not_rotated raw_ref cannot carry rotation_id")
    return {key: raw[key] for key in required}


def _registry_version(registry: Mapping[str, Any], prefix: str) -> str:
    version = registry.get("registry_version")
    if not isinstance(version, str) or not version:
        raise EnvelopeError(E_CONTRACT_INVALID, f"{prefix} registry has no version")
    return version if version.startswith(prefix + "/") else f"{prefix}/{version}"


def normalize_provenance(
    raw: Any,
    bundle: ContractBundle,
    *,
    event_kind: str,
    engine: str | None = None,
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "provenance must be an object")
    forbidden = sorted(PLATFORM_ADDRESS_KEYS & set(raw))
    if forbidden:
        raise EnvelopeError(
            E_AUTHORITY_CONFLICT,
            "platform address keys must not enter nDPI hint/provenance: " + ", ".join(forbidden),
        )
    required = (
        "reason_registry_version",
        "field_registry_version",
        "rule_set_id",
        "enabled_list_sha256",
        "load_set_sha256",
        "effective_at",
        "ca_bundle_date",
        "risk_bitmap_version",
        "model_version",
        "reason_registry_sha256",
        "field_registry_sha256",
    )
    missing = [name for name in required if name not in raw]
    if missing:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "provenance is missing: " + ", ".join(missing))
    result = {name: raw[name] for name in required}
    expected_reason_version = _registry_version(bundle.registries["reason"], "xbits.reason-codes")
    expected_field_version = _registry_version(bundle.registries["field"], "xbits.field-registry")
    if result["reason_registry_version"] != expected_reason_version:
        raise EnvelopeError(E_CONTRACT_INVALID, "reason registry version differs from the frozen bundle")
    if result["field_registry_version"] != expected_field_version:
        raise EnvelopeError(E_CONTRACT_INVALID, "field registry version differs from the frozen bundle")
    hashes = {record.logical_name: record.sha256 for record in bundle.records}
    expected_hashes = {
        "reason_registry_sha256": hashes.get("reason-codes-v1.json"),
        "field_registry_sha256": hashes.get("field-registry-v1.json"),
    }
    for key, expected in expected_hashes.items():
        if expected is None or result[key] != expected:
            raise EnvelopeError(E_CONTRACT_INVALID, f"provenance.{key} differs from the frozen bundle")
    for key in ("enabled_list_sha256", "load_set_sha256"):
        value = result[key]
        if value is not None and (
            not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
        ):
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"provenance.{key} is invalid")
    if result["rule_set_id"] is not None and (
        not isinstance(result["rule_set_id"], str) or not result["rule_set_id"]
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "provenance.rule_set_id is invalid")
    if result["effective_at"] is not None:
        result["effective_at"] = normalize_utc(result["effective_at"], "provenance.effective_at")
    if result["ca_bundle_date"] is not None and (
        not isinstance(result["ca_bundle_date"], str)
        or DATE_RE.fullmatch(result["ca_bundle_date"]) is None
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "provenance.ca_bundle_date is invalid")
    require_risk_baseline = (
        (engine == "ndpi" and event_kind in FLOW_EVENT_KINDS)
        or (engine is None and event_kind == "flow_classification")
    )
    for key in ("risk_bitmap_version", "model_version"):
        value = result[key]
        if value is None:
            if require_risk_baseline:
                raise EnvelopeError(
                    E_ENVELOPE_INCOMPLETE,
                    f"provenance.{key} is required for nDPI flow events",
                )
            continue
        if not isinstance(value, str) or not value:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"provenance.{key} is invalid")
    if event_kind == "signature_hit":
        if not result["rule_set_id"] or not result["enabled_list_sha256"] or not result["load_set_sha256"]:
            raise EnvelopeError(
                E_ENVELOPE_INCOMPLETE,
                "signature_hit requires rule_set_id, enabled_list_sha256 and load_set_sha256",
            )
    return result


def normalize_health(
    raw: Any,
    registry: FrozenRegistry,
    *,
    event_kind: str,
    evidence_status: str | None = None,
    require_evidence_reason: bool = True,
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health must be an object")
    required = {
        "loss_domain",
        "loss_window_pct",
        "engine_state",
        "clock_state",
        "evidence_status",
        "reason_codes",
    }
    if set(raw) != required:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health must contain exactly the frozen properties")
    loss_domain = raw["loss_domain"]
    if loss_domain not in {"app", "kernel", "both", "none", "unknown"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health.loss_domain is invalid")
    if event_kind in FLOW_EVENT_KINDS and loss_domain in {"kernel", "both"}:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            "flow-level events cannot attribute kernel or both-domain loss",
        )
    loss_window_pct = raw["loss_window_pct"]
    if loss_domain == "unknown":
        if loss_window_pct is not None:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "unknown loss must carry a null percentage")
    elif loss_domain == "none":
        if loss_window_pct not in (0, 0.0):
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "none loss requires a real zero percentage")
    elif (
        not isinstance(loss_window_pct, (int, float))
        or isinstance(loss_window_pct, bool)
        or not math.isfinite(float(loss_window_pct))
        or not 0 <= float(loss_window_pct) <= 100
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{loss_domain} loss requires a percentage")
    engine_state = raw["engine_state"]
    clock_state = raw["clock_state"]
    if engine_state not in {"RUNNING", "DEGRADED", "UNAVAILABLE"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health.engine_state is invalid")
    if clock_state not in {"ok", "skew", "unknown"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health.clock_state is invalid")
    status = evidence_status if evidence_status is not None else raw["evidence_status"]
    if status not in {"resolved", "pending", "unresolved", "not_applicable"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health.evidence_status is invalid")
    reason_codes = raw["reason_codes"]
    if not isinstance(reason_codes, list):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "health.reason_codes must be an array")
    normalized_reasons = registry.validate_health_reasons(reason_codes)
    if require_evidence_reason and status in {"pending", "unresolved"} and not normalized_reasons:
        raise EnvelopeError(
            E_ENVELOPE_INCOMPLETE,
            f"evidence_status {status} requires an explicit security reason code",
        )
    return {
        "loss_domain": loss_domain,
        "loss_window_pct": loss_window_pct,
        "engine_state": engine_state,
        "clock_state": clock_state,
        "evidence_status": status,
        "reason_codes": list(normalized_reasons),
    }


def normalize_finding(
    raw: Any,
    registry: FrozenRegistry,
    *,
    fields: Mapping[str, Mapping[str, Any]],
    event_kind: str,
    level: str,
    engine: str,
    enforce_level: bool = True,
) -> dict[str, Any] | None:
    if raw is None:
        if event_kind in {"signature_hit", "derived_finding", "evaluation_meta"}:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{event_kind} requires a finding")
        return None
    if not isinstance(raw, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding must be an object")
    required = {
        "rule_id",
        "sid",
        "rev",
        "conclusion",
        "reason_code",
        "missing_fields",
        "confidence",
        "granularity",
        "track",
        "granule_id",
        "suppressed_by",
    }
    if set(raw) != required:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding must contain exactly the frozen properties")
    conclusion = raw["conclusion"]
    if conclusion not in {"TRUE", "FALSE", "UNDETERMINED", "NOT_APPLICABLE"}:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding.conclusion is invalid")
    if enforce_level and level == "L3" and conclusion == "TRUE":
        raise FieldNormalizationError(E_AUTHORITY_CONFLICT, "L3 facts cannot produce a TRUE conclusion")
    if engine == "ndpi" and conclusion == "TRUE":
        raise FieldNormalizationError(E_AUTHORITY_CONFLICT, "nDPI cannot independently produce TRUE")
    reason_code = raw["reason_code"]
    if reason_code is None:
        if conclusion in {"UNDETERMINED", "NOT_APPLICABLE"}:
            raise FieldNormalizationError(
                E_AUTHORITY_CONFLICT, f"{conclusion} requires a finding reason code"
            )
    elif not isinstance(reason_code, str):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding.reason_code must be a string or null")
    else:
        registry.validate_conclusion(reason_code, conclusion)
    actual_missing = list(missing_fields(fields))
    supplied_missing = raw["missing_fields"]
    if supplied_missing != actual_missing:
        raise FieldNormalizationError(
            E_AUTHORITY_CONFLICT,
            f"finding.missing_fields must equal all non-present fields: {actual_missing}",
        )
    confidence = raw["confidence"]
    if conclusion in {"TRUE", "FALSE"}:
        if confidence not in {"A", "B", "C"}:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "TRUE/FALSE finding requires confidence A/B/C")
    elif confidence is not None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"{conclusion} confidence must be null")
    granularity = raw["granularity"]
    track = raw["track"]
    granule_id = raw["granule_id"]
    if granularity == "flow":
        if track != "flow" or granule_id is not None:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "flow finding requires flow track and null granule_id")
    elif granularity == "window":
        if track != "window" or not isinstance(granule_id, str) or not granule_id:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "window finding requires window track and granule_id")
    elif granularity == "two_track":
        if track != "both" or not isinstance(granule_id, str) or not granule_id:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "two_track finding requires both track and granule_id")
    else:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding.granularity is invalid")
    rule_id = raw["rule_id"]
    if not isinstance(rule_id, str) or not rule_id:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding.rule_id is empty")
    for key in ("sid", "rev"):
        value = raw[key]
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool) or value < 0
        ):
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"finding.{key} is invalid")
    if event_kind == "signature_hit":
        if not isinstance(raw["sid"], int) or raw["sid"] <= 0:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "signature_hit requires a positive SID")
        if not isinstance(raw["rev"], int) or raw["rev"] <= 0:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "signature_hit requires a positive revision")
    suppressed_by = raw["suppressed_by"]
    if suppressed_by is not None and (
        not isinstance(suppressed_by, str) or not suppressed_by
    ):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "finding.suppressed_by is invalid")
    if conclusion == "TRUE" and suppressed_by is not None:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "TRUE finding cannot be suppressed")
    return {
        "rule_id": rule_id,
        "sid": raw["sid"],
        "rev": raw["rev"],
        "conclusion": conclusion,
        "reason_code": reason_code,
        "missing_fields": actual_missing,
        "confidence": confidence,
        "granularity": granularity,
        "track": track,
        "granule_id": granule_id,
        "suppressed_by": suppressed_by,
    }


def build_signature_finding(draft: Mapping[str, Any], *, confidence: str = "A") -> dict[str, Any]:
    """Project a Suricata hit's loaded rule identity into a finding.

    This maps an observed engine hit; it does not evaluate a derived rule.
    Evidence resolution is still mandatory before the result can be a final
    ``signature_hit`` event.
    """

    provenance = draft.get("provenance")
    signature = provenance.get("signature") if isinstance(provenance, Mapping) else None
    if not isinstance(signature, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "Suricata fact lacks provenance.signature")
    sid = signature.get("sid")
    rev = signature.get("rev")
    if not isinstance(sid, int) or isinstance(sid, bool) or sid <= 0:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "Suricata signature SID is invalid")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev <= 0:
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "Suricata signature revision is invalid")
    if signature.get("noalert") is True and signature.get("action") == "alert":
        raise EnvelopeError(
            E_ENVELOPE_INCOMPLETE, "a loaded noalert rule cannot produce an alert signature_hit"
        )
    fields = draft.get("fields")
    if not isinstance(fields, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "Suricata fact fields must be an object")
    actual_missing = list(missing_fields(fields))
    return {
        "rule_id": f"suricata:{sid}:{rev}",
        "sid": sid,
        "rev": rev,
        "conclusion": "TRUE",
        "reason_code": None,
        "missing_fields": actual_missing,
        "confidence": confidence,
        "granularity": "flow",
        "track": "flow",
        "granule_id": None,
        "suppressed_by": None,
    }


def validate_field_sources(fields: Mapping[str, Any]) -> None:
    if not isinstance(fields, Mapping):
        raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "fields must be an object")
    for name, state in fields.items():
        if not isinstance(name, str) or not name:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, "field name must be a non-empty string")
        if not isinstance(state, Mapping) or state.get("source") not in FIELD_SOURCES:
            raise EnvelopeError(E_ENVELOPE_INCOMPLETE, f"field {name!r} has no valid source")


def schema_error_message(error: Any) -> str:
    location = "/".join(str(part) for part in error.path) or "<root>"
    return f"event violates SecurityEvent v1 at {location}: {error.message}"
