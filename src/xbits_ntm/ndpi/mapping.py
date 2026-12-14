"""Map nDPI exporter facts to the frozen FactDraft and SecurityEvent shapes."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any

from xbits_ntm.ndpi.community_id import compute_community_id
from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.model import ExporterRecord


EVENT_NAMESPACE = uuid.UUID("b8f5e7a0-4a6e-5a9c-9f3e-0d2c1b4a6970")
FACT_NAMESPACE = uuid.UUID("4f1a6c2e-8d3b-5f70-a1c9-7e6b5d4c3a21")
REASON_VERSION_RE = re.compile(r"^xbits\.reason-codes/v1(?:\.\d+){1,2}$")
FIELD_VERSION_RE = re.compile(r"^xbits\.field-registry/v1(?:\.\d+){1,2}$")
SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")


@dataclass(frozen=True)
class EventProvenanceBinding:
    reason_registry_version: str
    reason_registry_sha256: str
    field_registry_version: str
    field_registry_sha256: str
    risk_bitmap_version: str
    model_version: str

    def __post_init__(self) -> None:
        if REASON_VERSION_RE.fullmatch(self.reason_registry_version) is None:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "reason registry version is not a loaded v1 revision")
        if FIELD_VERSION_RE.fullmatch(self.field_registry_version) is None:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "field registry version is not a loaded v1 revision")
        if SHA256_RE.fullmatch(self.reason_registry_sha256) is None:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "reason registry SHA-256 is invalid")
        if SHA256_RE.fullmatch(self.field_registry_sha256) is None:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "field registry SHA-256 is invalid")
        if not self.risk_bitmap_version or not self.model_version:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "risk bitmap and model versions are required")


def _present(value: Any) -> dict[str, Any]:
    return {
        "value": value,
        "state": "present",
        "source": "ndpi",
        "derived": False,
        "reason_code": None,
        "loss_window_pct": None,
    }


def _risk_field_name(name: str) -> str:
    token = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")
    if not token or not token[0].isalpha():
        token = "bit_" + token
    return "risk." + token


def _provenance(record: ExporterRecord, binding: EventProvenanceBinding) -> dict[str, Any]:
    return {
        "reason_registry_version": binding.reason_registry_version,
        "field_registry_version": binding.field_registry_version,
        "rule_set_id": None,
        "enabled_list_sha256": None,
        "load_set_sha256": None,
        "effective_at": None,
        "ca_bundle_date": None,
        "risk_bitmap_version": binding.risk_bitmap_version,
        "model_version": binding.model_version,
        "reason_registry_sha256": binding.reason_registry_sha256,
        "field_registry_sha256": binding.field_registry_sha256,
    }


def _health() -> dict[str, Any]:
    return {
        "loss_domain": "unknown",
        "loss_window_pct": None,
        "engine_state": "RUNNING",
        "clock_state": "ok",
        "evidence_status": "not_applicable",
        "reason_codes": [],
    }


def _non_alerting_finding() -> dict[str, Any]:
    """A non-alert marker for a classification observation.

    The frozen event schema's TRUE guard also matches a null finding, so adapter
    conformance events carry the explicit NOT_APPLICABLE marker.  The adapter
    never evaluates a rule and never emits TRUE, FALSE, or UNDETERMINED.
    """

    return {
        "rule_id": "ndpi-flow-classification",
        "sid": None,
        "rev": None,
        "conclusion": "NOT_APPLICABLE",
        "reason_code": "R_OUT_OF_SCOPE",
        "missing_fields": [],
        "confidence": None,
        "granularity": "flow",
        "track": "flow",
        "granule_id": None,
        "suppressed_by": None,
    }


def _evidence_key(record: ExporterRecord, *, run_marker: str, community_id: str, cid_seed: int) -> dict[str, Any]:
    return {
        "run_marker": run_marker,
        "community_id": community_id,
        "cid_seed": cid_seed,
        "direction": record.direction,
        "flow_time": {"start": record.observed_start, "end": record.observed_end},
        "local_flow_id": record.local_flow_id,
    }


def _correlation(record: ExporterRecord, *, community_id: str, cid_seed: int) -> dict[str, Any]:
    return {
        "level": "L1",
        "algorithm": "community-id-v1",
        "seed": cid_seed,
        "community_id_source": "ndpi_adapter",
        "community_id": community_id,
        "direction": record.direction,
        "tuple": record.tuple.to_mapping(),
        "instance_id": record.instance_id,
        "local_flow_id": record.local_flow_id,
        "cid_split": "none",
        "level_reason": "community_id_match",
        "time_delta_ms": None,
    }


def _producer(record: ExporterRecord) -> dict[str, Any]:
    return {
        "engine": "ndpi",
        "engine_version": record.provenance.ndpi_version,
        "instance_id": record.instance_id,
        "binary_sha256": record.provenance.binary_sha256,
        "config_sha256": record.provenance.config_sha256,
    }


def _fields(record: ExporterRecord, binding: EventProvenanceBinding) -> dict[str, Any]:
    classification = record.classification
    fields: dict[str, Any] = {
        "ndpi.proto_master": _present(classification.proto_master),
        "ndpi.proto_app": _present(classification.proto_app),
        "ndpi.proto_app_by_port": _present(classification.proto_app_by_port),
        "ndpi.category": _present(classification.category),
        "ndpi.risk_bitmap_version": _present(binding.risk_bitmap_version),
        "ndpi.model_version": _present(binding.model_version),
        "ndpi.license_mode": _present(record.provenance.license_mode),
        "ndpi.license_sha256": _present(record.provenance.license_sha256),
        "ndpi.exporter_version": _present(record.provenance.exporter_version),
        "ndpi.exporter_binary_sha256": _present(record.provenance.exporter_binary_sha256),
        "ndpi.exporter_config_sha256": _present(record.provenance.exporter_config_sha256),
    }
    if classification.confidence is not None:
        fields["ndpi.confidence"] = _present(classification.confidence)

    seen_risk: set[str] = set()
    risk_names: list[str] = []
    risk_ids: list[str] = []
    for risk_bit in record.risk_bits:
        field_name = _risk_field_name(risk_bit.name)
        if field_name in seen_risk:
            raise NdpiAdapterError("E_AUTHORITY_CONFLICT", f"risk bit {risk_bit.name!r} collides on {field_name}")
        seen_risk.add(field_name)
        risk_names.append(risk_bit.name)
        if risk_bit.bit is not None:
            risk_ids.append(f"{risk_bit.name}:{risk_bit.bit}")
        fields[field_name] = _present(risk_bit.evidence)
    if risk_names:
        fields["ndpi.risk_bits"] = _present(sorted(set(risk_names)))
    if risk_ids:
        fields["ndpi.risk_bit_ids"] = _present(sorted(set(risk_ids)))
    return fields


def build_fact_draft(
    record: ExporterRecord,
    binding: EventProvenanceBinding,
    *,
    run_marker: str,
    cid_seed: int,
) -> dict[str, Any]:
    """Build a FactDraft carrying only nDPI classification and risk observations."""

    if record.cid_seed is not None and record.cid_seed != cid_seed:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "exporter cid_seed differs from the run-manifest seed")
    community_id = compute_community_id(
        src_ip=record.tuple.src_ip,
        src_port=record.tuple.src_port,
        dst_ip=record.tuple.dst_ip,
        dst_port=record.tuple.dst_port,
        protocol=record.tuple.protocol,
        protocol_number=record.tuple.protocol_number,
        direction=record.direction,
        seed=cid_seed,
    )
    draft_id = str(
        uuid.uuid5(
            FACT_NAMESPACE,
            "|".join(
                (
                    run_marker,
                    record.instance_id,
                    record.local_flow_id,
                    record.raw_sha256,
                    "flow_classification",
                )
            ),
        )
    )
    return {
        "draft_id": draft_id,
        "event_kind": "flow_classification",
        "producer": {
            **_producer(record),
            "exporter_version": record.provenance.exporter_version,
            "exporter_binary_sha256": record.provenance.exporter_binary_sha256,
            "exporter_config_sha256": record.provenance.exporter_config_sha256,
            "license_mode": record.provenance.license_mode,
            "license_sha256": record.provenance.license_sha256,
        },
        "observed_at": record.observed_at(),
        "correlation": _correlation(record, community_id=community_id, cid_seed=cid_seed),
        "fields": {
            "classification": record.classification.to_mapping(),
            "risk_bits": [risk_bit.to_mapping() for risk_bit in record.risk_bits],
        },
        "evidence_key": _evidence_key(record, run_marker=run_marker, community_id=community_id, cid_seed=cid_seed),
        "provenance": _provenance(record, binding),
        "health": {**_health(), "clock_state": record.clock_state},
        "raw_ref": record.raw_ref(),
    }


def build_event(
    record: ExporterRecord,
    binding: EventProvenanceBinding,
    *,
    run_marker: str,
    cid_seed: int,
) -> dict[str, Any]:
    """Build a schema-shaped flow_classification event with no finding or alert."""

    if record.cid_seed is not None and record.cid_seed != cid_seed:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "exporter cid_seed differs from the run-manifest seed")
    community_id = compute_community_id(
        src_ip=record.tuple.src_ip,
        src_port=record.tuple.src_port,
        dst_ip=record.tuple.dst_ip,
        dst_port=record.tuple.dst_port,
        protocol=record.tuple.protocol,
        protocol_number=record.tuple.protocol_number,
        direction=record.direction,
        seed=cid_seed,
    )
    event_id = str(
        uuid.uuid5(
            EVENT_NAMESPACE,
            "|".join(
                (
                    run_marker,
                    "ndpi",
                    record.instance_id,
                    record.raw_sha256,
                    "flow_classification",
                )
            ),
        )
    )
    event = {
        "schema": "xbits.security.event/v1",
        "event_id": event_id,
        "event_kind": "flow_classification",
        "producer": _producer(record),
        "observed_at": record.observed_at(),
        "correlation": _correlation(record, community_id=community_id, cid_seed=cid_seed),
        "fields": _fields(record, binding),
        "finding": _non_alerting_finding(),
        "evidence_key": _evidence_key(record, run_marker=run_marker, community_id=community_id, cid_seed=cid_seed),
        "evidence_ref": None,
        "provenance": _provenance(record, binding),
        "health": {**_health(), "clock_state": record.clock_state},
        "raw_ref": record.raw_ref(),
    }
    validate_non_alerting(event)
    return event


def emits_alert(event: dict[str, Any]) -> bool:
    """Return whether an event carries a TRUE finding; nDPI output must never do so."""

    finding = event.get("finding")
    return isinstance(finding, dict) and finding.get("conclusion") == "TRUE"


def validate_non_alerting(event: dict[str, Any]) -> None:
    """Enforce the nDPI non-authority boundary before an event leaves the adapter."""

    if event.get("producer", {}).get("engine") != "ndpi":
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "nDPI adapter output must have producer.engine=ndpi")
    if event.get("event_kind") != "flow_classification":
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "nDPI adapter output must be flow_classification only")
    finding = event.get("finding")
    if isinstance(finding, dict) and finding.get("conclusion") != "NOT_APPLICABLE":
        raise NdpiAdapterError(
            "E_AUTHORITY_CONFLICT",
            "nDPI adapter output may only carry the NOT_APPLICABLE non-alert marker",
        )
    tls_fields = sorted(name for name in event.get("fields", {}) if name.startswith("tls."))
    if tls_fields:
        raise NdpiAdapterError(
            "E_AUTHORITY_CONFLICT",
            "nDPI is not a TLS fingerprint/SAN authority; unexpected fields: " + ", ".join(tls_fields),
        )
