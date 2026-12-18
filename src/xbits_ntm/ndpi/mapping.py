"""Map nDPI exporter facts to the frozen FactDraft and SecurityEvent shapes."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from xbits_ntm.ndpi.community_id import compute_community_id
from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.liveness import probe_liveness
from xbits_ntm.ndpi.model import ExporterRecord, TlsObservation
from xbits_ntm.ndpi.risk import (
    LEGACY_NDPI_FIELDS,
    RISK_DEFAULT_SEVERITY,
    UNEVALUABLE_CERT_RISK_BITS,
    risk_bitmap_hex,
)


EVENT_NAMESPACE = uuid.UUID("b8f5e7a0-4a6e-5a9c-9f3e-0d2c1b4a6970")
FACT_NAMESPACE = uuid.UUID("4f1a6c2e-8d3b-5f70-a1c9-7e6b5d4c3a21")
REASON_VERSION_RE = re.compile(r"^xbits\.reason-codes/v1(?:\.\d+){1,2}$")
FIELD_VERSION_RE = re.compile(r"^xbits\.field-registry/v1(?:\.\d+){1,2}$")
SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")
FACT_FIELD_STATE_KEYS = frozenset(
    {"value", "state", "source", "derived", "reason_code", "loss_window_pct", "derivation_ref"}
)
FACT_FIELD_STATE_REQUIRED = frozenset(
    {"value", "state", "source", "derived", "reason_code", "loss_window_pct"}
)
FACT_FIELD_STATES = frozenset({"present", "absent", "not_observed", "not_applicable"})
FACT_FIELD_SOURCES = frozenset(
    {"suricata", "zeek", "ndpi", "gateway", "platform", "recorder", "unknown"}
)
FACT_FIELD_PATTERNS = (
    re.compile(r"^(?:ndpi|app)\.[a-z][a-z0-9_]*$"),
    re.compile(r"^ndpi\.(?:risk|tls|quic|flow|engine|exporter|license|config)\.[a-z][a-z0-9_.]*$"),
    re.compile(r"^(?:risk|ndpi_risk)\.[a-z][a-z0-9_]*$"),
    re.compile(r"^tls\.(?:ja3|ja3s|ja4|client_alpns|negotiated_alpn)$"),
)
EMPTY_ARRAY_PRESENT_FIELDS = frozenset({"ndpi.risk.bits", "ndpi.risk.bit_ids"})
EMPTY_OBJECT_PRESENT_FIELDS = frozenset({"ndpi.risk.details"})
FACT_NON_FALLBACK_REASONS = frozenset({"R_DERIVED_UNAVAILABLE", "R_OUT_OF_SCOPE"})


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


def _present(
    value: Any,
    *,
    derived: bool = False,
    derivation_ref: str | None = None,
    reason_code: str | None = None,
) -> dict[str, Any]:
    state = {
        "value": value,
        "state": "present",
        "source": "ndpi",
        "derived": derived,
        "reason_code": reason_code,
        "loss_window_pct": None,
    }
    if derivation_ref is not None:
        state["derivation_ref"] = derivation_ref
    return state


def _unavailable(reason: str, state: str = "not_observed") -> dict[str, Any]:
    return {
        "value": None,
        "state": state,
        "source": "ndpi",
        "derived": False,
        "reason_code": reason,
        "loss_window_pct": None,
    }


def _risk_details(bit: Any) -> dict[str, Any]:
    details: dict[str, Any] = {}
    severity = bit.severity or RISK_DEFAULT_SEVERITY.get(bit.bit)
    if severity is not None:
        details["severity"] = severity
    if bit.score_total is not None:
        details["score_total"] = bit.score_total
    if bit.score_client is not None:
        details["score_client"] = bit.score_client
    if bit.score_server is not None:
        details["score_server"] = bit.score_server
    if bit.evidence is not None:
        details["evidence"] = bit.evidence
    return details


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


def _liveness_unavailable() -> bool:
    raise RuntimeError("no liveness checker supplied")


def _health(
    record: ExporterRecord,
    liveness_checker: Callable[[], bool] | None = None,
    *,
    extra_reason_codes: tuple[str, ...] = (),
) -> dict[str, Any]:
    checker = liveness_checker if liveness_checker is not None else _liveness_unavailable
    liveness = probe_liveness(checker, checked_at=record.observed_utc)
    return {
        "loss_domain": "unknown",
        "loss_window_pct": None,
        "engine_state": liveness.state.value,
        "clock_state": record.clock_state,
        "evidence_status": "not_applicable",
        "reason_codes": list(dict.fromkeys(extra_reason_codes)),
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
        "reason_code": "R_NO_SIGNATURE",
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
        "cid_split": "unknown",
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


def _fields(record: ExporterRecord, binding: EventProvenanceBinding) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Map one exporter record to canonical Z8 fields (no legacy aliases)."""

    classification = record.classification
    fields: dict[str, Any] = {}

    if not record.analyzer_available:
        unavailable_fields = (
            "ndpi.application",
            "ndpi.application_id",
            "ndpi.master_protocol",
            "ndpi.protocol_by_port",
            "ndpi.category",
            "ndpi.confidence",
            "ndpi.confidence_code",
            "ndpi.encrypted",
            "ndpi.breed",
            "ndpi.risk.bitmap",
            "ndpi.risk.bitmap_version",
            "ndpi.risk.model_version",
            "ndpi.risk.bits",
            "ndpi.risk.bit_ids",
            "ndpi.risk.details",
            "ndpi.risk.unevaluable_bits",
            "ndpi.engine.version",
            "ndpi.engine.binary_sha256",
            "ndpi.config.sha256",
            "ndpi.exporter.version",
            "ndpi.exporter.binary_sha256",
            "ndpi.exporter.config_sha256",
            "ndpi.license.mode",
            "ndpi.license.sha256",
            "ndpi.tls.version",
            "ndpi.tls.sni",
            "ndpi.tls.supported_versions",
            "ndpi.tls.cipher",
            "ndpi.tls.unsafe_cipher",
            "ndpi.tls.advertised_alpns",
            "ndpi.tls.negotiated_alpn",
            "ndpi.tls.cert.subject",
            "ndpi.tls.cert.issuer",
            "ndpi.tls.cert.not_before",
            "ndpi.tls.cert.not_after",
            "ndpi.tls.cert.sha1_fingerprint",
            "ndpi.tls.ja3",
            "ndpi.tls.ja3s",
            "ndpi.tls.ja4",
            "ndpi.tls.ja4s",
            "ndpi.tls.ja4_raw",
            "ndpi.tls.ech",
            "ndpi.tls.blocks",
            "ndpi.quic.version",
            "ndpi.quic.idle_timeout_sec",
            "ndpi.quic.version_negotiation",
            "ndpi.quic.retry",
            "ndpi.quic.0rtt",
        )
        return (
            {name: _unavailable("R_ANALYZER_UNAVAILABLE") for name in unavailable_fields},
            ("R_ANALYZER_UNAVAILABLE",),
        )

    # Canonical classification fields; legacy exporter keys are accepted on input
    # only and never emitted in the event.
    if classification.application is not None:
        fields["ndpi.application"] = _present(classification.application)
    else:
        fields["ndpi.application"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.master_protocol is not None:
        fields["ndpi.master_protocol"] = _present(classification.master_protocol)
    else:
        fields["ndpi.master_protocol"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.protocol_by_port is not None:
        fields["ndpi.protocol_by_port"] = _present(classification.protocol_by_port)
    else:
        fields["ndpi.protocol_by_port"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.category is not None:
        fields["ndpi.category"] = _present(classification.category)
    else:
        fields["ndpi.category"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.application_id is not None:
        fields["ndpi.application_id"] = _present(classification.application_id)
    if classification.breed is not None:
        fields["ndpi.breed"] = _present(classification.breed)
    if classification.confidence is not None:
        fields["ndpi.confidence"] = _present(classification.confidence)
    else:
        fields["ndpi.confidence"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.confidence_code is not None:
        fields["ndpi.confidence_code"] = _present(classification.confidence_code)
    else:
        fields["ndpi.confidence_code"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
    if classification.encrypted is not None:
        fields["ndpi.encrypted"] = _present(classification.encrypted)
    else:
        # Missing encrypted is never coerced to false.
        fields["ndpi.encrypted"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")

    provenance_fields = {
        "ndpi.engine.version": record.provenance.ndpi_version,
        "ndpi.engine.binary_sha256": record.provenance.binary_sha256,
        "ndpi.config.sha256": record.provenance.config_sha256,
        "ndpi.exporter.version": record.provenance.exporter_version,
        "ndpi.exporter.binary_sha256": record.provenance.exporter_binary_sha256,
        "ndpi.exporter.config_sha256": record.provenance.exporter_config_sha256,
        "ndpi.license.mode": record.provenance.license_mode,
        "ndpi.license.sha256": record.provenance.license_sha256,
        "ndpi.risk.bitmap_version": record.provenance.risk_bitmap_version,
        "ndpi.risk.model_version": record.provenance.model_version,
    }
    for name, value in provenance_fields.items():
        if value:
            fields[name] = _present(value)
        else:
            fields[name] = _unavailable("R_ANALYZER_UNAVAILABLE")

    # Risk bitmap/bits/hit booleans/details.
    if record.risk_evaluated:
        bits = sorted({bit.bit for bit in record.risk_bits})
        fields["ndpi.risk.bitmap"] = _present(risk_bitmap_hex(bits))
        fields["ndpi.risk.bits"] = _present(sorted({bit.name for bit in record.risk_bits}))
        fields["ndpi.risk.bit_ids"] = _present(
            sorted({f"{bit.name}:{bit.bit}" for bit in record.risk_bits})
        )
        all_details: dict[str, Any] = {}
        seen_bits: set[int] = set()
        for risk_bit in record.risk_bits:
            if risk_bit.bit in seen_bits:
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"duplicate risk bit {risk_bit.bit} collides on the same hit field",
                )
            seen_bits.add(risk_bit.bit)
            # Canonical hit boolean is risk.<shortname>=true only (main decision:
            # do not write ndpi.risk.<shortname>).
            fields[f"risk.{risk_bit.name}"] = _present(True)
            details = _risk_details(risk_bit)
            if details:
                all_details[risk_bit.name] = details
                fields[f"ndpi.risk.details.{risk_bit.name}"] = _present(details)
        fields["ndpi.risk.details"] = _present(all_details)
    else:
        fields["ndpi.risk.bitmap"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        fields["ndpi.risk.bits"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        fields["ndpi.risk.bit_ids"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        fields["ndpi.risk.details"] = _unavailable("R_ANALYZER_UNAVAILABLE")

    flow_mapping = getattr(record, "flow", None)
    if isinstance(flow_mapping, Mapping):
        flow_fields = {
            "duration_ms": "ndpi.flow.duration_ms",
            "src_packets": "ndpi.flow.src_packets",
            "dst_packets": "ndpi.flow.dst_packets",
            "src_bytes": "ndpi.flow.src_bytes",
            "dst_bytes": "ndpi.flow.dst_bytes",
            "iat_min_ms": "ndpi.flow.iat_min",
            "iat_avg_ms": "ndpi.flow.iat_avg",
            "iat_max_ms": "ndpi.flow.iat_max",
            "iat_min": "ndpi.flow.iat_min",
            "iat_avg": "ndpi.flow.iat_avg",
            "iat_max": "ndpi.flow.iat_max",
            "pktlen_min": "ndpi.flow.pktlen_min",
            "pktlen_avg": "ndpi.flow.pktlen_avg",
            "pktlen_max": "ndpi.flow.pktlen_max",
            "plen_bins_normalized": "ndpi.flow.plen_bins_normalized",
            "tcp_flags": "ndpi.flow.tcp_flags",
            "bidirectional": "ndpi.flow.bidirectional",
        }
        for raw_key, canonical in flow_fields.items():
            if raw_key not in flow_mapping or flow_mapping[raw_key] is None:
                continue
            value = flow_mapping[raw_key]
            if isinstance(value, (dict, list, str, bool, int, float)) and value not in ("", []):
                fields[canonical] = _present(value)

    extra_reasons: list[str] = []
    tls = record.tls
    quic = record.quic
    app = (classification.application or "").upper()
    master = (classification.master_protocol or "").upper()
    is_quic = quic is not None or "QUIC" in app or "QUIC" in master
    is_tls = tls is not None or "TLS" in app or "TLS" in master or "SSL" in app or "SSL" in master
    tls_like = is_quic or is_tls

    if is_quic:
        version = quic.version if quic is not None and quic.version is not None else None
        if version is not None:
            fields["ndpi.quic.version"] = _present(version)
        else:
            fields["ndpi.quic.version"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

    if tls_like:
        version = tls.version if tls is not None else None
        encrypted_cert = is_quic or bool(version and version.startswith(("TLSv1.3", "DTLSv1.3")))

        # Capabilities nDPI 6.0 cannot serialize are always not_observed.
        for name in ("ndpi.tls.ja3", "ndpi.tls.ja4s", "ndpi.tls.ja4_raw", "ndpi.tls.ech"):
            fields[name] = _unavailable("R_ANALYZER_UNAVAILABLE")

        if version is not None:
            fields["ndpi.tls.version"] = _present(version)
        else:
            fields["ndpi.tls.version"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        if tls is not None and tls.sni is not None:
            fields["ndpi.tls.sni"] = _present(tls.sni)
        elif encrypted_cert:
            # TLS 1.3 ECH / QUIC encrypted ClientHello can hide SNI; absence is
            # never read as an authoritative "no SNI" observation.
            fields["ndpi.tls.sni"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif version is not None:
            fields["ndpi.tls.sni"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
        else:
            fields["ndpi.tls.sni"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        for source_name, target in (
            ("supported_versions", "ndpi.tls.supported_versions"),
            ("advertised_alpns", "ndpi.tls.advertised_alpns"),
            ("blocks", "ndpi.tls.blocks"),
        ):
            value = getattr(tls, source_name) if tls is not None else None
            if value is not None:
                fields[target] = _present(list(sorted(set(value))))
            elif target == "ndpi.tls.blocks":
                fields[target] = _unavailable("R_ANALYZER_UNAVAILABLE")
            elif is_quic and target == "ndpi.tls.advertised_alpns":
                fields[target] = _unavailable("R_ENCRYPTED_CONTENT")
            elif version is not None:
                fields[target] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
            else:
                fields[target] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        if tls is not None and tls.cipher is not None:
            fields["ndpi.tls.cipher"] = _present(tls.cipher)
        elif version is not None:
            fields["ndpi.tls.cipher"] = _unavailable("R_REASSEMBLY_INCOMPLETE")
        else:
            fields["ndpi.tls.cipher"] = _unavailable("R_REASSEMBLY_INCOMPLETE")
        if tls is not None and tls.unsafe_cipher is not None:
            fields["ndpi.tls.unsafe_cipher"] = _present(tls.unsafe_cipher)

        if encrypted_cert:
            fields["ndpi.tls.negotiated_alpn"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif tls is not None and tls.negotiated_alpn is not None:
            fields["ndpi.tls.negotiated_alpn"] = _present(tls.negotiated_alpn)
        else:
            fields["ndpi.tls.negotiated_alpn"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")

        cert_fields = (
            ("cert_subject", "ndpi.tls.cert.subject"),
            ("cert_issuer", "ndpi.tls.cert.issuer"),
            ("cert_not_before", "ndpi.tls.cert.not_before"),
            ("cert_not_after", "ndpi.tls.cert.not_after"),
            ("cert_sha1_fingerprint", "ndpi.tls.cert.sha1_fingerprint"),
        )
        for source_name, target in cert_fields:
            value = getattr(tls, source_name) if tls is not None else None
            if encrypted_cert:
                fields[target] = _unavailable("R_ENCRYPTED_CONTENT")
            elif value is not None:
                fields[target] = _present(value)
            elif version is not None:
                fields[target] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
            else:
                fields[target] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        ja3s = tls.ja3s if tls is not None else None
        if ja3s is not None:
            fields["ndpi.tls.ja3s"] = _present(ja3s)
        elif version is not None:
            fields["ndpi.tls.ja3s"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        else:
            fields["ndpi.tls.ja3s"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        ja4 = tls.ja4 if tls is not None else None
        if ja4 is not None:
            fields["ndpi.tls.ja4"] = _present(ja4)
        elif is_quic and version is None:
            fields["ndpi.tls.ja4"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif version is not None:
            fields["ndpi.tls.ja4"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        else:
            fields["ndpi.tls.ja4"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        # Canonical TLS fields (contract v0.6.3): nDPI is authoritative for
        # ja3s/ja4/client_alpns. tls.ja3 has no nDPI 6.0 exporter source and is
        # always a gap, never fabricated from ja3_server/ja4_client hints.
        fields["tls.ja3"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        extra_reasons.append("R_ANALYZER_UNAVAILABLE")
        ja3s = tls.ja3s if tls is not None else None
        if ja3s is not None:
            fields["tls.ja3s"] = _present(ja3s)
        elif version is not None:
            fields["tls.ja3s"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        else:
            fields["tls.ja3s"] = _unavailable("R_REASSEMBLY_INCOMPLETE")
        ja4 = tls.ja4 if tls is not None else None
        if ja4 is not None:
            fields["tls.ja4"] = _present(ja4)
        elif is_quic and version is None:
            fields["tls.ja4"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif version is not None:
            fields["tls.ja4"] = _unavailable("R_ANALYZER_UNAVAILABLE")
        else:
            fields["tls.ja4"] = _unavailable("R_REASSEMBLY_INCOMPLETE")
        alpns = tls.advertised_alpns if tls is not None else None
        if alpns is not None and len(alpns) > 0:
            fields["tls.client_alpns"] = _present(list(sorted(set(alpns))))
        elif alpns is not None:
            fields["tls.client_alpns"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
        elif is_quic and version is None:
            fields["tls.client_alpns"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif version is not None:
            fields["tls.client_alpns"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
        else:
            fields["tls.client_alpns"] = _unavailable("R_REASSEMBLY_INCOMPLETE")
        negotiated = tls.negotiated_alpn if tls is not None else None
        if negotiated is not None:
            fields["tls.negotiated_alpn"] = _present(negotiated)
        elif encrypted_cert:
            fields["tls.negotiated_alpn"] = _unavailable("R_ENCRYPTED_CONTENT")
        elif version is not None:
            fields["tls.negotiated_alpn"] = _unavailable("R_FIELD_STRUCTURALLY_ABSENT", "absent")
        else:
            fields["tls.negotiated_alpn"] = _unavailable("R_REASSEMBLY_INCOMPLETE")

        if encrypted_cert:
            fields["ndpi.risk.unevaluable_bits"] = _present(
                list(UNEVALUABLE_CERT_RISK_BITS),
                derived=True,
                derivation_ref="ndpi.tls.visibility:R_ENCRYPTED_CONTENT",
                reason_code="R_ENCRYPTED_CONTENT",
            )
            extra_reasons.append("R_ENCRYPTED_CONTENT")

    return fields, tuple(dict.fromkeys(extra_reasons))


def validate_fact_draft(draft: dict[str, Any]) -> None:
    """Enforce that FactDraft fields are registry-normalized observations.

    A FactDraft must never carry a raw exporter block (for example a plain
    ``classification`` object) that would bypass downstream field
    normalization.  Every field therefore has to be an nDPI/risk registry
    entry carrying the complete field-state metadata.
    """

    fields = draft.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "FactDraft fields must be a non-empty normalized object")
    for name, state in fields.items():
        if name in LEGACY_NDPI_FIELDS:
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} is a deprecated nDPI name; canonical names only",
            )
        if not isinstance(name, str) or not any(pattern.fullmatch(name) for pattern in FACT_FIELD_PATTERNS):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} is not a registered nDPI/risk field",
            )
        if not isinstance(state, dict) or not FACT_FIELD_STATE_REQUIRED <= set(state):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} is not fully registry-normalized",
            )
        if set(state) - FACT_FIELD_STATE_KEYS:
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} carries non-registry keys",
            )
        if state["state"] not in FACT_FIELD_STATES:
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} has an unknown state",
            )
        if state["source"] not in FACT_FIELD_SOURCES:
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} has an unknown source",
            )
        if not isinstance(state["derived"], bool):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} has a non-boolean derived flag",
            )
        loss_window = state["loss_window_pct"]
        if loss_window is not None and (
            not isinstance(loss_window, (int, float)) or isinstance(loss_window, bool) or not 0 <= loss_window <= 100
        ):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"FactDraft field {name!r} has an invalid loss window",
            )
        if state["state"] == "present":
            if state["source"] != "ndpi":
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"FactDraft field {name!r} must be sourced from ndpi",
                )
            derived_reason_allowed = (
                name == "ndpi.risk.unevaluable_bits"
                and state["derived"] is True
                and state["reason_code"] == "R_ENCRYPTED_CONTENT"
            )
            if state["reason_code"] is not None and not derived_reason_allowed:
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"present FactDraft field {name!r} cannot carry a reason code",
                )
            empty_value = state["value"] in (None, "", [])
            if empty_value and not (state["value"] == [] and name in EMPTY_ARRAY_PRESENT_FIELDS):
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"present FactDraft field {name!r} cannot have an empty value",
                )
            if (
                isinstance(state["value"], dict)
                and not state["value"]
                and name not in EMPTY_OBJECT_PRESENT_FIELDS
            ):
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"present FactDraft field {name!r} cannot have an empty object value",
                )
        else:
            if state["value"] is not None:
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"non-present FactDraft field {name!r} must have a null value",
                )
            if state["reason_code"] is None:
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"non-present FactDraft field {name!r} requires a reason code",
                )
            if state["reason_code"] in FACT_NON_FALLBACK_REASONS:
                raise NdpiAdapterError(
                    "E_AUTHORITY_CONFLICT",
                    f"FactDraft field {name!r} cannot use {state['reason_code']} as a fallback",
                )
        if state["derived"] and not state.get("derivation_ref"):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"derived FactDraft field {name!r} requires a derivation reference",
            )


def build_fact_draft(
    record: ExporterRecord,
    binding: EventProvenanceBinding,
    *,
    run_marker: str,
    cid_seed: int,
    liveness_checker: Callable[[], bool] | None = None,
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
        icmp_type=record.tuple.icmp_type,
        icmp_code=record.tuple.icmp_code,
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
    fields, extra_reasons = _fields(record, binding)
    draft = {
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
        "fields": fields,
        "evidence_key": _evidence_key(record, run_marker=run_marker, community_id=community_id, cid_seed=cid_seed),
        "provenance": _provenance(record, binding),
        "health": _health(record, liveness_checker, extra_reason_codes=extra_reasons),
        "raw_ref": record.raw_ref(),
    }
    validate_fact_draft(draft)
    return draft


def build_event(
    record: ExporterRecord,
    binding: EventProvenanceBinding,
    *,
    run_marker: str,
    cid_seed: int,
    liveness_checker: Callable[[], bool] | None = None,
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
        icmp_type=record.tuple.icmp_type,
        icmp_code=record.tuple.icmp_code,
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
    fields, extra_reasons = _fields(record, binding)
    event = {
        "schema": "xbits.security.event/v1",
        "event_id": event_id,
        "event_kind": "flow_classification",
        "producer": _producer(record),
        "observed_at": record.observed_at(),
        "correlation": _correlation(record, community_id=community_id, cid_seed=cid_seed),
        "fields": fields,
        "finding": _non_alerting_finding(),
        "evidence_key": _evidence_key(record, run_marker=run_marker, community_id=community_id, cid_seed=cid_seed),
        "evidence_ref": None,
        "provenance": _provenance(record, binding),
        "health": _health(record, liveness_checker, extra_reason_codes=extra_reasons),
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
    allowed_tls = {"tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns", "tls.negotiated_alpn"}
    tls_fields = sorted(name for name in event.get("fields", {}) if name.startswith("tls.") and name not in allowed_tls)
    if tls_fields:
        raise NdpiAdapterError(
            "E_AUTHORITY_CONFLICT",
            "nDPI is not a TLS certificate/SAN authority; unexpected fields: " + ", ".join(tls_fields),
        )


@dataclass(frozen=True)
class TlsCrossCheck:
    """Keep both nDPI hint and authoritative TLS values when they disagree."""

    field_name: str
    authoritative_source: str
    authoritative_value: Any
    ndpi_value: Any
    agreement: bool
    divergent: bool
    ndpi_hint_only: bool = True
    finding_emitted: bool = False
    alert_emitted: bool = False

    def to_mapping(self) -> dict[str, Any]:
        return {
            "field_name": self.field_name,
            "authoritative": {
                "source": self.authoritative_source,
                "value": self.authoritative_value,
            },
            "ndpi": {
                "source": "ndpi",
                "value": self.ndpi_value,
                "hint_only": True,
            },
            "agreement": self.agreement,
            "divergent": self.divergent,
            "preserved_both": True,
            "finding_emitted": False,
            "alert_emitted": False,
        }


def cross_check_tls_value(
    field_name: str,
    *,
    authoritative_source: str,
    authoritative_value: Any,
    ndpi_value: Any,
) -> TlsCrossCheck:
    """Compare a Zeek/Suricata TLS value with the nDPI hint without overwriting it."""

    if authoritative_source not in {"zeek", "suricata"}:
        raise NdpiAdapterError(
            "E_AUTHORITY_CONFLICT",
            "TLS authority remains with Zeek/Suricata; nDPI is hint-only",
        )
    if not field_name.startswith("tls."):
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "TLS cross-check field must be a tls.* field")
    agreement = authoritative_value == ndpi_value
    return TlsCrossCheck(
        field_name=field_name,
        authoritative_source=authoritative_source,
        authoritative_value=authoritative_value,
        ndpi_value=ndpi_value,
        agreement=agreement,
        divergent=not agreement,
    )
