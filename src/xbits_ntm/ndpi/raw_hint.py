"""Probe-layer normalization of the nDPI raw hint shape (ndpi.json.v6 + Z8 extensions).

The exporter emits a raw hint (``ndpi`` object plus ``provenance``); the probe
layer converts it to canonical Z8 fields, validates enum/short-name/build
provenance, and fails closed instead of guessing or writing a clean default.
Z8 fields are additive v6 raw-hint fields: payload_schema_version stays
``ndpi.json.v6`` (major 6) and the top-level shape is unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.mapping import _fields
from xbits_ntm.ndpi.model import (
    Classification,
    NdpiProvenance,
    QuicObservation,
    RiskBit,
    TlsObservation,
)
from xbits_ntm.ndpi.risk import (
    RISK_BITS_BY_SHORTNAME,
    RISK_DEFAULT_SEVERITY,
    risk_bitmap_hex,
)

BITMAP_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
PAYLOAD_SCHEMA_VERSION = "ndpi.json.v6"


@dataclass(frozen=True)
class HintComponents:
    classification: Classification
    risk_bits: tuple[RiskBit, ...]
    provenance: NdpiProvenance
    analyzer_available: bool
    risk_evaluated: bool
    tls: TlsObservation | None
    quic: QuicObservation | None


@dataclass(frozen=True)
class NormalizedHint:
    status: str
    fields: dict[str, Any]
    health_reasons: tuple[str, ...] = ()
    error_code: str | None = None
    reason_code: str | None = None
    detail: str | None = None

    @property
    def passed(self) -> bool:
        return self.status == "PASS"

    def to_mapping(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "fields": self.fields,
            "health_reasons": list(self.health_reasons),
            "error_code": self.error_code,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


def _error_reason(error_code: str | None) -> str:
    if error_code == "E_FIELD_ENUM_UNKNOWN":
        return "R_FIELD_ENUM_UNKNOWN"
    return "R_MALFORMED_RECORD"


def _risk_bits_from_hint(
    risk: Mapping[str, Any], provenance: NdpiProvenance
) -> tuple[tuple[RiskBit, ...], str | None]:
    bits_raw = risk.get("bits", [])
    bit_ids_raw = risk.get("bit_ids", [])
    if bits_raw is None:
        bits_raw = []
    if bit_ids_raw is None:
        bit_ids_raw = []
    if not isinstance(bits_raw, list) or not all(isinstance(item, str) for item in bits_raw):
        raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", "ndpi.risk.bits must be an array of short names")
    if not isinstance(bit_ids_raw, list) or not all(isinstance(item, str) for item in bit_ids_raw):
        raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", "ndpi.risk.bit_ids must be an array of shortname:bit")
    names = list(bits_raw)
    if not names and bit_ids_raw:
        for item in bit_ids_raw:
            name, sep, _ = item.partition(":")
            if not sep:
                raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"malformed risk bit id {item!r}")
            names.append(name)
    bit_by_name: dict[str, int] = {}
    for name in names:
        if name not in RISK_BITS_BY_SHORTNAME:
            raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"unknown nDPI risk short name {name!r}")
        bit_by_name[name] = RISK_BITS_BY_SHORTNAME[name]
    if bit_ids_raw:
        parsed: dict[str, int] = {}
        for item in bit_ids_raw:
            name, sep, bit_text = item.partition(":")
            if not sep or not bit_text.isdigit():
                raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"malformed risk bit id {item!r}")
            bit = int(bit_text)
            if not 1 <= bit <= 59:
                raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"risk bit {bit} is outside nDPI 6.0 1..59")
            if name not in RISK_BITS_BY_SHORTNAME or RISK_BITS_BY_SHORTNAME[name] != bit:
                raise NdpiAdapterError(
                    "E_FIELD_ENUM_UNKNOWN",
                    f"risk bit id {item!r} does not match nDPI 6.0 bit/shortname table",
                )
            parsed[name] = bit
        if set(parsed) != set(bit_by_name):
            raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", "ndpi.risk.bits and bit_ids disagree")
        bit_by_name = parsed
    details_raw = risk.get("details", {})
    if details_raw is None:
        details_raw = {}
    if not isinstance(details_raw, Mapping):
        raise NdpiAdapterError("E_RAW_DECODE", "ndpi.risk.details must be an object")
    bit_map: dict[int, str] = {bit: name for name, bit in bit_by_name.items()}
    version = risk.get("bitmap_version") or provenance.risk_bitmap_version
    model_version = risk.get("model_version") or provenance.model_version
    if not isinstance(version, str) or not version or not isinstance(model_version, str) or not model_version:
        raise NdpiAdapterError("E_RAW_DECODE", "risk bitmap/model version is required")
    risk_bits: list[RiskBit] = []
    for bit in sorted(bit_map):
        name = bit_map[bit]
        detail = details_raw.get(name, {})
        if detail is None:
            detail = {}
        if not isinstance(detail, Mapping):
            raise NdpiAdapterError("E_RAW_DECODE", f"ndpi.risk.details.{name} must be an object")
        severity = detail.get("severity", RISK_DEFAULT_SEVERITY.get(bit))
        if severity is not None and not isinstance(severity, str):
            raise NdpiAdapterError("E_RAW_DECODE", f"ndpi.risk.details.{name}.severity must be a string")
        scores: dict[str, int | None] = {}
        for key in ("score_total", "score_client", "score_server"):
            value = detail.get(key)
            if value is not None and (
                not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535
            ):
                raise NdpiAdapterError("E_RAW_DECODE", f"ndpi.risk.details.{name}.{key} must be 0..65535")
            scores[key] = value
        evidence = detail.get("evidence")
        if evidence is not None and not isinstance(evidence, str):
            raise NdpiAdapterError("E_RAW_DECODE", f"ndpi.risk.details.{name}.evidence must be a string")
        risk_bits.append(
            RiskBit(
                name=name,
                version=version,
                bit=bit,
                evidence=evidence,
                severity=severity,
                score_total=scores["score_total"],
                score_client=scores["score_client"],
                score_server=scores["score_server"],
            )
        )
    bitmap = risk.get("bitmap")
    if bitmap is not None:
        if not isinstance(bitmap, str) or BITMAP_RE.fullmatch(bitmap) is None:
            raise NdpiAdapterError("E_RAW_DECODE", "ndpi.risk.bitmap must be u64 hex string")
        derived = risk_bitmap_hex([item.bit for item in risk_bits])
        if int(bitmap, 16) != int(derived, 16):
            raise NdpiAdapterError(
                "E_FIELD_ENUM_UNKNOWN",
                f"ndpi.risk.bitmap {bitmap} disagrees with risk bits bitmap {derived}",
            )
    return tuple(risk_bits), model_version


def _parse_provenance(raw_hint: Mapping[str, Any], provenance: Any) -> NdpiProvenance:
    source = provenance
    if source is None:
        source = raw_hint.get("provenance")
        if source is None and isinstance(raw_hint.get("ndpi"), Mapping):
            source = raw_hint.get("provenance")
    if not isinstance(source, Mapping):
        raise NdpiAdapterError("E_RAW_DECODE", "provenance object is required (fail-closed)")
    required = (
        "ndpi_version",
        "binary_sha256",
        "config_sha256",
        "exporter_version",
        "exporter_binary_sha256",
        "exporter_config_sha256",
        "license_mode",
        "license_sha256",
        "risk_bitmap_version",
        "model_version",
    )
    missing = [name for name in required if not isinstance(source.get(name), str) or not source.get(name)]
    if missing:
        raise NdpiAdapterError(
            "E_RAW_DECODE",
            "provenance is missing required fields: " + ", ".join(missing),
        )
    return NdpiProvenance.from_mapping(source)


def normalize_raw_hint(
    raw_hint: Any,
    *,
    provenance: Any = None,
    analyzer_available: bool = True,
    complete_observation: bool = True,
    truncated: bool = False,
    capture_loss_count: int | None = None,
    evaluation_completed: bool | None = None,
    client_hello_observed: bool | None = None,
) -> NormalizedHint:
    """Convert one exporter raw hint to canonical Z8 field states."""

    try:
        if raw_hint is None:
            raw_hint = {}
        if not isinstance(raw_hint, Mapping):
            raise NdpiAdapterError("E_RAW_DECODE", "raw hint must be an object")
        if "ndpi" in raw_hint:
            ndpi = raw_hint.get("ndpi")
            if ndpi is None:
                ndpi = {}
            if not isinstance(ndpi, Mapping):
                raise NdpiAdapterError("E_RAW_DECODE", "raw hint ndpi must be an object")
        else:
            ndpi = raw_hint
        prov = _parse_provenance(raw_hint, provenance)
        classification = Classification.from_mapping(ndpi, allow_missing=True)
        risk_mapping = ndpi.get("risk")
        if risk_mapping is not None and not isinstance(risk_mapping, Mapping):
            raise NdpiAdapterError("E_RAW_DECODE", "ndpi.risk must be an object")
        risk_present = isinstance(risk_mapping, Mapping) and (
            "bitmap" in risk_mapping
            or "bits" in risk_mapping
            or "bit_ids" in risk_mapping
            or "details" in risk_mapping
        )
        if analyzer_available and risk_present and evaluation_completed is not False:
            risk_bits, _ = _risk_bits_from_hint(risk_mapping, prov)
            risk_evaluated = True
        else:
            risk_bits = ()
            risk_evaluated = False
        quic_mapping = ndpi.get("quic")
        tls_mapping = ndpi.get("tls")
        if tls_mapping is None and isinstance(quic_mapping, Mapping) and isinstance(quic_mapping.get("tls"), Mapping):
            tls_mapping = quic_mapping.get("tls")
        tls = TlsObservation.from_mapping(tls_mapping) if tls_mapping is not None else None
        quic = QuicObservation.from_mapping(quic_mapping) if quic_mapping is not None else None
        components = HintComponents(
            classification=classification,
            risk_bits=risk_bits,
            provenance=prov,
            analyzer_available=bool(analyzer_available),
            risk_evaluated=risk_evaluated,
            tls=tls,
            quic=quic,
        )
        fields, health_reasons = _fields(components, None)  # type: ignore[arg-type]
        flow_mapping = ndpi.get("flow")
        if isinstance(flow_mapping, Mapping) and components.analyzer_available:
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
                    fields[canonical] = {
                        "value": value,
                        "state": "present",
                        "source": "ndpi",
                        "derived": False,
                        "reason_code": None,
                        "loss_window_pct": None,
                    }
        if truncated and capture_loss_count:
            for name, state in fields.items():
                if state.get("reason_code") == "R_REASSEMBLY_INCOMPLETE":
                    fields[name] = {**state, "reason_code": "R_CAPTURE_LOSS"}
            health_reasons = tuple(
                "R_CAPTURE_LOSS" if code == "R_REASSEMBLY_INCOMPLETE" else code
                for code in health_reasons
            )
            if "R_CAPTURE_LOSS" not in health_reasons:
                health_reasons = (*health_reasons, "R_CAPTURE_LOSS")
        if client_hello_observed is False and quic is not None:
            # QUIC no ClientHello / 1-RTT: keep long-header version and mark
            # client-hello derived fields encrypted-content blind spots.
            for name in ("ndpi.tls.sni", "ndpi.tls.advertised_alpns", "ndpi.tls.ja4"):
                if fields.get(name, {}).get("state") != "present":
                    fields[name] = {
                        "value": None,
                        "state": "not_observed",
                        "source": "ndpi",
                        "derived": False,
                        "reason_code": "R_ENCRYPTED_CONTENT",
                        "loss_window_pct": None,
                    }
        return NormalizedHint(
            status="PASS",
            fields=fields,
            health_reasons=tuple(dict.fromkeys(health_reasons)),
        )
    except NdpiAdapterError as exc:
        return NormalizedHint(
            status="FAIL_CLOSED",
            fields={},
            error_code=exc.code,
            reason_code=_error_reason(exc.code),
            detail=exc.message,
        )
