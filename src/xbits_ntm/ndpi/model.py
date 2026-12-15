"""Typed input records for the independent nDPI exporter."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.risk import (
    CONFIDENCE_CODES,
    CONFIDENCE_ENUM,
    RISK_BITS_BY_SHORTNAME,
    RISK_SHORTNAMES,
)


SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
PROTOCOLS = frozenset({"tcp", "udp", "icmp", "sctp", "other"})
DIRECTIONS = frozenset({"client_to_server", "server_to_client", "unknown"})
ROTATION_STATES = frozenset({"not_rotated", "rotated", "unknown"})
CLOCK_STATES = frozenset({"ok", "skew", "unknown"})
NDPI_MAX_KNOWN_PROTOCOL_ID = 490


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be an object")
    return value


def _require_string(value: Any, label: str, *, maximum: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be a non-empty string of at most {maximum} characters")
    return value


def _require_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be a nonzero lowercase SHA-256")
    return value


def _require_utc(value: Any, label: str) -> str:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be UTC with microsecond precision")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as exc:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} is not a valid UTC timestamp") from exc
    return value


def _require_port(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be null or an integer in 0..65535")
    return value


def _require_icmp_byte(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be null or an integer in 0..255")
    return value


@dataclass(frozen=True)
class Tuple5:
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    protocol_number: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "Tuple5":
        mapping = _require_mapping(value, "tuple")
        protocol = mapping.get("protocol")
        if protocol not in PROTOCOLS:
            raise NdpiAdapterError("E_RAW_DECODE", f"tuple.protocol must be one of {sorted(PROTOCOLS)}")
        src_ip = _require_string(mapping.get("src_ip"), "tuple.src_ip", maximum=128)
        dst_ip = _require_string(mapping.get("dst_ip"), "tuple.dst_ip", maximum=128)
        try:
            ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)
        except ValueError as exc:
            raise NdpiAdapterError("E_RAW_DECODE", f"tuple contains an invalid IP address: {exc}") from exc
        protocol_number = mapping.get("protocol_number")
        if protocol_number is not None:
            if not isinstance(protocol_number, int) or isinstance(protocol_number, bool) or not 0 <= protocol_number <= 255:
                raise NdpiAdapterError("E_RAW_DECODE", "tuple.protocol_number must be null or 0..255")
        icmp_type = _require_icmp_byte(mapping.get("icmp_type"), "tuple.icmp_type")
        icmp_code = _require_icmp_byte(mapping.get("icmp_code"), "tuple.icmp_code")
        if protocol != "icmp" and (icmp_type is not None or icmp_code is not None):
            raise NdpiAdapterError(
                "E_RAW_DECODE",
                "tuple.icmp_type and tuple.icmp_code are only valid for protocol=icmp",
            )
        return cls(
            src_ip=src_ip,
            src_port=_require_port(mapping.get("src_port"), "tuple.src_port"),
            dst_ip=dst_ip,
            dst_port=_require_port(mapping.get("dst_port"), "tuple.dst_port"),
            protocol=protocol,
            protocol_number=protocol_number,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
        }

    def icmp_metadata(self) -> tuple[int | None, int | None]:
        """Return the ICMP type/code used for Community ID, if this is ICMP."""

        if self.protocol != "icmp":
            return None, None
        return self.icmp_type, self.icmp_code


def _optional_string(value: Any, label: str, *, maximum: int = 512) -> str | None:
    if value is None:
        return None
    return _require_string(value, label, maximum=maximum)


def _optional_uint(value: Any, label: str, *, maximum: int = 65535) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be null or 0..{maximum}")
    return value


def _string_list(value: Any, label: str) -> tuple[str, ...] | None:
    if value is None:
        return None
    if isinstance(value, str):
        items = [item.strip() for item in value.split(",") if item.strip()]
    elif isinstance(value, list):
        items = []
        for item in value:
            if not isinstance(item, str) or not item:
                raise NdpiAdapterError("E_RAW_DECODE", f"{label} must contain non-empty strings")
            items.append(item)
    else:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be a string or array of strings")
    unique: list[str] = []
    for item in items:
        if item not in unique:
            unique.append(item)
    return tuple(unique)


def _cert_timestamp(value: Any, label: str) -> str | None:
    if value is None:
        return None
    text = _require_string(value, label, maximum=64)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", text):
        return text.replace(" ", "T") + "Z"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", text):
        return text
    raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be UTC ISO-8601 seconds")


@dataclass(frozen=True)
class TlsObservation:
    version: str | None = None
    sni: str | None = None
    supported_versions: tuple[str, ...] | None = None
    cipher: str | None = None
    unsafe_cipher: int | None = None
    advertised_alpns: tuple[str, ...] | None = None
    negotiated_alpn: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_not_before: str | None = None
    cert_not_after: str | None = None
    cert_sha1_fingerprint: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    blocks: tuple[str, ...] | None = None
    # Capabilities nDPI 6.0 does not serialize are parsed only to be rejected as
    # fabricated; the adapter never emits them as present.
    ja3: str | None = None
    ja4s: str | None = None
    ja4_raw: str | None = None
    ech: bool | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "TlsObservation | None":
        if value is None:
            return None
        mapping = _require_mapping(value, "tls")
        cert = mapping.get("cert")
        cert_mapping = cert if isinstance(cert, Mapping) else {}
        sni = mapping.get("sni", mapping.get("server_names"))

        def _cert(*keys: str) -> Any:
            for key in keys:
                if key in cert_mapping:
                    return cert_mapping[key]
                if key in mapping:
                    return mapping[key]
            return None

        ja3s = mapping.get("ja3s")
        ja4 = mapping.get("ja4")
        return cls(
            version=_optional_string(mapping.get("version"), "tls.version", maximum=64),
            sni=_optional_string(sni, "tls.sni", maximum=256),
            supported_versions=_string_list(
                mapping.get("supported_versions", mapping.get("tls_supported_versions")),
                "tls.supported_versions",
            ),
            cipher=_optional_string(mapping.get("cipher"), "tls.cipher", maximum=128),
            unsafe_cipher=_optional_uint(mapping.get("unsafe_cipher"), "tls.unsafe_cipher"),
            advertised_alpns=_string_list(mapping.get("advertised_alpns"), "tls.advertised_alpns"),
            negotiated_alpn=_optional_string(mapping.get("negotiated_alpn"), "tls.negotiated_alpn", maximum=128),
            cert_subject=_optional_string(
                _cert("cert_subject", "subject", "subjectDN"),
                "tls.cert.subject",
                maximum=1024,
            ),
            cert_issuer=_optional_string(
                _cert("cert_issuer", "issuer", "issuerDN"),
                "tls.cert.issuer",
                maximum=1024,
            ),
            cert_not_before=_cert_timestamp(
                _cert("cert_not_before", "not_before", "notbefore"),
                "tls.cert.not_before",
            ),
            cert_not_after=_cert_timestamp(
                _cert("cert_not_after", "not_after", "notafter"),
                "tls.cert.not_after",
            ),
            cert_sha1_fingerprint=_optional_string(
                _cert("cert_sha1_fingerprint", "sha1_fingerprint", "fingerprint"),
                "tls.cert.sha1_fingerprint",
                maximum=128,
            ),
            ja3s=_optional_string(ja3s, "tls.ja3s", maximum=128),
            ja4=_optional_string(ja4, "tls.ja4", maximum=128),
            blocks=_string_list(mapping.get("blocks"), "tls.blocks"),
            ja3=_optional_string(mapping.get("ja3"), "tls.ja3", maximum=256),
            ja4s=_optional_string(mapping.get("ja4s"), "tls.ja4s", maximum=256),
            ja4_raw=_optional_string(mapping.get("ja4_raw"), "tls.ja4_raw", maximum=1024),
            ech=mapping.get("ech") if isinstance(mapping.get("ech"), bool) else None,
        )

    def is_tls13(self) -> bool:
        return bool(self.version and self.version.startswith(("TLSv1.3", "DTLSv1.3")))


@dataclass(frozen=True)
class QuicObservation:
    version: str | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "QuicObservation | None":
        if value is None:
            return None
        mapping = _require_mapping(value, "quic")
        return cls(version=_optional_string(mapping.get("version", mapping.get("quic_version")), "quic.version", maximum=64))


@dataclass(frozen=True)
class RiskBit:
    name: str
    version: str
    bit: int
    evidence: str | None = None
    severity: str | None = None
    score_total: int | None = None
    score_client: int | None = None
    score_server: int | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "RiskBit":
        mapping = _require_mapping(value, "risk_bits[]")
        bit = mapping.get("bit")
        if not isinstance(bit, int) or isinstance(bit, bool) or not 1 <= bit <= 59:
            raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", "risk_bits[].bit must be the nDPI 6.0 bit number 1..59")
        name = _require_string(mapping.get("name"), "risk_bits[].name", maximum=128)
        if name not in RISK_BITS_BY_SHORTNAME:
            raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"unknown nDPI risk short name {name!r}")
        if RISK_BITS_BY_SHORTNAME[name] != bit:
            expected = RISK_BITS_BY_SHORTNAME[name]
            raise NdpiAdapterError(
                "E_FIELD_ENUM_UNKNOWN",
                f"risk bit {bit} does not match nDPI 6.0 shortname {name!r} (expected bit {expected})",
            )
        if RISK_SHORTNAMES[bit] != name:
            raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"risk bit {bit} has a mismatched shortname")
        evidence = _optional_string(mapping.get("evidence"), "risk_bits[].evidence", maximum=1024)
        severity = _optional_string(mapping.get("severity"), "risk_bits[].severity", maximum=32)
        return cls(
            name=name,
            version=_require_string(mapping.get("version"), "risk_bits[].version", maximum=128),
            bit=bit,
            evidence=evidence,
            severity=severity,
            score_total=_optional_uint(mapping.get("score_total"), "risk_bits[].score_total"),
            score_client=_optional_uint(mapping.get("score_client"), "risk_bits[].score_client"),
            score_server=_optional_uint(mapping.get("score_server"), "risk_bits[].score_server"),
        )

    def to_mapping(self) -> dict[str, Any]:
        value: dict[str, Any] = {"name": self.name, "version": self.version, "bit": self.bit}
        for key in ("evidence", "severity", "score_total", "score_client", "score_server"):
            item = getattr(self, key)
            if item is not None:
                value[key] = item
        return value


@dataclass(frozen=True)
class NdpiProvenance:
    ndpi_version: str
    binary_sha256: str
    config_sha256: str
    exporter_version: str
    exporter_binary_sha256: str
    exporter_config_sha256: str
    license_mode: str
    license_sha256: str
    risk_bitmap_version: str
    model_version: str

    @classmethod
    def from_mapping(cls, value: Any) -> "NdpiProvenance":
        mapping = _require_mapping(value, "provenance")
        return cls(
            ndpi_version=_require_string(mapping.get("ndpi_version"), "provenance.ndpi_version", maximum=128),
            binary_sha256=_require_sha256(mapping.get("binary_sha256"), "provenance.binary_sha256"),
            config_sha256=_require_sha256(mapping.get("config_sha256"), "provenance.config_sha256"),
            exporter_version=_require_string(mapping.get("exporter_version"), "provenance.exporter_version", maximum=128),
            exporter_binary_sha256=_require_sha256(
                mapping.get("exporter_binary_sha256"), "provenance.exporter_binary_sha256"
            ),
            exporter_config_sha256=_require_sha256(
                mapping.get("exporter_config_sha256"), "provenance.exporter_config_sha256"
            ),
            license_mode=_require_string(mapping.get("license_mode"), "provenance.license_mode", maximum=128),
            license_sha256=_require_sha256(mapping.get("license_sha256"), "provenance.license_sha256"),
            risk_bitmap_version=_require_string(
                mapping.get("risk_bitmap_version"), "provenance.risk_bitmap_version", maximum=128
            ),
            model_version=_require_string(mapping.get("model_version"), "provenance.model_version", maximum=128),
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "ndpi_version": self.ndpi_version,
            "binary_sha256": self.binary_sha256,
            "config_sha256": self.config_sha256,
            "exporter_version": self.exporter_version,
            "exporter_binary_sha256": self.exporter_binary_sha256,
            "exporter_config_sha256": self.exporter_config_sha256,
            "license_mode": self.license_mode,
            "license_sha256": self.license_sha256,
            "risk_bitmap_version": self.risk_bitmap_version,
            "model_version": self.model_version,
        }


@dataclass(frozen=True)
class Classification:
    master_protocol: str | None = None
    application: str | None = None
    protocol_by_port: str | None = None
    category: str | None = None
    confidence: str | None = None
    confidence_code: int | None = None
    encrypted: bool | None = None
    breed: str | None = None
    application_id: int | None = None

    @classmethod
    def from_mapping(cls, value: Any, *, allow_missing: bool = False) -> "Classification":
        if value is None and allow_missing:
            return cls()
        mapping = _require_mapping(value, "classification")

        def _pick(*keys: str) -> Any:
            for key in keys:
                if key in mapping:
                    return mapping[key]
            return None

        if all(
            _pick(key) is None
            for key in (
                "proto_master", "master_protocol", "proto_app", "application",
                "proto_app_by_port", "protocol_by_port", "category",
            )
        ):
            if not allow_missing:
                raise NdpiAdapterError("E_RAW_DECODE", "classification is missing canonical protocol names")
            return cls()

        confidence = mapping.get("confidence")
        confidence_code = mapping.get("confidence_code")
        if confidence is not None:
            if not isinstance(confidence, str) or not confidence:
                raise NdpiAdapterError(
                    "E_RAW_DECODE",
                    "classification.confidence must be an nDPI confidence enum name, not a float",
                )
            if confidence not in CONFIDENCE_CODES:
                raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", f"unknown nDPI confidence enum {confidence!r}")
        if confidence_code is not None:
            if (
                not isinstance(confidence_code, int)
                or isinstance(confidence_code, bool)
                or confidence_code not in CONFIDENCE_ENUM
            ):
                raise NdpiAdapterError("E_FIELD_ENUM_UNKNOWN", "classification.confidence_code must be 0..9")
            if confidence is None:
                confidence = CONFIDENCE_ENUM[confidence_code]
            elif CONFIDENCE_CODES[confidence] != confidence_code:
                raise NdpiAdapterError(
                    "E_FIELD_ENUM_UNKNOWN",
                    "classification.confidence and confidence_code disagree",
                )
        elif confidence is not None:
            confidence_code = CONFIDENCE_CODES[confidence]

        encrypted_raw = mapping.get("encrypted")
        encrypted: bool | None
        if encrypted_raw is None:
            encrypted = None
        elif isinstance(encrypted_raw, bool):
            encrypted = encrypted_raw
        elif isinstance(encrypted_raw, int) and encrypted_raw in (0, 1):
            encrypted = bool(encrypted_raw)
        else:
            raise NdpiAdapterError("E_RAW_DECODE", "classification.encrypted must be boolean or 0/1")

        application_id_raw = _pick("application_id", "proto_id")
        application_id: int | None = None
        if application_id_raw is not None:
            if isinstance(application_id_raw, str) and application_id_raw.isdigit():
                application_id = int(application_id_raw)
            elif isinstance(application_id_raw, int) and not isinstance(application_id_raw, bool):
                application_id = application_id_raw
            else:
                raise NdpiAdapterError("E_RAW_DECODE", "classification.application_id must be a uint32")
            if not 0 <= application_id <= 0xFFFFFFFF:
                raise NdpiAdapterError("E_RAW_DECODE", "classification.application_id must be a uint32")
            if application_id > NDPI_MAX_KNOWN_PROTOCOL_ID:
                raise NdpiAdapterError(
                    "E_FIELD_ENUM_UNKNOWN",
                    f"unknown nDPI application_id {application_id}",
                )

        return cls(
            master_protocol=_optional_string(_pick("proto_master", "master_protocol"), "classification.master_protocol", maximum=128),
            application=_optional_string(_pick("proto_app", "application"), "classification.application", maximum=128),
            protocol_by_port=_optional_string(_pick("proto_app_by_port", "protocol_by_port"), "classification.protocol_by_port", maximum=128),
            category=_optional_string(mapping.get("category"), "classification.category", maximum=128),
            confidence=confidence,
            confidence_code=confidence_code,
            encrypted=encrypted,
            breed=_optional_string(mapping.get("breed"), "classification.breed", maximum=128),
            application_id=application_id,
        )

    def to_mapping(self) -> dict[str, Any]:
        value: dict[str, Any] = {}
        if self.master_protocol is not None:
            value["master_protocol"] = self.master_protocol
        if self.application is not None:
            value["application"] = self.application
        if self.protocol_by_port is not None:
            value["protocol_by_port"] = self.protocol_by_port
        if self.category is not None:
            value["category"] = self.category
        if self.confidence is not None:
            value["confidence"] = self.confidence
        if self.confidence_code is not None:
            value["confidence_code"] = self.confidence_code
        if self.encrypted is not None:
            value["encrypted"] = self.encrypted
        if self.breed is not None:
            value["breed"] = self.breed
        if self.application_id is not None:
            value["application_id"] = self.application_id
        return value


@dataclass(frozen=True)
class ExporterRecord:
    instance_id: str
    local_flow_id: str
    tuple: Tuple5
    direction: str
    observed_start: str
    observed_end: str
    observed_utc: str
    monotonic_ns: int
    clock_offset_ms: float
    clock_state: str
    classification: Classification
    risk_bits: tuple[RiskBit, ...]
    provenance: NdpiProvenance
    analyzer_available: bool
    risk_evaluated: bool
    tls: TlsObservation | None
    quic: QuicObservation | None
    source_path: str
    record_line: int
    byte_offset: int
    raw_sha256: str
    rotation_state: str
    rotation_id: str | None
    cid_seed: int | None

    @classmethod
    def from_mapping(
        cls,
        value: Any,
        *,
        source_path: str,
        record_line: int,
        byte_offset: int,
        raw_sha256: str,
    ) -> "ExporterRecord":
        mapping = _require_mapping(value, "exporter record")
        direction = mapping.get("direction")
        if direction not in DIRECTIONS:
            raise NdpiAdapterError("E_RAW_DECODE", f"direction must be one of {sorted(DIRECTIONS)}")
        observed = _require_mapping(mapping.get("observed_at"), "observed_at")
        monotonic_ns = observed.get("monotonic_ns")
        if not isinstance(monotonic_ns, int) or isinstance(monotonic_ns, bool) or monotonic_ns < 0:
            raise NdpiAdapterError("E_RAW_DECODE", "observed_at.monotonic_ns must be a nonnegative integer")
        clock_offset_ms = observed.get("clock_offset_ms", 0)
        if not isinstance(clock_offset_ms, (int, float)) or isinstance(clock_offset_ms, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "observed_at.clock_offset_ms must be a number")
        clock_state = mapping.get("clock_state", "unknown")
        if clock_state not in CLOCK_STATES:
            raise NdpiAdapterError("E_RAW_DECODE", f"clock_state must be one of {sorted(CLOCK_STATES)}")
        rotation = _require_mapping(mapping.get("rotation", {}), "rotation")
        rotation_state = rotation.get("rotation_state", "not_rotated")
        if rotation_state not in ROTATION_STATES:
            raise NdpiAdapterError("E_RAW_DECODE", f"rotation.rotation_state must be one of {sorted(ROTATION_STATES)}")
        rotation_id = rotation.get("rotation_id")
        if rotation_state == "rotated" and not isinstance(rotation_id, str):
            raise NdpiAdapterError("E_RAW_DECODE", "rotation.rotation_id is required when rotation_state=rotated")
        if rotation_state == "not_rotated" and rotation_id is not None:
            raise NdpiAdapterError("E_RAW_DECODE", "rotation.rotation_id must be null when rotation_state=not_rotated")
        analyzer_available = mapping.get("analyzer_available", True)
        if not isinstance(analyzer_available, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "analyzer_available must be boolean")
        if "risk_bits" in mapping:
            risk_bits_value = mapping.get("risk_bits")
            if risk_bits_value is not None and not isinstance(risk_bits_value, list):
                raise NdpiAdapterError("E_RAW_DECODE", "risk_bits must be an array")
            risk_bits_present = isinstance(risk_bits_value, list)
        else:
            risk_bits_value = []
            risk_bits_present = False
        risk_evaluated_raw = mapping.get("risk_evaluated")
        if risk_evaluated_raw is not None and not isinstance(risk_evaluated_raw, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "risk_evaluated must be boolean")
        risk_evaluated = (
            risk_evaluated_raw
            if risk_evaluated_raw is not None
            else bool(analyzer_available and risk_bits_present)
        )
        if not analyzer_available:
            risk_evaluated = False
        cid_seed = mapping.get("cid_seed")
        if cid_seed is not None and (
            not isinstance(cid_seed, int) or isinstance(cid_seed, bool) or not 0 <= cid_seed <= 65535
        ):
            raise NdpiAdapterError("E_RAW_DECODE", "cid_seed must be null or 0..65535")
        return cls(
            instance_id=_require_string(mapping.get("instance_id"), "instance_id", maximum=256),
            local_flow_id=_require_string(mapping.get("local_flow_id"), "local_flow_id", maximum=256),
            tuple=Tuple5.from_mapping(mapping.get("tuple")),
            direction=direction,
            observed_start=_require_utc(observed.get("start"), "observed_at.start"),
            observed_end=_require_utc(observed.get("end"), "observed_at.end"),
            observed_utc=_require_utc(observed.get("utc"), "observed_at.utc"),
            monotonic_ns=monotonic_ns,
            clock_offset_ms=float(clock_offset_ms),
            clock_state=clock_state,
            classification=Classification.from_mapping(
                mapping.get("classification"), allow_missing=not analyzer_available
            ),
            risk_bits=tuple(RiskBit.from_mapping(item) for item in risk_bits_value),
            provenance=NdpiProvenance.from_mapping(mapping.get("provenance")),
            analyzer_available=analyzer_available,
            risk_evaluated=risk_evaluated,
            tls=TlsObservation.from_mapping(mapping.get("tls")),
            quic=QuicObservation.from_mapping(mapping.get("quic")),
            source_path=source_path,
            record_line=record_line,
            byte_offset=byte_offset,
            raw_sha256=_require_sha256(raw_sha256, "raw_sha256"),
            rotation_state=rotation_state,
            rotation_id=rotation_id,
            cid_seed=cid_seed,
        )

    def observed_at(self) -> dict[str, Any]:
        return {
            "start": self.observed_start,
            "end": self.observed_end,
            "utc": self.observed_utc,
            "monotonic_ns": self.monotonic_ns,
            "clock_offset_ms": self.clock_offset_ms,
            "precision": "microsecond",
        }

    def raw_ref(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "record_line": self.record_line,
            "byte_offset": self.byte_offset,
            "raw_sha256": self.raw_sha256,
            "rotation_id": self.rotation_id,
            "rotation_state": self.rotation_state,
        }
