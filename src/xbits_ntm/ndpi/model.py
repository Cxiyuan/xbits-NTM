"""Typed input records for the independent nDPI exporter."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_FLOOR
from typing import Any, Mapping

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.risk import (
    CONFIDENCE_CODES,
    CONFIDENCE_ENUM,
    RISK_BITS_BY_SHORTNAME,
    RISK_DEFAULT_SEVERITY,
    RISK_SHORTNAMES,
    risk_bitmap_hex,
)


SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
PROTOCOLS = frozenset({"tcp", "udp", "icmp", "sctp", "other"})
DIRECTIONS = frozenset({"client_to_server", "server_to_client", "unknown"})
ROTATION_STATES = frozenset({"not_rotated", "rotated", "unknown"})
CLOCK_STATES = frozenset({"ok", "skew", "unknown"})
NDPI_MAX_KNOWN_PROTOCOL_ID = 490
RAW_HINT_LEGACY_TOP_KEYS = frozenset({"classification", "tuple", "observed_at", "risk_bits", "rotation"})
RAW_HINT_LEGACY_NDPI_KEYS = frozenset({"proto", "proto_app", "proto_master", "proto_app_by_port", "model_version"})
BITMAP_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")


def _epoch_seconds_to_utc_micros(value: Any, label: str) -> str:
    if isinstance(value, bool) or value is None:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be epoch seconds")
    try:
        seconds = Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be epoch seconds") from exc
    if not seconds.is_finite():
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} must be finite epoch seconds")
    micros = int((seconds * Decimal(1_000_000)).to_integral_value(rounding=ROUND_FLOOR))
    whole, frac = divmod(micros, 1_000_000)
    try:
        moment = datetime.fromtimestamp(whole, tz=timezone.utc).replace(microsecond=frac)
    except (OverflowError, OSError, ValueError) as exc:
        raise NdpiAdapterError("E_RAW_DECODE", f"{label} is outside the supported timestamp range") from exc
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_risk_bits_from_hint(
    risk: Mapping[str, Any], provenance: "NdpiProvenance"
) -> tuple[tuple["RiskBit", ...], str]:
    """Parse ndpi.risk from the ndpi.json.v6 raw hint shape (fail-closed)."""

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
            item = detail.get(key)
            if item is not None and (
                not isinstance(item, int) or isinstance(item, bool) or not 0 <= item <= 65535
            ):
                raise NdpiAdapterError("E_RAW_DECODE", f"ndpi.risk.details.{name}.{key} must be 0..65535")
            scores[key] = item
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
        legacy = sorted(RAW_HINT_LEGACY_NDPI_KEYS & set(mapping))
        if legacy:
            raise NdpiAdapterError(
                "E_RAW_DECODE",
                "legacy nDPI field names are rejected before event: " + ", ".join(legacy),
            )

        if all(
            mapping.get(key) is None
            for key in (
                "master_protocol", "application", "protocol_by_port", "category",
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

        application_id_raw = mapping.get("application_id")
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
            master_protocol=_optional_string(mapping.get("master_protocol"), "classification.master_protocol", maximum=128),
            application=_optional_string(mapping.get("application"), "classification.application", maximum=128),
            protocol_by_port=_optional_string(mapping.get("protocol_by_port"), "classification.protocol_by_port", maximum=128),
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
    """One ndpi.json.v6 raw hint record (incremental Z8 fields; no legacy shape)."""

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
    flow: Mapping[str, Any] | None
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
        mapping = _require_mapping(value, "ndpi.json.v6 raw hint")
        legacy_top = sorted(RAW_HINT_LEGACY_TOP_KEYS & set(mapping))
        if legacy_top:
            raise NdpiAdapterError(
                "E_RAW_DECODE",
                "legacy ExporterRecord shape is rejected; use ndpi.json.v6 raw hint (received legacy keys: "
                + ", ".join(legacy_top)
                + ")",
            )
        required_top = ("flow_id", "src_ip", "dest_ip", "src_port", "dst_port", "proto", "first_seen", "last_seen", "ndpi", "provenance")
        missing_top = [key for key in required_top if key not in mapping]
        if missing_top:
            raise NdpiAdapterError(
                "E_RAW_DECODE",
                "ndpi.json.v6 raw hint is missing keys: " + ", ".join(missing_top),
            )
        ndpi = _require_mapping(mapping.get("ndpi"), "ndpi")
        legacy_ndpi = sorted(RAW_HINT_LEGACY_NDPI_KEYS & set(ndpi))
        if legacy_ndpi:
            raise NdpiAdapterError(
                "E_RAW_DECODE",
                "legacy nDPI field names are rejected before event: " + ", ".join(legacy_ndpi),
            )
        flow_id = mapping.get("flow_id")
        if isinstance(flow_id, bool) or not isinstance(flow_id, (int, str)):
            raise NdpiAdapterError("E_RAW_DECODE", "flow_id must be an integer or string")
        flow_id_text = str(flow_id)
        if not flow_id_text:
            raise NdpiAdapterError("E_RAW_DECODE", "flow_id is empty")
        proto_raw = mapping.get("proto")
        if not isinstance(proto_raw, str) or not proto_raw:
            raise NdpiAdapterError("E_RAW_DECODE", "proto is required")
        proto_map = {
            "TCP": "tcp",
            "UDP": "udp",
            "SCTP": "sctp",
            "ICMP": "icmp",
            "ICMPV6": "icmp",
            "ICMP6": "icmp",
            "OTHER": "other",
        }
        protocol = proto_map.get(proto_raw.upper())
        if protocol is None:
            protocol = proto_raw.lower()
            if protocol not in PROTOCOLS:
                raise NdpiAdapterError("E_RAW_DECODE", f"unsupported raw hint proto {proto_raw!r}")
        src_ip = _require_string(mapping.get("src_ip"), "src_ip", maximum=128)
        dst_ip = _require_string(mapping.get("dest_ip"), "dest_ip", maximum=128)
        try:
            ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)
        except ValueError as exc:
            raise NdpiAdapterError("E_RAW_DECODE", f"raw hint tuple contains an invalid IP address: {exc}") from exc
        src_port = _require_port(mapping.get("src_port"), "src_port")
        dst_port = _require_port(mapping.get("dst_port"), "dst_port")
        icmp_type = _require_icmp_byte(mapping.get("icmp_type"), "icmp_type")
        icmp_code = _require_icmp_byte(mapping.get("icmp_code"), "icmp_code")
        protocol_number = mapping.get("protocol_number")
        if protocol_number is not None:
            if not isinstance(protocol_number, int) or isinstance(protocol_number, bool) or not 0 <= protocol_number <= 255:
                raise NdpiAdapterError("E_RAW_DECODE", "protocol_number must be null or 0..255")
        direction = mapping.get("direction", "client_to_server")
        if direction not in DIRECTIONS:
            raise NdpiAdapterError("E_RAW_DECODE", f"direction must be one of {sorted(DIRECTIONS)}")
        start = _epoch_seconds_to_utc_micros(mapping.get("first_seen"), "first_seen")
        end = _epoch_seconds_to_utc_micros(mapping.get("last_seen"), "last_seen")
        if end < start:
            raise NdpiAdapterError("E_RAW_DECODE", "last_seen cannot precede first_seen")
        monotonic_ns = mapping.get("monotonic_ns", 0)
        if not isinstance(monotonic_ns, int) or isinstance(monotonic_ns, bool) or monotonic_ns < 0:
            raise NdpiAdapterError("E_RAW_DECODE", "monotonic_ns must be a nonnegative integer")
        clock_offset_ms = mapping.get("clock_offset_ms", 0.0)
        if not isinstance(clock_offset_ms, (int, float)) or isinstance(clock_offset_ms, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "clock_offset_ms must be a number")
        clock_state = mapping.get("clock_state", "unknown")
        if clock_state not in CLOCK_STATES:
            raise NdpiAdapterError("E_RAW_DECODE", f"clock_state must be one of {sorted(CLOCK_STATES)}")
        analyzer_available = mapping.get("analyzer_available", True)
        if not isinstance(analyzer_available, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "analyzer_available must be boolean")
        evaluation_completed = mapping.get("evaluation_completed", True)
        if not isinstance(evaluation_completed, bool):
            raise NdpiAdapterError("E_RAW_DECODE", "evaluation_completed must be boolean")
        provenance = NdpiProvenance.from_mapping(mapping.get("provenance"))
        classification = Classification.from_mapping(ndpi, allow_missing=not analyzer_available)
        risk_mapping = ndpi.get("risk")
        if risk_mapping is not None and not isinstance(risk_mapping, Mapping):
            raise NdpiAdapterError("E_RAW_DECODE", "ndpi.risk must be an object")
        risk_present = isinstance(risk_mapping, Mapping) and any(
            key in risk_mapping for key in ("bitmap", "bits", "bit_ids", "details")
        )
        if analyzer_available and risk_present and evaluation_completed:
            risk_bits, _ = parse_risk_bits_from_hint(risk_mapping, provenance)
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
        flow_mapping = ndpi.get("flow")
        if flow_mapping is not None and not isinstance(flow_mapping, Mapping):
            raise NdpiAdapterError("E_RAW_DECODE", "ndpi.flow must be an object")
        cid_seed = mapping.get("cid_seed")
        if cid_seed is not None and (
            not isinstance(cid_seed, int) or isinstance(cid_seed, bool) or not 0 <= cid_seed <= 65535
        ):
            raise NdpiAdapterError("E_RAW_DECODE", "cid_seed must be null or 0..65535")
        instance_id = mapping.get("instance_id", "ndpi")
        if not isinstance(instance_id, str) or not instance_id or len(instance_id) > 256:
            raise NdpiAdapterError("E_RAW_DECODE", "instance_id must be a non-empty string")
        return cls(
            instance_id=instance_id,
            local_flow_id=flow_id_text,
            tuple=Tuple5(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                protocol_number=protocol_number,
                icmp_type=icmp_type,
                icmp_code=icmp_code,
            ),
            direction=direction,
            observed_start=start,
            observed_end=end,
            observed_utc=end,
            monotonic_ns=monotonic_ns,
            clock_offset_ms=float(clock_offset_ms),
            clock_state=clock_state,
            classification=classification,
            risk_bits=risk_bits,
            provenance=provenance,
            analyzer_available=analyzer_available,
            risk_evaluated=risk_evaluated,
            tls=tls,
            quic=quic,
            flow=flow_mapping if isinstance(flow_mapping, Mapping) else None,
            source_path=source_path,
            record_line=record_line,
            byte_offset=byte_offset,
            raw_sha256=_require_sha256(raw_sha256, "raw_sha256"),
            rotation_state="not_rotated",
            rotation_id=None,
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
