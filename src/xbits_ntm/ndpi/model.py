"""Typed input records for the independent nDPI exporter."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

from xbits_ntm.ndpi.errors import NdpiAdapterError


SHA256_RE = re.compile(r"^(?!0{64}$)[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
PROTOCOLS = frozenset({"tcp", "udp", "icmp", "sctp", "other"})
DIRECTIONS = frozenset({"client_to_server", "server_to_client", "unknown"})
ROTATION_STATES = frozenset({"not_rotated", "rotated", "unknown"})
CLOCK_STATES = frozenset({"ok", "skew", "unknown"})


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


@dataclass(frozen=True)
class RiskBit:
    name: str
    version: str
    evidence: str
    bit: int | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "RiskBit":
        mapping = _require_mapping(value, "risk_bits[]")
        bit = mapping.get("bit")
        if bit is not None and (not isinstance(bit, int) or isinstance(bit, bool) or not 0 <= bit <= 63):
            raise NdpiAdapterError("E_RAW_DECODE", "risk_bits[].bit must be null or 0..63")
        return cls(
            name=_require_string(mapping.get("name"), "risk_bits[].name", maximum=128),
            version=_require_string(mapping.get("version"), "risk_bits[].version", maximum=128),
            evidence=_require_string(mapping.get("evidence"), "risk_bits[].evidence", maximum=1024),
            bit=bit,
        )

    def to_mapping(self) -> dict[str, Any]:
        value: dict[str, Any] = {"name": self.name, "version": self.version, "evidence": self.evidence}
        if self.bit is not None:
            value["bit"] = self.bit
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
    proto_master: str
    proto_app: str
    proto_app_by_port: str
    category: str
    confidence: float | None = None

    @classmethod
    def from_mapping(cls, value: Any) -> "Classification":
        mapping = _require_mapping(value, "classification")
        confidence = mapping.get("confidence")
        if confidence is not None:
            if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) or not 0 <= confidence <= 1:
                raise NdpiAdapterError("E_RAW_DECODE", "classification.confidence must be null or 0..1")
            confidence = float(confidence)
        return cls(
            proto_master=_require_string(mapping.get("proto_master"), "classification.proto_master", maximum=128),
            proto_app=_require_string(mapping.get("proto_app"), "classification.proto_app", maximum=128),
            proto_app_by_port=_require_string(
                mapping.get("proto_app_by_port"), "classification.proto_app_by_port", maximum=128
            ),
            category=_require_string(mapping.get("category"), "classification.category", maximum=128),
            confidence=confidence,
        )

    def to_mapping(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "proto_master": self.proto_master,
            "proto_app": self.proto_app,
            "proto_app_by_port": self.proto_app_by_port,
            "category": self.category,
        }
        if self.confidence is not None:
            value["confidence"] = self.confidence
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
        risk_bits_value = mapping.get("risk_bits", [])
        if not isinstance(risk_bits_value, list):
            raise NdpiAdapterError("E_RAW_DECODE", "risk_bits must be an array")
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
            classification=Classification.from_mapping(mapping.get("classification")),
            risk_bits=tuple(RiskBit.from_mapping(item) for item in risk_bits_value),
            provenance=NdpiProvenance.from_mapping(mapping.get("provenance")),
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
