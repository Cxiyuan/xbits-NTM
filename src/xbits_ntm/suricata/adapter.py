"""Convert Suricata EVE records into frozen FactDraft boundary objects."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

from .contract import ContractIdentity
from .errors import FieldAuthorityError, SuricataAdapterError, SuricataMappingError
from .eve import EveLine, read_eve, read_eve_text
from .fields import FieldRegistryIndex, assert_tls_fingerprint_authority
from .rules import RuleIdentityIndex
from .types import (
    PROTOCOLS,
    MappedEveResult,
    ParseFailure,
    ProtocolObservation,
    SignatureHit,
    normalize_eve_direction,
    parse_utc_microseconds,
    stable_draft_id,
    utc_microseconds,
)

COMMUNITY_ID_RE = re.compile(r"^1:[A-Za-z0-9+/]{27}=$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True)
class SuricataRunContext:
    run_marker: str
    cid_seed: int
    rule_set_id: str
    load_set_sha256: str
    enabled_list_sha256: str
    instance_id: str
    engine_version: str
    binary_sha256: str
    config_sha256: str
    app_counters_observed: bool = False
    kernel_counters_observed: bool = False

    def validate(self) -> None:
        if not self.run_marker:
            raise SuricataAdapterError("run_marker is required")
        if not 0 <= int(self.cid_seed) <= 65535:
            raise SuricataAdapterError("cid_seed must be in 0..65535")
        for name in ("rule_set_id", "instance_id", "engine_version"):
            if not getattr(self, name):
                raise SuricataAdapterError(f"{name} is required")
        for name in ("load_set_sha256", "enabled_list_sha256", "binary_sha256", "config_sha256"):
            value = getattr(self, name)
            if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None or value == "0" * 64:
                raise SuricataAdapterError(f"{name} must be a non-zero lowercase SHA-256")
        for name in ("app_counters_observed", "kernel_counters_observed"):
            if not isinstance(getattr(self, name), bool):
                raise SuricataAdapterError(f"{name} must be a boolean")


def _qualified(prefix: str, version: str) -> str:
    return version if version.startswith(prefix + "/") else f"{prefix}/{version}"


def _fingerprint(value: Any) -> str | None:
    if isinstance(value, dict):
        candidate = value.get("hash")
        return candidate if isinstance(candidate, str) and candidate else None
    if isinstance(value, str) and value:
        return value
    return None


def _string_list(value: Any) -> list[str] | None:
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, list):
        items = [item for item in value if isinstance(item, str) and item]
        if items:
            unique: list[str] = []
            for item in items:
                if item not in unique:
                    unique.append(item)
            return unique
    return None


class SuricataAdapter:
    """Map EVE alerts and protocol records without inventing evidence."""

    def __init__(
        self,
        context: SuricataRunContext,
        contract: ContractIdentity,
        rules: RuleIdentityIndex,
        *,
        field_index: FieldRegistryIndex | None = None,
    ) -> None:
        context.validate()
        self.context = context
        self.contract = contract
        self.rules = rules
        self.field_index = field_index or FieldRegistryIndex(contract.field_registry)
        if contract.module_objects_schema is None:
            raise SuricataAdapterError("contract identity must include the frozen module-objects schema")
        self._draft_validator = Draft202012Validator(contract.module_objects_schema)

    # -- shared projections -------------------------------------------------

    def _producer(self) -> dict[str, Any]:
        return {
            "engine": "suricata",
            "engine_version": self.context.engine_version,
            "instance_id": self.context.instance_id,
            "binary_sha256": self.context.binary_sha256,
            "config_sha256": self.context.config_sha256,
        }

    def _provenance(self) -> dict[str, Any]:
        return {
            "reason_registry_version": _qualified("xbits.reason-codes", self.contract.reason_registry_version),
            "field_registry_version": _qualified("xbits.field-registry", self.contract.field_registry_version),
            "rule_set_id": self.context.rule_set_id,
            "enabled_list_sha256": self.context.enabled_list_sha256,
            "load_set_sha256": self.context.load_set_sha256,
            "effective_at": None,
            "ca_bundle_date": None,
            "risk_bitmap_version": None,
            "model_version": None,
            "reason_registry_sha256": self.contract.reason_registry_sha256,
            "field_registry_sha256": self.contract.field_registry_sha256,
        }

    def _raw_ref(self, line: EveLine) -> dict[str, Any]:
        return {
            "source_path": line.source,
            "record_line": line.line_no,
            "byte_offset": line.byte_offset,
            "raw_sha256": line.raw_sha256,
            "rotation_id": None,
            "rotation_state": "not_rotated",
        }

    def _tuple(self, eve: Mapping[str, Any]) -> dict[str, Any]:
        src_ip = eve.get("src_ip")
        dst_ip = eve.get("dest_ip", eve.get("dst_ip"))
        if not isinstance(src_ip, str) or not src_ip or not isinstance(dst_ip, str) or not dst_ip:
            raise SuricataMappingError("event has no complete five-tuple")
        protocol = str(eve.get("proto", "other")).lower()
        if protocol not in PROTOCOLS:
            protocol = "other"
        src_port = eve.get("src_port")
        dst_port = eve.get("dest_port", eve.get("dst_port"))
        for name, value in (("src_port", src_port), ("dest_port", dst_port)):
            if value is not None and (not isinstance(value, int) or not 0 <= value <= 65535):
                raise SuricataMappingError(f"{name} is not a valid port")
        return {
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
        }

    def _observed_and_flow_time(self, eve: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
        timestamp = eve.get("timestamp")
        if not isinstance(timestamp, str):
            raise SuricataMappingError("event has no timestamp")
        event_time = utc_microseconds(timestamp)
        flow = eve.get("flow")
        flow = flow if isinstance(flow, Mapping) else {}
        flow_start_raw = flow.get("start")
        flow_end_raw = flow.get("end")
        try:
            flow_start = utc_microseconds(flow_start_raw) if isinstance(flow_start_raw, str) else event_time
            flow_end = utc_microseconds(flow_end_raw) if isinstance(flow_end_raw, str) else event_time
        except ValueError as exc:
            raise SuricataMappingError(str(exc)) from exc
        if parse_utc_microseconds(flow_start) > parse_utc_microseconds(flow_end):
            raise SuricataMappingError("flow.start is after flow.end")
        observed_start = min(flow_start, event_time)
        observed_end = max(flow_end, event_time)
        observed = {
            "start": observed_start,
            "end": observed_end,
            "utc": observed_end,
            "monotonic_ns": 0,
            "clock_offset_ms": 0.0,
            "precision": "microsecond",
        }
        return observed, {"start": flow_start, "end": flow_end}

    def _correlation(
        self,
        eve: Mapping[str, Any],
        tuple_value: Mapping[str, Any],
        *,
        require_explicit_direction: bool = False,
    ) -> dict[str, Any]:
        community_id = eve.get("community_id")
        if community_id is not None and (not isinstance(community_id, str) or COMMUNITY_ID_RE.fullmatch(community_id) is None):
            raise SuricataMappingError("community_id is not a canonical Community ID v1 string")
        raw_direction = eve.get("direction")
        if raw_direction is None and isinstance(eve.get("flow"), Mapping):
            raw_direction = eve["flow"].get("direction")
        direction = normalize_eve_direction(raw_direction)
        if require_explicit_direction and direction not in {"client_to_server", "server_to_client"}:
            raise SuricataMappingError(
                "alert direction must be client_to_server or server_to_client after EVE normalization "
                f"(got {raw_direction!r})"
            )
        flow_id = eve.get("flow_id")
        local_flow_id = str(flow_id) if isinstance(flow_id, (int, str)) and str(flow_id) else None
        cid_split = eve.get("cid_split")
        if cid_split not in {"none", "cross_domain", "unknown"}:
            cid_split = "unknown"
        level = "L1" if community_id is not None else "L2"
        return {
            "level": level,
            "algorithm": "community-id-v1",
            "seed": self.context.cid_seed,
            "community_id_source": "suricata_native",
            "community_id": community_id,
            "direction": direction,
            "tuple": dict(tuple_value),
            "instance_id": self.context.instance_id,
            "local_flow_id": local_flow_id,
            "cid_split": cid_split,
            "level_reason": "community_id_match" if level == "L1" else "tuple_time_overlap",
            "time_delta_ms": None if level == "L1" else 0,
        }

    def _evidence_key(self, eve: Mapping[str, Any], correlation: Mapping[str, Any], flow_time: Mapping[str, str]) -> dict[str, Any]:
        local_flow_id = correlation["local_flow_id"]
        if correlation["community_id"] is None and local_flow_id is None:
            raise SuricataMappingError("evidence_key needs a community_id or local_flow_id")
        return {
            "run_marker": self.context.run_marker,
            "community_id": correlation["community_id"],
            "cid_seed": correlation["seed"],
            "direction": correlation["direction"],
            "flow_time": dict(flow_time),
            "local_flow_id": local_flow_id,
        }

    def _health(self, *, evidence_status: str) -> dict[str, Any]:
        if self.context.app_counters_observed and self.context.kernel_counters_observed:
            loss_domain: str = "none"
            loss_window_pct: int | None = 0
        else:
            loss_domain = "unknown"
            loss_window_pct = None
        return {
            "loss_domain": loss_domain,
            "loss_window_pct": loss_window_pct,
            "engine_state": "RUNNING",
            "clock_state": "ok",
            "evidence_status": evidence_status,
            "reason_codes": [],
        }

    # -- field projection ---------------------------------------------------

    def _add_field(self, fields: dict[str, Mapping[str, Any]], name: str, value: Any, source: str = "suricata") -> None:
        if value is None:
            return
        if isinstance(value, str) and not value:
            return
        if isinstance(value, list) and not value:
            return
        assert_tls_fingerprint_authority(name, source)
        fields[name] = self.field_index.make_present(name, value, source)

    def _map_fields(self, eve: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
        fields: dict[str, Mapping[str, Any]] = {}
        tls = eve.get("tls")
        if isinstance(tls, Mapping):
            self._add_field(fields, "tls.sni", tls.get("sni"))
            self._add_field(fields, "tls.version", tls.get("version"))
            self._add_field(fields, "tls.cipher", tls.get("cipher"))
            self._add_field(fields, "tls.next_protocol", tls.get("next_protocol"))
            self._add_field(fields, "tls.ja3", _fingerprint(tls.get("ja3")))
            self._add_field(fields, "tls.ja3s", _fingerprint(tls.get("ja3s")))
            self._add_field(fields, "tls.ja4", _fingerprint(tls.get("ja4")))
            self._add_field(fields, "tls.client_alpns", _string_list(tls.get("client_alpns")))
            self._add_field(fields, "tls.server_alpns", _string_list(tls.get("server_alpns")))
        http = eve.get("http")
        if isinstance(http, Mapping):
            self._add_field(fields, "http.method", http.get("http_method", http.get("method")))
            self._add_field(fields, "http.host", http.get("hostname", http.get("host")))
            self._add_field(fields, "http.uri", http.get("url", http.get("uri")))
            self._add_field(fields, "http.user_agent", http.get("http_user_agent", http.get("user_agent")))
            self._add_field(fields, "http.status", http.get("status"))
        dns = eve.get("dns")
        if isinstance(dns, Mapping):
            self._add_field(fields, "dns.query", dns.get("rrname", dns.get("query")))
            self._add_field(fields, "dns.rrtype", dns.get("rrtype", dns.get("type")))
            self._add_field(fields, "dns.rcode", dns.get("rcode"))
        return fields

    # -- mapping ------------------------------------------------------------

    def _validate_draft(self, draft: Mapping[str, Any]) -> None:
        errors = sorted(self._draft_validator.iter_errors(draft), key=lambda error: list(error.path))
        if not errors:
            return
        first = errors[0]
        location = "/".join(str(part) for part in first.path) or "<root>"
        raise SuricataMappingError(
            f"draft violates the frozen module-objects schema at {location}: {first.message}"
        )

    def map_alert(self, line: EveLine) -> SignatureHit:
        eve = line.value
        if eve.get("event_type") != "alert":
            raise SuricataMappingError("map_alert requires an EVE alert event")
        alert = eve.get("alert")
        if not isinstance(alert, Mapping):
            raise SuricataMappingError("alert event has no alert object")
        sid = alert.get("signature_id")
        rev = alert.get("rev")
        if not isinstance(sid, int) or sid <= 0 or not isinstance(rev, int) or rev <= 0:
            raise SuricataMappingError("alert event has no positive sid/rev")
        identity = self.rules.lookup(sid, rev)
        if identity is None:
            raise SuricataMappingError(f"no loaded rule identity for sid={sid} rev={rev}")
        if identity.action not in {"alert", "drop", "reject"}:
            raise SuricataMappingError(f"rule action {identity.action!r} cannot produce a signature hit")
        tuple_value = self._tuple(eve)
        observed_at, flow_time = self._observed_and_flow_time(eve)
        correlation = self._correlation(eve, tuple_value, require_explicit_direction=True)
        evidence_key = self._evidence_key(eve, correlation, flow_time)
        flow_id = eve.get("flow_id")
        timestamp = eve.get("timestamp")
        draft_id = stable_draft_id(
            "signature_hit",
            self.context.run_marker,
            line.source,
            line.line_no,
            flow_id,
            sid,
            rev,
            timestamp,
        )
        severity = alert.get("severity")
        return SignatureHit(
            draft_id=draft_id,
            sid=sid,
            rev=rev,
            action=identity.action,
            noalert=identity.noalert,
            rule_set_id=self.context.rule_set_id,
            enabled_list_sha256=self.context.enabled_list_sha256,
            load_set_sha256=self.context.load_set_sha256,
            signature=alert.get("signature") if isinstance(alert.get("signature"), str) else identity.message,
            category=alert.get("category") if isinstance(alert.get("category"), str) else None,
            severity=severity if isinstance(severity, int) else None,
            producer=self._producer(),
            observed_at=observed_at,
            correlation=correlation,
            fields=self._map_fields(eve),
            evidence_key=evidence_key,
            provenance=self._provenance(),
            health=self._health(evidence_status="pending"),
            raw_ref=self._raw_ref(line),
        )

    def map_protocol_observation(self, line: EveLine) -> ProtocolObservation | None:
        eve = line.value
        event_type = eve.get("event_type")
        if event_type not in {"tls", "http", "dns"}:
            return None
        fields = self._map_fields(eve)
        if not fields:
            return None
        tuple_value = self._tuple(eve)
        observed_at, flow_time = self._observed_and_flow_time(eve)
        correlation = self._correlation(eve, tuple_value)
        evidence_key = self._evidence_key(eve, correlation, flow_time)
        draft_id = stable_draft_id(
            "protocol_observation",
            self.context.run_marker,
            line.source,
            line.line_no,
            eve.get("flow_id"),
            event_type,
            eve.get("timestamp"),
        )
        return ProtocolObservation(
            draft_id=draft_id,
            producer=self._producer(),
            observed_at=observed_at,
            correlation=correlation,
            fields=fields,
            evidence_key=evidence_key,
            provenance=self._provenance(),
            health=self._health(evidence_status="not_applicable"),
            raw_ref=self._raw_ref(line),
        )

    def map_eve_text(self, text: str, *, source: str = "<memory>") -> MappedEveResult:
        return self._map_read(read_eve_text(text, source=source))

    def map_eve(self, path: Path) -> MappedEveResult:
        return self._map_read(read_eve(path))

    def _map_read(self, read_result: Any) -> MappedEveResult:
        hits: list[SignatureHit] = []
        observations: list[ProtocolObservation] = []
        failures: list[ParseFailure] = list(read_result.parse_failures)
        ignored = 0
        for line in read_result.lines:
            event_type = line.value.get("event_type")
            try:
                if event_type == "alert":
                    hit = self.map_alert(line)
                    self._validate_draft(hit.to_fact_draft())
                    hits.append(hit)
                elif event_type in {"tls", "http", "dns"}:
                    observation = self.map_protocol_observation(line)
                    if observation is None:
                        ignored += 1
                    else:
                        self._validate_draft(observation.to_fact_draft())
                        observations.append(observation)
                else:
                    ignored += 1
            except (SuricataAdapterError, FieldAuthorityError, ValueError) as exc:
                failures.append(ParseFailure(line.source, line.line_no, str(exc), line.raw_sha256, kind="mapping"))
        return MappedEveResult(
            source=read_result.source,
            signature_hits=tuple(hits),
            observations=tuple(observations),
            parse_failures=tuple(failures),
            total_lines=read_result.total_lines,
            ignored_lines=ignored,
        )
