"""Authority-bounded mapping from Zeek records to contract fields."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .authority import FieldRegistry, build_field_state
from .errors import ZeekContractError
from .model import FieldState, ZeekRecord
from .smb import smb_identity_from_record

_MAPPINGS: Mapping[str, tuple[tuple[str, str], ...]] = {
    "conn": (
        ("ts", "conn.ts"),
        ("uid", "conn.uid"),
        ("id.orig_h", "conn.id_orig_h"),
        ("id.orig_p", "conn.id_orig_p"),
        ("id.resp_h", "conn.id_resp_h"),
        ("id.resp_p", "conn.id_resp_p"),
        ("proto", "conn.proto"),
        ("service", "conn.service"),
        ("duration", "conn.duration"),
        ("orig_bytes", "conn.orig_bytes"),
        ("resp_bytes", "conn.resp_bytes"),
        ("conn_state", "conn.conn_state"),
        ("missed_bytes", "conn.missed_bytes"),
        ("history", "conn.history"),
        ("orig_pkts", "conn.orig_pkts"),
        ("resp_pkts", "conn.resp_pkts"),
        ("community_id", "conn.community_id"),
    ),
    "ssl": (
        ("server_name", "tls.sni"),
        ("version", "tls.version"),
        ("cipher", "tls.cipher"),
        ("next_protocol", "tls.next_protocol"),
        ("established", "tls.established"),
        ("resumed", "tls.resumed"),
    ),
    "x509": (
        ("certificate.subject", "tls.cert.subject"),
        ("certificate.issuer", "tls.cert.issuer"),
        ("certificate.not_valid_before", "tls.cert.not_before"),
        ("certificate.not_valid_after", "tls.cert.not_after"),
        ("fingerprint", "tls.cert.fingerprint_sha256"),
        ("basic_constraints.ca", "tls.cert.is_ca"),
        ("san.dns", "tls.san.dns"),
        ("san.ip", "tls.san.ip"),
        ("san.uri", "tls.san.uri"),
        ("san.email", "tls.san.email"),
        ("san.other_fields", "tls.san.other_fields"),
    ),
    "smb_mapping": (
        ("path", "smb.path"),
        ("service", "smb.service"),
        ("native_file_system", "smb.native_file_system"),
        ("share_type", "smb.share_type"),
    ),
    "smb_files": (
        ("action", "smb.action"),
        ("path", "smb.path"),
        ("name", "smb.name"),
        ("size", "smb.size"),
        ("fuid", "smb.fuid"),
    ),
    "smtp": (
        ("mailfrom", "smtp.mailfrom"),
        ("rcptto", "smtp.rcptto"),
        ("helo", "smtp.helo"),
        ("subject", "smtp.subject"),
    ),
    "ftp": (
        ("command", "ftp.command"),
        ("arg", "ftp.arg"),
        ("user", "ftp.user"),
        ("reply_code", "ftp.reply_code"),
    ),
    "kerberos": (
        ("client", "kerberos.client"),
        ("service", "kerberos.service"),
        ("success", "kerberos.success"),
        ("error_msg", "kerberos.error_msg"),
        ("preauth", "kerberos.preauth"),
        ("cipher", "kerberos.cipher"),
    ),
    "http": (
        ("method", "http.method"),
        ("host", "http.host"),
        ("uri", "http.uri"),
        ("status_code", "http.status_code"),
        ("user_agent", "http.user_agent"),
    ),
    "dns": (
        ("query", "dns.query"),
        ("qtype_name", "dns.qtype_name"),
        ("rcode_name", "dns.rcode_name"),
        ("answers", "dns.answers"),
    ),
}

# These are explicitly Suricata-owned.  Seeing them in Zeek is not an error in
# the log, but the adapter must never promote them to authoritative fields.
_SURICATA_OWNED = {
    "ssl": ("ja3", "ja3s", "ja4", "client_alpns", "server_alpns", "client_alpn", "server_alpn"),
}


@dataclass(frozen=True)
class MappedRecord:
    log_path: str
    uid: str | None
    fields: Mapping[str, FieldState]
    refused_fields: tuple[str, ...]
    health_reason_codes: tuple[str, ...]
    mapping_error: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "log_path": self.log_path,
            "uid": self.uid,
            "fields": {name: state.to_json() for name, state in sorted(self.fields.items())},
            "refused_fields": list(self.refused_fields),
            "health_reason_codes": list(self.health_reason_codes),
            "mapping_error": self.mapping_error,
        }


def normalize_log_path(log_path: str) -> str:
    if not isinstance(log_path, str):
        raise ZeekContractError("Zeek log path must be a string")
    parts = [part for part in log_path.replace("\\", "/").split("/") if part not in ("", ".")]
    name = parts[-1] if parts else ""
    if name.endswith(".log"):
        name = name[:-4]
    return name


def mapping_table() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for log_path in sorted(_MAPPINGS):
        for source, target in _MAPPINGS[log_path]:
            rows.append({"log_path": log_path, "source_field": source, "target_field": target})
    return rows


def refused_authority_fields(log_path: str, record: ZeekRecord) -> tuple[str, ...]:
    normalized = normalize_log_path(log_path)
    refused = []
    for name in _SURICATA_OWNED.get(normalized, ()):
        if record.get(name) is not None:
            refused.append(name)
    return tuple(refused)


def _non_present(
    registry: FieldRegistry,
    target: str,
    *,
    log_path: str,
    source_field: str,
    loss_window_pct: float | None = None,
) -> FieldState:
    normalized = normalize_log_path(log_path)
    if target == "tls.sni":
        return build_field_state(
            registry,
            target,
            state="absent",
            source="zeek",
            reason_code="R_NO_SNI",
            loss_window_pct=None,
        )
    if target.startswith("tls.cert.") or target.startswith("tls.san."):
        return build_field_state(
            registry,
            target,
            state="not_observed",
            source="zeek",
            reason_code="R_DERIVED_UNAVAILABLE",
            loss_window_pct=loss_window_pct,
        )
    if target.startswith("tls."):
        reason = "R_NO_HANDSHAKE" if normalized in {"ssl", "x509"} else "R_ENGINE_UNAVAILABLE"
        return build_field_state(
            registry,
            target,
            state="not_observed",
            source="zeek",
            reason_code=reason,
            loss_window_pct=loss_window_pct,
        )
    if target == "kerberos.preauth":
        return build_field_state(
            registry,
            target,
            state="not_observed",
            source="zeek",
            reason_code="R_KRB_PREAUTH_OFF",
            loss_window_pct=loss_window_pct,
        )
    return build_field_state(
        registry,
        target,
        state="not_observed",
        source="zeek",
        reason_code="R_ENGINE_UNAVAILABLE",
        loss_window_pct=loss_window_pct,
    )


def _present_value(value: Any) -> Any:
    if isinstance(value, str) and value == "":
        return None
    if isinstance(value, list) and not value:
        return None
    return value


def map_record(
    log_path: str,
    record: ZeekRecord,
    registry: FieldRegistry,
    *,
    loss_window_pct: float | None = None,
) -> MappedRecord:
    """Map a decoded row without extending engine authority."""

    normalized = normalize_log_path(log_path)
    if normalized not in _MAPPINGS and normalized not in {"smb_mapping", "smb_files"}:
        raise ZeekContractError(f"unsupported Zeek log {normalized!r}")
    fields: dict[str, FieldState] = {}
    if normalized in {"smb_mapping", "smb_files"}:
        fields.update(smb_identity_from_record(registry, record.values))
    elif normalized == "ssl":
        for name in _SURICATA_OWNED["ssl"]:
            if record.get(name) is not None:
                # Refuse, never map.
                pass
    for source_field, target in _MAPPINGS.get(normalized, ()):
        value = _present_value(record.get(source_field))
        if normalized == "smb_mapping" and target in {"smb.path", "smb.service"}:
            # smb_identity_from_record already maps the common SMB fields.
            pass
        if value is None:
            # The frozen registry declares ``tls.san.*`` as scalar-array only.
            # A non-present value would be a scalar null, which the validator
            # rejects as a value-kind mismatch, so the field is omitted rather
            # than emitted with an illegal shape.
            if target.startswith("tls.san."):
                continue
            fields[target] = _non_present(
                registry,
                target,
                log_path=normalized,
                source_field=source_field,
                loss_window_pct=loss_window_pct,
            )
        else:
            fields[target] = build_field_state(
                registry,
                target,
                value=value,
                source="zeek",
            )
    refused = refused_authority_fields(normalized, record)
    health = []
    if refused:
        health.append("R_ENGINE_UNAVAILABLE")
    uid = record.get("uid")
    return MappedRecord(
        log_path=normalized,
        uid=uid if isinstance(uid, str) and uid else None,
        fields=fields,
        refused_fields=refused,
        health_reason_codes=tuple(health),
    )
