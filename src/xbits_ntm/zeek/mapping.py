"""Authority-bounded mapping from Zeek records to contract fields."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence
from urllib.parse import unquote_plus, urlsplit

from .authority import FieldRegistry, build_field_state
from .errors import ZeekContractError
from .model import FieldState, ZeekRecord, sha256_bytes
from .smb import smb_identity_from_record

# Activity status: field mapping only; no normalizer/event schema change here.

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
        ("next_protocol", "tls.negotiated_alpn"),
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
        ("path", "smb.mapping.path"),
        ("service", "smb.service"),
        ("native_file_system", "smb.native_file_system"),
        ("share_type", "smb.share_type"),
    ),
    "smb_files": (
        ("action", "smb.action"),
        ("path", "smb.file.path"),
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
        ("trans_depth", "http.trans_depth"),
        ("referrer", "http.referrer"),
        ("version", "http.version"),
        ("status_msg", "http.status_msg"),
        ("request_body_len", "http.request_body_len"),
        ("response_body_len", "http.response_body_len"),
        ("orig_mime_types", "http.orig_mime_types"),
        ("resp_mime_types", "http.resp_mime_types"),
    ),
    "dns": (
        ("query", "dns.query"),
        ("qtype_name", "dns.qtype_name"),
        ("rcode_name", "dns.rcode_name"),
        ("answers", "dns.answers"),
    ),
    "capture_loss": (
        ("peer", "capture_loss.peer"),
        ("ts", "capture_loss.ts"),
        ("percent_lost", "capture_loss.loss"),
        ("ts_delta", "capture_loss.intervals"),
        ("gaps", "capture_loss.gaps"),
    ),
    "weird": (
        ("name", "weird.name"),
        ("uid", "weird.conn_uid"),
        ("protocol", "weird.protocol"),
    ),
}

# nDPI owns canonical TLS fingerprints/client ALPNs; Zeek only contributes the
# negotiated single ALPN. Seeing these in Zeek is not an error in the log, but
# the adapter must never promote them to authoritative fields.
_NON_ZEEK_AUTHORITY = {
    "ssl": ("ja3", "ja3s", "ja4", "client_alpns", "server_alpns", "client_alpn", "server_alpn"),
}

_TLS13_VERSIONS = frozenset(
    {"tlsv13", "tlsv1.3", "tls1.3", "tls 1.3", "0x0304", "772"}
)
_TLS13_CERT_FIELDS = (
    "tls.cert.subject",
    "tls.cert.issuer",
    "tls.cert.not_before",
    "tls.cert.not_after",
    "tls.cert.fingerprint_sha256",
    "tls.cert.is_ca",
    "tls.san.dns",
    "tls.san.ip",
    "tls.san.uri",
    "tls.san.email",
    "tls.san.other_fields",
)

_DNS_QTYPE_NAMES = frozenset(
    {
        "A", "NS", "MD", "MF", "CNAME", "SOA", "MB", "MG", "MR", "NULL", "WKS",
        "PTR", "HINFO", "MINFO", "MX", "TXT", "RP", "AFSDB", "X25", "ISDN", "RT",
        "NSAP", "NSAP-PTR", "SIG", "KEY", "PX", "GPOS", "AAAA", "LOC", "NXT",
        "EID", "NIMLOC", "SRV", "ATMA", "NAPTR", "KX", "CERT", "A6", "DNAME",
        "SINK", "OPT", "APL", "DS", "SSHFP", "IPSECKEY", "RRSIG", "NSEC",
        "DNSKEY", "DHCID", "NSEC3", "NSEC3PARAM", "TLSA", "SMIMEA", "HIP",
        "NINFO", "RKEY", "TALINK", "CDS", "CDNSKEY", "OPENPGPKEY", "CSYNC",
        "ZONEMD", "SVCB", "HTTPS", "SPF", "UINFO", "UID", "GID", "UNSPEC",
        "NID", "L32", "L64", "LP", "EUI48", "EUI64", "TKEY", "TSIG", "IXFR",
        "AXFR", "MAILB", "MAILA", "ANY", "URI", "CAA", "AVC", "TA", "DLV",
        "WINS", "WINS-R", "NB", "NBSTAT", "NIMROD",
    }
)
_DNS_RCODE_NAMES = frozenset(
    {
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
        "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "BADVERS",
        "BADSIG", "BADKEY", "BADTIME", "BADMODE", "BADNAME", "BADALG",
        "BADTRUNC", "BADCOOKIE", "RESERVED11", "RESERVED12", "RESERVED13",
        "RESERVED14", "RESERVED15",
    }
)
_SMB_ACTIONS = frozenset(
    {
        "FILE_READ", "FILE_WRITE", "FILE_OPEN", "FILE_CLOSE", "FILE_DELETE",
        "FILE_RENAME", "FILE_SET_ATTRIBUTE", "FILE_SET_ATTRIBUTES",
        "PIPE_READ", "PIPE_WRITE", "PIPE_OPEN", "PIPE_CLOSE",
        "PRINT_READ", "PRINT_WRITE", "PRINT_OPEN", "PRINT_CLOSE",
    }
)

_HTTP_REQUIRED_ORDER = (
    "method",
    "host",
    "uri_path",
    "uri",
    "version",
    "trans_depth",
    "user_agent",
    "referrer",
    "request_body_len",
    "orig_mime_types",
    "query.names",
    "auth.scheme",
    "auth.present",
    "auth.length",
    "auth.realm",
    "username",
    "session_id",
    "cookie.names",
    "body.request.sha256",
    "body.request.size",
    "body.request.content_type",
    "body.request.wire_sha256",
    "body.request.wire_size",
    "body.request.truncated",
    "body.request.encoding",
    "body.request.upload_state",
    "body.response.sha256",
    "body.response.size",
    "body.response.content_type",
    "body.response.wire_sha256",
    "body.response.wire_size",
    "body.response.truncated",
    "body.response.encoding",
    "body.response.upload_state",
    "status_code",
    "status_msg",
    "response_body_len",
    "resp_mime_types",
    "server",
    "www_authenticate",
    "set_cookie.names",
    "header.names.request",
    "header.names.response",
)

_HTTP_CREDENTIAL_QUERY_MARKERS = frozenset(
    {
        "token", "secret", "password", "passwd", "pwd", "api_key", "api-key",
        "apikey", "access_key", "access-key", "auth", "authorization", "session",
        "sessionid", "session_id", "credential", "credentials", "signature", "sig", "key",
    }
)
_HTTP_CREDENTIAL_QUERY_FRAGMENTS = (
    "token", "secret", "passw", "api_key", "api-key", "apikey", "auth",
    "session", "credential", "signature",
)


def _safe_query_names(names: Sequence[str]) -> list[str]:
    safe: list[str] = []
    for name in names:
        # Decode percent/plus-encoded names before credential filtering so
        # encoded key names (e.g. %74oken) cannot bypass the deny markers.
        decoded = unquote_plus(name)
        lower = decoded.lower()
        if lower in _HTTP_CREDENTIAL_QUERY_MARKERS:
            continue
        if any(fragment in lower for fragment in _HTTP_CREDENTIAL_QUERY_FRAGMENTS):
            continue
        if decoded not in safe:
            safe.append(decoded)
    return safe


_HTTP_BODY_FIELDS = tuple(
    f"http.{direction}.{name}"
    for direction in ("body.request", "body.response")
    for name in (
        "sha256",
        "size",
        "content_type",
        "wire_sha256",
        "wire_size",
        "truncated",
        "encoding",
        "upload_state",
    )
)

_INTEGRITY_WEIRD_MARKERS = (
    ("capture_loss", "R_CAPTURE_LOSS"),
    ("gap", "R_CAPTURE_LOSS"),
    ("checksum", "R_CAPTURE_LOSS"),
    ("malformed", "R_MALFORMED_RECORD"),
    ("truncated", "R_REASSEMBLY_INCOMPLETE"),
    ("parse", "R_MALFORMED_RECORD"),
    ("limit_reached", "R_REASSEMBLY_INCOMPLETE"),
    ("exceeded", "R_REASSEMBLY_INCOMPLETE"),
)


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
    if name == "tls":
        return "ssl"
    if name == "xbits_http_structured":
        return "http"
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
    for name in _NON_ZEEK_AUTHORITY.get(normalized, ()):
        if record.get(name) is not None:
            refused.append(name)
    return tuple(refused)


def _is_tls13(version: Any) -> bool:
    return isinstance(version, str) and version.strip().lower() in _TLS13_VERSIONS


def _non_present(
    registry: FieldRegistry,
    target: str,
    *,
    log_path: str,
    source_field: str,
    loss_window_pct: float | None = None,
    record: ZeekRecord | None = None,
    observed_empty: bool = False,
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
        tls13 = normalized == "ssl" and record is not None and _is_tls13(record.get("version"))
        return build_field_state(
            registry,
            target,
            state="not_observed",
            source="zeek",
            reason_code="R_ENCRYPTED_CONTENT" if tls13 else "R_ANALYZER_UNAVAILABLE",
            loss_window_pct=None if tls13 else loss_window_pct,
        )
    if target.startswith("tls."):
        if normalized == "ssl" and record is not None and _is_tls13(record.get("version")) and target == "tls.negotiated_alpn":
            return build_field_state(
                registry, target, state="not_observed", source="zeek", reason_code="R_ENCRYPTED_CONTENT"
            )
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
    if target.startswith("http."):
        if target in _HTTP_BODY_FIELDS:
            return build_field_state(
                registry, target, state="not_observed", source="zeek", reason_code="R_ANALYZER_UNAVAILABLE"
            )
        if target in {
            "http.auth.present",
            "http.auth.length",
            "http.auth.scheme",
            "http.auth.realm",
            "http.username",
            "http.session_id",
            "http.cookie.names",
            "http.set_cookie.names",
            "http.header.names.request",
            "http.header.names.response",
            "http.user_agent",
            "http.referrer",
            "http.server",
            "http.orig_mime_types",
            "http.resp_mime_types",
            "http.www_authenticate",
        }:
            if observed_empty:
                return build_field_state(
                    registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
                )
            return build_field_state(
                registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
            )
        if target in {"http.status_code", "http.status_msg", "http.response_body_len"}:
            return build_field_state(
                registry, target, state="not_observed", source="zeek", reason_code="R_REASSEMBLY_INCOMPLETE"
            )
        return build_field_state(
            registry, target, state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
        )
    if target.startswith("dns."):
        if target == "dns.answers" and observed_empty:
            return build_field_state(
                registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
            )
        return build_field_state(
            registry, target, state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
        )
    if target.startswith("weird."):
        if target == "weird.conn_uid":
            return build_field_state(
                registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
            )
        if target == "weird.protocol":
            return build_field_state(
                registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
            )
        return build_field_state(
            registry, target, state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
        )
    if target.startswith("capture_loss."):
        if target in {"capture_loss.loss", "capture_loss.intervals"}:
            return build_field_state(
                registry, target, state="not_observed", source="zeek", reason_code="R_ANALYZER_UNAVAILABLE"
            )
        return build_field_state(
            registry, target, state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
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


def _enum_state(
    registry: FieldRegistry,
    target: str,
    value: Any,
    allowed: frozenset[str],
) -> tuple[FieldState, str | None]:
    if value is None:
        return (
            build_field_state(registry, target, state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"),
            "R_MALFORMED_RECORD",
        )
    if not isinstance(value, str) or value not in allowed:
        return (
            build_field_state(registry, target, state="not_observed", source="zeek", reason_code="R_FIELD_ENUM_UNKNOWN"),
            "R_FIELD_ENUM_UNKNOWN",
        )
    return build_field_state(registry, target, value=value, source="zeek"), None


def _first_string(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item:
                return item
    return None


def _header_entries(payload: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    entries = payload.get(key)
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, Mapping)]


def _header_names_from_entries(entries: Sequence[Mapping[str, Any]]) -> list[str]:
    names = []
    for entry in entries:
        name = entry.get("name")
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def _sanitize_uri(uri: Any) -> Any:
    """Strip query/fragment and userinfo for scheme and protocol-relative URIs.

    Malformed authorities that look like ``user:password`` without a host
    separator (for example ``http://user:pass#x@host`` or
    ``http://user:pa?ss@q``) are dropped entirely instead of leaking the
    credential-like prefix.
    """

    if not isinstance(uri, str) or not uri:
        return uri
    out = uri
    cut = len(out)
    for marker in ("?", "#"):
        index = out.find(marker)
        if 0 <= index < cut:
            cut = index
    out = out[:cut]
    if out.startswith("//"):
        authority_start = 2
    else:
        scheme = out.find("://")
        authority_start = scheme + 3 if scheme >= 0 else -1
    if authority_start >= 0 and authority_start <= len(out):
        slash = out.find("/", authority_start)
        authority_end = slash if slash >= 0 else len(out)
        authority = out[authority_start:authority_end]
        rest = out[authority_end:]
        prefix = out[:authority_start]
        if "@" in authority:
            authority = authority[authority.rfind("@") + 1 :]
        elif ":" in authority:
            host, _, port = authority.rpartition(":")
            if host and port and not port.isdigit():
                # Not a valid host:port authority; treat as malformed
                # credential-like userinfo and drop it rather than echoing it.
                authority = ""
        out = prefix + authority + rest
    return out


def _derive_uri_path(uri: Any) -> Any:
    if not isinstance(uri, str) or not uri:
        return None
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc:
        path = parsed.path
    else:
        path = uri.split("?", 1)[0]
    return path or "/"


def _derive_query_names(uri: Any) -> list[str]:
    if not isinstance(uri, str) or "?" not in uri:
        return []
    query = uri.split("?", 1)[1].split("#", 1)[0]
    names: list[str] = []
    for part in query.replace(";", "&").split("&"):
        if not part:
            continue
        name = part.split("=", 1)[0]
        if name and name not in names:
            names.append(name)
    return _safe_query_names(names)


def _value_state(
    registry: FieldRegistry,
    target: str,
    value: Any,
    *,
    derived: bool = False,
    derivation_ref: str | None = None,
) -> FieldState:
    return build_field_state(
        registry,
        target,
        value=value,
        source="zeek",
        derived=derived,
        derivation_ref=derivation_ref,
    )


def _empty_or_state(
    registry: FieldRegistry,
    target: str,
    value: Any,
    *,
    derived: bool = False,
    derivation_ref: str | None = None,
) -> FieldState:
    if value is None or (isinstance(value, list) and not value):
        return build_field_state(
            registry, target, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
        )
    return _value_state(registry, target, value, derived=derived, derivation_ref=derivation_ref)


def map_structured_http_payload(
    payload: Mapping[str, Any],
    registry: FieldRegistry,
    *,
    source_path: str = "xbits_http_structured",
) -> MappedRecord:
    """Map the structured HTTP meta JSON payload (no credentials) to fields."""

    if not isinstance(payload, Mapping):
        raise ZeekContractError("structured HTTP payload must be an object")
    http = payload.get("http")
    if http is None:
        http = {}
    if not isinstance(http, Mapping):
        raise ZeekContractError("structured HTTP payload http member must be an object")
    auth = http.get("auth")
    if not isinstance(auth, Mapping):
        auth = {}
    fields: dict[str, FieldState] = {}
    health: list[str] = []
    raw_sha = sha256_bytes(
        str(payload.get("uid", "")).encode("utf-8")
    )

    def set_value(
        name: str,
        value: Any,
        *,
        empty_ok: bool = False,
        derived: bool = False,
        derivation_ref: str | None = None,
        default_state: str = "absent",
    ) -> None:
        key = name.split(".", 1)[1]
        if value is None or (isinstance(value, list) and not value):
            if empty_ok or default_state == "absent":
                fields[name] = build_field_state(
                    registry,
                    name,
                    state="absent",
                    source="zeek",
                    reason_code="R_FIELD_STRUCTURALLY_ABSENT",
                )
            else:
                fields[name] = _non_present(
                    registry,
                    name,
                    log_path="http",
                    source_field=key,
                )
            return
        fields[name] = _value_state(
            registry,
            name,
            value,
            derived=derived,
            derivation_ref=derivation_ref if derived else None,
        )

    raw_uri = payload.get("uri")
    if raw_uri is None:
        raw_uri = http.get("uri")
    uri = _sanitize_uri(raw_uri) if isinstance(raw_uri, str) else raw_uri
    set_value("http.method", payload.get("method"))
    set_value("http.host", payload.get("host"))
    set_value("http.uri", uri)
    uri_path = http.get("uri_path")
    if uri_path is not None:
        # Never trust a caller-supplied uri_path carrying query/userinfo.
        if isinstance(uri_path, str):
            uri_path = _derive_uri_path(_sanitize_uri(uri_path))
        set_value("http.uri_path", uri_path, default_state="not_observed")
    elif isinstance(raw_uri, str) and raw_uri:
        uri_path = _derive_uri_path(uri)
        fields["http.uri_path"] = _value_state(
            registry,
            "http.uri_path",
            uri_path,
            derived=True,
            derivation_ref=f"zeek:http.uri@{raw_sha}",
        )
    else:
        set_value("http.uri_path", None, default_state="not_observed")
    version = http.get("version")
    if version is None:
        version = payload.get("version")
    set_value("http.version", version, default_state="not_observed")
    set_value("http.trans_depth", http.get("trans_depth", payload.get("trans_depth")), default_state="not_observed")
    set_value("http.user_agent", http.get("user_agent"))
    referrer = http.get("referrer")
    if referrer is None:
        referrer = payload.get("referrer")
    if isinstance(referrer, str):
        referrer = _sanitize_uri(referrer)
    set_value("http.referrer", referrer)
    for name in ("request_body_len", "response_body_len"):
        value = http.get(name, payload.get(name))
        if value is None:
            fields[f"http.{name}"] = _non_present(
                registry,
                f"http.{name}",
                log_path="http",
                source_field=name,
            )
        else:
            fields[f"http.{name}"] = _value_state(registry, f"http.{name}", value)

    req_headers = _header_entries(http, "request_headers")
    resp_headers = _header_entries(http, "response_headers")
    req_header_names = http.get("request_header_names")
    if not isinstance(req_header_names, list):
        req_header_names = _header_names_from_entries(req_headers)
    resp_header_names = http.get("response_header_names")
    if not isinstance(resp_header_names, list):
        resp_header_names = _header_names_from_entries(resp_headers)
    fields["http.header.names.request"] = _empty_or_state(
        registry,
        "http.header.names.request",
        [str(n) for n in req_header_names if isinstance(n, str) and n],
    )
    fields["http.header.names.response"] = _empty_or_state(
        registry,
        "http.header.names.response",
        [str(n) for n in resp_header_names if isinstance(n, str) and n],
    )

    def content_types(entries: Sequence[Mapping[str, Any]], explicit: Any) -> list[str]:
        if isinstance(explicit, list):
            return [str(v) for v in explicit if isinstance(v, str) and v]
        values: list[str] = []
        for entry in entries:
            name = entry.get("name")
            value = entry.get("value")
            if isinstance(name, str) and name.lower() == "content-type" and isinstance(value, str) and value:
                if value not in values:
                    values.append(value)
        return values

    req_types = content_types(req_headers, http.get("orig_mime_types"))
    resp_types = content_types(resp_headers, http.get("resp_mime_types"))
    fields["http.orig_mime_types"] = _empty_or_state(registry, "http.orig_mime_types", req_types)
    fields["http.resp_mime_types"] = _empty_or_state(registry, "http.resp_mime_types", resp_types)

    query_names = http.get("query_names")
    if isinstance(query_names, list):
        qnames = _safe_query_names([str(v) for v in query_names if isinstance(v, str) and v])
    else:
        qnames = _derive_query_names(raw_uri)
    if qnames:
        fields["http.query.names"] = (
            _value_state(
                registry,
                "http.query.names",
                qnames,
                derived=http.get("query_names") is None,
                derivation_ref=f"zeek:http.uri@{raw_sha}" if http.get("query_names") is None else None,
            )
        )
    else:
        fields["http.query.names"] = build_field_state(
            registry, "http.query.names", state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
        )

    scheme = auth.get("scheme")
    username = auth.get("username")
    realm = auth.get("realm")
    cookie_names = auth.get("cookie_names")
    set_value("http.auth.scheme", scheme)
    set_value("http.auth.realm", realm)
    set_value("http.username", username)
    auth_present_value = http.get("auth_present", bool(scheme or username))
    fields["http.auth.present"] = _empty_or_state(
        registry,
        "http.auth.present",
        auth_present_value,
    )
    auth_length = http.get("auth_length")
    if auth_length is None:
        if auth_present_value:
            fields["http.auth.length"] = build_field_state(
                registry, "http.auth.length", state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
            )
        else:
            fields["http.auth.length"] = build_field_state(
                registry, "http.auth.length", state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
            )
    else:
        fields["http.auth.length"] = _value_state(registry, "http.auth.length", auth_length)
    # http.auth.session_id is always null by contract decision; ignore any
    # caller-supplied session_id instead of trusting forged payload content.
    fields["http.session_id"] = build_field_state(
        registry,
        "http.session_id",
        state="absent",
        source="zeek",
        reason_code="R_FIELD_STRUCTURALLY_ABSENT",
    )
    fields["http.cookie.names"] = _empty_or_state(
        registry,
        "http.cookie.names",
        [str(v) for v in cookie_names if isinstance(v, str) and v] if isinstance(cookie_names, list) else [],
    )
    set_cookie_names = http.get("set_cookie_names")
    fields["http.set_cookie.names"] = _empty_or_state(
        registry,
        "http.set_cookie.names",
        [str(v) for v in set_cookie_names if isinstance(v, str) and v]
        if isinstance(set_cookie_names, list)
        else [],
    )
    for name in _HTTP_BODY_FIELDS:
        fields[name] = build_field_state(
            registry, name, state="not_observed", source="zeek", reason_code="R_ANALYZER_UNAVAILABLE"
        )
    status_code = payload.get("status_code", http.get("status_code"))
    if status_code is None:
        fields["http.status_code"] = _non_present(
            registry, "http.status_code", log_path="http", source_field="status_code"
        )
    else:
        fields["http.status_code"] = _value_state(registry, "http.status_code", status_code)
    set_value("http.status_msg", http.get("status_msg"))
    server = http.get("server")
    if server is None:
        for hname, hvalue in (
            ("server", entry.get("value"))
            for entry in resp_headers
            for entry in [entry]
            if isinstance(entry.get("name"), str) and entry.get("name").lower() == "server"
        ):
            server = hvalue
            break
    set_value("http.server", server)
    fields["http.www_authenticate"] = build_field_state(
        registry,
        "http.www_authenticate",
        state="not_observed",
        source="zeek",
        reason_code="R_ANALYZER_UNAVAILABLE",
    )

    # Ensure every required canonical http field is emitted with a state.
    for suffix in _HTTP_REQUIRED_ORDER:
        name = f"http.{suffix}"
        if name not in fields:
            fields[name] = _non_present(
                registry, name, log_path="http", source_field=suffix
            )

    uid = payload.get("uid")
    return MappedRecord(
        log_path="http",
        uid=uid if isinstance(uid, str) and uid else None,
        fields=fields,
        refused_fields=(),
        health_reason_codes=tuple(dict.fromkeys(health)),
        mapping_error=None,
    )


def _map_weird(
    record: ZeekRecord,
    registry: FieldRegistry,
) -> tuple[dict[str, FieldState], list[str]]:
    fields: dict[str, FieldState] = {}
    health: list[str] = []
    name = record.get("name")
    protocol = record.get("protocol")
    source = record.get("source")
    uid = record.get("uid")
    if isinstance(name, str) and name:
        fields["weird.name"] = _value_state(registry, "weird.name", name)
    else:
        fields["weird.name"] = build_field_state(
            registry, "weird.name", state="not_observed", source="zeek", reason_code="R_MALFORMED_RECORD"
        )
        health.append("R_MALFORMED_RECORD")
    if isinstance(uid, str) and uid:
        fields["weird.conn_uid"] = _value_state(registry, "weird.conn_uid", uid)
    else:
        fields["weird.conn_uid"] = build_field_state(
            registry, "weird.conn_uid", state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
        )
    if isinstance(protocol, str) and protocol:
        fields["weird.protocol"] = _value_state(registry, "weird.protocol", protocol)
    elif isinstance(source, str) and source:
        fields["weird.protocol"] = _value_state(
            registry,
            "weird.protocol",
            source,
            derived=True,
            derivation_ref=f"zeek:weird.source@{record.raw_sha256}",
        )
    else:
        fields["weird.protocol"] = build_field_state(
            registry, "weird.protocol", state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
        )
    # Additional non-secret weird fields are emitted only when present.
    extras = (
        ("addl", "weird.addl"),
        ("source", "weird.source"),
        ("peer", "weird.peer"),
        ("name_truncated", "weird.name_truncated"),
        ("addl_truncated", "weird.addl_truncated"),
        ("ts", "weird.ts"),
        ("id.orig_h", "weird.id_orig_h"),
        ("id.orig_p", "weird.id_orig_p"),
        ("id.resp_h", "weird.id_resp_h"),
        ("id.resp_p", "weird.id_resp_p"),
    )
    for source_field, target in extras:
        value = _present_value(record.get(source_field))
        if value is not None:
            try:
                fields[target] = _value_state(registry, target, value)
            except ZeekContractError:
                continue
    lowered = name.lower() if isinstance(name, str) else ""
    for marker, reason in _INTEGRITY_WEIRD_MARKERS:
        if marker in lowered:
            health.append(reason)
            break
    return fields, health


def map_record(
    log_path: str,
    record: ZeekRecord,
    registry: FieldRegistry,
    *,
    loss_window_pct: float | None = None,
) -> MappedRecord:
    """Map a decoded row without extending engine authority."""

    normalized = normalize_log_path(log_path)
    if normalized == "http" and isinstance(record.get("http"), Mapping):
        return map_structured_http_payload(record.values, registry)
    if normalized not in _MAPPINGS and normalized not in {"smb_mapping", "smb_files"}:
        raise ZeekContractError(f"unsupported Zeek log {normalized!r}")
    if normalized in {"notice", "signatures"}:
        # notice is unloaded and signatures are not a Zeek event authority.
        raise ZeekContractError(f"unsupported Zeek log {normalized!r}")
    fields: dict[str, FieldState] = {}
    health: list[str] = []
    if normalized in {"smb_mapping", "smb_files"}:
        fields.update(smb_identity_from_record(registry, record.values))
        if normalized == "smb_files":
            action = record.get("action")
            if action is not None and action not in _SMB_ACTIONS:
                fields["smb.action"] = build_field_state(
                    registry,
                    "smb.action",
                    state="not_observed",
                    source="zeek",
                    reason_code="R_FIELD_ENUM_UNKNOWN",
                )
                health.append("R_FIELD_ENUM_UNKNOWN")
    if normalized == "weird":
        weird_fields, weird_health = _map_weird(record, registry)
        fields.update(weird_fields)
        health.extend(weird_health)
        refused = refused_authority_fields(normalized, record)
        uid = record.get("uid")
        return MappedRecord(
            log_path=normalized,
            uid=uid if isinstance(uid, str) and uid else None,
            fields=fields,
            refused_fields=refused,
            health_reason_codes=tuple(dict.fromkeys(health)),
        )

    for source_field, target in _MAPPINGS.get(normalized, ()):
        raw_value = record.get(source_field)
        value = _present_value(raw_value)
        if normalized == "smb_files" and target == "smb.action" and "smb.action" in fields:
            continue
        if target == "capture_loss.loss" and value is None:
            raw_value = record.get("loss")
            value = _present_value(raw_value)
        if target == "capture_loss.intervals" and value is None:
            raw_value = record.get("intervals")
            value = _present_value(raw_value)
        if normalized == "weird" and target == "weird.protocol" and value is None:
            source = _present_value(record.get("source"))
            if source is not None:
                fields[target] = _value_state(
                    registry,
                    target,
                    source,
                    derived=True,
                    derivation_ref=f"zeek:weird.source@{record.raw_sha256}",
                )
                continue
        if value is None:
            if target.startswith("tls.san."):
                # Frozen v0.6.1 field rule is scalar_array; represent missing
                # TLS 1.3 SAN blind spots with an explicit not_observed state
                # only when the handshake version proves TLS 1.3.
                if normalized == "ssl" and _is_tls13(record.get("version")):
                    fields[target] = _non_present(
                        registry,
                        target,
                        log_path=normalized,
                        source_field=source_field,
                        loss_window_pct=None,
                        record=record,
                    )
                continue
            observed_empty = isinstance(raw_value, list) and raw_value == []
            if normalized == "dns" and target in {"dns.qtype_name", "dns.rcode_name"}:
                state, reason = _enum_state(
                    registry,
                    target,
                    None,
                    _DNS_QTYPE_NAMES if target.endswith("qtype_name") else _DNS_RCODE_NAMES,
                )
                fields[target] = state
                if reason:
                    health.append(reason)
                continue
            if normalized == "dns" and target == "dns.answers" and observed_empty:
                fields[target] = _non_present(
                    registry,
                    target,
                    log_path=normalized,
                    source_field=source_field,
                    loss_window_pct=loss_window_pct,
                    record=record,
                    observed_empty=True,
                )
                continue
            fields[target] = _non_present(
                registry,
                target,
                log_path=normalized,
                source_field=source_field,
                loss_window_pct=loss_window_pct,
                record=record,
                observed_empty=observed_empty,
            )
            continue
        if normalized == "dns" and target in {"dns.qtype_name", "dns.rcode_name"}:
            state, reason = _enum_state(
                registry,
                target,
                value,
                _DNS_QTYPE_NAMES if target.endswith("qtype_name") else _DNS_RCODE_NAMES,
            )
            fields[target] = state
            if reason:
                health.append(reason)
            continue
        if normalized == "http" and target == "http.uri":
            sanitized_uri = _sanitize_uri(value)
            fields[target] = _value_state(registry, target, sanitized_uri)
            uri_path = _derive_uri_path(sanitized_uri)
            if uri_path is not None:
                fields["http.uri_path"] = _value_state(
                    registry,
                    "http.uri_path",
                    uri_path,
                    derived=True,
                    derivation_ref=f"zeek:http.uri@{record.raw_sha256}",
                )
            qnames = _derive_query_names(value)
            if qnames:
                fields["http.query.names"] = _value_state(
                    registry,
                    "http.query.names",
                    qnames,
                    derived=True,
                    derivation_ref=f"zeek:http.uri@{record.raw_sha256}",
                )
            else:
                fields["http.query.names"] = build_field_state(
                    registry, "http.query.names", state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
                )
            continue
        if normalized == "http" and target == "http.referrer":
            value = _sanitize_uri(value)
        if normalized == "smb_files" and target == "smb.action" and value not in _SMB_ACTIONS:
            fields[target] = build_field_state(
                registry,
                target,
                state="not_observed",
                source="zeek",
                reason_code="R_FIELD_ENUM_UNKNOWN",
            )
            health.append("R_FIELD_ENUM_UNKNOWN")
            continue
        fields[target] = _value_state(registry, target, value)

    if normalized == "ssl":
        # TLS 1.3 encrypts Certificate/EncryptedExtensions; certificate and SAN
        # fields are structurally unobservable and must never be guessed.  For
        # TLS<=1.2 without an x509 row the certificate analyzer simply did not
        # observe a certificate and the field stays not_observed.
        tls13 = _is_tls13(record.get("version"))
        cert_reason = "R_ENCRYPTED_CONTENT" if tls13 else "R_ANALYZER_UNAVAILABLE"
        for target in _TLS13_CERT_FIELDS:
            if target not in fields:
                fields[target] = build_field_state(
                    registry,
                    target,
                    state="not_observed",
                    source="zeek",
                    reason_code=cert_reason,
                )
        if tls13 and "tls.negotiated_alpn" not in fields:
            fields["tls.negotiated_alpn"] = build_field_state(
                registry,
                "tls.negotiated_alpn",
                state="not_observed",
                source="zeek",
                reason_code="R_ENCRYPTED_CONTENT",
            )

    if normalized == "http":
        # Emit every required canonical HTTP field with a four-state result
        # even when the source row only carries the default http.log columns.
        for suffix in _HTTP_REQUIRED_ORDER:
            name = f"http.{suffix}"
            if name in fields:
                continue
            if suffix == "auth.present" and "http.http.auth.present" not in fields:
                fields[name] = build_field_state(
                    registry, name, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
                )
                continue
            if suffix == "session_id":
                fields[name] = build_field_state(
                    registry, name, state="absent", source="zeek", reason_code="R_FIELD_STRUCTURALLY_ABSENT"
                )
                continue
            fields[name] = _non_present(
                registry,
                name,
                log_path=normalized,
                source_field=suffix,
                loss_window_pct=loss_window_pct,
                record=record,
            )

    refused = refused_authority_fields(normalized, record)
    if refused:
        health.append("R_ENGINE_UNAVAILABLE")
    uid = record.get("uid")
    return MappedRecord(
        log_path=normalized,
        uid=uid if isinstance(uid, str) and uid else None,
        fields=fields,
        refused_fields=refused,
        health_reason_codes=tuple(dict.fromkeys(health)),
    )


def map_payload(
    log_path: str,
    payload: Mapping[str, Any],
    registry: FieldRegistry,
    *,
    raw_sha256: str | None = None,
) -> MappedRecord:
    """Map a raw JSON payload (structured HTTP or weird) without an ASCII log."""

    normalized = normalize_log_path(log_path)
    if normalized == "http":
        return map_structured_http_payload(payload, registry)
    if normalized == "weird":
        record = ZeekRecord(
            log_path="weird",
            line_number=1,
            byte_offset=0,
            values=dict(payload),
            raw_sha256=raw_sha256 or sha256_bytes(repr(sorted(payload.items())).encode("utf-8")),
        )
        return map_record("weird", record, registry)
    raise ZeekContractError(f"unsupported Zeek payload log {normalized!r}")
