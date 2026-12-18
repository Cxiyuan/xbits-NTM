"""Field-state projection and passive payload-slice facts for Suricata EVE.

Suricata's EVE alert may carry an observed payload slice (``payload`` base64,
``payload_printable``, ``payload_length``) and/or a frame slice
(``frame.payload``, ``frame.payload_printable``, ``frame.length``,
``frame.stream_offset``, ``frame.complete``).  This module normalizes those
fields into passive facts only: it never reconstructs packets, never writes or
claims PCAP evidence, and never emits recorder/gateway-owned capture or
evidence fields.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any, Mapping

from .errors import FieldAuthorityError
from .types import sha256_bytes

FIELD_SOURCES = ("suricata", "zeek", "ndpi", "gateway", "platform", "recorder", "unknown")
FIELD_STATES = ("present", "absent", "not_observed", "not_applicable")

# Frozen v0.6.1 field registry comes from the pinned item63 fixture archive.
# The v0.7 review draft adds the Suricata signature identity canonical fields
# plus passive payload-slice facts.  They are overlaid in memory (the frozen
# registry bytes are never changed), mirroring the Z8 nDPI overlay in
# xbits_ntm.normalize.registry.  Compatibility boundary: the frozen v0.6.1
# contract-validator.py does not know these overlay fields/reason codes and
# rejects them unless its loaded registry copy is overlaid in memory (same
# boundary as the Z2 DB / Z8 nDPI overlays).
SURICATA_V07_FIELD_RULES: tuple[Mapping[str, Any], ...] = (
    {
        "name_pattern": r"^signature\.(rule_id|signature)$",
        "domain": "signature",
        "authoritative_source": "suricata",
        "compatible_sources": ["suricata"],
        "value_kinds": ["scalar"],
        "required_scope": "v0.7",
    },
    {
        "name_pattern": r"^payload\.[a-z][a-z0-9_]*$",
        "domain": "payload_slice",
        "authoritative_source": "suricata",
        "compatible_sources": ["suricata"],
        "value_kinds": ["scalar"],
        "required_scope": "v0.7",
    },
)

# Active v0.7 reason codes from local-docs/research/item105-v0.7-dataplane/
# reason-codes-v0.7.json and the Batch 1 delta.  The pinned v0.6.1 fixture
# predates these additions; this set is an allowlist overlay, never a license
# to invent codes.  Retired codes are always rejected.
V07_ACTIVE_REASON_CODES = frozenset(
    {
        "R_PROTOCOL_OUT_OF_SCOPE",
        "R_PROTOCOL_DEFERRED",
        "R_ANALYZER_UNAVAILABLE",
        "R_ANALYZER_RECORD_MISSING",
        "R_ENCRYPTED_CONTENT",
        "R_REASSEMBLY_INCOMPLETE",
        "R_CAPTURE_LOSS",
        "R_MALFORMED_RECORD",
        "R_FIELD_DECODE_UNSUPPORTED",
        "R_FIELD_STRUCTURALLY_ABSENT",
        "R_FIELD_NOT_APPLICABLE",
        "R_OBJECT_PENDING",
        "R_OBJECT_UPLOAD_FAILED",
        "R_OBJECT_MISSING",
        "R_OBJECT_TRUNCATED",
        "R_OBJECT_BACKPRESSURE",
        "R_MATCH_SPAN_UNAVAILABLE",
        "R_MATCH_SPAN_AMBIGUOUS",
        "R_RAW_CREDENTIAL_ACCESS",
        "R_C20_TRUNCATED_NOT_APPLICABLE",
        "R_C20_MALFORMED_NOT_APPLICABLE",
        "R_C20_ENCRYPTED_NOT_APPLICABLE",
        "R_C20_ANALYZER_UNAVAILABLE_NOT_APPLICABLE",
        "R_FIELD_ENUM_UNKNOWN",
        "R_FALSE_POSITIVE_WEB_SCANNER",
    }
)
RETIRED_REASON_CODES = frozenset(
    {"R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"}
)

# Canonical field names used by the adapter.
PAYLOAD_ORIGIN = "payload.origin"
PAYLOAD_ENCODING = "payload.encoding"
PAYLOAD_LENGTH = "payload.length"
PAYLOAD_DECLARED_LENGTH = "payload.declared_length"
PAYLOAD_PRINTABLE_LENGTH = "payload.printable_length"
PAYLOAD_OFFSET = "payload.offset"
PAYLOAD_TRUNCATED = "payload.truncated"
PAYLOAD_ENCRYPTED = "payload.encrypted"
PAYLOAD_SHA256 = "payload.sha256"
PAYLOAD_PRINTABLE = "payload.printable"
PAYLOAD_STREAM = "payload.stream"
# Timestamp/event metadata use the frozen registry's feature.* family so the
# pinned v0.6.1 contract validator continues to accept legacy alert mappings.
EVE_EVENT_TYPE = "feature.eve_event_type"
EVE_TIMESTAMP_RAW = "feature.eve_timestamp_raw"
EVE_TIMESTAMP_OFFSET = "feature.eve_timestamp_offset"
SIGNATURE_RULE_ID = "signature.rule_id"
SIGNATURE_SIGNATURE = "signature.signature"

MAX_PAYLOAD_PRINTABLE_CHARS = 4096
_GAP_RE = re.compile(rb"\[(\d+) bytes missing\]")

_ENCRYPTED_EVENT_TYPES = frozenset({"tls", "quic", "ssh"})
_ENCRYPTED_APP_PROTOS = frozenset({"tls", "quic", "ssh", "https", "dtls"})


@dataclass(frozen=True)
class PayloadSlice:
    """Passive facts extracted from one EVE payload slice.

    ``present`` means the EVE record carries payload-related fields; missing
    sub-fields are reported through the field projection instead of being
    guessed.  ``truncated_state`` and ``truncated_reason_code`` distinguish an
    observed boolean truncation fact from an unobservable one (for example a
    frame carrying only metadata, or a malformed/missing payload body).
    """

    present: bool
    origin: str | None = None
    encoding: str | None = None
    length: int | None = None
    declared_length: int | None = None
    printable_length: int | None = None
    offset: int | None = None
    offset_state: str = "not_observed"
    offset_reason: str | None = None
    truncated: bool = False
    truncation_reason: str | None = None
    truncated_state: str = "present"
    truncated_reason_code: str | None = None
    complete: bool | None = None
    stream: int | None = None
    encrypted: bool = False
    printable: str | None = None
    sha256: str | None = None
    malformed: bool = False
    gap_bytes: int | None = None
    missing_reason: str | None = None
    has_payload_field: bool = False
    has_printable_field: bool = False
    has_length_field: bool = False


def _value_kind(value: Any) -> str:
    if isinstance(value, list):
        return "scalar_array"
    if isinstance(value, (str, int, float, bool)):
        return "scalar"
    return "invalid"


def _valid_scalar(value: Any) -> bool:
    if isinstance(value, str):
        return 0 < len(value) <= 4096
    return isinstance(value, (int, float, bool))


def _valid_value(value: Any) -> bool:
    if isinstance(value, list):
        return (
            0 < len(value) <= 4096
            and all(_valid_scalar(item) for item in value)
            and len(set(map(str, value))) == len(value)
        )
    return _valid_scalar(value)


def _is_valid_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_encrypted_eve(eve: Mapping[str, Any]) -> bool:
    """Whether the EVE record describes encrypted application content."""

    event_type = eve.get("event_type")
    if isinstance(event_type, str) and event_type.lower() in _ENCRYPTED_EVENT_TYPES:
        return True
    app_proto = eve.get("app_proto")
    if isinstance(app_proto, str) and app_proto.lower() in _ENCRYPTED_APP_PROTOS:
        return True
    if isinstance(eve.get("tls"), Mapping):
        return True
    return False


def _printable_length(text: str) -> int:
    """Canonical ``payload.printable_length`` is the UTF-8 byte length.

    EVE ``payload_printable`` is a JSON string; counting its UTF-8 encoded byte
    length makes the field comparable with the observed payload byte length
    (for ASCII both are identical, non-ASCII code points count as 2-4 bytes).
    """

    return len(text.encode("utf-8"))


def parse_payload_slice(eve: Mapping[str, Any]) -> PayloadSlice:
    """Extract passive payload-slice facts from an EVE record without I/O.

    Source selection is fail-closed: a ``frame`` object only becomes the
    payload/complete source when it actually carries payload fields or a
    ``complete`` flag.  Frame metadata alone (type/id/direction/stream_offset/
    length, as emitted by real Suricata 8.0.8 TCP frame records without a
    payload) never shadows top-level payload bytes and never turns
    ``frame.length`` into an observed ``payload.length``.
    """

    encrypted = is_encrypted_eve(eve)
    frame_raw = eve.get("frame")
    frame = frame_raw if isinstance(frame_raw, Mapping) else None
    top_keys = ("payload", "payload_printable", "payload_length", "payload_truncated")
    frame_payload_keys = ("payload", "payload_printable")
    frame_metadata_keys = ("length", "stream_offset", "complete", "payload_truncated")
    top_has = any(key in eve for key in top_keys)
    frame_has_payload = frame is not None and any(key in frame for key in frame_payload_keys)
    frame_has_complete = frame is not None and "complete" in frame
    frame_has = frame is not None and (
        frame_has_payload
        or frame_has_complete
        or any(key in frame for key in frame_metadata_keys)
    )
    if not top_has and not frame_has:
        return PayloadSlice(present=False, encrypted=encrypted)

    # B1: prefer frame only when the frame carries actual payload fields.
    # Otherwise fall back to (and keep) top-level payload bytes; a frame with
    # only metadata cannot hide them.  A frame with a complete flag but no
    # payload still contributes reassembly completeness metadata below.
    if frame_has_payload:
        byte_source: Mapping[str, Any] = frame if frame is not None else eve
        origin = "frame"
    elif top_has:
        byte_source = eve
        origin = "eve"
    else:
        byte_source = frame if frame is not None else eve
        origin = "frame"

    malformed = False
    has_payload_field = "payload" in byte_source
    has_printable_field = "payload_printable" in byte_source
    raw_payload = byte_source.get("payload")
    raw_printable = byte_source.get("payload_printable")

    decoded: bytes | None = None
    if has_payload_field:
        if not isinstance(raw_payload, str) or raw_payload == "":
            malformed = True
        else:
            try:
                decoded = base64.b64decode(raw_payload, validate=True)
            except (binascii.Error, ValueError):
                malformed = True
                decoded = None

    printable: str | None = None
    if has_printable_field:
        if isinstance(raw_printable, str) and raw_printable != "":
            printable = raw_printable
        else:
            # An empty/non-string printable field is malformed just like an
            # empty payload; both printable field reasons stay consistent.
            malformed = True

    declared_length: int | None = None
    if byte_source is frame and frame is not None:
        declared_key = "length"
    else:
        declared_key = "payload_length"
    has_length_field = declared_key in byte_source
    declared_raw = byte_source.get(declared_key)
    if has_length_field:
        if _is_valid_int(declared_raw) and declared_raw >= 0:
            declared_length = int(declared_raw)
        elif declared_raw is not None:
            malformed = True

    stream: int | None = None
    stream_invalid = False
    if "stream" in eve:
        raw_stream = eve.get("stream")
        if _is_valid_int(raw_stream) and raw_stream in (0, 1):
            stream = int(raw_stream)
        elif raw_stream is not None:
            # EVE stream is a boolean-like domain in Suricata (0 packet,
            # 1 stream); out-of-domain values are malformed records.
            malformed = True
            stream_invalid = True

    complete: bool | None = None
    if frame is not None and "complete" in frame:
        raw_complete = frame.get("complete")
        if isinstance(raw_complete, bool):
            complete = raw_complete
        elif raw_complete is not None:
            malformed = True

    offset: int | None = None
    offset_state = "not_observed"
    offset_reason: str | None = None
    if origin == "frame":
        raw_offset = frame.get("stream_offset") if frame is not None else None
        if _is_valid_int(raw_offset) and raw_offset >= 0:
            offset = int(raw_offset)
            offset_state = "present"
        elif frame is not None and "stream_offset" in frame and raw_offset is not None:
            malformed = True
            offset_reason = "R_MALFORMED_RECORD"
        else:
            offset_reason = "R_REASSEMBLY_INCOMPLETE"
    else:
        # Suricata packet payloads (stream=0) begin at slice offset 0; stream
        # payloads do not include a deterministic base offset in top-level EVE.
        if stream == 0:
            offset = 0
            offset_state = "present"
        elif stream_invalid:
            offset_reason = "R_MALFORMED_RECORD"
        else:
            offset_reason = "R_REASSEMBLY_INCOMPLETE"

    # B2: declared length is never an observed payload length.  Only decoded
    # payload bytes establish payload.length; malformed or length-only records
    # keep declared_length separately and leave length not_observed.
    observed_length: int | None = len(decoded) if decoded is not None else None

    frame_length = frame.get("length") if frame is not None else None
    frame_metadata_only_incomplete = bool(
        frame is not None
        and not frame_has_payload
        and not frame_has_complete
        and _is_valid_int(frame_length)
        and int(frame_length) > 0
        and decoded is None
        and not malformed
    )

    missing_reason: str | None = None
    if malformed:
        missing_reason = "R_MALFORMED_RECORD"
    elif frame_metadata_only_incomplete:
        missing_reason = "R_REASSEMBLY_INCOMPLETE"
    elif decoded is None and not has_payload_field and printable is None:
        missing_reason = "R_PAYLOAD_OFF"

    gap_marker_bytes: int | None = None
    if decoded is not None:
        gaps = [int(match.group(1)) for match in _GAP_RE.finditer(decoded)]
        if gaps:
            gap_marker_bytes = sum(gaps)
    if gap_marker_bytes is None and printable is not None:
        gaps = [
            int(match.group(1))
            for match in _GAP_RE.finditer(printable.encode("utf-8"))
        ]
        if gaps:
            gap_marker_bytes = sum(gaps)

    explicit_truncated: bool | None = None
    for holder in (frame, eve):
        if isinstance(holder, Mapping) and isinstance(holder.get("payload_truncated"), bool):
            explicit_truncated = holder["payload_truncated"]
            break

    length_mismatch = (
        decoded is not None
        and declared_length is not None
        and declared_length != len(decoded)
    )
    frame_incomplete = complete is False

    # B3: literal "[N bytes missing]" text is not by itself proof of a real
    # reassembly gap.  It only becomes stream_gap when corroborated by an
    # explicit truncation flag, an incomplete frame, or a declared/observed
    # length mismatch; otherwise complete payload text keeps its hash and
    # printable projection.
    gap_confirmed = bool(
        gap_marker_bytes is not None
        and (explicit_truncated is True or frame_incomplete or length_mismatch)
    )
    gap_bytes = gap_marker_bytes if gap_confirmed else None

    truncated = False
    truncation_reason: str | None = None
    if explicit_truncated is True:
        truncated = True
        truncation_reason = "explicit"
    if frame_incomplete:
        truncated = True
        truncation_reason = "frame_incomplete"
    if gap_confirmed:
        truncated = True
        truncation_reason = "stream_gap"
    if length_mismatch:
        truncated = True
        truncation_reason = "length_mismatch"

    truncated_state = "present"
    truncated_reason_code: str | None = None
    if not truncated:
        if malformed:
            truncated_state = "not_observed"
            truncated_reason_code = "R_MALFORMED_RECORD"
        elif frame_metadata_only_incomplete:
            truncated_state = "not_observed"
            truncated_reason_code = "R_REASSEMBLY_INCOMPLETE"
        elif decoded is None and complete is not True:
            truncated_state = "not_observed"
            truncated_reason_code = (
                "R_ENCRYPTED_CONTENT"
                if encrypted
                else missing_reason or "R_PAYLOAD_OFF"
            )

    # Encrypted application payload is never presented as cleartext printable,
    # but observed byte length/hash/offset/truncation facts remain valid.  A
    # printable field size cap (>4096 chars) is a field projection limit, not
    # payload truncation: it never suppresses the observed hash.
    digest: str | None = None
    if decoded is not None and not malformed and not truncated and decoded:
        digest = sha256_bytes(decoded)
    elif decoded is not None and not decoded and not malformed and not truncated:
        # Empty decoded slice is not a legal present scalar; leave hash absent.
        digest = None

    encoding: str | None = None
    if has_payload_field and not malformed:
        encoding = "base64"
    elif printable is not None and not has_payload_field:
        encoding = "printable"

    return PayloadSlice(
        present=True,
        origin=origin,
        encoding=encoding,
        length=observed_length,
        declared_length=declared_length,
        printable_length=_printable_length(printable) if printable is not None else None,
        offset=offset,
        offset_state=offset_state,
        offset_reason=offset_reason,
        truncated=truncated,
        truncation_reason=truncation_reason,
        truncated_state=truncated_state,
        truncated_reason_code=truncated_reason_code,
        complete=complete,
        stream=stream,
        encrypted=encrypted,
        printable=printable,
        sha256=digest,
        malformed=malformed,
        gap_bytes=gap_bytes,
        missing_reason=missing_reason,
        has_payload_field=has_payload_field,
        has_printable_field=has_printable_field,
        has_length_field=has_length_field,
    )

class FieldRegistryIndex:
    """Match field names to registry rules and emit contract field states."""

    def __init__(
        self,
        registry: Mapping[str, Any],
        *,
        reason_registry: Mapping[str, Any] | None = None,
    ) -> None:
        fields = registry.get("fields")
        if not isinstance(fields, list) or not fields:
            raise FieldAuthorityError("field registry has no fields")
        self._rules: list[tuple[re.Pattern[str], Mapping[str, Any]]] = []
        seen_patterns: set[str] = set()
        for entry in fields:
            pattern = entry.get("name_pattern")
            if not isinstance(pattern, str):
                raise FieldAuthorityError("field registry entry has no name pattern")
            seen_patterns.add(pattern)
            self._rules.append((re.compile(pattern), entry))
        for entry in SURICATA_V07_FIELD_RULES:
            pattern = str(entry["name_pattern"])
            if pattern in seen_patterns:
                continue
            seen_patterns.add(pattern)
            self._rules.append((re.compile(pattern), entry))
        # v0.6.3 TLS authority overlay: nDPI owns canonical ja3/ja3s/ja4 and
        # client_alpns; negotiated ALPN is a single value from nDPI/Zeek.
        # Suricata remains a compatible alert-evidence source, not authority.
        tls_overlay = (
            (r"^tls\.ja3$", "tls_fingerprint", "ndpi", ["ndpi"], ["scalar"]),
            (r"^tls\.(ja3s|ja4|client_alpns)$", "tls_fingerprint", "ndpi", ["ndpi", "suricata"], ["scalar", "scalar_array"]),
            (r"^tls\.negotiated_alpn$", "tls_handshake", "ndpi", ["ndpi", "zeek", "suricata"], ["scalar"]),
        )
        self._rules = [
            (pattern, entry)
            for pattern, entry in self._rules
            if pattern.pattern != r"^tls\.(ja3|ja3s|ja4|client_alpns|server_alpns)$"
        ]
        for pattern, domain, authority, compatible, kinds in tls_overlay:
            if pattern in seen_patterns:
                continue
            seen_patterns.add(pattern)
            self._rules.append((re.compile(pattern), {
                "name_pattern": pattern,
                "domain": domain,
                "authoritative_source": authority,
                "compatible_sources": compatible,
                "value_kinds": kinds,
                "required_scope": "p0-v1",
            }))
        self._reason_codes: frozenset[str] | None = None
        self._reason_field_states: dict[str, frozenset[str]] | None = None
        if reason_registry is not None:
            codes = reason_registry.get("codes")
            if not isinstance(codes, list) or not codes:
                raise FieldAuthorityError("reason registry has no codes")
            active: set[str] = set()
            field_states: dict[str, frozenset[str]] = {}
            registered_status: dict[str, str] = {}
            for entry in codes:
                if not isinstance(entry, Mapping):
                    continue
                code = entry.get("code")
                if not isinstance(code, str):
                    continue
                status = str(entry.get("status", "active"))
                registered_status[code] = status
                if status != "active":
                    continue
                active.add(code)
                scopes = entry.get("applicable_scopes", [])
                states = entry.get("allowed_field_states", [])
                if isinstance(scopes, list) and "field" in scopes and isinstance(states, list):
                    field_states[code] = frozenset(str(item) for item in states)
            # v0.7 overlay codes absent from the frozen v0.6.1 registry (or
            # active there) are allowed, but never resurrect retired/disabled
            # codes; scope/field-state checks still apply.
            overlay_states: dict[str, frozenset[str]] = {
                "R_FIELD_STRUCTURALLY_ABSENT": frozenset({"absent"}),
                "R_FIELD_NOT_APPLICABLE": frozenset({"not_applicable"}),
                "R_FIELD_ENUM_UNKNOWN": frozenset({"not_observed", "absent"}),
            }
            for code in V07_ACTIVE_REASON_CODES:
                if code in RETIRED_REASON_CODES:
                    continue
                status = registered_status.get(code)
                if status is not None and status != "active":
                    continue
                active.add(code)
                if code not in field_states:
                    field_states[code] = overlay_states.get(
                        code, frozenset({"not_observed"})
                    )
            active.difference_update(RETIRED_REASON_CODES)
            for code in RETIRED_REASON_CODES:
                field_states.pop(code, None)
            self._reason_codes = frozenset(active)
            self._reason_field_states = field_states

    def rule_for(self, name: str) -> Mapping[str, Any] | None:
        for pattern, entry in self._rules:
            if pattern.match(name):
                return entry
        return None

    def make_present(
        self,
        name: str,
        value: Any,
        source: str,
        *,
        derived: bool = False,
        derivation_ref: str | None = None,
    ) -> dict[str, Any]:
        entry = self.rule_for(name)
        if entry is None:
            raise FieldAuthorityError(f"field {name!r} is not present in the frozen field registry")
        if source not in FIELD_SOURCES or source == "unknown":
            raise FieldAuthorityError(f"field {name!r} has an unknown source {source!r}")
        if source not in entry["compatible_sources"]:
            raise FieldAuthorityError(f"source {source!r} may not establish {name!r}")
        kind = _value_kind(value)
        if kind not in entry["value_kinds"]:
            raise FieldAuthorityError(f"value kind {kind!r} is not allowed for {name!r}")
        if not _valid_value(value):
            raise FieldAuthorityError(f"value for {name!r} is empty or contains a non-scalar item")
        if derived and (not isinstance(derivation_ref, str) or not derivation_ref):
            raise FieldAuthorityError(f"derived field {name!r} requires derivation_ref")
        result = {
            "value": value,
            "state": "present",
            "source": source,
            "derived": derived,
            "reason_code": None,
            "loss_window_pct": None,
        }
        if derivation_ref is not None:
            result["derivation_ref"] = derivation_ref
        return result

    def make_nonpresent(
        self,
        name: str,
        state: str,
        source: str,
        reason_code: str,
        *,
        loss_window_pct: float | None = None,
        derivation_ref: str | None = None,
    ) -> dict[str, Any]:
        if self.rule_for(name) is None:
            raise FieldAuthorityError(f"field {name!r} is not present in the frozen field registry")
        if state not in FIELD_STATES or state == "present":
            raise FieldAuthorityError(f"non-present state {state!r} is invalid")
        if (
            self._reason_codes is not None
            and reason_code not in self._reason_codes
        ):
            raise FieldAuthorityError(
                f"reason code {reason_code!r} for field {name!r} is unknown, inactive, or retired"
            )
        if self._reason_field_states is not None:
            allowed_states = self._reason_field_states.get(reason_code)
            if allowed_states is None:
                raise FieldAuthorityError(
                    f"reason code {reason_code!r} for field {name!r} is not field-scope applicable"
                )
            if "any" not in allowed_states and state not in allowed_states:
                raise FieldAuthorityError(
                    f"reason code {reason_code!r} cannot produce field state {state!r}"
                )
        result = {
            "value": None,
            "state": state,
            "source": source,
            "derived": derivation_ref is not None,
            "reason_code": reason_code,
            "loss_window_pct": loss_window_pct,
        }
        if derivation_ref is not None:
            result["derivation_ref"] = derivation_ref
        return result


def assert_tls_fingerprint_authority(field_name: str, source: str) -> None:
    """Enforce the v0.6.3 TLS authority boundary.

    nDPI is authoritative for canonical ja3/ja3s/ja4/client_alpns; Suricata is
    only a compatible alert-evidence source. Negotiated ALPN is a single value
    from nDPI/Zeek/Suricata evidence. ``tls.server_alpns`` is removed.
    """

    fingerprints = {
        "tls.ja3",
        "tls.ja3s",
        "tls.ja4",
        "tls.client_alpns",
    }
    if field_name == "tls.ja3" and source != "ndpi":
        raise FieldAuthorityError(f"{field_name} is a permanent gap; only the nDPI not_observed state is allowed, not {source!r}")
    if field_name in fingerprints and field_name != "tls.ja3" and source not in {"ndpi", "suricata"}:
        raise FieldAuthorityError(f"{field_name} is authoritative from nDPI (Suricata compatible only), not {source!r}")
    if field_name == "tls.negotiated_alpn" and source not in {"ndpi", "zeek", "suricata"}:
        raise FieldAuthorityError(f"{field_name} accepts nDPI/Zeek/Suricata evidence, not {source!r}")
    if field_name == "tls.server_alpns":
        raise FieldAuthorityError("tls.server_alpns is removed; use tls.negotiated_alpn")


def assert_evidence_authority(field_name: str, source: str) -> None:
    """Capture/evidence authority stays with recorder/gateway, never Suricata."""

    if field_name.startswith(("capture.", "evidence.")) and source == "suricata":
        raise FieldAuthorityError(
            f"{field_name} is owned by recorder/gateway evidence authority, not Suricata"
        )


_FORBIDDEN_EMBEDDED_KEYS = frozenset(
    {
        "capture",
        "evidence",
        "evidence_ref",
        "pcap",
        "pcap_sha256",
        "pcap_state",
        "pcap_suppressed",
    }
)


def _assert_no_capture_or_evidence_path(value: Any, path: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            child = f"{path}.{key_text}" if path else key_text
            if key_text in _FORBIDDEN_EMBEDDED_KEYS or key_text.startswith(
                ("capture.", "evidence.", "pcap.")
            ):
                raise FieldAuthorityError(
                    "Suricata adapter must not emit capture/evidence authority blocks "
                    f"(forbidden path {child!r})"
                )
            _assert_no_capture_or_evidence_path(item, child)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _assert_no_capture_or_evidence_path(item, f"{path}[{index}]")


def assert_capture_block_absent(value: Mapping[str, Any]) -> None:
    """Fail closed on nested capture/evidence/pcap authority keys."""

    _assert_no_capture_or_evidence_path(value, "")
