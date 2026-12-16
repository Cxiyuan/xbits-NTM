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
# xbits_ntm.normalize.registry.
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
    guessed.  ``truncated`` is always explicit when a slice is present.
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
    complete: bool | None = None
    stream: int | None = None
    encrypted: bool = False
    printable: str | None = None
    sha256: str | None = None
    malformed: bool = False
    gap_bytes: int | None = None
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


def parse_payload_slice(eve: Mapping[str, Any]) -> PayloadSlice:
    """Extract passive payload-slice facts from an EVE record without I/O."""

    encrypted = is_encrypted_eve(eve)
    frame = eve.get("frame") if isinstance(eve.get("frame"), Mapping) else None
    top_keys = ("payload", "payload_printable", "payload_length", "payload_truncated")
    frame_keys = (
        "payload",
        "payload_printable",
        "length",
        "stream_offset",
        "complete",
        "payload_truncated",
    )
    top_has = any(key in eve for key in top_keys)
    frame_has = frame is not None and any(key in frame for key in frame_keys)
    if not top_has and not frame_has:
        return PayloadSlice(present=False, encrypted=encrypted)

    if frame_has and frame is not None:
        source = frame
        origin = "frame"
        declared_raw = frame.get("length")
        has_length_field = "length" in frame
    else:
        source = eve
        origin = "eve"
        declared_raw = eve.get("payload_length")
        has_length_field = "payload_length" in eve

    malformed = False
    has_payload_field = "payload" in source
    has_printable_field = "payload_printable" in source
    raw_payload = source.get("payload")
    raw_printable = source.get("payload_printable")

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
        elif raw_printable not in ("", None):
            malformed = True

    declared_length: int | None = None
    if has_length_field:
        if _is_valid_int(declared_raw) and declared_raw >= 0:
            declared_length = int(declared_raw)
        elif declared_raw is not None:
            malformed = True

    stream: int | None = None
    if "stream" in eve:
        if _is_valid_int(eve.get("stream")):
            stream = int(eve["stream"])
        elif eve.get("stream") is not None:
            malformed = True

    complete: bool | None = None
    if frame is not None and "complete" in frame:
        if isinstance(frame.get("complete"), bool):
            complete = frame["complete"]
        elif frame.get("complete") is not None:
            malformed = True

    offset: int | None = None
    offset_state = "not_observed"
    offset_reason: str | None = None
    if origin == "frame":
        raw_offset = frame.get("stream_offset") if frame is not None else None
        if _is_valid_int(raw_offset) and raw_offset >= 0:
            offset = int(raw_offset)
            offset_state = "present"
        elif "stream_offset" in (frame or {}) and raw_offset is not None:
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
        elif stream == 1:
            offset_reason = "R_REASSEMBLY_INCOMPLETE"
        else:
            offset_reason = "R_REASSEMBLY_INCOMPLETE"

    observed_length: int | None
    if decoded is not None:
        observed_length = len(decoded)
    elif declared_length is not None:
        observed_length = declared_length
    else:
        # payload_printable is lossy; it never becomes an exact payload length.
        observed_length = None

    gap_bytes: int | None = None
    gap_seen = False
    if decoded is not None:
        gaps = [int(match.group(1)) for match in _GAP_RE.finditer(decoded)]
        if gaps:
            gap_seen = True
            gap_bytes = sum(gaps)
    if not gap_seen and printable is not None:
        gaps = [int(match.group(1)) for match in _GAP_RE.finditer(printable.encode("utf-8"))]
        if gaps:
            gap_seen = True
            gap_bytes = sum(gaps)

    explicit_truncated: bool | None = None
    for holder in (source, eve):
        if isinstance(holder.get("payload_truncated"), bool):
            explicit_truncated = holder["payload_truncated"]
            break

    printable_too_large = printable is not None and len(printable) > MAX_PAYLOAD_PRINTABLE_CHARS
    length_mismatch = (
        decoded is not None
        and declared_length is not None
        and declared_length != len(decoded)
    )
    frame_incomplete = complete is False

    truncated = False
    truncation_reason: str | None = None
    if explicit_truncated is True:
        truncated = True
        truncation_reason = "explicit"
    if frame_incomplete:
        truncated = True
        truncation_reason = "frame_incomplete"
    if gap_seen:
        truncated = True
        truncation_reason = "stream_gap"
    if length_mismatch:
        truncated = True
        truncation_reason = "length_mismatch"
    if printable_too_large:
        truncated = True
        truncation_reason = "field_size_limit"

    # Encrypted application payload is never presented as cleartext printable,
    # but observed byte length/hash/offset/truncation facts remain valid.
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
        printable_length=len(printable.encode("utf-8")) if printable is not None else None,
        offset=offset,
        offset_state=offset_state,
        offset_reason=offset_reason,
        truncated=truncated,
        truncation_reason=truncation_reason,
        complete=complete,
        stream=stream,
        encrypted=encrypted,
        printable=printable,
        sha256=digest,
        malformed=malformed,
        gap_bytes=gap_bytes,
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
        self._reason_codes: frozenset[str] | None = None
        if reason_registry is not None:
            codes = reason_registry.get("codes")
            if not isinstance(codes, list) or not codes:
                raise FieldAuthorityError("reason registry has no codes")
            active: set[str] = set()
            for entry in codes:
                if not isinstance(entry, Mapping):
                    continue
                code = entry.get("code")
                status = entry.get("status", "active")
                if isinstance(code, str) and status == "active":
                    active.add(code)
            active.update(V07_ACTIVE_REASON_CODES)
            active.difference_update(RETIRED_REASON_CODES)
            self._reason_codes = frozenset(active)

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
                f"reason code {reason_code!r} for field {name!r} is unknown or retired"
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
    """TLS fingerprints are Suricata-only in contract v1."""

    fingerprints = {
        "tls.ja3",
        "tls.ja3s",
        "tls.ja4",
        "tls.client_alpns",
        "tls.server_alpns",
    }
    if field_name in fingerprints and source != "suricata":
        raise FieldAuthorityError(f"{field_name} is authoritative only from Suricata, not {source!r}")


def assert_evidence_authority(field_name: str, source: str) -> None:
    """Capture/evidence authority stays with recorder/gateway, never Suricata."""

    if field_name.startswith(("capture.", "evidence.")) and source == "suricata":
        raise FieldAuthorityError(
            f"{field_name} is owned by recorder/gateway evidence authority, not Suricata"
        )


def assert_capture_block_absent(value: Mapping[str, Any]) -> None:
    """Fail closed if a Suricata fact attempts to carry a capture block."""

    if "capture" in value:
        raise FieldAuthorityError("Suricata adapter must not emit capture/evidence authority blocks")
