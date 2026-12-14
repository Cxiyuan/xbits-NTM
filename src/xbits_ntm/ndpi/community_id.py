"""Community ID v1 computed by the nDPI adapter itself.

The adapter must not reuse a Suricata plugin identifier.  It receives the same
seed as the run manifest, canonicalizes the observed direction into
client-to-server order, and hashes the five-tuple with the documented
Community ID v1 payload layout.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

from xbits_ntm.ndpi.errors import NdpiAdapterError


PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132}
DIRECTIONS = frozenset({"client_to_server", "server_to_client"})


def _validate_seed(seed: int) -> None:
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed <= 65535:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "seed must be an integer in 0..65535")


def _protocol_number(protocol: str, protocol_number: int | None) -> int:
    if protocol == "other":
        if protocol_number is None or not 0 <= protocol_number <= 255:
            raise NdpiAdapterError(
                "E_CID_UNRESOLVED",
                "protocol=other requires an explicit protocol_number in 0..255",
            )
        return protocol_number
    try:
        return PROTOCOL_NUMBERS[protocol]
    except KeyError as exc:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"unsupported protocol {protocol!r}") from exc


def _port(protocol: str, value: int | None, label: str) -> int:
    if value is None:
        if protocol in {"tcp", "udp", "sctp"}:
            raise NdpiAdapterError("E_CID_UNRESOLVED", f"{label} is required for {protocol}")
        return 0
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"{label} must be an integer in 0..65535")
    return value


def canonical_endpoints(
    *,
    src_ip: str,
    src_port: int | None,
    dst_ip: str,
    dst_port: int | None,
    protocol: str,
    direction: str,
) -> tuple[str, int, str, int]:
    """Return the five-tuple in client-to-server order without guessing direction."""

    if direction not in DIRECTIONS:
        raise NdpiAdapterError(
            "E_CID_UNRESOLVED",
            "direction must be client_to_server or server_to_client; unknown direction cannot form L1",
        )
    normalized_protocol = protocol.lower()
    source_port = _port(normalized_protocol, src_port, "src_port")
    destination_port = _port(normalized_protocol, dst_port, "dst_port")
    if direction == "client_to_server":
        return src_ip, source_port, dst_ip, destination_port
    return dst_ip, destination_port, src_ip, source_port


def community_id_payload(
    *,
    src_ip: str,
    src_port: int | None,
    dst_ip: str,
    dst_port: int | None,
    protocol: str,
    protocol_number: int | None = None,
    direction: str,
    seed: int,
) -> bytes:
    """Build the documented Community ID v1 SHA-1 input for tests and diagnostics."""

    _validate_seed(seed)
    canonical_src, canonical_sport, canonical_dst, canonical_dport = canonical_endpoints(
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        direction=direction,
    )
    try:
        src_bytes = ipaddress.ip_address(canonical_src).packed
        dst_bytes = ipaddress.ip_address(canonical_dst).packed
    except ValueError as exc:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"invalid IP address: {exc}") from exc
    if len(src_bytes) != len(dst_bytes):
        raise NdpiAdapterError("E_CID_UNRESOLVED", "source and destination address families differ")
    number = _protocol_number(protocol.lower(), protocol_number)
    return b"".join(
        (
            struct.pack(">H", seed),
            src_bytes,
            dst_bytes,
            bytes((number, 0)),
            struct.pack(">HH", canonical_sport, canonical_dport),
        )
    )


def compute_community_id(
    *,
    src_ip: str,
    src_port: int | None,
    dst_ip: str,
    dst_port: int | None,
    protocol: str,
    protocol_number: int | None = None,
    direction: str,
    seed: int,
) -> str:
    """Compute ``1:<base64>`` Community ID v1 from the manifest seed and tuple."""

    payload = community_id_payload(
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        protocol_number=protocol_number,
        direction=direction,
        seed=seed,
    )
    return "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")
