"""Community ID v1 computed by the nDPI adapter itself.

The adapter must not reuse a Suricata plugin identifier.  It receives the same
seed as the run manifest and hashes the observed tuple with the documented
Community ID v1 payload layout.  Endpoint ordering follows the v1 algorithm:
the numerically smaller IP:port endpoint comes first, independent of direction.
ICMP and ICMPv6 use Zeek's type/code-to-port mapping so request/reply pairs
collapse to one ID and unrecognised types retain one-way no-reversal behavior.
Portless protocols hash only the seed, addresses, and protocol byte.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import struct
from typing import Any

from xbits_ntm.ndpi.errors import NdpiAdapterError


PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58, "sctp": 132}
DIRECTIONS = frozenset({"client_to_server", "server_to_client"})
PORT_PROTOCOLS = frozenset({"tcp", "udp", "sctp"})
PORT_PROTOCOL_NUMBERS = frozenset({6, 17, 132})

# Zeek's ICMP/ICMPv6 request/reply mappings, mirrored by Community ID v1.
ICMP_TYPE_COUNTERPARTS = {
    0: 8,
    8: 0,
    9: 10,
    10: 9,
    13: 14,
    14: 13,
    15: 16,
    16: 15,
    17: 18,
    18: 17,
}
ICMP6_TYPE_COUNTERPARTS = {
    128: 129,
    129: 128,
    130: 131,
    131: 130,
    133: 134,
    134: 133,
    135: 136,
    136: 135,
    139: 140,
    140: 139,
    144: 145,
    145: 144,
}
ICMP_MAPPERS = {1: ICMP_TYPE_COUNTERPARTS, 58: ICMP6_TYPE_COUNTERPARTS}

COMMUNITY_ID_V1_RE = re.compile(r"^1:[A-Za-z0-9+/]{27}=$")


def _validate_seed(seed: int) -> None:
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed <= 65535:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "seed must be an integer in 0..65535")


def _validate_protocol_number(protocol_number: int) -> int:
    if not isinstance(protocol_number, int) or isinstance(protocol_number, bool) or not 0 <= protocol_number <= 255:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "protocol number must be an integer in 0..255")
    return protocol_number


def _protocol_number(protocol: str, protocol_number: int | None) -> int:
    if protocol == "other":
        if protocol_number is None:
            raise NdpiAdapterError(
                "E_CID_UNRESOLVED",
                "protocol=other requires an explicit protocol_number in 0..255",
            )
        return _validate_protocol_number(protocol_number)
    try:
        return PROTOCOL_NUMBERS[protocol]
    except KeyError as exc:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"unsupported protocol {protocol!r}") from exc


def _port(value: int | None, label: str) -> int:
    if value is None:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"{label} is required for a port-enabled protocol")
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65535:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"{label} must be an integer in 0..65535")
    return value


def _icmp_byte(value: int | None, label: str) -> int:
    if value is None:
        raise NdpiAdapterError(
            "E_CID_UNRESOLVED",
            f"{label} is required for Community ID v1 ICMP tuples",
        )
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 255:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"{label} must be an integer in 0..255")
    return value


def _mapped_ports(protocol_number: int, sport: int | None, dport: int | None) -> tuple[int | None, int | None, bool]:
    """Map the observed type/code or ports into the v1 two-port layout."""

    mapper = ICMP_MAPPERS.get(protocol_number)
    if mapper is not None:
        icmp_type = _icmp_byte(sport, "ICMP type")
        icmp_code = _icmp_byte(dport, "ICMP code")
        if icmp_type in mapper:
            return icmp_type, mapper[icmp_type], False
        return icmp_type, icmp_code, True
    if protocol_number in PORT_PROTOCOL_NUMBERS:
        return _port(sport, "src_port"), _port(dport, "dst_port"), False
    return None, None, False


def _packed_ip(value: str) -> bytes:
    try:
        return ipaddress.ip_address(value).packed
    except ValueError as exc:
        raise NdpiAdapterError("E_CID_UNRESOLVED", f"invalid IP address: {exc}") from exc


def _endpoint_key(packed_ip: bytes, port: int | None) -> tuple[bytes, int]:
    return packed_ip, -1 if port is None else port


def _canonical_tuple_from_proto(
    *,
    protocol_number: int,
    saddr: str,
    sport: int | None,
    daddr: str,
    dport: int | None,
) -> tuple[str, int | None, str, int | None]:
    number = _validate_protocol_number(protocol_number)
    canonical_sport, canonical_dport, one_way = _mapped_ports(number, sport, dport)
    source_packed = _packed_ip(saddr)
    destination_packed = _packed_ip(daddr)
    if len(source_packed) != len(destination_packed):
        raise NdpiAdapterError("E_CID_UNRESOLVED", "source and destination address families differ")
    if not one_way and _endpoint_key(source_packed, canonical_sport) > _endpoint_key(
        destination_packed, canonical_dport
    ):
        return daddr, canonical_dport, saddr, canonical_sport
    return saddr, canonical_sport, daddr, canonical_dport


def community_id_payload_from_proto(
    *,
    protocol_number: int,
    saddr: str,
    sport: int | None,
    daddr: str,
    dport: int | None,
    seed: int,
) -> bytes:
    """Build the official v1 SHA-1 input from a numeric protocol and tuple."""

    _validate_seed(seed)
    canonical_src, canonical_sport, canonical_dst, canonical_dport = _canonical_tuple_from_proto(
        protocol_number=protocol_number,
        saddr=saddr,
        sport=sport,
        daddr=daddr,
        dport=dport,
    )
    number = _validate_protocol_number(protocol_number)
    payload: list[Any] = [
        struct.pack(">H", seed),
        _packed_ip(canonical_src),
        _packed_ip(canonical_dst),
        bytes((number, 0)),
    ]
    if canonical_sport is not None and canonical_dport is not None:
        payload.append(struct.pack(">HH", canonical_sport, canonical_dport))
    return b"".join(payload)


def compute_community_id_from_proto(
    *,
    protocol_number: int,
    saddr: str,
    sport: int | None,
    daddr: str,
    dport: int | None,
    seed: int,
) -> str:
    """Compute the official v1 ID for a numeric protocol, type/code, or ports."""

    payload = community_id_payload_from_proto(
        protocol_number=protocol_number,
        saddr=saddr,
        sport=sport,
        daddr=daddr,
        dport=dport,
        seed=seed,
    )
    value = "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")
    if COMMUNITY_ID_V1_RE.fullmatch(value) is None:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "computed value is not a Community ID v1 string")
    return value


def _observed_tuple_for_protocol(
    *,
    protocol: str,
    protocol_number: int | None,
    src_port: int | None,
    dst_port: int | None,
    icmp_type: int | None,
    icmp_code: int | None,
) -> tuple[int, int | None, int | None]:
    normalized = protocol.lower()
    if normalized in PORT_PROTOCOLS:
        return PROTOCOL_NUMBERS[normalized], src_port, dst_port
    if normalized in {"icmp", "icmp6"}:
        return PROTOCOL_NUMBERS[normalized], icmp_type, icmp_code
    if normalized == "other":
        number = _protocol_number(normalized, protocol_number)
        if number in ICMP_MAPPERS or number in PORT_PROTOCOL_NUMBERS:
            raise NdpiAdapterError(
                "E_CID_UNRESOLVED",
                "protocol=other cannot carry ICMP or port-protocol semantics",
            )
        return number, None, None
    raise NdpiAdapterError("E_CID_UNRESOLVED", f"unsupported protocol {normalized!r}")


def canonical_endpoints(
    *,
    src_ip: str,
    src_port: int | None,
    dst_ip: str,
    dst_port: int | None,
    protocol: str,
    direction: str,
    icmp_type: int | None = None,
    icmp_code: int | None = None,
    protocol_number: int | None = None,
) -> tuple[str, int | None, str, int | None]:
    """Return the v1 canonical tuple using official protocol-specific mapping."""

    if direction not in DIRECTIONS:
        raise NdpiAdapterError(
            "E_CID_UNRESOLVED",
            "direction must be client_to_server or server_to_client; unknown direction cannot form L1",
        )
    number, sport, dport = _observed_tuple_for_protocol(
        protocol=protocol,
        protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
    )
    return _canonical_tuple_from_proto(
        protocol_number=number,
        saddr=src_ip,
        sport=sport,
        daddr=dst_ip,
        dport=dport,
    )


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
    icmp_type: int | None = None,
    icmp_code: int | None = None,
) -> bytes:
    """Build the documented Community ID v1 SHA-1 input for tests and diagnostics."""

    if direction not in DIRECTIONS:
        raise NdpiAdapterError(
            "E_CID_UNRESOLVED",
            "direction must be client_to_server or server_to_client; unknown direction cannot form L1",
        )
    number, sport, dport = _observed_tuple_for_protocol(
        protocol=protocol,
        protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
    )
    return community_id_payload_from_proto(
        protocol_number=number,
        saddr=src_ip,
        sport=sport,
        daddr=dst_ip,
        dport=dport,
        seed=seed,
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
    icmp_type: int | None = None,
    icmp_code: int | None = None,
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
        icmp_type=icmp_type,
        icmp_code=icmp_code,
    )
    value = "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")
    if COMMUNITY_ID_V1_RE.fullmatch(value) is None:
        raise NdpiAdapterError("E_CID_UNRESOLVED", "computed value is not a Community ID v1 string")
    return value
