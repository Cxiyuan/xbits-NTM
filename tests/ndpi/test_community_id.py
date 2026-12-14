from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct
import unittest

from xbits_ntm.ndpi.community_id import community_id_payload, compute_community_id
from xbits_ntm.ndpi.errors import NdpiAdapterError


def reference_community_id(
    *,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol_number: int,
    direction: str,
    seed: int,
) -> str:
    if direction == "client_to_server":
        client, client_port, server, server_port = src_ip, src_port, dst_ip, dst_port
    elif direction == "server_to_client":
        client, client_port, server, server_port = dst_ip, dst_port, src_ip, src_port
    else:
        raise ValueError("direction is required")
    payload = (
        struct.pack("!H", seed)
        + ipaddress.ip_address(client).packed
        + ipaddress.ip_address(server).packed
        + bytes([protocol_number, 0])
        + struct.pack("!HH", client_port, server_port)
    )
    return "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")


class CommunityIdTests(unittest.TestCase):
    def test_matches_independent_reference_ipv4(self) -> None:
        actual = compute_community_id(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol="tcp",
            direction="client_to_server",
            seed=4919,
        )
        expected = reference_community_id(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol_number=6,
            direction="client_to_server",
            seed=4919,
        )
        self.assertEqual(expected, actual)
        self.assertRegex(actual, r"^1:[A-Za-z0-9+/=_-]{3,124}$")

    def test_direction_is_canonicalized_before_hashing(self) -> None:
        client_to_server = compute_community_id(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol="tcp",
            direction="client_to_server",
            seed=4919,
        )
        server_to_client = compute_community_id(
            src_ip="198.51.100.20",
            src_port=443,
            dst_ip="192.0.2.10",
            dst_port=40000,
            protocol="tcp",
            direction="server_to_client",
            seed=4919,
        )
        self.assertEqual(client_to_server, server_to_client)

    def test_seed_changes_identifier(self) -> None:
        baseline = compute_community_id(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol="tcp",
            direction="client_to_server",
            seed=4919,
        )
        other = compute_community_id(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol="tcp",
            direction="client_to_server",
            seed=4920,
        )
        self.assertNotEqual(baseline, other)

    def test_ipv6_uses_packed_addresses(self) -> None:
        actual = compute_community_id(
            src_ip="2001:db8::1",
            src_port=5353,
            dst_ip="2001:db8::2",
            dst_port=53,
            protocol="udp",
            direction="client_to_server",
            seed=4919,
        )
        expected = reference_community_id(
            src_ip="2001:db8::1",
            src_port=5353,
            dst_ip="2001:db8::2",
            dst_port=53,
            protocol_number=17,
            direction="client_to_server",
            seed=4919,
        )
        self.assertEqual(expected, actual)

    def test_unknown_direction_cannot_form_l1(self) -> None:
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id(
                src_ip="192.0.2.10",
                src_port=40000,
                dst_ip="198.51.100.20",
                dst_port=443,
                protocol="tcp",
                direction="unknown",
                seed=4919,
            )

    def test_invalid_seed_is_rejected(self) -> None:
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id(
                src_ip="192.0.2.10",
                src_port=40000,
                dst_ip="198.51.100.20",
                dst_port=443,
                protocol="tcp",
                direction="client_to_server",
                seed=70000,
            )

    def test_payload_starts_with_seed_in_network_order(self) -> None:
        payload = community_id_payload(
            src_ip="192.0.2.10",
            src_port=40000,
            dst_ip="198.51.100.20",
            dst_port=443,
            protocol="tcp",
            direction="client_to_server",
            seed=4919,
        )
        self.assertEqual(struct.pack("!H", 4919), payload[:2])
        self.assertEqual(bytes([6, 0]), payload[10:12])
