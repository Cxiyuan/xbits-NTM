from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import struct
import unittest
from pathlib import Path

from xbits_ntm.ndpi.community_id import (
    community_id_payload,
    compute_community_id,
    compute_community_id_from_proto,
)
from xbits_ntm.ndpi.errors import NdpiAdapterError


BASELINE_PATH = Path(__file__).with_name("fixtures") / "community-id-v1-baseline.json"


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
    if direction not in {"client_to_server", "server_to_client"}:
        raise ValueError("direction is required")
    left = (ipaddress.ip_address(src_ip).packed, src_port)
    right = (ipaddress.ip_address(dst_ip).packed, dst_port)
    if left > right:
        src_ip, src_port, dst_ip, dst_port = dst_ip, dst_port, src_ip, src_port
    payload = (
        struct.pack("!H", seed)
        + ipaddress.ip_address(src_ip).packed
        + ipaddress.ip_address(dst_ip).packed
        + bytes([protocol_number, 0])
        + struct.pack("!HH", src_port, dst_port)
    )
    return "1:" + base64.b64encode(hashlib.sha1(payload).digest()).decode("ascii")


def reference_icmp_community_id(
    *,
    src_ip: str,
    dst_ip: str,
    icmp_type: int,
    icmp_code: int,
    seed: int,
) -> str:
    if icmp_type in ICMP_TYPE_COUNTERPARTS:
        sport, dport, one_way = icmp_type, ICMP_TYPE_COUNTERPARTS[icmp_type], False
    else:
        sport, dport, one_way = icmp_type, icmp_code, True
    if not one_way:
        left = (ipaddress.ip_address(src_ip).packed, sport)
        right = (ipaddress.ip_address(dst_ip).packed, dport)
        if left > right:
            src_ip, dst_ip = dst_ip, src_ip
            sport, dport = dport, sport
    payload = (
        struct.pack("!H", seed)
        + ipaddress.ip_address(src_ip).packed
        + ipaddress.ip_address(dst_ip).packed
        + bytes([1, 0])
        + struct.pack("!HH", sport, dport)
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

    def test_icmp_echo_request_and_reply_share_one_cid(self) -> None:
        request = compute_community_id(
            src_ip="192.0.2.10",
            src_port=None,
            dst_ip="198.51.100.20",
            dst_port=None,
            protocol="icmp",
            icmp_type=8,
            icmp_code=0,
            direction="client_to_server",
            seed=4919,
        )
        reply = compute_community_id(
            src_ip="198.51.100.20",
            src_port=None,
            dst_ip="192.0.2.10",
            dst_port=None,
            protocol="icmp",
            icmp_type=0,
            icmp_code=0,
            direction="server_to_client",
            seed=4919,
        )
        expected = reference_icmp_community_id(
            src_ip="192.0.2.10",
            dst_ip="198.51.100.20",
            icmp_type=8,
            icmp_code=0,
            seed=4919,
        )
        self.assertEqual("1:cdQHCCoocaxfo6RTRWimoSOAAFw=", expected)
        self.assertEqual(expected, request)
        self.assertEqual(request, reply)
        self.assertRegex(request, r"^1:[A-Za-z0-9+/]{27}=$")

    def test_icmp_type_and_code_change_the_cid(self) -> None:
        echo = compute_community_id(
            src_ip="192.0.2.10",
            src_port=None,
            dst_ip="198.51.100.20",
            dst_port=None,
            protocol="icmp",
            icmp_type=8,
            icmp_code=0,
            direction="client_to_server",
            seed=4919,
        )
        unreachable = compute_community_id(
            src_ip="192.0.2.10",
            src_port=None,
            dst_ip="198.51.100.20",
            dst_port=None,
            protocol="icmp",
            icmp_type=3,
            icmp_code=1,
            direction="client_to_server",
            seed=4919,
        )
        unreachable_other_code = compute_community_id(
            src_ip="192.0.2.10",
            src_port=None,
            dst_ip="198.51.100.20",
            dst_port=None,
            protocol="icmp",
            icmp_type=3,
            icmp_code=2,
            direction="client_to_server",
            seed=4919,
        )
        self.assertEqual("1:ilVVMbuRj1wgVwYHV7rmVtphRiE=", unreachable)
        self.assertEqual("1:zymT2UBB1bBtjSCBZELXblKk2rc=", unreachable_other_code)
        self.assertEqual(3, len({echo, unreachable, unreachable_other_code}))
        for value in (echo, unreachable, unreachable_other_code):
            self.assertRegex(value, r"^1:[A-Za-z0-9+/]{27}=$")

    def test_missing_icmp_type_or_code_is_unresolved(self) -> None:
        for kwargs in (
            {"icmp_type": None, "icmp_code": 0},
            {"icmp_type": 8, "icmp_code": None},
        ):
            with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
                compute_community_id(
                    src_ip="192.0.2.10",
                    src_port=None,
                    dst_ip="198.51.100.20",
                    dst_port=None,
                    protocol="icmp",
                    direction="client_to_server",
                    seed=4919,
                    **kwargs,
                )

    def test_tcp_ordering_is_numeric_not_direction_based(self) -> None:
        value = compute_community_id(
            src_ip="198.51.100.20",
            src_port=443,
            dst_ip="192.0.2.10",
            dst_port=40000,
            protocol="tcp",
            direction="server_to_client",
            seed=4919,
        )
        self.assertEqual(
            reference_community_id(
                src_ip="198.51.100.20",
                src_port=443,
                dst_ip="192.0.2.10",
                dst_port=40000,
                protocol_number=6,
                direction="server_to_client",
                seed=4919,
            ),
            value,
        )

    def test_official_corelight_baseline_23_vectors(self) -> None:
        document = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(23, document["vector_count"])
        self.assertEqual(23, len(document["vectors"]))
        self.assertEqual("bf2a59debb5c10866fa2dbeeb93d960576dc150ea96564c37143a439402ab573", document["source_sha256"])
        failures = []
        for index, vector in enumerate(document["vectors"], 1):
            actual = compute_community_id_from_proto(
                protocol_number=vector["proto"],
                saddr=vector["saddr"],
                sport=vector["sport"],
                daddr=vector["daddr"],
                dport=vector["dport"],
                seed=0,
            )
            if actual != vector["communityid"]:
                failures.append((index, actual, vector["communityid"]))
            self.assertRegex(actual, r"^1:[A-Za-z0-9+/]{27}=$")
        self.assertEqual([], failures)

    def test_rsvp_portless_layout_has_no_port_bytes(self) -> None:
        value = compute_community_id(
            src_ip="10.1.12.1",
            src_port=None,
            dst_ip="10.1.12.2",
            dst_port=None,
            protocol="other",
            protocol_number=46,
            direction="client_to_server",
            seed=0,
        )
        payload = community_id_payload(
            src_ip="10.1.12.1",
            src_port=None,
            dst_ip="10.1.12.2",
            dst_port=None,
            protocol="other",
            protocol_number=46,
            direction="client_to_server",
            seed=0,
        )
        self.assertEqual("1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=", value)
        self.assertEqual(2 + 4 + 4 + 1 + 1, len(payload))

    def test_invalid_cid_input_is_rejected(self) -> None:
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id_from_proto(
                protocol_number=6,
                saddr="192.0.2.10",
                sport=None,
                daddr="198.51.100.20",
                dport=443,
                seed=4919,
            )
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id_from_proto(
                protocol_number=300,
                saddr="192.0.2.10",
                sport=40000,
                daddr="198.51.100.20",
                dport=443,
                seed=4919,
            )
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id_from_proto(
                protocol_number=6,
                saddr="not-an-ip",
                sport=40000,
                daddr="198.51.100.20",
                dport=443,
                seed=4919,
            )
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            compute_community_id_from_proto(
                protocol_number=1,
                saddr="192.0.2.10",
                sport=None,
                daddr="198.51.100.20",
                dport=0,
                seed=4919,
            )

    def test_wrong_endpoint_order_does_not_match_official_vector(self) -> None:
        expected = compute_community_id_from_proto(
            protocol_number=6,
            saddr="128.232.110.120",
            sport=34855,
            daddr="66.35.250.204",
            dport=80,
            seed=0,
        )
        observed_order_payload = (
            struct.pack("!H", 0)
            + ipaddress.ip_address("128.232.110.120").packed
            + ipaddress.ip_address("66.35.250.204").packed
            + bytes([6, 0])
            + struct.pack("!HH", 34855, 80)
        )
        wrong = "1:" + base64.b64encode(hashlib.sha1(observed_order_payload).digest()).decode("ascii")
        self.assertEqual("1:LQU9qZlK+B5F3KDmev6m5PMibrg=", expected)
        self.assertNotEqual(expected, wrong)

    def test_unrecognised_icmp_type_keeps_one_way_no_reversal_order(self) -> None:
        forward = compute_community_id_from_proto(
            protocol_number=1,
            saddr="10.0.0.1",
            sport=11,
            daddr="10.0.0.2",
            dport=0,
            seed=0,
        )
        reversed_observed = compute_community_id_from_proto(
            protocol_number=1,
            saddr="10.0.0.2",
            sport=11,
            daddr="10.0.0.1",
            dport=0,
            seed=0,
        )
        self.assertEqual("1:YHxtAirCG//0OzkcVAukqKQN9xM=", forward)
        self.assertNotEqual(forward, reversed_observed)
