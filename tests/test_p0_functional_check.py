from __future__ import annotations

import re
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "poc" / "capture-gateway" / "harness" / "scripts" / "p0-functional-check.sh"
TESTDATA = ROOT / "poc" / "capture-gateway" / "testdata"
COUNTER = re.compile(r"^([a-z0-9_]+)=([0-9]+)$", re.MULTILINE)


def count_only(path: Path) -> tuple[str, dict[str, int]]:
    completed = subprocess.run(
        ["bash", str(SCRIPT), "--count-only", str(path)],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return completed.stdout, {name: int(value) for name, value in COUNTER.findall(completed.stdout)}


def _ipv4_tcp_frame() -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        0,
        0,
        64,
        6,
        0,
        bytes((192, 0, 2, 1)),
        bytes((198, 51, 100, 2)),
    )
    tcp = struct.pack("!HHIIHHHH", 49152, 443, 0, 0, 5 << 12, 0, 0, 0)
    return ethernet + ipv4 + tcp


def _write_big_endian_zero_udp_pcap(path: Path) -> None:
    frame = _ipv4_tcp_frame()
    data = bytearray(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index in range(2):
        data.extend(struct.pack(">IIII", index, 0, len(frame), len(frame)))
        data.extend(frame)
    path.write_bytes(data)


class P0FunctionalCheckCountTests(unittest.TestCase):
    def test_fixed_little_endian_corpus_is_fully_matching(self) -> None:
        output, counts = count_only(TESTDATA / "fixed-64b.pcap")
        self.assertIn("endianness=little-endian", output)
        self.assertEqual(
            {
                "packets": 128,
                "udp": 128,
                "udp_dst_9000": 128,
                "match_some_delivered": 384,
                "filtered_out": 0,
                "recording_packets": 128,
            },
            counts,
        )

    def test_big_endian_mixed_corpus_uses_filter_matches_not_total_frames(self) -> None:
        output, counts = count_only(TESTDATA / "mixed-5tuple-be.pcap")
        self.assertIn("endianness=big-endian", output)
        self.assertEqual(
            {
                "packets": 12,
                "udp": 8,
                "udp_dst_9000": 8,
                "match_some_delivered": 24,
                "filtered_out": 12,
                "recording_packets": 12,
            },
            counts,
        )

    def test_zero_match_corpus_expects_zero_delivery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-zero-match-") as temporary:
            pcap = Path(temporary) / "tcp-only-be.pcap"
            _write_big_endian_zero_udp_pcap(pcap)
            output, counts = count_only(pcap)
        self.assertIn("endianness=big-endian", output)
        self.assertEqual(2, counts["packets"])
        self.assertEqual(0, counts["udp"])
        self.assertEqual(0, counts["udp_dst_9000"])
        self.assertEqual(0, counts["match_some_delivered"])
        self.assertEqual(6, counts["filtered_out"])
        self.assertEqual(2, counts["recording_packets"])


if __name__ == "__main__":
    unittest.main()
