#!/usr/bin/env python3
"""Generate reproducible IMIX and 64-byte pcap files for the capture-entry PoC.

Length convention
-----------------
A pcap record contains the Ethernet frame from the destination MAC through the
last payload byte.  It does **not** contain the 4-byte Ethernet FCS/CRC, the
8-byte preamble/SFD, or the 12-byte inter-frame gap.  Both bases are provided:

* ``wire``  : the on-wire Ethernet frame *including FCS* is 64/594/1514 bytes,
              so the pcap record is 60/590/1510 bytes.
* ``pcap``  : the pcap record itself is 64/594/1514 bytes, so the on-wire
              frame including FCS is 68/598/1518 bytes.

For a 1 Gbps line, the classic 64-byte frame target (1,488,095 pps) requires
the ``wire`` basis: 60 pcap bytes + 4 FCS + 8 preamble/SFD + 12 IFG = 84 bytes
on the wire.  Use the ``pcap`` basis only when a tool or contract explicitly
defines frame length as the captured length.
"""

from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.pcap import pcap_info, sha256_file  # noqa: E402

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

try:
    from scapy.all import Ether, IP, Raw, UDP  # noqa: E402
    from scapy.utils import PcapWriter  # noqa: E402
except ImportError as exc:  # pragma: no cover - exercised by CI install check
    raise SystemExit(
        "Scapy is required to generate pcaps; install ci/requirements-poc.txt"
    ) from exc

FCS_BYTES = 4
PREAMBLE_SFD_IFG_BYTES = 8 + 12
LINE_OVERHEAD = FCS_BYTES + PREAMBLE_SFD_IFG_BYTES  # pcap_len -> line_len
IMIX_PATTERN = (0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2)  # 7 small : 4 medium : 1 large
IMIX_WIRE_LENGTHS = (64, 594, 1514)
IMIX_PCAP_LENGTHS = (64, 594, 1514)
SMALL_WIRE_FRAME = 64
SMALL_PCAP_FRAME = 64


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def frame_bytes(basis: str, size_class: int, small: bool) -> int:
    """Return the pcap record length for a size class."""
    if small:
        return SMALL_WIRE_FRAME - 4 if basis == "wire" else SMALL_PCAP_FRAME
    lengths = IMIX_WIRE_LENGTHS if basis == "wire" else IMIX_PCAP_LENGTHS
    value = lengths[size_class]
    return value - 4 if basis == "wire" else value


def flow_addresses(flow: int) -> tuple[str, str, int]:
    """Return deterministic (src_ip, dst_ip, src_port) for a flow index."""
    flow &= 0xFFFF
    src_ip = f"10.{(flow >> 8) & 0xFF}.{flow & 0xFF}.1"
    sport = 1024 + (flow % 60000)
    return src_ip, "192.0.2.2", sport


def _ip_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(header) // 2), header))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def _fast_template(length: int, flow: int) -> bytes:
    """Build one Ethernet/IPv4/UDP frame template without Scapy per packet.

    IPv4 UDP checksum is 0 (legal: "no checksum").  The IPv4 header checksum is
    computed.  The first four payload bytes are the sequence number and are
    patched per packet; the rest is a constant 0x78 fill.
    """
    src_ip, dst_ip, sport = flow_addresses(flow)
    payload_len = length - 14 - 20 - 8
    if payload_len < 4:
        raise ValueError(f"frame length {length} is too small for IPv4/UDP")
    src = bytes(int(part) for part in src_ip.split("."))
    dst = bytes(int(part) for part in dst_ip.split("."))
    eth = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + struct.pack("!H", 0x0800)
    )
    ip_total = 20 + 8 + payload_len
    ip_base = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0,
        0x4000,
        64,
        17,
        0,
        src,
        dst,
    )
    checksum = _ip_checksum(ip_base)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0,
        0x4000,
        64,
        17,
        checksum,
        src,
        dst,
    )
    udp = struct.pack("!HHHH", sport, 9000, 8 + payload_len, 0)
    payload = b"\x00\x00\x00\x00" + b"x" * (payload_len - 4)
    frame = eth + ip_header + udp + payload
    if len(frame) != length:
        raise AssertionError(f"fast template {len(frame)} != {length}")
    return frame


def write_fast(
    path: Path,
    packets: int,
    basis: str,
    flows: int,
    *,
    imix: bool,
) -> dict[int, int]:
    """Fast equivalent of the Scapy writers, for million-packet replays."""
    expected: Counter[int] = Counter()
    templates: dict[tuple[int, int], bytes] = {}
    start = int(__import__("time").time())
    with open(path, "wb") as handle:
        handle.write(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        )
        buffer = bytearray()
        for index in range(packets):
            if imix:
                size_class = IMIX_PATTERN[index % len(IMIX_PATTERN)]
                length = frame_bytes(basis, size_class, small=False)
            else:
                length = frame_bytes(basis, 0, small=True)
            expected[length] += 1
            flow = index % max(flows, 1)
            key = (length, flow)
            template = templates.get(key)
            if template is None:
                template = _fast_template(length, flow)
                templates[key] = template
            sequence = struct.pack("!I", index & 0xFFFFFFFF)
            frame = template[:42] + sequence + template[46:]
            record = struct.pack(
                "<IIII", start + index // 1_000_000, index % 1_000_000, length, length
            )
            buffer += record
            buffer += frame
            if len(buffer) >= 4 * 1024 * 1024:
                handle.write(buffer)
                buffer.clear()
        if buffer:
            handle.write(buffer)
    return dict(expected)


def write_imix(path: Path, packets: int, basis: str, flows: int) -> dict[int, int]:
    expected: Counter[int] = Counter()
    writer = PcapWriter(str(path), linktype=1, sync=True)
    try:
        for index in range(packets):
            size_class = IMIX_PATTERN[index % len(IMIX_PATTERN)]
            length = frame_bytes(basis, size_class, small=False)
            expected[length] += 1
            flow = index % max(flows, 1)
            src_ip, dst_ip, sport = flow_addresses(flow)
            payload_len = length - 14 - 20 - 8
            if payload_len < 4:
                raise ValueError(f"frame length {length} is too small for IPv4/UDP")
            payload = struct.pack("!I", index & 0xFFFFFFFF) + b"x" * (payload_len - 4)
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=src_ip, dst=dst_ip, ttl=64)
                / UDP(sport=sport, dport=9000)
                / Raw(payload)
            )
            if len(pkt) != length:
                raise AssertionError(f"built {len(pkt)} bytes, expected {length}")
            writer.write(pkt)
    finally:
        writer.close()
    return dict(expected)


def write_small64(path: Path, packets: int, basis: str, flows: int) -> dict[int, int]:
    length = frame_bytes(basis, 0, small=True)
    writer = PcapWriter(str(path), linktype=1, sync=True)
    try:
        for index in range(packets):
            flow = index % max(flows, 1)
            src_ip, dst_ip, sport = flow_addresses(flow)
            payload_len = length - 14 - 20 - 8
            if payload_len < 4:
                raise ValueError(f"frame length {length} is too small for IPv4/UDP")
            payload = struct.pack("!I", index & 0xFFFFFFFF) + b"x" * (payload_len - 4)
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=src_ip, dst=dst_ip, ttl=64)
                / UDP(sport=sport, dport=9000)
                / Raw(payload)
            )
            if len(pkt) != length:
                raise AssertionError(f"built {len(pkt)} bytes, expected {length}")
            writer.write(pkt)
    finally:
        writer.close()
    return {length: packets}


def target_rates(info: dict, bps: int = 1_000_000_000) -> dict:
    avg_pcap = info["avg_len"]
    avg_wire = avg_pcap + FCS_BYTES
    avg_line = avg_pcap + LINE_OVERHEAD
    return {
        "avg_pcap_len": round(avg_pcap, 6),
        "avg_wire_len_incl_fcs": round(avg_wire, 6),
        "avg_line_len": round(avg_line, 6),
        "pps_at_1gbps": round(bps / (8 * avg_line), 3),
        "pcap_mbps_at_1gbps": round(bps * avg_pcap / avg_line / 1_000_000, 6),
        "wire_mbps_at_1gbps": round(bps * avg_wire / avg_line / 1_000_000, 6),
        "wire_mbps_at_pps_1_488_095": round(
            1_488_095 * avg_wire * 8 / 1_000_000, 6
        ),
        "line_mbps_at_pps_1_488_095": round(
            1_488_095 * avg_line * 8 / 1_000_000, 6
        ),
    }


def verify_file(path: Path, expected: dict[int, int]) -> dict:
    info = pcap_info(path).to_dict()
    actual = {int(k): v for k, v in info["lengths"].items()}
    if info["packets"] != sum(expected.values()):
        raise AssertionError(
            f"{path.name}: packet count {info['packets']} != {sum(expected.values())}"
        )
    if actual != expected:
        raise AssertionError(f"{path.name}: length histogram {actual} != {expected}")
    return info


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--outdir",
        default="poc-artifacts/pcaps",
        help="directory for generated pcaps and manifest",
    )
    parser.add_argument(
        "--basis",
        choices=("wire", "pcap", "both"),
        default="wire",
        help="wire = on-wire frame including FCS is 64/594/1514; "
        "pcap = captured record is 64/594/1514 (default: wire)",
    )
    parser.add_argument(
        "--packets",
        type=int,
        default=120_000,
        help="packets per file (IMIX ratio is exact when divisible by 12; default 120000)",
    )
    parser.add_argument(
        "--flows",
        type=int,
        default=1,
        help="number of deterministic 5-tuples to use (default 1)",
    )
    parser.add_argument(
        "--engine",
        choices=("fast", "scapy"),
        default="fast",
        help="fast: dependency-light raw pcap writer (default, suitable for "
        "million-packet files); scapy: Scapy per-packet writer",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="suppress the summary table"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.packets <= 0:
        raise SystemExit("--packets must be positive")
    if args.flows <= 0:
        raise SystemExit("--flows must be positive")
    if args.packets % len(IMIX_PATTERN) != 0:
        print(
            f"warning: --packets={args.packets} is not divisible by 12; "
            "the IMIX ratio is approximate for the final partial group",
            file=sys.stderr,
        )

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    bases = ["wire", "pcap"] if args.basis == "both" else [args.basis]
    files: dict[str, dict] = {}
    expected_all: dict[str, dict[int, int]] = {}

    for basis in bases:
        imix_name = f"imix-{basis}.pcap"
        small_name = f"small64-{basis}.pcap"
        if args.engine == "scapy":
            expected_all[imix_name] = write_imix(
                outdir / imix_name, args.packets, basis, args.flows
            )
            expected_all[small_name] = write_small64(
                outdir / small_name, args.packets, basis, args.flows
            )
        else:
            expected_all[imix_name] = write_fast(
                outdir / imix_name, args.packets, basis, args.flows, imix=True
            )
            expected_all[small_name] = write_fast(
                outdir / small_name, args.packets, basis, args.flows, imix=False
            )
        for name in (imix_name, small_name):
            files[name] = verify_file(outdir / name, expected_all[name])

    manifest = {
        "schema_version": 1,
        "generated_at": utc_now(),
        "generator": "tools/traffic/generate_pcaps.py",
        "engine": args.engine,
        "basis": args.basis,
        "packets_per_file": args.packets,
        "flows": args.flows,
        "imix_ratio": {"small": 7, "medium": 4, "large": 1},
        "length_convention": {
            "pcap_includes_fcs": False,
            "pcap_includes_preamble_sfd_ifg": False,
            "fcs_bytes": FCS_BYTES,
            "preamble_sfd_ifg_bytes": PREAMBLE_SFD_IFG_BYTES,
            "wire_overhead_bytes_per_frame": FCS_BYTES,
            "line_overhead_bytes_per_frame": LINE_OVERHEAD,
        },
        "files": files,
        "targets": {
            name: target_rates(info)
            for name, info in files.items()
            if name.startswith("imix-")
        }
        | {
            name: target_rates(info)
            for name, info in files.items()
            if name.startswith("small64-")
        },
    }
    manifest_path = outdir / "pcap-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    sums = []
    for name in sorted(files):
        sums.append(f"{sha256_file(outdir / name)}  {name}")
    (outdir / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")

    if not args.quiet:
        print(
            f"generated {len(files)} pcap(s) in {outdir} "
            f"(basis={args.basis}, packets/file={args.packets}, flows={args.flows})"
        )
        print()
        print(
            "| file | packets | pcap len | wire avg (+4 FCS) | line avg (+24) | "
            "pps@1Gbps | pcap MB/s@1Gbps |"
        )
        print("|---|---:|---|---:|---:|---:|---:|")
        for name in sorted(files):
            info = files[name]
            avg_pcap = info["avg_len"]
            avg_wire = avg_pcap + FCS_BYTES
            avg_line = avg_pcap + LINE_OVERHEAD
            pps = 1_000_000_000 / (8 * avg_line)
            pcap_mbps = 1_000_000_000 * avg_pcap / avg_line / 1_000_000
            lengths = ",".join(str(k) for k in sorted(int(x) for x in info["lengths"]))
            print(
                f"| {name} | {info['packets']} | {lengths} | "
                f"{avg_wire:.1f} | {avg_line:.1f} | {pps:.0f} | {pcap_mbps:.1f} |"
            )
        print()
        print(f"manifest: {manifest_path}")
        print(f"checksums: {outdir / 'SHA256SUMS'}")
        print()
        print(
            "FCS/CRC is NOT in the pcap. Wire frame (incl FCS) = pcap + 4. "
            "Line length (used for line-rate math) = pcap + 4 + 8 + 12 = pcap + 24."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
