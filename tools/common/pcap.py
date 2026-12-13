#!/usr/bin/env python3
"""Minimal, dependency-free pcap/pcapng reader used by the PoC tooling.

The reader only extracts what the PoC needs: packet count, captured lengths,
timestamps, link type and a SHA-256 of the whole file.  It intentionally does
not decode protocols; the traffic generator uses Scapy for that.
"""

from __future__ import annotations

import hashlib
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

# magic bytes -> (endianness, timestamp resolution exponent)
PCAP_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 6),
    b"\xa1\xb2\xc3\xd4": (">", 6),
    b"\x4d\x3c\xb2\xa1": ("<", 9),
    b"\xa1\xb2\x3c\x4d": (">", 9),
}


@dataclass
class PcapInfo:
    """Summary of a pcap/pcapng file."""

    path: str
    format: str
    packets: int
    total_captured_bytes: int
    min_len: int | None
    max_len: int | None
    avg_len: float
    lengths: dict[int, int]
    sha256: str
    size: int
    snaplen: int | None = None
    linktype: int | None = None
    first_ts: float | None = None
    last_ts: float | None = None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "format": self.format,
            "packets": self.packets,
            "total_captured_bytes": self.total_captured_bytes,
            "min_len": self.min_len,
            "max_len": self.max_len,
            "avg_len": round(self.avg_len, 6),
            "lengths": {str(k): v for k, v in sorted(self.lengths.items())},
            "sha256": self.sha256,
            "size": self.size,
            "snaplen": self.snaplen,
            "linktype": self.linktype,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
        }


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _classic_records(
    handle: BinaryIO, endian: str, ts_exp: int, snaplen: int
) -> Iterator[tuple[float | None, int, int, bytes]]:
    while True:
        header = handle.read(16)
        if not header:
            return
        if len(header) != 16:
            raise ValueError("truncated pcap packet header")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", header)
        if incl_len > snaplen and snaplen:
            # Some writers exceed the global snaplen; keep reading rather than
            # rejecting the file, but report the record length as written.
            pass
        data = handle.read(incl_len)
        if len(data) != incl_len:
            raise ValueError("truncated pcap packet data")
        ts = ts_sec + ts_frac / (10**ts_exp)
        yield ts, incl_len, orig_len, data


def _pcapng_blocks(handle: BinaryIO) -> Iterator[tuple[str, bytes, bytes]]:
    """Yield (block_type, body, endian) for every block in a pcapng file."""
    section_endian: str | None = None
    while True:
        header = handle.read(8)
        if not header:
            return
        if len(header) != 8:
            raise ValueError("truncated pcapng block header")

        if header[:4] == PCAPNG_MAGIC:
            # Section Header Block: byte-order magic is the first 4 bytes of
            # the body (offset 8 in the block).
            rest = handle.read(4)
            if len(rest) != 4:
                raise ValueError("truncated pcapng section header")
            bom = rest
            if bom == b"\x1a\x2b\x3c\x4d":
                section_endian = ">"
            elif bom == b"\x4d\x3c\x2b\x1a":
                section_endian = "<"
            else:
                raise ValueError(f"invalid pcapng byte-order magic: {bom.hex()}")
            total_len = struct.unpack(section_endian + "I", header[4:8])[0]
            if total_len < 12 or total_len > 64 * 1024 * 1024:
                raise ValueError(f"invalid pcapng section length: {total_len}")
            body = bom + handle.read(total_len - 16)
            if len(body) != total_len - 12:
                raise ValueError("truncated pcapng section header body")
            trailer = handle.read(4)
            if len(trailer) != 4:
                raise ValueError("truncated pcapng section header trailer")
            yield "shb", body, section_endian
            continue

        if section_endian is None:
            raise ValueError("pcapng block before section header block")

        block_type, total_len = struct.unpack(section_endian + "II", header)
        if total_len < 12 or total_len > 64 * 1024 * 1024:
            raise ValueError(f"invalid pcapng block length: {total_len}")
        body = handle.read(total_len - 12)
        if len(body) != total_len - 12:
            raise ValueError("truncated pcapng block body")
        trailer = handle.read(4)
        if len(trailer) != 4:
            raise ValueError("truncated pcapng block trailer")
        trailing_len = struct.unpack(section_endian + "I", trailer)[0]
        if trailing_len != total_len:
            raise ValueError("pcapng block length trailer mismatch")
        yield str(block_type), body, section_endian


def _pcapng_records(
    handle: BinaryIO,
) -> Iterator[tuple[float | None, int, int, bytes]]:
    ts_resol = 6
    snaplen = 0
    for block_type, body, endian in _pcapng_blocks(handle):
        if block_type == "shb":
            ts_resol = 6
            snaplen = 0
            continue
        if block_type == "1":  # Interface Description Block
            if len(body) < 8:
                raise ValueError("truncated pcapng interface description block")
            _linktype, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
            # Parse options for if_tsresol (code 9).
            offset = 8
            while offset + 4 <= len(body):
                code, length = struct.unpack(endian + "HH", body[offset : offset + 4])
                offset += 4
                if code == 0:
                    break
                value = body[offset : offset + length]
                offset += length + ((4 - length % 4) % 4)
                if code == 9 and length == 1:
                    ts_resol = value[0]
            continue
        if block_type == "6":  # Enhanced Packet Block
            if len(body) < 20:
                raise ValueError("truncated pcapng enhanced packet block")
            _ifid, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                endian + "IIIII", body[:20]
            )
            data = body[20 : 20 + cap_len]
            if len(data) != cap_len:
                raise ValueError("truncated pcapng enhanced packet data")
            ts = ((ts_high << 32) | ts_low) / (10**ts_resol)
            yield ts, cap_len, orig_len, data
            continue
        if block_type == "3":  # Simple Packet Block
            if len(body) < 4:
                raise ValueError("truncated pcapng simple packet block")
            orig_len = struct.unpack(endian + "I", body[:4])[0]
            captured = len(body) - 4
            if snaplen:
                captured = min(captured, snaplen)
            data = body[4 : 4 + captured]
            yield None, len(data), orig_len, data
            continue
        if block_type == "2":  # Obsolete Packet Block
            if len(body) < 20:
                raise ValueError("truncated pcapng packet block")
            _ifid, _drops, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                endian + "HHIIII", body[:20]
            )
            data = body[20 : 20 + cap_len]
            if len(data) != cap_len:
                raise ValueError("truncated pcapng packet block data")
            ts = ((ts_high << 32) | ts_low) / (10**ts_resol)
            yield ts, cap_len, orig_len, data
            continue
        # Unknown block types are allowed by pcapng and skipped.


def iter_packets(path: str | Path) -> Iterator[tuple[float | None, int, int, bytes]]:
    """Yield (timestamp, captured_len, original_len, data) for every packet."""
    path = Path(path)
    with open(path, "rb") as handle:
        magic = handle.read(4)
        if not magic:
            raise ValueError(f"empty capture file: {path}")
        if magic == PCAPNG_MAGIC:
            handle.seek(0)
            yield from _pcapng_records(handle)
            return
        if magic not in PCAP_MAGICS:
            raise ValueError(f"unsupported capture magic {magic.hex()}: {path}")
        endian, ts_exp = PCAP_MAGICS[magic]
        rest = handle.read(20)
        if len(rest) != 20:
            raise ValueError(f"truncated pcap global header: {path}")
        _vmaj, _vmin, _thiszone, _sigfigs, snaplen, _network = struct.unpack(
            endian + "HHiiII", rest
        )
        yield from _classic_records(handle, endian, ts_exp, snaplen)


def pcap_info(path: str | Path) -> PcapInfo:
    path = Path(path)
    size = path.stat().st_size
    digest = sha256_file(path)
    lengths: Counter[int] = Counter()
    packets = 0
    total = 0
    first_ts: float | None = None
    last_ts: float | None = None
    linktype: int | None = None
    snaplen: int | None = None
    with open(path, "rb") as probe:
        fmt = "pcapng" if probe.read(4) == PCAPNG_MAGIC else "pcap"

    # Read the global header once for metadata; iter_packets re-reads the file.
    if fmt == "pcap":
        with open(path, "rb") as handle:
            magic = handle.read(4)
            endian, _ = PCAP_MAGICS[magic]
            rest = handle.read(20)
            _vmaj, _vmin, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
                endian + "HHiiII", rest
            )

    for ts, cap_len, _orig_len, _data in iter_packets(path):
        packets += 1
        total += cap_len
        lengths[cap_len] += 1
        if ts is not None:
            if first_ts is None:
                first_ts = ts
            last_ts = ts

    avg = total / packets if packets else 0.0
    return PcapInfo(
        path=str(path),
        format=fmt,
        packets=packets,
        total_captured_bytes=total,
        min_len=min(lengths) if lengths else None,
        max_len=max(lengths) if lengths else None,
        avg_len=avg,
        lengths=dict(lengths),
        sha256=digest,
        size=size,
        snaplen=snaplen,
        linktype=linktype,
        first_ts=first_ts,
        last_ts=last_ts,
    )
