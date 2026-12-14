"""Build and verify replay commands that bind the exact PCAP digest."""

from __future__ import annotations

import shlex
from typing import Any, Mapping

from .errors import EvidenceGateError


def replay_command_binds_sha(command: str, pcap_sha256: str) -> bool:
    return isinstance(command, str) and (pcap_sha256 in command or "{pcap_sha256}" in command)


def build_replay_command(
    *,
    pcap_sha256: str,
    pcap_uri: str,
    interface: str,
    packet_span: Mapping[str, Any] | None = None,
) -> str:
    command = [
        "tcpreplay",
        "-i",
        interface,
        f"--pcap-sha256={pcap_sha256}",
        f"--pcap-uri={pcap_uri}",
    ]
    if packet_span is not None:
        start = packet_span.get("start_packet_no")
        end = packet_span.get("end_packet_no")
        if isinstance(start, int) and isinstance(end, int):
            command.extend([f"--start-packet={start}", f"--end-packet={end}"])
        elif isinstance(packet_span.get("packet_index"), int):
            command.append(f"--packet-index={packet_span['packet_index']}")
        elif isinstance(packet_span.get("byte_offset"), int):
            command.append(f"--byte-offset={packet_span['byte_offset']}")
    return " ".join(shlex.quote(part) for part in command)


def assert_replay_command_binds_sha(command: Any, pcap_sha256: Any) -> None:
    if not isinstance(command, str) or not command:
        raise EvidenceGateError("replay_command must be a non-empty string")
    if not isinstance(pcap_sha256, str) or not pcap_sha256:
        raise EvidenceGateError("pcap_sha256 must be a non-empty string")
    if not replay_command_binds_sha(command, pcap_sha256):
        raise EvidenceGateError("replay_command does not bind pcap_sha256")
