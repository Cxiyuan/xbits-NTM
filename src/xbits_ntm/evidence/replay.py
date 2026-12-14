"""Build executable tcpreplay commands and verify their structured binding.

tcpreplay has no options for a PCAP digest, a PCAP URI, or a packet range.
Those values live in the structured ``evidence_ref`` fields instead
(``pcap_sha256``, ``pcap_uri``, ``interface``, ``packet_span``), and this
module checks the command against them exactly rather than searching the
command text for a digest substring.
"""

from __future__ import annotations

import re
import shlex
from typing import Any, Mapping

from .errors import EvidenceGateError

SHA256_RE = re.compile(r"^(?!0{64}$)[a-f0-9]{64}$")
REAL_TCPREPLAY_INTERFACE_OPTIONS = ("-i", "--intf1")


def _split(command: Any) -> list[str] | None:
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        return shlex.split(command)
    except ValueError:
        return None


def replay_command_binds_evidence(command: Any, evidence: Any) -> bool:
    """Return true only for a real tcpreplay command bound to exact fields.

    The command must be ``tcpreplay -i <interface> <pcap_uri>`` (or the real
    ``--intf1`` spelling) with no other options.  The digest is bound through
    the exact structured ``pcap_sha256`` field, not through a substring search.
    """

    if not isinstance(evidence, Mapping):
        return False
    digest = evidence.get("pcap_sha256")
    pcap_uri = evidence.get("pcap_uri")
    interface = evidence.get("interface")
    if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
        return False
    if not isinstance(pcap_uri, str) or not pcap_uri:
        return False
    if not isinstance(interface, str) or not interface:
        return False
    argv = _split(command)
    if argv is None or argv[0] != "tcpreplay":
        return False
    args = argv[1:]
    if len(args) != 3:
        return False
    option, command_interface, command_uri = args
    if option not in REAL_TCPREPLAY_INTERFACE_OPTIONS:
        return False
    return command_interface == interface and command_uri == pcap_uri


def build_replay_command(
    *,
    pcap_uri: str,
    interface: str,
    pcap_sha256: str | None = None,
    packet_span: Mapping[str, Any] | None = None,
) -> str:
    """Build a real tcpreplay invocation.

    ``pcap_sha256`` and ``packet_span`` are accepted for caller compatibility
    but are deliberately not rendered as command options; tcpreplay does not
    support them.  They remain structured evidence_ref fields.
    """

    del pcap_sha256, packet_span
    return " ".join(shlex.quote(part) for part in ("tcpreplay", "-i", interface, pcap_uri))


def assert_replay_command_binds_evidence(command: Any, evidence: Any) -> None:
    if not replay_command_binds_evidence(command, evidence):
        raise EvidenceGateError(
            "replay_command must be a real tcpreplay -i <interface> <pcap_uri> command "
            "bound to the exact structured pcap_sha256, pcap_uri, and interface"
        )
