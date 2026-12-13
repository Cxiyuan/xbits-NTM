#!/usr/bin/env python3
"""Shared helpers for traffic replay and arrival verification.

The module deliberately keeps policy out of the low-level functions: it builds
and runs tcpreplay commands, snapshots kernel counters, and parses the output.
Verdicts live in the CLIs so the same helpers can be reused by the PoC runner.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

FCS_BYTES = 4
PREAMBLE_SFD_IFG_BYTES = 8 + 12
LINE_OVERHEAD = FCS_BYTES + PREAMBLE_SFD_IFG_BYTES  # pcap_len -> line_len


def compute_rate_breakdown(pps: float, avg_pcap_len: float) -> dict[str, float]:
    """Return pcap/wire/line bit rates for a packet rate.

    pcap: bytes in the capture record (no FCS, no preamble/IFG).
    wire: Ethernet frame including FCS (pcap + 4), excluding preamble/IFG.
    line: wire + 8 preamble/SFD + 12 IFG = pcap + 24, used for line-rate math.
    """
    return {
        "pcap_bps": pps * avg_pcap_len * 8.0,
        "wire_bps": pps * (avg_pcap_len + FCS_BYTES) * 8.0,
        "line_bps": pps * (avg_pcap_len + LINE_OVERHEAD) * 8.0,
    }


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def sha256_text(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def compute_pps(bps: float, avg_pcap_len: float, line_overhead: int = LINE_OVERHEAD) -> float:
    """Packets per second needed to reach line-rate bps.

    ``line_overhead`` is pcap_len -> line_len (FCS + preamble/SFD + IFG).
    """
    if bps <= 0:
        raise ValueError("bps must be positive")
    line_len = avg_pcap_len + line_overhead
    if line_len <= 0:
        raise ValueError("line length must be positive")
    return bps / (8.0 * line_len)


def compute_bps_from_pps(pps: float, avg_pcap_len: float, line_overhead: int = LINE_OVERHEAD) -> tuple[float, float]:
    """Return (pcap bps, line-rate bps) for a packet rate."""
    rates = compute_rate_breakdown(pps, avg_pcap_len)
    if line_overhead != LINE_OVERHEAD:
        # Keep the explicit override used by callers/tests.
        rates["line_bps"] = pps * (avg_pcap_len + line_overhead) * 8.0
    return rates["pcap_bps"], rates["line_bps"]


def ns_prefix(namespace: str | None) -> list[str]:
    return ["ip", "netns", "exec", namespace] if namespace else []


def run(
    argv: list[str],
    *,
    namespace: str | None = None,
    check: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    full = ns_prefix(namespace) + argv
    result = subprocess.run(
        full,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"{shlex.join(full)} failed ({result.returncode}): {detail}")
    return result


def read_text(path: str, namespace: str | None = None) -> str:
    if namespace:
        result = run(["cat", path], namespace=namespace)
        if result.returncode != 0:
            return ""
        return result.stdout
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def interface_exists(iface: str, namespace: str | None = None) -> bool:
    result = run(["ip", "link", "show", "dev", iface], namespace=namespace)
    return result.returncode == 0


def parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    """Parse /proc/net/dev into interface -> counter dict."""
    out: dict[str, dict[str, int]] = {}
    fields = (
        "rx_bytes",
        "rx_packets",
        "rx_errs",
        "rx_drop",
        "rx_fifo",
        "rx_frame",
        "rx_compressed",
        "rx_multicast",
        "tx_bytes",
        "tx_packets",
        "tx_errs",
        "tx_drop",
        "tx_fifo",
        "tx_colls",
        "tx_carrier",
        "tx_compressed",
    )
    for line in text.splitlines():
        if ":" not in line:
            continue
        name, values = line.split(":", 1)
        name = name.strip()
        if not name or name == "Inter-|   Receive":
            continue
        parts = values.split()
        if len(parts) < 16:
            continue
        try:
            out[name] = {key: int(value) for key, value in zip(fields, parts[:16])}
        except ValueError:
            continue
    return out


def parse_softnet_stat(text: str) -> dict[str, int]:
    """Parse /proc/net/softnet_stat.

    Column layout (kernel 6.8): processed, dropped, time_squeeze, ... The
    remaining columns are cpuid/collision-ish values and are kept as an
    anonymous sum only for context.
    """
    cpus: list[dict[str, int]] = []
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            values = [int(value, 16) for value in parts]
        except ValueError:
            continue
        if len(values) < 3:
            continue
        cpus.append(
            {
                "processed": values[0],
                "dropped": values[1],
                "time_squeeze": values[2],
            }
        )
    if not cpus:
        return {"cpu_count": 0, "processed": 0, "dropped": 0, "time_squeeze": 0}
    return {
        "cpu_count": len(cpus),
        "processed": sum(item["processed"] for item in cpus),
        "dropped": sum(item["dropped"] for item in cpus),
        "time_squeeze": sum(item["time_squeeze"] for item in cpus),
    }


def parse_ip_link_stats(stdout: str) -> dict[str, dict[str, int]]:
    """Parse ``ip -j -s -s link show dev IFACE`` output."""
    import json

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return {}
    if not data or not isinstance(data, list):
        return {}
    entry = data[0]
    stats = entry.get("stats64") or entry.get("stats") or {}
    out: dict[str, dict[str, int]] = {"rx": {}, "tx": {}}
    for direction in ("rx", "tx"):
        values = stats.get(direction, {})
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            try:
                out[direction][key] = int(value)
            except (TypeError, ValueError):
                continue
    return out


def parse_ss_packet_sockets(
    stdout: str, *, command_ok: bool | None = None
) -> dict[str, Any]:
    """Extract per-AF_PACKET-socket drop counters from ``ss -f link -m -p``.

    ``skmem:(r0,rb...,t0,tb...,f0,w0,o0,bl0,d0)`` exposes the socket's drop
    counter as ``dN``.  This is one of the few interface-independent ways to
    see drops on an AF_PACKET socket without instrumenting the consumer.

    ``available`` requires both a successful command boundary and at least one
    parsed AF_PACKET socket row.  A header-only response means the per-socket
    drop data was not read, so it is unknown rather than a trusted zero.
    """
    entries: list[dict[str, Any]] = []
    total_drops = 0
    for line in stdout.splitlines():
        if "skmem:" not in line:
            continue
        drop_match = re.search(r"(?:^|,)\s*d(\d+)", line)
        drops = int(drop_match.group(1)) if drop_match else None
        if drops is not None:
            total_drops += drops
        process = None
        pid = None
        proc_match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if proc_match:
            process = proc_match.group(1)
            pid = int(proc_match.group(2))
        iface = None
        iface_match = re.search(r"\s([A-Za-z0-9_.:@-]+)\s+\*", line)
        if iface_match:
            iface = iface_match.group(1)
        entries.append(
            {
                "line": line.strip(),
                "iface": iface,
                "process": process,
                "pid": pid,
                "drops": drops,
            }
        )
    # A header-only ss response contains no AF_PACKET socket rows.  Treat it
    # as unavailable: rc==0 alone is not proof that per-socket drops were read.
    available = command_ok is not False and bool(entries)
    return {
        "available": available,
        "entries": entries,
        "drop_sum": total_drops,
    }


def parse_tc_qdisc(stdout: str) -> dict[str, Any]:
    """Extract aggregate sent/dropped counters from ``tc -s qdisc``."""
    sent_bytes = 0
    sent_packets = 0
    dropped = 0
    overlimits = 0
    backlog_bytes = 0
    backlog_packets = 0
    found = False
    for line in stdout.splitlines():
        match = re.search(
            r"Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkt\s+\(dropped\s+(\d+),\s+overlimits\s+(\d+)",
            line,
        )
        if match:
            found = True
            sent_bytes += int(match.group(1))
            sent_packets += int(match.group(2))
            dropped += int(match.group(3))
            overlimits += int(match.group(4))
        backlog = re.search(r"backlog\s+(\d+)b\s+(\d+)p", line)
        if backlog:
            backlog_bytes += int(backlog.group(1))
            backlog_packets += int(backlog.group(2))
    return {
        "available": found,
        "sent_bytes": sent_bytes,
        "sent_packets": sent_packets,
        "dropped": dropped,
        "overlimits": overlimits,
        "backlog_bytes": backlog_bytes,
        "backlog_packets": backlog_packets,
    }


def parse_ethtool_stats(stdout: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if not any(token in key.lower() for token in ("drop", "err", "miss", "discard", "fifo", "overrun")):
            continue
        try:
            out[key] = int(value.strip())
        except ValueError:
            continue
    return out


def parse_proc_net_packet(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if not parts or parts[0] == "sk":
            continue
        if len(parts) < 10:
            continue
        try:
            entries.append(
                {
                    "sk": parts[0],
                    "refcnt": int(parts[1], 16),
                    "type": parts[2],
                    "proto": parts[3],
                    "iface": parts[4],
                    "r": parts[5],
                    "rmem": int(parts[6]),
                    "user": parts[7],
                    "inode": parts[8],
                }
            )
        except ValueError:
            continue
    return entries


def snapshot(iface: str, namespace: str | None = None) -> dict[str, Any]:
    """Capture all independent arrival counters at one instant."""
    started = time.monotonic()
    proc_net_dev = parse_proc_net_dev(read_text("/proc/net/dev", namespace))
    softnet = parse_softnet_stat(read_text("/proc/net/softnet_stat", namespace))
    ip_result = run(["ip", "-j", "-s", "-s", "link", "show", "dev", iface], namespace=namespace)
    ip_stats = parse_ip_link_stats(ip_result.stdout) if ip_result.returncode == 0 else {}
    packet_sockets = parse_proc_net_packet(read_text("/proc/net/packet", namespace))

    ss_result = run(["ss", "-f", "link", "-a", "-m", "-p"], namespace=namespace)
    ss = parse_ss_packet_sockets(
        ss_result.stdout, command_ok=ss_result.returncode == 0
    )
    if ss_result.returncode != 0:
        ss["error"] = ss_result.stderr.strip()

    tc_result = run(["tc", "-s", "qdisc", "show", "dev", iface], namespace=namespace)
    tc = (
        parse_tc_qdisc(tc_result.stdout)
        if tc_result.returncode == 0
        else {"available": False, "sent_bytes": 0, "sent_packets": 0, "dropped": 0}
    )

    ethtool_result = run(["ethtool", "-S", iface], namespace=namespace)
    ethtool = (
        parse_ethtool_stats(ethtool_result.stdout)
        if ethtool_result.returncode == 0
        else {}
    )

    return {
        "ts": utc_now(),
        "monotonic_s": started,
        "iface": iface,
        "namespace": namespace,
        "proc_net_dev": proc_net_dev.get(iface, {}),
        "proc_net_dev_known": bool(proc_net_dev.get(iface)),
        "proc_net_dev_all": proc_net_dev,
        "softnet": softnet,
        "softnet_known": int(softnet.get("cpu_count", 0)) > 0,
        "ip_stats": ip_stats,
        "ip_stats_known": ip_result.returncode == 0 and bool(ip_stats),
        "packet_sockets": packet_sockets,
        "ss": ss,
        "tc": tc,
        "ethtool": ethtool,
        "ethtool_known": ethtool_result.returncode == 0 and bool(ethtool),
    }


def _delta(before: dict[str, int], after: dict[str, int], key: str) -> int:
    return int(after.get(key, 0)) - int(before.get(key, 0))


def diff_snapshot(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    rate_window: float | None = None,
) -> dict[str, Any]:
    """Compute counter deltas and rates between two snapshots.

    ``rate_window`` lets the caller divide by tcpreplay's exact measured
    duration instead of the snapshot window, which includes the time spent
    collecting the before/after counters.  Counter deltas still cover the
    snapshot window; only the rate denominator changes.
    """
    window = float(after["monotonic_s"]) - float(before["monotonic_s"])
    if window <= 0:
        raise ValueError("snapshot window must be positive")
    rate_denominator = float(rate_window) if rate_window and rate_window > 0 else window

    def rate(value: int) -> float:
        return value / rate_denominator

    b_dev = before.get("proc_net_dev", {})
    a_dev = after.get("proc_net_dev", {})
    b_ip = before.get("ip_stats", {}) or {}
    a_ip = after.get("ip_stats", {}) or {}
    b_soft = before.get("softnet", {}) or {}
    a_soft = after.get("softnet", {}) or {}
    b_ss = before.get("ss", {}) or {}
    a_ss = after.get("ss", {}) or {}
    b_tc = before.get("tc", {}) or {}
    a_tc = after.get("tc", {}) or {}
    b_eth = before.get("ethtool", {}) or {}
    a_eth = after.get("ethtool", {}) or {}

    dev = {
        key: _delta(b_dev, a_dev, key)
        for key in (
            "rx_bytes",
            "rx_packets",
            "rx_errs",
            "rx_drop",
            "rx_fifo",
            "tx_bytes",
            "tx_packets",
            "tx_errs",
            "tx_drop",
        )
    }
    dev["rx_pps"] = rate(dev["rx_packets"])
    dev["rx_pcap_bps"] = rate(dev["rx_bytes"]) * 8.0
    dev["tx_pps"] = rate(dev["tx_packets"])
    dev["known"] = bool(before.get("proc_net_dev_known", bool(b_dev))) and bool(
        after.get("proc_net_dev_known", bool(a_dev))
    )

    ip_stats = {
        "rx_packets": _delta(b_ip.get("rx", {}), a_ip.get("rx", {}), "packets"),
        "rx_bytes": _delta(b_ip.get("rx", {}), a_ip.get("rx", {}), "bytes"),
        "rx_dropped": _delta(b_ip.get("rx", {}), a_ip.get("rx", {}), "dropped"),
        "rx_errors": _delta(b_ip.get("rx", {}), a_ip.get("rx", {}), "errors"),
        "rx_missed_errors": _delta(
            b_ip.get("rx", {}), a_ip.get("rx", {}), "missed_errors"
        ),
        "tx_packets": _delta(b_ip.get("tx", {}), a_ip.get("tx", {}), "packets"),
        "tx_bytes": _delta(b_ip.get("tx", {}), a_ip.get("tx", {}), "bytes"),
        "tx_dropped": _delta(b_ip.get("tx", {}), a_ip.get("tx", {}), "dropped"),
    }
    ip_stats["rx_pps"] = rate(ip_stats["rx_packets"])
    ip_stats["rx_pcap_bps"] = rate(ip_stats["rx_bytes"]) * 8.0
    ip_stats["known"] = bool(before.get("ip_stats_known", bool(b_ip))) and bool(
        after.get("ip_stats_known", bool(a_ip))
    )

    softnet = {
        "processed": _delta(b_soft, a_soft, "processed"),
        "dropped": _delta(b_soft, a_soft, "dropped"),
        "time_squeeze": _delta(b_soft, a_soft, "time_squeeze"),
        "known": bool(before.get("softnet_known", int(b_soft.get("cpu_count", 0)) > 0))
        and bool(after.get("softnet_known", int(a_soft.get("cpu_count", 0)) > 0)),
    }

    ss = {
        "available": bool(a_ss.get("available", False)),
        "known": bool(b_ss.get("available", False)) and bool(a_ss.get("available", False)),
        "drop_sum_delta": _delta(b_ss, a_ss, "drop_sum"),
        "entries_after": a_ss.get("entries", []),
    }

    tc = {
        "available": bool(a_tc.get("available", False)),
        "known": bool(b_tc.get("available", False)) and bool(a_tc.get("available", False)),
        "sent_packets": _delta(b_tc, a_tc, "sent_packets"),
        "sent_bytes": _delta(b_tc, a_tc, "sent_bytes"),
        "dropped": _delta(b_tc, a_tc, "dropped"),
        "overlimits": _delta(b_tc, a_tc, "overlimits"),
    }

    ethtool = {
        key: _delta(b_eth, a_eth, key)
        for key in sorted(set(b_eth) | set(a_eth))
        if _delta(b_eth, a_eth, key)
    }

    return {
        "window_s": window,
        "rate_window_s": rate_denominator,
        "proc_net_dev": dev,
        "ip_stats": ip_stats,
        "softnet": softnet,
        "ss": ss,
        "tc": tc,
        "ethtool_drops": ethtool,
        "ethtool_known": bool(before.get("ethtool_known", bool(b_eth)))
        and bool(after.get("ethtool_known", bool(a_eth))),
    }


@dataclass
class ReplaySpec:
    iface: str
    pcap: str
    namespace: str | None = None
    pps: float | None = None
    bps: float | None = None
    mbps: float | None = None
    duration: int | None = 10
    loop: int = 0
    warmup: int = 0
    preload: bool = True
    stats_interval: int = 1
    extra_args: list[str] = field(default_factory=list)


def build_tcpreplay_command(
    spec: ReplaySpec,
    *,
    duration: int | None = None,
    pps: float | None = None,
) -> list[str]:
    duration = spec.duration if duration is None else duration
    pps = spec.pps if pps is None else pps
    cmd = [
        "tcpreplay",
        "-i",
        spec.iface,
        "--loop",
        str(spec.loop),
        "--stats",
        str(spec.stats_interval),
    ]
    if spec.preload:
        cmd.append("-K")
    if pps is not None:
        cmd.extend(["-p", f"{pps:.3f}"])
    elif spec.mbps is not None:
        cmd.extend(["-M", f"{spec.mbps:.3f}"])
    if duration is not None:
        if duration < 1:
            raise ValueError("tcpreplay --duration must be at least 1 second")
        cmd.extend(["--duration", str(duration)])
    cmd.extend(spec.extra_args)
    cmd.append(spec.pcap)
    return cmd


def parse_tcpreplay_output(text: str) -> dict[str, Any]:
    actual = None
    for match in re.finditer(
        r"Actual:\s+(\d+)\s+packets\s+\((\d+)\s+bytes\)\s+sent\s+in\s+([0-9.]+)\s+seconds",
        text,
    ):
        actual = match
    parsed: dict[str, Any] = {
        "actual_packets": None,
        "actual_bytes": None,
        "actual_seconds": None,
        "actual_pps": None,
        "actual_bps": None,
        "rated_bps": None,
        "rated_mbps": None,
        "rated_pps": None,
        "successful_packets": None,
        "failed_packets": None,
        "truncated_packets": None,
        "retried_enobufs": None,
        "retried_eagain": None,
        "flow_stats": text.strip().splitlines()[-8:] if text.strip() else [],
    }
    if actual:
        packets = int(actual.group(1))
        byte_count = int(actual.group(2))
        seconds = float(actual.group(3))
        parsed.update(
            {
                "actual_packets": packets,
                "actual_bytes": byte_count,
                "actual_seconds": seconds,
                "actual_pps": packets / seconds if seconds else None,
                "actual_bps": byte_count * 8.0 / seconds if seconds else None,
            }
        )

    rated = re.search(
        r"Rated:\s+([0-9.]+)\s+Bps,\s+([0-9.]+)\s+Mbps,\s+([0-9.]+)\s+pps", text
    )
    if rated:
        parsed.update(
            {
                "rated_bps": float(rated.group(1)),
                "rated_mbps": float(rated.group(2)),
                "rated_pps": float(rated.group(3)),
            }
        )
    patterns = {
        "successful_packets": r"Successful packets:\s+(\d+)",
        "failed_packets": r"Failed packets:\s+(\d+)",
        "truncated_packets": r"Truncated packets:\s+(\d+)",
        "retried_enobufs": r"Retried packets \(ENOBUFS\):\s+(\d+)",
        "retried_eagain": r"Retried packets \(EAGAIN\):\s+(\d+)",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, text)
        if match:
            parsed[key] = int(match.group(1))
    return parsed


SampleCallback = Callable[[str, dict[str, Any]], None]


@dataclass
class ReplayResult:
    spec: ReplaySpec
    command: list[str]
    warmup_command: list[str] | None
    warmup_exit_code: int | None
    exit_code: int
    timed_out: bool
    wall_start: str
    wall_end: str
    duration_s: float
    output: str
    parsed: dict[str, Any]
    log_path: str
    warmup_log_path: str | None

    def command_string(self) -> str:
        return shlex.join(self.command)


def _tail_file(path: Path, limit: int = 200_000) -> str:
    if not path.is_file():
        return ""
    with open(path, "rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        handle.seek(max(0, size - limit))
        return handle.read().decode("utf-8", "replace")


def run_replay(
    spec: ReplaySpec,
    log_path: str | Path,
    *,
    sample_cb: SampleCallback | None = None,
    sample_interval: float = 1.0,
    probe_cb: Callable[[str], None] | None = None,
) -> ReplayResult:
    """Run optional warmup, then the measured tcpreplay run.

    ``sample_cb`` receives ("before", snapshot), ("sample", snapshot) at the
    requested interval, and ("after", snapshot).  Warmup output is discarded
    from measurement; only the measured run is parsed.
    """
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    warmup_log_path = None
    warmup_command = None
    warmup_exit_code = None
    try:
        pcap_bytes = Path(spec.pcap).stat().st_size
    except OSError:
        pcap_bytes = 0
    # tcpreplay -K preloads the pcap before the measured window.  Give large
    # files a proportional grace period so a hard timeout does not kill a
    # legitimate preload; this does not affect the rate denominator.
    preload_grace = max(30.0, pcap_bytes / (50.0 * 1024 * 1024))

    if spec.warmup:
        warmup_command = ns_prefix(spec.namespace) + build_tcpreplay_command(
            spec, duration=spec.warmup
        )
        warmup_log_path = log_path.with_suffix(log_path.suffix + ".warmup.log")
        with open(warmup_log_path, "w", encoding="utf-8") as log_handle:
            try:
                proc = subprocess.run(
                    warmup_command,
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    text=True,
                    check=False,
                    timeout=spec.warmup + preload_grace,
                )
                warmup_exit_code = proc.returncode
            except subprocess.TimeoutExpired:
                warmup_exit_code = -9

    command = ns_prefix(spec.namespace) + build_tcpreplay_command(spec)
    timed_out = False
    if sample_cb:
        sample_cb("before", {})
    if probe_cb:
        probe_cb("measured-start")
    wall_start = utc_now()
    started = time.monotonic()
    with open(log_path, "w", encoding="utf-8") as log_handle:
        proc = subprocess.Popen(
            command,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
        next_sample = started + sample_interval if sample_interval > 0 else None
        hard_timeout = None
        if spec.duration is not None:
            hard_timeout = started + spec.duration + preload_grace
        while proc.poll() is None:
            now = time.monotonic()
            if hard_timeout is not None and now > hard_timeout:
                timed_out = True
                proc.kill()
                break
            if sample_cb and next_sample is not None and now >= next_sample:
                sample_cb("sample", {})
                next_sample += sample_interval
            time.sleep(min(0.1, sample_interval if sample_interval > 0 else 0.1))
        exit_code = proc.wait()
    if probe_cb:
        probe_cb("measured-stop")
    finished = time.monotonic()
    wall_end = utc_now()
    if sample_cb:
        sample_cb("after", {})
    output = _tail_file(log_path)
    return ReplayResult(
        spec=spec,
        command=command,
        warmup_command=warmup_command,
        warmup_exit_code=warmup_exit_code,
        exit_code=exit_code,
        timed_out=timed_out,
        wall_start=wall_start,
        wall_end=wall_end,
        duration_s=finished - started,
        output=output,
        parsed=parse_tcpreplay_output(output),
        log_path=str(log_path),
        warmup_log_path=str(warmup_log_path) if warmup_log_path else None,
    )
