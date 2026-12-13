#!/usr/bin/env python3
"""Sample CPU, memory, interface, softnet and per-AF_PACKET-socket counters.

The output is JSONL, one object per sample, suitable for
``evidence/resources/resources.jsonl`` or ``evidence/stats/stats.jsonl``.
Each record always contains an ISO-8601 ``ts`` and a monotonic timestamp.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.traffic.traffic_lib import (  # noqa: E402
    parse_proc_net_dev,
    parse_proc_net_packet,
    parse_softnet_stat,
    parse_ss_packet_sockets,
    parse_tc_qdisc,
    read_text,
    run,
    utc_now,
)


def parse_cgroup(path: str) -> dict[str, Any]:
    out: dict[str, Any] = {"path": path}
    cpu_stat = read_text(Path(path) / "cpu.stat")
    for line in cpu_stat.splitlines():
        parts = line.split()
        if len(parts) == 2:
            try:
                out[f"cpu_{parts[0]}"] = int(parts[1])
            except ValueError:
                pass
    for name in ("memory.current", "memory.max", "memory.high", "pids.current", "pids.max"):
        value = read_text(Path(path) / name)
        if value:
            key = name.replace(".", "_")
            try:
                out[key] = int(value)
            except ValueError:
                out[key] = value
    return out


def parse_process(pid: int) -> dict[str, Any]:
    stat_text = read_text(f"/proc/{pid}/stat")
    status_text = read_text(f"/proc/{pid}/status")
    cmdline = ""
    try:
        cmdline = (
            Path(f"/proc/{pid}/cmdline")
            .read_bytes()
            .replace(b"\x00", b" ")
            .decode("utf-8", "replace")
            .strip()
        )
    except OSError:
        pass
    out: dict[str, Any] = {"pid": pid, "cmdline": cmdline}
    if stat_text:
        rparen = stat_text.rfind(")")
        lparen = stat_text.find("(")
        if lparen >= 0 and rparen > lparen:
            out["comm"] = stat_text[lparen + 1 : rparen]
            rest = stat_text[rparen + 2 :].split()
            if len(rest) >= 22:
                out["state"] = rest[0]
                try:
                    out["utime_ticks"] = int(rest[11])
                    out["stime_ticks"] = int(rest[12])
                    out["rss_pages"] = int(rest[21])
                except ValueError:
                    pass
    for line in status_text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key in {"VmRSS", "VmSize", "Threads", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"}:
            out[key] = value.strip()
    return out


def take_sample(
    *,
    interfaces: list[str],
    namespace: str | None,
    pids: list[int],
    cgroups: list[str],
    include_ss: bool,
    include_tc: bool,
) -> dict[str, Any]:
    proc_net_dev = parse_proc_net_dev(read_text("/proc/net/dev", namespace))
    if interfaces:
        selected = {iface: proc_net_dev.get(iface, {}) for iface in interfaces}
        interface_known = {iface: iface in proc_net_dev for iface in interfaces}
    else:
        selected = proc_net_dev
        interface_known = {iface: True for iface in proc_net_dev}
    softnet = parse_softnet_stat(read_text("/proc/net/softnet_stat", namespace))
    softnet["known"] = int(softnet.get("cpu_count", 0)) > 0
    packet_sockets = parse_proc_net_packet(read_text("/proc/net/packet", namespace))
    ss: dict[str, Any] = {"available": False}
    if include_ss:
        result = run(["ss", "-f", "link", "-a", "-m", "-p"], namespace=namespace)
        ss = (
            parse_ss_packet_sockets(result.stdout)
            if result.returncode == 0
            else {"available": False, "entries": [], "drop_sum": 0}
        )
    tc: dict[str, Any] = {}
    if include_tc:
        for iface in interfaces or sorted(proc_net_dev):
            result = run(["tc", "-s", "qdisc", "show", "dev", iface], namespace=namespace)
            if result.returncode == 0:
                tc[iface] = parse_tc_qdisc(result.stdout)
    return {
        "ts": utc_now(),
        "monotonic_s": time.monotonic(),
        "interfaces": selected,
        "interfaces_known": interface_known,
        "softnet": softnet,
        "packet_sockets": packet_sockets,
        "ss": ss,
        "tc": tc,
        "processes": {str(pid): parse_process(pid) for pid in pids},
        "cgroups": {path: parse_cgroup(path) for path in cgroups},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="JSONL output path")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between samples (default 1)")
    parser.add_argument("--duration", type=float, default=10.0, help="total seconds (default 10)")
    parser.add_argument("--samples", type=int, help="take exactly N samples (overrides --duration)")
    parser.add_argument("--iface", action="append", default=[], help="interface to record (repeatable)")
    parser.add_argument("--namespace", help="network namespace for interface/softnet/ss/tc reads")
    parser.add_argument("--pid", action="append", type=int, default=[], help="process to sample (repeatable)")
    parser.add_argument("--cgroup", action="append", default=[], help="cgroup v2 directory to sample (repeatable)")
    parser.add_argument("--no-ss", action="store_true", help="skip ss per-socket drop sampling")
    parser.add_argument("--no-tc", action="store_true", help="skip tc qdisc sampling")
    parser.add_argument("--label", default="", help="free-form label copied into each sample")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.interval <= 0:
        raise SystemExit("--interval must be positive")
    if args.samples is not None and args.samples <= 0:
        raise SystemExit("--samples must be positive")
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = args.samples if args.samples is not None else max(
        1, int(math.floor(args.duration / args.interval)) + 1
    )
    start = time.monotonic()
    written = 0
    with open(out, "w", encoding="utf-8") as handle:
        for index in range(count):
            sample = take_sample(
                interfaces=args.iface,
                namespace=args.namespace,
                pids=args.pid,
                cgroups=args.cgroup,
                include_ss=not args.no_ss,
                include_tc=not args.no_tc,
            )
            sample["label"] = args.label
            handle.write(json.dumps(sample, sort_keys=True) + "\n")
            handle.flush()
            written += 1
            if index + 1 >= count:
                break
            elapsed = time.monotonic() - start
            remaining = args.duration - elapsed
            if args.samples is None and remaining <= 0:
                break
            time.sleep(max(0.0, min(args.interval, remaining)))
    print(f"sampled {written} record(s) -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
