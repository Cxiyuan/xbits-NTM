#!/usr/bin/env python3
"""Replay a pcap and cross-check the actual arrival rate and drop counters.

The check takes independent readings:

* sender side: tcpreplay's own ``Actual:`` / ``Rated:`` statistics;
* receiver side: ``/proc/net/dev`` packet/byte deltas;
* receiver side: ``ip -j -s -s link`` 64-bit counters (cross-check);
* kernel drops: interface rx_dropped/rx_missed, ``/proc/net/softnet_stat``;
* per-AF_PACKET-socket drops: ``ss -f link -a -m -p`` skmem ``d`` field;
* optional qdisc counters: ``tc -s qdisc``.

The output is a table of target / measured / delta / verdict plus a JSON file
that the evidence bundle can consume.
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.pcap import pcap_info  # noqa: E402
from tools.traffic.traffic_lib import (  # noqa: E402
    ReplaySpec,
    build_tcpreplay_command,
    compute_rate_breakdown,
    compute_pps,
    diff_snapshot,
    interface_exists,
    ns_prefix,
    run_replay,
    snapshot,
    utc_now,
)


def positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def non_negative_float(value: str) -> float:
    number = float(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface", required=True, help="RX interface to measure")
    parser.add_argument("--rx-namespace", help="namespace containing the RX interface")
    parser.add_argument("--tx-iface", help="TX interface (default: same as --iface)")
    parser.add_argument("--tx-namespace", help="namespace containing the TX interface (default: --rx-namespace)")
    parser.add_argument("--pcap", required=True, help="pcap file to replay")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--pps", type=positive_float, help="target packets per second")
    target.add_argument("--bps", type=positive_float, help="target line bits per second (pcap+24B/frame)")
    target.add_argument("--mbps", type=positive_float, help="target line megabits per second (pcap+24B/frame)")
    parser.add_argument("--duration", type=int, default=10, help="measured seconds (default 10)")
    parser.add_argument("--warmup", type=int, default=0, help="warmup seconds before measuring (default 0)")
    parser.add_argument("--loop", type=int, default=0, help="tcpreplay loops (0 = infinite; default 0)")
    parser.add_argument("--sample-interval", type=float, default=1.0, help="counter sample interval seconds (default 1)")
    parser.add_argument("--tolerance-pct", type=float, default=1.0, help="allowed pps deviation percent (default 1.0)")
    parser.add_argument("--byte-tolerance-pct", type=float, default=2.0, help="allowed byte-rate deviation percent (default 2.0)")
    parser.add_argument("--allow-drop-pct", type=float, default=0.0, help="allowed observed arrival drops as percent of expected packets (default 0)")
    parser.add_argument("--ignore-softnet", action="store_true", help="do not include global softnet drops in the verdict")
    parser.add_argument("--allow-sender-failures", type=int, default=0, help="allowed tcpreplay failed/truncated/retried packets (default 0)")
    parser.add_argument("--no-preload", action="store_true", help="do not pass tcpreplay -K")
    parser.add_argument("--stats-interval", type=int, default=1, help="tcpreplay --stats seconds (default 1)")
    parser.add_argument("--out", default="poc-artifacts/arrival", help="output directory")
    parser.add_argument("--evidence-dir", help="optional evidence bundle directory to append stats/commands to")
    parser.add_argument("--label", default="", help="free-form run label")
    parser.add_argument("--dry-run", action="store_true", help="print commands and expected values, do not send")
    return parser


def pct_delta(measured: float | None, target: float | None) -> float | None:
    if measured is None or target in (None, 0):
        return None
    return (measured - target) / target * 100.0


def fmt(value: float | int | None, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, int):
        return str(value)
    return f"{value:.{digits}f}"


def verdict_for(ok: bool, not_run: bool = False) -> str:
    if not_run:
        return "not_run"
    return "pass" if ok else "fail"


def append_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pcap_path = Path(args.pcap)
    if not pcap_path.is_file():
        raise SystemExit(f"pcap not found: {pcap_path}")
    info = pcap_info(pcap_path)
    tx_iface = args.tx_iface or args.iface
    tx_ns = args.tx_namespace if args.tx_namespace is not None else args.rx_namespace

    if args.pps is not None:
        pps = args.pps
    elif args.bps is not None:
        pps = compute_pps(args.bps, info.avg_len)
    else:
        pps = compute_pps(args.mbps * 1_000_000, info.avg_len)
    rates = compute_rate_breakdown(pps, info.avg_len)
    pcap_bps = rates["pcap_bps"]
    wire_bps = rates["wire_bps"]
    line_bps = rates["line_bps"]

    if not interface_exists(args.iface, args.rx_namespace):
        raise SystemExit(f"RX interface not found: {args.iface} (namespace {args.rx_namespace})")
    if not interface_exists(tx_iface, tx_ns):
        raise SystemExit(f"TX interface not found: {tx_iface} (namespace {tx_ns})")
    if shutil.which("tcpreplay") is None:
        raise SystemExit("tcpreplay is not installed or not in PATH")

    spec = ReplaySpec(
        iface=tx_iface,
        pcap=str(pcap_path),
        namespace=tx_ns,
        pps=pps,
        duration=args.duration,
        loop=args.loop,
        warmup=args.warmup,
        preload=not args.no_preload,
        stats_interval=args.stats_interval,
    )
    command = ns_prefix(tx_ns) + build_tcpreplay_command(spec)

    print(f"arrival check: {args.label or 'unlabeled'}")
    print(f"pcap: {pcap_path} ({info.packets} packets, avg {info.avg_len:.3f} pcap bytes)")
    print(f"RX: {args.iface}" + (f" (namespace {args.rx_namespace})" if args.rx_namespace else ""))
    print(f"TX: {tx_iface}" + (f" (namespace {tx_ns})" if tx_ns else ""))
    print(
        f"target: {pps:.3f} pps, {pcap_bps/1e6:.3f} Mbps pcap bytes, "
        f"{wire_bps/1e6:.3f} Mbps wire (incl FCS), "
        f"{line_bps/1e6:.3f} Mbps line (incl preamble/IFG)"
    )
    print(f"command: {shlex.join(command)}")
    if args.dry_run:
        print("dry-run: not sending")
        return 0

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    log_path = outdir / "tcpreplay.log"
    samples: list[dict[str, Any]] = []
    snaps: dict[str, Any] = {}

    def sample_cb(stage: str, _: dict[str, Any]) -> None:
        snap = snapshot(args.iface, args.rx_namespace)
        snap["stage"] = stage
        if stage == "before":
            snaps["before"] = snap
        elif stage == "after":
            snaps["after"] = snap
        else:
            samples.append(snap)

    result = run_replay(
        spec,
        log_path,
        sample_cb=sample_cb,
        sample_interval=args.sample_interval,
    )
    # The measured window starts after warmup and after the before-snapshot;
    # use tcpreplay's own wall-clock boundaries for the manifest.
    started_wall = result.wall_start
    finished_wall = result.wall_end
    if "before" not in snaps or "after" not in snaps:
        raise SystemExit("internal error: before/after snapshots were not captured")
    parsed = result.parsed
    # tcpreplay's own measured duration excludes the time spent collecting the
    # before/after snapshots.  Use it as the rate denominator; the counter
    # deltas still cover the full snapshot window.
    rate_window = parsed.get("actual_seconds") or None
    diff = diff_snapshot(snaps["before"], snaps["after"], rate_window=rate_window)
    window = diff["window_s"]
    rate_denominator = diff["rate_window_s"]

    sender_pps = parsed.get("actual_pps")
    sender_pcap_bps = parsed.get("actual_bps")
    sender_wire_bps = (
        sender_pps * (info.avg_len + 4) * 8.0 if sender_pps is not None else None
    )
    sender_line_bps = (
        sender_pps * (info.avg_len + 24) * 8.0 if sender_pps is not None else None
    )
    dev = diff["proc_net_dev"]
    ip_stats = diff["ip_stats"]
    softnet = diff["softnet"]
    ss = diff["ss"]
    tc = diff["tc"]
    ethtool = diff["ethtool_drops"]

    interface_drops = max(int(dev.get("rx_drop", 0)), int(ip_stats.get("rx_dropped", 0)))
    softnet_drops = 0 if args.ignore_softnet else int(softnet.get("dropped", 0))
    socket_drops = int(ss.get("drop_sum_delta", 0))
    qdisc_drops = int(tc.get("dropped", 0))
    observed_drops = interface_drops + softnet_drops + socket_drops + qdisc_drops
    expected_packets = pps * rate_denominator
    allowed_drops = expected_packets * args.allow_drop_pct / 100.0

    sender_failures = sum(
        int(parsed.get(key) or 0)
        for key in ("failed_packets", "truncated_packets", "retried_enobufs")
    )
    sender_ok = sender_failures <= args.allow_sender_failures
    pps_ok = (
        sender_pps is not None
        and abs(sender_pps - pps) / pps * 100.0 <= args.tolerance_pct
        and abs(dev["rx_pps"] - pps) / pps * 100.0 <= args.tolerance_pct
    )
    byte_vs_sender_ok = (
        sender_pcap_bps is not None
        and sender_pcap_bps > 0
        and abs(dev["rx_pcap_bps"] - sender_pcap_bps) / sender_pcap_bps * 100.0
        <= args.byte_tolerance_pct
    )
    byte_vs_target_ok = (
        pcap_bps > 0
        and abs(dev["rx_pcap_bps"] - pcap_bps) / pcap_bps * 100.0
        <= args.byte_tolerance_pct
    )
    byte_ok = bool(byte_vs_sender_ok and byte_vs_target_ok)
    drops_ok = observed_drops <= allowed_drops
    exit_ok = result.exit_code == 0 and not result.timed_out
    overall = bool(sender_ok and pps_ok and byte_ok and drops_ok and exit_ok)

    rows = [
        {
            "metric": "packet rate (pps)",
            "target": pps,
            "sender": sender_pps,
            "proc_net_dev": dev["rx_pps"],
            "ip_stats": ip_stats["rx_pps"],
            "delta_pct": pct_delta(dev["rx_pps"], pps),
            "verdict": verdict_for(pps_ok),
        },
        {
            "metric": "pcap byte rate (Mbps, no FCS)",
            "target": pcap_bps / 1e6,
            "sender": sender_pcap_bps / 1e6 if sender_pcap_bps is not None else None,
            "proc_net_dev": dev["rx_pcap_bps"] / 1e6,
            "ip_stats": ip_stats["rx_pcap_bps"] / 1e6,
            "delta_pct": pct_delta(dev["rx_pcap_bps"], pcap_bps),
            "verdict": verdict_for(byte_ok),
        },
        {
            "metric": "wire frame rate (Mbps, pcap+4B FCS)",
            "target": wire_bps / 1e6,
            "sender": sender_wire_bps / 1e6 if sender_wire_bps is not None else None,
            "proc_net_dev": None,
            "ip_stats": None,
            "delta_pct": pct_delta(sender_wire_bps, wire_bps),
            "verdict": verdict_for(pps_ok),
        },
        {
            "metric": "line-rate equivalent (Mbps, pcap+24B/frame)",
            "target": line_bps / 1e6,
            "sender": sender_line_bps / 1e6 if sender_line_bps is not None else None,
            "proc_net_dev": None,
            "ip_stats": None,
            "delta_pct": pct_delta(sender_line_bps, line_bps),
            "verdict": verdict_for(pps_ok),
        },
        {
            "metric": "packets in window",
            "target": expected_packets,
            "sender": parsed.get("actual_packets"),
            "proc_net_dev": dev["rx_packets"],
            "ip_stats": ip_stats["rx_packets"],
            "delta_pct": pct_delta(dev["rx_packets"], expected_packets),
            "verdict": verdict_for(pps_ok),
        },
        {
            "metric": "observed arrival drops (packets)",
            "target": 0,
            "sender": sender_failures,
            "proc_net_dev": interface_drops,
            "ip_stats": softnet_drops,
            "delta_pct": None,
            "verdict": verdict_for(drops_ok),
        },
    ]

    print()
    print(
        f"window: {window:.3f} s, rate denominator: {rate_denominator:.3f} s "
        f"({started_wall} .. {finished_wall})"
    )
    print(
        "| metric | target | tcpreplay | /proc/net/dev | ip -s -s | delta vs target | verdict |"
    )
    print("|---|---:|---:|---:|---:|---:|---|")
    for row in rows:
        print(
            f"| {row['metric']} | {fmt(row['target'])} | {fmt(row['sender'])} | "
            f"{fmt(row['proc_net_dev'])} | {fmt(row['ip_stats'])} | "
            f"{fmt(row['delta_pct'], 3)}% | {row['verdict']} |"
        )
    print()
    print("drop detail (packets):")
    print(f"- interface rx_dropped delta: {interface_drops}")
    print(f"- rx_missed_errors delta: {ip_stats.get('rx_missed_errors', 0)}")
    print(f"- softnet dropped delta: {softnet['dropped']}" + (" (ignored)" if args.ignore_softnet else ""))
    print(f"- AF_PACKET socket skmem d delta: {socket_drops}" + ("" if ss["available"] else " (ss unavailable)"))
    print(f"- qdisc dropped delta: {qdisc_drops}" + ("" if tc["available"] else " (tc unavailable)"))
    if ethtool:
        print(f"- ethtool drop/error counters delta: {json.dumps(ethtool, sort_keys=True)}")
    print()
    print(
        f"verdict: {'PASS' if overall else 'FAIL'} "
        f"(sender={sender_ok}, pps={pps_ok}, bytes={byte_ok}, drops={drops_ok}, exit={exit_ok})"
    )

    summary = {
        "schema_version": 1,
        "kind": "arrival-check",
        "label": args.label,
        "generated_at": utc_now(),
        "pcap": info.to_dict(),
        "target": {
            "pps": pps,
            "pcap_bps": pcap_bps,
            "wire_bps": wire_bps,
            "line_bps": line_bps,
            "duration_s": args.duration,
            "warmup_s": args.warmup,
            "loop": args.loop,
            "tolerance_pct": args.tolerance_pct,
            "byte_tolerance_pct": args.byte_tolerance_pct,
            "allow_drop_pct": args.allow_drop_pct,
        },
        "interfaces": {"rx": args.iface, "rx_namespace": args.rx_namespace, "tx": tx_iface, "tx_namespace": tx_ns},
        "window": {
            "started_at": started_wall,
            "ended_at": finished_wall,
            "seconds": rate_denominator,
            "snapshot_span_s": window,
            "rate_denominator_s": rate_denominator,
        },
        "command": result.command,
        "warmup_command": result.warmup_command,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "log": result.log_path,
        "warmup_log": result.warmup_log_path,
        "parsed": parsed,
        "delta": diff,
        "drop_detail": {
            "interface_rx_dropped": interface_drops,
            "softnet_dropped": softnet["dropped"],
            "softnet_included": not args.ignore_softnet,
            "socket_skmem_d": socket_drops,
            "qdisc_dropped": qdisc_drops,
            "observed_total": observed_drops,
            "allowed": allowed_drops,
            "ethtool": ethtool,
        },
        "checks": {
            "sender_ok": sender_ok,
            "pps_ok": pps_ok,
            "bytes_ok": byte_ok,
            "bytes_vs_sender_ok": byte_vs_sender_ok,
            "bytes_vs_target_ok": byte_vs_target_ok,
            "drops_ok": drops_ok,
            "exit_ok": exit_ok,
        },
        "rows": rows,
        "verdict": "pass" if overall else "fail",
        "before": snaps["before"],
        "after": snaps["after"],
        "samples": samples,
    }
    (outdir / "arrival.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    with open(outdir / "stats.jsonl", "w", encoding="utf-8") as handle:
        for snap in samples:
            handle.write(json.dumps(snap, sort_keys=True) + "\n")
    command_records = [
        {
            "ts": started_wall,
            "kind": "arrival-check",
            "argv": sys.argv,
            "command": result.command,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "log": result.log_path,
        }
    ]
    if result.warmup_command:
        command_records.append(
            {
                "ts": started_wall,
                "kind": "warmup",
                "command": result.warmup_command,
                "exit_code": result.warmup_exit_code,
                "log": result.warmup_log_path,
            }
        )
    (outdir / "commands.jsonl").write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in command_records),
        encoding="utf-8",
    )

    if args.evidence_dir:
        evidence = Path(args.evidence_dir)
        append_jsonl(
            evidence / "stats" / "arrival.jsonl",
            [
                {
                    "ts": snap["ts"],
                    "monotonic_s": snap["monotonic_s"],
                    "stage": snap.get("stage"),
                    "iface": snap["iface"],
                    "proc_net_dev": snap["proc_net_dev"],
                    "softnet": snap["softnet"],
                    "ss_drop_sum": snap.get("ss", {}).get("drop_sum"),
                    "packet_sockets": len(snap.get("packet_sockets", [])),
                }
                for snap in [snaps["before"]] + samples + [snaps["after"]]
            ],
        )
        append_jsonl(evidence / "commands" / "arrival.jsonl", command_records)
    print(f"json: {outdir / 'arrival.json'}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
