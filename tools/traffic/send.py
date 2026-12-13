#!/usr/bin/env python3
"""Send a pcap with tcpreplay at a requested pps/bps, with optional warmup.

This is the thin sender CLI.  It does not open capture sockets; it only drives
tcpreplay and records the exact command, output and achieved rate.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.pcap import pcap_info  # noqa: E402
from tools.traffic.traffic_lib import (  # noqa: E402
    ReplaySpec,
    build_tcpreplay_command,
    compute_rate_breakdown,
    compute_pps,
    ns_prefix,
    run_replay,
    utc_now,
)


def positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface", required=True, help="TX interface in the target namespace")
    parser.add_argument("--pcap", required=True, help="pcap file to replay")
    parser.add_argument("--namespace", help="optional network namespace (ip netns exec)")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--pps", type=positive_float, help="target packets per second")
    target.add_argument("--bps", type=positive_float, help="target line bits per second (pcap+24B/frame)")
    target.add_argument("--mbps", type=positive_float, help="target line megabits per second (pcap+24B/frame)")
    parser.add_argument("--duration", type=int, default=10, help="measured seconds (default 10)")
    parser.add_argument("--loop", type=int, default=0, help="tcpreplay loops (0 = infinite; default 0)")
    parser.add_argument("--warmup", type=int, default=0, help="warmup seconds before measuring (default 0)")
    parser.add_argument("--no-preload", action="store_true", help="do not pass tcpreplay -K")
    parser.add_argument("--stats-interval", type=int, default=1, help="tcpreplay --stats seconds (default 1)")
    parser.add_argument("--out", default="poc-artifacts/send", help="output directory for logs/JSON")
    parser.add_argument("--dry-run", action="store_true", help="print the command and rates, do not send")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    pcap_path = Path(args.pcap)
    if not pcap_path.is_file():
        raise SystemExit(f"pcap not found: {pcap_path}")
    info = pcap_info(pcap_path)

    if args.pps is not None:
        pps = args.pps
    elif args.bps is not None:
        pps = compute_pps(args.bps, info.avg_len)
    else:
        pps = compute_pps(args.mbps * 1_000_000, info.avg_len)
    rates = compute_rate_breakdown(pps, info.avg_len)

    spec = ReplaySpec(
        iface=args.iface,
        pcap=str(pcap_path),
        namespace=args.namespace,
        pps=pps,
        duration=args.duration,
        loop=args.loop,
        warmup=args.warmup,
        preload=not args.no_preload,
        stats_interval=args.stats_interval,
    )
    command = ns_prefix(spec.namespace) + build_tcpreplay_command(spec)

    print(f"pcap: {pcap_path} ({info.packets} packets, avg {info.avg_len:.3f} pcap bytes)")
    print(f"iface: {args.iface}" + (f" (namespace {args.namespace})" if args.namespace else ""))
    print(
        f"target: {pps:.3f} pps, {rates['pcap_bps']/1e6:.3f} Mbps pcap bytes, "
        f"{rates['wire_bps']/1e6:.3f} Mbps wire (incl FCS), "
        f"{rates['line_bps']/1e6:.3f} Mbps line (incl preamble/IFG)"
    )
    print(f"command: {shlex.join(command)}")
    if args.dry_run:
        print("dry-run: not sending")
        return 0

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    log_path = outdir / "tcpreplay.log"
    result = run_replay(spec, log_path)
    parsed = result.parsed
    payload = {
        "schema_version": 1,
        "generated_at": utc_now(),
        "pcap": info.to_dict(),
        "target": {
            "pps": pps,
            "pcap_bps": rates["pcap_bps"],
            "wire_bps": rates["wire_bps"],
            "line_bps": rates["line_bps"],
            "duration_s": args.duration,
            "warmup_s": args.warmup,
            "loop": args.loop,
        },
        "command": result.command,
        "warmup_command": result.warmup_command,
        "warmup_exit_code": result.warmup_exit_code,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "wall_start": result.wall_start,
        "wall_end": result.wall_end,
        "elapsed_s": round(result.duration_s, 6),
        "parsed": parsed,
        "log": result.log_path,
        "warmup_log": result.warmup_log_path,
    }
    (outdir / "send.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print()
    print(f"tcpreplay exit: {result.exit_code} (timed_out={result.timed_out})")
    if parsed["actual_pps"] is not None:
        print(
            f"actual: {parsed['actual_packets']} packets, "
            f"{parsed['actual_pps']:.3f} pps, "
            f"{parsed['actual_bps']/1e6:.3f} Mbps pcap bytes, "
            f"{parsed['actual_seconds']:.3f} s"
        )
    if parsed["failed_packets"] is not None:
        print(
            f"send failures: failed={parsed['failed_packets']} "
            f"truncated={parsed['truncated_packets']} "
            f"retried_enobufs={parsed['retried_enobufs']}"
        )
    print(f"json: {outdir / 'send.json'}")
    return 0 if result.exit_code == 0 and not result.timed_out else 1


if __name__ == "__main__":
    raise SystemExit(main())
