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
import threading
import time
from dataclasses import dataclass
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
    parse_proc_net_dev,
    read_text,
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
    parser.add_argument(
        "--timing-interval",
        type=float,
        default=0.02,
        help="lightweight /proc/net/dev poll interval for the real traffic window (default 0.02)",
    )
    parser.add_argument("--tolerance-pct", type=float, default=1.0, help="allowed pps deviation percent (default 1.0)")
    parser.add_argument("--byte-tolerance-pct", type=float, default=2.0, help="allowed byte-rate deviation percent (default 2.0)")
    parser.add_argument("--allow-drop-pct", type=float, default=0.0, help="allowed observed arrival drops as percent of expected packets (default 0)")
    parser.add_argument("--ignore-softnet", action="store_true", help="do not include global softnet drops in the verdict")
    parser.add_argument(
        "--criterion",
        choices=("zero_loss", "loss_0.1pct"),
        default="loss_0.1pct",
        help="drop criterion: zero_loss requires every known drop source to be zero; loss_0.1pct uses the allowed drop budget",
    )
    parser.add_argument(
        "--allow-missing-socket-drops",
        action="store_true",
        help="allow a missing ss socket-drop reading; verdict becomes pass only with this explicit exception, otherwise incomplete",
    )
    parser.add_argument(
        "--allow-missing-interface-drops",
        action="store_true",
        help="allow missing /proc/net/dev and ip -s interface drop readings",
    )
    parser.add_argument(
        "--allow-missing-softnet",
        action="store_true",
        help="allow missing /proc/net/softnet_stat drops",
    )
    parser.add_argument(
        "--allow-missing-tc",
        action="store_true",
        help="allow missing tc qdisc counters (for example no qdisc is installed)",
    )
    parser.add_argument(
        "--allow-missing-ethtool",
        action="store_true",
        help="allow missing ethtool drop/error counters",
    )
    parser.add_argument("--allow-sender-failures", type=int, default=0, help="allowed tcpreplay failed/truncated/retried packets (default 0)")
    parser.add_argument("--no-preload", action="store_true", help="do not pass tcpreplay -K")
    parser.add_argument("--stats-interval", type=int, default=1, help="tcpreplay --stats seconds (default 1)")
    parser.add_argument("--out", default="poc-artifacts/arrival", help="output directory")
    parser.add_argument("--evidence-dir", help="optional evidence bundle directory to append stats/commands to")
    parser.add_argument(
        "--check-id",
        help="evidence check id (required with --evidence-dir), e.g. traffic-imix-arrival or traffic-64b-arrival",
    )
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


def verdict_for(ok: bool, not_run: bool = False, incomplete: bool = False) -> str:
    if not_run:
        return "not_run"
    if incomplete:
        return "incomplete"
    return "pass" if ok else "fail"


class NetDevProbe:
    """Lightweight /proc/net/dev poller used only for the traffic window.

    Full snapshots collect softnet/ss/tc counters and are too slow to place the
    measurement boundary (tens to hundreds of ms).  This poller reads only the
    interface counters at a high rate, finds the first and last samples with
    traffic, and returns the actual traffic-bearing window.  It never uses
    tcpreplay's self-reported seconds.
    """

    def __init__(self, iface: str, namespace: str | None, interval: float) -> None:
        self.iface = iface
        self.namespace = namespace
        self.interval = max(0.001, interval)
        self.samples: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _read(self) -> dict[str, Any]:
        all_counters = parse_proc_net_dev(read_text("/proc/net/dev", self.namespace))
        counters = all_counters.get(self.iface)
        return {
            "monotonic_s": time.monotonic(),
            "ts": utc_now(),
            "known": counters is not None,
            "rx_packets": int(counters.get("rx_packets", 0)) if counters else 0,
            "rx_bytes": int(counters.get("rx_bytes", 0)) if counters else 0,
        }

    def start(self) -> None:
        with self._lock:
            self.samples = [self._read()]

        def loop() -> None:
            while not self._stop.wait(self.interval):
                sample = self._read()
                with self._lock:
                    self.samples.append(sample)

        self._thread = threading.Thread(target=loop, name="proc-net-dev-probe", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        with self._lock:
            self.samples.append(self._read())

    def result(self) -> dict[str, Any]:
        with self._lock:
            samples = list(self.samples)
        if len(samples) < 2:
            return {"window_s": 0.0, "packets": 0, "bytes": 0, "samples": len(samples)}
        baseline = samples[0]
        if not baseline.get("known", False):
            return {
                "window_s": 0.0,
                "packets": 0,
                "bytes": 0,
                "samples": len(samples),
                "started_at": None,
                "ended_at": None,
                "known": False,
            }
        first_index = None
        last_increase_index = None
        for index in range(1, len(samples)):
            if samples[index]["rx_packets"] > baseline["rx_packets"]:
                if first_index is None:
                    first_index = index
                if samples[index]["rx_packets"] > samples[index - 1]["rx_packets"]:
                    last_increase_index = index
        if first_index is None or last_increase_index is None:
            return {
                "window_s": 0.0,
                "packets": 0,
                "bytes": 0,
                "samples": len(samples),
                "started_at": None,
                "ended_at": None,
            }
        # Start one sample before the first detected traffic so the first
        # traffic-bearing interval is included; end at the last observed
        # increase so post-run idle time is excluded.
        start = samples[first_index - 1] if first_index > 0 else baseline
        end = samples[last_increase_index]
        if not start.get("known", False) or not end.get("known", False):
            return {
                "window_s": 0.0,
                "packets": 0,
                "bytes": 0,
                "samples": len(samples),
                "started_at": None,
                "ended_at": None,
                "known": False,
            }
        window = max(0.0, end["monotonic_s"] - start["monotonic_s"])
        packets = max(0, end["rx_packets"] - start["rx_packets"])
        byte_count = max(0, end["rx_bytes"] - start["rx_bytes"])
        return {
            "window_s": window,
            "packets": packets,
            "bytes": byte_count,
            "pps": packets / window if window > 0 else 0.0,
            "pcap_bps": byte_count * 8.0 / window if window > 0 else 0.0,
            "samples": len(samples),
            "started_at": start["ts"],
            "ended_at": end["ts"],
            "known": True,
        }


@dataclass
class Evaluation:
    sender_ok: bool
    pps_ok: bool
    bytes_ok: bool
    drops_ok: bool
    exit_ok: bool
    socket_drops_ok: bool
    socket_drops_known: bool
    interface_drops_known: bool
    softnet_known: bool
    softnet_ignored: bool
    tc_known: bool
    ethtool_known: bool
    allow_missing_socket_drops: bool
    allow_missing_interface_drops: bool
    allow_missing_softnet: bool
    allow_missing_tc: bool
    allow_missing_ethtool: bool
    criterion: str
    drop_value_source: str
    missing_sources: list[str]
    drop_sources: dict[str, dict[str, Any]]
    overall: str
    window: float
    expected_packets: float
    sender_pps: float | None
    sender_pcap_bps: float | None
    sender_wire_bps: float | None
    sender_line_bps: float | None
    sender_failures: int
    interface_drops: int
    softnet_drops: int
    socket_drops: int
    qdisc_drops: int
    observed_drops: int
    allowed_drops: float
    byte_vs_sender_ok: bool
    byte_vs_target_ok: bool


def evaluate(
    parsed: dict[str, Any],
    diff: dict[str, Any],
    *,
    pps: float,
    pcap_bps: float,
    tolerance_pct: float,
    byte_tolerance_pct: float,
    allow_drop_pct: float,
    ignore_softnet: bool,
    allow_missing_socket_drops: bool,
    allow_missing_interface_drops: bool,
    allow_missing_softnet: bool,
    allow_missing_tc: bool,
    allow_missing_ethtool: bool,
    criterion: str = "loss_0.1pct",
    allow_sender_failures: int,
    exit_code: int,
    timed_out: bool,
) -> Evaluation:
    """Apply arrival verdicts while propagating every unknown drop source.

    A source that was not read is unknown, not zero.  Unknown sources are
    omitted from the observed-drop sum and, unless explicitly allowed, keep
    the overall verdict at incomplete.
    """
    window = float(diff["window_s"])
    if window <= 0:
        raise ValueError("counter window must be positive")
    dev = diff["proc_net_dev"]
    ip_stats = diff["ip_stats"]
    softnet = diff["softnet"]
    ss = diff["ss"]
    tc = diff["tc"]
    ethtool = diff.get("ethtool_drops", {})

    sender_pps = parsed.get("actual_pps")
    sender_pcap_bps = parsed.get("actual_bps")
    avg_pcap = (pcap_bps / pps / 8.0) if pps else 0.0
    sender_wire_bps = (
        sender_pps * (avg_pcap + 4) * 8.0 if sender_pps is not None else None
    )
    sender_line_bps = (
        sender_pps * (avg_pcap + 24) * 8.0 if sender_pps is not None else None
    )

    dev_known = bool(dev.get("known", False))
    ip_known = bool(ip_stats.get("known", False))
    interface_known = dev_known and ip_known
    interface_sources = {
        "rx_drop": int(dev.get("rx_drop", 0)) if dev_known else 0,
        "rx_fifo": int(dev.get("rx_fifo", 0)) if dev_known else 0,
        "rx_missed_errors": int(ip_stats.get("rx_missed_errors", 0)) if ip_known else 0,
        "rx_dropped_ip": int(ip_stats.get("rx_dropped", 0)) if ip_known else 0,
        "rx_errs": int(dev.get("rx_errs", 0)) if dev_known else 0,
        "ip_rx_errors": int(ip_stats.get("rx_errors", 0)) if ip_known else 0,
    }
    # rx_errs is a receive-error count, not a drop counter; keep it out of the
    # overlapping drop max and expose it separately for investigation.
    interface_value = max(
        interface_sources["rx_drop"],
        interface_sources["rx_fifo"],
        interface_sources["rx_missed_errors"],
        interface_sources["rx_dropped_ip"],
    )

    softnet_ignored = bool(ignore_softnet)
    softnet_known = softnet_ignored or bool(softnet.get("known", False))
    softnet_value = 0 if softnet_ignored else int(softnet.get("dropped", 0))
    socket_known = bool(ss.get("available", False))
    socket_value = int(ss.get("drop_sum_delta", 0)) if socket_known else 0
    tc_known = bool(tc.get("known", tc.get("available", False)))
    tc_value = int(tc.get("dropped", 0)) if tc_known else 0
    ethtool_known = bool(diff.get("ethtool_known", False))
    ethtool_value = 0
    if ethtool_known:
        # ethtool drop/error counters can overlap interface rx_dropped; take
        # the maximum as a warning signal, never add them to the primary sum.
        for value in ethtool.values():
            ethtool_value = max(ethtool_value, int(value))
        interface_value = max(interface_value, ethtool_value)

    missing_sources: list[str] = []
    if not dev_known:
        if criterion == "zero_loss" or not allow_missing_interface_drops:
            missing_sources.append("proc_net_dev")
    if not ip_known:
        if criterion == "zero_loss" or not allow_missing_interface_drops:
            missing_sources.append("ip_stats")
    if not softnet_known and not allow_missing_softnet:
        missing_sources.append("softnet")
    if not socket_known and not allow_missing_socket_drops:
        missing_sources.append("socket_drops")
    if not tc_known and not allow_missing_tc:
        missing_sources.append("tc_drops")
    if not ethtool_known and not allow_missing_ethtool:
        missing_sources.append("ethtool")

    observed_drops = interface_value + softnet_value + socket_value + tc_value
    expected_packets = pps * window
    allowed_drops = expected_packets * allow_drop_pct / 100.0

    sender_keys = ("failed_packets", "truncated_packets", "retried_enobufs")
    sender_stats_known = all(parsed.get(key) is not None for key in sender_keys)
    sender_failures = sum(
        int(parsed.get(key) or 0) for key in sender_keys
    ) if sender_stats_known else 0
    sender_ok = sender_stats_known and sender_failures <= allow_sender_failures
    sender_rate_known = sender_pps is not None
    sender_bytes_known = sender_pcap_bps is not None
    pps_ok = (
        sender_rate_known
        and abs(sender_pps - pps) / pps * 100.0 <= tolerance_pct
        and abs(dev["rx_pps"] - pps) / pps * 100.0 <= tolerance_pct
    )
    byte_vs_sender_ok = (
        sender_bytes_known
        and sender_pcap_bps > 0
        and abs(dev["rx_pcap_bps"] - sender_pcap_bps) / sender_pcap_bps * 100.0
        <= byte_tolerance_pct
    )
    byte_vs_target_ok = (
        pcap_bps > 0
        and abs(dev["rx_pcap_bps"] - pcap_bps) / pcap_bps * 100.0
        <= byte_tolerance_pct
    )
    bytes_ok = bool(byte_vs_target_ok and (byte_vs_sender_ok if sender_bytes_known else True))
    if criterion == "zero_loss":
        drop_values = [interface_sources["rx_drop"], interface_sources["rx_fifo"], interface_sources["rx_missed_errors"], interface_sources["rx_dropped_ip"], softnet_value, socket_value, tc_value]
        if ethtool_known:
            drop_values.extend(int(value) for value in ethtool.values())
        drops_ok = all(value == 0 for value in drop_values)
        drop_value_source = "per_source_zero"
    else:
        drops_ok = observed_drops <= allowed_drops
        drop_value_source = "max(overlapping)+softnet+socket+tc"
    exit_ok = exit_code == 0 and not timed_out
    socket_drops_ok = socket_known or allow_missing_socket_drops

    if not sender_stats_known:
        missing_sources.append("sender_stats")
    if not sender_rate_known:
        missing_sources.append("sender_pps")
    if not sender_bytes_known:
        missing_sources.append("sender_bytes")
    hard_ok = bytes_ok and drops_ok and exit_ok
    if sender_rate_known and not pps_ok:
        hard_ok = False
    if sender_bytes_known and not byte_vs_sender_ok:
        hard_ok = False
    if sender_stats_known and not sender_ok:
        hard_ok = False
    if not hard_ok:
        overall = "fail"
    elif missing_sources:
        overall = "incomplete"
    else:
        overall = "pass"

    drop_sources = {
        "interface": {
            "known": interface_known,
            "value": interface_value,
            "rx_errors": interface_sources["rx_errs"],
            "ip_rx_errors": interface_sources["ip_rx_errors"],
            "raw": interface_sources,
            "proc_net_dev_known": dev_known,
            "ip_stats_known": ip_known,
        },
        "softnet": {"known": softnet_known, "value": softnet_value, "ignored": softnet_ignored},
        "socket": {"known": socket_known, "value": socket_value},
        "tc": {"known": tc_known, "value": tc_value},
        "ethtool": {
            "known": ethtool_known,
            "drops": ethtool if ethtool_known else None,
            "overlap_warning": ethtool_value,
        },
        "overlap_note": "rx_fifo/rx_missed_errors/ethtool counters can overlap rx_drop and are compared by max; rx_errs is alert-only and is not in the drop max",
    }

    return Evaluation(
        sender_ok=sender_ok,
        pps_ok=pps_ok,
        bytes_ok=bytes_ok,
        drops_ok=drops_ok,
        exit_ok=exit_ok,
        socket_drops_ok=socket_drops_ok,
        socket_drops_known=socket_known,
        interface_drops_known=interface_known,
        softnet_known=softnet_known,
        softnet_ignored=softnet_ignored,
        tc_known=tc_known,
        ethtool_known=ethtool_known,
        allow_missing_socket_drops=allow_missing_socket_drops,
        allow_missing_interface_drops=allow_missing_interface_drops,
        allow_missing_softnet=allow_missing_softnet,
        allow_missing_tc=allow_missing_tc,
        allow_missing_ethtool=allow_missing_ethtool,
        criterion=criterion,
        drop_value_source=drop_value_source,
        missing_sources=missing_sources,
        drop_sources=drop_sources,
        overall=overall,
        window=window,
        expected_packets=expected_packets,
        sender_pps=sender_pps,
        sender_pcap_bps=sender_pcap_bps,
        sender_wire_bps=sender_wire_bps,
        sender_line_bps=sender_line_bps,
        sender_failures=sender_failures,
        interface_drops=interface_value,
        softnet_drops=softnet_value,
        socket_drops=socket_value,
        qdisc_drops=tc_value,
        observed_drops=observed_drops,
        allowed_drops=allowed_drops,
        byte_vs_sender_ok=byte_vs_sender_ok,
        byte_vs_target_ok=byte_vs_target_ok,
    )


def rx_errors_line(evaluation: Evaluation) -> str:
    interface = evaluation.drop_sources.get("interface", {})
    dev_known = bool(interface.get("proc_net_dev_known", False))
    ip_known = bool(interface.get("ip_stats_known", False))
    raw = interface.get("raw", {})
    dev = f"{raw.get('rx_errs', 0)} (known)" if dev_known else "unknown"
    ip = f"{raw.get('ip_rx_errors', 0)} (known)" if ip_known else "unknown"
    return f"rx_errors: dev.rx_errs={dev} ip.rx_errors={ip} (errors, not drops)"


def append_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.evidence_dir and not args.check_id:
        raise SystemExit("--evidence-dir requires --check-id (traffic-imix-arrival or traffic-64b-arrival)")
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

    probe = NetDevProbe(args.iface, args.rx_namespace, args.timing_interval)

    def probe_cb(stage: str) -> None:
        if stage == "measured-start":
            probe.start()
        elif stage == "measured-stop":
            probe.stop()

    result = run_replay(
        spec,
        log_path,
        sample_cb=sample_cb,
        sample_interval=args.sample_interval,
        probe_cb=probe_cb,
    )
    probe_result = probe.result()
    # Use the traffic-bearing /proc/net/dev window, not tcpreplay's self-
    # reported seconds.  The full before/after snapshots still collect the
    # slower softnet/ss/tc counters and supply the drop totals.
    started_wall = snaps["before"]["ts"]
    finished_wall = snaps["after"]["ts"]
    parsed = result.parsed
    diff = diff_snapshot(snaps["before"], snaps["after"])
    diff["timing_probe"] = probe_result
    if probe_result["window_s"] > 0:
        diff["window_s"] = probe_result["window_s"]
        dev = diff["proc_net_dev"]
        dev["rx_packets"] = probe_result["packets"]
        dev["rx_bytes"] = probe_result["bytes"]
        dev["rx_pps"] = probe_result["pps"]
        dev["rx_pcap_bps"] = probe_result["pcap_bps"]
        started_wall = probe_result["started_at"] or started_wall
        finished_wall = probe_result["ended_at"] or finished_wall
    else:
        print("warning: /proc/net/dev probe saw no traffic; falling back to full snapshot window")
    evaluation = evaluate(
        parsed,
        diff,
        pps=pps,
        pcap_bps=pcap_bps,
        tolerance_pct=args.tolerance_pct,
        byte_tolerance_pct=args.byte_tolerance_pct,
        allow_drop_pct=args.allow_drop_pct,
        ignore_softnet=args.ignore_softnet,
        allow_missing_socket_drops=args.allow_missing_socket_drops,
        allow_missing_interface_drops=args.allow_missing_interface_drops,
        allow_missing_softnet=args.allow_missing_softnet,
        allow_missing_tc=args.allow_missing_tc,
        allow_missing_ethtool=args.allow_missing_ethtool,
        criterion=args.criterion,
        allow_sender_failures=args.allow_sender_failures,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
    )
    window = evaluation.window
    rate_denominator = evaluation.window
    dev = diff["proc_net_dev"]
    ip_stats = diff["ip_stats"]
    softnet = diff["softnet"]
    ss = diff["ss"]
    tc = diff["tc"]
    ethtool = diff["ethtool_drops"]

    rows = [
        {
            "metric": "packet rate (pps)",
            "target": pps,
            "sender": evaluation.sender_pps,
            "proc_net_dev": dev["rx_pps"],
            "ip_stats": ip_stats["rx_pps"],
            "delta_pct": pct_delta(dev["rx_pps"], pps),
            "verdict": verdict_for(evaluation.pps_ok),
        },
        {
            "metric": "pcap byte rate (Mbps, no FCS)",
            "target": pcap_bps / 1e6,
            "sender": evaluation.sender_pcap_bps / 1e6 if evaluation.sender_pcap_bps is not None else None,
            "proc_net_dev": dev["rx_pcap_bps"] / 1e6,
            "ip_stats": ip_stats["rx_pcap_bps"] / 1e6,
            "delta_pct": pct_delta(dev["rx_pcap_bps"], pcap_bps),
            "verdict": verdict_for(evaluation.bytes_ok),
        },
        {
            "metric": "wire frame rate (Mbps, pcap+4B FCS)",
            "target": wire_bps / 1e6,
            "sender": evaluation.sender_wire_bps / 1e6 if evaluation.sender_wire_bps is not None else None,
            "proc_net_dev": None,
            "ip_stats": None,
            "delta_pct": pct_delta(evaluation.sender_wire_bps, wire_bps),
            "verdict": verdict_for(evaluation.pps_ok),
        },
        {
            "metric": "line-rate equivalent (Mbps, pcap+24B/frame)",
            "target": line_bps / 1e6,
            "sender": evaluation.sender_line_bps / 1e6 if evaluation.sender_line_bps is not None else None,
            "proc_net_dev": None,
            "ip_stats": None,
            "delta_pct": pct_delta(evaluation.sender_line_bps, line_bps),
            "verdict": verdict_for(evaluation.pps_ok),
        },
        {
            "metric": "packets in window",
            "target": evaluation.expected_packets,
            "sender": parsed.get("actual_packets"),
            "proc_net_dev": dev["rx_packets"],
            "ip_stats": ip_stats["rx_packets"],
            "delta_pct": pct_delta(dev["rx_packets"], evaluation.expected_packets),
            "verdict": verdict_for(evaluation.pps_ok),
        },
        {
            "metric": "observed arrival drops (packets)",
            "target": 0,
            "sender": evaluation.sender_failures,
            "proc_net_dev": evaluation.interface_drops,
            "ip_stats": evaluation.softnet_drops,
            "delta_pct": None,
            "verdict": verdict_for(evaluation.drops_ok, incomplete=bool(evaluation.missing_sources)),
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
    print(f"- interface rx_dropped delta: {evaluation.interface_drops}")
    if evaluation.interface_drops_known:
        print(f"- rx_missed_errors delta: {ip_stats.get('rx_missed_errors', 0)}")
    else:
        print("- rx_missed_errors delta: unknown")
    print(f"- softnet dropped delta: {evaluation.softnet_drops}" + (" (ignored)" if args.ignore_softnet else ""))
    print(
        f"- AF_PACKET socket skmem d delta: {evaluation.socket_drops}"
        + ("" if evaluation.socket_drops_known else " (ss unavailable)")
    )
    print(
        f"- socket drops completeness: {'known' if evaluation.socket_drops_known else 'UNKNOWN'}"
        + (
            " (explicitly allowed by --allow-missing-socket-drops)"
            if evaluation.allow_missing_socket_drops and not evaluation.socket_drops_known
            else ""
        )
    )
    print(f"- qdisc dropped delta: {evaluation.qdisc_drops}" + ("" if evaluation.tc_known else " (tc unavailable)"))
    if evaluation.missing_sources:
        print("- unknown required drop sources: " + ", ".join(evaluation.missing_sources))
    for name, details in evaluation.drop_sources.items():
        print(f"- source {name}: known={details['known']} value={details.get('value', details.get('drops'))}")
    print("- " + rx_errors_line(evaluation))
    if ethtool:
        print(f"- ethtool drop/error counters delta: {json.dumps(ethtool, sort_keys=True)}")
    print()
    print(
        f"verdict: {evaluation.overall.upper()} "
        f"(sender={evaluation.sender_ok}, pps={evaluation.pps_ok}, "
        f"bytes={evaluation.bytes_ok}, drops={evaluation.drops_ok}, "
        f"exit={evaluation.exit_ok}, socket_drops={evaluation.socket_drops_ok})"
    )
    if evaluation.overall == "incomplete":
        print("incomplete: socket drop evidence is unavailable; pass --allow-missing-socket-drops only if that is acceptable")

    measured = {
        "rx_pps": dev["rx_pps"],
        "target_pps": pps,
        "rx_pcap_bps": dev["rx_pcap_bps"],
        "target_pcap_bps": pcap_bps,
        "observed_drops": evaluation.observed_drops,
        "window_s": window,
        "verdict": evaluation.overall,
    }
    measured_text = (
        f"rx_pps={dev['rx_pps']:.3f};target_pps={pps:.3f};"
        f"rx_pcap_bps={dev['rx_pcap_bps']:.3f};target_pcap_bps={pcap_bps:.3f};"
        f"observed_drops={evaluation.observed_drops};window_s={window:.3f};"
        f"verdict={evaluation.overall}"
    )
    summary = {
        "schema_version": 1,
        "kind": "arrival-check",
        "check_id": args.check_id,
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
            "allow_missing_socket_drops": args.allow_missing_socket_drops,
            "allow_missing_interface_drops": args.allow_missing_interface_drops,
            "allow_missing_softnet": args.allow_missing_softnet,
            "allow_missing_tc": args.allow_missing_tc,
            "allow_missing_ethtool": args.allow_missing_ethtool,
            "ignore_softnet": args.ignore_softnet,
            "criterion": args.criterion,
            "allow_sender_failures": args.allow_sender_failures,
        },
        "interfaces": {"rx": args.iface, "rx_namespace": args.rx_namespace, "tx": tx_iface, "tx_namespace": tx_ns},
        "window": {
            "started_at": started_wall,
            "ended_at": finished_wall,
            "seconds": window,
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
            "interface_rx_dropped": evaluation.interface_drops,
            "softnet_dropped": evaluation.softnet_drops,
            "softnet_included": not args.ignore_softnet,
            "socket_skmem_d": evaluation.socket_drops,
            "socket_drops_known": evaluation.socket_drops_known,
            "allow_missing_socket_drops": evaluation.allow_missing_socket_drops,
            "socket_drops_ok": evaluation.socket_drops_ok,
            "qdisc_dropped": evaluation.qdisc_drops,
            "observed_total": evaluation.observed_drops,
            "allowed": evaluation.allowed_drops,
            "criterion": evaluation.criterion,
            "drop_value_source": evaluation.drop_value_source,
            "observed_formula": "interface_max(rx_drop,rx_fifo,rx_missed_errors) + softnet + socket + tc; these are different collection layers and may overlap across layers, so the sum is not a single-layer drop total",
            "ethtool": ethtool,
            "drop_sources": evaluation.drop_sources,
            "missing_sources": evaluation.missing_sources,
        },
        "checks": {
            "sender_ok": evaluation.sender_ok,
            "pps_ok": evaluation.pps_ok,
            "bytes_ok": evaluation.bytes_ok,
            "bytes_vs_sender_ok": evaluation.byte_vs_sender_ok,
            "bytes_vs_target_ok": evaluation.byte_vs_target_ok,
            "drops_ok": evaluation.drops_ok,
            "exit_ok": evaluation.exit_ok,
            "socket_drops_ok": evaluation.socket_drops_ok,
        },
        "evidence_exceptions": [
            flag
            for flag, active in (
                ("allow_missing_socket_drops", evaluation.allow_missing_socket_drops and not evaluation.socket_drops_known),
                ("allow_missing_interface_drops", evaluation.allow_missing_interface_drops and not evaluation.interface_drops_known),
                ("allow_missing_softnet", evaluation.allow_missing_softnet and not evaluation.softnet_known),
                ("allow_missing_tc", evaluation.allow_missing_tc and not evaluation.tc_known),
                ("allow_missing_ethtool", evaluation.allow_missing_ethtool and not evaluation.ethtool_known),
                ("ignore_softnet", evaluation.softnet_ignored),
            )
            if active
        ],
        "rows": rows,
        "measured": measured,
        "measured_text": measured_text,
        "verdict": evaluation.overall,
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
        arrival_path = evidence / "stats" / f"arrival-{args.check_id}.json"
        arrival_path.parent.mkdir(parents=True, exist_ok=True)
        arrival_path.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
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
    if evaluation.overall == "pass":
        return 0
    if evaluation.overall == "incomplete":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
