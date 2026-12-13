#!/usr/bin/env python3
"""Offline checker for capture-gateway metrics snapshots.

Only three outcomes are emitted: ok, mismatch, incomplete. Product metrics never
emit PASS/FAIL and neither does this checker.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

# Acceptance uses only the 10 ms window-alignment allowance. The 100 ms value is
# for control-plane pairing/display and must never be referenced by a verdict.
ACCEPTANCE_TOL_MS = 10
PAIRING_TOL_MS = 100
ZERO_LOSS_TOL_MS = 0
SURPLUS_TOL_MS = 1
MIN_WINDOW_SECONDS = 60
QUIESCE_MIN_INTERVAL_MS = 150


def parse_time(value: Any) -> dt.datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def load_metrics(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: metrics must be an object")
    return data


def feed_map(metrics: dict[str, Any]) -> dict[str, dict[str, Any]]:
    feeds = metrics.get("feeds")
    if not isinstance(feeds, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for item in feeds:
        if isinstance(item, dict) and isinstance(item.get("feed_id"), str):
            out[item["feed_id"]] = item
    return out


def evaluate(
    start: dict[str, Any],
    end: dict[str, Any],
    *,
    offered_override: int | None,
    criterion: str,
    offered_source: str,
    senders_sha256: str | None,
    window_start: str | None,
    window_end: str | None,
) -> dict[str, Any]:
    reasons: list[str] = []
    details: dict[str, Any] = {
        "criterion": criterion,
        "offered_source": offered_source,
        "senders_sha256": senders_sha256,
        "state": "incomplete",
    }
    try:
        start_at = parse_time(start.get("generated_at"))
        end_at = parse_time(end.get("generated_at"))
    except ValueError as exc:
        details["reason"] = f"generated_at is invalid: {exc}"
        return details
    if end_at < start_at:
        details["reason"] = "generated_at is not monotonic"
        return details
    window_seconds = (end_at - start_at).total_seconds()
    if window_start and window_end:
        try:
            window_seconds = (parse_time(window_end) - parse_time(window_start)).total_seconds()
        except ValueError as exc:
            details["reason"] = f"window marker is invalid: {exc}"
            return details
    details["window_seconds"] = window_seconds
    details["start_generated_at"] = start.get("generated_at")
    details["end_generated_at"] = end.get("generated_at")

    capture_obj = end.get("capture", {})
    reconciliation = capture_obj.get("reconciliation", {})
    run_state = reconciliation.get("run_state") if isinstance(reconciliation, dict) else None
    if run_state != "complete":
        details["reason"] = f"run_state is {run_state!r}, not complete"
        return details

    start_feeds = feed_map(start)
    end_feeds = feed_map(end)
    capture_feeds = []
    for feed_id, feed in end_feeds.items():
        role = feed.get("role")
        if role not in {"capture", "recorder", "disabled"}:
            details["reason"] = f"feed {feed_id} has invalid/missing role {role!r}"
            return details
        if role != "capture":
            continue
        capture_feeds.append(feed_id)
        begin = start_feeds.get(feed_id)
        if begin is None:
            details["reason"] = f"capture feed {feed_id} missing from start snapshot"
            return details
        if begin.get("counter_epoch") != feed.get("counter_epoch"):
            details["reason"] = f"feed {feed_id} crossed epoch"
            return details
        if begin.get("restart_count") != feed.get("restart_count"):
            details["reason"] = f"feed {feed_id} restarted inside the window"
            return details
        for key in ("n_received", "n_ingested"):
            if begin.get(key) != feed.get(key):
                details["reason"] = f"feed {feed_id} is not quiesced: {key} changed"
                return details
        if feed.get("n_ingested") != feed.get("n_received"):
            details["reason"] = f"feed {feed_id} is not drained: n_ingested != n_received"
            return details
    if not capture_feeds:
        details["reason"] = "no role=capture feeds are RUNNING"
        return details
    if (end_at - start_at).total_seconds() * 1000 < QUIESCE_MIN_INTERVAL_MS:
        details["reason"] = "quiesce interval is shorter than 150 ms"
        return details

    offered = offered_override
    if offered is None:
        offered = end.get("capture", {}).get("n_sent")
    if offered is None:
        details["reason"] = "n_sent/offered is null; use --offered for live capture"
        return details
    if criterion == "loss_0.1pct" and window_seconds < MIN_WINDOW_SECONDS:
        details["reason"] = "loss_0.1pct requires a window of at least 60 s"
        return details

    tolerance_ms = ZERO_LOSS_TOL_MS if criterion == "zero_loss" else ACCEPTANCE_TOL_MS
    tolerance_packets = 0
    if criterion == "loss_0.1pct" and window_seconds > 0:
        tolerance_packets = int(offered / window_seconds * (tolerance_ms / 1000.0))
    details.update(
        {
            "offered": offered,
            "tolerance_ms": tolerance_ms,
            "tolerance_packets": tolerance_packets,
            "tolerance_fraction": (
                tolerance_packets / offered if offered > 0 else None
            ),
            "pairing_tol_ms": PAIRING_TOL_MS,
        }
    )

    unexplained_total = 0
    feed_results: list[dict[str, Any]] = []
    for feed_id in capture_feeds:
        feed = end_feeds[feed_id]
        n_received = int(feed.get("n_received", 0))
        n_ingested = int(feed.get("n_ingested", 0))
        ring_drops = int(feed.get("ring_drops", 0))
        queue_drops = int(feed.get("feed_queue_drops", 0))
        rx_minus_offered = n_received - int(offered)
        unexplained = int(offered) - n_ingested - ring_drops - queue_drops
        state = "ok"
        surplus_ms = None
        allowance_packets = None
        if unexplained > 0:
            state = "mismatch"
        elif unexplained < 0:
            surplus_packets = -unexplained
            if offered > 0 and window_seconds > 0:
                send_rate = offered / window_seconds
                allowance_packets = int(send_rate * (SURPLUS_TOL_MS / 1000.0))
                surplus_ms = surplus_packets / send_rate * 1000.0 if send_rate > 0 else None
            if surplus_ms is None or surplus_ms > SURPLUS_TOL_MS:
                state = "mismatch"
        feed_results.append(
            {
                "feed_id": feed_id,
                "counter_epoch": feed.get("counter_epoch"),
                "role": feed.get("role"),
                "n_received": n_received,
                "n_ingested": n_ingested,
                "ring_drops": ring_drops,
                "feed_queue_drops": queue_drops,
                "rx_minus_offered": rx_minus_offered,
                "unexplained": unexplained,
                "feed_surplus": -unexplained if unexplained < 0 else 0,
                "feed_surplus_allowance": allowance_packets,
                "surplus_ms": surplus_ms,
                "state": state,
            }
        )
        unexplained_total += max(0, unexplained)
        if state == "mismatch":
            reasons.append(f"feed {feed_id} reconciliation mismatch")
    details["feeds"] = feed_results
    details["boundary_evidence"] = {
        "rx_minus_offered": sum(item["rx_minus_offered"] for item in feed_results),
        "tx_minus_offered": None,
        "rx_minus_tx": None,
        "feed_residuals": {item["feed_id"]: item["unexplained"] for item in feed_results},
        "feed_surplus": {item["feed_id"]: item["feed_surplus"] for item in feed_results},
        "feed_surplus_allowance": {item["feed_id"]: item["feed_surplus_allowance"] for item in feed_results},
        "boundary_anomaly": False,
    }
    if not feed_results:
        details["reason"] = "no capture feed results"
        return details
    if any(item["state"] == "mismatch" for item in feed_results):
        details["state"] = "mismatch"
        details["unexplained"] = unexplained_total
        details["reason"] = "; ".join(reasons)
        return details
    if unexplained_total > tolerance_packets:
        details["state"] = "mismatch"
        details["unexplained"] = unexplained_total
        details["reason"] = "unexplained exceeds acceptance tolerance"
        return details
    details["state"] = "ok"
    details["unexplained"] = 0
    return details


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", required=True, type=Path)
    parser.add_argument("--end", required=True, type=Path)
    parser.add_argument("--offered", type=int, help="external offered count, e.g. generator N_sent for live capture")
    parser.add_argument("--offered-source", default="metrics")
    parser.add_argument("--senders-sha256")
    parser.add_argument("--window-start")
    parser.add_argument("--window-end")
    parser.add_argument(
        "--criterion",
        choices=("zero_loss", "loss_0.1pct"),
        required=True,
        help="acceptance criterion; required, no default is guessed",
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--evidence-out", default="acceptance-boundary-evidence.json")
    args = parser.parse_args(argv)
    try:
        start = load_metrics(args.start)
        end = load_metrics(args.end)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"incomplete: cannot load metrics: {exc}", file=sys.stderr)
        return 2
    result = evaluate(
        start,
        end,
        offered_override=args.offered,
        criterion=args.criterion,
        offered_source=args.offered_source if args.offered is not None else "metrics",
        senders_sha256=args.senders_sha256,
        window_start=args.window_start,
        window_end=args.window_end,
    )
    if args.evidence_out:
        evidence = dict(result.get("boundary_evidence", {}))
        evidence["state"] = result["state"]
        evidence["criterion"] = result.get("criterion")
        Path(args.evidence_out).write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"state={result['state']}")
        for key in ("criterion", "offered", "offered_source", "senders_sha256", "window_seconds", "tolerance_ms", "tolerance_packets", "unexplained", "reason"):
            if key in result:
                print(f"{key}={result[key]}")
        for feed in result.get("feeds", []):
            print("feed=" + json.dumps(feed, sort_keys=True))
    return {"ok": 0, "mismatch": 1, "incomplete": 2}[result["state"]]


if __name__ == "__main__":
    raise SystemExit(main())
