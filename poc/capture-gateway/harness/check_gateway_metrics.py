#!/usr/bin/env python3
"""Offline checker for capture-gateway metrics snapshots.

Only three outcomes are emitted: ok, mismatch, incomplete. Product metrics never
emit PASS/FAIL and neither does this checker.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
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


def _evaluate(
    start: dict[str, Any],
    end: dict[str, Any],
    *,
    offered_override: int | None,
    tx_count: int | None,
    mode: str,
    criterion: str,
    offered_source: str,
    tx_source: str,
    senders_sha256: str | None,
    window_start: str | None,
    window_end: str | None,
    tx_window_start: str | None,
    tx_window_end: str | None,
) -> dict[str, Any]:
    details: dict[str, Any] = {
        "criterion": criterion,
        "offered_source": offered_source,
        "tx_source": tx_source,
        "senders_sha256": senders_sha256,
        "state": "incomplete",
    }
    if not window_start or not window_end:
        details["reason"] = "window_start/window_end are required; no fallback to generated_at"
        return details
    try:
        start_at = parse_time(start.get("generated_at"))
        end_at = parse_time(end.get("generated_at"))
        window_seconds = (parse_time(window_end) - parse_time(window_start)).total_seconds()
    except ValueError as exc:
        details["reason"] = f"timestamp is invalid: {exc}"
        return details
    if end_at < start_at:
        details["reason"] = "generated_at is not monotonic"
        return details
    if window_seconds <= 0:
        details["reason"] = "window markers are not ordered"
        return details
    details.update(
        {
            "window_seconds": window_seconds,
            "start_generated_at": start.get("generated_at"),
            "end_generated_at": end.get("generated_at"),
            "window_start": window_start,
            "window_end": window_end,
        }
    )

    tx_measured = mode == "live"
    details.update({"mode": mode, "tx_source": tx_source, "tx_measured": tx_measured})
    if tx_count is None or not tx_source or not tx_window_start or not tx_window_end:
        details["reason"] = "boundary_evidence_missing: tx count/source/window is required"
        return details
    try:
        offered_start = dt.datetime.fromisoformat(window_start.replace("Z", "+00:00"))
        offered_end = dt.datetime.fromisoformat(window_end.replace("Z", "+00:00"))
        tx_start = dt.datetime.fromisoformat(tx_window_start.replace("Z", "+00:00"))
        tx_end = dt.datetime.fromisoformat(tx_window_end.replace("Z", "+00:00"))
    except ValueError:
        details["reason"] = "boundary_evidence_missing: tx/offered window is not RFC3339"
        return details
    if (
        abs((tx_start - offered_start).total_seconds() * 1000) > ACCEPTANCE_TOL_MS
        or abs((tx_end - offered_end).total_seconds() * 1000) > ACCEPTANCE_TOL_MS
    ):
        details["reason"] = "boundary_evidence_missing: tx window differs from offered window"
        return details
    if mode == "replay":
        if tx_source != "replay_injector":
            details["reason"] = "mode/source mismatch: replay requires tx_source=replay_injector"
            return details
    elif mode == "live":
        if tx_source == "replay_injector":
            details["reason"] = "mode/source mismatch: live cannot use replay_injector"
            return details
        if tx_source != "senders.actual.json":
            details["reason"] = "mode/source mismatch: live requires senders.actual.json"
            return details
    else:
        details["reason"] = f"invalid mode {mode!r}"
        return details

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
        if feed.get("state") not in {"READY", "DEGRADED"}:
            details["reason"] = f"feed {feed_id} state is {feed.get('state')!r}, not READY/DEGRADED"
            return details
        for key in ("n_received", "n_ingested", "ring_drops", "feed_queue_drops"):
            if not isinstance(feed.get(key), int) or isinstance(feed.get(key), bool):
                details["reason"] = f"feed {feed_id}.{key} is unknown"
                return details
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
        for key in ("n_received", "n_ingested", "ring_drops", "feed_queue_drops"):
            if begin.get(key) != feed.get(key):
                details["reason"] = f"feed {feed_id} is not quiesced: {key} changed"
                return details
        if feed.get("n_received") != feed.get("n_ingested") + feed.get("feed_queue_drops"):
            details["reason"] = f"feed {feed_id}: accounting_identity_broken"
            return details
    if not capture_feeds:
        details["copies"] = 0
        details["boundary_by_feed"] = {"copies": 0, "offered": None, "tx": tx_count, "feeds": []}
        details["reason"] = "no role=capture feeds are RUNNING"
        return details
    if (end_at - start_at).total_seconds() * 1000 < QUIESCE_MIN_INTERVAL_MS:
        details["reason"] = "quiesce interval is shorter than 150 ms"
        return details
    if criterion == "loss_0.1pct" and window_seconds < MIN_WINDOW_SECONDS:
        details["reason"] = "loss_0.1pct requires a window of at least 60 s"
        return details

    offered = offered_override
    if offered is None:
        offered = end.get("capture", {}).get("n_sent")
    if offered is None:
        details["reason"] = "n_sent/offered is null; use --offered for live capture"
        return details
    details.update({"offered": offered, "tx": tx_count})

    feed_results: list[dict[str, Any]] = []
    state = "ok"
    unexplained_before_delivery = 0
    for feed_id in capture_feeds:
        feed = end_feeds[feed_id]
        rec = feed.get("reconciliation") or {}
        if not isinstance(rec, dict) or rec.get("state") != "ok":
            details["reason"] = f"feed {feed_id}: reconciliation.state is {rec.get('state') if isinstance(rec, dict) else None!r}, not ok"
            return details
        tick = rec.get("tick_send_rate_fps")
        if not isinstance(tick, (int, float)) or isinstance(tick, bool) or tick <= 0:
            details["reason"] = f"feed {feed_id}: tick_rate_unavailable"
            return details
        n_received = int(feed.get("n_received", 0))
        n_ingested = int(feed.get("n_ingested", 0))
        ring_drops = int(feed.get("ring_drops", 0))
        queue_drops = int(feed.get("feed_queue_drops", 0))
        unexplained_before = 0
        if int(offered) >= n_received:
            before = int(offered) - n_received - ring_drops
            if before > 0:
                unexplained_before = before
            elif before < 0:
                details["reason"] = (
                    f"feed {feed_id}: accounting_identity_broken "
                    f"(offered-n_received={int(offered) - n_received}, ring_drops={ring_drops})"
                )
                return details
        allowance = int(float(tick) * (SURPLUS_TOL_MS / 1000.0))
        unexplained = int(offered) - n_ingested - ring_drops - queue_drops
        deficit = max(0, int(offered) - n_ingested)
        rx_minus_offered = n_received - int(offered)
        tx_minus_offered = tx_count - int(offered)
        rx_minus_tx = n_received - tx_count
        feed_state = "ok"
        # Acceptance deficit gate (integer comparison, no float).
        if criterion == "zero_loss":
            deficit_ok = deficit == 0
        else:
            deficit_ok = deficit * 1000 <= int(offered)
        # Reconciliation gate: positive residual is always mismatch; a negative
        # residual is surplus and is allowed only within the tick allowance.
        residual_ok = not (unexplained > 0) and not (unexplained < 0 and -unexplained > allowance)
        if not deficit_ok or not residual_ok:
            feed_state = "mismatch"
        if unexplained_before > 0:
            feed_state = "mismatch"
            unexplained_before_delivery += unexplained_before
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
                "tx_minus_offered": tx_minus_offered,
                "tx_minus_offered_scope": "source",
                "rx_minus_tx": rx_minus_tx,
                "unexplained": unexplained,
                "deficit": deficit,
                "loss_ratio": deficit / offered if offered > 0 else None,
                "tick_send_rate_fps": tick,
                "feed_surplus": -unexplained if unexplained < 0 else 0,
                "feed_surplus_allowance": allowance,
                "state": feed_state,
            }
        )
        if feed_state == "mismatch":
            state = "mismatch"
    copies = len(feed_results)
    boundary_anomaly = any(item["rx_minus_tx"] > 0 for item in feed_results)
    details["copies"] = copies
    details["feeds"] = feed_results
    # Top-level aggregation must subtract one offered population per capture
    # copy. Subtracting only a single offered would manufacture (copies-1)x
    # surplus when every feed receives the full stream.
    rx_minus_offered_top = sum(item["n_received"] for item in feed_results) - copies * int(offered)
    rx_minus_tx_top = max(item["rx_minus_tx"] for item in feed_results)
    tx_minus_offered_top = tx_count - int(offered)
    details["boundary_by_feed"] = {
        "copies": copies,
        "offered": int(offered),
        "tx": tx_count,
        "tx_measured": tx_measured,
        "tx_minus_offered_note": None if tx_measured else "declared, not measured",
        "feeds": [
            {
                "feed_id": item["feed_id"],
                "n_received": item["n_received"],
                "n_ingested": item["n_ingested"],
                "offered": int(offered),
                "tx": tx_count,
                "copies": copies,
                "rx_minus_offered_i": item["rx_minus_offered"],
                "tx_minus_offered": item["tx_minus_offered"],
                "tx_minus_offered_scope": "source",
                "rx_minus_tx_i": item["rx_minus_tx"],
                "residual_i": item["unexplained"],
                "surplus_i": item["feed_surplus"],
                "allowance_i": item["feed_surplus_allowance"],
                "state": item["state"],
            }
            for item in feed_results
        ],
    }
    details["boundary_evidence"] = {
        "rx_minus_offered": rx_minus_offered_top,
        "tx_minus_offered": tx_minus_offered_top,
        "rx_minus_tx": rx_minus_tx_top,
        "feed_residuals": {item["feed_id"]: item["unexplained"] for item in feed_results},
        "feed_surplus": {item["feed_id"]: item["feed_surplus"] for item in feed_results},
        "feed_surplus_allowance": {item["feed_id"]: item["feed_surplus_allowance"] for item in feed_results},
        "boundary_anomaly": boundary_anomaly,
    }
    details["unexplained"] = sum(max(0, item["unexplained"]) for item in feed_results)
    if boundary_anomaly:
        details["state"] = "incomplete"
        details["reason"] = "boundary_anomaly: rx greater than tx"
    elif state == "mismatch":
        details["state"] = "mismatch"
        if unexplained_before_delivery > 0:
            details["reason"] = f"unexplained_loss_before_delivery: {unexplained_before_delivery}"
        else:
            details["reason"] = "deficit/surplus acceptance failed"
    else:
        # Required observations are present and all feed gates passed.
        details["state"] = "ok"
    return details


def evaluate(
    start: dict[str, Any],
    end: dict[str, Any],
    *,
    offered_override: int | None,
    tx_count: int | None,
    mode: str,
    criterion: str,
    offered_source: str,
    tx_source: str,
    senders_sha256: str | None,
    window_start: str | None,
    window_end: str | None,
    tx_window_start: str | None,
    tx_window_end: str | None,
) -> dict[str, Any]:
    details = _evaluate(
        start,
        end,
        offered_override=offered_override,
        tx_count=tx_count,
        mode=mode,
        criterion=criterion,
        offered_source=offered_source,
        tx_source=tx_source,
        senders_sha256=senders_sha256,
        window_start=window_start,
        window_end=window_end,
        tx_window_start=tx_window_start,
        tx_window_end=tx_window_end,
    )
    boundary = {
        "rx_minus_offered": None,
        "tx_minus_offered": None,
        "rx_minus_tx": None,
        "feed_residuals": None,
        "feed_surplus": None,
        "feed_surplus_allowance": None,
        "boundary_anomaly": None,
    }
    boundary.update(details.get("boundary_evidence") or {})
    details["boundary_evidence"] = boundary
    return details


def update_sha256sums(sums_path: Path, files: list[Path]) -> None:
    existing = sums_path.read_text(encoding="utf-8") if sums_path.exists() else ""
    lines = existing.splitlines(keepends=True)
    additions: list[str] = []
    for file_path in files:
        if not file_path.is_file():
            continue
        try:
            name = str(file_path.resolve().relative_to(sums_path.parent.resolve()))
        except ValueError:
            name = str(file_path)
        digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
        replacement = f"{digest}  {name}\n"
        updated = False
        for index, line in enumerate(lines):
            parts = line.rstrip("\n").split("  ", 1)
            if len(parts) == 2 and len(parts[0]) == 64 and parts[1] == name:
                lines[index] = replacement
                updated = True
                break
        if not updated:
            additions.append(replacement)
    text = "".join(lines)
    if additions:
        if text and not text.endswith("\n"):
            text += "\n"
        text += "".join(additions)
    sums_path.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start", required=True, type=Path)
    parser.add_argument("--end", required=True, type=Path)
    parser.add_argument("--offered", type=int, help="external offered count, e.g. generator N_sent for live capture")
    parser.add_argument("--offered-source", default="metrics")
    parser.add_argument("--mode", choices=("live", "replay"), required=True)
    parser.add_argument("--tx", type=int, help="tx Actual from senders.actual.json or replay declarer")
    parser.add_argument("--tx-source", default="")
    parser.add_argument("--tx-window-start")
    parser.add_argument("--tx-window-end")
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
    parser.add_argument("--boundary-by-feed-out", default="boundary-by-feed.json")
    parser.add_argument("--sha256sums-out", default="")
    args = parser.parse_args(argv)
    try:
        start = load_metrics(args.start)
        end = load_metrics(args.end)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"incomplete: cannot load metrics: {exc}", file=sys.stderr)
        return 2
    if not args.window_start or not args.window_end:
        print("incomplete: --window-start and --window-end are required", file=sys.stderr)
        return 2
    result = evaluate(
        start,
        end,
        offered_override=args.offered,
        tx_count=args.tx,
        mode=args.mode,
        criterion=args.criterion,
        offered_source=args.offered_source if args.offered is not None else "metrics",
        tx_source=args.tx_source,
        senders_sha256=args.senders_sha256,
        window_start=args.window_start,
        window_end=args.window_end,
        tx_window_start=args.tx_window_start,
        tx_window_end=args.tx_window_end,
    )
    written: list[Path] = []
    if args.evidence_out:
        evidence = {
            "state": result["state"],
            "criterion": result.get("criterion"),
            "mode": result.get("mode"),
            "tx_source": result.get("tx_source"),
            "boundary_evidence": dict(result.get("boundary_evidence", {})),
        }
        evidence_path = Path(args.evidence_out)
        evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(evidence_path)
    by_feed_path = Path(args.boundary_by_feed_out) if args.boundary_by_feed_out else None
    if by_feed_path is not None:
        by_feed = dict(
            result.get("boundary_by_feed")
            or {
                "copies": result.get("copies"),
                "offered": result.get("offered"),
                "tx": result.get("tx"),
                "feeds": [],
            }
        )
        by_feed["state"] = result["state"]
        by_feed_path.write_text(json.dumps(by_feed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written.append(by_feed_path)
    if args.sha256sums_out:
        update_sha256sums(Path(args.sha256sums_out), written)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"state={result['state']}")
        for key in ("criterion", "offered", "offered_source", "senders_sha256", "window_seconds", "copies", "unexplained", "reason"):
            if key in result:
                print(f"{key}={result[key]}")
        for feed in result.get("feeds", []):
            print("feed=" + json.dumps(feed, sort_keys=True))
    return {"ok": 0, "mismatch": 1, "incomplete": 2}[result["state"]]


if __name__ == "__main__":
    raise SystemExit(main())
