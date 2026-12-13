#!/usr/bin/env python3
"""Offline positive/negative fixtures for check_gateway_metrics.py."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_gateway_metrics import evaluate, main, update_sha256sums  # noqa: E402


def metrics(*, epoch=1, run_state="complete", n_sent=0, received=0, ingested=0, drops=0, ring=0, tick=10000.0):
    return {
        "generated_at": "2026-12-13T00:00:00Z",
        "capture": {
            "n_sent": n_sent,
            "reconciliation": {"state": "ok", "unexplained": 0, "run_state": run_state, "counter_reset": False},
        },
        "feeds": [
            {
                "feed_id": "suricata",
                "role": "capture",
                "state": "READY",
                "counter_epoch": epoch,
                "restart_count": 0,
                "n_received": received,
                "n_ingested": ingested,
                "feed_queue_drops": drops,
                "ring_drops": ring,
                "reconciliation": {"state": "ok", "tick_send_rate_fps": tick},
            },
            {
                "feed_id": "recorder",
                "role": "recorder",
                "state": "READY",
                "counter_epoch": epoch,
                "restart_count": 0,
                "n_received": 0,
                "n_ingested": 0,
                "feed_queue_drops": 0,
                "ring_drops": 0,
                "reconciliation": {"state": "ok", "tick_send_rate_fps": tick},
            },
        ],
    }


def pair(start):
    end = copy.deepcopy(start)
    end["generated_at"] = "2026-12-13T00:01:00Z"
    return start, end


class CheckerFixtures(unittest.TestCase):
    def run_case(self, name, start, end, expected, criterion="loss_0.1pct", tx="default"):
        if tx == "default":
            tx = start["capture"]["n_sent"]
        result = evaluate(
            start,
            end,
            offered_override=None,
            tx_count=tx,
            mode="live",
            criterion=criterion,
            offered_source="metrics",
            tx_source="senders.actual.json",
            senders_sha256=None,
            window_start=start["generated_at"],
            window_end=end["generated_at"],
            tx_window_start=start["generated_at"],
            tx_window_end=end["generated_at"],
        )
        print(f"{name}: expected={expected} actual={result['state']} reason={result.get('reason', '')}")
        self.assertEqual(result["state"], expected)
        return result

    def test_accounting_identity_a_residual_zero_passes_tenth_percent(self):
        ingested, ring, queue = 99900, 40, 60
        received = ingested + queue
        offered = received + ring
        self.assertEqual(offered - received, ring)
        start = metrics(n_sent=offered, received=received, ingested=ingested, ring=ring, drops=queue)
        result = self.run_case("identity A loss_0.1pct", *pair(start), "ok", tx=offered)
        self.assertEqual(result["feeds"][0]["unexplained"], 0)
        self.assertLessEqual(100 * 1000, offered)

    def test_accounting_identity_a_zero_loss_fails(self):
        ingested, ring, queue = 99900, 40, 60
        received = ingested + queue
        offered = received + ring
        start = metrics(n_sent=offered, received=received, ingested=ingested, ring=ring, drops=queue)
        self.run_case("identity A zero_loss", *pair(start), "mismatch", criterion="zero_loss", tx=offered)

    def test_accounting_identity_c_ring_only(self):
        ingested, ring, queue = 99900, 100, 0
        received = ingested + queue
        offered = received + ring
        start = metrics(n_sent=offered, received=received, ingested=ingested, ring=ring, drops=queue)
        self.run_case("identity C ring only", *pair(start), "ok", tx=offered)

    def test_unexplained_loss_before_delivery_is_mismatch(self):
        start = metrics(n_sent=100000, received=99900, ingested=99900, ring=50, drops=0)
        result = self.run_case("unexplained before delivery", *pair(start), "mismatch", tx=100000)
        self.assertIn("unexplained_loss_before_delivery", result["reason"])

    def test_ring_drops_contradiction_is_incomplete(self):
        start = metrics(n_sent=100000, received=99900, ingested=99900, ring=200, drops=0)
        result = self.run_case("ring contradiction", *pair(start), "incomplete", tx=100000)
        self.assertIn("accounting_identity_broken", result["reason"])

    def test_accounting_identity_broken_is_incomplete(self):
        start = metrics(n_sent=100000, received=100000, ingested=99900, ring=0, drops=60)
        result = self.run_case("accounting broken", *pair(start), "incomplete", tx=100000)
        self.assertIn("accounting_identity_broken", result["reason"])

    def test_feed_reconciliation_state_must_be_ok(self):
        start = metrics(n_sent=10, received=10, ingested=10)
        start["feeds"][0]["reconciliation"]["state"] = "mismatch"
        result = self.run_case("feed reconciliation not ok", *pair(start), "incomplete", tx=10)
        self.assertIn("reconciliation.state", result["reason"])

    def test_zero_offered_and_zero_received_ok(self):
        self.run_case("zero/zero", *pair(metrics()), "ok", tx=0)

    def test_zero_offered_but_received_positive_mismatch(self):
        start = metrics(received=1, ingested=1, tick=500.0)
        self.run_case("zero offered, received>0", *pair(start), "mismatch", tx=1)

    def test_unexplained_positive_with_ok_state_is_mismatch(self):
        start = metrics(n_sent=2, received=1, ingested=1, ring=1)
        self.run_case("unexplained>0", *pair(start), "mismatch", tx=1)

    def test_partial_is_incomplete(self):
        start = metrics()
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        end["capture"]["reconciliation"]["run_state"] = "partial"
        self.run_case("partial", start, end, "incomplete")

    def test_epoch_change_is_incomplete(self):
        start = metrics(epoch=1)
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        end["feeds"][0]["counter_epoch"] = 2
        self.run_case("epoch change", start, end, "incomplete")

    def test_null_offered_is_incomplete(self):
        start = metrics(n_sent=None)
        self.run_case("n_sent null", *pair(start), "incomplete", tx=0)

    def test_surplus_within_one_ms_is_not_mismatch(self):
        start = metrics(n_sent=100000, received=100001, ingested=100001)
        self.run_case("surplus <=1ms", *pair(start), "ok", tx=100001)

    def test_surplus_above_one_ms_is_mismatch(self):
        start = metrics(n_sent=100000, received=100200, ingested=100200)
        self.run_case("surplus >1ms", *pair(start), "mismatch", tx=100200)

    def test_surplus_sign_direction_matches_contract(self):
        start = metrics(n_sent=600000, received=600005, ingested=600005)
        result = self.run_case("surplus sign", *pair(start), "ok", tx=600005)
        feed = result["feeds"][0]
        self.assertEqual(feed["rx_minus_offered"], 5)
        self.assertEqual(feed["unexplained"], -5)
        self.assertEqual(feed["feed_surplus"], 5)

        deficit = metrics(n_sent=600000, received=599995, ingested=599995, ring=5)
        result = self.run_case("deficit sign", *pair(deficit), "mismatch", criterion="zero_loss", tx=599995)
        feed = result["feeds"][0]
        self.assertEqual(feed["rx_minus_offered"], -5)
        self.assertEqual(feed["unexplained"], 0)
        self.assertEqual(feed["deficit"], 5)
        self.assertEqual(feed["state"], "mismatch")

    def test_tick_rate_null_is_incomplete(self):
        start = metrics(tick=None)
        self.run_case("tick null", *pair(start), "incomplete", tx=0)

    def test_tx_missing_is_incomplete(self):
        result = self.run_case("tx null", *pair(metrics()), "incomplete", tx=None)
        boundary = result["boundary_evidence"]
        for key in (
            "rx_minus_offered", "tx_minus_offered", "rx_minus_tx",
            "feed_residuals", "feed_surplus", "feed_surplus_allowance", "boundary_anomaly",
        ):
            self.assertIn(key, boundary)
            self.assertIsNone(boundary[key])

    def test_rx_greater_than_tx_is_boundary_anomaly(self):
        start = metrics(n_sent=100000, received=100000, ingested=100000)
        self.run_case("rx>tx", *pair(start), "incomplete", tx=99999)

    def test_missing_window_is_incomplete(self):
        start, end = pair(metrics())
        result = evaluate(
            start,
            end,
            offered_override=None,
            tx_count=0,
            mode="live",
            criterion="loss_0.1pct",
            offered_source="metrics",
            tx_source="senders.actual.json",
            senders_sha256=None,
            window_start=None,
            window_end=None,
            tx_window_start=None,
            tx_window_end=None,
        )
        self.assertEqual(result["state"], "incomplete")

    def test_deficit_exact_tenth_percent_passes(self):
        start = metrics(n_sent=100000, received=99900, ingested=99900, ring=100)
        self.run_case("deficit exactly 0.1%", *pair(start), "ok", tx=99900)

    def test_deficit_one_packet_over_fails(self):
        start = metrics(n_sent=100000, received=99899, ingested=99899, ring=101)
        self.run_case("deficit 0.1% + 1", *pair(start), "mismatch", tx=99899)

    def test_four_full_copies_subtract_all_offered_populations(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        for index in range(2, 5):
            feed = copy.deepcopy(start["feeds"][0])
            feed["feed_id"] = f"capture-{index}"
            start["feeds"].append(feed)
        result = self.run_case("four full copies", *pair(start), "ok", tx=1000)
        boundary = result["boundary_evidence"]
        self.assertEqual(result["copies"], 4)
        self.assertEqual(boundary["rx_minus_offered"], 0)
        self.assertEqual(boundary["rx_minus_tx"], 0)
        self.assertFalse(boundary["boundary_anomaly"])
        self.assertNotIn("feed_rx_minus_offered", boundary)

    def test_four_quarter_copies_are_deficit_not_surplus(self):
        start = metrics(n_sent=1000, received=250, ingested=250, ring=750)
        for index in range(2, 5):
            feed = copy.deepcopy(start["feeds"][0])
            feed["feed_id"] = f"capture-{index}"
            start["feeds"].append(feed)
        result = self.run_case("four quarter copies", *pair(start), "mismatch", tx=1000)
        self.assertEqual(result["boundary_evidence"]["rx_minus_offered"], -3000)
        self.assertTrue(all(feed["rx_minus_tx"] < 0 for feed in result["feeds"]))

    def test_one_feed_rx_over_tx_is_anomaly_even_if_others_ok(self):
        start = metrics(n_sent=1000, received=1001, ingested=1001)
        result = self.run_case("one feed rx>tx", *pair(start), "incomplete", tx=1000)
        self.assertTrue(result["boundary_evidence"]["boundary_anomaly"])

    def test_zero_copies_is_incomplete_without_top_level(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        start["feeds"] = [start["feeds"][1]]
        result = self.run_case("zero copies", *pair(start), "incomplete", tx=1000)
        self.assertEqual(result["copies"], 0)
        self.assertIsNone(result["boundary_evidence"]["rx_minus_offered"])
        self.assertIsNone(result["boundary_evidence"]["rx_minus_tx"])

    def test_missing_tx_source_is_incomplete(self):
        start, end = pair(metrics())
        result = evaluate(
            start, end, offered_override=None, tx_count=0, mode="live", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="", senders_sha256=None,
            window_start=start["generated_at"], window_end=end["generated_at"],
            tx_window_start=start["generated_at"], tx_window_end=end["generated_at"],
        )
        self.assertEqual(result["state"], "incomplete")

    def test_tx_window_mismatch_is_incomplete(self):
        start, end = pair(metrics())
        result = evaluate(
            start, end, offered_override=None, tx_count=0, mode="live", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="senders.actual.json", senders_sha256=None,
            window_start=start["generated_at"], window_end=end["generated_at"],
            tx_window_start="2026-12-13T00:00:01Z", tx_window_end=end["generated_at"],
        )
        self.assertEqual(result["state"], "incomplete")

    def test_tx_window_within_ten_ms_passes(self):
        start, end = pair(metrics(n_sent=1000, received=1000, ingested=1000))
        result = evaluate(
            start, end, offered_override=None, tx_count=1000, mode="live", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="senders.actual.json", senders_sha256=None,
            window_start="2026-12-13T00:00:00.000Z", window_end="2026-12-13T00:01:00.000Z",
            tx_window_start="2026-12-13T00:00:00.005Z", tx_window_end="2026-12-13T00:01:00.005Z",
        )
        self.assertEqual(result["state"], "ok")

    def test_tx_less_than_offered_is_negative_not_error(self):
        start = metrics(n_sent=100000, received=99999, ingested=99999, ring=1)
        result = self.run_case("tx<offered", *pair(start), "incomplete", tx=99998)
        self.assertEqual(result["feeds"][0]["tx_minus_offered"], -2)

    def test_replay_can_declare_tx_with_note(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        result = evaluate(
            start, {**start, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None, tx_count=1000, mode="replay", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="replay_injector", senders_sha256=None,
            window_start=start["generated_at"], window_end="2026-12-13T00:01:00Z",
            tx_window_start=start["generated_at"], tx_window_end="2026-12-13T00:01:00Z",
        )
        self.assertEqual(result["state"], "ok")
        self.assertFalse(result["tx_measured"])
        self.assertEqual(result["boundary_by_feed"]["tx_minus_offered_note"], "declared, not measured")

    def test_live_rejects_replay_injector(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        result = evaluate(
            start, {**start, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None, tx_count=1000, mode="live", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="replay_injector", senders_sha256=None,
            window_start=start["generated_at"], window_end="2026-12-13T00:01:00Z",
            tx_window_start=start["generated_at"], tx_window_end="2026-12-13T00:01:00Z",
        )
        self.assertEqual(result["state"], "incomplete")

    def test_replay_rejects_senders_actual(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        result = evaluate(
            start, {**start, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None, tx_count=1000, mode="replay", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="senders.actual.json", senders_sha256=None,
            window_start=start["generated_at"], window_end="2026-12-13T00:01:00Z",
            tx_window_start=start["generated_at"], tx_window_end="2026-12-13T00:01:00Z",
        )
        self.assertEqual(result["state"], "incomplete")

    def test_replay_missing_tx_is_incomplete(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        result = evaluate(
            start, {**start, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None, tx_count=None, mode="replay", criterion="loss_0.1pct",
            offered_source="metrics", tx_source="replay_injector", senders_sha256=None,
            window_start=start["generated_at"], window_end="2026-12-13T00:01:00Z",
            tx_window_start=start["generated_at"], tx_window_end="2026-12-13T00:01:00Z",
        )
        self.assertEqual(result["state"], "incomplete")

    def test_checker_writes_boundary_evidence_file(self):
        start = metrics(n_sent=600000, received=600005, ingested=600005)
        start["generated_at"] = "2026-12-13T00:00:00Z"
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            start_path = Path(tmp) / "start.json"
            end_path = Path(tmp) / "end.json"
            evidence_path = Path(tmp) / "acceptance-boundary-evidence.json"
            by_feed_path = Path(tmp) / "boundary-by-feed.json"
            start_path.write_text(json.dumps(start))
            end_path.write_text(json.dumps(end))
            code = main([
                "--start", str(start_path), "--end", str(end_path),
                "--criterion", "loss_0.1pct", "--mode", "live", "--tx", "600005",
                "--tx-source", "senders.actual.json",
                "--window-start", "2026-12-13T00:00:00Z",
                "--window-end", "2026-12-13T00:01:00Z",
                "--tx-window-start", "2026-12-13T00:00:00Z",
                "--tx-window-end", "2026-12-13T00:01:00Z",
                "--evidence-out", str(evidence_path),
                "--boundary-by-feed-out", str(by_feed_path),
                "--sha256sums-out", str(Path(tmp) / "SHA256SUMS"),
            ])
            self.assertEqual(code, 0)
            evidence = json.loads(evidence_path.read_text())
            self.assertEqual(set(evidence), {"state", "criterion", "mode", "tx_source", "boundary_evidence"})
            self.assertEqual(evidence["mode"], "live")
            self.assertEqual(evidence["tx_source"], "senders.actual.json")
            self.assertEqual(
                set(evidence["boundary_evidence"]),
                {"rx_minus_offered", "tx_minus_offered", "rx_minus_tx", "feed_residuals", "feed_surplus", "feed_surplus_allowance", "boundary_anomaly"},
            )
            self.assertIsNotNone(evidence["boundary_evidence"]["tx_minus_offered"])
            self.assertIsNotNone(evidence["boundary_evidence"]["rx_minus_tx"])
            sums = (Path(tmp) / "SHA256SUMS").read_text().splitlines()
            covered = {line.split("  ", 1)[1] for line in sums}
            self.assertIn("acceptance-boundary-evidence.json", covered)
            self.assertIn("boundary-by-feed.json", covered)
            by_feed = json.loads(by_feed_path.read_text())
            self.assertEqual(by_feed["copies"], 1)
            self.assertEqual(by_feed["offered"], 600000)
            self.assertEqual(by_feed["tx"], 600005)
            entry = by_feed["feeds"][0]
            for key in (
                "feed_id", "n_received", "n_ingested", "offered", "tx", "copies",
                "rx_minus_offered_i", "tx_minus_offered", "tx_minus_offered_scope",
                "rx_minus_tx_i", "residual_i", "surplus_i", "allowance_i", "state",
            ):
                self.assertIn(key, entry)
            self.assertEqual(entry["tx_minus_offered_scope"], "source")

    def test_incomplete_still_writes_sidecar_and_sha256sums(self):
        start = metrics()
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            start_path = Path(tmp) / "start.json"
            end_path = Path(tmp) / "end.json"
            evidence_path = Path(tmp) / "acceptance-boundary-evidence.json"
            by_feed_path = Path(tmp) / "boundary-by-feed.json"
            start_path.write_text(json.dumps(start))
            end_path.write_text(json.dumps(end))
            code = main([
                "--start", str(start_path), "--end", str(end_path),
                "--criterion", "loss_0.1pct", "--mode", "live",
                "--tx-source", "senders.actual.json",
                "--window-start", "2026-12-13T00:00:00Z",
                "--window-end", "2026-12-13T00:01:00Z",
                "--tx-window-start", "2026-12-13T00:00:00Z",
                "--tx-window-end", "2026-12-13T00:01:00Z",
                "--evidence-out", str(evidence_path),
                "--boundary-by-feed-out", str(by_feed_path),
                "--sha256sums-out", str(Path(tmp) / "SHA256SUMS"),
            ])
            self.assertEqual(code, 2)
            self.assertTrue(evidence_path.exists())
            self.assertTrue(by_feed_path.exists())
            by_feed = json.loads(by_feed_path.read_text())
            self.assertEqual(by_feed["state"], "incomplete")
            self.assertIn("copies", by_feed)
            self.assertIn("feeds", by_feed)
            sums = (Path(tmp) / "SHA256SUMS").read_text().splitlines()
            covered = {line.split("  ", 1)[1] for line in sums}
            self.assertIn("acceptance-boundary-evidence.json", covered)
            self.assertIn("boundary-by-feed.json", covered)

    def test_sha256sums_updates_own_entries_in_place(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "acceptance-boundary-evidence.json"
            sidecar = root / "boundary-by-feed.json"
            sums = root / "SHA256SUMS"
            evidence.write_text("new-evidence\n")
            sidecar.write_text("new-sidecar\n")
            old = "0" * 64
            sums.write_text(
                f"garbage line\n{old}  acceptance-boundary-evidence.json\n"
                f"{old}  other.json\n{old}  boundary-by-feed.json\n"
            )
            update_sha256sums(sums, [evidence, sidecar])
            lines = sums.read_text().splitlines()
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[0], "garbage line")
            self.assertEqual(lines[2], f"{old}  other.json")
            self.assertNotEqual(lines[1], f"{old}  acceptance-boundary-evidence.json")
            self.assertNotEqual(lines[3], f"{old}  boundary-by-feed.json")
            self.assertTrue(lines[1].endswith("  acceptance-boundary-evidence.json"))
            self.assertTrue(lines[3].endswith("  boundary-by-feed.json"))

    def test_sha256sums_only_appends_missing_entries(self):
        start = metrics(n_sent=1000, received=1000, ingested=1000)
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            start_path = Path(tmp) / "start.json"
            end_path = Path(tmp) / "end.json"
            evidence_path = Path(tmp) / "acceptance-boundary-evidence.json"
            by_feed_path = Path(tmp) / "boundary-by-feed.json"
            sums_path = Path(tmp) / "SHA256SUMS"
            start_path.write_text(json.dumps(start))
            end_path.write_text(json.dumps(end))
            original = "not a checksum line\n" + ("a" * 64) + "  z-last.json\n" + ("b" * 64) + "  a-first.json\n"
            sums_path.write_text(original)
            code = main([
                "--start", str(start_path), "--end", str(end_path),
                "--criterion", "loss_0.1pct", "--mode", "live", "--tx", "1000",
                "--tx-source", "senders.actual.json",
                "--window-start", "2026-12-13T00:00:00Z",
                "--window-end", "2026-12-13T00:01:00Z",
                "--tx-window-start", "2026-12-13T00:00:00Z",
                "--tx-window-end", "2026-12-13T00:01:00Z",
                "--evidence-out", str(evidence_path),
                "--boundary-by-feed-out", str(by_feed_path),
                "--sha256sums-out", str(sums_path),
            ])
            self.assertEqual(code, 0)
            updated = sums_path.read_text()
            self.assertTrue(updated.startswith(original))
            appended = updated[len(original):].splitlines()
            self.assertEqual(len(appended), 2)
            names = {line.split("  ", 1)[1] for line in appended}
            self.assertEqual(names, {"acceptance-boundary-evidence.json", "boundary-by-feed.json"})

    def test_checker_requires_criterion_and_writes_no_evidence(self):
        start = metrics()
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            start_path = Path(tmp) / "start.json"
            end_path = Path(tmp) / "end.json"
            evidence_path = Path(tmp) / "should-not-exist.json"
            start_path.write_text(json.dumps(start))
            end_path.write_text(json.dumps(end))
            with self.assertRaises(SystemExit) as caught:
                main([
                    "--start", str(start_path), "--end", str(end_path),
                    "--mode", "live", "--tx", "0", "--tx-source", "senders.actual.json",
                    "--window-start", "2026-12-13T00:00:00Z",
                    "--window-end", "2026-12-13T00:01:00Z",
                    "--tx-window-start", "2026-12-13T00:00:00Z",
                    "--tx-window-end", "2026-12-13T00:01:00Z",
                    "--evidence-out", str(evidence_path),
                ])
            self.assertNotEqual(caught.exception.code, 0)
            self.assertFalse(evidence_path.exists())

    def test_quiesce_not_drained_is_incomplete(self):
        start = metrics(received=1, ingested=0)
        self.run_case("quiesce not drained", *pair(start), "incomplete", tx=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
