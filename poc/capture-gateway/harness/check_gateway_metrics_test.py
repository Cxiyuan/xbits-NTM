#!/usr/bin/env python3
"""Offline positive/negative fixtures for check_gateway_metrics.py."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_gateway_metrics import evaluate, main  # noqa: E402


def metrics(*, epoch=1, run_state="complete", n_sent=0, received=0, ingested=0, drops=0, ring=0):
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
                "counter_epoch": epoch,
                "restart_count": 0,
                "n_received": received,
                "n_ingested": ingested,
                "drops": drops,
                "ring_drops": ring,
            },
            {
                "feed_id": "recorder",
                "role": "recorder",
                "counter_epoch": epoch,
                "restart_count": 0,
                "n_received": 0,
                "n_ingested": 0,
                "drops": 0,
                "ring_drops": 0,
            },
        ],
    }


def pair(start):
    end = copy.deepcopy(start)
    end["generated_at"] = "2026-12-13T00:01:00Z"
    return start, end


class CheckerFixtures(unittest.TestCase):
    def run_case(self, name, start, end, expected, criterion="loss_0.1pct"):
        result = evaluate(
            start,
            end,
            offered_override=None,
            criterion=criterion,
            offered_source="metrics",
            senders_sha256=None,
            window_start=None,
            window_end=None,
        )
        print(f"{name}: expected={expected} actual={result['state']} reason={result.get('reason', '')}")
        self.assertEqual(result["state"], expected)

    def test_zero_offered_and_zero_received_ok(self):
        self.run_case("zero/zero", *pair(metrics()), "ok")

    def test_zero_offered_but_received_positive_mismatch(self):
        start = metrics(received=1, ingested=1)
        self.run_case("zero offered, received>0", *pair(start), "mismatch")

    def test_unexplained_positive_with_ok_state_is_mismatch(self):
        start = metrics(n_sent=2, received=1, ingested=1)
        self.run_case("unexplained>0", *pair(start), "mismatch")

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
        self.run_case("n_sent null", *pair(start), "incomplete")

    def test_surplus_within_one_ms_is_not_mismatch(self):
        start = metrics(n_sent=100000, received=100001, ingested=100001)
        self.run_case("surplus <=1ms", *pair(start), "ok")

    def test_surplus_sign_direction_matches_contract(self):
        start = metrics(n_sent=600000, received=600005, ingested=600005)
        result = evaluate(
            start,
            {**start, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None,
            criterion="loss_0.1pct",
            offered_source="metrics",
            senders_sha256=None,
            window_start=None,
            window_end=None,
        )
        feed = result["feeds"][0]
        print(f"surplus sign: expected rx_minus_offered=+5 unexplained=-5 state=ok actual={feed}")
        self.assertEqual(feed["rx_minus_offered"], 5)
        self.assertEqual(feed["unexplained"], -5)
        self.assertEqual(result["state"], "ok")

        deficit = metrics(n_sent=600000, received=599995, ingested=599995)
        result = evaluate(
            deficit,
            {**deficit, "generated_at": "2026-12-13T00:01:00Z"},
            offered_override=None,
            criterion="loss_0.1pct",
            offered_source="metrics",
            senders_sha256=None,
            window_start=None,
            window_end=None,
        )
        feed = result["feeds"][0]
        print(f"deficit sign: expected rx_minus_offered=-5 unexplained=+5 state=mismatch actual={feed}")
        self.assertEqual(feed["rx_minus_offered"], -5)
        self.assertEqual(feed["unexplained"], 5)
        self.assertEqual(result["state"], "mismatch")

    def test_checker_writes_boundary_evidence_file(self):
        start = metrics(n_sent=600000, received=600005, ingested=600005)
        start["generated_at"] = "2026-12-13T00:00:00Z"
        end = copy.deepcopy(start)
        end["generated_at"] = "2026-12-13T00:01:00Z"
        with tempfile.TemporaryDirectory() as tmp:
            start_path = Path(tmp) / "start.json"
            end_path = Path(tmp) / "end.json"
            evidence_path = Path(tmp) / "acceptance-boundary-evidence.json"
            start_path.write_text(json.dumps(start))
            end_path.write_text(json.dumps(end))
            code = main(["--start", str(start_path), "--end", str(end_path), "--criterion", "loss_0.1pct", "--evidence-out", str(evidence_path)])
            self.assertEqual(code, 0)
            evidence = json.loads(evidence_path.read_text())
            for key in ("rx_minus_offered", "tx_minus_offered", "rx_minus_tx", "feed_residuals", "feed_surplus", "feed_surplus_allowance", "boundary_anomaly"):
                self.assertIn(key, evidence)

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
                main(["--start", str(start_path), "--end", str(end_path), "--evidence-out", str(evidence_path)])
            self.assertNotEqual(caught.exception.code, 0)
            self.assertFalse(evidence_path.exists())

    def test_quiesce_not_drained_is_incomplete(self):
        start = metrics(received=1, ingested=0)
        self.run_case("quiesce not drained", *pair(start), "incomplete")


if __name__ == "__main__":
    unittest.main(verbosity=2)
