from __future__ import annotations

import json
import unittest

from tests.metrics import helpers


class SnapshotSeriesTests(unittest.TestCase):
    def test_series_is_deterministic(self) -> None:
        first = helpers.series()
        second = helpers.series()
        self.assertEqual(json.dumps(first.as_list(), sort_keys=True), json.dumps(second.as_list(), sort_keys=True))
        self.assertEqual([item["metrics_id"] for item in first.as_list()], [item["metrics_id"] for item in second.as_list()])

    def test_run_epoch_time_interval_chain_is_shared(self) -> None:
        series = helpers.series()
        for document in series.as_list():
            self.assertEqual(document["run_marker"], "run-1")
            self.assertEqual(document["epoch"], 1)
            for group in ("capture", "session_completeness", "queues", "parse_failures", "fragment_boundary"):
                for key in ("run_marker", "epoch", "sampled_at", "sample_interval_ms"):
                    self.assertEqual(document[group][key], document[key])
        self.assertEqual(
            [item["sampled_at"] for item in series.as_list()],
            [
                "2026-12-14T00:00:00.000000Z",
                "2026-12-14T00:00:01.000000Z",
                "2026-12-14T00:00:02.000000Z",
            ],
        )

    def test_cumulative_counters_move_monotonically(self) -> None:
        series = helpers.series()
        offered = [item["capture"]["offered"] for item in series.as_list()]
        enqueued = [item["queues"]["modules"][0]["enqueued"] for item in series.as_list()]
        parse_attempts = [item["parse_failures"]["parsers"][0]["attempts"] for item in series.as_list()]
        self.assertEqual(offered, [1000, 2000, 3000])
        self.assertEqual(enqueued, [10, 20, 30])
        self.assertEqual(parse_attempts, [10, 20, 30])
        self.assertEqual([item["seq"] for item in series.as_list()], [1, 2, 3])

    def test_injection_pair_is_explained(self) -> None:
        comparison = helpers.injection()
        before = comparison.before
        after = comparison.after
        self.assertEqual(before["observed_state"], "complete")
        self.assertEqual(after["observed_state"], "complete")
        self.assertEqual(after["capture"]["loss_domain"], "both")
        self.assertAlmostEqual(after["capture"]["app_loss_pct"], 10.0)
        self.assertAlmostEqual(after["capture"]["kernel_loss_pct"], 1.0)
        self.assertIn("M_QUEUE_DROPPED", after["queues"]["reason_codes"])
        self.assertIn("M_QUEUE_FULL", after["queues"]["reason_codes"])
        self.assertIn("M_PARSE_FAILURES", after["parse_failures"]["reason_codes"])
        self.assertIn("M_FRAGMENT_GAP", after["fragment_boundary"]["reason_codes"])
        self.assertIn("M_FRAGMENT_OVERLAP", after["fragment_boundary"]["reason_codes"])
        groups = {item["group"] for item in comparison.explanations}
        self.assertTrue({"capture", "queues", "parse_failures", "fragment_boundary"}.issubset(groups))

    def test_zero_offered_is_separate_partial_snapshot(self) -> None:
        comparison = helpers.injection()
        zero = comparison.zero_offered
        self.assertEqual(zero["capture"]["observed_state"], "partial")
        self.assertEqual(zero["observed_state"], "partial")
        self.assertIn("M_CAPTURE_PARTIAL", zero["capture"]["reason_codes"])
        self.assertIsNone(zero["capture"]["app_loss_pct"])
        self.assertIsNone(zero["capture"]["kernel_loss_pct"])

    def test_frozen_validator_accepts_injection_documents(self) -> None:
        comparison = helpers.injection()
        helpers.adapter().validate_stream([comparison.before, comparison.after, comparison.zero_offered])
        result = helpers.frozen_metrics_stream_validation(
            [comparison.before, comparison.after, comparison.zero_offered]
        )
        self.assertEqual(result["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
