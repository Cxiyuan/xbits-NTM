from __future__ import annotations

import unittest

from xbits_ntm.metrics.model import Counter, worst_state

from tests.metrics import helpers


class CollectorTests(unittest.TestCase):
    def test_all_five_groups_and_strict_seq(self) -> None:
        series = helpers.series()
        documents = series.as_list()
        self.assertEqual([item["seq"] for item in documents], [1, 2, 3])
        self.assertEqual([item["observed_state"] for item in documents], ["complete", "complete", "complete"])
        for document in documents:
            for group in ("capture", "session_completeness", "queues", "parse_failures", "fragment_boundary"):
                self.assertIn(group, document)
                for key in ("run_marker", "epoch", "sampled_at", "sample_interval_ms"):
                    self.assertEqual(document[group][key], document[key])
            self.assertEqual(document["run_marker"], "run-1")
            self.assertEqual(document["epoch"], 1)
            self.assertEqual(document["provenance"], helpers.provenance().to_json())

    def test_known_zero_is_not_null(self) -> None:
        self.assertEqual(Counter.known_value(0).to_json(), 0)
        self.assertIsNone(Counter.unknown().to_json())
        capture = helpers.series().start["capture"]
        self.assertEqual(capture["drops"]["app"], 0)
        self.assertEqual(capture["drops"]["kernel"], 0)
        self.assertIsNotNone(capture["app_loss_pct"])

    def test_top_level_is_worst_group(self) -> None:
        self.assertEqual(worst_state(["complete", "partial", "complete"]), "partial")
        self.assertEqual(worst_state(["complete", "partial", "unavailable"]), "unavailable")
        injection = helpers.injection()
        self.assertEqual(injection.zero_offered["capture"]["observed_state"], "partial")
        self.assertEqual(injection.zero_offered["observed_state"], "partial")

    def test_adapter_and_frozen_validator_accept_series(self) -> None:
        series = helpers.series()
        helpers.adapter().validate_stream(series.as_list())
        result = helpers.frozen_metrics_stream_validation(series.as_list())
        self.assertEqual(result["status"], "PASS")
        for document in series.as_list():
            self.assertEqual(helpers.frozen_metrics_validation(document)["status"], "PASS")

    def test_partial_group_without_reason_is_rejected(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["capture"]["observed_state"] = "partial"
        document["capture"]["reason_codes"] = []
        document["observed_state"] = "partial"
        with self.assertRaisesRegex(Exception, "reason_codes|without a reason"):
            helpers.adapter().validate(document)


if __name__ == "__main__":
    unittest.main()
