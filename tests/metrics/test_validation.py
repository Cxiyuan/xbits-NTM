from __future__ import annotations

import unittest

from tests.metrics import helpers


class MetricsValidationTests(unittest.TestCase):
    def test_missing_group_is_rejected(self) -> None:
        document = helpers.clone(helpers.series().start)
        del document["capture"]
        with self.assertRaises(Exception):
            helpers.adapter().validate(document)

    def test_top_state_must_be_worst(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["observed_state"] = "partial"
        with self.assertRaisesRegex(Exception, "worst group state"):
            helpers.adapter().validate(document)

    def test_group_metadata_must_match(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["queues"]["epoch"] = 2
        with self.assertRaisesRegex(Exception, "differs between envelope"):
            helpers.adapter().validate(document)

    def test_session_arithmetic_is_checked(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["session_completeness"]["protocols"][0]["sessions_seen"] = 11
        with self.assertRaisesRegex(Exception, "session totals do not reconcile"):
            helpers.adapter().validate(document)

    def test_queue_depth_cannot_exceed_high_watermark(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["queues"]["modules"][0]["depth"] = 5
        document["queues"]["modules"][0]["high_watermark"] = 2
        with self.assertRaisesRegex(Exception, "depth exceeds"):
            helpers.adapter().validate(document)

    def test_parse_ratio_is_checked(self) -> None:
        document = helpers.clone(helpers.series().end)
        document["parse_failures"]["parsers"][0]["ratio"] = 0.5
        with self.assertRaisesRegex(Exception, "parse ratio mismatch"):
            helpers.adapter().validate(document)

    def test_fragment_indexes_must_be_ordered(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["fragment_boundary"]["capture_first_packet_index"] = 20
        document["fragment_boundary"]["capture_last_packet_index"] = 10
        with self.assertRaisesRegex(Exception, "indexes are reversed"):
            helpers.adapter().validate(document)

    def test_reason_code_must_belong_to_group(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["capture"]["reason_codes"] = ["M_QUEUE_FULL"]
        with self.assertRaisesRegex(Exception, "not valid in capture"):
            helpers.adapter().validate(document)

    def test_provenance_must_match_bundle(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["provenance"]["metric_registry_sha256"] = "f" * 64
        with self.assertRaisesRegex(Exception, "provenance"):
            helpers.adapter().validate(document)

    def test_stream_seq_must_strictly_increase(self) -> None:
        document = helpers.series().start
        duplicate = helpers.clone(document)
        duplicate["metrics_id"] = "00000000-0000-4000-8000-000000000099"
        with self.assertRaisesRegex(Exception, "strictly increasing"):
            helpers.adapter().validate_stream([document, duplicate])

    def test_frozen_validator_rejects_a_tampered_snapshot(self) -> None:
        document = helpers.clone(helpers.series().during)
        document["capture"]["app_loss_pct"] = 99.0
        with self.assertRaises(AssertionError):
            helpers.frozen_metrics_validation(document)


if __name__ == "__main__":
    unittest.main()
