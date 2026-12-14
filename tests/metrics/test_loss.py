from __future__ import annotations

import unittest

from xbits_ntm.metrics.collector import MetricsCollector
from xbits_ntm.metrics.errors import MetricsBuildError
from xbits_ntm.metrics.model import CaptureInput, InterfaceInput, counter
from xbits_ntm.metrics.snapshots import _fragment, _parse, _queues, _session

from tests.metrics import helpers


def build_capture(
    *,
    offered: int | None,
    ingested: int | None,
    app_drops: int | None,
    kernel_drops: int | None,
    app_denominator: int | None,
    kernel_denominator: int | None,
):
    collector = MetricsCollector(run_marker="run-loss", epoch=1, provenance=helpers.provenance())
    return collector.snapshot(
        sampled_at="2026-12-14T00:00:00.000000Z",
        sample_interval_ms=1000,
        capture=CaptureInput(
            interface=InterfaceInput(name="poc1"),
            packets=counter(offered),
            bytes=counter(None if offered is None else offered * 64),
            offered=counter(offered),
            ingested=counter(ingested),
            app_drops=counter(app_drops),
            kernel_drops=counter(kernel_drops),
            app_denominator=counter(app_denominator),
            kernel_denominator=counter(kernel_denominator),
        ),
        session=_session(10, 10, 0),
        queues=_queues(enqueued=10, dequeued=10, depth=0),
        parse=_parse(attempts=10, failures=0),
        fragment=_fragment(sequence=0, first=0, last=9),
    )


class LossReconciliationTests(unittest.TestCase):
    def test_app_loss_is_a_complete_real_result(self) -> None:
        document = build_capture(offered=1000, ingested=900, app_drops=100, kernel_drops=0, app_denominator=1000, kernel_denominator=1000)
        capture = document["capture"]
        self.assertEqual(capture["loss_domain"], "app")
        self.assertEqual(capture["observed_state"], "complete")
        self.assertAlmostEqual(capture["app_loss_pct"], 10.0)
        self.assertEqual(capture["kernel_loss_pct"], 0)
        self.assertEqual(capture["app_loss_denominator"], {"kind": "offered_packets", "value": 1000})
        self.assertEqual(capture["kernel_loss_denominator"], {"kind": "interface_rx", "value": 1000})

    def test_kernel_loss_uses_interface_denominator(self) -> None:
        document = build_capture(offered=1000, ingested=1000, app_drops=0, kernel_drops=50, app_denominator=1000, kernel_denominator=5000)
        capture = document["capture"]
        self.assertEqual(capture["loss_domain"], "kernel")
        self.assertAlmostEqual(capture["kernel_loss_pct"], 1.0)
        self.assertEqual(capture["kernel_loss_denominator"]["kind"], "interface_rx")

    def test_both_loss_domains_are_kept_separate(self) -> None:
        document = build_capture(offered=1000, ingested=900, app_drops=100, kernel_drops=50, app_denominator=1000, kernel_denominator=5000)
        capture = document["capture"]
        self.assertEqual(capture["loss_domain"], "both")
        self.assertAlmostEqual(capture["app_loss_pct"], 10.0)
        self.assertAlmostEqual(capture["kernel_loss_pct"], 1.0)

    def test_none_is_real_zero_only_with_denominators(self) -> None:
        document = build_capture(offered=1000, ingested=1000, app_drops=0, kernel_drops=0, app_denominator=1000, kernel_denominator=1000)
        capture = document["capture"]
        self.assertEqual(capture["loss_domain"], "none")
        self.assertEqual(capture["app_loss_pct"], 0)
        self.assertEqual(capture["kernel_loss_pct"], 0)
        self.assertEqual(capture["observed_state"], "complete")

    def test_unknown_loss_is_null_not_zero(self) -> None:
        document = build_capture(offered=1000, ingested=900, app_drops=None, kernel_drops=0, app_denominator=1000, kernel_denominator=1000)
        capture = document["capture"]
        self.assertEqual(capture["loss_domain"], "unknown")
        self.assertEqual(capture["observed_state"], "partial")
        self.assertIn("M_CAPTURE_PARTIAL", capture["reason_codes"])
        self.assertIsNone(capture["app_loss_pct"])
        self.assertIsNone(capture["kernel_loss_pct"])

    def test_offered_zero_cannot_be_complete_or_zero_percent(self) -> None:
        document = build_capture(offered=0, ingested=0, app_drops=0, kernel_drops=0, app_denominator=0, kernel_denominator=0)
        capture = document["capture"]
        self.assertEqual(capture["observed_state"], "partial")
        self.assertIn("M_CAPTURE_PARTIAL", capture["reason_codes"])
        self.assertIsNone(capture["app_loss_pct"])
        self.assertIsNone(capture["kernel_loss_pct"])
        self.assertEqual(document["observed_state"], "partial")
        helpers.adapter().validate(document)

    def test_zero_denominator_with_positive_drops_is_rejected(self) -> None:
        with self.assertRaises(MetricsBuildError):
            build_capture(offered=0, ingested=0, app_drops=5, kernel_drops=0, app_denominator=0, kernel_denominator=0)

    def test_wrong_denominator_kind_is_rejected(self) -> None:
        document = helpers.series().start
        app_bad = helpers.clone(document)
        app_bad["capture"]["app_loss_denominator"]["kind"] = "interface_rx"
        with self.assertRaises(Exception):
            helpers.adapter().validate(app_bad)
        kernel_bad = helpers.clone(document)
        kernel_bad["capture"]["kernel_loss_denominator"]["kind"] = "offered_packets"
        with self.assertRaises(Exception):
            helpers.adapter().validate(kernel_bad)

    def test_percentage_arithmetic_is_checked(self) -> None:
        document = helpers.clone(helpers.series().during)
        document["capture"]["app_loss_pct"] = 9.0
        with self.assertRaises(Exception):
            helpers.adapter().validate(document)

    def test_domain_and_drop_mismatch_is_rejected(self) -> None:
        document = helpers.clone(helpers.series().start)
        document["capture"]["loss_domain"] = "app"
        with self.assertRaises(Exception):
            helpers.adapter().validate(document)


if __name__ == "__main__":
    unittest.main()
