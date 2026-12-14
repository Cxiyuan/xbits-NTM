from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.zeek import helpers
from xbits_ntm.zeek.capture_loss import evaluate_capture_loss, evaluate_flow_loss
from xbits_ntm.zeek.reader import read_zeek_log_set


class CaptureLossTests(unittest.TestCase):
    def _log_set(self, root: Path, **kwargs):
        helpers.build_full_log_set(root, **kwargs)
        return read_zeek_log_set(root, required_paths=("conn", "capture_loss"), instance_id="zeek-1")

    def test_app_loss_is_reconciled(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(self._log_set(Path(temporary)))
            self.assertEqual(observation.observed_state, "complete")
            self.assertEqual(observation.loss_domain, "app")
            self.assertEqual(observation.app_gaps, 5)
            self.assertEqual(observation.app_acks, 1000)
            self.assertAlmostEqual(observation.app_loss_pct, 0.5)
            self.assertEqual(observation.app_denominator, {"kind": "bidirectional_ack_sum", "value": 1000})
            self.assertIsNone(observation.kernel_loss_pct)
            self.assertIsNone(observation.kernel_denominator)
            self.assertTrue(observation.loss_reconciled)

    def test_missing_capture_loss_is_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary), write_capture_loss=False)
            observation = evaluate_capture_loss(log_set)
            self.assertEqual(observation.observed_state, "unavailable")
            self.assertEqual(observation.loss_domain, "unknown")
            self.assertIsNone(observation.app_loss_pct)
            self.assertIn("M_CAPTURE_UNAVAILABLE", observation.reason_codes)
            self.assertIn("R_ENGINE_UNAVAILABLE", observation.health_reason_codes)

    def test_zero_ack_denominator_is_not_zero_percent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.build_full_log_set(root)
            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "peer", "gaps", "acks", "percent_lost"),
                ("time", "string", "count", "count", "double"),
                [("1797206401.000000", "zeek", 3, 0, None)],
            )
            observation = evaluate_capture_loss(
                read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")
            )
            self.assertEqual(observation.observed_state, "partial")
            self.assertIsNone(observation.app_loss_pct)
            self.assertIn("M_CAPTURE_PARTIAL", observation.reason_codes)
            self.assertIn("R_UDP_NO_LOSS_OBS", observation.health_reason_codes)

    def test_reported_percent_mismatch_is_visible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.build_full_log_set(root)
            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "peer", "gaps", "acks", "percent_lost"),
                ("time", "string", "count", "count", "double"),
                [("1797206401.000000", "zeek", 5, 1000, 0.2)],
            )
            observation = evaluate_capture_loss(
                read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")
            )
            self.assertFalse(observation.loss_reconciled)
            self.assertEqual(observation.observed_state, "partial")
            self.assertIn("M_CAPTURE_PARTIAL", observation.reason_codes)
            self.assertIn("R_DERIVED_UNAVAILABLE", observation.health_reason_codes)

    def test_incomplete_capture_loss_is_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.build_full_log_set(root)
            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "peer", "gaps", "acks", "percent_lost"),
                ("time", "string", "count", "count", "double"),
                [("1797206401.000000", "zeek", 5, 1000, 0.5)],
                close=False,
            )
            observation = evaluate_capture_loss(
                read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")
            )
            self.assertEqual(observation.observed_state, "partial")
            self.assertIn("M_CAPTURE_PARTIAL", observation.reason_codes)
            self.assertIn("R_CAPTURE_STARTED_MIDWAY", observation.health_reason_codes)

    def test_udp_flow_loss_is_not_observed_as_zero(self) -> None:
        observation = evaluate_flow_loss("udp", gaps=1, acks=10)
        self.assertEqual(observation.observed_state, "partial")
        self.assertIsNone(observation.app_loss_pct)
        self.assertIsNone(observation.kernel_loss_pct)
        self.assertIn("R_UDP_NO_LOSS_OBS", observation.health_reason_codes)
        tcp = evaluate_flow_loss("tcp", gaps=1, acks=10)
        self.assertEqual(tcp.observed_state, "complete")
        self.assertAlmostEqual(tcp.app_loss_pct, 10.0)
        self.assertIsNone(tcp.kernel_loss_pct)


if __name__ == "__main__":
    unittest.main()
