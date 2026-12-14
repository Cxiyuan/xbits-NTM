from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.zeek import helpers
from xbits_ntm.zeek.capture_loss import (
    KernelLossObservation,
    evaluate_capture_loss,
    evaluate_flow_loss,
)
from xbits_ntm.zeek.reader import read_zeek_log_set


class CaptureLossTests(unittest.TestCase):
    def _log_set(self, root: Path, **kwargs):
        helpers.build_full_log_set(root, **kwargs)
        return read_zeek_log_set(root, required_paths=("conn", "capture_loss"), instance_id="zeek-1")

    def _capture_log_set(self, root: Path, rows):
        helpers.build_full_log_set(root, write_capture_loss=False)
        helpers.write_zeek_log(
            root,
            "capture_loss.log",
            "capture_loss",
            ("ts", "peer", "gaps", "acks", "percent_lost"),
            ("time", "string", "count", "count", "double"),
            rows,
        )
        return read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")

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
            self.assertEqual(observation.reconcile_basis, "rowwise")
            self.assertEqual(observation.reconciliation_state, "verified")
            self.assertAlmostEqual(observation.aggregate_loss_pct, 0.5)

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
            self.assertNotIn("R_DERIVED_UNAVAILABLE", observation.health_reason_codes)
            self.assertEqual(observation.reconciliation_state, "mismatch")
            self.assertEqual(observation.reconcile_basis, "rowwise")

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

    def test_app_zero_with_kernel_unknown_is_not_none(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(
                self._capture_log_set(
                    Path(temporary),
                    [("1797206401.000000", "zeek", 0, 1000, 0.0)],
                )
            )
            self.assertEqual(observation.observed_state, "complete")
            self.assertEqual(observation.loss_domain, "unknown")
            self.assertTrue(observation.app_observed)
            self.assertFalse(observation.kernel_observed)
            self.assertTrue(observation.app_zero_proven)
            self.assertFalse(observation.kernel_zero_proven)
            self.assertEqual(observation.app_loss_pct, 0.0)
            self.assertIsNone(observation.kernel_loss_pct)
            self.assertTrue(observation.loss_reconciled)

    def test_app_and_kernel_observed_zero_is_none(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(
                self._capture_log_set(
                    Path(temporary),
                    [("1797206401.000000", "zeek", 0, 1000, 0.0)],
                ),
                kernel=KernelLossObservation(
                    observed=True,
                    loss_pct=0.0,
                    denominator={"kind": "interface_rx", "value": 1000},
                ),
            )
            self.assertEqual(observation.observed_state, "complete")
            self.assertEqual(observation.loss_domain, "none")
            self.assertTrue(observation.app_zero_proven)
            self.assertTrue(observation.kernel_observed)
            self.assertTrue(observation.kernel_zero_proven)
            self.assertEqual(observation.kernel_authority, "kernel")

    def test_multi_peer_interval_reconciliation_cannot_be_hidden_by_final_row(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(
                self._capture_log_set(
                    Path(temporary),
                    [
                        ("1797206401.000000", "peer-a", 1, 1000, 0.01),
                        ("1797206402.000000", "peer-b", 999, 1000, 50.0),
                    ],
                ),
                window_reported_loss_pct=50.0,
            )
            self.assertAlmostEqual(observation.aggregate_loss_pct, 50.0)
            self.assertFalse(observation.loss_reconciled)
            self.assertEqual(observation.reconciliation_state, "mismatch")
            self.assertEqual(observation.reconcile_basis, "weighted")
            self.assertEqual(len(observation.reconciliation), 2)
            self.assertTrue(all(bucket.status == "mismatch" for bucket in observation.reconciliation))

    def test_multi_peer_interval_rowwise_reconciliation_emits_aggregate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(
                self._capture_log_set(
                    Path(temporary),
                    [
                        ("1797206401.000000", "peer-a", 1, 1000, 0.1),
                        ("1797206402.000000", "peer-b", 999, 1000, 99.9),
                    ],
                )
            )
            self.assertTrue(observation.loss_reconciled)
            self.assertEqual(observation.reconciliation_state, "verified")
            self.assertEqual(observation.reconcile_basis, "rowwise")
            self.assertAlmostEqual(observation.aggregate_loss_pct, 50.0)
            self.assertTrue(all(bucket.status == "verified" for bucket in observation.reconciliation))

    def test_unverifiable_bucket_when_peer_or_interval_key_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            observation = evaluate_capture_loss(
                self._capture_log_set(
                    Path(temporary),
                    [("-", "peer-a", 1, 1000, 0.1)],
                )
            )
            self.assertFalse(observation.loss_reconciled)
            self.assertEqual(observation.reconciliation_state, "unverifiable")
            self.assertEqual(observation.reconciliation[0].status, "unverifiable")
            self.assertIn("M_CAPTURE_PARTIAL", observation.reason_codes)

    def test_partial_reason_is_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.build_full_log_set(root, write_capture_loss=False)
            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "peer", "gaps", "acks", "percent_lost"),
                ("time", "string", "count", "count", "double"),
                [("1797206401.000000", "zeek", 5, 1000, 0.2)],
                close=False,
            )
            observation = evaluate_capture_loss(
                read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")
            )
            self.assertEqual(observation.reason_codes.count("M_CAPTURE_PARTIAL"), 1)

    def test_tcp_zero_gap_does_not_claim_none_without_kernel_observation(self) -> None:
        observation = evaluate_flow_loss("tcp", gaps=0, acks=10)
        self.assertEqual(observation.observed_state, "complete")
        self.assertEqual(observation.loss_domain, "unknown")
        self.assertEqual(observation.app_loss_pct, 0.0)
        self.assertIsNone(observation.kernel_loss_pct)


if __name__ == "__main__":
    unittest.main()
