from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.zeek import helpers
from xbits_ntm.zeek.reader import read_zeek_log, read_zeek_log_set


class ZeekReaderTests(unittest.TestCase):
    def test_reads_conn_and_counts_bad_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bad_count = ("1797206400.000000", "C2")
            bad_value = list(helpers.conn_row("C3"))
            bad_value[0] = "not-a-time"
            helpers.write_zeek_log(
                root,
                "conn.log",
                "conn",
                helpers.CONN_FIELDS,
                helpers.CONN_TYPES,
                [helpers.conn_row(), bad_count, tuple(bad_value)],
            )
            log = read_zeek_log(root / "conn.log", requested_path="conn", expected_paths=("conn",))
            self.assertTrue(log.complete)
            self.assertEqual(len(log.records), 1)
            self.assertEqual(log.records[0].get("uid"), "C1")
            self.assertEqual(log.records[0].get("id.orig_p"), 49152)
            self.assertEqual(len(log.bad_lines), 2)
            self.assertEqual(log.attempts, 3)
            self.assertEqual(log.failures, 2)
            self.assertAlmostEqual(log.failure_ratio, 2 / 3)
            self.assertEqual({item.reason for item in log.bad_lines}, {"field_count_mismatch", "invalid_value"})

    def test_missing_close_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "conn.log",
                "conn",
                helpers.CONN_FIELDS,
                helpers.CONN_TYPES,
                [helpers.conn_row()],
                close=False,
            )
            log = read_zeek_log(root / "conn.log", requested_path="conn", expected_paths=("conn",))
            self.assertFalse(log.complete)
            self.assertEqual(log.incomplete_reason, "missing_close")
            self.assertEqual(len(log.records), 1)
            health = read_zeek_log_set(
                root, required_paths=("conn",), instance_id="zeek-1"
            ).to_parse_health(
                sampled_at="2026-12-14T00:00:01.000000Z",
                sample_interval_ms=1000,
                run_marker="run-1",
                epoch=1,
            )
            self.assertEqual(health.group["observed_state"], "partial")
            self.assertIn("M_PARSE_FAILURES", health.group["reason_codes"])
            self.assertIn("R_CAPTURE_STARTED_MIDWAY", health.health_reason_codes)

    def test_set_and_empty_values(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "x509.log",
                "x509",
                ("ts", "san.dns", "san.uri", "san.email"),
                ("time", "set[string]", "set[string]", "set[string]"),
                [("1797206400.000000", "a.test,b.test", "-", "(empty)")],
            )
            log = read_zeek_log(root / "x509.log", requested_path="x509", expected_paths=("x509",))
            record = log.records[0]
            self.assertEqual(record.get("san.dns"), ["a.test", "b.test"])
            self.assertIsNone(record.get("san.uri"))
            self.assertEqual(record.get("san.email"), [])

    def test_log_path_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "conn.log",
                "ssl",
                helpers.CONN_FIELDS,
                helpers.CONN_TYPES,
                [helpers.conn_row()],
            )
            log = read_zeek_log(root / "conn.log", requested_path="conn", expected_paths=("conn",))
            self.assertFalse(log.complete)
            self.assertEqual(log.incomplete_reason, "log_path_mismatch")
            self.assertEqual(log.bad_lines[-1].reason, "log_path_mismatch")

    def test_missing_logs_are_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "conn.log",
                "conn",
                helpers.CONN_FIELDS,
                helpers.CONN_TYPES,
                [helpers.conn_row()],
            )
            log_set = read_zeek_log_set(root, required_paths=("conn", "ssl"), instance_id="zeek-1")
            self.assertEqual(log_set.missing, ("ssl",))
            health = log_set.to_parse_health(
                sampled_at="2026-12-14T00:00:01.000000Z",
                sample_interval_ms=1000,
                run_marker="run-1",
                epoch=1,
            )
            self.assertEqual(health.group["observed_state"], "unavailable")
            self.assertIn("M_PARSER_UNAVAILABLE", health.group["reason_codes"])


if __name__ == "__main__":
    unittest.main()
