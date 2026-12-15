from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.reader import read_exporter
from .support import fixture_lines, fixture_payloads


class ReaderTests(unittest.TestCase):
    def test_golden_file_reads_every_valid_record(self) -> None:
        result = read_exporter(Path(__file__).with_name("fixtures") / "exporter-basic.jsonl")
        self.assertEqual(2, len(result.records))
        self.assertEqual(0, len(result.failures))
        self.assertEqual(2, result.line_count)
        self.assertGreater(result.bytes_read, 0)
        self.assertEqual("1", result.records[0].local_flow_id)
        self.assertEqual("2", result.records[1].local_flow_id)
        self.assertEqual("client_to_server", result.records[0].direction)
        self.assertEqual("client_to_server", result.records[1].direction)

    def test_bad_lines_are_retained_as_failure_rows(self) -> None:
        lines = fixture_lines()
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-reader-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            path.write_text("\n".join([lines[0], '{"flow_id":', "", lines[1]]) + "\n", encoding="utf-8")
            result = read_exporter(path)
        self.assertEqual(2, len(result.records))
        self.assertEqual(2, len(result.failures))
        self.assertEqual((2, 3), tuple(failure.line_number for failure in result.failures))
        self.assertEqual({"E_RAW_DECODE"}, {failure.error_code for failure in result.failures})
        self.assertTrue(all(failure.byte_offset >= 0 for failure in result.failures))
        self.assertEqual(4, result.line_count)

    def test_strict_mode_stops_on_first_bad_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-reader-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            path.write_text('{"flow_id":\n', encoding="utf-8")
            with self.assertRaisesRegex(NdpiAdapterError, "E_RAW_DECODE"):
                read_exporter(path, strict=True)

    def test_declared_raw_hash_mismatch_is_a_failure(self) -> None:
        payload = fixture_payloads()[0]
        payload["raw_sha256"] = "6" * 64
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-reader-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
            result = read_exporter(path)
        self.assertEqual(0, len(result.records))
        self.assertEqual(1, len(result.failures))
        self.assertIn("declared raw_sha256", result.failures[0].message)

    def test_file_digest_covers_all_input_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-reader-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            content = fixture_lines()[0] + "\n"
            path.write_text(content, encoding="utf-8")
            result = read_exporter(path)
        self.assertEqual(hashlib.sha256(content.encode("utf-8")).hexdigest(), result.file_sha256)
