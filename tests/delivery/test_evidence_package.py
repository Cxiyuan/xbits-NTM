from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.delivery.errors import EvidenceValidationError
from xbits_ntm.delivery.evidence import (
    build_manifest,
    load_and_validate_manifest,
    sha256_file,
    validate_manifest,
    write_manifest,
)


class EvidencePackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="xbits-delivery-evidence-")
        self.root = Path(self.temporary.name)
        (self.root / "retry" / "spool").mkdir(parents=True)
        (self.root / "failures" / "00000000-0000-4000-8000-000000000001").mkdir(parents=True)
        self.log_path = self.root / "retry" / "spool" / "delivery.log"
        self.log_path.write_text(
            '{"event_id":"00000000-0000-4000-8000-000000000001","op":"failure","seq":2}\n'
            '{"event_id":"00000000-0000-4000-8000-000000000001","op":"ack","seq":3}\n',
            encoding="utf-8",
        )
        self.failure_path = (
            self.root
            / "failures"
            / "00000000-0000-4000-8000-000000000001"
            / "attempt-0001.json"
        )
        self.failure_path.write_text(
            json.dumps({"attempt": 1, "error_code": "E_SINK_UNAVAILABLE"}, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (self.root / "evidence.json").write_text("{}\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_manifest_proves_scenario_paths_and_bytes_are_packaged(self) -> None:
        manifest = write_manifest(self.root)
        entries = {entry["path"]: entry for entry in manifest["files"]}
        self.assertIn("retry/spool/delivery.log", entries)
        self.assertIn("failures/00000000-0000-4000-8000-000000000001/attempt-0001.json", entries)
        self.assertEqual(self.log_path.stat().st_size, entries["retry/spool/delivery.log"]["bytes"])
        self.assertEqual(sha256_file(self.log_path), entries["retry/spool/delivery.log"]["sha256"])
        self.assertEqual(3, load_and_validate_manifest(self.root)["files"].__len__())

    def test_tampered_bytes_are_rejected(self) -> None:
        manifest = build_manifest(self.root)
        self.log_path.write_text('{"op":"tampered"}\n', encoding="utf-8")
        with self.assertRaisesRegex(EvidenceValidationError, "sha256 mismatch|byte count mismatch"):
            validate_manifest(self.root, manifest)

    def test_missing_failure_attempt_is_rejected(self) -> None:
        self.failure_path.unlink()
        manifest = build_manifest(self.root)
        with self.assertRaisesRegex(EvidenceValidationError, "failure attempts are missing"):
            validate_manifest(self.root, manifest)

    def test_missing_retry_log_is_rejected(self) -> None:
        self.log_path.unlink()
        manifest = build_manifest(self.root)
        with self.assertRaisesRegex(EvidenceValidationError, "required scenario files"):
            validate_manifest(self.root, manifest)
