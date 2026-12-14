from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.delivery.errors import ReceiptValidationError, SinkRejected
from xbits_ntm.delivery.model import canonical_json_bytes, validate_event
from xbits_ntm.delivery.receipt import make_receipt
from xbits_ntm.delivery.spool import FileSpool, replay_delivery_log
from .support import AdvancingClock, ContractFixture, init_provenance, make_event


class SpoolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        init_provenance(cls.contract.provenance)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="xbits-delivery-spool-")
        self.clock = AdvancingClock()
        self.spool = FileSpool(Path(self.temporary.name), clock=self.clock)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_enqueue_duplicate_and_conflict(self) -> None:
        event = make_event()
        validated = validate_event(event)
        first = self.spool.put(validated)
        self.assertEqual("accepted", first.status)
        self.assertEqual(canonical_json_bytes(event), first.entry.path.read_bytes())
        second = self.spool.put(validated)
        self.assertEqual("duplicate", second.status)
        self.assertEqual(1, len(self.spool.pending()))
        changed = make_event(event_id=event["event_id"], confidence="B")
        with self.assertRaisesRegex(SinkRejected, "E_SINK_REJECTED"):
            self.spool.put(validate_event(changed))
        self.assertEqual(canonical_json_bytes(event), first.entry.path.read_bytes())

    def test_receipt_removes_event_from_pending_but_keeps_payload(self) -> None:
        event = make_event()
        entry = self.spool.put(validate_event(event)).entry
        receipt = make_receipt(
            event_id=event["event_id"],
            sink="file-spool",
            accepted_at=self.clock.now_utc(),
            status="accepted",
            retry_count=0,
            content_sha256=entry.content_sha256,
        )
        self.spool.save_receipt(receipt)
        self.assertEqual((), self.spool.pending())
        self.assertEqual(receipt, self.spool.receipt(event["event_id"]))
        self.assertTrue(entry.path.is_file())
        self.assertEqual(canonical_json_bytes(event), entry.path.read_bytes())

    def test_receipt_digest_mismatch_is_rejected(self) -> None:
        event = make_event()
        entry = self.spool.put(validate_event(event)).entry
        receipt = make_receipt(
            event_id=event["event_id"],
            sink="file-spool",
            accepted_at=self.clock.now_utc(),
            status="accepted",
            retry_count=0,
            content_sha256="a" * 64,
        )
        self.assertNotEqual(entry.content_sha256, receipt["content_sha256"])
        with self.assertRaisesRegex(ReceiptValidationError, "content_sha256"):
            self.spool.save_receipt(receipt)

    def test_failure_evidence_and_replayable_journal(self) -> None:
        event = make_event()
        entry = self.spool.put(validate_event(event)).entry
        path = self.spool.record_failure(
            event["event_id"],
            1,
            "E_SINK_UNAVAILABLE",
            "sink down",
            recorded_at=self.clock.now_utc(),
        )
        record = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual("E_SINK_UNAVAILABLE", record["error_code"])
        self.assertEqual(entry.content_sha256, record["content_sha256"])
        journal = self.spool.replay_log()
        self.assertEqual(("enqueue", "failure"), tuple(item["op"] for item in journal))
        self.assertEqual(tuple(range(1, len(journal) + 1)), tuple(item["seq"] for item in journal))
        self.assertEqual(journal, replay_delivery_log(self.spool.log_path))
