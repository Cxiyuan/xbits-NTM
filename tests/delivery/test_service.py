from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from xbits_ntm.delivery.errors import LocalStorageUnavailable, SinkRejected, SinkUnavailable
from xbits_ntm.delivery.model import canonical_json_bytes, validate_event
from xbits_ntm.delivery.receipt import receipt_is_semantic_pass, validate_receipt
from xbits_ntm.delivery.service import DeliveryService, RetryPolicy
from xbits_ntm.delivery.sink import FileSpoolSink, MockSink
from xbits_ntm.delivery.spool import FileSpool
from .support import AdvancingClock, ContractFixture, init_provenance, make_event


class DeliveryServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        init_provenance(cls.contract.provenance)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="xbits-delivery-service-")
        self.root = Path(self.temporary.name)
        self.clock = AdvancingClock()
        self.spool = FileSpool(self.root / "spool", clock=self.clock)
        self.sink = MockSink(clock=self.clock)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_publish_accepts_and_never_mutates_event(self) -> None:
        event = make_event()
        before = canonical_json_bytes(event)
        service = DeliveryService(self.spool, self.sink, clock=self.clock)
        receipt = service.publish(event)
        validate_receipt(receipt, schema=self.contract.bundle.schemas["module_objects"])
        self.assertEqual("accepted", receipt["status"])
        self.assertEqual(0, receipt["retry_count"])
        self.assertEqual(before, canonical_json_bytes(event))
        entry = self.spool.get(event["event_id"])
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(before, entry.payload)
        self.assertEqual(receipt, self.spool.receipt(event["event_id"]))
        self.assertEqual((), self.spool.pending())
        self.assertFalse(receipt_is_semantic_pass(receipt))

    def test_retry_after_sink_unavailable_keeps_receipt_count(self) -> None:
        event = make_event()
        attempts: dict[str, int] = {}

        def hook(event_id: str, payload: bytes, attempt: int) -> None:
            attempts[event_id] = attempt
            if attempt == 1:
                raise SinkUnavailable("temporary outage")

        sink = MockSink(clock=self.clock, failure_hook=hook)
        service = DeliveryService(
            self.spool,
            sink,
            clock=self.clock,
            policy=RetryPolicy(max_attempts=2, base_delay_seconds=0.5),
        )
        receipt = service.publish(event)
        self.assertEqual("accepted", receipt["status"])
        self.assertEqual(1, receipt["retry_count"])
        self.assertEqual(2, attempts[event["event_id"]])
        self.assertEqual(1, service.metrics.retry_attempts)
        self.assertEqual([0.5], self.clock.sleeps)
        failure_files = list((self.spool.failures_dir / event["event_id"]).glob("*.json"))
        self.assertEqual(1, len(failure_files))

    def test_failure_isolation_keeps_other_events_deliverable(self) -> None:
        first = make_event()
        second = make_event()

        def hook(event_id: str, payload: bytes, attempt: int) -> None:
            if event_id == first["event_id"]:
                raise SinkUnavailable("first event always fails")

        sink = MockSink(clock=self.clock, failure_hook=hook)
        service = DeliveryService(self.spool, sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with self.assertRaises(SinkUnavailable):
            service.publish(first)
        service.publish(second)
        self.assertEqual({first["event_id"]}, {entry.event_id for entry in self.spool.pending()})
        batch = service.retry_pending(policy=RetryPolicy(max_attempts=1))
        self.assertEqual((), batch.receipts)
        self.assertEqual(first["event_id"], batch.failures[0]["event_id"])
        self.assertEqual("E_SINK_UNAVAILABLE", batch.failures[0]["error_code"])
        self.assertEqual({first["event_id"]}, {entry.event_id for entry in self.spool.pending()})

    def test_at_least_once_duplicate_after_lost_ack(self) -> None:
        event = make_event()
        validated = validate_event(event)
        entry = self.spool.put(validated).entry
        self.sink.send(entry.event_id, entry.payload, entry.content_sha256)
        self.assertIsNone(self.spool.receipt(entry.event_id))
        service = DeliveryService(self.spool, self.sink, clock=self.clock)
        batch = service.retry_pending()
        self.assertEqual(1, len(batch.receipts))
        receipt = batch.receipts[0]
        self.assertEqual("duplicate", receipt["status"])
        self.assertEqual(1, self.sink.accepted_count)
        self.assertEqual(1, self.sink.duplicate_count)
        self.assertEqual(entry.content_sha256, receipt["content_sha256"])
        self.assertEqual(receipt, self.spool.receipt(entry.event_id))

    def test_event_id_conflict_does_not_overwrite_spool(self) -> None:
        event = make_event()
        service = DeliveryService(self.spool, self.sink, clock=self.clock)
        service.publish(event)
        original = canonical_json_bytes(event)
        changed = make_event(event_id=event["event_id"], confidence="B")
        with self.assertRaisesRegex(SinkRejected, "E_SINK_REJECTED"):
            service.publish(changed)
        entry = self.spool.get(event["event_id"])
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(original, entry.payload)
        receipt = self.spool.receipt(event["event_id"])
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual("accepted", receipt["status"])
        self.assertEqual("A", json.loads(entry.payload)["finding"]["confidence"])
        failures = list((self.spool.failures_dir / event["event_id"]).glob("*.json"))
        self.assertTrue(failures)
        self.assertEqual(1, service.metrics.rejected)

    def test_silent_sink_drop_is_recorded_and_pending(self) -> None:
        event = make_event()
        sink = MockSink(clock=self.clock, drop_attempts=(1,))
        service = DeliveryService(self.spool, sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with self.assertRaises(SinkUnavailable):
            service.publish(event)
        self.assertEqual({event["event_id"]}, {entry.event_id for entry in self.spool.pending()})
        failure_files = list((self.spool.failures_dir / event["event_id"]).glob("*.json"))
        self.assertEqual(1, len(failure_files))
        self.assertIn("silent drop", failure_files[0].read_text(encoding="utf-8"))

    def test_publish_sink_unavailable_recomputes_pending_from_spool(self) -> None:
        event = make_event()
        sink = MockSink(clock=self.clock, drop_attempts=(1,))
        service = DeliveryService(self.spool, sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with self.assertRaises(SinkUnavailable):
            service.publish(event)
        self.assertEqual(1, service.metrics.pending)
        self.assertEqual({event["event_id"]}, {entry.event_id for entry in self.spool.pending()})

    def test_retry_count_is_cumulative_across_batches(self) -> None:
        event = make_event()

        def hook(event_id: str, payload: bytes, attempt: int) -> None:
            if attempt <= 2:
                raise SinkUnavailable("sink remains unavailable")

        sink = MockSink(clock=self.clock, failure_hook=hook)
        service = DeliveryService(self.spool, sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with self.assertRaises(SinkUnavailable):
            service.publish(event)
        self.assertEqual(1, self.spool.failure_count(event["event_id"]))

        first_retry = service.retry_pending(policy=RetryPolicy(max_attempts=1))
        self.assertEqual((), first_retry.receipts)
        self.assertEqual(1, len(first_retry.failures))
        self.assertEqual(2, self.spool.failure_count(event["event_id"]))
        self.assertEqual(1, service.metrics.pending)

        second_retry = service.retry_pending(policy=RetryPolicy(max_attempts=1))
        self.assertEqual(1, len(second_retry.receipts))
        receipt = second_retry.receipts[0]
        self.assertEqual("accepted", receipt["status"])
        self.assertEqual(2, receipt["retry_count"])
        self.assertEqual(0, service.metrics.pending)
        delivered = [record for record in service.replay_log() if record["op"] == "delivered"]
        self.assertEqual(2, delivered[-1]["retry_count"])
        self.assertEqual(1, delivered[-1]["attempt"])

    def test_receipt_storage_oserror_is_not_sink_unavailability(self) -> None:
        event = make_event()
        service = DeliveryService(self.spool, self.sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with mock.patch.object(self.spool, "save_receipt_only", side_effect=OSError("disk full")):
            with self.assertRaises(LocalStorageUnavailable) as raised:
                service.publish(event)
        self.assertEqual("E_LOCAL_STORAGE_UNAVAILABLE", raised.exception.code)
        self.assertEqual(1, service.metrics.storage_failures)
        self.assertEqual(0, service.metrics.sink_unavailable)
        self.assertEqual(0, service.metrics.accepted)
        self.assertIsNone(self.spool.receipt(event["event_id"]))
        self.assertEqual(1, service.metrics.pending)
        self.assertEqual(1, self.sink.accepted_count)

    def test_journal_storage_oserror_keeps_accepted_receipt(self) -> None:
        event = make_event()
        service = DeliveryService(self.spool, self.sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        original_journal = self.spool.journal
        calls = {"count": 0}

        def fail_after_enqueue(record: dict) -> None:
            calls["count"] += 1
            if calls["count"] > 1:
                raise OSError("journal fsync failed")
            original_journal(record)

        with mock.patch.object(self.spool, "journal", side_effect=fail_after_enqueue):
            with self.assertRaises(LocalStorageUnavailable) as raised:
                service.publish(event)
        self.assertEqual("E_LOCAL_STORAGE_UNAVAILABLE", raised.exception.code)
        self.assertEqual(1, service.metrics.storage_failures)
        self.assertEqual(0, service.metrics.sink_unavailable)
        receipt = self.spool.receipt(event["event_id"])
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertEqual("accepted", receipt["status"])
        self.assertNotEqual("duplicate", receipt["status"])

    def test_sink_network_oserror_remains_sink_unavailability(self) -> None:
        event = make_event()

        def hook(event_id: str, payload: bytes, attempt: int) -> None:
            raise OSError("network socket reset")

        sink = MockSink(clock=self.clock, failure_hook=hook)
        service = DeliveryService(self.spool, sink, clock=self.clock, policy=RetryPolicy(max_attempts=1))
        with self.assertRaises(SinkUnavailable):
            service.publish(event)
        self.assertEqual(1, service.metrics.sink_unavailable)
        self.assertEqual(0, service.metrics.storage_failures)
        self.assertEqual(1, service.metrics.pending)

    def test_republish_acked_event_returns_duplicate_without_new_sink_call(self) -> None:
        event = make_event()
        service = DeliveryService(self.spool, self.sink, clock=self.clock)
        service.publish(event)
        attempts = self.sink.attempts[event["event_id"]]
        duplicate = service.publish(event)
        self.assertEqual("duplicate", duplicate["status"])
        self.assertEqual(attempts, self.sink.attempts[event["event_id"]])
        self.assertEqual(1, service.metrics.duplicates)

    def test_file_spool_sink_end_to_end_and_replay_log(self) -> None:
        event = make_event()
        file_sink = FileSpoolSink(self.root / "sink", clock=self.clock)
        service = DeliveryService(self.spool, file_sink, clock=self.clock)
        receipt = service.publish(event)
        self.assertEqual("accepted", receipt["status"])
        self.assertEqual(canonical_json_bytes(event), file_sink.read_object(event["event_id"]))
        journal = service.replay_log()
        self.assertEqual(("enqueue", "ack", "delivered"), tuple(item["op"] for item in journal))
        self.assertEqual(receipt, self.spool.receipt(event["event_id"]))
        self.assertEqual((), self.spool.pending())
