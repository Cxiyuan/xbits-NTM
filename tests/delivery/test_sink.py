from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xbits_ntm.delivery.errors import SinkRejected, SinkUnavailable
from xbits_ntm.delivery.model import canonical_json_bytes, sha256_bytes
from xbits_ntm.delivery.sink import FailureInjectingSink, FileSpoolSink, MockSink
from .support import AdvancingClock, ContractFixture, init_provenance, make_event


class SinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        init_provenance(cls.contract.provenance)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def test_mock_sink_accept_duplicate_and_conflict(self) -> None:
        event = make_event()
        payload = canonical_json_bytes(event)
        digest = sha256_bytes(payload)
        clock = AdvancingClock()
        sink = MockSink(clock=clock)
        first = sink.send(event["event_id"], payload, digest)
        self.assertEqual("accepted", first.status)
        second = sink.send(event["event_id"], payload, digest)
        self.assertEqual("duplicate", second.status)
        with self.assertRaisesRegex(SinkRejected, "E_SINK_REJECTED"):
            sink.send(event["event_id"], payload + b" ", sha256_bytes(payload + b" "))
        self.assertEqual((1, 1, 1), (sink.accepted_count, sink.duplicate_count, sink.rejected_count))

    def test_mock_sink_drop_and_failure_hook(self) -> None:
        payload = b"{}"
        digest = sha256_bytes(payload)
        dropped = MockSink(drop_attempts=(1,))
        self.assertIsNone(dropped.send("00000000-0000-4000-8000-000000000001", payload, digest))

        def hook(event_id: str, offered: bytes, attempt: int):
            raise SinkUnavailable("injected outage")

        failing = MockSink(failure_hook=hook)
        with self.assertRaisesRegex(SinkUnavailable, "E_SINK_UNAVAILABLE"):
            failing.send("00000000-0000-4000-8000-000000000001", payload, digest)

    def test_file_spool_sink_persists_before_ack(self) -> None:
        event = make_event()
        payload = canonical_json_bytes(event)
        digest = sha256_bytes(payload)
        with tempfile.TemporaryDirectory(prefix="xbits-delivery-sink-") as temporary:
            sink = FileSpoolSink(Path(temporary), clock=AdvancingClock())
            first = sink.send(event["event_id"], payload, digest)
            self.assertEqual("accepted", first.status)
            self.assertEqual(payload, sink.read_object(event["event_id"]))
            second = sink.send(event["event_id"], payload, digest)
            self.assertEqual("duplicate", second.status)
            self.assertEqual((1, 1), (sink.accepted_count, sink.duplicate_count))
            log_lines = (Path(temporary) / "sink.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(2, len(log_lines))

    def test_failure_injecting_sink_delegates_after_hook(self) -> None:
        payload = b"{}"
        digest = sha256_bytes(payload)
        delegate = MockSink()

        def hook(event_id: str, offered: bytes, attempt: int) -> None:
            if attempt == 1:
                raise SinkUnavailable("first attempt fails")

        sink = FailureInjectingSink(delegate, hook)
        with self.assertRaises(SinkUnavailable):
            sink.send("00000000-0000-4000-8000-000000000001", payload, digest)
        ack = sink.send("00000000-0000-4000-8000-000000000001", payload, digest)
        self.assertEqual("accepted", ack.status)
