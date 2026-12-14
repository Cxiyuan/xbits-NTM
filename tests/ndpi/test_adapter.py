from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.ndpi.adapter import NdpiAdapter, NdpiAdapterConfig
from xbits_ntm.ndpi.liveness import LivenessState
from xbits_ntm.ndpi.mapping import emits_alert
from .support import ContractFixture, NDPI_FIXTURES, fixture_lines


class AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def config(self, *, enabled: bool = True, liveness_checker=None) -> NdpiAdapterConfig:
        return NdpiAdapterConfig(
            run_marker="offline-m1-20261214",
            cid_seed=4919,
            binding=self.contract.binding,
            enabled=enabled,
            liveness_checker=liveness_checker,
        )

    def test_process_file_emits_only_non_alerting_flow_classifications(self) -> None:
        adapter = NdpiAdapter(self.config())
        run = adapter.process_file(NDPI_FIXTURES / "exporter-basic.jsonl")
        self.assertEqual(2, len(run.outputs))
        self.assertEqual(0, len(run.failures))
        for output in run.outputs:
            self.assertIsNotNone(output.event)
            self.assertIsNotNone(output.fact_draft)
            assert output.event is not None
            self.assertEqual("flow_classification", output.event["event_kind"])
            self.assertFalse(emits_alert(output.event))
            self.contract.event_validator.validate(output.event)
            self.contract.contract_validator.validate_event(output.event)

    def test_one_bad_line_does_not_drop_good_records(self) -> None:
        lines = fixture_lines()
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-adapter-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            path.write_text("\n".join([lines[0], '{"broken":', lines[1]]) + "\n", encoding="utf-8")
            run = NdpiAdapter(self.config()).process_file(path)
        self.assertEqual(2, len(run.outputs))
        self.assertEqual(1, len(run.failures))
        self.assertEqual(2, run.failures[0].line_number)

    def test_disabled_mode_emits_no_fabricated_classification(self) -> None:
        run = NdpiAdapter(self.config(enabled=False)).process_file(NDPI_FIXTURES / "exporter-basic.jsonl")
        self.assertEqual(2, len(run.outputs))
        for output in run.outputs:
            self.assertIsNone(output.event)
            self.assertIsNone(output.fact_draft)

    def test_process_file_handles_icmp_type_and_code(self) -> None:
        run = NdpiAdapter(self.config()).process_file(NDPI_FIXTURES / "exporter-icmp.jsonl")
        self.assertEqual(2, len(run.outputs))
        self.assertEqual(0, len(run.failures))
        cids = []
        for output in run.outputs:
            assert output.event is not None
            self.contract.event_validator.validate(output.event)
            self.contract.contract_validator.validate_event(output.event)
            cids.append(output.event["correlation"]["community_id"])
        self.assertEqual(cids[0], cids[1])
        self.assertEqual("1:cdQHCCoocaxfo6RTRWimoSOAAFw=", cids[0])

    def test_liveness_is_separate_from_classification(self) -> None:
        adapter = NdpiAdapter(self.config())
        result = adapter.liveness(lambda: True, checked_at="2026-12-14T00:00:00.000000Z")
        self.assertEqual(LivenessState.RUNNING, result.state)
        self.assertEqual((), result.classification_events)

    def test_health_state_comes_from_liveness_probe(self) -> None:
        running = NdpiAdapter(self.config(liveness_checker=lambda: True)).process_file(
            NDPI_FIXTURES / "exporter-basic.jsonl"
        )
        self.assertEqual({"RUNNING"}, {output.event["health"]["engine_state"] for output in running.outputs})

        unavailable = NdpiAdapter(self.config(liveness_checker=lambda: False)).process_file(
            NDPI_FIXTURES / "exporter-basic.jsonl"
        )
        self.assertEqual({"UNAVAILABLE"}, {output.event["health"]["engine_state"] for output in unavailable.outputs})

        def boom() -> bool:
            raise RuntimeError("probe exploded")

        failed = NdpiAdapter(self.config(liveness_checker=boom)).process_file(
            NDPI_FIXTURES / "exporter-basic.jsonl"
        )
        self.assertEqual({"UNAVAILABLE"}, {output.event["health"]["engine_state"] for output in failed.outputs})

    def test_one_mapping_failure_does_not_abort_the_batch(self) -> None:
        good = fixture_lines()[0]
        icmp_payload = json.loads((NDPI_FIXTURES / "exporter-icmp.jsonl").read_text(encoding="utf-8").splitlines()[0])
        del icmp_payload["tuple"]["icmp_type"]
        del icmp_payload["tuple"]["icmp_code"]
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-mapping-") as temporary:
            path = Path(temporary) / "exporter.jsonl"
            path.write_text(
                "\n".join([good, json.dumps(icmp_payload, separators=(",", ":"))]) + "\n",
                encoding="utf-8",
            )
            run = NdpiAdapter(self.config(liveness_checker=lambda: True)).process_file(path)
        self.assertEqual(1, len(run.outputs))
        self.assertEqual(1, len(run.failures))
        failure = run.failures[0]
        self.assertEqual("mapping", failure.stage)
        self.assertEqual("E_CID_UNRESOLVED", failure.error_code)
        self.assertIn("ICMP type", failure.message)
