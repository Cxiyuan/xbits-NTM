from __future__ import annotations

import copy
import hashlib
import json
import unittest

from xbits_ntm.ndpi.community_id import compute_community_id
from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.liveness import LivenessState, probe_liveness
from xbits_ntm.ndpi.mapping import build_event, build_fact_draft, emits_alert
from xbits_ntm.ndpi.model import ExporterRecord
from xbits_ntm.ndpi.u8 import build_u8_pair, compare_u8_conclusions
from .support import ContractFixture, fixture_lines, fixture_payloads


def make_record(index: int = 0, payload: dict | None = None) -> ExporterRecord:
    raw_payload = copy.deepcopy(fixture_payloads()[index] if payload is None else payload)
    line = fixture_lines()[index] if payload is None else json.dumps(raw_payload, separators=(",", ":"))
    return ExporterRecord.from_mapping(
        raw_payload,
        source_path="tests/ndpi/fixtures/exporter-basic.jsonl",
        record_line=index + 1,
        byte_offset=0,
        raw_sha256=hashlib.sha256(line.encode("utf-8")).hexdigest(),
    )


TRUE_FINDING = {
    "rule_id": "rule-1",
    "sid": 2000001,
    "rev": 1,
    "conclusion": "TRUE",
    "reason_code": None,
    "missing_fields": [],
    "confidence": "A",
    "granularity": "flow",
    "track": "flow",
    "granule_id": None,
    "suppressed_by": None,
}


class MappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def test_event_is_schema_and_cross_field_valid(self) -> None:
        record = make_record()
        event = build_event(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        self.contract.event_validator.validate(event)
        self.contract.contract_validator.validate_event(event)
        self.assertEqual("flow_classification", event["event_kind"])
        self.assertEqual("ndpi_adapter", event["correlation"]["community_id_source"])
        self.assertEqual("NOT_APPLICABLE", event["finding"]["conclusion"])
        self.assertEqual("R_OUT_OF_SCOPE", event["finding"]["reason_code"])
        self.assertIsNone(event["evidence_ref"])
        self.assertFalse(emits_alert(event))
        expected_cid = compute_community_id(
            src_ip=record.tuple.src_ip,
            src_port=record.tuple.src_port,
            dst_ip=record.tuple.dst_ip,
            dst_port=record.tuple.dst_port,
            protocol=record.tuple.protocol,
            direction=record.direction,
            seed=4919,
        )
        self.assertEqual(expected_cid, event["correlation"]["community_id"])
        self.assertEqual(expected_cid, event["evidence_key"]["community_id"])
        self.assertEqual(4919, event["correlation"]["seed"])

    def test_fact_draft_validates_against_module_objects(self) -> None:
        record = make_record()
        draft = build_fact_draft(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        self.contract.module_validator.validate(draft)
        self.assertEqual("flow_classification", draft["event_kind"])
        self.assertNotIn("finding", draft)

    def test_no_tls_fingerprint_or_san_authority_is_claimed(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        self.assertFalse([name for name in event["fields"] if name.startswith("tls.")])
        self.assertIn("ndpi.proto_app", event["fields"])
        self.assertIn("risk.cert_expired", event["fields"])

    def test_ndpi_true_finding_is_rejected_by_frozen_schema(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        event["finding"] = copy.deepcopy(TRUE_FINDING)
        errors = list(self.contract.event_validator.iter_errors(event))
        self.assertTrue(errors)
        with self.assertRaises(NdpiAdapterError):
            from xbits_ntm.ndpi.mapping import validate_non_alerting

            validate_non_alerting(event)

    def test_signature_hit_cannot_be_produced_by_ndpi(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        event["event_kind"] = "signature_hit"
        event["finding"] = copy.deepcopy(TRUE_FINDING)
        errors = list(self.contract.event_validator.iter_errors(event))
        self.assertTrue(errors)

    def test_tls_san_field_from_ndpi_is_rejected(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        event["fields"]["tls.san.dns"] = {
            "value": "example.test",
            "state": "present",
            "source": "ndpi",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        with self.assertRaises(Exception) as caught:
            self.contract.contract_validator.validate_event(event)
        self.assertIn("CI-FIELD-001", str(caught.exception))

    def test_manifest_seed_mismatch_is_rejected(self) -> None:
        payload = fixture_payloads()[0]
        payload["cid_seed"] = 7
        record = make_record(payload=payload)
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            build_event(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)

    def test_unknown_direction_is_not_forced_into_l1(self) -> None:
        payload = fixture_payloads()[0]
        payload["direction"] = "unknown"
        record = make_record(payload=payload)
        with self.assertRaisesRegex(NdpiAdapterError, "E_CID_UNRESOLVED"):
            build_event(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)

    def test_u8_pair_has_identical_flow_identity_and_no_fabricated_off_event(self) -> None:
        record = make_record()
        pair = build_u8_pair(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        self.assertEqual("paired_input_only", pair.status)
        self.assertIsNotNone(pair.enabled_event)
        self.assertIsNone(pair.disabled_event)
        self.assertEqual("not_observed", pair.disabled_state)
        self.assertEqual(record.local_flow_id, pair.flow_identity["local_flow_id"])
        self.assertEqual(4919, pair.flow_identity["cid_seed"])

    def test_u8_comparison_allows_only_confidence_changes(self) -> None:
        comparison = compare_u8_conclusions(
            {"B1": {"conclusion": "TRUE", "confidence": "A"}, "B2": {"conclusion": "FALSE", "confidence": "A"}},
            {"B1": {"conclusion": "TRUE", "confidence": "B"}, "B2": {"conclusion": "FALSE", "confidence": "A"}},
        )
        self.assertTrue(comparison.conclusion_values_unchanged)
        self.assertEqual(("B1",), comparison.confidence_changes)
        self.assertEqual("paired_input_only", comparison.status)
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            compare_u8_conclusions(
                {"B1": {"conclusion": "TRUE", "confidence": "A"}},
                {"B1": {"conclusion": "FALSE", "confidence": "A"}},
            )

    def test_liveness_never_produces_classification_events(self) -> None:
        alive = probe_liveness(lambda: True, checked_at="2026-12-14T00:00:00.000000Z")
        dead = probe_liveness(lambda: False, checked_at="2026-12-14T00:00:00.000000Z")
        failed = probe_liveness(lambda: (_ for _ in ()).throw(RuntimeError("boom")), checked_at="2026-12-14T00:00:00.000000Z")
        self.assertEqual(LivenessState.RUNNING, alive.state)
        self.assertEqual(LivenessState.UNAVAILABLE, dead.state)
        self.assertEqual(LivenessState.UNAVAILABLE, failed.state)
        for result in (alive, dead, failed):
            self.assertEqual((), result.classification_events)
