from __future__ import annotations

import copy
import hashlib
import json
import re
import unittest

from xbits_ntm.ndpi.community_id import compute_community_id
from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.liveness import LivenessState, probe_liveness
from xbits_ntm.ndpi.mapping import build_event, build_fact_draft, emits_alert, validate_fact_draft, validate_non_alerting
from xbits_ntm.ndpi.model import ExporterRecord
from xbits_ntm.ndpi.u8 import build_u8_pair, compare_u8_conclusions
from .support import ContractFixture, NDPI_FIXTURES, fixture_lines, fixture_payloads


FIXTURE_ICMP = NDPI_FIXTURES / "exporter-icmp.jsonl"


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
        self.assertEqual("flow_classification", event["event_kind"])
        self.assertEqual("ndpi_adapter", event["correlation"]["community_id_source"])
        self.assertEqual("NOT_APPLICABLE", event["finding"]["conclusion"])
        self.assertEqual("R_NO_SIGNATURE", event["finding"]["reason_code"])
        self.assertEqual("unknown", event["correlation"]["cid_split"])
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

    def test_fact_draft_fields_are_registry_normalized(self) -> None:
        record = make_record()
        draft = build_fact_draft(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        self.assertNotIn("classification", draft["fields"])
        self.assertNotIn("risk_bits", draft["fields"])
        expected_keys = {"value", "state", "source", "derived", "reason_code", "loss_window_pct"}
        for name, state in draft["fields"].items():
            self.assertNotIn(name, {
                "ndpi.proto_app", "ndpi.proto_master", "ndpi.proto_app_by_port",
                "ndpi.model_version", "ndpi.risk_bitmap_version", "ndpi.risk_bits",
            })
            self.assertTrue(state.keys() == expected_keys or state.keys() == expected_keys | {"derivation_ref"})
            self.assertEqual("ndpi", state["source"])
            if state["state"] == "present":
                self.assertIsNone(state["reason_code"])
            else:
                self.assertIsNotNone(state["reason_code"])
        validate_fact_draft(draft)
        self.assertEqual(
            build_event(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)["fields"],
            draft["fields"],
        )

    def test_fact_draft_rejects_raw_field_passthrough(self) -> None:
        record = make_record()
        draft = build_fact_draft(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        draft["fields"]["classification"] = record.classification.to_mapping()
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            validate_fact_draft(draft)

    def test_fact_draft_rejects_lost_or_forbidden_field_state(self) -> None:
        draft = build_fact_draft(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        broken = copy.deepcopy(draft)
        broken["fields"]["ndpi.application"].pop("state")
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            validate_fact_draft(broken)

        forbidden = copy.deepcopy(draft)
        forbidden["fields"]["ndpi.application"] = {
            "value": None,
            "state": "not_observed",
            "source": "ndpi",
            "derived": False,
            "reason_code": "R_OUT_OF_SCOPE",
            "loss_window_pct": None,
        }
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            validate_fact_draft(forbidden)

    def test_icmp_events_share_the_v1_cid_and_keep_the_event_schema(self) -> None:
        events = []
        for index, line in enumerate((FIXTURE_ICMP.read_text(encoding="utf-8").splitlines())):
            payload = json.loads(line)
            record = ExporterRecord.from_mapping(
                payload,
                source_path=str(FIXTURE_ICMP),
                record_line=index + 1,
                byte_offset=0,
                raw_sha256=hashlib.sha256(line.encode("utf-8")).hexdigest(),
            )
            event = build_event(record, self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
            self.contract.event_validator.validate(event)
            self.assertIsNone(event["correlation"]["tuple"]["src_port"])
            self.assertIsNone(event["correlation"]["tuple"]["dst_port"])
            events.append(event)
        self.assertEqual(2, len(events))
        self.assertEqual(events[0]["correlation"]["community_id"], events[1]["correlation"]["community_id"])
        self.assertEqual("1:cdQHCCoocaxfo6RTRWimoSOAAFw=", events[0]["correlation"]["community_id"])
        self.assertRegex(events[0]["correlation"]["community_id"], r"^1:[A-Za-z0-9+/]{27}=$")

    def test_canonical_tls_fields_are_ndpi_owned_but_cert_san_authority_is_not_claimed(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        for name in ("tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns", "tls.negotiated_alpn"):
            self.assertIn(name, event["fields"])
        self.assertEqual("not_observed", event["fields"]["tls.ja3"]["state"])
        self.assertFalse([name for name in event["fields"] if name.startswith(("tls.cert.", "tls.san."))])
        self.assertIn("ndpi.application", event["fields"])
        self.assertTrue(event["fields"]["risk.tls_cert_expired"]["value"])
        for legacy in ("ndpi.proto_app", "ndpi.proto_master", "ndpi.proto_app_by_port", "ndpi.model_version"):
            self.assertNotIn(legacy, event["fields"])

    def test_ndpi_true_finding_is_rejected_by_frozen_schema(self) -> None:
        event = build_event(make_record(), self.contract.binding, run_marker="offline-m1-20261214", cid_seed=4919)
        event["finding"] = copy.deepcopy(TRUE_FINDING)
        errors = list(self.contract.event_validator.iter_errors(event))
        self.assertTrue(errors)
        with self.assertRaises(NdpiAdapterError):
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
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            validate_non_alerting(event)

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
        self.assertEqual("enabled_only_unpaired", pair.status)
        self.assertFalse(pair.pairing_established)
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
        self.assertEqual(2, comparison.compared_total)
        self.assertEqual(0, comparison.conclusion_changes)
        self.assertEqual(0, comparison.counterexamples)
        self.assertEqual(("B1",), comparison.confidence_changes)
        self.assertEqual("adapter_comparison_only", comparison.status)

    def test_u8_comparison_counts_counterexamples_in_the_denominator(self) -> None:
        comparison = compare_u8_conclusions(
            {"B1": {"conclusion": "TRUE", "confidence": "A"}},
            {"B1": {"conclusion": "FALSE", "confidence": "A"}},
        )
        self.assertFalse(comparison.conclusion_values_unchanged)
        self.assertEqual(1, comparison.compared_total)
        self.assertEqual(1, comparison.conclusion_changes)
        self.assertEqual(1, comparison.counterexamples)
        self.assertEqual(("B1",), comparison.counterexample_keys)
        self.assertEqual(
            {
                "status": "adapter_comparison_only",
                "compared_total": 1,
                "conclusion_changes": 1,
                "counterexamples": 1,
                "counterexample_keys": ["B1"],
                "conclusion_values_unchanged": False,
                "confidence_changes": [],
                "compared_keys": ["B1"],
            },
            comparison.to_mapping(),
        )

    def test_u8_comparison_rejects_different_key_sets(self) -> None:
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            compare_u8_conclusions(
                {"B1": {"conclusion": "TRUE", "confidence": "A"}},
                {"B2": {"conclusion": "FALSE", "confidence": "A"}},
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
