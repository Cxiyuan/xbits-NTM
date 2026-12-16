from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.evidence import resolve_evidence
from xbits_ntm.normalize import (
    E_AUTHORITY_CONFLICT,
    E_CID_CONFLICT,
    E_CID_UNRESOLVED,
    E_ENVELOPE_INCOMPLETE,
    E_EVIDENCE_NOT_RESOLVED,
    E_EVIDENCE_PROJECTION,
    E_FIELD_UNKNOWN,
    Normalizer,
    normalize_correlation,
    session_fact_to_draft,
)
from xbits_ntm.ndpi.mapping import build_fact_draft
from xbits_ntm.zeek.inventory import ZeekInventory
from xbits_ntm.zeek.merge import merge_log_set
from xbits_ntm.zeek.reader import read_zeek_log_set

from tests.ndpi.test_mapping import make_record
from tests.zeek import helpers

from .support import CID_SEED, RUN_MARKER, ContractFixture, observation_draft, signature_draft

CANONICAL_A = "1:AAAAAAAAAAAAAAAAAAAAAAAAAAA="
CANONICAL_B = "1:BBBBBBBBBBBBBBBBBBBBBBBBBBB="


class NormalizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        cls.normalizer = Normalizer(
            cls.contract.bundle, run_marker=RUN_MARKER, cid_seed=CID_SEED
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def assert_valid(self, event: dict) -> None:
        self.normalizer.event_validator.validate(event)
        # Frozen v0.6.1 contract projection for legacy validation: v0.7 active
        # output uses smb.mapping.path/smb.file.path and must not dual-write
        # smb.path.  Map only the validation copy to the frozen legacy field so
        # the frozen bundle bytes stay untouched.
        projected = copy.deepcopy(event)
        legacy_path = None
        for name in ("smb.mapping.path", "smb.file.path"):
            state = projected.get("fields", {}).get(name)
            if state is not None and state.get("state") == "present":
                legacy_path = state
            projected.get("fields", {}).pop(name, None)
        if legacy_path is not None:
            projected["fields"].setdefault("smb.path", legacy_path)
            if "missing_fields" in projected.get("finding", {}):
                projected["finding"]["missing_fields"] = [
                    item for item in projected["finding"]["missing_fields"]
                    if item not in {"smb.mapping.path", "smb.file.path"}
                ]
        self.contract.validator.validate_event(projected)

    def _zeek_draft(self, source: dict) -> dict:
        draft = copy.deepcopy(source)
        draft["draft_id"] = "00000000-0000-4000-8000-0000000000b1"
        draft["event_kind"] = "protocol_observation"
        draft["producer"] = {
            "engine": "zeek",
            "engine_version": "8.0.0",
            "instance_id": "zeek-1",
            "binary_sha256": "1" * 64,
            "config_sha256": "2" * 64,
        }
        draft["correlation"]["community_id_source"] = "zeek_policy"
        draft["correlation"]["instance_id"] = "zeek-1"
        draft["fields"] = {
            "tls.sni": {
                "value": "authoritative.example",
                "state": "present",
                "source": "zeek",
                "derived": False,
                "reason_code": None,
                "loss_window_pct": None,
            }
        }
        draft["raw_ref"]["source_path"] = "conn.log"
        draft["raw_ref"]["record_line"] = 9
        draft["raw_ref"]["raw_sha256"] = "3" * 64
        return draft

    def _true_resolution(self, draft: dict):
        event_id = self.normalizer.assign_event_id(draft)
        index = json.loads(
            Path("tests/evidence/fixtures/recorder-index.json").read_text(encoding="utf-8")
        )
        index["shards"][0]["pcap_uri"] = (
            "file:///evidence/" + index["shards"][0]["pcap_sha256"] + ".pcapng"
        )
        flow = index["flows"][0]
        flow.update(
            {
                "community_id": draft["correlation"]["community_id"],
                "cid_seed": draft["correlation"]["seed"],
                "direction": draft["correlation"]["direction"],
                "flow_time": copy.deepcopy(draft["evidence_key"]["flow_time"]),
                "local_flow_id": draft["correlation"]["local_flow_id"],
            }
        )
        resolution = resolve_evidence(
            draft["evidence_key"],
            event_id=event_id,
            index=index,
            now="2026-12-14T12:00:00.000000Z",
            evaluation_end="2026-12-20T00:00:00.000000Z",
            require_true=True,
            correlation=draft["correlation"],
        )
        self.assertTrue(resolution.supports_true, resolution.detail)
        return event_id, resolution

    @staticmethod
    def _control_draft(event_kind: str) -> dict:
        draft = copy.deepcopy(observation_draft())
        draft["draft_id"] = (
            "00000000-0000-4000-8000-0000000000e1"
            if event_kind == "engine_health"
            else "00000000-0000-4000-8000-0000000000e2"
        )
        draft["event_kind"] = event_kind
        draft["producer"] = {
            "engine": "platform",
            "engine_version": "1.0.0",
            "instance_id": "platform-normalizer",
            "binary_sha256": "4" * 64,
            "config_sha256": "5" * 64,
        }
        draft["correlation"] = None
        draft["evidence_key"] = None
        draft["fields"] = {}
        draft["health"] = {
            "loss_domain": "none",
            "loss_window_pct": 0,
            "engine_state": "RUNNING",
            "clock_state": "ok",
            "evidence_status": "not_applicable",
            "reason_codes": [],
        }
        draft["raw_ref"]["source_path"] = "platform-control.jsonl"
        draft["raw_ref"]["record_line"] = 41 if event_kind == "engine_health" else 42
        return draft

    def test_suricata_observation_normalizes_to_frozen_event(self) -> None:
        event = self.normalizer.normalize_draft(observation_draft())
        self.assert_valid(event)
        self.assertEqual("L1", event["correlation"]["level"])
        self.assertEqual(set(event["producer"]), {
            "engine", "engine_version", "instance_id", "binary_sha256", "config_sha256"
        })
        self.assertEqual("fact:protocol_observation", event["finding"]["rule_id"])
        self.assertEqual("NOT_APPLICABLE", event["finding"]["conclusion"])
        self.assertEqual(event["evidence_key"]["community_id"], event["correlation"]["community_id"])

    def test_ndpi_fact_strips_exporter_extensions_and_stays_non_alerting(self) -> None:
        draft = build_fact_draft(
            make_record(),
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        self.assertIn("exporter_version", draft["producer"])
        event = self.normalizer.normalize_draft(draft)
        self.normalizer.event_validator.validate(event)
        self.assertNotIn("exporter_version", event["producer"])
        self.assertEqual("flow_classification", event["event_kind"])
        self.assertEqual("ndpi_adapter", event["correlation"]["community_id_source"])
        self.assertNotEqual("TRUE", event["finding"]["conclusion"])

    def test_zeek_session_fact_projects_to_the_same_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            helpers.build_full_log_set(
                temporary, conn_rows=[helpers.conn_row(community_id=CANONICAL_A)]
            )
            logs = read_zeek_log_set(
                temporary,
                required_paths=(
                    "conn", "ssl", "x509", "smb_mapping", "smtp", "ftp", "kerberos", "capture_loss"
                ),
                instance_id="zeek-1",
            )
            inventory = ZeekInventory.from_json(helpers.zeek_inventory())
            merged = merge_log_set(
                logs,
                helpers.field_registry(),
                inventory,
                helpers.run_manifest("offline"),
                sampled_at="2026-12-14T00:00:01.000000Z",
                sample_interval_ms=1000,
                epoch=1,
            )
        producer = {
            "engine": "zeek",
            "engine_version": inventory.zeek_version,
            "instance_id": inventory.instance_id,
            "binary_sha256": inventory.binary_sha256,
            "config_sha256": inventory.config_sha256,
        }
        draft = session_fact_to_draft(
            merged.sessions[0],
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            direction="client_to_server",
            producer=producer,
            provenance=self.contract.provenance(),
            monotonic_ns=1,
            observed_utc="2026-12-14T00:00:01.000000Z",
        )
        event = self.normalizer.normalize_draft(draft)
        self.assert_valid(event)
        self.assertEqual("zeek_policy", event["correlation"]["community_id_source"])
        self.assertIn("smb.mapping.path", event["fields"])
        self.assertNotIn("smb.path", event["fields"])
        self.assertIn("tls.cert.subject", event["fields"])
        self.assertIn("tls.san.dns", event["fields"])
        self.assertEqual(
            sorted(name for name, state in event["fields"].items() if state["state"] != "present"),
            event["finding"]["missing_fields"],
        )

    def test_signature_hit_requires_resolved_replayable_evidence(self) -> None:
        draft = signature_draft()
        draft["correlation"]["direction"] = "client_to_server"
        draft["evidence_key"]["direction"] = "client_to_server"
        finding = self.normalizer.build_signature_finding(draft)
        with self.assertRaisesRegex(Exception, E_EVIDENCE_NOT_RESOLVED):
            self.normalizer.normalize_draft(draft, finding=finding)
        _, resolution = self._true_resolution(draft)
        event = self.normalizer.normalize_draft(draft, finding=finding, evidence=resolution)
        self.assert_valid(event)
        self.assertEqual("resolved", event["health"]["evidence_status"])
        self.assertTrue(event["evidence_ref"]["replayable"])
        self.assertEqual("TRUE", event["finding"]["conclusion"])

    def test_evidence_projection_tampering_is_rejected(self) -> None:
        draft = signature_draft()
        draft["correlation"]["direction"] = "client_to_server"
        draft["evidence_key"]["direction"] = "client_to_server"
        finding = self.normalizer.build_signature_finding(draft)
        _, resolution = self._true_resolution(draft)
        broken = copy.deepcopy(resolution.evidence_ref)
        broken["cid_seed"] = 7
        from xbits_ntm.evidence import EvidenceResolution

        tampered = EvidenceResolution(
            result=resolution.result,
            evidence_ref=broken,
            detail=resolution.detail,
            matched_flow=resolution.matched_flow,
        )
        batch = self.normalizer.normalize_batch(
            [draft], findings={draft["draft_id"]: finding}, evidence={draft["draft_id"]: tampered}
        )
        self.assertFalse(batch.events)
        self.assertTrue(batch.failures)
        self.assertEqual(E_EVIDENCE_PROJECTION, batch.failures[0].code)

    def test_invalid_cid_is_preserved_but_downgraded_and_reported(self) -> None:
        draft = copy.deepcopy(observation_draft())
        draft["correlation"]["community_id"] = "1:test"
        draft["evidence_key"]["community_id"] = "1:test"
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.failures)
        event = batch.events[0]
        self.assert_valid(dict(event))
        self.assertIsNone(event["correlation"]["community_id"])
        self.assertIsNone(event["evidence_key"]["community_id"])
        self.assertEqual("L3", event["correlation"]["level"])
        self.assertTrue(any(E_CID_UNRESOLVED in item for item in batch.conflicts))

    def test_l2_uses_measured_cross_engine_time_delta(self) -> None:
        left = copy.deepcopy(observation_draft())
        right = self._zeek_draft(observation_draft())
        for draft in (left, right):
            draft["correlation"]["community_id"] = None
            draft["correlation"]["level"] = "L3"
            draft["correlation"]["level_reason"] = "asset_bucket_only"
            draft["correlation"]["time_delta_ms"] = None
            draft["evidence_key"]["community_id"] = None
        right["correlation"]["tuple"] = copy.deepcopy(left["correlation"]["tuple"])
        right["evidence_key"]["flow_time"] = copy.deepcopy(left["evidence_key"]["flow_time"])
        right["observed_at"]["start"] = left["observed_at"]["start"]
        right["observed_at"]["end"] = left["observed_at"]["end"]
        right["observed_at"]["utc"] = left["observed_at"]["utc"]
        right["evidence_key"]["flow_time"]["start"] = "2026-12-14T00:00:02.500001Z"
        right["evidence_key"]["flow_time"]["end"] = "2026-12-14T00:00:02.500002Z"
        right["observed_at"]["start"] = "2026-12-14T00:00:02.500001Z"
        right["observed_at"]["end"] = "2026-12-14T00:00:02.500003Z"
        right["observed_at"]["utc"] = "2026-12-14T00:00:02.500003Z"
        batch = self.normalizer.normalize_batch([left, right])
        self.assertFalse(batch.failures)
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        self.assertEqual(
            {1499.999},
            {event["correlation"]["time_delta_ms"] for event in batch.events},
        )
        for event in batch.events:
            self.assert_valid(dict(event))

    def test_different_cids_on_same_flow_are_explicitly_downgraded(self) -> None:
        left = observation_draft()
        right = self._zeek_draft(observation_draft())
        right["correlation"]["community_id"] = CANONICAL_A
        right["evidence_key"]["community_id"] = CANONICAL_A
        left["correlation"]["community_id"] = CANONICAL_B
        left["evidence_key"]["community_id"] = CANONICAL_B
        batch = self.normalizer.normalize_batch([left, right])
        self.assertFalse(batch.failures)
        self.assertTrue(any(E_CID_CONFLICT in item for item in batch.conflicts))
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["correlation"]["community_id"] for event in batch.events},
        )

    def test_same_engine_different_cids_are_l2_and_keep_events(self) -> None:
        left = observation_draft()
        right = copy.deepcopy(left)
        right["draft_id"] = "00000000-0000-4000-8000-0000000000b2"
        right["raw_ref"]["record_line"] += 1
        left["correlation"]["community_id"] = CANONICAL_A
        left["evidence_key"]["community_id"] = CANONICAL_A
        right["correlation"]["community_id"] = CANONICAL_B
        right["evidence_key"]["community_id"] = CANONICAL_B
        batch = self.normalizer.normalize_batch([left, right])
        self.assertFalse(batch.failures)
        self.assertEqual(2, len(batch.events))
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["correlation"]["community_id"] for event in batch.events},
        )
        for event in batch.events:
            self.assert_valid(dict(event))

    def test_same_engine_true_hits_with_different_cids_remain_events(self) -> None:
        left = signature_draft()
        right = copy.deepcopy(left)
        for draft in (left, right):
            draft["correlation"]["direction"] = "client_to_server"
            draft["evidence_key"]["direction"] = "client_to_server"
        left["correlation"]["community_id"] = CANONICAL_A
        left["evidence_key"]["community_id"] = CANONICAL_A
        right["draft_id"] = "00000000-0000-4000-8000-0000000000b4"
        right["raw_ref"]["record_line"] += 1
        right["correlation"]["community_id"] = CANONICAL_B
        right["evidence_key"]["community_id"] = CANONICAL_B
        findings = {}
        evidence = {}
        for draft in (left, right):
            findings[draft["draft_id"]] = self.normalizer.build_signature_finding(draft)
            _, evidence[draft["draft_id"]] = self._true_resolution(draft)
        batch = self.normalizer.normalize_batch(
            [left, right], findings=findings, evidence=evidence
        )
        self.assertFalse(batch.failures)
        self.assertEqual(2, len(batch.events))
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["correlation"]["community_id"] for event in batch.events},
        )
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["evidence_ref"]["community_id"] for event in batch.events},
        )
        for event in batch.events:
            self.assertEqual("TRUE", event["finding"]["conclusion"])
            self.assert_valid(dict(event))

    def test_cross_engine_true_hits_with_different_cids_remain_events(self) -> None:
        left = signature_draft()
        right = self._zeek_draft(observation_draft())
        for draft in (left, right):
            draft["correlation"]["direction"] = "unknown"
            draft["evidence_key"]["direction"] = "unknown"
        left["correlation"]["community_id"] = CANONICAL_A
        left["evidence_key"]["community_id"] = CANONICAL_A
        right["correlation"]["community_id"] = CANONICAL_B
        right["evidence_key"]["community_id"] = CANONICAL_B
        right["event_kind"] = "derived_finding"
        right["draft_id"] = "00000000-0000-4000-8000-0000000000b5"
        right["raw_ref"]["record_line"] += 1
        right["correlation"]["tuple"] = copy.deepcopy(left["correlation"]["tuple"])
        right["evidence_key"]["flow_time"] = copy.deepcopy(left["evidence_key"]["flow_time"])
        right["observed_at"] = copy.deepcopy(left["observed_at"])
        findings = {
            left["draft_id"]: self.normalizer.build_signature_finding(left),
            right["draft_id"]: {
                "rule_id": "zeek:derived-cross-engine",
                "sid": None,
                "rev": None,
                "conclusion": "TRUE",
                "reason_code": None,
                "missing_fields": [],
                "confidence": "A",
                "granularity": "flow",
                "track": "flow",
                "granule_id": None,
                "suppressed_by": None,
            },
        }
        evidence = {}
        for draft in (left, right):
            _, evidence[draft["draft_id"]] = self._true_resolution(draft)
        batch = self.normalizer.normalize_batch(
            [left, right], findings=findings, evidence=evidence
        )
        self.assertFalse(batch.failures)
        self.assertEqual(2, len(batch.events))
        self.assertEqual({"suricata", "zeek"}, {event["producer"]["engine"] for event in batch.events})
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["correlation"]["community_id"] for event in batch.events},
        )
        self.assertEqual(
            {CANONICAL_A, CANONICAL_B},
            {event["evidence_ref"]["community_id"] for event in batch.events},
        )
        self.assertTrue(any(E_CID_CONFLICT in item for item in batch.conflicts))
        for event in batch.events:
            self.assertEqual("TRUE", event["finding"]["conclusion"])
            self.assert_valid(dict(event))

    def test_unknown_direction_single_true_fact_is_rejected_at_l3(self) -> None:
        draft = signature_draft()
        draft["correlation"]["direction"] = "unknown"
        draft["evidence_key"]["direction"] = "unknown"
        finding = self.normalizer.build_signature_finding(draft)
        _, resolution = self._true_resolution(draft)
        batch = self.normalizer.normalize_batch(
            [draft], findings={draft["draft_id"]: finding}, evidence={draft["draft_id"]: resolution}
        )
        self.assertFalse(batch.events)
        self.assertEqual(1, len(batch.failures))
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)
        self.assertIn("L3 facts cannot produce a TRUE conclusion", batch.failures[0].message)

    def test_authoritative_source_wins_and_all_candidates_are_retained(self) -> None:
        suricata = observation_draft()
        zeek = self._zeek_draft(observation_draft())
        batch = self.normalizer.normalize_batch([suricata, zeek])
        self.assertFalse(batch.failures)
        views = [view for view in batch.field_views if view.field_name == "tls.sni"]
        self.assertEqual(1, len(views))
        view = views[0]
        self.assertEqual("zeek", view.authoritative_source)
        self.assertEqual("zeek", view.selected["source"])
        self.assertTrue(view.conflict)
        self.assertEqual(2, len(view.candidates))
        self.assertTrue(any(E_AUTHORITY_CONFLICT in item for item in batch.conflicts))

    def test_unresolved_authority_conflict_degrades_merged_field(self) -> None:
        left = self._zeek_draft(observation_draft())
        right = self._zeek_draft(observation_draft())
        right["draft_id"] = "00000000-0000-4000-8000-0000000000b3"
        right["raw_ref"]["record_line"] += 1
        left["fields"]["tls.sni"]["value"] = "one.example"
        right["fields"]["tls.sni"]["value"] = "two.example"
        batch = self.normalizer.normalize_batch([left, right])
        self.assertFalse(batch.failures)
        self.assertEqual(2, len(batch.events))
        view = next(view for view in batch.field_views if view.field_name == "tls.sni")
        self.assertTrue(view.conflict)
        self.assertIsNotNone(view.selected)
        self.assertEqual("not_observed", view.selected["state"])
        self.assertEqual(E_AUTHORITY_CONFLICT, view.selected["reason_code"])
        self.assertIsNone(view.selected["value"])
        self.assertEqual(2, len(view.candidates))

    def test_unknown_direction_cannot_produce_l1(self) -> None:
        draft = observation_draft()
        draft["correlation"]["direction"] = "unknown"
        draft["evidence_key"]["direction"] = "unknown"
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.failures)
        event = batch.events[0]
        self.assertEqual("L3", event["correlation"]["level"])
        self.assertTrue(any(E_CID_UNRESOLVED in item for item in batch.conflicts))
        self.assert_valid(dict(event))

    def test_unknown_direction_overlapping_flows_are_l2(self) -> None:
        left = observation_draft()
        right = self._zeek_draft(observation_draft())
        for draft in (left, right):
            draft["correlation"]["direction"] = "unknown"
            draft["evidence_key"]["direction"] = "unknown"
        right["correlation"]["tuple"] = copy.deepcopy(left["correlation"]["tuple"])
        right["evidence_key"]["flow_time"] = copy.deepcopy(left["evidence_key"]["flow_time"])
        right["observed_at"] = copy.deepcopy(left["observed_at"])
        batch = self.normalizer.normalize_batch([left, right])
        self.assertFalse(batch.failures)
        self.assertEqual(2, len(batch.events))
        self.assertEqual({"L2"}, {event["correlation"]["level"] for event in batch.events})
        for event in batch.events:
            self.assert_valid(dict(event))

    def test_cross_domain_requires_resolved_evidence(self) -> None:
        draft = observation_draft()
        draft["correlation"]["cid_split"] = "cross_domain"
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.events)
        self.assertEqual(E_CID_UNRESOLVED, batch.failures[0].code)

    def test_cross_domain_with_resolved_evidence_is_accepted(self) -> None:
        draft = observation_draft()
        draft["correlation"]["cid_split"] = "cross_domain"
        _, resolution = self._true_resolution(draft)
        event = self.normalizer.normalize_draft(draft, evidence=resolution)
        self.assert_valid(event)
        self.assertEqual("cross_domain", event["correlation"]["cid_split"])
        self.assertIsNotNone(event["evidence_ref"])

    def test_missing_cid_forces_cid_split_unknown_even_with_resolved_evidence(self) -> None:
        draft = observation_draft()
        draft["correlation"]["community_id"] = None
        draft["correlation"]["cid_split"] = "cross_domain"
        draft["correlation"]["level"] = "L2"
        draft["correlation"]["level_reason"] = "tuple_time_overlap"
        draft["correlation"]["time_delta_ms"] = 0
        draft["evidence_key"]["community_id"] = None
        _, resolution = self._true_resolution(draft)
        event = self.normalizer.normalize_draft(draft, evidence=resolution)
        self.assert_valid(event)
        self.assertIsNone(event["correlation"]["community_id"])
        self.assertEqual("unknown", event["correlation"]["cid_split"])
        self.assertIsNotNone(event["evidence_ref"])

    def test_noncanonical_cid_also_forces_cid_split_unknown(self) -> None:
        raw = copy.deepcopy(observation_draft()["correlation"])
        raw["community_id"] = "1:example"
        raw["cid_split"] = "cross_domain"
        raw["level"] = "L2"
        correlation, issues = normalize_correlation(
            raw,
            engine="suricata",
            producer_instance_id="suricata-1",
            run_seed=CID_SEED,
        )
        self.assertIsNone(correlation["community_id"])
        self.assertEqual("unknown", correlation["cid_split"])
        self.assertEqual("L3", correlation["level"])
        self.assertTrue(any("not canonical Community ID v1" in issue for issue in issues))

    def test_compatible_source_fills_only_when_authority_is_unavailable(self) -> None:
        suricata = observation_draft()
        zeek = self._zeek_draft(observation_draft())
        zeek["fields"]["tls.sni"] = {
            "value": None,
            "state": "not_observed",
            "source": "zeek",
            "derived": False,
            "reason_code": "R_ENGINE_UNAVAILABLE",
            "loss_window_pct": None,
        }
        batch = self.normalizer.normalize_batch([suricata, zeek])
        self.assertFalse(batch.failures)
        view = next(view for view in batch.field_views if view.field_name == "tls.sni")
        self.assertEqual("suricata", view.selected["source"])
        self.assertFalse(view.conflict)

    def test_incompatible_source_is_a_mapping_failure(self) -> None:
        draft = observation_draft()
        draft["fields"]["tls.sni"]["source"] = "ndpi"
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.events)
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)

    def test_bad_nonpresent_reason_is_fail_closed(self) -> None:
        draft = observation_draft()
        draft["fields"]["tls.sni"] = {
            "value": None,
            "state": "not_observed",
            "source": "suricata",
            "derived": False,
            "reason_code": "R_SMB_DOMAIN_ABSENT",
            "loss_window_pct": None,
        }
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.events)
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)

    def test_missing_fields_are_exact_and_sorted(self) -> None:
        draft = observation_draft()
        draft["fields"] = {
            "tls.sni": {
                "value": None,
                "state": "absent",
                "source": "suricata",
                "derived": False,
                "reason_code": "R_NO_SNI",
                "loss_window_pct": None,
            },
            "tls.cert.subject": {
                "value": None,
                "state": "not_applicable",
                "source": "zeek",
                "derived": False,
                "reason_code": "R_PROTO_NO_CERT",
                "loss_window_pct": None,
            },
        }
        event = self.normalizer.normalize_draft(draft)
        self.assert_valid(event)
        self.assertEqual(["tls.cert.subject", "tls.sni"], event["finding"]["missing_fields"])

    def test_signature_finding_golden_with_absent_sni(self) -> None:
        draft = signature_draft()
        draft["correlation"]["direction"] = "client_to_server"
        draft["evidence_key"]["direction"] = "client_to_server"
        draft["fields"]["tls.sni"] = {
            "value": None,
            "state": "absent",
            "source": "suricata",
            "derived": False,
            "reason_code": "R_NO_SNI",
            "loss_window_pct": None,
        }
        finding = self.normalizer.build_signature_finding(draft)
        self.assertEqual("TRUE", finding["conclusion"])
        self.assertEqual(["tls.sni"], finding["missing_fields"])
        _, resolution = self._true_resolution(draft)
        # Frozen v0.6.1 finding.allOf caps TRUE/FALSE missing_fields at zero.
        # Keep this golden pinned at the constructor boundary; the event-file
        # schema limit needs a future contract revision if TRUE alerts may carry
        # absent observation fields end to end.
        with self.assertRaisesRegex(Exception, E_ENVELOPE_INCOMPLETE):
            self.normalizer.normalize_draft(draft, finding=finding, evidence=resolution)

    def test_control_envelopes_cover_health_and_evaluation_meta(self) -> None:
        health_event = self.normalizer.normalize_draft(self._control_draft("engine_health"))
        self.assert_valid(health_event)
        self.assertIsNone(health_event["correlation"])
        self.assertIsNone(health_event["evidence_key"])
        self.assertIsNone(health_event["finding"])

        meta_draft = self._control_draft("evaluation_meta")
        finding = {
            "rule_id": "platform:evaluation-meta",
            "sid": None,
            "rev": None,
            "conclusion": "NOT_APPLICABLE",
            "reason_code": "R_NO_SIGNATURE",
            "missing_fields": [],
            "confidence": None,
            "granularity": "flow",
            "track": "flow",
            "granule_id": None,
            "suppressed_by": None,
        }
        meta_event = self.normalizer.normalize_draft(meta_draft, finding=finding)
        self.assert_valid(meta_event)
        self.assertIsNone(meta_event["correlation"])
        self.assertIsNone(meta_event["evidence_key"])
        self.assertEqual("NOT_APPLICABLE", meta_event["finding"]["conclusion"])

    def test_derived_finding_completes_the_seven_event_kinds(self) -> None:
        draft = self._zeek_draft(observation_draft())
        draft["draft_id"] = "00000000-0000-4000-8000-0000000000e3"
        draft["event_kind"] = "derived_finding"
        finding = {
            "rule_id": "zeek:derived-metadata",
            "sid": None,
            "rev": None,
            "conclusion": "NOT_APPLICABLE",
            "reason_code": "R_NO_SIGNATURE",
            "missing_fields": [],
            "confidence": None,
            "granularity": "flow",
            "track": "flow",
            "granule_id": None,
            "suppressed_by": None,
        }
        event = self.normalizer.normalize_draft(draft, finding=finding)
        self.assert_valid(event)
        self.assertEqual("derived_finding", event["event_kind"])
        self.assertEqual("NOT_APPLICABLE", event["finding"]["conclusion"])

    def test_flow_level_kernel_loss_is_rejected(self) -> None:
        for domain in ("kernel", "both"):
            with self.subTest(domain=domain):
                draft = copy.deepcopy(observation_draft())
                draft["health"]["loss_domain"] = domain
                draft["health"]["loss_window_pct"] = 1.0
                batch = self.normalizer.normalize_batch([draft])
                self.assertFalse(batch.events)
                self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)

    def test_stable_event_id_is_replay_deterministic(self) -> None:
        draft = observation_draft()
        first = self.normalizer.assign_event_id(draft)
        self.assertEqual(first, self.normalizer.assign_event_id(copy.deepcopy(draft)))
        changed = copy.deepcopy(draft)
        changed["raw_ref"]["record_line"] += 1
        self.assertNotEqual(first, self.normalizer.assign_event_id(changed))

    def test_batch_isolates_one_mapping_failure(self) -> None:
        valid = observation_draft()
        invalid = copy.deepcopy(valid)
        invalid["draft_id"] = "00000000-0000-4000-8000-0000000000c1"
        invalid["raw_ref"]["record_line"] = 12
        invalid["fields"]["raw.exporter"] = {
            "value": "forbidden",
            "state": "present",
            "source": "suricata",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        batch = self.normalizer.normalize_batch([valid, invalid])
        self.assertEqual(1, len(batch.events))
        self.assertEqual(1, len(batch.failures))
        self.assertEqual(E_FIELD_UNKNOWN, batch.failures[0].code)

    def test_ndpi_cannot_emit_signature_hit_or_true(self) -> None:
        draft = build_fact_draft(
            make_record(),
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        signature = copy.deepcopy(draft)
        signature["event_kind"] = "signature_hit"
        batch = self.normalizer.normalize_batch([signature])
        self.assertFalse(batch.events)
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)

        true_finding = {
            "rule_id": "nDPI-cannot-decide-this",
            "sid": None,
            "rev": None,
            "conclusion": "TRUE",
            "reason_code": None,
            "missing_fields": [],
            "confidence": "A",
            "granularity": "flow",
            "track": "flow",
            "granule_id": None,
            "suppressed_by": None,
        }
        batch = self.normalizer.normalize_batch(
            [draft], findings={draft["draft_id"]: true_finding}
        )
        self.assertFalse(batch.events)
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)

    def test_correlation_projection_tampering_is_a_hard_failure(self) -> None:
        mutations = (
            ("correlation", "seed", 7, E_CID_UNRESOLVED),
            ("evidence_key", "direction", "server_to_client", E_EVIDENCE_PROJECTION),
            ("correlation", "community_id_source", "ndpi_adapter", E_CID_UNRESOLVED),
        )
        for section, key, value, code in mutations:
            with self.subTest(key=key):
                draft = copy.deepcopy(observation_draft())
                draft[section][key] = value
                batch = self.normalizer.normalize_batch([draft])
                self.assertFalse(batch.events)
                self.assertEqual(code, batch.failures[0].code)

    def test_invalid_ip_cannot_form_an_l1_tuple(self) -> None:
        draft = observation_draft()
        draft["correlation"]["tuple"]["src_ip"] = "not-an-ip"
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.events)
        self.assertEqual(E_CID_UNRESOLVED, batch.failures[0].code)

    def test_asset_scope_unknown_adds_conservative_health_reason(self) -> None:
        draft = observation_draft()
        draft["fields"]["asset_scope"] = {
            "value": "unknown",
            "state": "present",
            "source": "platform",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        event = self.normalizer.normalize_draft(draft)
        self.assert_valid(event)
        self.assertIn("R_ASSET_SCOPE_UNKNOWN", event["health"]["reason_codes"])

    def test_asset_scope_rejects_unregistered_values(self) -> None:
        draft = observation_draft()
        draft["fields"]["asset_scope"] = {
            "value": "public-ish",
            "state": "present",
            "source": "platform",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        batch = self.normalizer.normalize_batch([draft])
        self.assertFalse(batch.events)
        self.assertEqual(E_AUTHORITY_CONFLICT, batch.failures[0].code)


if __name__ == "__main__":
    unittest.main()
