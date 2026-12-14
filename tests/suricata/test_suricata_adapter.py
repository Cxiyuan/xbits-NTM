from __future__ import annotations

import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from xbits_ntm.suricata import (
    FieldAuthorityError,
    FieldRegistryIndex,
    RuleIdentityError,
    RuleIdentityIndex,
    SuricataAdapter,
    SuricataRunContext,
    assert_tls_fingerprint_authority,
    parse_rule_file,
    parse_rule_line,
    parse_rule_load_log_text,
    parse_stats_text,
    parse_suricata_config_text,
    read_rule_load_log,
    read_stats,
    resolve_rule_availability,
    split_rule_options,
    verify_suricata_config,
    verify_suricata_config_file,
)

from .contract_fixture import contract_identity, member_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"
LOAD_SET_SHA = "08cb75ec2bab0aa66e9efe1da6ff60bb8015e5061729d442d8366d11da84ad4e"
ENABLED_LIST_SHA = "99bab35b8dfbdb8457c4defce813cb2814b2f16a5bce815e4b4968abf5f5b464"
CID_TEST = "1:AAAAAAAAAAAAAAAAAAAAAAAAAAA="
CID_DROP = "1:CCCCCCCCCCCCCCCCCCCCCCCCCCC="
CID_BADIP = "1:DDDDDDDDDDDDDDDDDDDDDDDDDDD="
CID_BADPROBE = "1:EEEEEEEEEEEEEEEEEEEEEEEEEEE="


def run_context(**overrides) -> SuricataRunContext:
    values = dict(
        run_marker="offline-m1-20261214",
        cid_seed=4919,
        rule_set_id="etopen-test",
        load_set_sha256=LOAD_SET_SHA,
        enabled_list_sha256=ENABLED_LIST_SHA,
        instance_id="suricata-1",
        engine_version="8.0.8",
        binary_sha256=ENABLED_LIST_SHA,
        config_sha256=ENABLED_LIST_SHA,
    )
    values.update(overrides)
    return SuricataRunContext(**values)


def rule_index() -> RuleIdentityIndex:
    index = RuleIdentityIndex()
    index.extend(parse_rule_file((FIXTURES / "test.rules").read_text(encoding="utf-8"), source_path="test.rules", rule_set_id="etopen-test"))
    return index


class SuricataAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = contract_identity()
        cls.module_schema = member_json("module-objects-v1.schema.json")
        cls.module_validator = Draft202012Validator(cls.module_schema)

    def adapter(self, **context: object) -> SuricataAdapter:
        return SuricataAdapter(run_context(**context), self.contract, rule_index())

    def assert_schema_valid(self, value: dict) -> None:
        errors = sorted(self.module_validator.iter_errors(value), key=lambda error: list(error.path))
        self.assertEqual([], [error.message for error in errors])

    def test_signature_hit_preserves_rule_identity_and_evidence_key(self) -> None:
        text = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[0]
        result = self.adapter().map_eve_text(text + "\n", source="tests/suricata/fixtures/eve.jsonl")
        self.assertEqual(1, len(result.signature_hits))
        self.assertEqual([], [failure.as_dict() for failure in result.parse_failures])
        hit = result.signature_hits[0]
        self.assertEqual((2000001, 3), (hit.sid, hit.rev))
        self.assertEqual("alert", hit.action)
        self.assertFalse(hit.noalert)
        self.assertEqual("etopen-test", hit.rule_set_id)
        self.assertEqual(LOAD_SET_SHA, hit.load_set_sha256)
        self.assertEqual(ENABLED_LIST_SHA, hit.enabled_list_sha256)
        self.assertEqual("offline-m1-20261214", hit.evidence_key["run_marker"])
        self.assertEqual(4919, hit.evidence_key["cid_seed"])
        self.assertEqual(CID_TEST, hit.evidence_key["community_id"])
        draft = hit.to_fact_draft()
        self.assertEqual("signature_hit", draft["event_kind"])
        self.assertEqual(
            {"sid": 2000001, "rev": 3, "action": "alert", "noalert": False},
            {key: draft["provenance"]["signature"][key] for key in ("sid", "rev", "action", "noalert")},
        )
        self.assertEqual("etopen-test", draft["provenance"]["rule_set_id"])
        self.assertEqual(LOAD_SET_SHA, draft["provenance"]["load_set_sha256"])
        self.assertNotIn("evidence_ref", draft)
        self.assertNotIn("packet_span", json.dumps(draft))
        self.assertNotIn("pcap_sha256", json.dumps(draft))
        self.assert_schema_valid(draft)

    def test_noalert_and_action_are_parsed_from_rule_options(self) -> None:
        alert_rule = parse_rule_line('alert tcp any any -> any 443 (msg:"x"; sid:2000003; rev:1; flowbits:noalert;)')
        drop_rule = parse_rule_line('drop tcp any any -> any 443 (msg:"y"; sid:2000002; rev:1;)')
        self.assertTrue(alert_rule.noalert)
        self.assertEqual("alert", alert_rule.action)
        self.assertFalse(drop_rule.noalert)
        self.assertEqual("drop", drop_rule.action)
        self.assertIn('msg:"a;b"', split_rule_options('msg:"a;b"; sid:1; rev:1;')[0])

    def test_conflicting_rule_identity_is_rejected(self) -> None:
        index = RuleIdentityIndex()
        index.add(parse_rule_line('alert tcp any any -> any 443 (sid:1; rev:1; flowbits:noalert;)'))
        with self.assertRaises(RuleIdentityError):
            index.add(parse_rule_line('drop tcp any any -> any 443 (sid:1; rev:1;)'))

    def test_bad_lines_are_counted_with_line_numbers(self) -> None:
        result = self.adapter().map_eve_text((FIXTURES / "eve.jsonl").read_text(encoding="utf-8"), source="eve.jsonl")
        self.assertEqual(2, len(result.signature_hits))
        self.assertEqual(1, len(result.observations))
        self.assertEqual([5], [failure.line_no for failure in result.parse_failures])
        self.assertEqual("parse", result.parse_failures[0].kind)
        self.assertEqual(5, result.total_lines)

    def test_unknown_rule_is_a_mapping_failure_and_produces_no_hit(self) -> None:
        adapter = SuricataAdapter(run_context(), self.contract, RuleIdentityIndex())
        text = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[0]
        result = adapter.map_eve_text(text + "\n", source="eve.jsonl")
        self.assertEqual((), result.signature_hits)
        self.assertEqual(1, len(result.parse_failures))
        self.assertEqual("mapping", result.parse_failures[0].kind)
        self.assertIn("no loaded rule identity", result.parse_failures[0].message)

    def test_alert_without_explicit_direction_is_a_mapping_failure(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184474,
            "event_type": "alert",
            "src_ip": "192.0.2.4",
            "src_port": 1234,
            "dest_ip": "198.51.100.4",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_TEST,
            "alert": {"signature_id": 2000001, "rev": 3},
        }
        result = self.adapter().map_eve_text(
            json.dumps(eve) + "\n", source="missing-direction.jsonl"
        )
        self.assertEqual((), result.signature_hits)
        self.assertEqual(0, result.ignored_lines)
        self.assertEqual(1, result.total_lines)
        self.assertEqual(1, len(result.parse_failures))
        failure = result.parse_failures[0]
        self.assertEqual((1, "mapping"), (failure.line_no, failure.kind))
        self.assertIn("alert direction must be", failure.message)
        self.assertEqual([], result.as_dict()["signature_hits"])

    def test_schema_invalid_alert_draft_is_a_mapping_failure(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184471,
            "event_type": "alert",
            "src_ip": "x",
            "src_port": 1234,
            "dest_ip": "198.51.100.9",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_BADIP,
            "direction": "client_to_server",
            "alert": {"signature_id": 2000001, "rev": 3},
        }
        result = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="invalid-src-ip.jsonl")
        self.assertEqual((), result.signature_hits)
        self.assertEqual(0, result.ignored_lines)
        self.assertEqual(1, len(result.parse_failures))
        failure = result.parse_failures[0]
        self.assertEqual((1, "mapping"), (failure.line_no, failure.kind))
        self.assertIn("module-objects schema", failure.message)
        self.assertIn("src_ip", failure.message)
        self.assertEqual([], result.as_dict()["signature_hits"])

    def test_schema_invalid_protocol_observation_is_a_mapping_failure(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:01.000003+0000",
            "flow_id": 184472,
            "event_type": "tls",
            "src_ip": "x",
            "src_port": 23456,
            "dest_ip": "198.51.100.2",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_BADPROBE,
            "tls": {"sni": "second.example"},
        }
        result = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="invalid-observation.jsonl")
        self.assertEqual((), result.observations)
        self.assertEqual(1, len(result.parse_failures))
        self.assertEqual("mapping", result.parse_failures[0].kind)
        self.assertIn("module-objects schema", result.parse_failures[0].message)
        self.assertEqual([], result.as_dict()["observations"])

    def test_drop_action_is_preserved_and_not_relabelled_as_an_alert(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184470,
            "event_type": "alert",
            "src_ip": "192.0.2.9",
            "src_port": 1234,
            "dest_ip": "198.51.100.9",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_DROP,
            "direction": "client_to_server",
            "alert": {"signature_id": 2000002, "rev": 1, "signature": "ET TEST drop"},
        }
        result = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="drop-eve.jsonl")
        self.assertEqual(1, len(result.signature_hits))
        hit = result.signature_hits[0]
        self.assertEqual("drop", hit.action)
        self.assertFalse(hit.noalert)
        draft = hit.to_fact_draft()
        self.assertNotIn("alert", draft)
        self.assertNotIn("emits_alert", json.dumps(draft))

    def test_tls_fingerprints_are_suricata_only_and_certificate_fields_are_not_emitted(self) -> None:
        lines = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()
        result = self.adapter().map_eve_text(lines[1] + "\n", source="eve.jsonl")
        self.assertEqual(1, len(result.observations))
        observation = result.observations[0]
        self.assertEqual(
            {"tls.sni", "tls.version", "tls.cipher", "tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns", "tls.server_alpns"},
            set(observation.fields),
        )
        self.assertEqual(["h2"], observation.fields["tls.client_alpns"]["value"])
        with self.assertRaises(FieldAuthorityError):
            assert_tls_fingerprint_authority("tls.ja3", "zeek")
        with self.assertRaises(FieldAuthorityError):
            FieldRegistryIndex(self.contract.field_registry).make_present("tls.ja3", "hash", "zeek")
        self.assert_schema_valid(observation.to_fact_draft())

    def test_protocol_observation_uses_l1_when_community_id_is_present(self) -> None:
        lines = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()
        observation = self.adapter().map_eve_text(lines[1] + "\n", source="eve.jsonl").observations[0]
        self.assertEqual("L1", observation.correlation["level"])
        self.assertEqual("client_to_server", observation.correlation["direction"])
        self.assertEqual(observation.correlation["community_id"], observation.evidence_key["community_id"])
        self.assertEqual(observation.correlation["seed"], observation.evidence_key["cid_seed"])
        self.assertEqual(observation.correlation["direction"], observation.evidence_key["direction"])

    def test_loose_community_id_is_a_mapping_failure(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184473,
            "event_type": "alert",
            "src_ip": "192.0.2.4",
            "src_port": 1234,
            "dest_ip": "198.51.100.4",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": "1:test",
            "alert": {"signature_id": 2000001, "rev": 3},
        }
        result = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="fake-cid.jsonl")
        self.assertEqual((), result.signature_hits)
        self.assertEqual(1, len(result.parse_failures))
        self.assertEqual("mapping", result.parse_failures[0].kind)
        self.assertIn("Community ID v1", result.parse_failures[0].message)

    def test_cid_split_defaults_to_unknown_when_split_is_absent(self) -> None:
        line = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[0]
        hit = self.adapter().map_eve_text(line + "\n", source="eve.jsonl").signature_hits[0]
        self.assertEqual("unknown", hit.correlation["cid_split"])
        self.assertNotIn("cid_split", hit.evidence_key)

    def test_health_does_not_claim_zero_loss_without_kernel_counters(self) -> None:
        text = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[0] + "\n"
        default = self.adapter().map_eve_text(text, source="eve.jsonl").signature_hits[0]
        self.assertEqual("pending", default.health["evidence_status"])
        self.assertEqual(("unknown", None), (default.health["loss_domain"], default.health["loss_window_pct"]))
        self.assertNotIn("R_DERIVED_UNAVAILABLE", default.health["reason_codes"])
        app_only = self.adapter(app_counters_observed=True).map_eve_text(text, source="eve.jsonl").signature_hits[0]
        self.assertEqual(("unknown", None), (app_only.health["loss_domain"], app_only.health["loss_window_pct"]))
        both = self.adapter(app_counters_observed=True, kernel_counters_observed=True).map_eve_text(text, source="eve.jsonl").signature_hits[0]
        self.assertEqual(("none", 0), (both.health["loss_domain"], both.health["loss_window_pct"]))

    def test_stats_log_and_eve_stats_are_parseable(self) -> None:
        stats = read_stats(FIXTURES / "stats.log")
        self.assertEqual(1, len(stats.snapshots))
        self.assertEqual(100, stats.snapshots[0].counters["capture.kernel_packets"])
        self.assertEqual([8], [failure.line_no for failure in stats.parse_failures])
        eve_stats_text = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[2]
        eve_stats = parse_stats_text(eve_stats_text + "\n", source="eve-stats.jsonl")
        self.assertEqual(100, eve_stats.snapshots[0].counters["capture.kernel_packets"])
        self.assertEqual(6400, eve_stats.snapshots[0].counters["decoder.bytes"])
        self.assertEqual("2026-12-14T00:00:02.000003Z", eve_stats.snapshots[0].timestamp)

    def test_malformed_stats_log_rows_are_parse_failures(self) -> None:
        text = "\n".join(
            [
                "Date: 12/14/2026 -- 00:00:00 (uptime: 0d, 00h 00m 01s)",
                "----------------------------------------------------------------------",
                "Counter                                       | TM Name                   | Value",
                "----------------------------------------------------------------------",
                "capture.kernel_packets                        | Total                     | 100",
                "capture.kernel_drops 0",
                "decoder.bytes                                 | Total                     | 6,400",
            ]
        ) + "\n"
        result = parse_stats_text(text, source="stats.log")
        self.assertEqual(1, len(result.snapshots))
        self.assertEqual(100, result.snapshots[0].counters["capture.kernel_packets"])
        self.assertEqual([6, 7], [failure.line_no for failure in result.parse_failures])
        self.assertTrue(all(failure.kind == "parse" for failure in result.parse_failures))
        self.assertEqual(7, result.total_lines)
        self.assertEqual(2, len(result.as_dict()["parse_failures"]))

    def test_config_mode_pcap_log_and_conditional_are_verifiable(self) -> None:
        verification = verify_suricata_config_file(FIXTURES / "suricata.yaml")
        self.assertTrue(verification.ok, verification.as_dict())
        bad = parse_suricata_config_text(
            "mode: single\npcap-log:\n  enabled: no\n  conditional: all\n  use-stream-depth: yes\n",
            source="bad.yaml",
        )
        self.assertFalse(bad.ok)
        self.assertEqual(
            ["mode", "pcap-log.enabled", "pcap-log.conditional", "pcap-log.use-stream-depth"],
            [check.path for check in bad.failures],
        )
        direct = verify_suricata_config({"mode": "multi", "pcap-log": {"enabled": "yes", "conditional": "alerts", "use-stream-depth": "no"}})
        self.assertTrue(direct.ok, direct.as_dict())

    def test_rule_load_log_is_parseable(self) -> None:
        report = read_rule_load_log(FIXTURES / "rule-load.log", rule_set_id="etopen-test")
        self.assertEqual(2532, report.rules_loaded)
        self.assertEqual(0, report.rules_failed)
        self.assertEqual(("/etc/suricata/rules/emerging-test.rules",), report.loaded_files)
        self.assertEqual(1, len(report.errors))
        self.assertEqual([], [failure.as_dict() for failure in report.parse_failures])
        self.assertEqual(1, len(report.identities))
        self.assertEqual((2000001, 3, "alert", False), (report.identities[0].sid, report.identities[0].rev, report.identities[0].action, report.identities[0].noalert))

    def test_rule_load_log_malformed_identity_is_a_parse_failure(self) -> None:
        report = parse_rule_load_log_text('{"sid":0,"rev":1,"action":"alert","noalert":false}\n', source="trace.jsonl")
        self.assertEqual([1], [failure.line_no for failure in report.parse_failures])

    def test_rule_availability_maps_to_frozen_reasons(self) -> None:
        index = rule_index()
        self.assertEqual(("enabled", None, None), (
            resolve_rule_availability(index, 2000001, 3, enabled=True).status,
            resolve_rule_availability(index, 2000001, 3, enabled=True).conclusion,
            resolve_rule_availability(index, 2000001, 3, enabled=True).reason_code,
        ))
        disabled = resolve_rule_availability(index, 2000001, 3, enabled=False)
        self.assertEqual(("disabled", "UNDETERMINED", "R_RULE_DISABLED"), (disabled.status, disabled.conclusion, disabled.reason_code))
        absent = resolve_rule_availability(index, 2999999, 1, enabled=True)
        self.assertEqual(("absent", "NOT_APPLICABLE", "R_NO_SIGNATURE"), (absent.status, absent.conclusion, absent.reason_code))

    def test_missing_evidence_api_is_not_invented(self) -> None:
        adapter = self.adapter()
        self.assertFalse(hasattr(adapter, "resolve_evidence"))
        self.assertFalse(hasattr(adapter, "pcap_offset"))

    def test_golden_mapping_is_deterministic(self) -> None:
        result = self.adapter().map_eve_text(
            (FIXTURES / "eve.jsonl").read_text(encoding="utf-8"),
            source="tests/suricata/fixtures/eve.jsonl",
        )
        golden = json.loads((FIXTURES / "golden-mapped-eve.json").read_text(encoding="utf-8"))
        self.assertEqual(golden, result.as_dict())


if __name__ == "__main__":
    unittest.main()
