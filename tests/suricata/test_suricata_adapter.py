from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
import yaml

from xbits_ntm.suricata import (
    ConfigVerificationError,
    EVE_DIRECTION_ALIASES,
    SURICATA_EVE_CONFIG_KEY_MAP,
    SURICATA_EVE_NON_ALERT_TYPES,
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
    normalize_eve_direction,
    split_rule_options,
    suricata_eve_config_keys,
    verify_suricata_config,
    verify_suricata_config_file,
)

from .contract_fixture import contract_identity, member_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SURICATA_CONFIG = ROOT / "poc" / "capture-gateway" / "deploy" / "suricata.yaml"
REAL_EVE_ALERTS = FIXTURES / "real-suricata-8.0.8-alert-excerpt.jsonl"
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
        self.assertEqual("client_to_server", hit.correlation["direction"])
        self.assertEqual("client_to_server", hit.evidence_key["direction"])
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
        self.assertEqual(4, len(result.signature_hits))
        self.assertEqual(1, len(result.observations))
        self.assertEqual([7], [failure.line_no for failure in result.parse_failures])
        self.assertEqual("parse", result.parse_failures[0].kind)
        self.assertEqual(7, result.total_lines)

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
        raw_line = json.dumps(eve, separators=(",", ":"))
        result = self.adapter().map_eve_text(
            raw_line + "\n", source="missing-direction.jsonl"
        )
        self.assertEqual((), result.signature_hits)
        self.assertEqual(0, result.ignored_lines)
        self.assertEqual(1, result.total_lines)
        self.assertEqual(1, len(result.parse_failures))
        failure = result.parse_failures[0]
        self.assertEqual((1, "mapping"), (failure.line_no, failure.kind))
        self.assertEqual("missing-direction.jsonl", failure.source)
        self.assertEqual(hashlib.sha256(raw_line.encode("utf-8")).hexdigest(), failure.raw_sha256)
        self.assertIn("alert direction must be", failure.message)
        self.assertEqual([], result.as_dict()["signature_hits"])

    def test_real_suricata_eve_direction_aliases_are_normalized(self) -> None:
        real_lines = REAL_EVE_ALERTS.read_text(encoding="utf-8").splitlines()
        fixture_lines = (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(2, len(real_lines))
        self.assertEqual(real_lines, fixture_lines[4:6])
        self.assertEqual("to_server", json.loads(real_lines[0])["direction"])
        self.assertEqual("to_client", json.loads(real_lines[1])["direction"])
        self.assertEqual(
            {"to_server": "client_to_server", "to_client": "server_to_client"},
            EVE_DIRECTION_ALIASES,
        )
        self.assertEqual("client_to_server", normalize_eve_direction("to_server"))
        self.assertEqual("server_to_client", normalize_eve_direction("to_client"))
        self.assertEqual("client_to_server", normalize_eve_direction("client_to_server"))
        self.assertEqual("server_to_client", normalize_eve_direction("server_to_client"))
        self.assertEqual("unknown", normalize_eve_direction("unknown"))
        self.assertEqual("unknown", normalize_eve_direction(None))
        self.assertEqual("unknown", normalize_eve_direction("sideways"))

        result = self.adapter().map_eve_text(
            "\n".join(real_lines) + "\n",
            source="real-suricata-8.0.8-alert-excerpt.jsonl",
        )
        self.assertEqual((), result.parse_failures)
        self.assertEqual(2, len(result.signature_hits))
        self.assertEqual(
            ["client_to_server", "server_to_client"],
            [hit.correlation["direction"] for hit in result.signature_hits],
        )
        for line_no, raw_line, hit in zip((1, 2), real_lines, result.signature_hits):
            self.assertEqual((9000001, 1), (hit.sid, hit.rev))
            self.assertEqual("XBITS TEST ICMP", hit.signature)
            self.assertIsNone(hit.correlation["community_id"])
            self.assertEqual("L2", hit.correlation["level"])
            self.assertEqual("suricata_native", hit.correlation["community_id_source"])
            self.assertEqual("real-suricata-8.0.8-alert-excerpt.jsonl", hit.raw_ref["source_path"])
            self.assertEqual(line_no, hit.raw_ref["record_line"])
            self.assertEqual(
                hashlib.sha256(raw_line.encode("utf-8")).hexdigest(),
                hit.raw_ref["raw_sha256"],
            )
            self.assert_schema_valid(hit.to_fact_draft())

    def test_alert_with_unknown_or_invalid_direction_is_a_mapping_failure(self) -> None:
        base = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184475,
            "event_type": "alert",
            "src_ip": "192.0.2.5",
            "src_port": 1234,
            "dest_ip": "198.51.100.5",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_TEST,
            "alert": {"signature_id": 2000001, "rev": 3},
        }
        cases = (
            ("unknown", "unknown"),
            ("invalid", "sideways"),
            ("empty", ""),
            ("non_string", 7),
            ("list", ["to_server"]),
        )
        for label, raw_direction in cases:
            with self.subTest(label=label):
                eve = copy.deepcopy(base)
                eve["direction"] = raw_direction
                raw_line = json.dumps(eve, separators=(",", ":"))
                result = self.adapter().map_eve_text(raw_line + "\n", source=f"{label}-direction.jsonl")
                self.assertEqual((), result.signature_hits)
                self.assertEqual(0, result.ignored_lines)
                self.assertEqual(1, len(result.parse_failures))
                failure = result.parse_failures[0]
                self.assertEqual((1, "mapping"), (failure.line_no, failure.kind))
                self.assertEqual(f"{label}-direction.jsonl", failure.source)
                self.assertEqual(
                    hashlib.sha256(raw_line.encode("utf-8")).hexdigest(),
                    failure.raw_sha256,
                )
                self.assertIn("alert direction must be", failure.message)
                self.assertEqual([], result.as_dict()["signature_hits"])

    def test_alert_direction_canonical_value_and_flow_fallback_remain_supported(self) -> None:
        eve = {
            "timestamp": "2026-12-14T00:00:00.000003+0000",
            "flow_id": 184476,
            "event_type": "alert",
            "src_ip": "192.0.2.6",
            "src_port": 1234,
            "dest_ip": "198.51.100.6",
            "dest_port": 443,
            "proto": "TCP",
            "community_id": CID_TEST,
            "direction": "server_to_client",
            "alert": {"signature_id": 2000001, "rev": 3},
        }
        direct = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="canonical.jsonl")
        self.assertEqual("server_to_client", direct.signature_hits[0].correlation["direction"])

        nested = copy.deepcopy(eve)
        nested.pop("direction")
        nested["flow"] = {"direction": "to_client"}
        fallback = self.adapter().map_eve_text(json.dumps(nested) + "\n", source="nested.jsonl")
        self.assertEqual((), fallback.parse_failures)
        self.assertEqual("server_to_client", fallback.signature_hits[0].correlation["direction"])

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

    def test_protocol_observation_aliases_and_optional_unknown_are_preserved(self) -> None:
        base = json.loads(
            (FIXTURES / "eve.jsonl").read_text(encoding="utf-8").splitlines()[1]
        )
        cases = (
            ("to_server", "client_to_server"),
            ("to_client", "server_to_client"),
            ("client_to_server", "client_to_server"),
            ("server_to_client", "server_to_client"),
            ("unknown", "unknown"),
            ("sideways", "unknown"),
            (None, "unknown"),
        )
        for raw_direction, expected in cases:
            with self.subTest(raw_direction=raw_direction):
                eve = copy.deepcopy(base)
                if raw_direction is None:
                    eve.pop("direction", None)
                else:
                    eve["direction"] = raw_direction
                result = self.adapter().map_eve_text(json.dumps(eve) + "\n", source="observation.jsonl")
                self.assertEqual((), result.parse_failures)
                self.assertEqual(1, len(result.observations))
                self.assertEqual(expected, result.observations[0].correlation["direction"])
                self.assert_schema_valid(result.observations[0].to_fact_draft())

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

    def test_config_outputs_form_and_deploy_template_are_verifiable(self) -> None:
        expected_paths = [
            "mode",
            "config.override_keys",
            "pcap-log.count",
            "pcap-log.enabled",
            "eve-log.outputs",
            "eve-log.alert.count",
            "eve-log.eve.count",
            "eve-log.alert.types",
            "eve-log.alert.filetype",
            "eve-log.alert.filename",
            "eve-log.eve.types",
            "eve-log.eve.filetype",
            "eve-log.eve.filename",
            "eve-log.filenames.distinct",
            "eve-log.enabled",
            "eve-log.community-id",
            "eve-log.community-id-seed",
            "app-layer.protocols.pgsql.enabled",
        ]
        verification = verify_suricata_config_file(FIXTURES / "suricata.yaml", expected_cid_seed=4919)
        self.assertTrue(verification.ok, verification.as_dict())
        self.assertEqual(expected_paths, [check.path for check in verification.checks])

        deploy = verify_suricata_config_file(DEPLOY_SURICATA_CONFIG, expected_cid_seed=4919)
        self.assertTrue(deploy.ok, deploy.as_dict())
        self.assertEqual(expected_paths, [check.path for check in deploy.checks])

    def test_config_eve_config_key_mapping_matches_suricata_808(self) -> None:
        canonical = set(SURICATA_EVE_NON_ALERT_TYPES)
        self.assertEqual(17, len(canonical))
        mapped = suricata_eve_config_keys()
        self.assertEqual(
            {SURICATA_EVE_CONFIG_KEY_MAP.get(name, name) for name in canonical},
            set(mapped),
        )
        for deprecated in ("ikev2", "fileinfo", "kerberos"):
            self.assertNotIn(deprecated, mapped)
        for real_key in ("files", "ike", "krb5", "http2"):
            self.assertIn(real_key, mapped)

    def test_config_dual_eve_validates_and_legacy_pcap_tuning_is_optional(self) -> None:
        deploy_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8")
        # The r3 deploy template intentionally has no pcap-log conditional/mode/
        # use-stream-depth fields; it must pass.
        self.assertNotIn("conditional:", deploy_text)
        self.assertNotIn("use-stream-depth:", deploy_text)
        verification = parse_suricata_config_text(deploy_text, source="deploy.yaml", expected_cid_seed=4919)
        self.assertTrue(verification.ok, verification.as_dict())
        self.assertEqual(
            sorted(suricata_eve_config_keys()),
            sorted(next(check.expected for check in verification.checks if check.path == "eve-log.eve.types")),
        )
        # Adding legacy pcap-log tuning fields does not change the result.
        with_legacy_pcap = deploy_text.replace(
            "  - pcap-log:\n",
            "  - pcap-log:\n      mode: multi\n      conditional: alerts\n      use-stream-depth: no\n",
            1,
        )
        self.assertTrue(
            parse_suricata_config_text(with_legacy_pcap, source="legacy-pcap.yaml", expected_cid_seed=4919).ok
        )

    def test_config_negative_shapes_and_drift_fail_closed(self) -> None:
        deploy_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8")

        def verifier_for(text: str):
            return parse_suricata_config_text(text, source="mutated.yaml", expected_cid_seed=4919)

        # Single EVE (alert only) no longer satisfies the dual-EVE contract.
        single_eve = verify_suricata_config(
            {
                "outputs": [
                    {
                        "eve-log": {
                            "enabled": "yes",
                            "community-id": "yes",
                            "community-id-seed": 4919,
                            "types": ["alert"],
                        }
                    },
                    {"pcap-log": {"enabled": "no"}},
                ]
            },
            expected_cid_seed=4919,
        )
        self.assertFalse(single_eve.ok)
        failure_paths = [check.path for check in single_eve.failures]
        self.assertIn("eve-log.outputs", failure_paths)
        self.assertIn("eve-log.eve.count", failure_paths)
        self.assertIn("eve-log.eve.types", failure_paths)

        # Missing alert socket (only the non-alert eve output remains).
        missing_alert = verify_suricata_config(
            {
                "outputs": [
                    {
                        "eve-log": {
                            "enabled": "yes",
                            "community-id": "yes",
                            "community-id-seed": 4919,
                            "types": sorted(suricata_eve_config_keys()),
                        }
                    },
                    {"pcap-log": {"enabled": "no"}},
                ]
            },
            expected_cid_seed=4919,
        )
        self.assertFalse(missing_alert.ok)
        self.assertIn("eve-log.alert.count", [check.path for check in missing_alert.failures])
        self.assertIn("eve-log.alert.types", [check.path for check in missing_alert.failures])

        # Alert socket mixing a non-alert type.
        alert_mixed = verify_suricata_config(
            {
                "outputs": [
                    {
                        "eve-log": {
                            "enabled": "yes",
                            "community-id": "yes",
                            "community-id-seed": 4919,
                            "types": ["alert", "tls"],
                        }
                    },
                    {
                        "eve-log": {
                            "enabled": "yes",
                            "community-id": "yes",
                            "community-id-seed": 4919,
                            "types": sorted(suricata_eve_config_keys()),
                        }
                    },
                    {"pcap-log": {"enabled": "no"}},
                ]
            },
            expected_cid_seed=4919,
        )
        self.assertFalse(alert_mixed.ok)
        self.assertIn("eve-log.alert.types", [check.path for check in alert_mixed.failures])

        # Third eve-log output block.
        third_eve = deploy_text.replace(
            "  - pcap-log:\n",
            "  - eve-log:\n      enabled: yes\n      community-id: true\n"
            "      community-id-seed: 4919\n      types: [stats]\n  - pcap-log:\n",
            1,
        )
        third = verifier_for(third_eve)
        self.assertFalse(third.ok)
        self.assertIn("eve-log.outputs", [check.path for check in third.failures])

        # Eve missing an item.
        missing_item = verifier_for(deploy_text.replace("        - tls\n", "", 1))
        self.assertFalse(missing_item.ok)
        self.assertEqual(["eve-log.eve.types"], [check.path for check in missing_item.failures])

        # Eve extra/unknown item (including numeric bitmask-style token).
        for extra in ("stats", "0x10000000"):
            extra_config = deploy_text.replace("        - tls\n", f"        - tls\n        - {extra}\n", 1)
            result = verifier_for(extra_config)
            self.assertFalse(result.ok, extra)
            self.assertEqual(["eve-log.eve.types"], [check.path for check in result.failures])
        # Alert leaking into the non-alert eve output produces a wrong shape.
        alert_in_eve = verifier_for(deploy_text.replace("        - tls\n", "        - tls\n        - alert\n", 1))
        self.assertFalse(alert_in_eve.ok)

        # Eve duplicate item.
        duplicate_item = verifier_for(deploy_text.replace("        - tls\n", "        - tls\n        - tls\n", 1))
        self.assertFalse(duplicate_item.ok)
        self.assertEqual(["eve-log.eve.types"], [check.path for check in duplicate_item.failures])

        # Config must use real Suricata 8.0.8 keys, not canonical/deprecated
        # manifest names (files/ike/krb5 are required; ikev2 is rejected).
        for real_key, bad_key in (("files", "fileinfo"), ("ike", "ikev2"), ("krb5", "kerberos")):
            bad = verifier_for(deploy_text.replace(f"        - {real_key}\n", f"        - {bad_key}\n", 1))
            self.assertFalse(bad.ok, bad_key)
            self.assertIn("eve-log.eve.types", [check.path for check in bad.failures])

        # Both EVE outputs must be Unix sockets, never local files, and must use
        # distinct socket paths.
        for name, old_text, new_text, want_path in (
            ("alert regular filetype", "      filetype: unix_stream\n", "      filetype: regular\n", "eve-log.alert.filetype"),
            ("eve json filename", "      filename: /run/xbits/sockets/suricata-01-eve.sock\n", "      filename: /var/log/suricata/eve.json\n", "eve-log.eve.filename"),
            ("duplicate socket filename", "      filename: /run/xbits/sockets/suricata-01-eve.sock\n", "      filename: /run/xbits/sockets/suricata-01-alert.sock\n", "eve-log.filenames.distinct"),
        ):
            result = verifier_for(deploy_text.replace(old_text, new_text, 1))
            self.assertFalse(result.ok, name)
            self.assertIn(want_path, [check.path for check in result.failures], name)

        # Top-level mode/include/direct-output override keys are rejected.
        for key, line in (
            ("mode", "mode: multi\n"),
            ("runmode", "runmode: single\n"),
            ("include", "include: hidden.yaml\n"),
            ("eve-log", "eve-log:\n  types: [alert]\n"),
        ):
            result = verifier_for(deploy_text.replace("---\n", "---\n" + line, 1))
            self.assertFalse(result.ok, key)
            self.assertIn("config.override_keys", [check.path for check in result.failures], key)
            if key == "mode":
                self.assertIn("mode", [check.path for check in result.failures])

        # pcap-log must be explicitly disabled.
        reenabled = verifier_for(deploy_text.replace("      enabled: no\n", "      enabled: yes\n", 1))
        self.assertFalse(reenabled.ok)
        self.assertIn("pcap-log.enabled", [check.path for check in reenabled.failures])
        missing_pcap_enabled = verifier_for(deploy_text.replace("      enabled: no\n", "", 1))
        self.assertFalse(missing_pcap_enabled.ok)
        self.assertIn("pcap-log.enabled", [check.path for check in missing_pcap_enabled.failures])
        missing_pcap_block = verifier_for(deploy_text[: deploy_text.index("  - pcap-log:")])
        self.assertFalse(missing_pcap_block.ok)
        self.assertIn("pcap-log.enabled", [check.path for check in missing_pcap_block.failures])

    def test_config_requires_enabled_eve_community_id_and_seed(self) -> None:
        base_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8").replace(
            "community-id: true", "community-id: false", 1
        )
        disabled_cid = parse_suricata_config_text(base_text, source="disabled-cid.yaml", expected_cid_seed=4919)
        self.assertEqual(["eve-log.community-id"], [check.path for check in disabled_cid.failures])

        missing_seed_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8").replace(
            "      community-id-seed: 4919\n", "", 1
        )
        missing_seed = parse_suricata_config_text(
            missing_seed_text, source="missing-seed.yaml", expected_cid_seed=4919
        )
        self.assertEqual(["eve-log.community-id-seed"], [check.path for check in missing_seed.failures])

        disabled_output_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8").replace(
            "      enabled: yes\n", "      enabled: no\n", 1
        )
        disabled_output = parse_suricata_config_text(
            disabled_output_text, source="disabled-output.yaml", expected_cid_seed=4919
        )
        self.assertEqual(["eve-log.enabled"], [check.path for check in disabled_output.failures])

    def test_config_logging_outputs_before_top_level_outputs_parses(self) -> None:
        deploy_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8")
        logging_first = deploy_text.replace(
            "---\n",
            "---\n"
            "logging:\n"
            "  outputs:\n"
            "    - pcap-log:\n"
            "        enabled: yes\n",
            1,
        )
        result = parse_suricata_config_text(logging_first, source="logging-first.yaml", expected_cid_seed=4919)
        self.assertTrue(result.ok, result.as_dict())
        reenabled_top = logging_first.replace("      enabled: no\n", "      enabled: yes\n", 1)
        failed = parse_suricata_config_text(reenabled_top, source="top-reenabled.yaml", expected_cid_seed=4919)
        self.assertFalse(failed.ok)
        self.assertIn("pcap-log.enabled", [check.path for check in failed.failures])

    def test_config_rejects_yaml_semantic_bypass_mutations(self) -> None:
        deploy_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8")

        def failures(text: str, expected: int | None = 4919) -> list[str]:
            result = parse_suricata_config_text(text, source="semantic-mutation.yaml", expected_cid_seed=expected)
            self.assertFalse(result.ok, result.as_dict())
            return [check.path for check in result.failures]

        # Whole root mapping indented two spaces still has top-level override keys.
        indented = "\n".join(
            ("  " + line if line and not line.startswith(("%YAML", "---")) else line)
            for line in deploy_text.split("\n")
        )
        self.assertTrue(parse_suricata_config_text(indented, source="indented.yaml", expected_cid_seed=4919).ok)
        # mode must also be indented with the rest of the root mapping.
        indented_override = "\n".join(
            ("  " + line if line and not line.startswith(("%YAML", "---")) else line)
            for line in deploy_text.replace("---\n", "---\nmode: multi\n", 1).split("\n")
        )
        self.assertIn("config.override_keys", failures(indented_override))

        # YAML escaped key resolves to include.
        escaped = deploy_text.replace("---\n", '---\n"incl\\u0075de": hidden.yaml\n', 1)
        self.assertIn("config.override_keys", failures(escaped))
        # YAML merge key carrying include.
        merged = deploy_text.replace("---\n", "---\nbase: &b\n  include: hidden.yaml\n<<: *b\n", 1)
        self.assertIn("config.override_keys", failures(merged))
        # Block-level pcap enabled yes cannot be masked by nested dummy.enabled no.
        nested = deploy_text.replace(
            "      enabled: no\n      filename: pcap",
            "      enabled: yes\n      filename: pcap",
            1,
        ).replace(
            "      filename: pcap.%n.%t.pcapng\n",
            "      filename: pcap.%n.%t.pcapng\n      dummy:\n        enabled: no\n",
            1,
        )
        self.assertIn("pcap-log.enabled", failures(nested))
        # Mapping-valued type entry is not a scalar alert token.
        mapped_alert = deploy_text.replace("        - alert\n", "        - alert:\n", 1)
        self.assertFalse(
            parse_suricata_config_text(mapped_alert, source="mapped-alert.yaml", expected_cid_seed=4919).ok
        )
        # Two EVE blocks must use the same seed even when expected seed is None.
        split_seed = deploy_text.replace(
            "community-id-seed: 4919\n      types:\n        - anomaly",
            "community-id-seed: 9999\n      types:\n        - anomaly",
            1,
        )
        self.assertIn("eve-log.community-id-seed", failures(split_seed))
        self.assertIn("eve-log.community-id-seed", failures(split_seed, expected=None))

    def test_config_requires_enabled_pgsql_app_layer_node(self) -> None:
        deploy_text = DEPLOY_SURICATA_CONFIG.read_text(encoding="utf-8")
        base = yaml.safe_load(deploy_text)
        missing = copy.deepcopy(base)
        missing.pop("app-layer", None)
        missing_result = verify_suricata_config(missing, expected_cid_seed=4919)
        self.assertFalse(missing_result.ok)
        self.assertIn(
            "app-layer.protocols.pgsql.enabled",
            [check.path for check in missing_result.failures],
        )
        disabled = copy.deepcopy(base)
        disabled["app-layer"]["protocols"]["pgsql"]["enabled"] = "no"
        disabled_result = verify_suricata_config(disabled, expected_cid_seed=4919)
        self.assertFalse(disabled_result.ok)
        self.assertIn(
            "app-layer.protocols.pgsql.enabled",
            [check.path for check in disabled_result.failures],
        )
        enabled = verify_suricata_config(base, expected_cid_seed=4919)
        self.assertTrue(enabled.ok, enabled.as_dict())

    def test_config_community_id_seed_must_match_expected_run_seed(self) -> None:
        mismatch = verify_suricata_config_file(FIXTURES / "suricata.yaml", expected_cid_seed=7)
        self.assertFalse(mismatch.ok)
        self.assertEqual(["eve-log.community-id-seed"], [check.path for check in mismatch.failures])
        self.assertEqual((7, 4919), (mismatch.failures[0].expected, mismatch.failures[0].actual))

        with self.assertRaisesRegex(ConfigVerificationError, "expected_cid_seed"):
            verify_suricata_config_file(FIXTURES / "suricata.yaml", expected_cid_seed=65536)

    def test_config_missing_file_is_fail_closed(self) -> None:
        with self.assertRaisesRegex(ConfigVerificationError, "cannot read Suricata configuration"):
            verify_suricata_config_file(FIXTURES / "does-not-exist.yaml", expected_cid_seed=4919)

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
