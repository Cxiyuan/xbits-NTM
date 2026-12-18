from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.mapping import (
    build_event,
    build_fact_draft,
    cross_check_tls_value,
    emits_alert,
    validate_fact_draft,
)
from xbits_ntm.ndpi.model import Classification, ExporterRecord, RiskBit
from xbits_ntm.ndpi.raw_hint import PAYLOAD_SCHEMA_VERSION, normalize_raw_hint
from xbits_ntm.ndpi.reader import read_exporter
from xbits_ntm.normalize.normalizer import Normalizer
from xbits_ntm.ndpi.risk import (
    CONFIDENCE_ENUM,
    RISK_SHORTNAMES,
    UNEVALUABLE_CERT_RISK_BITS,
    risk_bitmap_hex,
)
from .support import ContractFixture, NDPI_FIXTURES, fixture_payloads

ROOT = Path(__file__).resolve().parents[2]
RUN_MARKER = "offline-m1-20261214"
CID_SEED = 4919


def make_record(payload: dict | None = None, index: int = 0) -> ExporterRecord:
    raw_payload = copy.deepcopy(fixture_payloads()[index] if payload is None else payload)
    line = json.dumps(raw_payload, separators=(",", ":"))
    return ExporterRecord.from_mapping(
        raw_payload,
        source_path="tests/ndpi/fixtures/exporter-basic.jsonl",
        record_line=index + 1,
        byte_offset=0,
        raw_sha256=hashlib.sha256(line.encode("utf-8")).hexdigest(),
    )


class Z8FieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def event(self, payload: dict | None = None) -> dict:
        return build_event(
            make_record(payload),
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
        )

    def test_confidence_enum_has_exactly_ten_names_and_no_float(self) -> None:
        self.assertEqual(
            [
                "unknown",
                "match_by_port",
                "nbpf",
                "dpi_partial",
                "dpi_partial_cache",
                "dpi_cache",
                "dpi",
                "match_by_ip",
                "dpi_aggressive",
                "custom_rule",
            ],
            [CONFIDENCE_ENUM[i] for i in range(10)],
        )
        event = self.event()
        self.assertEqual("present", event["fields"]["ndpi.confidence"]["state"])
        self.assertIsInstance(event["fields"]["ndpi.confidence"]["value"], str)
        self.assertEqual(6, event["fields"]["ndpi.confidence_code"]["value"])
        payload = fixture_payloads()[0]
        payload["ndpi"]["confidence"] = 0.94
        with self.assertRaisesRegex(NdpiAdapterError, "not a float"):
            make_record(payload)
        payload = fixture_payloads()[0]
        payload["ndpi"]["confidence"] = "future_confidence"
        with self.assertRaisesRegex(NdpiAdapterError, "E_FIELD_ENUM_UNKNOWN"):
            make_record(payload)
        payload = fixture_payloads()[0]
        payload["ndpi"]["confidence_code"] = 99
        with self.assertRaisesRegex(NdpiAdapterError, "E_FIELD_ENUM_UNKNOWN"):
            make_record(payload)

    def test_legacy_names_are_cleaned_without_dual_write(self) -> None:
        event = self.event()
        legacy = {
            "ndpi.proto_app",
            "ndpi.proto_master",
            "ndpi.proto_app_by_port",
            "ndpi.model_version",
            "ndpi.risk_bitmap_version",
            "ndpi.risk_bits",
            "ndpi.risk_bit_ids",
        }
        self.assertFalse(legacy & set(event["fields"]))
        self.assertIn("ndpi.application", event["fields"])
        self.assertIn("ndpi.master_protocol", event["fields"])
        self.assertIn("ndpi.protocol_by_port", event["fields"])
        self.assertIn("ndpi.risk.model_version", event["fields"])
        self.assertEqual("TLS", event["fields"]["ndpi.application"]["value"])
        draft = build_fact_draft(
            make_record(), self.contract.binding, run_marker=RUN_MARKER, cid_seed=CID_SEED
        )
        draft["fields"]["ndpi.proto_app"] = {
            "value": "TLS",
            "state": "present",
            "source": "ndpi",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        with self.assertRaisesRegex(NdpiAdapterError, "deprecated nDPI name"):
            validate_fact_draft(draft)

    def test_risk_bit_numbers_and_shortnames_match_ndpi_6(self) -> None:
        self.assertEqual("rce", RISK_SHORTNAMES[3])
        self.assertEqual("tls_cert_expired", RISK_SHORTNAMES[9])
        self.assertEqual("0x240", risk_bitmap_hex([6, 9]))
        self.assertEqual(59, len(RISK_SHORTNAMES))
        payload = fixture_payloads()[0]
        payload["ndpi"]["risk"] = {
            "bitmap": "0x8",
            "bitmap_version": "ndpi-6.0-59bit",
            "model_version": "ndpi-6.0-review",
            "bits": ["rce"],
            "bit_ids": ["rce:3"],
            "details": {"rce": {"severity": "SEVERE"}},
        }
        event = self.event(payload)
        self.assertTrue(event["fields"]["risk.rce"]["value"])
        self.assertNotIn("ndpi.risk.rce", event["fields"])
        self.assertEqual("0x8", event["fields"]["ndpi.risk.bitmap"]["value"])
        self.assertEqual(["rce"], event["fields"]["ndpi.risk.bits"]["value"])
        self.assertEqual(["rce:3"], event["fields"]["ndpi.risk.bit_ids"]["value"])
        self.assertNotIn("risk.tls_cert_expired", event["fields"])
        wrong = fixture_payloads()[0]
        wrong["ndpi"]["risk"] = {
            "bitmap": "0x8",
            "bitmap_version": "ndpi-6.0-59bit",
            "model_version": "ndpi-6.0-review",
            "bits": ["tls_cert_expired"],
            "bit_ids": ["tls_cert_expired:3"],
            "details": {},
        }
        with self.assertRaisesRegex(NdpiAdapterError, "E_FIELD_ENUM_UNKNOWN"):
            make_record(wrong)
        unknown = fixture_payloads()[0]
        unknown["ndpi"]["risk"] = {
            "bitmap": "0x200",
            "bitmap_version": "ndpi-6.0-59bit",
            "model_version": "ndpi-6.0-review",
            "bits": ["future_risk_shortname"],
            "bit_ids": ["future_risk_shortname:9"],
            "details": {},
        }
        with self.assertRaisesRegex(NdpiAdapterError, "E_FIELD_ENUM_UNKNOWN"):
            make_record(unknown)

    def test_risk_hit_boolean_details_and_evidence_separated(self) -> None:
        event = self.event()
        hit = event["fields"]["risk.tls_cert_expired"]
        self.assertEqual({"value": True, "state": "present", "source": "ndpi", "derived": False, "reason_code": None, "loss_window_pct": None}, hit)
        details = event["fields"]["ndpi.risk.details.tls_cert_expired"]
        self.assertEqual("present", details["state"])
        self.assertIsInstance(details["value"], dict)
        self.assertEqual("HIGH", details["value"]["severity"])
        self.assertEqual("notAfter<utc", details["value"]["evidence"])
        self.assertIsInstance(event["fields"]["ndpi.risk.details"]["value"], dict)
        self.assertNotIn("ndpi.risk.tls_cert_expired", event["fields"])

    def test_risk_bitmap_zero_only_when_evaluated_and_not_when_unavailable(self) -> None:
        no_risk = fixture_payloads()[1]
        no_risk["ndpi"]["risk"] = {
            "bitmap": "0x0", "bitmap_version": "ndpi-6.0-59bit", "model_version": "ndpi-6.0-review",
            "bits": [], "bit_ids": [], "details": {},
        }
        event = self.event(no_risk)
        self.assertEqual("0x0", event["fields"]["ndpi.risk.bitmap"]["value"])
        self.assertEqual([], event["fields"]["ndpi.risk.bits"]["value"])
        self.assertEqual([], event["fields"]["ndpi.risk.bit_ids"]["value"])
        self.assertEqual({}, event["fields"]["ndpi.risk.details"]["value"])
        unavailable = fixture_payloads()[0]
        unavailable["analyzer_available"] = False
        unavailable["ndpi"] = {}
        event = self.event(unavailable)
        bitmap = event["fields"]["ndpi.risk.bitmap"]
        self.assertEqual("not_observed", bitmap["state"])
        self.assertIsNone(bitmap["value"])
        self.assertEqual("R_ANALYZER_UNAVAILABLE", bitmap["reason_code"])
        self.assertNotEqual("0x0", bitmap["value"])
        for name, state in event["fields"].items():
            self.assertTrue(name.startswith("ndpi."), name)
            self.assertEqual("not_observed", state["state"], name)
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)
        missing_eval = fixture_payloads()[0]
        del missing_eval["ndpi"]["risk"]
        event = self.event(missing_eval)
        self.assertEqual("not_observed", event["fields"]["ndpi.risk.bitmap"]["state"])
        self.assertEqual("R_ANALYZER_UNAVAILABLE", event["fields"]["ndpi.risk.bitmap"]["reason_code"])


    def test_canonical_tls_fields_follow_frozen_sources(self) -> None:
        event = self.event()
        fields = event["fields"]
        self.assertEqual("0123456789abcdef0123456789abcdef", fields["tls.ja3s"]["value"])
        self.assertEqual("t12d1309h2_0123456789ab_abcdef012345", fields["tls.ja4"]["value"])
        self.assertEqual(["h2", "http/1.1"], fields["tls.client_alpns"]["value"])
        self.assertEqual("h2", fields["tls.negotiated_alpn"]["value"])
        self.assertEqual("not_observed", fields["tls.ja3"]["state"])
        self.assertEqual("R_ANALYZER_UNAVAILABLE", fields["tls.ja3"]["reason_code"])
        self.assertNotIn("tls.server_alpns", fields)
        self.assertNotIn("tls.next_protocol", fields)

    def test_tls13_and_quic_unevaluable_certificate_bits_not_clean(self) -> None:
        self.assertEqual((6, 9, 10, 29, 32, 41), UNEVALUABLE_CERT_RISK_BITS)
        payload = fixture_payloads()[0]
        payload["ndpi"]["tls"] = {"version": "TLSv1.3", "sni": "tls13.example.test", "advertised_alpns": ["h2"]}
        payload["ndpi"]["risk"] = {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}}
        event = self.event(payload)
        unevaluable = event["fields"]["ndpi.risk.unevaluable_bits"]
        self.assertEqual(list(UNEVALUABLE_CERT_RISK_BITS), unevaluable["value"])
        self.assertTrue(unevaluable["derived"])
        self.assertEqual("R_ENCRYPTED_CONTENT", unevaluable["reason_code"])
        self.assertIn("R_ENCRYPTED_CONTENT", event["health"]["reason_codes"])
        for name in (
            "ndpi.tls.cert.subject",
            "ndpi.tls.cert.issuer",
            "ndpi.tls.cert.not_before",
            "ndpi.tls.cert.not_after",
            "ndpi.tls.cert.sha1_fingerprint",
            "ndpi.tls.negotiated_alpn",
        ):
            self.assertEqual("not_observed", event["fields"][name]["state"], name)
            self.assertEqual("R_ENCRYPTED_CONTENT", event["fields"][name]["reason_code"], name)
        self.assertNotIn("risk.tls_selfsigned_cert", event["fields"])
        self.assertNotIn("risk.tls_cert_expired", event["fields"])
        ech_like = fixture_payloads()[0]
        ech_like["ndpi"]["tls"] = {"version": "TLSv1.3", "advertised_alpns": ["h2"]}
        ech_like["ndpi"]["risk"] = {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}}
        ech_event = self.event(ech_like)
        self.assertEqual("not_observed", ech_event["fields"]["ndpi.tls.sni"]["state"])
        self.assertEqual("R_ENCRYPTED_CONTENT", ech_event["fields"]["ndpi.tls.sni"]["reason_code"])
        self.assertEqual("not_observed", ech_event["fields"]["ndpi.tls.ech"]["state"])
        self.assertEqual("R_ANALYZER_UNAVAILABLE", ech_event["fields"]["ndpi.tls.ech"]["reason_code"])
        quic = fixture_payloads()[0]
        quic["ndpi"]["application"] = "QUIC"
        quic["ndpi"]["master_protocol"] = "QUIC"
        quic["ndpi"]["quic"] = {"version": "V-2"}
        quic["ndpi"]["tls"] = {"sni": "quic-v2.example.test", "advertised_alpns": ["h3"], "ja4": "q13d0312h3_55b375c5d22e_c1c2c3d4e5f6"}
        quic["ndpi"]["risk"] = {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}}
        event = self.event(quic)
        self.assertEqual("V-2", event["fields"]["ndpi.quic.version"]["value"])
        self.assertEqual(list(UNEVALUABLE_CERT_RISK_BITS), event["fields"]["ndpi.risk.unevaluable_bits"]["value"])

    def test_unavailable_capability_fields_always_not_observed(self) -> None:
        event = self.event()
        for name in ("ndpi.tls.ja3", "ndpi.tls.ja4s", "ndpi.tls.ja4_raw", "ndpi.tls.ech"):
            state = event["fields"][name]
            self.assertEqual("not_observed", state["state"], name)
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)
        self.assertEqual("0123456789abcdef0123456789abcdef", event["fields"]["ndpi.tls.ja3s"]["value"])
        self.assertEqual("t12d1309h2_0123456789ab_abcdef012345", event["fields"]["ndpi.tls.ja4"]["value"])
        # Even if a producer fabricates JA3/JA4S/JA4R/ECH, the adapter refuses them.
        raw = normalize_raw_hint(
            {
                "ndpi": {
                    "application": "TLS",
                    "tls": {"version": "TLSv1.2", "ja3": "deadbeef", "ja4s": "fake", "ja4_raw": "fake", "ech": True, "ja3s": "abc", "ja4": "def"}
                },
                "provenance": fixture_payloads()[0]["provenance"],
            }
        )
        self.assertTrue(raw.passed)
        for name in ("ndpi.tls.ja3", "ndpi.tls.ja4s", "ndpi.tls.ja4_raw", "ndpi.tls.ech"):
            self.assertEqual("not_observed", raw.fields[name]["state"], name)
            self.assertEqual("R_ANALYZER_UNAVAILABLE", raw.fields[name]["reason_code"], name)

    def test_empty_client_alpns_is_absent_not_present(self) -> None:
        payload = copy.deepcopy(fixture_payloads()[0])
        payload["ndpi"]["tls"]["advertised_alpns"] = []
        event = self.event(payload)
        state = event["fields"]["tls.client_alpns"]
        self.assertEqual("absent", state["state"])
        self.assertEqual("R_FIELD_STRUCTURALLY_ABSENT", state["reason_code"])
        self.assertIsNone(state["value"])

    def test_tls_authority_cross_check_preserves_both_divergent_values(self) -> None:
        event = self.event()
        self.assertFalse(emits_alert(event))
        check = cross_check_tls_value(
            "tls.ja4",
            authoritative_source="zeek",
            authoritative_value="zeek-ja4-value",
            ndpi_value=event["fields"]["ndpi.tls.ja4"]["value"],
        )
        payload = check.to_mapping()
        self.assertTrue(check.divergent)
        self.assertFalse(check.finding_emitted)
        self.assertFalse(check.alert_emitted)
        self.assertEqual("zeek-ja4-value", payload["authoritative"]["value"])
        self.assertEqual(event["fields"]["ndpi.tls.ja4"]["value"], payload["ndpi"]["value"])
        self.assertTrue(payload["preserved_both"])
        agree = cross_check_tls_value(
            "tls.ja4",
            authoritative_source="suricata",
            authoritative_value="same",
            ndpi_value="same",
        )
        self.assertTrue(agree.agreement)
        self.assertFalse(agree.divergent)
        with self.assertRaisesRegex(NdpiAdapterError, "E_AUTHORITY_CONFLICT"):
            cross_check_tls_value(
                "tls.ja4",
                authoritative_source="ndpi",
                authoritative_value="a",
                ndpi_value="a",
            )

    def test_malformed_reader_row_retains_raw_sha_and_reason(self) -> None:
        lines = ["{\"flow_id\": 1, \"src_ip\": \"192.0.2.1\"", "{\"ndpi\": {\"application\": \"TLS\"} trailing}"]
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-malformed-") as temporary:
            path = Path(temporary) / "bad.jsonl"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = read_exporter(path)
        self.assertEqual(0, len(result.records))
        self.assertEqual(2, len(result.failures))
        for line, failure in zip(lines, result.failures):
            self.assertEqual("R_MALFORMED_RECORD", failure.reason_code)
            self.assertEqual(hashlib.sha256(line.encode()).hexdigest(), failure.raw_sha256)
            self.assertEqual("R_MALFORMED_RECORD", failure.to_mapping()["reason_code"])


    def test_legacy_input_names_and_old_record_shape_are_rejected(self) -> None:
        old_shape = {
            "instance_id": "ndpi-1",
            "local_flow_id": "ndpi-flow-1",
            "tuple": {"src_ip": "192.0.2.10", "src_port": 40000, "dst_ip": "198.51.100.20", "dst_port": 443, "protocol": "tcp"},
            "direction": "client_to_server",
            "observed_at": {
                "start": "2026-12-14T00:00:00.000001Z",
                "end": "2026-12-14T00:00:00.000002Z",
                "utc": "2026-12-14T00:00:00.000003Z",
                "monotonic_ns": 1,
                "clock_offset_ms": 0.0,
            },
            "classification": {
                "proto_master": "TLS", "proto_app": "TLS", "proto_app_by_port": "TLS",
                "category": "Web", "confidence": "dpi", "encrypted": 1,
            },
            "risk_bits": [],
        }
        with self.assertRaisesRegex(NdpiAdapterError, "legacy ExporterRecord shape"):
            make_record(old_shape)
        payload = fixture_payloads()[0]
        payload["ndpi"]["proto_app"] = "TLS"
        with self.assertRaisesRegex(NdpiAdapterError, "legacy nDPI field names"):
            make_record(payload)
        payload = fixture_payloads()[0]
        payload["ndpi"]["model_version"] = "ndpi-6.0-review"
        with self.assertRaisesRegex(NdpiAdapterError, "legacy nDPI field names"):
            make_record(payload)

    def test_tls13_event_normalizes_through_probe_layer_with_encrypted_reason(self) -> None:
        payload = fixture_payloads()[0]
        payload["ndpi"]["tls"] = {"version": "TLSv1.3", "sni": "tls13.example.test", "advertised_alpns": ["h2"]}
        payload["ndpi"]["risk"] = {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}}
        draft = build_fact_draft(
            make_record(payload),
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        normalizer = Normalizer(self.contract.bundle, run_marker=RUN_MARKER, cid_seed=CID_SEED)
        event = normalizer.normalize_draft(draft)
        self.assertEqual(list(UNEVALUABLE_CERT_RISK_BITS), event["fields"]["ndpi.risk.unevaluable_bits"]["value"])
        self.assertEqual("R_ENCRYPTED_CONTENT", event["fields"]["ndpi.risk.unevaluable_bits"]["reason_code"])
        self.assertIn("R_ENCRYPTED_CONTENT", event["health"]["reason_codes"])
        self.assertEqual("not_observed", event["fields"]["ndpi.tls.cert.subject"]["state"])
        self.assertEqual("R_ENCRYPTED_CONTENT", event["fields"]["ndpi.tls.cert.subject"]["reason_code"])


    def test_payload_schema_version_stays_v6_and_risk_alias_is_not_emitted(self) -> None:
        self.assertEqual("ndpi.json.v6", PAYLOAD_SCHEMA_VERSION)
        source = (ROOT / "poc" / "xbits-ndpi-exporter" / "xbits_ndpi_exporter.c").read_text(encoding="utf-8")
        self.assertNotIn("ndpi.json.v7", source)
        self.assertNotIn("ndpi.json.v7", (ROOT / "src" / "xbits_ntm" / "ndpi" / "raw_hint.py").read_text(encoding="utf-8"))
        fixture = fixture_payloads()[0]
        self.assertEqual(1, fixture["flow_id"])
        for key in ("src_ip", "dest_ip", "src_port", "dst_port", "proto", "first_seen", "last_seen", "ndpi", "provenance"):
            self.assertIn(key, fixture)
        for legacy in ("classification", "tuple", "observed_at", "risk_bits"):
            self.assertNotIn(legacy, fixture)
        event = self.event()
        self.assertIn("risk.tls_cert_expired", event["fields"])
        self.assertNotIn("ndpi.risk.tls_cert_expired", event["fields"])
        self.assertNotIn("ndpi.risk.rce", event["fields"])

    def test_timeline_and_flow_helpers_are_marked_unverified_k2_tools(self) -> None:
        timeline_text = (ROOT / "src" / "xbits_ntm" / "timeline.py").read_text(encoding="utf-8")
        flow_text = (ROOT / "src" / "xbits_ntm" / "ndpi" / "flow_integrity.py").read_text(encoding="utf-8")
        for text in (timeline_text, flow_text):
            self.assertIn("HELPER/TOOL ONLY", text)
            self.assertIn("K2", text)
            self.assertIn("AC-K-28 remains unverified", text)

    def test_exporter_source_uses_shortnames_and_has_no_hardcoded_provenance(self) -> None:
        source = (ROOT / "poc" / "xbits-ndpi-exporter" / "xbits_ndpi_exporter.c").read_text(encoding="utf-8")
        self.assertNotIn("ndpi_risk2str", source)
        self.assertNotIn("ndpi_risk2code", source)
        self.assertNotIn("ndpi-6.0-review", source)
        self.assertNotIn("ndpi-6.0-59bit", source)
        self.assertNotIn("cert_expired", source)
        self.assertIn("ndpi_risk_shortnames", source)
        self.assertIn("ndpi_risk2severity", source)
        self.assertIn("ndpi_risk2score", source)
        for env_name in (
            "XBITS_NDPI_BINARY_SHA256",
            "XBITS_NDPI_CONFIG_SHA256",
            "XBITS_EXPORTER_BINARY_SHA256",
            "XBITS_EXPORTER_CONFIG_SHA256",
            "XBITS_LICENSE_MODE",
            "XBITS_LICENSE_SHA256",
            "XBITS_RISK_BITMAP_VERSION",
            "XBITS_MODEL_VERSION",
        ):
            self.assertIn(env_name, source)
        self.assertIn('"encrypted\\":%s', source)
        self.assertIn("ndpi_quic_version2str", source)
        self.assertIn("ndpi_ssl_version2str", source)
        self.assertIn("first_seen\\\":%.3f", source)
        self.assertIn("time_precision", source)
