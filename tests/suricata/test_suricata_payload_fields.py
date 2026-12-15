from __future__ import annotations

import base64
import copy
import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from xbits_ntm.normalize import Normalizer
from xbits_ntm.normalize.registry import FrozenRegistry
from xbits_ntm.suricata import FieldAuthorityError, SuricataAdapter
from xbits_ntm.suricata.fields import (
    FieldRegistryIndex,
    parse_payload_slice,
)
from xbits_ntm.suricata.types import EveTimestamp, parse_eve_timestamp

from .contract_fixture import contract_identity, member_json
from .test_suricata_adapter import rule_index, run_context
from tests.normalize.support import CID_SEED, RUN_MARKER, ContractFixture

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL_PAYLOAD_EVE = FIXTURES / "real-suricata-8.0.8-payload-excerpt.jsonl"
CID_TEST = "1:AAAAAAAAAAAAAAAAAAAAAAAAAAA="
LOAD_SET_SHA = "08cb75ec2bab0aa66e9efe1da6ff60bb8015e5061729d442d8366d11da84ad4e"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def alert_eve(**overrides: object) -> dict:
    eve = {
        "timestamp": "2026-12-14T10:00:01.100000+0000",
        "flow_id": 123456789,
        "event_type": "alert",
        "src_ip": "10.0.0.10",
        "src_port": 54321,
        "dest_ip": "10.0.0.20",
        "dest_port": 443,
        "proto": "TCP",
        "community_id": CID_TEST,
        "direction": "to_server",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2000001,
            "rev": 3,
            "signature": "ET TEST TLS alert",
            "category": "Test",
            "severity": 2,
        },
        "flow": {
            "start": "2026-12-14T10:00:01.000000+0000",
            "end": "2026-12-14T10:00:01.050000+0000",
            "pkts_toserver": 2,
            "pkts_toclient": 1,
            "bytes_toserver": 120,
            "bytes_toclient": 60,
        },
    }
    eve.update(overrides)
    return eve


class SuricataPayloadFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = contract_identity()
        cls.module_schema = member_json("module-objects-v1.schema.json")
        cls.module_validator = Draft202012Validator(cls.module_schema)
        cls.normalize_contract = ContractFixture()
        cls.normalizer = Normalizer(
            cls.normalize_contract.bundle, run_marker=RUN_MARKER, cid_seed=CID_SEED
        )
        cls.registry = FrozenRegistry(cls.normalize_contract.bundle)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.normalize_contract.close()

    def adapter(self) -> SuricataAdapter:
        return SuricataAdapter(run_context(), self.contract, rule_index())

    def assert_schema_valid(self, value: dict) -> None:
        errors = sorted(self.module_validator.iter_errors(value), key=lambda error: list(error.path))
        self.assertEqual([], [error.message for error in errors])

    def map_one(self, eve: dict, *, source: str = "payload-test.jsonl"):
        line = json.dumps(eve, separators=(",", ":"))
        return self.adapter().map_eve_text(line + "\n", source=source)

    # -- real Suricata 8.0.8 EVE payload fixture ----------------------------

    def test_real_808_eve_payload_alert_maps_passive_slice_facts(self) -> None:
        result = self.adapter().map_eve(REAL_PAYLOAD_EVE)
        self.assertEqual((), result.parse_failures)
        self.assertEqual(2, len(result.signature_hits))
        self.assertEqual((), result.observations)
        hit = result.signature_hits[0]
        fields = hit.fields
        payload_bytes = b"xbits-icmp"
        self.assertEqual("present", fields["payload.origin"]["state"])
        self.assertEqual("eve", fields["payload.origin"]["value"])
        self.assertEqual("base64", fields["payload.encoding"]["value"])
        self.assertEqual(10, fields["payload.length"]["value"])
        self.assertEqual(10, fields["payload.declared_length"]["value"])
        self.assertEqual(10, fields["payload.printable_length"]["value"])
        self.assertEqual(0, fields["payload.offset"]["value"])
        self.assertEqual(0, fields["payload.stream"]["value"])
        self.assertIs(False, fields["payload.truncated"]["value"])
        self.assertIs(False, fields["payload.encrypted"]["value"])
        self.assertEqual("xbits-icmp", fields["payload.printable"]["value"])
        self.assertEqual(hashlib.sha256(payload_bytes).hexdigest(), fields["payload.sha256"]["value"])
        self.assertEqual("eve.payload:base64_decode_sha256", fields["payload.sha256"]["derivation_ref"])
        self.assertTrue(fields["payload.sha256"]["derived"])

        self.assertEqual(9000001, fields["signature.rule_id"]["value"])
        self.assertEqual("XBITS TEST ICMP", fields["signature.signature"]["value"])
        self.assertEqual("2026-12-13T16:09:45.000000+0000", fields["feature.eve_timestamp_raw"]["value"])
        self.assertEqual("+0000", fields["feature.eve_timestamp_offset"]["value"])
        self.assertEqual("alert", fields["feature.eve_event_type"]["value"])
        self.assertEqual(1, fields["feature.flow_pkts_toserver"]["value"])
        self.assertEqual(52, fields["feature.flow_bytes_toserver"]["value"])

        self.assertEqual("2026-12-13T16:09:45.000000Z", hit.observed_at["utc"])
        self.assertEqual("icmp", hit.correlation["tuple"]["protocol"])
        self.assertEqual("10.0.0.1", hit.correlation["tuple"]["src_ip"])
        self.assertEqual("192.0.2.2", hit.correlation["tuple"]["dst_ip"])
        self.assertIsNone(hit.correlation["tuple"]["src_port"])
        self.assertEqual("1:8u/NALV4FdtPxPibfvvGNyuJyi8=", hit.correlation["community_id"])
        self.assertEqual("L1", hit.correlation["level"])
        self.assertEqual("community_id_match", hit.correlation["level_reason"])
        self.assertEqual(hit.correlation["community_id"], hit.evidence_key["community_id"])
        self.assertEqual("281477287816828", hit.evidence_key["local_flow_id"])
        self.assertEqual("client_to_server", hit.evidence_key["direction"])
        self.assertEqual(
            {
                "start": "2026-12-13T16:09:45.000000Z",
                "end": "2026-12-13T16:09:45.000000Z",
            },
            hit.evidence_key["flow_time"],
        )
        self.assert_schema_valid(hit.to_fact_draft())

    def test_no_capture_or_evidence_authority_is_invented(self) -> None:
        result = self.adapter().map_eve(REAL_PAYLOAD_EVE)
        hit = result.signature_hits[0]
        self.assertFalse(any(name.startswith(("capture.", "evidence.")) for name in hit.fields))
        draft = hit.to_fact_draft()
        self.assertNotIn("capture", draft)
        self.assertNotIn("evidence_ref", draft)
        self.assertNotIn("pcap_sha256", json.dumps(draft))
        self.assertNotIn("pcap_suppressed", json.dumps(draft))
        index = FieldRegistryIndex(self.contract.field_registry, reason_registry=self.contract.reason_registry)
        with self.assertRaises(FieldAuthorityError):
            index.make_present("evidence.payload_level", "bounded_packet_window", "suricata")
        with self.assertRaises(FieldAuthorityError):
            index.make_present("capture.pcap_state", "pcap_suppressed", "suricata")

    # -- timestamp offset normalization ------------------------------------

    def test_eve_timestamp_parses_actual_offset_and_preserves_raw(self) -> None:
        cases = (
            ("2026-12-14T10:00:01.123456+0000", "+0000", "2026-12-14T10:00:01.123456Z"),
            ("2026-12-14T10:00:01.123456+0800", "+0800", "2026-12-14T02:00:01.123456Z"),
            ("2026-12-14T10:00:01.123456-0530", "-0530", "2026-12-14T15:30:01.123456Z"),
            ("2026-12-14T10:00:01.123456Z", "+0000", "2026-12-14T10:00:01.123456Z"),
        )
        for raw, offset, utc in cases:
            with self.subTest(raw=raw):
                parsed = parse_eve_timestamp(raw)
                self.assertIsInstance(parsed, EveTimestamp)
                self.assertEqual(raw, parsed.raw)
                self.assertEqual(offset, parsed.offset)
                self.assertEqual(utc, parsed.utc)
        with self.assertRaises(ValueError):
            parse_eve_timestamp("2026-12-14T10:00:01.123456")
        with self.assertRaises(ValueError):
            parse_eve_timestamp("")

    def test_alert_with_plus0800_is_normalized_to_utc_and_stats_wallclock_excluded(self) -> None:
        eve = alert_eve(
            timestamp="2026-12-14T18:00:01.123456+0800",
            flow={
                "start": "2026-12-14T18:00:01.000000+0800",
                "end": "2026-12-14T18:00:01.050000+0800",
            },
        )
        stats = {
            "timestamp": "2035-01-01T00:00:00.000000+0000",
            "event_type": "stats",
            "stats": {"capture": {"kernel_packets": 10, "kernel_drops": 0}},
        }
        text = json.dumps(stats) + "\n" + json.dumps(eve) + "\n"
        result = self.adapter().map_eve_text(text, source="offset-stats.jsonl")
        self.assertEqual((), result.parse_failures)
        self.assertEqual(1, result.ignored_lines)
        self.assertEqual(1, len(result.signature_hits))
        hit = result.signature_hits[0]
        self.assertEqual("2026-12-14T10:00:01.123456Z", hit.observed_at["utc"])
        self.assertEqual("2026-12-14T10:00:01.000000Z", hit.evidence_key["flow_time"]["start"])
        self.assertEqual("2026-12-14T18:00:01.123456+0800", hit.fields["feature.eve_timestamp_raw"]["value"])
        self.assertEqual("+0800", hit.fields["feature.eve_timestamp_offset"]["value"])
        self.assertNotIn("2035-01-01", json.dumps(hit.to_fact_draft()))

    def test_naive_or_missing_timestamp_is_a_mapping_failure(self) -> None:
        for label, overrides in (
            ("missing", {"timestamp": None}),
            ("naive", {"timestamp": "2026-12-14T10:00:01.123456"}),
        ):
            with self.subTest(label=label):
                eve = alert_eve()
                if overrides["timestamp"] is None:
                    eve.pop("timestamp")
                else:
                    eve.update(overrides)
                result = self.map_one(eve, source=f"{label}-timestamp.jsonl")
                self.assertEqual((), result.signature_hits)
                self.assertEqual(1, len(result.parse_failures))
                self.assertEqual("mapping", result.parse_failures[0].kind)

    # -- payload truncation / gap / malformed / encrypted ------------------

    def test_frame_payload_truncation_marks_flag_and_reason_codes(self) -> None:
        body = b"GET / HTTP/1.1\r\n"
        eve = alert_eve(
            frame={
                "complete": False,
                "direction": "to_server",
                "id": 7,
                "length": 32,
                "payload": _b64(body),
                "payload_printable": body.decode("ascii"),
                "stream_offset": 4096,
                "type": "http.request",
            }
        )
        eve.pop("flow", None)
        result = self.map_one(eve, source="frame-truncated.jsonl")
        self.assertEqual((), result.parse_failures)
        hit = result.signature_hits[0]
        fields = hit.fields
        self.assertEqual("frame", fields["payload.origin"]["value"])
        self.assertEqual(4096, fields["payload.offset"]["value"])
        self.assertEqual(len(body), fields["payload.length"]["value"])
        self.assertEqual(32, fields["payload.declared_length"]["value"])
        self.assertIs(True, fields["payload.truncated"]["value"])
        self.assertEqual("not_observed", fields["payload.sha256"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.sha256"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.printable"]["reason_code"])
        self.assert_schema_valid(hit.to_fact_draft())

    def test_stream_gap_marker_and_explicit_truncation_are_explicit(self) -> None:
        body = b"abc[12 bytes missing]def"
        eve = alert_eve(
            payload=_b64(body),
            payload_printable=body.decode("ascii"),
            payload_length=len(body),
            stream=1,
            # A gap marker is only accepted as a real stream gap when
            # corroborated by explicit/incomplete/length context (B3).
            payload_truncated=True,
        )
        slice_fact = parse_payload_slice(eve)
        self.assertTrue(slice_fact.truncated)
        self.assertEqual("stream_gap", slice_fact.truncation_reason)
        self.assertEqual(12, slice_fact.gap_bytes)

        result = self.map_one(eve, source="stream-gap.jsonl")
        hit = result.signature_hits[0]
        fields = hit.fields
        self.assertIs(True, fields["payload.truncated"]["value"])
        self.assertEqual(len(body), fields["payload.length"]["value"])
        self.assertEqual("not_observed", fields["payload.sha256"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.sha256"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.printable"]["reason_code"])
        # Top-level stream payload has no deterministic base offset in EVE.
        self.assertEqual("not_observed", fields["payload.offset"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.offset"]["reason_code"])

        explicit = alert_eve(
            payload=_b64(b"abc"),
            payload_length=3,
            stream=0,
            payload_truncated=True,
        )
        explicit_result = self.map_one(explicit, source="explicit-truncated.jsonl")
        explicit_fields = explicit_result.signature_hits[0].fields
        self.assertIs(True, explicit_fields["payload.truncated"]["value"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", explicit_fields["payload.sha256"]["reason_code"])

    def test_payload_length_mismatch_without_frame_flag_is_truncated(self) -> None:
        body = b"abcdefghij"
        eve = alert_eve(
            payload=_b64(body),
            payload_printable="abcdefghij",
            payload_length=64,
            stream=0,
        )
        hit = self.map_one(eve, source="length-mismatch.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertEqual(10, fields["payload.length"]["value"])
        self.assertEqual(64, fields["payload.declared_length"]["value"])
        self.assertIs(True, fields["payload.truncated"]["value"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", fields["payload.sha256"]["reason_code"])

    def test_encrypted_and_missing_payload_subfields_use_not_observed_reasons(self) -> None:
        ciphertext = b"\x16\x03\x03\x00\x20opaque-ciphertext"
        encrypted = alert_eve(
            tls={"sni": "example.test", "version": "TLSv1.3"},
            payload=_b64(ciphertext),
            payload_printable="opaque-ciphertext",
            payload_length=len(ciphertext),
            stream=1,
        )
        hit = self.map_one(encrypted, source="encrypted-payload.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertIs(True, fields["payload.encrypted"]["value"])
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_ENCRYPTED_CONTENT", fields["payload.printable"]["reason_code"])
        self.assertEqual(hashlib.sha256(ciphertext).hexdigest(), fields["payload.sha256"]["value"])
        self.assertNotIn("opaque-ciphertext", json.dumps(fields))
        self.assert_schema_valid(hit.to_fact_draft())

        partial = alert_eve(payload=_b64(b"only-bytes"), stream=0)
        partial_hit = self.map_one(partial, source="partial-payload.jsonl").signature_hits[0]
        partial_fields = partial_hit.fields
        self.assertEqual(10, partial_fields["payload.length"]["value"])
        self.assertEqual("not_observed", partial_fields["payload.declared_length"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", partial_fields["payload.declared_length"]["reason_code"])
        self.assertEqual("not_observed", partial_fields["payload.printable"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", partial_fields["payload.printable"]["reason_code"])
        self.assertEqual("not_observed", partial_fields["payload.printable_length"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", partial_fields["payload.printable_length"]["reason_code"])
        self.assertIs(False, partial_fields["payload.truncated"]["value"])
        self.assert_schema_valid(partial_hit.to_fact_draft())

    def test_malformed_base64_payload_is_not_observed_with_reason(self) -> None:
        eve = alert_eve(payload="not-base64!!!", payload_length=5, stream=0)
        result = self.map_one(eve, source="bad-base64.jsonl")
        self.assertEqual((), result.parse_failures)
        hit = result.signature_hits[0]
        fields = hit.fields
        self.assertEqual("present", fields["payload.origin"]["state"])
        # B2: declared_length is kept, but payload.length must not present it.
        self.assertEqual("not_observed", fields["payload.length"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.length"]["reason_code"])
        self.assertEqual(5, fields["payload.declared_length"]["value"])
        self.assertEqual("not_observed", fields["payload.encoding"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.encoding"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.sha256"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.sha256"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.printable"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable_length"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.printable_length"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.truncated"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.truncated"]["reason_code"])
        self.assert_schema_valid(hit.to_fact_draft())

    def test_payload_length_only_without_bytes_never_establishes_length_or_complete(self) -> None:
        eve = alert_eve(payload_length=64, stream=0)
        result = self.map_one(eve, source="length-only.jsonl")
        self.assertEqual((), result.parse_failures)
        hit = result.signature_hits[0]
        fields = hit.fields
        # B2: only declared_length survives; observed length and truncation
        # stay not_observed instead of asserting length=64/truncated=false.
        self.assertEqual(64, fields["payload.declared_length"]["value"])
        self.assertEqual("not_observed", fields["payload.length"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.length"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.encoding"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.encoding"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.sha256"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.sha256"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.printable"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.truncated"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.truncated"]["reason_code"])
        self.assert_schema_valid(hit.to_fact_draft())

    def test_frame_metadata_only_without_payload_or_complete_is_incomplete(self) -> None:
        # Real Suricata 8.0.8 TCP frame shape: type/id/direction/
        # stream_offset/length with no payload and no complete flag.
        eve = alert_eve(
            frame={
                "type": "tcp",
                "id": 1,
                "direction": "to_server",
                "stream_offset": 4096,
                "length": 1460,
            }
        )
        slice_fact = parse_payload_slice(eve)
        self.assertIsNone(slice_fact.length)
        self.assertEqual(1460, slice_fact.declared_length)
        self.assertEqual("not_observed", slice_fact.truncated_state)
        result = self.map_one(eve, source="frame-metadata-only.jsonl")
        self.assertEqual((), result.parse_failures)
        hit = result.signature_hits[0]
        fields = hit.fields
        self.assertEqual("frame", fields["payload.origin"]["value"])
        self.assertEqual(4096, fields["payload.offset"]["value"])
        # B1: frame.length is declared_length, never observed payload.length.
        self.assertEqual("not_observed", fields["payload.length"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", fields["payload.length"]["reason_code"]
        )
        self.assertEqual(1460, fields["payload.declared_length"]["value"])
        self.assertEqual("not_observed", fields["payload.truncated"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", fields["payload.truncated"]["reason_code"]
        )
        self.assertEqual("not_observed", fields["payload.sha256"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", fields["payload.sha256"]["reason_code"]
        )
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", fields["payload.printable"]["reason_code"]
        )
        self.assert_schema_valid(hit.to_fact_draft())

    def test_top_level_payload_survives_coexisting_frame_metadata(self) -> None:
        body = b"top-level-bytes"
        eve = alert_eve(
            payload=_b64(body),
            payload_printable=body.decode("ascii"),
            stream=0,
            frame={
                "type": "tcp",
                "id": 9,
                "direction": "to_server",
                "stream_offset": 4096,
                "length": 1460,
            },
        )
        result = self.map_one(eve, source="top-plus-frame.jsonl")
        self.assertEqual((), result.parse_failures)
        hit = result.signature_hits[0]
        fields = hit.fields
        # B1 negative: frame metadata must not shadow top-level payload bytes
        # or turn frame.length into payload.length/declared_length.
        self.assertEqual("eve", fields["payload.origin"]["value"])
        self.assertEqual(len(body), fields["payload.length"]["value"])
        self.assertEqual("not_observed", fields["payload.declared_length"]["state"])
        self.assertEqual("R_PAYLOAD_OFF", fields["payload.declared_length"]["reason_code"])
        self.assertEqual(
            hashlib.sha256(body).hexdigest(), fields["payload.sha256"]["value"]
        )
        self.assertEqual("top-level-bytes", fields["payload.printable"]["value"])
        self.assertIs(False, fields["payload.truncated"]["value"])
        self.assert_schema_valid(hit.to_fact_draft())

    def test_literal_gap_marker_in_complete_payload_is_not_a_stream_gap(self) -> None:
        body = b"docs say [12 bytes missing] here"
        for stream in (0, 1):
            with self.subTest(stream=stream):
                eve = alert_eve(
                    payload=_b64(body),
                    payload_printable=body.decode("ascii"),
                    payload_length=len(body),
                    stream=stream,
                )
                slice_fact = parse_payload_slice(eve)
                # B3: literal marker text alone cannot assert a real gap.
                self.assertFalse(slice_fact.truncated)
                self.assertIsNone(slice_fact.truncation_reason)
                self.assertIsNone(slice_fact.gap_bytes)
                hit = self.map_one(eve, source=f"literal-marker-{stream}.jsonl").signature_hits[0]
                fields = hit.fields
                self.assertIs(False, fields["payload.truncated"]["value"])
                self.assertEqual(
                    hashlib.sha256(body).hexdigest(),
                    fields["payload.sha256"]["value"],
                )
                self.assertEqual(
                    body.decode("ascii"), fields["payload.printable"]["value"]
                )
                self.assert_schema_valid(hit.to_fact_draft())

    def test_all_alerts_emit_canonical_signature_fields(self) -> None:
        # B4: even an alert with no payload slice carries canonical signature
        # fields; all_alert_fields is independent of payload presence.
        no_payload = alert_eve()
        hit = self.map_one(no_payload, source="no-payload-signature.jsonl").signature_hits[0]
        self.assertEqual(2000001, hit.fields["signature.rule_id"]["value"])
        self.assertEqual("ET TEST TLS alert", hit.fields["signature.signature"]["value"])

        missing_signature = alert_eve()
        missing_signature["alert"].pop("signature")
        missing_hit = self.map_one(
            missing_signature, source="missing-eve-signature.jsonl"
        ).signature_hits[0]
        self.assertEqual(2000001, missing_hit.fields["signature.rule_id"]["value"])
        # Must not backfill present from rule-library identity.message.
        self.assertEqual("not_observed", missing_hit.fields["signature.signature"]["state"])
        self.assertEqual(
            "R_ANALYZER_RECORD_MISSING",
            missing_hit.fields["signature.signature"]["reason_code"],
        )
        self.assertNotIn(
            "ET TEST TLS alert",
            json.dumps(missing_hit.fields["signature.signature"]),
        )
        self.assert_schema_valid(missing_hit.to_fact_draft())

        # Missing EVE signature_id is also not_observed in field projection.
        fields = self.adapter()._map_fields(
            no_payload, alert={"signature": "EVE only"}
        )
        self.assertEqual("not_observed", fields["signature.rule_id"]["state"])
        self.assertEqual(
            "R_ANALYZER_RECORD_MISSING", fields["signature.rule_id"]["reason_code"]
        )
        self.assertEqual("EVE only", fields["signature.signature"]["value"])

    def test_nested_capture_evidence_guard_fails_closed(self) -> None:
        adapter = self.adapter()
        base = adapter.map_eve(REAL_PAYLOAD_EVE).signature_hits[0].to_fact_draft()
        for label, mutate in (
            ("top-evidence", lambda d: d.__setitem__("evidence", {"x": 1})),
            ("nested-capture", lambda d: d["fields"].__setitem__("nested", {"capture": {}})),
            ("nested-pcap-suppressed", lambda d: d["raw_ref"].__setitem__("pcap_suppressed", True)),
            (
                "list-evidence-ref",
                lambda d: d["producer"].__setitem__("trace", [{"evidence_ref": "x"}]),
            ),
        ):
            with self.subTest(label=label):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                with self.assertRaises(FieldAuthorityError):
                    adapter._validate_draft(mutated)

    def test_stream_out_of_domain_values_are_malformed(self) -> None:
        eve = alert_eve(payload=_b64(b"abc"), payload_length=3, stream=2)
        slice_fact = parse_payload_slice(eve)
        self.assertTrue(slice_fact.malformed)
        self.assertIsNone(slice_fact.stream)
        hit = self.map_one(eve, source="stream-domain.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertEqual("not_observed", fields["payload.stream"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.stream"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.encoding"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.encoding"]["reason_code"])

    def test_empty_printable_and_utf8_printable_length_are_consistent(self) -> None:
        empty_printable = alert_eve(
            payload=_b64(b"abc"), payload_printable="", stream=1
        )
        hit = self.map_one(empty_printable, source="empty-printable.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", fields["payload.printable"]["reason_code"])
        self.assertEqual("not_observed", fields["payload.printable_length"]["state"])
        self.assertEqual(
            "R_MALFORMED_RECORD", fields["payload.printable_length"]["reason_code"]
        )

        text = "caf\u00e9"
        body = text.encode("utf-8")
        utf8 = alert_eve(
            payload=_b64(body),
            payload_printable=text,
            payload_length=len(body),
            stream=0,
        )
        utf8_hit = self.map_one(utf8, source="utf8-printable.jsonl").signature_hits[0]
        # Canonical printable_length counts UTF-8 bytes (5), not code points (4).
        self.assertEqual(len(body), utf8_hit.fields["payload.printable_length"]["value"])
        self.assertEqual(len(body), utf8_hit.fields["payload.length"]["value"])

    def test_large_complete_payload_keeps_hash_and_is_not_truncated(self) -> None:
        body = b"a" * 5000
        eve = alert_eve(
            payload=_b64(body),
            payload_printable=body.decode("ascii"),
            payload_length=len(body),
            stream=0,
        )
        hit = self.map_one(eve, source="large-payload.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertIs(False, fields["payload.truncated"]["value"])
        self.assertEqual(len(body), fields["payload.length"]["value"])
        self.assertEqual(5000, fields["payload.printable_length"]["value"])
        self.assertEqual(
            hashlib.sha256(body).hexdigest(), fields["payload.sha256"]["value"]
        )
        # Printable scalar is capped by field size limit, separately from
        # payload truncation; reason is field-size/object-truncated, not
        # R_REASSEMBLY_INCOMPLETE.
        self.assertEqual("not_observed", fields["payload.printable"]["state"])
        self.assertEqual("R_OBJECT_TRUNCATED", fields["payload.printable"]["reason_code"])
        self.assert_schema_valid(hit.to_fact_draft())

    def test_frozen_v061_boundary_and_in_memory_suricata_overlay(self) -> None:
        # The frozen v0.6.1 field/reason registries do not carry v0.7
        # signature.*/payload.* or R_ANALYZER_RECORD_MISSING; like the Z8/DB
        # overlays the adapter/FrozenRegistry overlay them in memory only.
        frozen_patterns = {
            entry["name_pattern"] for entry in self.contract.field_registry["fields"]
        }
        self.assertFalse(any("payload" in pattern for pattern in frozen_patterns))
        self.assertFalse(any("signature" in pattern for pattern in frozen_patterns))
        frozen_reason_codes = {
            entry["code"] for entry in self.contract.reason_registry["codes"]
        }
        self.assertNotIn("R_ANALYZER_RECORD_MISSING", frozen_reason_codes)
        overlay = FieldRegistryIndex(
            self.contract.field_registry, reason_registry=self.contract.reason_registry
        )
        self.assertEqual(
            "present",
            overlay.make_present("signature.rule_id", 2000001, "suricata")["state"],
        )
        self.assertEqual(
            "not_observed",
            overlay.make_nonpresent(
                "signature.signature",
                "not_observed",
                "suricata",
                "R_ANALYZER_RECORD_MISSING",
            )["state"],
        )
        self.assertEqual(
            "not_observed",
            overlay.make_nonpresent(
                "payload.printable",
                "not_observed",
                "suricata",
                "R_OBJECT_TRUNCATED",
            )["state"],
        )

    # -- canonical EVE protocol field names / unknown enums ----------------

    def test_http_dns_tls_fields_use_canonical_names_and_unknown_enum_reason(self) -> None:
        eve = alert_eve(
            http={
                "http_method": "POST",
                "hostname": "app.example.test",
                "url": "/submit",
                "http_user_agent": "curl/8.0",
                "status": 200,
                "protocol": "HTTP/1.1",
            },
            dns={"rrname": "example.test", "rrtype": "A", "rcode": "NOERROR"},
            tls={
                "sni": "example.test",
                "version": "TLSv9.9",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "established": True,
                "resumed": False,
                "subject": "CN=example.test",
            },
        )
        hit = self.map_one(eve, source="canonical-fields.jsonl").signature_hits[0]
        fields = hit.fields
        self.assertEqual("POST", fields["http.method"]["value"])
        self.assertEqual("app.example.test", fields["http.host"]["value"])
        self.assertEqual("/submit", fields["http.uri"]["value"])
        self.assertEqual("curl/8.0", fields["http.user_agent"]["value"])
        self.assertEqual(200, fields["http.status_code"]["value"])
        self.assertEqual("HTTP/1.1", fields["http.version"]["value"])
        self.assertNotIn("http.status", fields)
        self.assertEqual("example.test", fields["dns.query"]["value"])
        self.assertEqual("A", fields["dns.qtype_name"]["value"])
        self.assertEqual("NOERROR", fields["dns.rcode_name"]["value"])
        self.assertNotIn("dns.rrtype", fields)
        self.assertNotIn("dns.rcode", fields)
        self.assertEqual("not_observed", fields["tls.version"]["state"])
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", fields["tls.version"]["reason_code"])
        self.assertIs(True, fields["tls.established"]["value"])
        self.assertIs(False, fields["tls.resumed"]["value"])
        self.assertNotIn("tls.cert.subject", fields)
        self.assert_schema_valid(hit.to_fact_draft())

    def test_unknown_event_type_is_ignored_and_missing_alert_fields_fail_closed(self) -> None:
        unknown = {"timestamp": "2026-12-14T10:00:01.000000+0000", "event_type": "brand_new"}
        result = self.adapter().map_eve_text(json.dumps(unknown) + "\n", source="unknown-event.jsonl")
        self.assertEqual((), result.signature_hits)
        self.assertEqual((), result.observations)
        self.assertEqual(1, result.ignored_lines)

        for label, mutate in (
            ("missing-alert", lambda e: e.pop("alert")),
            ("missing-sid", lambda e: e["alert"].pop("signature_id")),
            ("missing-five-tuple", lambda e: e.pop("src_ip")),
        ):
            with self.subTest(label=label):
                eve = alert_eve()
                mutate(eve)
                result = self.map_one(eve, source=f"{label}.jsonl")
                self.assertEqual((), result.signature_hits)
                self.assertEqual(1, len(result.parse_failures))
                self.assertEqual("mapping", result.parse_failures[0].kind)

    # -- four states, reason registry, normalize wiring --------------------

    def test_four_states_and_active_reason_codes_are_registry_validated(self) -> None:
        index = FieldRegistryIndex(
            self.contract.field_registry, reason_registry=self.contract.reason_registry
        )
        present = index.make_present("payload.length", 10, "suricata")
        not_observed = index.make_nonpresent(
            "payload.sha256", "not_observed", "suricata", "R_REASSEMBLY_INCOMPLETE"
        )
        absent = index.make_nonpresent(
            "payload.offset", "absent", "suricata", "R_FIELD_STRUCTURALLY_ABSENT"
        )
        not_applicable = index.make_nonpresent(
            "payload.printable", "not_applicable", "suricata", "R_FIELD_NOT_APPLICABLE"
        )
        states = {
            "present": present,
            "not_observed": not_observed,
            "absent": absent,
            "not_applicable": not_applicable,
        }
        for expected_state, state in states.items():
            with self.subTest(state=expected_state):
                self.assertEqual(expected_state, state["state"])
                validated = self.registry.validate_field_state(
                    {
                        "present": "payload.length",
                        "not_observed": "payload.sha256",
                        "absent": "payload.offset",
                        "not_applicable": "payload.printable",
                    }[expected_state],
                    state,
                )
                self.assertEqual(expected_state, validated["state"])
        for code in (
            "R_PAYLOAD_OFF",
            "R_REASSEMBLY_INCOMPLETE",
            "R_ENCRYPTED_CONTENT",
            "R_MALFORMED_RECORD",
            "R_FIELD_ENUM_UNKNOWN",
            "R_ANALYZER_RECORD_MISSING",
        ):
            with self.subTest(code=code):
                state = index.make_nonpresent(
                    "payload.sha256",
                    "not_observed",
                    "suricata",
                    code,
                )
                self.assertEqual(code, state["reason_code"])
        for bad_code in ("R_FILE_CONTENT_DECISION_PENDING", "R_INVENTED_CODE"):
            with self.subTest(bad_code=bad_code):
                with self.assertRaises(FieldAuthorityError):
                    index.make_nonpresent("payload.sha256", "not_observed", "suricata", bad_code)
        # Reason whitelist checks field-state scope (not just code existence).
        with self.assertRaises(FieldAuthorityError):
            index.make_nonpresent(
                "payload.sha256", "not_observed", "suricata", "R_FIELD_STRUCTURALLY_ABSENT"
            )
        with self.assertRaises(FieldAuthorityError):
            index.make_nonpresent(
                "payload.sha256", "not_observed", "suricata", "R_FIELD_NOT_APPLICABLE"
            )

    def test_normalizer_accepts_suricata_payload_fields_and_reason_codes(self) -> None:
        truncated = alert_eve(
            event_type="http",
            payload=_b64(b"abc[4 bytes missing]def"),
            payload_printable="abc[4 bytes missing]def",
            payload_length=17,
            stream=1,
            payload_truncated=True,
            http={"http_method": "GET", "hostname": "app.example.test", "url": "/"},
        )
        result = self.map_one(truncated, source="normalize-http-payload.jsonl")
        self.assertEqual(1, len(result.observations))
        draft = result.observations[0].to_fact_draft()
        event = self.normalizer.normalize_draft(draft)
        self.normalizer.event_validator.validate(event)
        self.assertEqual("present", event["fields"]["payload.truncated"]["state"])
        self.assertIs(True, event["fields"]["payload.truncated"]["value"])
        self.assertEqual("not_observed", event["fields"]["payload.sha256"]["state"])
        self.assertEqual("R_REASSEMBLY_INCOMPLETE", event["fields"]["payload.sha256"]["reason_code"])
        self.assertEqual("GET", event["fields"]["http.method"]["value"])
        self.assertEqual("app.example.test", event["fields"]["http.host"]["value"])


if __name__ == "__main__":
    unittest.main()
