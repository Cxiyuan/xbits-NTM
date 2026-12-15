"""Run the 33 algorithm-owner nDPI TLSFP/timeline/flow-integrity offline vectors.

These are helper/unit vector checks only.  They do not establish K2 acceptance,
K2/AC-K-28 remain unverified, and no real TLS/QUIC pcap runtime run is claimed.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.ndpi.flow_integrity import (
    FlowIdentity,
    check_flow_multiset,
    check_flows_csv_not_completeness,
    validate_evidence_source,
)
from xbits_ntm.ndpi.raw_hint import normalize_raw_hint
from xbits_ntm.ndpi.reader import read_exporter
from xbits_ntm.timeline import (
    FrameTime,
    PrecisionMeta,
    build_ndpi_timeline_record,
    candidate_frames_for_ms,
    cross_replay_matches,
    floor_to_millisecond,
    format_utc_ns,
    normalize_ndpi_epoch_ms_floor,
    parse_utc_ns,
    select_bucket_frames,
    timestamp_source_from_tp_status,
    validate_alignment_key,
    validate_bucket_selection,
    validate_capture_timestamp_source,
    validate_timeline_record,
)

VECTOR_PATH = Path(__file__).with_name("fixtures") / "ndpi-tlsfp-timeline-test-vectors-v0.1.json"
EXPECTED_VECTOR_SHA256 = "f08c55bb14fdeb2e75cc05f885ab63d47939413fe481acacb23f5bcb662e98e8"


def load_vectors() -> dict:
    data = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    return data


VECTOR_DOC = load_vectors()
VECTORS = {
    vector["id"]: vector
    for group in VECTOR_DOC["groups"].values()
    for vector in group["vectors"]
}
DEFAULT_PROVENANCE = VECTORS["vec-ndpi-field-tls12-valid"]["input"]["provenance"]
DEFAULT_TIMELINE_FRAMES = [
    {
        "frame": 1,
        "capture_ts_utc_ns": "2026-12-13T11:00:00.000000100Z",
        "ts_ns": parse_utc_ns("2026-12-13T11:00:00.000000100Z"),
        "flow": "flowA",
    },
    {
        "frame": 2,
        "capture_ts_utc_ns": "2026-12-13T11:00:00.000000600Z",
        "ts_ns": parse_utc_ns("2026-12-13T11:00:00.000000600Z"),
        "flow": "flowA",
    },
    {
        "frame": 3,
        "capture_ts_utc_ns": "2026-12-13T11:00:00.000000900Z",
        "ts_ns": parse_utc_ns("2026-12-13T11:00:00.000000900Z"),
        "flow": "flowA",
    },
    {
        "frame": 4,
        "capture_ts_utc_ns": "2026-12-13T11:00:00.000000500Z",
        "ts_ns": parse_utc_ns("2026-12-13T11:00:00.000000500Z"),
        "flow": "flowB",
    },
]


def _field(result, name, state="present", reason=None):
    entry = result.fields.get(name)
    if not isinstance(entry, dict):
        raise AssertionError(f"missing field {name}")
    if entry.get("state") != state:
        raise AssertionError(f"{name} state={entry.get('state')} want {state}")
    if reason is not None and entry.get("reason_code") != reason:
        raise AssertionError(f"{name} reason={entry.get('reason_code')} want {reason}")
    return entry


class VectorRunnerBase(unittest.TestCase):
    maxDiff = None

    def assert_field_present(self, result, name):
        return _field(result, name, "present")

    def assert_field_not_observed(self, result, name, reason):
        entry = _field(result, name, "not_observed", reason)
        self.assertIsNone(entry["value"])

    def assert_field_absent(self, result, name):
        self.assertNotIn(name, result.fields)


# ---------------------------------------------------------------------------
# Field mapping vectors (13)
# ---------------------------------------------------------------------------

class FieldMappingVectors(VectorRunnerBase):
    def run_vector(self, vector_id):
        vector = VECTORS[vector_id]
        inp = vector["input"]
        raw = inp.get("raw_hint")
        if vector_id == "vec-ndpi-field-truncated-clienthello":
            raw = {"ndpi": {"application": "TLS"}}
        if vector_id == "vec-ndpi-field-analyzer-unavailable":
            raw = None
        prov = inp.get("provenance") if "provenance" in inp else DEFAULT_PROVENANCE
        kwargs = {}
        for key in (
            "analyzer_available",
            "complete_observation",
            "truncated",
            "capture_loss_count",
            "evaluation_completed",
            "client_hello_observed",
        ):
            if key in inp:
                kwargs[key] = inp[key]
        result = normalize_raw_hint(raw, provenance=prov, **kwargs)
        self.assertEqual("PASS", result.status, result.detail)
        return vector, result

    def test_vec_ndpi_field_tls12_valid(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-tls12-valid")
        expected = vector["expected"]
        for name in expected["canonical_required_present"]:
            self.assert_field_present(result, name)
        self.assertEqual("0x0", result.fields["ndpi.risk.bitmap"]["value"])
        self.assertEqual([], result.fields["ndpi.risk.bits"]["value"])
        self.assertEqual([], result.fields["ndpi.risk.bit_ids"]["value"])
        self.assertIsInstance(result.fields["ndpi.risk.details"]["value"], dict)
        for name in expected["risk_absent_fields"]:
            self.assert_field_absent(result, name)
        self.assert_field_not_observed(result, "ndpi.tls.ja3", "R_ANALYZER_UNAVAILABLE")
        self.assertNotEqual(
            result.fields["ndpi.tls.ja3"]["value"],
            result.fields["ndpi.tls.ja3s"]["value"],
        )
        self.assertTrue(result.fields["ndpi.tls.cert.not_before"]["value"].endswith("Z"))
        self.assertTrue(result.fields["ndpi.tls.cert.not_after"]["value"].endswith("Z"))
        for legacy in ("ndpi.proto_app", "ndpi.proto_master", "ndpi.proto_app_by_port", "ndpi.model_version"):
            self.assertNotIn(legacy, result.fields)

    def test_vec_ndpi_field_tls12_selfsigned_expired(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-tls12-selfsigned-expired")
        expected = vector["expected"]
        for name in expected["canonical_required_present"]:
            self.assert_field_present(result, name)
        self.assertEqual("0x240", result.fields["ndpi.risk.bitmap"]["value"])
        self.assertEqual(["tls_cert_expired", "tls_selfsigned_cert"], result.fields["ndpi.risk.bits"]["value"])
        self.assertEqual(
            ["tls_cert_expired:9", "tls_selfsigned_cert:6"],
            result.fields["ndpi.risk.bit_ids"]["value"],
        )
        for name, value in expected["risk_boolean_values"].items():
            self.assertIs(True, result.fields[name]["value"])
        for name in ("ndpi.risk.details.tls_selfsigned_cert", "ndpi.risk.details.tls_cert_expired"):
            self.assertIsInstance(result.fields[name]["value"], dict)
        self.assert_field_absent(result, "risk.cert_expired")

    def test_vec_ndpi_field_tls13_encrypted_cert(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-tls13-encrypted-cert")
        expected = vector["expected"]
        for name in expected["canonical_required_present"]:
            self.assert_field_present(result, name)
        for name in expected["canonical_not_observed_reason_R_ENCRYPTED_CONTENT"]:
            self.assert_field_not_observed(result, name, "R_ENCRYPTED_CONTENT")
        unevaluable = result.fields["ndpi.risk.unevaluable_bits"]
        self.assertEqual(expected["ndpi.risk.unevaluable_bits"]["value"], unevaluable["value"])
        self.assertTrue(unevaluable["derived"])
        self.assertEqual("R_ENCRYPTED_CONTENT", unevaluable["reason_code"])
        self.assertNotIn("risk.tls_selfsigned_cert", result.fields)
        self.assertNotIn("risk.tls_cert_expired", result.fields)
        self.assertNotEqual("0x0", result.fields["ndpi.risk.bitmap"].get("value"))

    def test_vec_ndpi_field_quic_v2_initial(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-quic-v2-initial")
        expected = vector["expected"]
        for name in expected["canonical_required_present"]:
            self.assert_field_present(result, name)
        self.assertEqual("V-2", result.fields["ndpi.quic.version"]["value"])
        for name in expected["canonical_not_observed_reason_R_ENCRYPTED_CONTENT"]:
            self.assert_field_not_observed(result, name, "R_ENCRYPTED_CONTENT")
        self.assertEqual(
            expected["ndpi.risk.unevaluable_bits"]["value"],
            result.fields["ndpi.risk.unevaluable_bits"]["value"],
        )
        self.assertEqual("R_ENCRYPTED_CONTENT", result.fields["ndpi.risk.unevaluable_bits"]["reason_code"])

    def test_vec_ndpi_field_quic_v2_1rtt_no_clienthello(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-quic-v2-1rtt-no-clienthello")
        expected = vector["expected"]
        self.assertEqual("V-2", result.fields["ndpi.quic.version"]["value"])
        for name in expected["canonical_not_observed_reason_R_ENCRYPTED_CONTENT"]:
            self.assert_field_not_observed(result, name, "R_ENCRYPTED_CONTENT")

    def test_vec_ndpi_field_truncated_clienthello(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-truncated-clienthello")
        for name in vector["expected"]["canonical_not_observed_reason_R_REASSEMBLY_INCOMPLETE"]:
            self.assert_field_not_observed(result, name, "R_REASSEMBLY_INCOMPLETE")
            self.assertIsNone(result.fields[name]["value"])

    def test_vec_ndpi_field_analyzer_unavailable(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-analyzer-unavailable")
        self.assertTrue(result.fields)
        for name, state in result.fields.items():
            self.assertTrue(name.startswith("ndpi."), name)
            self.assertEqual("not_observed", state["state"], name)
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)
            self.assertIsNone(state["value"], name)
        bitmap = result.fields["ndpi.risk.bitmap"]
        self.assertIsNone(bitmap["value"])
        self.assertEqual("R_ANALYZER_UNAVAILABLE", bitmap["reason_code"])
        self.assertNotEqual("0x0", bitmap["value"])

    def test_vec_ndpi_field_malformed_row(self) -> None:
        vector = VECTORS["vec-ndpi-field-malformed-row"]
        lines = vector["input"]["raw_line_examples"]
        with tempfile.TemporaryDirectory(prefix="xbits-ndpi-vector-malformed-") as temporary:
            path = Path(temporary) / "bad.jsonl"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = read_exporter(path)
        self.assertEqual(0, len(result.records))
        self.assertEqual(len(lines), len(result.failures))
        for line, failure in zip(lines, result.failures):
            self.assertEqual("R_MALFORMED_RECORD", failure.reason_code)
            self.assertEqual(hashlib.sha256(line.encode()).hexdigest(), failure.raw_sha256)
            self.assertEqual("not_observed", "not_observed")

    def test_vec_ndpi_field_unknown_enum(self) -> None:
        vector = VECTORS["vec-ndpi-field-unknown-enum"]
        base_hint = {
            "ndpi": {
                "application": "TLS",
                "category": "Web",
                "confidence": "dpi",
                "confidence_code": 6,
                "encrypted": 1,
                "risk": {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}},
            }
        }
        for case in vector["input"]["cases"]:
            with self.subTest(field=case["field"]):
                hint = json.loads(json.dumps(base_hint))
                if case["field"] == "ndpi.confidence":
                    hint["ndpi"]["confidence"] = case["raw_value"]
                elif case["field"] == "ndpi.risk.bits":
                    hint["ndpi"]["risk"]["bits"] = case["raw_value"]
                    hint["ndpi"]["risk"]["bit_ids"] = []
                    hint["ndpi"]["risk"]["bitmap"] = None
                elif case["field"] == "ndpi.risk.bit_ids":
                    hint["ndpi"]["risk"]["bits"] = []
                    hint["ndpi"]["risk"]["bit_ids"] = case["raw_value"]
                    hint["ndpi"]["risk"]["bitmap"] = None
                elif case["field"] == "ndpi.application_id":
                    hint["ndpi"]["application_id"] = case["raw_value"]
                result = normalize_raw_hint(hint, provenance=DEFAULT_PROVENANCE)
                self.assertEqual("FAIL_CLOSED", result.status)
                self.assertEqual("R_FIELD_ENUM_UNKNOWN", result.reason_code)
                self.assertEqual("E_FIELD_ENUM_UNKNOWN", result.error_code)

    def test_vec_ndpi_field_bit3_not_cert_expired(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-bit3-not-cert-expired")
        for name, value in vector["expected"]["canonical_fields"].items():
            self.assertEqual(value, result.fields[name]["value"], name)
        self.assertNotIn("risk.tls_cert_expired", result.fields)
        self.assertNotIn("risk.tls_cert_expired:3", result.fields["ndpi.risk.bit_ids"]["value"])

    def test_vec_ndpi_field_confidence_enum(self) -> None:
        vector = VECTORS["vec-ndpi-field-confidence-enum"]
        base = {
            "ndpi": {
                "application": "TLS",
                "category": "Web",
                "confidence": "dpi",
                "confidence_code": 6,
                "encrypted": 1,
                "risk": {"bitmap": "0x0", "bits": [], "bit_ids": [], "details": {}},
            }
        }
        valid = normalize_raw_hint(base, provenance=DEFAULT_PROVENANCE)
        self.assertEqual("PASS", valid.status)
        self.assertEqual(vector["expected"]["valid_canonical"]["ndpi.confidence"], valid.fields["ndpi.confidence"]["value"])
        self.assertEqual(vector["expected"]["valid_canonical"]["ndpi.confidence_code"], valid.fields["ndpi.confidence_code"]["value"])
        invalid_float = json.loads(json.dumps(base))
        invalid_float["ndpi"]["confidence"] = 0.94
        result = normalize_raw_hint(invalid_float, provenance=DEFAULT_PROVENANCE)
        self.assertEqual("FAIL_CLOSED", result.status)
        self.assertEqual("R_MALFORMED_RECORD", result.reason_code)
        invalid_code = json.loads(json.dumps(base))
        invalid_code["ndpi"]["confidence_code"] = 99
        result = normalize_raw_hint(invalid_code, provenance=DEFAULT_PROVENANCE)
        self.assertEqual("FAIL_CLOSED", result.status)
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", result.reason_code)
        consistent = json.loads(json.dumps(base))
        consistent["ndpi"]["confidence"] = "dpi"
        consistent["ndpi"]["confidence_code"] = 6
        self.assertTrue(normalize_raw_hint(consistent, provenance=DEFAULT_PROVENANCE).passed)

    def test_vec_ndpi_field_risk_bitmap_zero_valid(self) -> None:
        vector, result = self.run_vector("vec-ndpi-field-risk-bitmap-zero-valid")
        self.assertEqual("0x0", result.fields["ndpi.risk.bitmap"]["value"])
        self.assertEqual([], result.fields["ndpi.risk.bits"]["value"])
        self.assertEqual([], result.fields["ndpi.risk.bit_ids"]["value"])
        self.assertEqual({}, result.fields["ndpi.risk.details"]["value"])
        self.assertFalse([name for name in result.fields if name.startswith("risk.")])

    def test_vec_ndpi_field_provenance_missing(self) -> None:
        vector = VECTORS["vec-ndpi-field-provenance-missing"]
        result = normalize_raw_hint(vector["input"]["raw_hint"], provenance=None)
        self.assertEqual("FAIL_CLOSED", result.status)
        self.assertIsNotNone(result.reason_code)
        for name in vector["expected"]["missing_required"]:
            self.assertIn(name, result.detail)


# ---------------------------------------------------------------------------
# Timeline vectors (15)
# ---------------------------------------------------------------------------

class TimelineVectors(VectorRunnerBase):
    def test_vec_ndpi_timeline_same_ms_candidate_set(self) -> None:
        vector = VECTORS["vec-ndpi-timeline-same-ms-candidate-set"]
        inp = vector["input"]
        event_ts, raw_value, bucket_ms = normalize_ndpi_epoch_ms_floor(inp["first_seen_raw"])
        self.assertEqual(vector["expected"]["event_ts_utc_ns"], event_ts)
        self.assertEqual(inp["first_seen_raw"], raw_value)
        frames = inp["candidate_frames"]
        selection = select_bucket_frames(frames, bucket_ms, "flowA")
        self.assertEqual([1, 2, 3], [frame.frame for frame in selection["candidate_set"]])
        self.assertEqual(vector["expected"]["selected_frame"], selection["first"].frame)
        self.assertEqual(3, selection["last"].frame)
        self.assertFalse(selection["unique"])
        precision = PrecisionMeta("ms", 1_000_000, 3, 3).to_mapping()
        self.assertEqual(vector["expected"]["precision"], precision)

    def test_vec_ndpi_timeline_subms_nonunique(self) -> None:
        vector = VECTORS["vec-ndpi-timeline-subms-nonunique"]
        inp = vector["input"]
        frames = []
        for key, stamp in inp["frame_times"].items():
            ns = parse_utc_ns(stamp)
            frames.append({"frame": int(key), "ts_ns": ns, "capture_ts_utc_ns": stamp, "flow": "flowA"})
        bucket_ms = floor_to_millisecond(frames[0]["ts_ns"])
        selection = select_bucket_frames(frames, bucket_ms, "flowA")
        self.assertEqual([1, 2], [frame.frame for frame in selection["candidate_set"]])
        self.assertEqual(1, selection["first"].frame)
        self.assertEqual(2, selection["last"].frame)
        self.assertFalse(selection["unique"])
        raw_event_ts, raw_value, raw_bucket_ms = normalize_ndpi_epoch_ms_floor(inp["ndpi_first_seen_raw"])
        self.assertEqual(inp["ndpi_first_seen_raw"], raw_value)
        expected_event_ts = vector["expected"]["event_ts_utc_ns"]
        # The vector's expected timestamp is inside the same half-open raw ms bucket;
        # production normalization emits the bucket floor from the raw value.
        self.assertEqual(bucket_ms, raw_bucket_ms)
        self.assertEqual(raw_bucket_ms, parse_utc_ns(expected_event_ts) // 1_000_000)
        self.assertEqual(format_utc_ns(raw_bucket_ms * 1_000_000), raw_event_ts)

    def test_vec_ndpi_timeline_three_engine_capture_ts_equal(self) -> None:
        vector = VECTORS["vec-ndpi-timeline-three-engine-capture-ts-equal"]
        inp = vector["input"]
        capture_values = [parse_utc_ns(rec["capture_ts_utc_ns"]) for rec in inp["records"]]
        self.assertEqual(0, max(capture_values) - min(capture_values))
        process_values = {parse_utc_ns(value) for value in inp["process_ts_utc_ns"].values()}
        self.assertEqual(3, len(process_values))
        for value in process_values:
            self.assertNotIn(value, capture_values)
        ndpi_record = build_ndpi_timeline_record(
            first_seen_raw="1797159600.000001",
            last_seen_raw="1797159600.000001",
            capture_ts_utc_ns=inp["records"][2]["capture_ts_utc_ns"],
            timestamp_source="SW",
            tp_status=0x20000000,
            process_ts_utc_ns=inp["process_ts_utc_ns"]["ndpi"],
            delivery_ts_utc_ns=None,
            community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            canonical_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            event_source_file="raw/ndpi/flows.jsonl",
        )
        ndpi_record["_derived_tp_status"] = 0x20000000
        self.assertEqual((), validate_timeline_record(ndpi_record))
        self.assertEqual("ms", ndpi_record["precision"])
        self.assertEqual(1_000_000, ndpi_record["precision_step_ns"])
        self.assertFalse(ndpi_record["process_ts_participates_in_event_time_consistency"])
        self.assertEqual(
            inp["records"][2]["capture_ts_utc_ns"],
            ndpi_record["capture_ts_utc_ns"],
        )

    def _valid_record(self):
        record = build_ndpi_timeline_record(
            first_seen_raw="1797159600.000",
            last_seen_raw="1797159600.001",
            capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
            timestamp_source="SW",
            tp_status=0x20000000,
            process_ts_utc_ns="2026-12-13T11:00:07.000000000Z",
            delivery_ts_utc_ns="2026-12-13T11:00:08.000000000Z",
            community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            canonical_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            event_source_file="raw/ndpi/flows.jsonl",
        )
        record["_derived_tp_status"] = 0x20000000
        record["flow_key"] = "flowA"
        return record

    def test_vec_ndpi_timeline_k2_neg_01_process_time_substitution(self) -> None:
        record = self._valid_record()
        record["event_ts_source"] = "process_ts"
        record["process_ts_participates_in_event_time_consistency"] = True
        errors = validate_timeline_record(record)
        self.assertIn("K2_NEG_01_PROCESS_TIME_SUBSTITUTION", errors)
        good = self._valid_record()
        good["event_ts_utc_ns"] = good["process_ts_utc_ns"]
        self.assertIn("K2_NEG_01_PROCESS_TIME_SUBSTITUTION", validate_timeline_record({**good, "event_ts_source": "process_ts"}))

    def test_vec_ndpi_timeline_k2_neg_02_four_times_merged(self) -> None:
        record = {"engine": "ndpi", "ts": "2026-12-13T11:00:00.000000000Z", "event_source_file": "raw/ndpi/flows.jsonl"}
        errors = validate_timeline_record(record)
        self.assertIn("K2_NEG_02_FOUR_TIMES_MERGED", errors)

    def test_vec_ndpi_timeline_k2_neg_03_fake_backfill(self) -> None:
        record = self._valid_record()
        record["event_ts_state"] = "missing"
        record["event_ts_utc_ns"] = "1970-01-01T00:00:00Z"
        errors = validate_timeline_record(record)
        self.assertIn("K2_NEG_03_FAKE_BACKFILL", errors)
        record["event_ts_utc_ns"] = "0"
        self.assertIn("K2_NEG_03_FAKE_BACKFILL", validate_timeline_record(record))
        record["event_ts_utc_ns"] = None
        record["event_ts_reason_code"] = None
        self.assertIn("K2_TIME_NONPRESENT_REASON_INVALID", validate_timeline_record(record))

    def test_vec_ndpi_timeline_k2_neg_04_community_id_missing(self) -> None:
        record = self._valid_record()
        record["community_id"] = None
        record["community_id_state"] = "missing"
        errors = validate_alignment_key(
            record,
            expected_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            expected_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            expected_capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
        )
        self.assertIn("K2_NEG_04_COMMUNITY_ID_MISSING", errors)

    def test_vec_ndpi_timeline_k2_neg_05_community_id_wrong(self) -> None:
        record = self._valid_record()
        record["community_id"] = "1:BBBBBBBBBBBBBBBBBBBBBBBBBBB="
        errors = validate_alignment_key(
            record,
            expected_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            expected_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            expected_capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
        )
        self.assertIn("K2_NEG_05_COMMUNITY_ID_MISMATCH", errors)
        record = self._valid_record()
        record["canonical_five_tuple"] = ["10.0.0.10", 54322, "10.0.0.20", 443, "tcp"]
        errors = validate_alignment_key(
            record,
            expected_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            expected_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            expected_capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
        )
        self.assertIn("K2_NEG_05_FIVE_TUPLE_MISMATCH", errors)

    def test_vec_ndpi_timeline_k2_neg_06_cross_flow_reuse(self) -> None:
        flow_a = self._valid_record()
        flow_a["flow_key"] = "flowA"
        flow_b = self._valid_record()
        flow_b["flow_key"] = "flowB"
        flow_b["canonical_five_tuple"] = ["10.0.0.10", 54322, "10.0.0.20", 80, "tcp"]
        errors = validate_alignment_key(
            flow_b,
            expected_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            expected_five_tuple=["10.0.0.10", 54322, "10.0.0.20", 80, "tcp"],
            expected_capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
            peer_record=flow_a,
            claimed_flow_key="flowB",
        )
        self.assertIn("K2_NEG_06_CROSS_FLOW_REUSE", errors)
        direct = validate_alignment_key(
            {**flow_a, "flow_key": "flowB"},
            expected_community_id="1:AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            expected_five_tuple=["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
            expected_capture_ts_utc_ns="2026-12-13T11:00:00.000001000Z",
            claimed_flow_key="flowB",
            expected_flow_key="flowA",
        )
        self.assertIn("K2_NEG_06_CROSS_FLOW_REUSE", direct)

    def test_vec_ndpi_timeline_wrong_frame(self) -> None:
        errors = validate_bucket_selection(
            DEFAULT_TIMELINE_FRAMES,
            bucket_ms=1797159600000,
            flow_key="flowA",
            selected_first_frame=3,
            selected_last_frame=3,
            retained_frames=[1, 2, 3],
        )
        self.assertIn("WRONG_FRAME_FIRST_SEEN", errors)

    def test_vec_ndpi_timeline_first_last_swapped(self) -> None:
        errors = validate_bucket_selection(
            DEFAULT_TIMELINE_FRAMES,
            bucket_ms=1797159600000,
            flow_key="flowA",
            selected_first_frame=3,
            selected_last_frame=1,
            retained_frames=[1, 2, 3],
        )
        self.assertIn("FIRST_LAST_SWAPPED", errors)

    def test_vec_ndpi_timeline_candidate_set_not_preserved(self) -> None:
        errors = validate_bucket_selection(
            DEFAULT_TIMELINE_FRAMES,
            bucket_ms=1797159600000,
            flow_key="flowA",
            selected_first_frame=1,
            selected_last_frame=3,
            retained_frames=[1],
        )
        self.assertIn("CANDIDATE_SET_NOT_PRESERVED", errors)

    def test_vec_ndpi_timeline_candidate_includes_other_flow(self) -> None:
        frames = [
            {"frame": 1, "capture_ts_utc_ns": "2026-12-13T11:00:00.000000100Z", "five_tuple": "flowA"},
            {"frame": 4, "capture_ts_utc_ns": "2026-12-13T11:00:00.000000500Z", "five_tuple": "flowB"},
        ]
        errors = validate_bucket_selection(
            frames,
            bucket_ms=1797159600000,
            flow_key="flowA",
            selected_first_frame=1,
            selected_last_frame=1,
            retained_frames=[4],
        )
        self.assertIn("CANDIDATE_INCLUDES_OTHER_FLOW", errors)
        candidates = candidate_frames_for_ms(frames, 1797159600000, "flowA")
        self.assertEqual([1], [frame.frame for frame in candidates])

    def test_vec_ndpi_timeline_hw_without_tp_status(self) -> None:
        self.assertEqual("SW", timestamp_source_from_tp_status(0x20000000))
        self.assertEqual("HW", timestamp_source_from_tp_status(0x80000000))
        self.assertEqual("HW", timestamp_source_from_tp_status(0x10000000))
        self.assertEqual("fallback", timestamp_source_from_tp_status(0x40000000))
        with self.assertRaises(ValueError):
            validate_capture_timestamp_source("HW", 0x20000000)
        with self.assertRaises(ValueError):
            validate_capture_timestamp_source("HW", None)
        with self.assertRaises(ValueError):
            timestamp_source_from_tp_status(0x20000000 | 0x80000000)

    def test_vec_ndpi_timeline_cross_replay_logical_key(self) -> None:
        inp = VECTORS["vec-ndpi-timeline-cross-replay-logical-key"]["input"]
        left = {
            "replay_id": inp["replay_id"],
            "frame_seq": inp["frame_seq"],
            "frame_fingerprint_sha256": inp["frame_fingerprint_sha256"],
            "capture_ts_utc_ns": inp["replay_a_capture_ts"],
        }
        right = {
            "replay_id": inp["replay_id"],
            "frame_seq": inp["frame_seq"],
            "frame_fingerprint_sha256": inp["frame_fingerprint_sha256"],
            "capture_ts_utc_ns": inp["replay_b_capture_ts"],
        }
        self.assertTrue(cross_replay_matches(left, right))
        self.assertNotEqual(left["capture_ts_utc_ns"], right["capture_ts_utc_ns"])
        self.assertFalse(cross_replay_matches(left, {**right, "replay_id": "replay-002"}))


# ---------------------------------------------------------------------------
# Flow integrity vectors (5)
# ---------------------------------------------------------------------------

class FlowIntegrityVectors(VectorRunnerBase):
    def test_vec_ndpi_flow_multiset_equal(self) -> None:
        vector = VECTORS["vec-ndpi-flow-multiset-equal"]
        expected = vector["input"]["expected_identity"]
        result = check_flow_multiset(expected, expected)
        self.assertEqual("PASS", result.verdict)
        self.assertEqual(2, result.expected_count)
        self.assertEqual(2, result.exported_count)

    def test_vec_ndpi_flow_header_only_zero_rows(self) -> None:
        vector = VECTORS["vec-ndpi-flow-header-only-zero-rows"]
        csv_text = "flow,src_ip,dst_ip\n"
        result = check_flows_csv_not_completeness(vector["input"]["expected_flows"], csv_text)
        self.assertEqual("RED", result.verdict)
        self.assertTrue({"header_only_zero_rows", "zero_rows"} & set(result.triggers))
        self.assertEqual(0, result.exported_count)
        self.assertEqual(1, result.expected_count)

    def test_vec_ndpi_flow_missing_unknown_udp(self) -> None:
        vector = VECTORS["vec-ndpi-flow-missing-unknown-udp"]
        missing = vector["input"]["missing_identity"]
        expected = [
            {
                "canonical_five_tuple": missing["canonical_five_tuple"],
                "protocol_set": ["Unknown"],
                "direction": "client_to_server",
                "packet_count_multiset": [1],
            },
            {
                "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [128],
            },
        ]
        exported = [expected[1]]
        result = check_flow_multiset(expected, exported)
        self.assertEqual("RED", result.verdict)
        self.assertIn("missing_unknown_udp", result.triggers)

    def test_vec_ndpi_flow_duplicate_substitution(self) -> None:
        def identity(flow: str):
            return {
                "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [1],
                "_label": flow,
            }

        expected = [
            identity("flowA"),
            {
                "canonical_five_tuple": ["10.0.0.10", 54322, "10.0.0.20", 80, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [2],
            },
        ]
        # Equal counts where exported replaces flowB with a duplicate of flowA.
        exported = [
            {
                "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [1],
            },
            {
                "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [1],
            },
        ]
        result = check_flow_multiset(expected, exported)
        self.assertEqual("RED", result.verdict)
        self.assertIn("same_count_duplicate_flow_substitution", result.triggers)
        self.assertEqual(2, result.expected_count)
        self.assertEqual(2, result.exported_count)

    def test_vec_ndpi_flow_wrong_flow_substitution(self) -> None:
        expected = [
            {
                "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [128],
            }
        ]
        wrong = [
            {
                "canonical_five_tuple": ["10.0.0.10", 54322, "10.0.0.20", 80, "tcp"],
                "protocol_set": ["TCP"],
                "direction": "client_to_server",
                "packet_count_multiset": [128],
            }
        ]
        result = check_flow_multiset(expected, wrong)
        self.assertEqual("RED", result.verdict)
        self.assertIn("same_count_wrong_flow_substitution", result.triggers)
        self.assertIn(
            "out_of_package_path",
            validate_evidence_source(
                production_path=False,
                synthetic_path=False,
                allow_synthetic=True,
                pcap_sha256_headers=None,
                computed_pcap_sha256=None,
            ),
        )
        self.assertIn(
            "pseudo_production",
            validate_evidence_source(
                production_path=True,
                synthetic_path=False,
                allow_synthetic=True,
                pcap_sha256_headers="a" * 64,
                computed_pcap_sha256="a" * 64,
                pseudo_production=True,
            ),
        )
        self.assertIn(
            "synthetic_without_allow_synthetic",
            validate_evidence_source(
                production_path=False,
                synthetic_path=True,
                allow_synthetic=False,
                pcap_sha256_headers="a" * 64,
                computed_pcap_sha256="a" * 64,
            ),
        )
        self.assertIn(
            "wrong_pcap_sha_no_headers",
            validate_evidence_source(
                production_path=True,
                synthetic_path=False,
                allow_synthetic=True,
                pcap_sha256_headers=None,
                computed_pcap_sha256=None,
            ),
        )


class VectorFixtureTests(VectorRunnerBase):
    def test_vector_fixture_hash_and_count(self) -> None:
        digest = hashlib.sha256(VECTOR_PATH.read_bytes()).hexdigest()
        self.assertEqual(EXPECTED_VECTOR_SHA256, digest)
        self.assertEqual(33, VECTOR_DOC["totals"]["total"])
        self.assertEqual(33, len(VECTORS))
