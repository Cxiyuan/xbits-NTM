"""D4 unified normalization/timeline coverage (r3 + r3.1 K2).

These tests exercise D4 additions only; the base nDPI Z8/timeline vectors
landed in PR #57 remain in tests/ndpi.  Offline helper tests never claim
K2/AC-K-28 runtime acceptance.
"""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from xbits_ntm.normalize.identity import derive_alignment_key_from_event
from xbits_ntm.db.common import ANALYZER_COMPONENTS
from xbits_ntm.db.session import build_uid_session
from xbits_ntm.normalize.normalizer import Normalizer
from xbits_ntm.normalize.registry import (
    ConfigSnapshot,
    FIELD_SOURCES,
    apply_config_snapshot_to_provenance,
    canonical_field_name,
    normalize_engine_field_states,
    resolve_config_snapshot,
)
from xbits_ntm.ndpi.mapping import build_fact_draft
from xbits_ntm.ndpi.raw_hint import normalize_raw_hint
from xbits_ntm.timeline import (
    TIMELINE_ACTIVE_REASON_CODES,
    TIMELINE_RETIRED_REASON_CODES,
    build_engine_timeline_record,
    build_ndpi_timeline_record,
    candidate_frames_for_ms,
    floor_to_millisecond,
    is_excluded_stats_wallclock,
    parse_utc_ns,
    resolve_bucket_disambiguation,
    timestamp_source_from_tp_status,
    validate_alignment_key,
    validate_bucket_selection,
    validate_capture_timestamp_source,
    validate_record_path,
    validate_timeline_record,
)

from tests.ndpi.test_mapping import make_record

from .support import CID_SEED, RUN_MARKER, ContractFixture, observation_draft

ROOT = Path(__file__).resolve().parents[2]
VECTOR_PATH = ROOT / "tests" / "ndpi" / "fixtures" / "ndpi-tlsfp-timeline-test-vectors-v0.1.json"
EXPECTED_VECTOR_SHA256 = "f08c55bb14fdeb2e75cc05f885ab63d47939413fe481acacb23f5bcb662e98e8"
CANONICAL_A = "1:AAAAAAAAAAAAAAAAAAAAAAAAAAA="
CANONICAL_B = "1:BBBBBBBBBBBBBBBBBBBBBBBBBBB="
CAPTURE_TS = "2026-12-13T11:00:00.000001000Z"
FIVE_TUPLE = ["10.0.0.10", 54321, "10.0.0.20", 443, "tcp"]


def load_vectors() -> dict:
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def vector_by_id(vectors: dict, vector_id: str) -> dict:
    for group in vectors["groups"].values():
        for vector in group["vectors"]:
            if vector["id"] == vector_id:
                return vector
    raise AssertionError(f"missing vector {vector_id}")


class D4TimelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        import hashlib

        raw = VECTOR_PATH.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == EXPECTED_VECTOR_SHA256
        cls.vectors = load_vectors()
        cls.contract = ContractFixture()
        cls.normalizer = Normalizer(
            cls.contract.bundle, run_marker=RUN_MARKER, cid_seed=CID_SEED
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def _valid_record(self, **overrides):
        kwargs = dict(
            first_seen_raw="1797159600.000",
            last_seen_raw="1797159600.001",
            capture_ts_utc_ns=CAPTURE_TS,
            timestamp_source="SW",
            tp_status=0x20000000,
            process_ts_utc_ns="2026-12-13T11:00:07.000000000Z",
            delivery_ts_utc_ns="2026-12-13T11:00:08.000000000Z",
            community_id=CANONICAL_A,
            canonical_five_tuple=FIVE_TUPLE,
            event_source_file="raw/ndpi/flows_k.json",
        )
        kwargs.update(overrides)
        return build_ndpi_timeline_record(**kwargs)

    def _db_draft(
        self,
        protocol: str,
        fields: dict,
        health_reasons: list[str] | tuple[str, ...] = (),
    ) -> dict:
        draft = copy.deepcopy(observation_draft())
        draft["event_kind"] = "protocol_observation"
        draft["producer"] = {
            "engine": "zeek",
            "engine_version": "9.0.2",
            "instance_id": "zeek-1",
            "binary_sha256": "1" * 64,
            "config_sha256": "2" * 64,
        }
        draft["correlation"]["community_id_source"] = "zeek_policy"
        draft["correlation"]["instance_id"] = "zeek-1"
        draft["fields"] = copy.deepcopy(fields)
        draft["db_session"] = build_uid_session(
            engine_id="zeek-1",
            capture_scope_id="scope-1",
            analyzer_component=ANALYZER_COMPONENTS[protocol],
            analyzer_version="test-1",
            zeek_uid="C1234567890abcdef",
            session_start_ts_ns=100,
        )
        draft["health"]["reason_codes"] = list(health_reasons)
        return draft

    def test_event_v1_envelope_keeps_no_timeline_fields(self) -> None:
        event = self.normalizer.normalize_draft(observation_draft())
        self.contract.validator.validate_event(event)
        required = set(self.contract.bundle.schemas["event"]["required"])
        self.assertEqual(required, set(event))
        timeline_fields = {
            "capture_ts",
            "capture_ts_utc_ns",
            "capture_ts_state",
            "timestamp_source",
            "tp_status",
            "precision",
            "event_ts",
            "event_ts_utc_ns",
            "process_ts_utc_ns",
            "delivery_ts_utc_ns",
            "alignment_key",
        }
        self.assertFalse(timeline_fields & set(event))
        self.assertFalse(timeline_fields & set(event["fields"]))

    def test_four_times_split_and_capture_ts_authoritative_across_engines(self) -> None:
        vector = vector_by_id(
            self.vectors, "vec-ndpi-timeline-three-engine-capture-ts-equal"
        )
        inputs = vector["input"]
        capture_ns = [
            parse_utc_ns(record["capture_ts_utc_ns"]) for record in inputs["records"]
        ]
        self.assertEqual(0, max(capture_ns) - min(capture_ns))
        records = {
            "ndpi": build_engine_timeline_record(
                engine="ndpi",
                event_raw="1797159600.000001",
                capture_ts_utc_ns=inputs["records"][2]["capture_ts_utc_ns"],
                timestamp_source="SW",
                tp_status=0x20000000,
                process_ts_utc_ns=inputs["process_ts_utc_ns"]["ndpi"],
                delivery_ts_utc_ns="2026-12-13T11:00:08.000000000Z",
                community_id=CANONICAL_A,
                canonical_five_tuple=FIVE_TUPLE,
                event_source_file="raw/ndpi/flows_k.json",
            ),
            "suricata": build_engine_timeline_record(
                engine="suricata",
                event_raw="2026-12-13T19:00:00.000001+0800",
                capture_ts_utc_ns=inputs["records"][0]["capture_ts_utc_ns"],
                timestamp_source="SW",
                tp_status=0x20000000,
                process_ts_utc_ns=inputs["process_ts_utc_ns"]["suricata"],
                delivery_ts_utc_ns="2026-12-13T11:00:09.000000000Z",
                community_id=CANONICAL_A,
                canonical_five_tuple=FIVE_TUPLE,
                event_source_file="raw/suricata/eve.json",
            ),
            "zeek": build_engine_timeline_record(
                engine="zeek",
                event_raw="1797159600.000001",
                capture_ts_utc_ns=inputs["records"][1]["capture_ts_utc_ns"],
                timestamp_source="SW",
                tp_status=0x20000000,
                process_ts_utc_ns=inputs["process_ts_utc_ns"]["zeek"],
                delivery_ts_utc_ns="2026-12-13T11:00:10.000000000Z",
                community_id=CANONICAL_A,
                canonical_five_tuple=FIVE_TUPLE,
                event_source_file="raw/zeek/conn.log",
            ),
        }
        for engine, record in records.items():
            with self.subTest(engine=engine):
                self.assertEqual((), validate_timeline_record(record))
                self.assertEqual(CAPTURE_TS, record["capture_ts_utc_ns"])
                self.assertEqual("present", record["capture_ts_state"])
                self.assertFalse(record["process_ts_participates_in_event_time_consistency"])
                self.assertNotEqual(record["process_ts_utc_ns"], record["capture_ts_utc_ns"])
                self.assertNotEqual(record["delivery_ts_utc_ns"], record["capture_ts_utc_ns"])
                self.assertNotIn(record["event_ts_source"], {"process_ts", "delivery_ts"})
        self.assertEqual(
            "2026-12-13T11:00:00.000000000Z", records["ndpi"]["event_ts_utc_ns"]
        )
        self.assertEqual("ms", records["ndpi"]["precision"])
        self.assertEqual(1_000_000, records["ndpi"]["precision_step_ns"])
        self.assertEqual("us", records["suricata"]["precision"])
        self.assertEqual("us", records["zeek"]["precision"])
        self.assertEqual(
            "2026-12-13T11:00:00.000001000Z",
            records["suricata"]["event_ts_utc_ns"],
        )
        self.assertEqual("+0800", records["suricata"]["event_raw_offset"])
        self.assertNotEqual(
            records["ndpi"]["event_ts_utc_ns"], records["ndpi"]["capture_ts_utc_ns"]
        )

    def test_timestamp_source_tp_status_strict_binding(self) -> None:
        record = self._valid_record()
        self.assertEqual(0x20000000, record["tp_status"])
        self.assertEqual((), validate_timeline_record(record))
        with self.assertRaises(ValueError):
            validate_capture_timestamp_source("HW", 0x20000000)
        with self.assertRaises(ValueError):
            validate_capture_timestamp_source("HW", None)
        conflicting = self._valid_record(timestamp_source="HW", tp_status=0x80000000)
        self.assertEqual("HW", conflicting["timestamp_source"])
        bad = dict(record)
        bad["timestamp_source"] = "HW"
        self.assertTrue(
            any(e.startswith("K2_TIMESTAMP_SOURCE_INVALID") for e in validate_timeline_record(bad))
        )
        missing_tp = dict(record)
        del missing_tp["tp_status"]
        self.assertIn("K3_TP_STATUS_MISSING", validate_timeline_record(missing_tp))
        missing_source = dict(record)
        del missing_source["timestamp_source"]
        self.assertIn("K3_TIMESTAMP_SOURCE_MISSING", validate_timeline_record(missing_source))
        conflict_bits = dict(record)
        conflict_bits["tp_status"] = 0x20000000 | 0x80000000
        self.assertTrue(
            any(
                "conflicting tp_status" in error
                for error in validate_timeline_record(conflict_bits)
            )
        )

    def test_non_present_times_are_null_with_active_reasons(self) -> None:
        record = self._valid_record(
            first_seen_raw=None,
            last_seen_raw=None,
            capture_ts_utc_ns=None,
            process_ts_utc_ns=None,
            delivery_ts_utc_ns=None,
            community_id=None,
        )
        self.assertEqual((), validate_timeline_record(record))
        for label in ("event", "capture", "process", "delivery"):
            state = record[f"{label}_ts_state"]
            self.assertNotEqual("present", state)
            self.assertIsNone(record[f"{label}_ts_utc_ns"])
            self.assertIn(record[f"{label}_ts_reason_code"], TIMELINE_ACTIVE_REASON_CODES)
        self.assertTrue(
            TIMELINE_ACTIVE_REASON_CODES.isdisjoint(TIMELINE_RETIRED_REASON_CODES)
        )

        backfill = self._valid_record()
        backfill["event_ts_state"] = "missing"
        backfill["event_ts_utc_ns"] = "1970-01-01T00:00:00Z"
        self.assertIn("K2_NEG_03_FAKE_BACKFILL", validate_timeline_record(backfill))
        backfill["event_ts_utc_ns"] = "0"
        self.assertIn("K2_NEG_03_FAKE_BACKFILL", validate_timeline_record(backfill))
        retired = self._valid_record()
        retired["process_ts_state"] = "missing"
        retired["process_ts_utc_ns"] = None
        retired["process_ts_reason_code"] = "R_HEADER_REDACTION_FAILED"
        self.assertIn(
            "K2_TIME_NONPRESENT_REASON_INVALID", validate_timeline_record(retired)
        )
        retired["process_ts_reason_code"] = "R_FILE_CONTENT_DECISION_PENDING"
        self.assertIn(
            "K2_TIME_NONPRESENT_REASON_INVALID", validate_timeline_record(retired)
        )

    def test_stats_wallclock_is_excluded_from_event_time_consistency(self) -> None:
        record = self._valid_record()
        self.assertTrue(is_excluded_stats_wallclock("suricata.stats.timestamp"))
        self.assertTrue(is_excluded_stats_wallclock("zeek.packet_filter.ts"))
        self.assertFalse(is_excluded_stats_wallclock("ndpi_first_seen_ms_floor"))
        for key, value in (
            ("event_ts_source", "suricata.stats.timestamp"),
            ("capture_ts_source", "zeek.packet_filter.ts"),
        ):
            mutated = dict(record)
            mutated[key] = value
            self.assertIn("K2_NEG_STATS_WALLCLOCK", validate_timeline_record(mutated))

    def test_ndpi_ms_floor_half_open_bucket_candidate_disambiguation(self) -> None:
        vector = vector_by_id(self.vectors, "vec-ndpi-timeline-same-ms-candidate-set")
        inp = vector["input"]
        frames = copy.deepcopy(inp["candidate_frames"])
        for index, frame in enumerate(frames):
            frame["frame_fingerprint_sha256"] = f"{index + 1:064x}"
        bucket_ms = floor_to_millisecond(parse_utc_ns(frames[0]["capture_ts_utc_ns"]))
        resolved = resolve_bucket_disambiguation(
            frames, bucket_ms, "flowA", replay_id="replay-1"
        )
        self.assertEqual([1, 2, 3], [item["frame"] for item in resolved["candidate_set"]])
        self.assertEqual(1, resolved["first"]["frame"])
        self.assertEqual(3, resolved["last"]["frame"])
        self.assertFalse(resolved["unique"])
        self.assertTrue(all(item.get("replay_id") == "replay-1" for item in resolved["candidate_set"]))
        self.assertTrue(
            all(item.get("frame_fingerprint_sha256") for item in resolved["candidate_set"])
        )
        boundary = [
            {
                "frame": 10,
                "ts_ns": bucket_ms * 1_000_000,
                "flow": "flowA",
            },
            {
                "frame": 11,
                "ts_ns": (bucket_ms + 1) * 1_000_000,
                "flow": "flowA",
            },
        ]
        self.assertEqual(
            [10],
            [frame.frame for frame in candidate_frames_for_ms(boundary, bucket_ms, "flowA")],
        )
        record = build_ndpi_timeline_record(
            first_seen_raw=inp["first_seen_raw"],
            last_seen_raw=inp["first_seen_raw"],
            capture_ts_utc_ns=frames[0]["capture_ts_utc_ns"],
            timestamp_source="SW",
            tp_status=0x20000000,
            community_id=CANONICAL_A,
            canonical_five_tuple=FIVE_TUPLE,
            event_source_file="raw/ndpi/flows_k.json",
            candidate_frames=frames,
            flow_key="flowA",
            replay_id="replay-1",
        )
        self.assertEqual((), validate_timeline_record(record))
        self.assertEqual([1, 2, 3], [item["frame"] for item in record["candidate_set"]])
        self.assertFalse(record["candidate_set_unique"])
        self.assertEqual(1, record["first_candidate"]["frame"])
        self.assertEqual(3, record["last_candidate"]["frame"])
        leak = copy.deepcopy(record)
        leak["candidate_set"].append(
            {
                "frame": 4,
                "ts_ns": parse_utc_ns(frames[0]["capture_ts_utc_ns"]),
                "flow": "flowB",
            }
        )
        self.assertIn("CANDIDATE_INCLUDES_OTHER_FLOW", validate_timeline_record(leak))

        self.assertIn(
            "WRONG_FRAME_FIRST_SEEN",
            validate_bucket_selection(
                frames,
                bucket_ms=bucket_ms,
                flow_key="flowA",
                selected_first_frame=3,
                selected_last_frame=3,
                retained_frames=[1, 2, 3],
            ),
        )
        self.assertIn(
            "FIRST_LAST_SWAPPED",
            validate_bucket_selection(
                frames,
                bucket_ms=bucket_ms,
                flow_key="flowA",
                selected_first_frame=3,
                selected_last_frame=1,
                retained_frames=[1, 2, 3],
            ),
        )
        self.assertIn(
            "CANDIDATE_SET_NOT_PRESERVED",
            validate_bucket_selection(
                frames,
                bucket_ms=bucket_ms,
                flow_key="flowA",
                selected_first_frame=1,
                selected_last_frame=3,
                retained_frames=[1],
            ),
        )

        subms = vector_by_id(self.vectors, "vec-ndpi-timeline-subms-nonunique")
        sub_frames = [
            {
                "frame": int(key),
                "ts_ns": parse_utc_ns(stamp),
                "capture_ts_utc_ns": stamp,
                "flow": "flowA",
            }
            for key, stamp in subms["input"]["frame_times"].items()
        ]
        sub_bucket = floor_to_millisecond(sub_frames[0]["ts_ns"])
        selection = resolve_bucket_disambiguation(sub_frames, sub_bucket, "flowA")
        self.assertEqual([1, 2], [item["frame"] for item in selection["candidate_set"]])
        self.assertFalse(selection["unique"])

    def test_alignment_key_is_derived_from_three_keys_not_event_fields(self) -> None:
        event = self.normalizer.normalize_draft(observation_draft())
        tuple_value = event["correlation"]["tuple"]
        five_tuple = [
            tuple_value["src_ip"],
            tuple_value["src_port"],
            tuple_value["dst_ip"],
            tuple_value["dst_port"],
            tuple_value["protocol"],
        ]
        record = self._valid_record(
            community_id=event["correlation"]["community_id"],
            canonical_five_tuple=five_tuple,
        )
        derived = derive_alignment_key_from_event(event, record)
        self.assertEqual("derived_not_event_field", derived["alignment_authority"])
        self.assertEqual(
            derived["key"],
            [
                event["correlation"]["community_id"],
                CAPTURE_TS,
                five_tuple,
            ],
        )
        self.assertNotIn("alignment_key", event)
        self.assertNotIn("capture_ts_utc_ns", event)
        self.assertEqual(
            (),
            validate_alignment_key(
                record,
                expected_community_id=derived["community_id"],
                expected_five_tuple=five_tuple,
                expected_capture_ts_utc_ns=CAPTURE_TS,
            ),
        )
        wrong = dict(record)
        wrong["community_id"] = (
            CANONICAL_B if derived["community_id"] != CANONICAL_B else CANONICAL_A
        )
        self.assertIn(
            "K2_NEG_05_COMMUNITY_ID_MISMATCH",
            validate_alignment_key(
                wrong,
                expected_community_id=derived["community_id"],
                expected_five_tuple=five_tuple,
                expected_capture_ts_utc_ns=CAPTURE_TS,
            ),
        )
        missing = dict(record)
        missing["community_id"] = None
        missing["community_id_state"] = "missing"
        self.assertIn(
            "K2_NEG_04_COMMUNITY_ID_MISSING",
            validate_alignment_key(
                missing,
                expected_community_id=CANONICAL_A,
                expected_five_tuple=five_tuple,
                expected_capture_ts_utc_ns=CAPTURE_TS,
            ),
        )

    @staticmethod
    def _snapshot_from_record(record, **overrides):
        values = {
            "config_sha256": record.provenance.config_sha256,
            "exporter_config_sha256": record.provenance.exporter_config_sha256,
            "risk_bitmap_version": record.provenance.risk_bitmap_version,
            "model_version": record.provenance.model_version,
            "ndpi_version": record.provenance.ndpi_version,
            "binary_sha256": record.provenance.binary_sha256,
            "exporter_version": record.provenance.exporter_version,
            "exporter_binary_sha256": record.provenance.exporter_binary_sha256,
            "license_mode": record.provenance.license_mode,
            "license_sha256": record.provenance.license_sha256,
        }
        values.update(overrides)
        return values

    @staticmethod
    def _snapshot_provenance(record) -> dict:
        return {
            "ndpi_version": record.provenance.ndpi_version,
            "binary_sha256": record.provenance.binary_sha256,
            "config_sha256": record.provenance.config_sha256,
            "exporter_version": record.provenance.exporter_version,
            "exporter_binary_sha256": record.provenance.exporter_binary_sha256,
            "exporter_config_sha256": record.provenance.exporter_config_sha256,
            "license_mode": record.provenance.license_mode,
            "license_sha256": record.provenance.license_sha256,
            "risk_bitmap_version": record.provenance.risk_bitmap_version,
            "model_version": record.provenance.model_version,
        }

    def test_config_snapshot_injection_and_platform_address_exclusion(self) -> None:
        record = make_record()
        draft = build_fact_draft(
            record,
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        snapshot_values = self._snapshot_from_record(record)
        snapshot = ConfigSnapshot(
            **snapshot_values,
            snapshot_id="stub-mysql-snapshot-1",
        )
        injected_draft = copy.deepcopy(draft)
        normalizer = Normalizer(
            self.contract.bundle,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            config_snapshot_provider=lambda: snapshot,
        )
        event = normalizer.normalize_draft(injected_draft)
        normalizer.event_validator.validate(event)
        self.assertEqual(
            snapshot.risk_bitmap_version, event["provenance"]["risk_bitmap_version"]
        )
        self.assertEqual(snapshot.model_version, event["provenance"]["model_version"])
        for key in ("risk_bitmap_version", "model_version"):
            with self.subTest(null_provenance=key):
                nulled = copy.deepcopy(draft)
                nulled["provenance"][key] = None
                batch = normalizer.normalize_batch([nulled])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_ENVELOPE_INCOMPLETE", batch.failures[0].code)
        self.assertNotIn("config_sha256", event["provenance"])
        self.assertNotIn("platform_addr", json.dumps(event))
        self.assertNotIn("target_addr", json.dumps(event))

        raw_provenance = self._snapshot_provenance(record)
        filled = apply_config_snapshot_to_provenance(raw_provenance, snapshot)
        for key in snapshot_values:
            self.assertEqual(snapshot_values[key], filled[key], key)
        with self.assertRaisesRegex(Exception, "platform address"):
            apply_config_snapshot_to_provenance(
                raw_provenance, {"platform_addr": "203.0.113.9"}
            )
        with self.assertRaisesRegex(Exception, "platform address"):
            apply_config_snapshot_to_provenance(
                raw_provenance, {"target_addr": "203.0.113.9"}
            )
        for forbidden in ("platform_addr", "target_addr", "kafka_brokers"):
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(Exception, "platform address|non-provenance"):
                    ConfigSnapshot.from_mapping(
                        {**snapshot_values, forbidden: "203.0.113.9"}
                    )

        class StubProvider:
            def current_snapshot(self):
                return snapshot

        self.assertEqual(snapshot, resolve_config_snapshot(StubProvider()))

        drift = ConfigSnapshot(
            **self._snapshot_from_record(
                record, risk_bitmap_version="ndpi-risk-drift"
            )
        )
        drift_draft = copy.deepcopy(draft)
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            Normalizer(
                self.contract.bundle,
                run_marker=RUN_MARKER,
                cid_seed=CID_SEED,
                config_snapshot_provider=lambda: drift,
            ).normalize_draft(drift_draft)
        bad_producer = copy.deepcopy(draft)
        bad_producer["producer"]["config_sha256"] = "9" * 64
        # FactDraft schema requires a hash only; snapshot validation fails closed.
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            normalizer.normalize_draft(bad_producer)

        # Platform addresses in draft provenance fail closed at the event boundary.
        for forbidden in ("platform_addr", "target_addr"):
            poisoned = copy.deepcopy(injected_draft)
            poisoned["provenance"][forbidden] = "203.0.113.9"
            batch = normalizer.normalize_batch([poisoned])
            self.assertFalse(batch.events)
            self.assertEqual(1, len(batch.failures))
            self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)

    def test_config_snapshot_requires_non_empty_identity_fields(self) -> None:
        record = make_record()
        base = self._snapshot_from_record(record)
        self.assertTrue(ConfigSnapshot.from_mapping(base))
        for field in (
            "ndpi_version",
            "binary_sha256",
            "exporter_version",
            "exporter_binary_sha256",
            "license_mode",
            "license_sha256",
        ):
            for bad in (None, "", "   "):
                with self.subTest(field=field, bad=bad):
                    invalid = dict(base)
                    invalid[field] = bad
                    with self.assertRaises(Exception):
                        ConfigSnapshot.from_mapping(invalid)
            missing = dict(base)
            del missing[field]
            with self.subTest(field=field, missing=True):
                with self.assertRaisesRegex(Exception, "missing required fields"):
                    ConfigSnapshot.from_mapping(missing)
        for field in (
            "config_sha256",
            "exporter_config_sha256",
            "binary_sha256",
            "exporter_binary_sha256",
            "license_sha256",
        ):
            invalid = dict(base)
            invalid[field] = "0" * 64
            with self.subTest(field=field, zero_hash=True):
                with self.assertRaises(Exception):
                    ConfigSnapshot.from_mapping(invalid)

    def test_config_snapshot_version_binary_license_drift_and_missing_fail_closed(self) -> None:
        record = make_record()
        draft = build_fact_draft(
            record,
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        snapshot_values = self._snapshot_from_record(record)
        snapshot = ConfigSnapshot(**snapshot_values)
        normalizer = Normalizer(
            self.contract.bundle,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            config_snapshot_provider=lambda: snapshot,
        )
        base_draft = copy.deepcopy(draft)
        event = normalizer.normalize_draft(copy.deepcopy(base_draft))
        self.assertEqual(record.provenance.ndpi_version, event["producer"]["engine_version"])
        self.assertEqual(record.provenance.binary_sha256, event["producer"]["binary_sha256"])

        producer_drifts = (
            ("engine_version", "9.9.9"),
            ("binary_sha256", "9" * 64),
            ("config_sha256", "8" * 64),
            ("exporter_version", "9.9.9"),
            ("exporter_binary_sha256", "7" * 64),
            ("exporter_config_sha256", "6" * 64),
            ("license_mode", "commercial"),
            ("license_sha256", "a" * 64),
        )
        for key, value in producer_drifts:
            with self.subTest(producer_key=key):
                mutated = copy.deepcopy(base_draft)
                mutated["producer"][key] = value
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)
                self.assertIn("producer", batch.failures[0].message)

        field_drifts = (
            ("ndpi.engine.version", "9.9.9"),
            ("ndpi.engine.binary_sha256", "9" * 64),
            ("ndpi.config.sha256", "8" * 64),
            ("ndpi.exporter.version", "9.9.9"),
            ("ndpi.exporter.binary_sha256", "7" * 64),
            ("ndpi.exporter.config_sha256", "6" * 64),
            ("ndpi.license.mode", "commercial"),
            ("ndpi.license.sha256", "a" * 64),
            ("ndpi.risk.bitmap_version", "ndpi-risk-drift"),
            ("ndpi.risk.model_version", "ndpi-model-drift"),
        )
        for name, value in field_drifts:
            with self.subTest(field=name):
                mutated = copy.deepcopy(base_draft)
                mutated["fields"][name]["value"] = value
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)

        for name in (
            "ndpi.engine.version",
            "ndpi.exporter.binary_sha256",
            "ndpi.license.mode",
            "ndpi.risk.model_version",
        ):
            with self.subTest(deleted_field=name):
                mutated = copy.deepcopy(base_draft)
                del mutated["fields"][name]
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)
            with self.subTest(non_present_field=name):
                mutated = copy.deepcopy(base_draft)
                mutated["fields"][name] = {
                    "value": None,
                    "state": "not_observed",
                    "source": "ndpi",
                    "derived": False,
                    "reason_code": "R_ANALYZER_UNAVAILABLE",
                    "loss_window_pct": None,
                }
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)

        empty_fields = copy.deepcopy(base_draft)
        empty_fields["fields"] = {}
        batch = normalizer.normalize_batch([empty_fields])
        self.assertFalse(batch.events)
        self.assertEqual(1, len(batch.failures))

        missing_provenance = copy.deepcopy(base_draft)
        del missing_provenance["provenance"]["field_registry_sha256"]
        with self.assertRaises(Exception):
            normalizer.normalize_draft(missing_provenance)

        drift_provenance = copy.deepcopy(base_draft)
        drift_provenance["provenance"]["risk_bitmap_version"] = "ndpi-risk-drift"
        batch = normalizer.normalize_batch([drift_provenance])
        self.assertFalse(batch.events)
        self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)
        drift_model = copy.deepcopy(base_draft)
        drift_model["provenance"]["model_version"] = "ndpi-model-drift"
        batch = normalizer.normalize_batch([drift_model])
        self.assertFalse(batch.events)
        self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)
        for key in ("risk_bitmap_version", "model_version"):
            with self.subTest(null_provenance=key):
                nulled = copy.deepcopy(base_draft)
                nulled["provenance"][key] = None
                batch = normalizer.normalize_batch([nulled])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_ENVELOPE_INCOMPLETE", batch.failures[0].code)

        drift_apply = self._snapshot_provenance(record)
        drift_apply["license_mode"] = "commercial"
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            apply_config_snapshot_to_provenance(drift_apply, snapshot)

    def test_default_path_requires_ndpi_required_fields_and_provenance(self) -> None:
        record = make_record()
        draft = build_fact_draft(
            record,
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        normalizer = self.normalizer
        self.assertIsNone(normalizer.config_snapshot_provider)
        event = normalizer.normalize_draft(copy.deepcopy(draft))
        normalizer.event_validator.validate(event)
        required_fields = (
            "ndpi.engine.version",
            "ndpi.engine.binary_sha256",
            "ndpi.config.sha256",
            "ndpi.exporter.version",
            "ndpi.exporter.binary_sha256",
            "ndpi.exporter.config_sha256",
            "ndpi.license.mode",
            "ndpi.license.sha256",
            "ndpi.risk.bitmap_version",
            "ndpi.risk.model_version",
        )
        for name in required_fields:
            with self.subTest(deleted_field=name):
                mutated = copy.deepcopy(draft)
                del mutated["fields"][name]
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertIn(
                    batch.failures[0].code,
                    {"E_ENVELOPE_INCOMPLETE", "E_AUTHORITY_CONFLICT"},
                )
            with self.subTest(not_observed_field=name):
                mutated = copy.deepcopy(draft)
                mutated["fields"][name] = {
                    "value": None,
                    "state": "not_observed",
                    "source": "ndpi",
                    "derived": False,
                    "reason_code": "R_ANALYZER_UNAVAILABLE",
                    "loss_window_pct": None,
                }
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertIn(
                    batch.failures[0].code,
                    {"E_ENVELOPE_INCOMPLETE", "E_AUTHORITY_CONFLICT"},
                )
            with self.subTest(empty_present_field=name):
                mutated = copy.deepcopy(draft)
                mutated["fields"][name]["value"] = ""
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertIn(
                    batch.failures[0].code,
                    {"E_ENVELOPE_INCOMPLETE", "E_AUTHORITY_CONFLICT"},
                )
        empty_fields = copy.deepcopy(draft)
        empty_fields["fields"] = {}
        batch = normalizer.normalize_batch([empty_fields])
        self.assertFalse(batch.events)
        self.assertEqual(1, len(batch.failures))
        self.assertIn(
            batch.failures[0].code,
            {"E_ENVELOPE_INCOMPLETE", "E_AUTHORITY_CONFLICT"},
        )
        for key in ("risk_bitmap_version", "model_version"):
            with self.subTest(null_provenance=key):
                mutated = copy.deepcopy(draft)
                mutated["provenance"][key] = None
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_ENVELOPE_INCOMPLETE", batch.failures[0].code)
        for key, bad in (
            ("risk_bitmap_version", "WRONG-RISK"),
            ("model_version", "WRONG-MODEL"),
        ):
            with self.subTest(mismatched_provenance=key):
                mutated = copy.deepcopy(draft)
                mutated["provenance"][key] = bad
                batch = normalizer.normalize_batch([mutated])
                self.assertFalse(batch.events)
                self.assertEqual(1, len(batch.failures))
                self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)

    def test_registry_unified_mapping_states_active_reasons_and_db(self) -> None:
        registry = self.normalizer.registry
        present = {
            "value": "example.test",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        self.assertEqual("present", registry.validate_field_state("tls.sni", present)["state"])
        for state, reason in (
            ("absent", "R_NO_SNI"),
            ("not_observed", "R_ENGINE_UNAVAILABLE"),
            ("not_applicable", "R_PROTO_NO_CERT"),
        ):
            raw = {
                "value": None,
                "state": state,
                "source": "zeek",
                "derived": False,
                "reason_code": reason,
                "loss_window_pct": None,
            }
            self.assertEqual(
                state, registry.validate_field_state("tls.sni", raw)["state"]
            )
        unevaluable = {
            "value": None,
            "state": "unevaluable",
            "source": "ndpi",
            "derived": False,
            "reason_code": "R_ANALYZER_UNAVAILABLE",
            "loss_window_pct": None,
        }
        normalized = registry.validate_field_state("ndpi.tls.ja3", unevaluable)
        self.assertEqual("not_observed", normalized["state"])
        self.assertIsNone(normalized["value"])
        for retired in ("R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"):
            raw = {
                "value": None,
                "state": "not_observed",
                "source": "zeek",
                "derived": False,
                "reason_code": retired,
                "loss_window_pct": None,
            }
            with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
                registry.validate_field_state("tls.sni", raw)
        invented = {
            "value": None,
            "state": "not_observed",
            "source": "zeek",
            "derived": False,
            "reason_code": "R_NOT_A_REAL_CODE",
            "loss_window_pct": None,
        }
        with self.assertRaisesRegex(Exception, "E_CONTRACT_INVALID"):
            registry.validate_field_state("tls.sni", invented)
        mismatched = {
            "value": None,
            "state": "absent",
            "source": "ndpi",
            "derived": False,
            "reason_code": "R_ENCRYPTED_CONTENT",
            "loss_window_pct": None,
        }
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            registry.validate_field_state("ndpi.tls.cert.subject", mismatched)
        with self.assertRaisesRegex(Exception, "legacy nDPI field"):
            registry.field_rule("ndpi.model_version")
        self.assertEqual(
            "ndpi.risk.model_version",
            canonical_field_name("ndpi", "ndpi.model_version", raw_input=True),
        )
        with self.assertRaisesRegex(Exception, "legacy nDPI field"):
            canonical_field_name("ndpi", "ndpi.model_version", raw_input=False)

        zeek_fields = normalize_engine_field_states(
            registry, "zeek", {"tls.sni": present}, default_source="zeek"
        )
        self.assertIn("tls.sni", zeek_fields)
        ndpi_fields = normalize_engine_field_states(
            registry,
            "ndpi",
            {"ndpi.proto_app": {**present, "source": "ndpi", "value": "TLS"}},
            raw_input=True,
        )
        self.assertEqual("TLS", ndpi_fields["ndpi.application"]["value"])
        with self.assertRaisesRegex(Exception, "dual-written"):
            normalize_engine_field_states(
                registry,
                "ndpi",
                {
                    "ndpi.proto_app": {**present, "source": "ndpi", "value": "TLS"},
                    "ndpi.application": {**present, "source": "ndpi", "value": "TLS"},
                },
                raw_input=True,
            )
        db_fields = normalize_engine_field_states(
            registry,
            "db",
            {
                "postgresql.database": {**present, "source": "zeek", "value": "appdb"},
                "redis.command": {
                    "value": None,
                    "state": "not_observed",
                    "source": "zeek",
                    "derived": False,
                    "reason_code": "R_ENCRYPTED_CONTENT",
                    "loss_window_pct": None,
                },
            },
        )
        self.assertEqual("appdb", db_fields["postgresql.database"]["value"])
        self.assertEqual("R_ENCRYPTED_CONTENT", db_fields["redis.command"]["reason_code"])
        for bad_name in ("postgresql.not_a_field", "redis.bogus"):
            with self.subTest(field=bad_name):
                with self.assertRaisesRegex(Exception, "E_FIELD_UNKNOWN"):
                    normalize_engine_field_states(
                        registry, "db", {bad_name: {**present, "value": "x"}}
                    )
        for source in ("platform",):
            with self.subTest(source=source, present=True):
                with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
                    normalize_engine_field_states(
                        registry,
                        "db",
                        {"postgresql.database": {**present, "source": source, "value": "appdb"}},
                    )
            with self.subTest(source=source, present=False):
                with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
                    normalize_engine_field_states(
                        registry,
                        "db",
                        {
                            "redis.command": {
                                "value": None,
                                "state": "not_observed",
                                "source": source,
                                "derived": False,
                                "reason_code": "R_ENCRYPTED_CONTENT",
                                "loss_window_pct": None,
                            }
                        },
                    )
        with self.assertRaisesRegex(Exception, "E_FIELD_UNKNOWN"):
            normalize_engine_field_states(
                registry, "db", {"db.protocol": present}
            )
        self.assertTrue(FIELD_SOURCES >= {"zeek", "suricata", "ndpi", "platform"})

    def test_d4_relevant_field_vectors_and_no_raw_hint_dual_write(self) -> None:
        provenance = vector_by_id(
            self.vectors, "vec-ndpi-field-tls12-valid"
        )["input"]["provenance"]
        encrypted = vector_by_id(
            self.vectors, "vec-ndpi-field-tls13-encrypted-cert"
        )["input"]
        result = normalize_raw_hint(
            encrypted["raw_hint"],
            provenance=encrypted.get("provenance", provenance),
        )
        self.assertTrue(result.passed, result.detail)
        self.assertNotIn("ndpi.proto_app", result.fields)
        self.assertNotIn("ndpi.risk_bitmap_version", result.fields)
        unevaluable = result.fields["ndpi.risk.unevaluable_bits"]
        self.assertTrue(unevaluable["derived"])
        self.assertEqual("R_ENCRYPTED_CONTENT", unevaluable["reason_code"])
        missing = vector_by_id(self.vectors, "vec-ndpi-field-provenance-missing")
        failed = normalize_raw_hint(missing["input"]["raw_hint"], provenance=None)
        self.assertEqual("FAIL_CLOSED", failed.status)
        self.assertIsNotNone(failed.reason_code)


    def test_db_helper_validates_catalog_field_type_enum_and_source(self) -> None:
        registry = self.normalizer.registry
        present = {
            "value": "x",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        health: list[str] = []
        normalized = normalize_engine_field_states(
            registry,
            "db",
            {
                "postgresql.query_kind": {**present, "value": "bogus"},
                "redis.resp_version": {**present, "value": "999"},
                "mysql.command": {**present, "value": "COM_PING"},
            },
            health_reasons=health,
        )
        for name in ("postgresql.query_kind", "redis.resp_version"):
            self.assertEqual("not_observed", normalized[name]["state"], name)
            self.assertIsNone(normalized[name]["value"], name)
            self.assertEqual("R_FIELD_ENUM_UNKNOWN", normalized[name]["reason_code"], name)
        self.assertEqual("present", normalized["mysql.command"]["state"])
        self.assertIn("R_FIELD_ENUM_UNKNOWN", health)
        valid = normalize_engine_field_states(
            registry,
            "db",
            {
                "postgresql.query_kind": {**present, "value": "extended"},
                "redis.resp_version": {**present, "value": 3},
            },
        )
        self.assertEqual("present", valid["postgresql.query_kind"]["state"])
        self.assertEqual("present", valid["redis.resp_version"]["state"])
        self.assertEqual("3", valid["redis.resp_version"]["value"])
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            normalize_engine_field_states(
                registry,
                "db",
                {"postgresql.row_count": {**present, "value": "not-an-integer"}},
            )
        for bad_name in ("postgresql.not_a_field", "redis.bogus"):
            with self.assertRaisesRegex(Exception, "E_FIELD_UNKNOWN"):
                normalize_engine_field_states(registry, "db", {bad_name: present})
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            normalize_engine_field_states(
                registry,
                "db",
                {"postgresql.database": {**present, "value": "appdb", "source": "platform"}},
            )

    def test_db_enum_and_invalid_reference_values_fail_closed(self) -> None:
        registry = self.normalizer.registry
        present = {
            "value": "password",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        health: list[str] = []
        normalized = normalize_engine_field_states(
            registry,
            "db",
            {"oracle.auth_mechanism": present},
            health_reasons=health,
        )
        state = normalized["oracle.auth_mechanism"]
        self.assertEqual("present", state["state"])
        self.assertEqual("password", state["value"])
        self.assertIsNone(state["reason_code"])
        self.assertEqual([], health)

        unknown = normalize_engine_field_states(
            registry,
            "db",
            {"oracle.auth_mechanism": {**present, "value": "future_auth"}},
            health_reasons=health,
        )["oracle.auth_mechanism"]
        self.assertEqual("not_observed", unknown["state"])
        self.assertIsNone(unknown["value"])
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", unknown["reason_code"])
        self.assertEqual(["R_FIELD_ENUM_UNKNOWN"], health)

        for name, bad_value in (
            ("mysql.sqlstate", "28p01"),
            ("postgresql.raw_sql_ref", "raw-sql-ref:v1:sha256:" + "A" * 64),
        ):
            with self.subTest(name=name):
                with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
                    normalize_engine_field_states(
                        registry,
                        "db",
                        {name: {**present, "value": bad_value}},
                    )

    def test_db_unknown_enum_draft_degrades_not_observed_and_counts_health(self) -> None:
        cell = {
            "value": None,
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        for protocol, name, bad_value in (
            ("postgresql", "postgresql.query_kind", "bogus"),
            ("redis", "redis.resp_version", "999"),
        ):
            with self.subTest(name=name):
                draft = self._db_draft(
                    protocol,
                    {name: {**cell, "value": bad_value}},
                )
                event = self.normalizer.normalize_draft(draft)
                self.normalizer.event_validator.validate(event)
                self.assertEqual("not_observed", event["fields"][name]["state"], name)
                self.assertEqual(
                    "R_FIELD_ENUM_UNKNOWN",
                    event["fields"][name]["reason_code"],
                    name,
                )
                self.assertIn("R_FIELD_ENUM_UNKNOWN", event["health"]["reason_codes"])
        poisoned = self._db_draft(
            "postgresql",
            {"postgresql.query_kind": {**cell, "value": "bogus"}},
        )
        poisoned["fields"]["postgresql.query_kind"]["source"] = "platform"
        batch = self.normalizer.normalize_batch([poisoned])
        self.assertFalse(batch.events)
        self.assertEqual("E_AUTHORITY_CONFLICT", batch.failures[0].code)

    def test_db_degraded_field_reasons_are_unioned_and_precedence_sorted_in_health(self) -> None:
        draft = self._db_draft(
            "postgresql",
            {
            "postgresql.query_kind": {
                "value": "bogus",
                "state": "present",
                "source": "zeek",
                "derived": False,
                "reason_code": None,
                "loss_window_pct": None,
            },
            },
            [
                "R_FIELD_ENUM_UNKNOWN",
                "R_ANALYZER_RECORD_MISSING",
                "R_FIELD_ENUM_UNKNOWN",
            ],
        )
        event = self.normalizer.normalize_draft(draft)
        self.assertEqual(
            [
                "R_ANALYZER_RECORD_MISSING",
                "R_FIELD_ENUM_UNKNOWN",
            ],
            event["health"]["reason_codes"],
        )

    def test_tp_status_contract_binding_has_no_private_fallback(self) -> None:
        record = self._valid_record()
        self.assertEqual((), validate_timeline_record(record))
        for tp_status in (None, "delete"):
            mutated = dict(record)
            mutated["_derived_tp_status"] = 0x20000000
            if tp_status == "delete":
                del mutated["tp_status"]
            else:
                mutated["tp_status"] = tp_status
            self.assertIn("K3_TP_STATUS_MISSING", validate_timeline_record(mutated))
        for bad_status in (0, 0x0, 0x1):
            for source in ("SW", "fallback"):
                with self.subTest(tp_status=bad_status, source=source):
                    mutated = dict(record)
                    mutated["timestamp_source"] = source
                    mutated["tp_status"] = bad_status
                    errors = validate_timeline_record(mutated)
                    self.assertTrue(
                        any(e.startswith("K2_TIMESTAMP_SOURCE_INVALID") for e in errors),
                        errors,
                    )
        phc = dict(record)
        phc["timestamp_source"] = "SW"
        phc["tp_status"] = 0x10000000
        self.assertTrue(
            any(
                e.startswith("K2_TIMESTAMP_SOURCE_INVALID")
                for e in validate_timeline_record(phc)
            )
        )
        conflict = dict(record)
        conflict["tp_status"] = 0x20000000 | 0x80000000
        self.assertTrue(
            any(
                "conflicting tp_status" in error
                for error in validate_timeline_record(conflict)
            )
        )
        for bad_status in (-1, 0x1_0000_0000, True, "0x20000000"):
            mutated = dict(record)
            mutated["tp_status"] = bad_status
            self.assertTrue(
                any(
                    e.startswith("K2_TIMESTAMP_SOURCE_INVALID")
                    for e in validate_timeline_record(mutated)
                )
            )
        with self.assertRaises(ValueError):
            timestamp_source_from_tp_status(0)
        with self.assertRaises(ValueError):
            timestamp_source_from_tp_status(0x1)
        self.assertEqual("HW", timestamp_source_from_tp_status(0x10000000))

    def test_alignment_key_negative_cases_record_and_peer(self) -> None:
        event = self.normalizer.normalize_draft(observation_draft())
        tuple_value = event["correlation"]["tuple"]
        five_tuple = [
            tuple_value["src_ip"],
            tuple_value["src_port"],
            tuple_value["dst_ip"],
            tuple_value["dst_port"],
            tuple_value["protocol"],
        ]
        community_id = event["correlation"]["community_id"]
        record = self._valid_record(
            community_id=community_id,
            canonical_five_tuple=five_tuple,
        )

        def errors(item, **kwargs):
            return validate_alignment_key(
                item,
                expected_community_id=community_id,
                expected_five_tuple=five_tuple,
                expected_capture_ts_utc_ns=CAPTURE_TS,
                **kwargs,
            )

        self.assertEqual((), errors(record))
        for key, value, code in (
            ("community_id_state", "missing", "K2_NEG_04_COMMUNITY_ID_MISSING"),
            ("community_id_reason_code", "R_CAPTURE_LOSS", "K2_NEG_04_COMMUNITY_ID_MISSING"),
            ("capture_ts_state", "missing", "K2_NEG_06_CROSS_FLOW_REUSE"),
            ("capture_ts_reason_code", "R_CAPTURE_LOSS", "K2_NEG_06_CROSS_FLOW_REUSE"),
        ):
            with self.subTest(record_key=key):
                mutated = dict(record)
                mutated[key] = value
                self.assertIn(code, errors(mutated))
            with self.subTest(peer_key=key):
                peer = dict(record)
                peer[key] = value
                self.assertIn(code, errors(record, peer_record=peer))
        for bad_tuple in (
            None,
            [],
            ["10.0.0.10", 54321, "10.0.0.20", 443],
            ["10.0.0.10", "54321", "10.0.0.20", 443, "tcp"],
        ):
            with self.subTest(record_tuple=bad_tuple):
                mutated = dict(record)
                mutated["canonical_five_tuple"] = bad_tuple
                self.assertIn("K2_NEG_05_FIVE_TUPLE_MISMATCH", errors(mutated))
        peer_missing_tuple = dict(record)
        del peer_missing_tuple["canonical_five_tuple"]
        self.assertIn(
            "K2_NEG_05_FIVE_TUPLE_MISMATCH",
            errors(record, peer_record=peer_missing_tuple),
        )
        peer_wrong_cid = dict(record)
        peer_wrong_cid["community_id"] = (
            CANONICAL_B if community_id != CANONICAL_B else CANONICAL_A
        )
        self.assertIn(
            "K2_NEG_05_COMMUNITY_ID_MISMATCH",
            errors(record, peer_record=peer_wrong_cid),
        )
        peer_wrong_capture = dict(record)
        peer_wrong_capture["capture_ts_utc_ns"] = "2026-12-13T11:00:00.000002000Z"
        self.assertIn(
            "K2_NEG_06_CROSS_FLOW_REUSE",
            errors(record, peer_record=peer_wrong_capture),
        )
        peer_wrong_tuple = dict(record)
        peer_wrong_tuple["canonical_five_tuple"] = [
            "10.0.0.10",
            54321,
            "10.0.0.20",
            80,
            "tcp",
        ]
        self.assertIn(
            "K2_NEG_06_CROSS_FLOW_REUSE",
            errors(record, peer_record=peer_wrong_tuple),
        )

    def test_derive_alignment_key_requires_timeline_canonical_five_tuple(self) -> None:
        event = self.normalizer.normalize_draft(observation_draft())
        tuple_value = event["correlation"]["tuple"]
        five_tuple = [
            tuple_value["src_ip"],
            tuple_value["src_port"],
            tuple_value["dst_ip"],
            tuple_value["dst_port"],
            tuple_value["protocol"],
        ]
        record = self._valid_record(
            community_id=event["correlation"]["community_id"],
            canonical_five_tuple=five_tuple,
        )
        self.assertEqual(
            "derived_not_event_field",
            derive_alignment_key_from_event(event, record)["alignment_authority"],
        )
        missing = dict(record)
        del missing["canonical_five_tuple"]
        for broken in (
            missing,
            {**record, "canonical_five_tuple": None},
            {**record, "canonical_five_tuple": five_tuple[:4]},
            {**record, "canonical_five_tuple": ["10.0.0.10", 54321, "10.0.0.20", 80, "tcp"]},
            {**record, "community_id_reason_code": "R_CAPTURE_LOSS"},
            {**record, "capture_ts_reason_code": "R_CAPTURE_LOSS"},
        ):
            with self.subTest(broken=broken.get("canonical_five_tuple")):
                with self.assertRaisesRegex(Exception, "E_CID_UNRESOLVED"):
                    derive_alignment_key_from_event(event, broken)

    def test_timeline_time_source_whitelist_rejects_process_aliases(self) -> None:
        record = self._valid_record()
        self.assertEqual((), validate_timeline_record(record))
        for alias in (
            "process_ts",
            "delivery_ts",
            "processing_ts",
            "gateway_ts",
            "inferred_event_ts",
            "worker_clock",
            "custom_clock",
        ):
            for key in ("event_ts_source", "capture_ts_source"):
                with self.subTest(alias=alias, key=key):
                    mutated = dict(record)
                    mutated[key] = alias
                    self.assertIn(
                        "K2_NEG_01_PROCESS_TIME_SUBSTITUTION",
                        validate_timeline_record(mutated),
                    )
        for key in ("event_ts_source", "capture_ts_source"):
            mutated = dict(record)
            del mutated[key]
            self.assertIn(
                "K2_NEG_01_PROCESS_TIME_SUBSTITUTION",
                validate_timeline_record(mutated),
            )

    def test_last_seen_candidate_set_validation_and_double_slash_path(self) -> None:
        vector = vector_by_id(self.vectors, "vec-ndpi-timeline-same-ms-candidate-set")
        inp = vector["input"]
        frames = copy.deepcopy(inp["candidate_frames"])
        for index, frame in enumerate(frames):
            frame["frame_fingerprint_sha256"] = f"{index + 1:064x}"
        record = build_ndpi_timeline_record(
            first_seen_raw=inp["first_seen_raw"],
            last_seen_raw=inp["first_seen_raw"],
            capture_ts_utc_ns=frames[0]["capture_ts_utc_ns"],
            timestamp_source="SW",
            tp_status=0x20000000,
            community_id=CANONICAL_A,
            canonical_five_tuple=FIVE_TUPLE,
            event_source_file="raw//ndpi//flows_k.json",
            candidate_frames=frames,
            flow_key="flowA",
            replay_id="replay-1",
        )
        self.assertEqual("raw/ndpi/flows_k.json", record["event_source_file"])
        self.assertEqual((), validate_timeline_record(record))
        self.assertIn("last_seen_candidate_set", record)

        leak = copy.deepcopy(record)
        leak["last_seen_candidate_set"].append(
            {
                "frame": 4,
                "ts_ns": parse_utc_ns(frames[0]["capture_ts_utc_ns"]),
                "flow": "flowB",
            }
        )
        self.assertIn(
            "CANDIDATE_INCLUDES_OTHER_FLOW", validate_timeline_record(leak)
        )
        unsorted = copy.deepcopy(record)
        unsorted["last_seen_candidate_set"].reverse()
        self.assertIn("CANDIDATE_SET_NOT_SORTED", validate_timeline_record(unsorted))
        lost = copy.deepcopy(record)
        lost["last_seen_first_candidate"] = dict(lost["last_seen_candidate_set"][-1])
        self.assertIn("CANDIDATE_SET_NOT_PRESERVED", validate_timeline_record(lost))
        outside = copy.deepcopy(record)
        outside["last_seen_ts_utc_ns"] = "2026-12-13T11:00:05.000000000Z"
        self.assertIn(
            "CANDIDATE_OUTSIDE_EVENT_TS_BUCKET", validate_timeline_record(outside)
        )
        validate_record_path("raw//ndpi//flows_k.json")
        with self.assertRaisesRegex(ValueError, "traversal"):
            validate_record_path("raw/../ndpi/flows_k.json")


    def test_resolve_bucket_disambiguation_rejects_replay_id_without_fingerprint(self) -> None:
        vector = vector_by_id(self.vectors, "vec-ndpi-timeline-same-ms-candidate-set")
        frames = copy.deepcopy(vector["input"]["candidate_frames"])
        bucket_ms = floor_to_millisecond(parse_utc_ns(frames[0]["capture_ts_utc_ns"]))
        with self.assertRaisesRegex(ValueError, "frame_fingerprint_sha256"):
            resolve_bucket_disambiguation(frames, bucket_ms, "flowA", replay_id="replay-1")
        partial = copy.deepcopy(frames)
        partial[0]["frame_fingerprint_sha256"] = "a" * 64
        with self.assertRaisesRegex(ValueError, "frame_fingerprint_sha256"):
            resolve_bucket_disambiguation(partial, bucket_ms, "flowA", replay_id="replay-1")
        with self.assertRaisesRegex(ValueError, "replay_id"):
            resolve_bucket_disambiguation(frames, bucket_ms, "flowA", replay_id="")

    def test_empty_candidate_set_with_present_timestamp_is_rejected(self) -> None:
        vector = vector_by_id(self.vectors, "vec-ndpi-timeline-same-ms-candidate-set")
        inp = vector["input"]
        frames = copy.deepcopy(inp["candidate_frames"])
        for index, frame in enumerate(frames):
            frame["frame_fingerprint_sha256"] = f"{index + 1:064x}"
        record = build_ndpi_timeline_record(
            first_seen_raw=inp["first_seen_raw"],
            last_seen_raw=inp["first_seen_raw"],
            capture_ts_utc_ns=frames[0]["capture_ts_utc_ns"],
            timestamp_source="SW",
            tp_status=0x20000000,
            community_id=CANONICAL_A,
            canonical_five_tuple=FIVE_TUPLE,
            event_source_file="raw/ndpi/flows_k.json",
            candidate_frames=frames,
            flow_key="flowA",
            replay_id="replay-1",
        )
        self.assertEqual((), validate_timeline_record(record))
        for keys in (
            (
                "candidate_set",
                "first_candidate",
                "last_candidate",
                "candidate_set_unique",
                "event_ts_state",
            ),
            (
                "last_seen_candidate_set",
                "last_seen_first_candidate",
                "last_seen_last_candidate",
                "last_seen_candidate_set_unique",
                "last_seen_state",
            ),
        ):
            with self.subTest(candidate_key=keys[0]):
                mutated = copy.deepcopy(record)
                self.assertEqual("present", mutated[keys[4]])
                mutated[keys[0]] = []
                mutated[keys[1]] = None
                mutated[keys[2]] = None
                mutated[keys[3]] = False
                self.assertIn("CANDIDATE_SET_EMPTY", validate_timeline_record(mutated))

    def test_last_seen_before_capture_is_rejected(self) -> None:
        record = self._valid_record()
        self.assertEqual((), validate_timeline_record(record))
        same_bucket = copy.deepcopy(record)
        same_bucket["last_seen_ts_utc_ns"] = "2026-12-13T11:00:00.000000000Z"
        self.assertEqual((), validate_timeline_record(same_bucket))
        earlier = copy.deepcopy(record)
        earlier["last_seen_ts_utc_ns"] = "2026-12-13T10:59:59.000000000Z"
        self.assertIn("K2_LAST_SEEN_BEFORE_CAPTURE", validate_timeline_record(earlier))
        boundary = copy.deepcopy(record)
        boundary["last_seen_ts_utc_ns"] = "2026-12-13T10:59:59.000001000Z"
        self.assertIn("K2_LAST_SEEN_BEFORE_CAPTURE", validate_timeline_record(boundary))


if __name__ == "__main__":
    unittest.main()
