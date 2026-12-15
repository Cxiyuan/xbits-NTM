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
    validate_alignment_key,
    validate_bucket_selection,
    validate_capture_timestamp_source,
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

    def test_config_snapshot_injection_and_platform_address_exclusion(self) -> None:
        record = make_record()
        draft = build_fact_draft(
            record,
            self.contract.binding,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            liveness_checker=lambda: True,
        )
        snapshot = ConfigSnapshot(
            config_sha256=record.provenance.config_sha256,
            exporter_config_sha256=record.provenance.exporter_config_sha256,
            risk_bitmap_version=record.provenance.risk_bitmap_version,
            model_version=record.provenance.model_version,
            snapshot_id="stub-mysql-snapshot-1",
        )
        injected_draft = copy.deepcopy(draft)
        injected_draft["provenance"]["risk_bitmap_version"] = None
        injected_draft["provenance"]["model_version"] = None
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
        self.assertNotIn("config_sha256", event["provenance"])
        self.assertNotIn("platform_addr", json.dumps(event))

        raw_provenance = {
            "ndpi_version": record.provenance.ndpi_version,
            "exporter_version": record.provenance.exporter_version,
        }
        filled = apply_config_snapshot_to_provenance(raw_provenance, snapshot)
        self.assertEqual(snapshot.config_sha256, filled["config_sha256"])
        self.assertEqual(
            snapshot.exporter_config_sha256, filled["exporter_config_sha256"]
        )
        self.assertEqual(snapshot.risk_bitmap_version, filled["risk_bitmap_version"])
        self.assertEqual(snapshot.model_version, filled["model_version"])
        with self.assertRaisesRegex(Exception, "platform address"):
            apply_config_snapshot_to_provenance(
                raw_provenance, {"platform_addr": "203.0.113.9"}
            )
        with self.assertRaisesRegex(Exception, "platform address"):
            ConfigSnapshot.from_mapping(
                {
                    "config_sha256": snapshot.config_sha256,
                    "exporter_config_sha256": snapshot.exporter_config_sha256,
                    "risk_bitmap_version": snapshot.risk_bitmap_version,
                    "model_version": snapshot.model_version,
                    "kafka_brokers": ["203.0.113.9:9092"],
                }
            )

        class StubProvider:
            def current_snapshot(self):
                return snapshot

        self.assertEqual(snapshot, resolve_config_snapshot(StubProvider()))

        drift = ConfigSnapshot(
            config_sha256=snapshot.config_sha256,
            exporter_config_sha256=snapshot.exporter_config_sha256,
            risk_bitmap_version="ndpi-risk-drift",
            model_version=snapshot.model_version,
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
                "postgresql.database": {**present, "source": "platform", "value": "appdb"},
                "redis.command": {
                    "value": None,
                    "state": "not_observed",
                    "source": "platform",
                    "derived": False,
                    "reason_code": "R_ENCRYPTED_CONTENT",
                    "loss_window_pct": None,
                },
            },
        )
        self.assertEqual("appdb", db_fields["postgresql.database"]["value"])
        self.assertEqual("R_ENCRYPTED_CONTENT", db_fields["redis.command"]["reason_code"])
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


if __name__ == "__main__":
    unittest.main()
