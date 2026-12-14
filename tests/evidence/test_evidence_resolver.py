from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from xbits_ntm.evidence import (
    EVIDENCE_EXPIRED,
    EVIDENCE_UNRESOLVED,
    EvidenceGateError,
    assert_true_evidence,
    build_replay_command,
    project_evidence_key,
    replay_command_binds_evidence,
    resolve_evidence,
    supports_true_evidence,
    validate_manifest_projection,
    validate_projection,
    validate_true_evidence,
)

from .contract_fixture import evidence_ref_validator, module_validator, member_json

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NOW = "2026-12-14T05:00:00.000000Z"
EVALUATION_END = "2026-12-20T00:00:00.000000Z"
PCAP_SHA = "99bab35b8dfbdb8457c4defce813cb2814b2f16a5bce815e4b4968abf5f5b464"
EVENT_ID = "00000000-0000-4000-8000-000000000063"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def full_key() -> dict:
    return {
        "run_marker": "offline-m1-20261214",
        "community_id": "1:test",
        "cid_seed": 4919,
        "direction": "client_to_server",
        "flow_time": {
            "start": "2026-12-14T00:00:00.000001Z",
            "end": "2026-12-14T00:00:00.000002Z",
        },
        "local_flow_id": "184467",
    }


def window_key() -> dict:
    return {
        "run_marker": "offline-m1-20261214",
        "community_id": "1:window",
        "cid_seed": 4919,
        "direction": "client_to_server",
        "flow_time": {
            "start": "2026-12-14T00:00:01.000001Z",
            "end": "2026-12-14T00:00:01.000002Z",
        },
        "local_flow_id": "184468",
    }


class EvidenceResolverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.index = load_fixture("recorder-index.json")

    def assert_module_result_valid(self, result: dict) -> None:
        errors = sorted(module_validator().iter_errors(result), key=lambda error: list(error.path))
        self.assertEqual([], [error.message for error in errors])

    def assert_ref_valid(self, evidence_ref: dict) -> None:
        errors = sorted(evidence_ref_validator().iter_errors(evidence_ref), key=lambda error: list(error.path))
        self.assertEqual([], [error.message for error in errors])

    def day_index(self, *, community_id: str, local_flow_id: str, flow_start: str, flow_end: str) -> dict:
        index = copy.deepcopy(self.index)
        index["shards"][0]["capture_window"] = {
            "start": "2026-12-14T00:00:00.000000Z",
            "end": "2026-12-15T00:00:00.000000Z",
        }
        index["flows"] = [
            {
                "community_id": community_id,
                "cid_seed": 4919,
                "direction": "client_to_server",
                "flow_time": {"start": flow_start, "end": flow_end},
                "local_flow_id": local_flow_id,
                "pcap_id": "pcap-1",
                "pcap_shard_seq": 0,
                "packet_span": {
                    "start_packet_no": 100,
                    "end_packet_no": 101,
                    "packet_index": 100,
                    "byte_offset": 6400,
                    "locator_reason_code": None,
                },
            }
        ]
        return index

    def test_full_offsets_resolve_to_replayable_hash_bound_recorder_evidence(self) -> None:
        resolution = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end=EVALUATION_END,
        )
        self.assertTrue(resolution.resolved, resolution.detail)
        self.assertEqual("resolved", resolution.status)
        self.assertTrue(resolution.supports_true)
        self.assertEqual((), resolution.reason_codes)
        ref = resolution.evidence_ref
        assert ref is not None
        self.assertEqual("recorder", ref["produced_by"])
        self.assertTrue(ref["replayable"])
        self.assertEqual("tcpreplay -i m1-poc file:///evidence/pcap-1.pcapng", ref["replay_command"])
        self.assertTrue(replay_command_binds_evidence(ref["replay_command"], ref))
        self.assertEqual(PCAP_SHA, ref["pcap_sha256"])
        self.assertEqual(100, ref["packet_span"]["start_packet_no"])
        self.assertEqual(101, ref["packet_span"]["end_packet_no"])
        self.assertIsNone(ref["packet_span"]["locator_reason_code"])
        self.assertEqual("1:test", ref["community_id"])
        self.assertEqual(4919, ref["cid_seed"])
        self.assertEqual("offline-m1-20261214", ref["run_marker"])
        self.assertEqual({"produced_by": "recorder", "pcap_sha256": PCAP_SHA, "replayable": True}, resolution.result["evidence_ref"])
        self.assert_module_result_valid(dict(resolution.result))
        self.assert_ref_valid(dict(ref))

    def test_time_window_only_is_resolved_but_never_supports_true(self) -> None:
        resolution = resolve_evidence(
            window_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end=EVALUATION_END,
        )
        self.assertTrue(resolution.resolved)
        self.assertFalse(resolution.supports_true)
        ref = resolution.evidence_ref
        assert ref is not None
        self.assertFalse(ref["replayable"])
        self.assertIsNone(ref["replay_command"])
        self.assertEqual("L_PCAP_WINDOW_TOO_WIDE", ref["packet_span"]["locator_reason_code"])
        self.assertEqual(
            {"start_packet_no": None, "end_packet_no": None, "packet_index": None, "byte_offset": None},
            {key: ref["packet_span"][key] for key in ("start_packet_no", "end_packet_no", "packet_index", "byte_offset")},
        )
        self.assert_module_result_valid(dict(resolution.result))
        self.assert_ref_valid(dict(ref))
        strict = resolve_evidence(
            window_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end=EVALUATION_END,
            require_true=True,
        )
        self.assertFalse(strict.resolved)
        self.assertEqual("unresolved", strict.status)
        self.assertIn(EVIDENCE_UNRESOLVED, strict.reason_codes)

    def test_recorder_must_contain_event_window_from_the_start(self) -> None:
        key = full_key()
        key["community_id"] = "1:midway"
        key["local_flow_id"] = "184470"
        key["flow_time"] = {
            "start": "2026-12-14T00:00:00.000000Z",
            "end": "2026-12-14T00:00:00.000010Z",
        }
        index = self.day_index(
            community_id="1:midway",
            local_flow_id="184470",
            flow_start="2026-12-14T00:00:00.000005Z",
            flow_end="2026-12-14T00:00:00.000006Z",
        )
        resolution = resolve_evidence(key, event_id=EVENT_ID, index=index, now=NOW, evaluation_end=EVALUATION_END)
        self.assertEqual("unresolved", resolution.status)
        self.assertFalse(resolution.resolved)
        self.assertFalse(resolution.supports_true)
        ref = resolution.evidence_ref
        assert ref is not None
        self.assertFalse(ref["replayable"])
        self.assertIsNone(ref["replay_command"])
        self.assertEqual("L_RECORD_STARTED_MIDWAY", ref["packet_span"]["locator_reason_code"])
        self.assertIn("L_RECORD_STARTED_MIDWAY", resolution.detail)
        self.assert_module_result_valid(dict(resolution.result))
        self.assert_ref_valid(dict(ref))
        strict = resolve_evidence(
            key,
            event_id=EVENT_ID,
            index=index,
            now=NOW,
            evaluation_end=EVALUATION_END,
            require_true=True,
        )
        self.assertFalse(strict.resolved)
        self.assertFalse(strict.supports_true)

    def test_end_of_day_flow_end_must_contain_the_event(self) -> None:
        key = full_key()
        key["community_id"] = "1:late"
        key["local_flow_id"] = "184471"
        key["flow_time"] = {
            "start": "2026-12-14T23:59:59.000000Z",
            "end": "2026-12-14T23:59:59.900000Z",
        }
        index = self.day_index(
            community_id="1:late",
            local_flow_id="184471",
            flow_start="2026-12-14T23:59:58.000000Z",
            flow_end="2026-12-14T23:59:59.500000Z",
        )
        resolution = resolve_evidence(key, event_id=EVENT_ID, index=index, now=NOW, evaluation_end=EVALUATION_END)
        self.assertEqual("unresolved", resolution.status)
        self.assertFalse(resolution.resolved)
        self.assertFalse(resolution.supports_true)
        ref = resolution.evidence_ref
        assert ref is not None
        self.assertFalse(ref["replayable"])
        self.assertEqual("L_RECORD_ROTATED", ref["packet_span"]["locator_reason_code"])
        self.assert_module_result_valid(dict(resolution.result))
        self.assert_ref_valid(dict(ref))

    def test_require_true_requires_evaluation_end_and_only_later_deadline_expires(self) -> None:
        missing = resolve_evidence(full_key(), event_id=EVENT_ID, index=self.index, now=NOW, require_true=True)
        self.assertEqual("unresolved", missing.status)
        self.assertNotIn(EVIDENCE_EXPIRED, missing.reason_codes)
        deadline = "2026-12-21T00:00:00.000000Z"
        equal = resolve_evidence(
            full_key(), event_id=EVENT_ID, index=self.index, now=NOW, evaluation_end=deadline, require_true=True
        )
        self.assertTrue(equal.resolved)
        earlier = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end="2026-12-20T00:00:00.000000Z",
            require_true=True,
        )
        self.assertTrue(earlier.resolved)
        later = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end="2026-12-22T00:00:00.000000Z",
            require_true=True,
        )
        self.assertEqual("unresolved", later.status)
        self.assertIn(EVIDENCE_EXPIRED, later.reason_codes)
        after_now = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now="2026-12-25T00:00:00.000000Z",
            evaluation_end=EVALUATION_END,
            require_true=True,
        )
        self.assertTrue(after_now.resolved)

    def test_key_rejects_boolean_cid_seed(self) -> None:
        key = full_key()
        key["cid_seed"] = True
        resolution = resolve_evidence(key, event_id=EVENT_ID, index=self.index, now=NOW)
        self.assertFalse(resolution.resolved)
        self.assertIn(EVIDENCE_UNRESOLVED, resolution.reason_codes)
        self.assertIn("cid_seed", resolution.detail)

    def test_unmatched_expired_partial_and_missing_shard_fail_closed(self) -> None:
        unmatched = full_key()
        unmatched["community_id"] = "1:nope"
        self.assertFalse(
            resolve_evidence(unmatched, event_id=EVENT_ID, index=self.index, now=NOW, evaluation_end=EVALUATION_END).resolved
        )
        expired = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now="2026-12-22T00:00:00.000000Z",
            evaluation_end=EVALUATION_END,
        )
        self.assertEqual("unresolved", expired.status)
        self.assertIn(EVIDENCE_EXPIRED, expired.reason_codes)
        expired_by_evaluation = resolve_evidence(
            full_key(),
            event_id=EVENT_ID,
            index=self.index,
            now=NOW,
            evaluation_end="2026-12-22T00:00:00.000000Z",
        )
        self.assertIn(EVIDENCE_EXPIRED, expired_by_evaluation.reason_codes)
        partial = resolve_evidence(full_key(), event_id=EVENT_ID, index=load_fixture("partial-index.json"), now=NOW)
        self.assertFalse(partial.resolved)
        self.assertIn(EVIDENCE_UNRESOLVED, partial.reason_codes)
        shard_partial = copy.deepcopy(self.index)
        shard_partial["shards"][0]["index_status"] = "partial"
        self.assertFalse(resolve_evidence(full_key(), event_id=EVENT_ID, index=shard_partial, now=NOW).resolved)
        missing_shard = copy.deepcopy(self.index)
        missing_shard["flows"][0]["pcap_id"] = "pcap-missing"
        self.assertFalse(resolve_evidence(full_key(), event_id=EVENT_ID, index=missing_shard, now=NOW).resolved)
        expired_index = load_fixture("expired-index.json")
        expired_index["flows"] = [copy.deepcopy(self.index["flows"][0])]
        self.assertIn(EVIDENCE_EXPIRED, resolve_evidence(full_key(), event_id=EVENT_ID, index=expired_index, now=NOW).reason_codes)

    def test_projection_mismatches_and_ambiguous_matches_fail_closed(self) -> None:
        wrong_seed = full_key()
        wrong_seed["cid_seed"] = 1
        self.assertFalse(resolve_evidence(wrong_seed, event_id=EVENT_ID, index=self.index, now=NOW).resolved)
        wrong_direction = full_key()
        wrong_direction["direction"] = "server_to_client"
        self.assertFalse(resolve_evidence(wrong_direction, event_id=EVENT_ID, index=self.index, now=NOW).resolved)
        wrong_marker = full_key()
        wrong_marker["run_marker"] = "other-run"
        self.assertFalse(resolve_evidence(wrong_marker, event_id=EVENT_ID, index=self.index, now=NOW).resolved)
        ambiguous = copy.deepcopy(self.index)
        ambiguous["flows"].append(copy.deepcopy(ambiguous["flows"][0]))
        self.assertFalse(resolve_evidence(full_key(), event_id=EVENT_ID, index=ambiguous, now=NOW).resolved)
        extra_offset = full_key()
        extra_offset["packet_offset"] = 10
        self.assertFalse(resolve_evidence(extra_offset, event_id=EVENT_ID, index=self.index, now=NOW).resolved)

    def test_non_recorder_index_is_rejected(self) -> None:
        non_recorder = copy.deepcopy(self.index)
        non_recorder["producer"] = "zeek"
        resolution = resolve_evidence(full_key(), event_id=EVENT_ID, index=non_recorder, now=NOW)
        self.assertFalse(resolution.resolved)
        self.assertIn(EVIDENCE_UNRESOLVED, resolution.reason_codes)

    def test_malformed_key_fails_closed(self) -> None:
        resolution = resolve_evidence({"run_marker": "only"}, event_id=EVENT_ID, index=self.index, now=NOW)
        self.assertFalse(resolution.resolved)
        self.assertIn(EVIDENCE_UNRESOLVED, resolution.reason_codes)

    def test_true_gate_accepts_frozen_positive_event_and_rejects_weakened_variants(self) -> None:
        frozen = member_json("fixtures/positive/event.json")
        self.assertIn("E_EVIDENCE_UNBOUND_REPLAY", {item.code for item in validate_true_evidence(frozen)})

        event = copy.deepcopy(frozen)
        event["evidence_ref"]["replay_command"] = "tcpreplay -i poc1 file:///evidence/pcap-1.pcapng"
        self.assertEqual((), validate_true_evidence(event))
        self.assertTrue(supports_true_evidence(event))
        assert_true_evidence(event)

        not_replayable = copy.deepcopy(event)
        not_replayable["evidence_ref"]["replayable"] = False
        not_replayable["evidence_ref"]["replay_command"] = None
        codes = {item.code for item in validate_true_evidence(not_replayable)}
        self.assertIn("E_EVIDENCE_NOT_REPLAYABLE", codes)

        unbound = copy.deepcopy(event)
        unbound["evidence_ref"]["replay_command"] = "tcpreplay evidence.pcapng"
        self.assertIn("E_EVIDENCE_UNBOUND_REPLAY", {item.code for item in validate_true_evidence(unbound)})

        echoed = copy.deepcopy(event)
        echoed["evidence_ref"]["replay_command"] = f"echo {PCAP_SHA}"
        self.assertIn("E_EVIDENCE_UNBOUND_REPLAY", {item.code for item in validate_true_evidence(echoed)})

        no_offset = copy.deepcopy(event)
        no_offset["evidence_ref"]["packet_span"] = {
            "start_packet_no": None,
            "end_packet_no": None,
            "packet_index": None,
            "byte_offset": None,
            "locator_reason_code": "L_PCAP_WINDOW_TOO_WIDE",
        }
        self.assertIn("E_EVIDENCE_NO_OFFSET", {item.code for item in validate_true_evidence(no_offset)})

        missing = copy.deepcopy(event)
        missing["evidence_ref"] = None
        self.assertIn("E_EVIDENCE_NOT_RESOLVED", {item.code for item in validate_true_evidence(missing)})

        no_key = copy.deepcopy(event)
        del no_key["evidence_key"]
        self.assertIn("E_EVIDENCE_PROJECTION", {item.code for item in validate_true_evidence(no_key)})

        no_correlation = copy.deepcopy(event)
        del no_correlation["correlation"]
        self.assertIn("E_EVIDENCE_PROJECTION", {item.code for item in validate_true_evidence(no_correlation)})

        with self.assertRaises(EvidenceGateError):
            assert_true_evidence(not_replayable)

    def test_projection_and_manifest_projection_follow_correlation(self) -> None:
        event = member_json("fixtures/positive/event.json")
        self.assertEqual((), validate_projection(event))
        self.assertEqual((), validate_manifest_projection(event, seed=4919, run_marker="run-1"))
        self.assertNotEqual((), validate_manifest_projection(event, seed=1, run_marker="run-1"))

        wrong_seed = copy.deepcopy(event)
        wrong_seed["evidence_key"]["cid_seed"] = 1
        self.assertIn("E_EVIDENCE_PROJECTION", {item.code for item in validate_projection(wrong_seed)})
        wrong_ref_cid = copy.deepcopy(event)
        wrong_ref_cid["evidence_ref"]["community_id"] = "1:other"
        self.assertIn("E_EVIDENCE_PROJECTION", {item.code for item in validate_projection(wrong_ref_cid)})
        wrong_producer = copy.deepcopy(event)
        wrong_producer["evidence_ref"]["produced_by"] = "zeek"
        self.assertIn("E_EVIDENCE_PRODUCER", {item.code for item in validate_projection(wrong_producer)})

    def test_projection_helper_uses_correlation_identity(self) -> None:
        correlation = member_json("fixtures/positive/correlation-context.json")
        key = project_evidence_key(correlation, "run-1", {"start": "2026-12-14T00:00:00.000001Z", "end": "2026-12-14T00:00:00.000002Z"})
        self.assertEqual(correlation["community_id"], key["community_id"])
        self.assertEqual(correlation["seed"], key["cid_seed"])
        self.assertEqual(correlation["direction"], key["direction"])
        self.assertEqual("run-1", key["run_marker"])
        resolved = resolve_evidence(full_key(), event_id=EVENT_ID, index=self.index, now=NOW, correlation=correlation)
        self.assertTrue(resolved.resolved)
        wrong = full_key()
        wrong["direction"] = "server_to_client"
        self.assertFalse(
            resolve_evidence(wrong, event_id=EVENT_ID, index=self.index, now=NOW, correlation=correlation).resolved
        )

    def test_replay_command_uses_real_tcpreplay_and_structured_binding(self) -> None:
        evidence = {
            "pcap_sha256": PCAP_SHA,
            "pcap_uri": "file:///evidence/pcap-1.pcapng",
            "interface": "m1-poc",
        }
        command = build_replay_command(
            pcap_sha256=PCAP_SHA,
            pcap_uri="file:///evidence/pcap-1.pcapng",
            interface="m1-poc",
            packet_span={"start_packet_no": 100, "end_packet_no": 101, "packet_index": 100, "byte_offset": 6400},
        )
        self.assertEqual("tcpreplay -i m1-poc file:///evidence/pcap-1.pcapng", command)
        self.assertTrue(replay_command_binds_evidence(command, evidence))
        self.assertFalse(replay_command_binds_evidence(f"echo {PCAP_SHA}", evidence))
        self.assertFalse(
            replay_command_binds_evidence(
                f"tcpreplay --pcap-sha256={PCAP_SHA} --pcap-uri={evidence['pcap_uri']} -i m1-poc", evidence
            )
        )
        self.assertFalse(replay_command_binds_evidence("tcpreplay -i other file:///evidence/pcap-1.pcapng", evidence))
        self.assertFalse(replay_command_binds_evidence("tcpreplay -i m1-poc file:///evidence/other.pcapng", evidence))
        self.assertFalse(replay_command_binds_evidence("tcpreplay m1-poc file:///evidence/pcap-1.pcapng", evidence))
        self.assertFalse(
            replay_command_binds_evidence(command, {**evidence, "pcap_sha256": "0" * 64})
        )

    def test_golden_resolutions_are_deterministic(self) -> None:
        full = resolve_evidence(full_key(), event_id=EVENT_ID, index=self.index, now=NOW, evaluation_end=EVALUATION_END)
        window = resolve_evidence(window_key(), event_id=EVENT_ID, index=self.index, now=NOW, evaluation_end=EVALUATION_END)
        self.assertEqual(
            json.loads((FIXTURES / "golden-resolved-full.json").read_text(encoding="utf-8")),
            full.as_dict(),
        )
        self.assertEqual(
            json.loads((FIXTURES / "golden-resolved-window.json").read_text(encoding="utf-8")),
            window.as_dict(),
        )


if __name__ == "__main__":
    unittest.main()
