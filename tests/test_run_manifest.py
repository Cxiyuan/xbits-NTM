from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from xbits_ntm.run_manifest import (
    RunManifestError,
    create_snapshot,
    manifest_sha256,
    validate_run_manifest,
    validate_run_pair,
    verify_snapshot_pair,
)


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class RunManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.offline = json.loads((FIXTURES / "run-manifest-offline.json").read_text(encoding="utf-8"))
        cls.online = json.loads((FIXTURES / "run-manifest-online.json").read_text(encoding="utf-8"))

    def test_tracked_schemas_are_draft_2020_12(self) -> None:
        paths = sorted((ROOT / "src" / "xbits_ntm" / "schemas").glob("*.json"))
        self.assertEqual(3, len(paths))
        for path in paths:
            with self.subTest(path=path.name):
                Draft202012Validator.check_schema(json.loads(path.read_text(encoding="utf-8")))

    def test_valid_offline_and_online_pair(self) -> None:
        offline, online = validate_run_pair(self.offline, self.online)
        self.assertEqual("offline", offline["network_mode"])
        self.assertEqual("online", online["network_mode"])
        self.assertNotEqual(offline["run_id"], online["run_id"])

    def test_same_run_id_for_pair_fails(self) -> None:
        online = copy.deepcopy(self.online)
        online["run_id"] = self.offline["run_id"]
        with self.assertRaisesRegex(RunManifestError, "independent run_ids"):
            validate_run_pair(self.offline, online)

    def test_offline_artifact_must_be_frozen(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["artifacts"]["pcap"] = {"artifact_id": None, "sha256": None, "status": "not_applicable"}
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest)

    def test_zero_engine_hash_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["engines"]["suricata"]["binary_sha256"] = "0" * 64
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest)

    def test_asset_scope_policy_drift_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["policies"]["asset_scope"]["unknown_reason_code"] = "R_WRONG"
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest)

    def test_community_id_seed_must_be_explicit(self) -> None:
        manifest = copy.deepcopy(self.offline)
        del manifest["community_id"]["seed"]
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest)

    def test_snapshot_pair_is_exact(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z")
        close = create_snapshot(self.offline, "close", "2026-12-14T04:20:01.000000Z")
        self.assertEqual(manifest_sha256(self.offline), verify_snapshot_pair(start, close))

    def test_snapshot_does_not_alias_caller_manifest(self) -> None:
        manifest = copy.deepcopy(self.offline)
        start = create_snapshot(manifest, "start", "2026-12-14T04:10:01.000000Z")
        manifest["engines"]["zeek"]["binary_sha256"] = "9" * 64
        self.assertNotEqual("9" * 64, start["manifest"]["engines"]["zeek"]["binary_sha256"])

    def test_snapshot_detects_each_required_drift_class(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z")
        mutations = {
            "sha": lambda item: item["engines"]["zeek"].__setitem__("binary_sha256", "9" * 64),
            "seed": lambda item: item["community_id"].__setitem__("seed", 1),
            "source": lambda item: item["community_id"]["sources"].__setitem__("zeek", "suricata_native"),
            "marker": lambda item: item.__setitem__("run_marker", "offline-m1-drifted"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                changed = copy.deepcopy(self.offline)
                mutate(changed)
                with self.assertRaises(RunManifestError):
                    close = create_snapshot(changed, "close", "2026-12-14T04:20:01.000000Z")
                    verify_snapshot_pair(start, close)

    def test_snapshot_digest_tamper_fails(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z")
        close = create_snapshot(self.offline, "close", "2026-12-14T04:20:01.000000Z")
        close["manifest_sha256"] = "f" * 64
        with self.assertRaisesRegex(RunManifestError, "does not match"):
            verify_snapshot_pair(start, close)

    def test_close_before_start_fails(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:20:00.000000Z")
        close = create_snapshot(self.offline, "close", "2026-12-14T04:10:00.000000Z")
        with self.assertRaisesRegex(RunManifestError, "predates"):
            verify_snapshot_pair(start, close)

    def test_snapshot_cannot_predate_manifest_creation(self) -> None:
        with self.assertRaisesRegex(RunManifestError, "predates manifest creation"):
            create_snapshot(self.offline, "start", "2026-12-14T04:09:59.000000Z")


if __name__ == "__main__":
    unittest.main()
