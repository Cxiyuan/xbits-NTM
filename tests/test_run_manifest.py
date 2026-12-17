from __future__ import annotations

import copy
import hashlib
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, build_contract_manifest
from xbits_ntm.run_manifest import (
    RunManifestError,
    create_snapshot,
    manifest_sha256,
    validate_run_manifest,
    validate_run_pair,
    verify_run_inputs,
    verify_snapshot_pair,
)


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class RunManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.offline = json.loads((FIXTURES / "run-manifest-offline.json").read_text(encoding="utf-8"))
        cls.online = json.loads((FIXTURES / "run-manifest-online.json").read_text(encoding="utf-8"))
        cls.contract_manifest = {
            "schema": "xbits.security.contract-bundle-manifest/v1",
            "status": "ready",
            "bundle_sha256": "9" * 64,
            "projection": {
                "security_reason_codes": ["R_SMB_DOMAIN_ABSENT", "R_ASSET_SCOPE_UNKNOWN"],
            },
        }
        contract_digest = manifest_sha256(cls.contract_manifest)
        for manifest in (cls.offline, cls.online):
            manifest["contract_bundle"] = {
                "manifest_sha256": contract_digest,
                "bundle_sha256": cls.contract_manifest["bundle_sha256"],
            }

    def test_tracked_schemas_are_draft_2020_12(self) -> None:
        paths = sorted((ROOT / "src" / "xbits_ntm" / "schemas").glob("*.json"))
        self.assertEqual(
            {
                "contract-bundle-manifest-v1.schema.json",
                "contract-pin-v1.schema.json",
                "db-plugin-image-release-v1.schema.json",
                "run-manifest-v1.schema.json",
                "run-snapshot-v1.schema.json",
            },
            {path.name for path in paths},
        )
        for path in paths:
            with self.subTest(path=path.name):
                Draft202012Validator.check_schema(json.loads(path.read_text(encoding="utf-8")))

    def test_valid_offline_and_online_pair(self) -> None:
        offline, online = validate_run_pair(self.offline, self.online, contract_manifest=self.contract_manifest)
        self.assertEqual("offline", offline["network_mode"])
        self.assertEqual("online", online["network_mode"])
        self.assertNotEqual(offline["run_id"], online["run_id"])

    def test_same_run_id_for_pair_fails(self) -> None:
        online = copy.deepcopy(self.online)
        online["run_id"] = self.offline["run_id"]
        with self.assertRaisesRegex(RunManifestError, "independent run_ids"):
            validate_run_pair(self.offline, online, contract_manifest=self.contract_manifest)

    def test_offline_artifact_must_be_frozen(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["artifacts"]["pcap"] = {"artifact_id": None, "sha256": None, "status": "not_applicable"}
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_zero_engine_hash_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["engines"]["suricata"]["binary_sha256"] = "0" * 64
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_asset_scope_policy_drift_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["policies"]["asset_scope"]["unknown_reason_code"] = "R_WRONG"
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_contract_manifest_digest_mismatch_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["contract_bundle"]["manifest_sha256"] = "a" * 64
        with self.assertRaisesRegex(RunManifestError, "manifest_sha256 does not match"):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_contract_bundle_digest_mismatch_fails(self) -> None:
        manifest = copy.deepcopy(self.offline)
        manifest["contract_bundle"]["bundle_sha256"] = "a" * 64
        with self.assertRaisesRegex(RunManifestError, "bundle_sha256 does not match"):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_policy_reason_codes_must_be_in_contract_projection(self) -> None:
        contract_manifest = copy.deepcopy(self.contract_manifest)
        contract_manifest["projection"]["security_reason_codes"] = ["R_SMB_DOMAIN_ABSENT"]
        manifest = copy.deepcopy(self.offline)
        manifest["contract_bundle"]["manifest_sha256"] = manifest_sha256(contract_manifest)
        with self.assertRaisesRegex(RunManifestError, "policy reason codes differ"):
            validate_run_manifest(manifest, contract_manifest=contract_manifest)

    def test_policy_reason_literals_match_registry_derived_projection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xbits-contract-fixture-") as temporary:
            root = Path(temporary)
            with tarfile.open(FIXTURES / "item63-contracts-v0.6.1.tar.gz", mode="r:gz") as archive:
                archive.extractall(root, filter="data")
            contract_manifest = build_contract_manifest(
                root / "item63-contracts-v0.6.1",
                expected_pin=DEFAULT_CONTRACT_PIN_PATH,
            )
        manifest = copy.deepcopy(self.offline)
        manifest["contract_bundle"] = {
            "manifest_sha256": manifest_sha256(contract_manifest),
            "bundle_sha256": contract_manifest["bundle_sha256"],
        }
        validate_run_manifest(manifest, contract_manifest=contract_manifest)
        projection = set(contract_manifest["projection"]["security_reason_codes"])
        self.assertTrue({"R_SMB_DOMAIN_ABSENT", "R_ASSET_SCOPE_UNKNOWN"}.issubset(projection))

    def test_community_id_seed_must_be_explicit(self) -> None:
        manifest = copy.deepcopy(self.offline)
        del manifest["community_id"]["seed"]
        with self.assertRaises(RunManifestError):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_online_rules_must_be_frozen(self) -> None:
        manifest = copy.deepcopy(self.online)
        manifest["artifacts"]["rules"] = {
            "artifact_id": None,
            "sha256": None,
            "status": "not_applicable",
        }
        with self.assertRaisesRegex(RunManifestError, "online run requires a frozen rules artifact"):
            validate_run_manifest(manifest, contract_manifest=self.contract_manifest)

    def test_real_run_input_digests_are_recomputed(self) -> None:
        manifest = copy.deepcopy(self.offline)
        with tempfile.TemporaryDirectory(prefix="xbits-run-inputs-") as temporary:
            root = Path(temporary)
            engine_files: dict[str, dict[str, Path]] = {}
            for engine in ("suricata", "zeek", "ndpi"):
                binary = root / f"{engine}.bin"
                config = root / f"{engine}.yaml"
                binary.write_bytes(f"binary:{engine}\n".encode())
                config.write_bytes(f"config:{engine}\n".encode())
                manifest["engines"][engine]["binary_sha256"] = _sha(binary.read_bytes())
                manifest["engines"][engine]["config_sha256"] = _sha(config.read_bytes())
                engine_files[engine] = {"binary": binary, "config": config}

            artifact_files: dict[str, Path] = {}
            for artifact in ("pcap", "rules", "ground_truth", "scenario"):
                path = root / f"{artifact}.dat"
                path.write_bytes(f"artifact:{artifact}\n".encode())
                manifest["artifacts"][artifact]["sha256"] = _sha(path.read_bytes())
                artifact_files[artifact] = path

            self.assertEqual(
                manifest_sha256(manifest),
                verify_run_inputs(
                    manifest,
                    contract_manifest=self.contract_manifest,
                    engine_files=engine_files,
                    artifact_files=artifact_files,
                ),
            )
            engine_files["zeek"]["config"].write_bytes(b"drifted\n")
            with self.assertRaisesRegex(RunManifestError, "zeek config digest differs"):
                verify_run_inputs(
                    manifest,
                    contract_manifest=self.contract_manifest,
                    engine_files=engine_files,
                    artifact_files=artifact_files,
                )

    def test_not_applicable_artifact_file_is_rejected(self) -> None:
        manifest = copy.deepcopy(self.online)
        with tempfile.TemporaryDirectory(prefix="xbits-run-artifacts-") as temporary:
            root = Path(temporary)
            engine_files: dict[str, dict[str, Path]] = {}
            for engine in ("suricata", "zeek", "ndpi"):
                binary = root / f"{engine}.bin"
                config = root / f"{engine}.yaml"
                binary.write_bytes(f"binary:{engine}\n".encode())
                config.write_bytes(f"config:{engine}\n".encode())
                manifest["engines"][engine]["binary_sha256"] = _sha(binary.read_bytes())
                manifest["engines"][engine]["config_sha256"] = _sha(config.read_bytes())
                engine_files[engine] = {"binary": binary, "config": config}
            rules = root / "rules.dat"
            rules.write_bytes(b"rules\n")
            manifest["artifacts"]["rules"]["sha256"] = _sha(rules.read_bytes())
            ground_truth = root / "ground-truth.json"
            ground_truth.write_bytes(b"not applicable\n")
            with self.assertRaisesRegex(RunManifestError, "not-applicable artifact ground_truth must not supply a file"):
                verify_run_inputs(
                    manifest,
                    contract_manifest=self.contract_manifest,
                    engine_files=engine_files,
                    artifact_files={"rules": rules, "ground_truth": ground_truth},
                )

    def test_snapshot_pair_is_exact(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z", contract_manifest=self.contract_manifest)
        close = create_snapshot(self.offline, "close", "2026-12-14T04:20:01.000000Z", contract_manifest=self.contract_manifest)
        self.assertEqual(manifest_sha256(self.offline), verify_snapshot_pair(start, close, contract_manifest=self.contract_manifest))

    def test_snapshot_does_not_alias_caller_manifest(self) -> None:
        manifest = copy.deepcopy(self.offline)
        start = create_snapshot(manifest, "start", "2026-12-14T04:10:01.000000Z", contract_manifest=self.contract_manifest)
        manifest["engines"]["zeek"]["binary_sha256"] = "9" * 64
        self.assertNotEqual("9" * 64, start["manifest"]["engines"]["zeek"]["binary_sha256"])

    def test_snapshot_detects_each_required_drift_class(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z", contract_manifest=self.contract_manifest)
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
                    close = create_snapshot(changed, "close", "2026-12-14T04:20:01.000000Z", contract_manifest=self.contract_manifest)
                    verify_snapshot_pair(start, close, contract_manifest=self.contract_manifest)

    def test_snapshot_digest_tamper_fails(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:10:01.000000Z", contract_manifest=self.contract_manifest)
        close = create_snapshot(self.offline, "close", "2026-12-14T04:20:01.000000Z", contract_manifest=self.contract_manifest)
        close["manifest_sha256"] = "f" * 64
        with self.assertRaisesRegex(RunManifestError, "does not match"):
            verify_snapshot_pair(start, close, contract_manifest=self.contract_manifest)

    def test_close_before_start_fails(self) -> None:
        start = create_snapshot(self.offline, "start", "2026-12-14T04:20:00.000000Z", contract_manifest=self.contract_manifest)
        close = create_snapshot(self.offline, "close", "2026-12-14T04:10:00.000000Z", contract_manifest=self.contract_manifest)
        with self.assertRaisesRegex(RunManifestError, "predates"):
            verify_snapshot_pair(start, close, contract_manifest=self.contract_manifest)

    def test_snapshot_cannot_predate_manifest_creation(self) -> None:
        with self.assertRaisesRegex(RunManifestError, "predates manifest creation"):
            create_snapshot(self.offline, "start", "2026-12-14T04:09:59.000000Z", contract_manifest=self.contract_manifest)


if __name__ == "__main__":
    unittest.main()
