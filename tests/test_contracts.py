from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.contracts import (
    ARCHITECTURE_PATH,
    REGISTRY_BINDINGS,
    REQUIRED_BUILD_INPUTS,
    SCHEMA_BINDINGS,
    SCHEMA_IDS,
    SUPPORT_BINDINGS,
    ContractBundleError,
    build_contract_manifest,
    canonical_json_bytes,
    load_contract_bundle,
    render_types_module,
    verify_manifest_binding,
)


FREEZE_TIME = "2026-12-14T04:06:14.780139Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SyntheticBundle:
    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.root = workspace / "item63-contracts-v0.1"
        self.root.mkdir(parents=True)
        self.architecture = workspace / "item63-engine-data-architecture-v0.6.md"
        self._write_bundle()

    def _write_json(self, relative: str, value: object) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def _base_schema(self, identifier: str, title: str) -> dict:
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": identifier,
            "title": title,
            "type": "object",
        }

    def _write_bundle(self) -> None:
        self.architecture.write_text("# architecture v0.6\n", encoding="utf-8")
        reasons = [f"R_SYNTHETIC_{index:02d}" for index in range(35)]
        metrics = [f"M_SYNTHETIC_{index:02d}" for index in range(13)]
        locators = [f"L_SYNTHETIC_{index:02d}" for index in range(6)]
        fields = [{"name_pattern": f"^field_{index}$", "domain": "test"} for index in range(19)]
        invariants = [
            {"id": f"CI-SYNTHETIC-{index:03d}", "scope": "test", "assertion": "test"}
            for index in range(39)
        ]

        event = self._base_schema(SCHEMA_IDS["event"], "Synthetic event")
        event["properties"] = {"event_kind": {"enum": ["signature_hit", "session"]}}
        event["$defs"] = {
            "reasonCode": {"enum": reasons},
            "locatorReasonCode": {"oneOf": [{"enum": locators}]},
        }
        metrics_schema = self._base_schema(SCHEMA_IDS["metrics"], "Synthetic metrics")
        metrics_schema["$defs"] = {"metricReasonCode": {"enum": metrics}}

        schemas = {
            "event": event,
            "metrics": metrics_schema,
            "acceptance": self._base_schema(SCHEMA_IDS["acceptance"], "Synthetic acceptance"),
            "gt_evaluation": self._base_schema(SCHEMA_IDS["gt_evaluation"], "Synthetic GT"),
            "module_objects": self._base_schema(SCHEMA_IDS["module_objects"], "Synthetic modules"),
            "reason_registry": {
                **self._base_schema(SCHEMA_IDS["reason_registry"], "Synthetic reason registry"),
                "required": ["schema", "registry_version", "status", "frozen_at", "codes"],
                "properties": {"codes": {"type": "array"}},
            },
        }
        for name, relative in SCHEMA_BINDINGS.items():
            self._write_json(relative, schemas[name])

        reason_registry = {
            "schema": "xbits.reason-codes/v1",
            "registry_version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "codes": [
                {
                    "code": code,
                    "status": "active",
                    "applicable_scopes": ["finding"],
                }
                for code in reasons
            ],
        }
        runtime_registry = {
            "schema": "xbits.runtime-reason-codes/v1",
            "registry_version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "metric_codes": [{"code": code, "allowed_groups": ["capture"]} for code in metrics],
            "locator_codes": [{"code": code} for code in locators],
        }
        field_registry = {
            "schema": "xbits.field-registry/v1",
            "registry_version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "fields": fields,
        }
        threshold_registry = {
            "schema": "xbits.security-threshold-registry/v1",
            "registry_version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "tiers": [
                {
                    "tier": "T1",
                    "decision_mode": "gate",
                    "max_false_positive_per_mille": 10,
                    "max_absolute_per_week": 2,
                    "min_detection_ratio": 0.95,
                    "max_false_negative_per_mille": 50,
                },
                {
                    "tier": "T2",
                    "decision_mode": "gate",
                    "max_false_positive_per_mille": 50,
                    "max_absolute_per_week": 10,
                    "min_detection_ratio": 0.85,
                    "max_false_negative_per_mille": 150,
                },
                {
                    "tier": "T3",
                    "decision_mode": "observation_only",
                    "max_false_positive_per_mille": None,
                    "max_absolute_per_week": None,
                    "min_detection_ratio": None,
                    "max_false_negative_per_mille": None,
                },
            ],
        }
        load_set = self.root / SUPPORT_BINDINGS["load_set"]
        load_set.write_text("rule_id\n" + "".join(f"rule-{i}\n" for i in range(1, 2533)), encoding="utf-8")
        artifact_registry = {
            "schema": "xbits.security-artifact-registry/v1",
            "registry_version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "load_set": {
                "artifact_id": "synthetic-load-set",
                "path": SUPPORT_BINDINGS["load_set"],
                "sha256": _sha(load_set.read_bytes()),
                "rows": 2532,
                "status": "frozen",
            },
            "ground_truth": {"artifact_id": None, "sha256": None, "status": "pending_external_freeze"},
            "scenario_manifest": {"artifact_id": None, "sha256": None, "status": "pending_external_freeze"},
        }
        registries = {
            "reason": reason_registry,
            "runtime": runtime_registry,
            "field": field_registry,
            "threshold": threshold_registry,
            "artifact": artifact_registry,
        }
        for name, relative in REGISTRY_BINDINGS.items():
            self._write_json(relative, registries[name])

        invariant_registry = {
            "schema": "xbits.contract-invariants/v1",
            "version": "synthetic-v1",
            "status": "frozen",
            "frozen_at": FREEZE_TIME,
            "validator": SUPPORT_BINDINGS["validator"],
            "invariants": invariants,
        }
        self._write_json(SUPPORT_BINDINGS["invariants"], invariant_registry)
        validator = self.root / SUPPORT_BINDINGS["validator"]
        validator.write_text(
            "#!/usr/bin/env python3\nimport sys\nif '--self-test' not in sys.argv:\n    raise SystemExit(2)\nprint('PASS self-test:71-negative-cases')\n",
            encoding="utf-8",
        )
        self.rewrite_sums()

    def rewrite_sums(self) -> None:
        lines = []
        for logical_name in sorted(REQUIRED_BUILD_INPUTS):
            target = (self.root / logical_name).resolve()
            lines.append(f"{_sha(target.read_bytes())}  {logical_name}")
        (self.root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


class ContractBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="xbits-contract-")
        self.addCleanup(self.temporary.cleanup)
        self.bundle = SyntheticBundle(Path(self.temporary.name))

    def test_manifest_is_generated_from_schemas_and_registries(self) -> None:
        manifest = build_contract_manifest(self.bundle.root)
        self.assertEqual("ready", manifest["status"])
        self.assertEqual(15, manifest["file_count"])
        self.assertEqual(6, manifest["counts"]["schemas"])
        self.assertEqual(5, manifest["counts"]["registries"])
        self.assertEqual(39, manifest["counts"]["invariants"])
        self.assertEqual(35, manifest["counts"]["security_reason_codes"])
        self.assertEqual(13, manifest["counts"]["metric_reason_codes"])
        self.assertEqual(6, manifest["counts"]["locator_reason_codes"])
        self.assertEqual(19, manifest["counts"]["field_name_patterns"])
        self.assertEqual(["T1", "T2", "T3"], manifest["projection"]["threshold_tiers"])

    def test_repeated_generation_is_deterministic(self) -> None:
        first = build_contract_manifest(self.bundle.root)
        second = build_contract_manifest(self.bundle.root)
        self.assertEqual(first, second)

    def test_generated_types_are_executable_and_match_projection(self) -> None:
        manifest = build_contract_manifest(self.bundle.root)
        source = render_types_module(manifest)
        namespace: dict[str, object] = {}
        exec(compile(source, "<generated-contract-types>", "exec"), namespace)
        self.assertEqual(tuple(manifest["projection"]["security_reason_codes"]), namespace["SECURITY_REASON_CODES"])
        self.assertEqual(tuple(manifest["projection"]["field_name_patterns"]), namespace["FIELD_NAME_PATTERNS"])
        self.assertEqual(manifest["bundle_sha256"], namespace["CONTRACT_BUNDLE_SHA256"])

    def test_file_digest_drift_fails(self) -> None:
        self.bundle.architecture.write_text("drifted\n", encoding="utf-8")
        with self.assertRaisesRegex(ContractBundleError, "digest mismatch"):
            load_contract_bundle(self.bundle.root)

    def test_architecture_version_drift_fails(self) -> None:
        self.bundle.architecture.write_text("# architecture v0.5\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "heading does not bind v0.6"):
            load_contract_bundle(self.bundle.root)

    def test_schema_id_drift_fails(self) -> None:
        path = self.bundle.root / SCHEMA_BINDINGS["event"]
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["$id"] = "urn:test:wrong"
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "schema id drifted"):
            load_contract_bundle(self.bundle.root)

    def test_schema_enum_projection_is_generated_without_a_hand_copy(self) -> None:
        path = self.bundle.root / SCHEMA_BINDINGS["event"]
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["properties"]["event_kind"]["enum"].append("unknown_kind")
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        manifest = build_contract_manifest(self.bundle.root)
        self.assertEqual(["signature_hit", "session", "unknown_kind"], manifest["projection"]["event_kinds"])

    def test_security_reason_projection_drift_fails(self) -> None:
        path = self.bundle.root / SCHEMA_BINDINGS["event"]
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["$defs"]["reasonCode"]["enum"].pop()
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "security reason enum"):
            load_contract_bundle(self.bundle.root)

    def test_metric_reason_projection_drift_fails(self) -> None:
        path = self.bundle.root / SCHEMA_BINDINGS["metrics"]
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["$defs"]["metricReasonCode"]["enum"].pop()
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "metric reason enum"):
            load_contract_bundle(self.bundle.root)

    def test_locator_reason_projection_drift_fails(self) -> None:
        path = self.bundle.root / SCHEMA_BINDINGS["event"]
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema["$defs"]["locatorReasonCode"]["oneOf"][0]["enum"].pop()
        path.write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "locator reason enum"):
            load_contract_bundle(self.bundle.root)

    def test_invariant_count_drift_fails(self) -> None:
        path = self.bundle.root / SUPPORT_BINDINGS["invariants"]
        registry = json.loads(path.read_text(encoding="utf-8"))
        registry["invariants"].pop()
        path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "invariant count"):
            load_contract_bundle(self.bundle.root)

    def test_frozen_timestamp_drift_fails(self) -> None:
        path = self.bundle.root / REGISTRY_BINDINGS["field"]
        registry = json.loads(path.read_text(encoding="utf-8"))
        registry["frozen_at"] = "2026-12-14T04:06:15.000000Z"
        path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "freeze timestamp"):
            load_contract_bundle(self.bundle.root)

    def test_load_set_registry_digest_mismatch_fails(self) -> None:
        path = self.bundle.root / SUPPORT_BINDINGS["load_set"]
        path.write_text(path.read_text(encoding="utf-8") + "extra\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "does not match its registry binding"):
            load_contract_bundle(self.bundle.root)

    def test_validator_self_test_is_mandatory(self) -> None:
        validator = self.bundle.root / SUPPORT_BINDINGS["validator"]
        validator.write_text("import sys\nraise SystemExit(1)\n", encoding="utf-8")
        self.bundle.rewrite_sums()
        with self.assertRaisesRegex(ContractBundleError, "self-test failed"):
            load_contract_bundle(self.bundle.root)

    def test_duplicate_manifest_path_fails(self) -> None:
        sums_path = self.bundle.root / "SHA256SUMS"
        lines = sums_path.read_text(encoding="utf-8").splitlines()
        sums_path.write_text("\n".join([*lines, lines[0]]) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ContractBundleError, "duplicate manifest path"):
            load_contract_bundle(self.bundle.root)

    def test_required_build_input_cannot_be_removed(self) -> None:
        sums_path = self.bundle.root / "SHA256SUMS"
        lines = sums_path.read_text(encoding="utf-8").splitlines()
        sums_path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ContractBundleError, "required build inputs"):
            load_contract_bundle(self.bundle.root)

    def test_architecture_binding_is_frozen(self) -> None:
        manifest = build_contract_manifest(self.bundle.root)
        self.assertEqual(ARCHITECTURE_PATH, manifest["architecture"]["logical_name"])
        self.assertEqual("v0.6", manifest["architecture"]["version"])

    def test_saved_manifest_must_match_rebuilt_projection(self) -> None:
        manifest = build_contract_manifest(self.bundle.root)
        path = Path(self.temporary.name) / "contract-manifest.json"
        path.write_bytes(canonical_json_bytes(manifest) + b"\n")
        self.assertEqual(manifest["bundle_sha256"], verify_manifest_binding(path, self.bundle.root))
        manifest["status"] = "drifted"
        path.write_bytes(canonical_json_bytes(manifest) + b"\n")
        with self.assertRaisesRegex(ContractBundleError, "differs from the frozen bundle"):
            verify_manifest_binding(path, self.bundle.root)


if __name__ == "__main__":
    unittest.main()
