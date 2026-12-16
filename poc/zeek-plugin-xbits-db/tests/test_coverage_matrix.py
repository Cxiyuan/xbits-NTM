from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib.artifacts import (  # noqa: E402
    REPO_ROOT,
    SCRIPTS_DB,
    field_index,
    find_overlay_path,
)

if str(SCRIPTS_DB) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DB))

import validate_coverage  # noqa: E402


def _structured_field(name: str, **overrides: Any) -> dict[str, Any]:
    protocol = name.split(".", 1)[0]
    field: dict[str, Any] = {
        "canonical_name": name,
        "field_role": "observation",
        "producer": "zeek_plugin",
        "output_location": f"/fields/{name}",
        "python_kind": "string",
        "type": "string",
        "nullable": False,
        "allowed_states": ["present", "absent", "not_observed", "not_applicable"],
        "allowed_reason_codes_per_state": {
            "present": [],
            "absent": ["R_FIELD_STRUCTURALLY_ABSENT"],
            "not_applicable": ["R_FIELD_NOT_APPLICABLE"],
            "not_observed": ["R_ENCRYPTED_CONTENT", "R_FIELD_DECODE_UNSUPPORTED"],
        },
        "witness_type": "wire_field",
        "scope": "session",
        "applicability_predicate": {"op": "always"},
        "sensitivity": "none",
        "persistence_boundary": "event_field",
        "overlay_severity": "must",
        "severity": "must",
        "delivery_state": "planned",
        "analyzer_component": f"xbits/db/{protocol}",
    }
    field.update(overrides)
    return field


def synthetic_overlay() -> dict[str, Any]:
    protocols: dict[str, Any] = {}
    for protocol in ("postgresql", "mysql", "redis", "mssql", "oracle"):
        fields = [_structured_field(f"{protocol}.connection_outcome", python_kind="string")]
        if protocol == "postgresql":
            fields = [
                _structured_field(
                    "postgresql.error_phase",
                    python_kind="enum",
                    type="enum",
                    enum=["auth", "statement", "protocol"],
                ),
                _structured_field(
                    "postgresql.ssl_negotiated",
                    python_kind="boolean",
                    type="boolean",
                ),
                _structured_field("postgresql.connection_outcome", python_kind="string"),
            ]
        protocols[protocol] = {
            "protocol": protocol,
            "fields": fields,
            "overlay_must_fields": [f["canonical_name"] for f in fields],
            "overlay_field_count": len(fields),
            "overlay_must_count": len(fields),
            "overlay_should_count": 0,
        }
    return {
        "schema": "xbits.db-field-overlay/v0.7-r4-test-synthetic",
        "protocols": protocols,
        "totals": {"fields": 7, "must_fields": 7, "should_fields": 0},
        "base_catalog": {},
    }


class CoverageValidatorTests(unittest.TestCase):
    def test_advisory_or_pr1_overlay_artifact(self) -> None:
        path = find_overlay_path()
        if path is None:
            self.skipTest("PR-1 formal overlay and local advisory overlay v0.3 JSON are absent")
        overlay = json.loads(path.read_text(encoding="utf-8"))
        report = validate_coverage.validate_overlay_file(path, strict_structured=False)
        self.assertEqual("pass", report["status"], report["findings"])
        computed = report["computed"]
        self.assertEqual(computed["fields"], sum(p["fields"] for p in computed["protocols"].values()))
        self.assertEqual(computed["must"], sum(p["must"] for p in computed["protocols"].values()))
        self.assertEqual(computed["should"], computed["fields"] - computed["must"])
        schema = str(overlay.get("schema", ""))
        if "v0.3-candidate" in schema or "v0.3.2-candidate" in schema or "v0.3.3-candidate" in schema:
            expected_totals = (130, 90, 40) if "v0.3.2" in schema or "v0.3.3" in schema else (127, 90, 37)
            self.assertEqual(
                expected_totals,
                (computed["fields"], computed["must"], computed["should"]),
            )
            self.assertEqual(requested_protocol_counts(overlay), {
                k: (v["fields"], v["must"], v["should"])
                for k, v in computed["protocols"].items()
            })
            if "v0.3.2" in schema or "v0.3.3" in schema:
                self.assertEqual((30, 20, 10), computed["protocols"]["mssql"][
                    "fields"
                ] and (
                    computed["protocols"]["mssql"]["fields"],
                    computed["protocols"]["mssql"]["must"],
                    computed["protocols"]["mssql"]["should"],
                ))
                if "v0.3.3" in schema:
                    pre = overlay.get("pre_encryption_preserved_fields", {})
                    self.assertEqual(
                        {"ssl_requested", "ssl_negotiated"},
                        set(pre.get("postgresql", [])),
                    )
                    self.assertEqual(
                        {"server_version", "ssl_requested", "capability_flags", "ssl_negotiated"},
                        set(pre.get("mysql", [])),
                    )
                    self.assertEqual(
                        {"tds_version", "prelogin_encryption", "tls_negotiated", "session_encryption"},
                        set(pre.get("mssql", [])),
                    )
                    self.assertEqual({"tls_detected"}, set(pre.get("redis", [])))
                    self.assertEqual(
                        {"native_encryption", "tls_negotiated"},
                        set(pre.get("oracle", [])),
                    )
                    parse_blind = overlay.get("parse_blind_B", [])
                    self.assertEqual(9, len(parse_blind))
                    self.assertIn("R_FIELD_ENUM_UNKNOWN", parse_blind)
                    self.assertNotIn("R_ENCRYPTED_CONTENT", parse_blind)
                for required_mssql_error_field in (
                    "mssql.error_severity",
                    "mssql.error_state",
                    "mssql.error_line",
                ):
                    self.assertIn(
                        required_mssql_error_field,
                        {
                            str(entry.get("canonical_name"))
                            for entry in validate_coverage.extract_overlay_fields(overlay)[0]["mssql"]
                        },
                    )
            strict_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertEqual("fail", strict_report["status"])
            kinds = {finding["kind"] for finding in strict_report["findings"]}
            self.assertIn("structured_column_missing", kinds)
            self.assertIn("enum_missing", kinds)
        if "v0.7-r4" in schema:
            self.assertEqual((130, 90, 40), (computed["fields"], computed["must"], computed["should"]))
            strict_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertEqual("pass", strict_report["status"], strict_report["findings"])
        protocol_entries, _ = validate_coverage.extract_overlay_fields(overlay)
        self.assertFalse(
            any(
                str(entry.get("canonical_name", "")) == "db.encrypted"
                for entries in protocol_entries.values()
                for entry in entries
            )
        )
        self.assertNotIn('"unknown"', json.dumps(
            [
                entry
                for entries in validate_coverage.extract_overlay_fields(overlay)[0].values()
                for entry in entries
                if str(entry.get("canonical_name", "")).endswith("error_phase")
            ],
            ensure_ascii=False,
        ))

    def test_formal_pr1_artifacts_when_present(self) -> None:
        overlay = REPO_ROOT / "src/xbits_ntm/db/field_overlay_v0.7_r4.json"
        schema = REPO_ROOT / "src/xbits_ntm/db/db_observation_v1.schema.json"
        algorithms = REPO_ROOT / "src/xbits_ntm/db/db_algorithms_v1.json"
        coverage = REPO_ROOT / "poc/zeek-site/field-coverage-db-v0.7-r4.json"
        baseline = REPO_ROOT / "src/xbits_ntm/db/field_catalog_v0.7.json"
        present = [p for p in (overlay, schema, algorithms, coverage) if p.is_file()]
        if not present:
            self.skipTest("PR-1 artifacts not landed yet; dependency recorded in release_gate.py")
        report = validate_coverage.validate_artifacts(
            overlay=overlay if overlay.is_file() else None,
            coverage=coverage if coverage.is_file() else None,
            schema_path=schema if schema.is_file() else None,
            algorithms_path=algorithms if algorithms.is_file() else None,
            baseline=baseline if baseline.is_file() else None,
            strict_structured=True,
            expected_totals=(130, 90, 40),
        )
        self.assertEqual("pass", report["status"], report["findings"])

    def test_synthetic_valid_overlay_and_strict_structured_pass(self) -> None:
        overlay = synthetic_overlay()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(overlay), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(
                path,
                strict_structured=True,
                expected_totals=(7, 7, 0),
            )
            self.assertEqual("pass", report["status"], report["findings"])
            self.assertEqual(7, report["computed"]["fields"])

    def test_totals_mismatch_and_missing_coverage_field_rejected(self) -> None:
        overlay = synthetic_overlay()
        names = [f["canonical_name"] for p in overlay["protocols"].values() for f in p["fields"]]
        findings = validate_coverage.validate_coverage_map(
            {name: overlay["protocols"][name.split(".")[0]]["fields"][0] for name in []},
            {},
            path="x",
        )
        self.assertEqual([], findings)
        index = {name: {} for name in names}
        missing = names[:-1]
        findings = validate_coverage.validate_coverage_map(
            index,
            {"fields": [{"canonical_name": name, "delivery_state": "planned"} for name in missing]},
            path="coverage.json",
        )
        self.assertIn("coverage_missing_field", {f["kind"] for f in findings})
        extra = validate_coverage.validate_coverage_map(
            index,
            {"fields": [{"canonical_name": name, "delivery_state": "planned"} for name in names]
             + [{"canonical_name": "postgresql.unregistered", "delivery_state": "planned"}]},
            path="coverage.json",
        )
        self.assertIn("coverage_unregistered_field", {f["kind"] for f in extra})
        broken = copy.deepcopy(overlay)
        broken["totals"]["fields"] = 99
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            self.assertIn("totals_mismatch", {f["kind"] for f in report["findings"]})

    def test_planned_cannot_be_verified(self) -> None:
        overlay = synthetic_overlay()
        names = [f["canonical_name"] for p in overlay["protocols"].values() for f in p["fields"]]
        index = {name: {} for name in names}
        findings = validate_coverage.validate_coverage_map(
            index,
            {
                "fields": [
                    {
                        "canonical_name": names[0],
                        "delivery_state": "planned",
                        "verified": True,
                    }
                ]
                + [{"canonical_name": name, "delivery_state": "planned"} for name in names[1:]]
            },
            path="coverage.json",
        )
        self.assertIn("planned_marked_verified", {f["kind"] for f in findings})
        broken = synthetic_overlay()
        broken["protocols"]["postgresql"]["fields"][0]["delivery_state"] = "verified"
        broken["protocols"]["postgresql"]["fields"][0]["planned"] = True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            self.assertIn("planned_marked_verified", {f["kind"] for f in report["findings"]})

    def test_field_role_must_be_observation_and_nullable_false(self) -> None:
        broken = synthetic_overlay()
        field = broken["protocols"]["postgresql"]["fields"][0]
        field["field_role"] = "verdict"
        field["nullable"] = True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("field_role_non_observation", kinds)
            self.assertIn("nullable_must_be_false", kinds)

    def test_db_encrypted_rejected_in_overlay_and_coverage(self) -> None:
        broken = synthetic_overlay()
        broken["protocols"]["postgresql"]["fields"].append({"canonical_name": "db.encrypted"})
        broken["protocols"]["postgresql"]["overlay_field_count"] = len(broken["protocols"]["postgresql"]["fields"])
        broken["totals"]["fields"] = sum(len(p["fields"]) for p in broken["protocols"].values())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            self.assertIn("forbidden_db_encrypted", {f["kind"] for f in report["findings"]})
            self.assertIn("forbidden_field", {f["kind"] for f in report["findings"]})
        index = {"postgresql.connection_outcome": {}}
        coverage_findings = validate_coverage.validate_coverage_map(
            index,
            {"fields": [
                {"canonical_name": "postgresql.connection_outcome", "delivery_state": "planned"},
                {"canonical_name": "db.encrypted", "delivery_state": "planned"},
            ]},
            path="coverage.json",
        )
        self.assertIn("forbidden_db_encrypted", {f["kind"] for f in coverage_findings})

    def test_unknown_enum_present_and_placeholder_rejected(self) -> None:
        overlay = synthetic_overlay()
        index = field_index(overlay)
        good = {
            "fields": {
                "postgresql.error_phase": {
                    "state": "present",
                    "value": "auth",
                    "reason_code": None,
                }
            }
        }
        self.assertEqual([], validate_coverage.validate_observation_record(good, index))
        for bad_value, expected_kind in (
            ("unknown", "unknown_enum_placeholder_present"),
            ("bogus", "unknown_enum_present"),
        ):
            record = {
                "fields": {
                    "postgresql.error_phase": {
                        "state": "present",
                        "value": bad_value,
                        "reason_code": None,
                    }
                }
            }
            findings = validate_coverage.validate_observation_record(record, index)
            self.assertIn(expected_kind, {f["kind"] for f in findings})
        missing_record = {
            "fields": {
                "postgresql.error_phase": {
                    "state": "not_observed",
                    "value": None,
                    "reason_code": "R_FIELD_ENUM_UNKNOWN",
                }
            }
        }
        self.assertEqual([], validate_coverage.validate_observation_record(missing_record, index))
        bad_missing = {
            "fields": {
                "postgresql.error_phase": {
                    "state": "not_observed",
                    "value": None,
                    "reason_code": "R_FIELD_STRUCTURALLY_ABSENT",
                }
            }
        }
        self.assertIn(
            "not_observed_reason_invalid",
            {f["kind"] for f in validate_coverage.validate_observation_record(bad_missing, index)},
        )

    def test_reason_code_and_structured_column_rules(self) -> None:
        broken = synthetic_overlay()
        field = broken["protocols"]["postgresql"]["fields"][0]
        field["allowed_reason_codes_per_state"] = {
            "present": ["R_MALFORMED_RECORD"],
            "absent": ["R_MALFORMED_RECORD"],
            "not_applicable": ["R_MALFORMED_RECORD"],
            "not_observed": ["R_NOT_REGISTERED"],
        }
        field["sensitivity"] = "invalid"
        field["witness_type"] = "guess"
        field["scope"] = "global"
        field["producer"] = "unknown_producer"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(broken), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            kinds = {f["kind"] for f in report["findings"]}
            for expected in (
                "reason_present_nonempty",
                "reason_absent_invalid",
                "reason_not_applicable_invalid",
                "reason_not_observed_invalid",
                "reason_unregistered",
                "sensitivity_invalid",
                "witness_type_invalid",
                "scope_invalid",
                "producer_invalid",
            ):
                self.assertIn(expected, kinds)

    def test_predicate_whitelist_cycle_cross_protocol_and_depth(self) -> None:
        base = synthetic_overlay()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(base), encoding="utf-8")
            self.assertEqual("pass", validate_coverage.validate_overlay_file(path)["status"])

            def findings_for(mutator) -> set[str]:
                overlay = copy.deepcopy(base)
                mutator(overlay)
                p = Path(tmp) / "overlay.json"
                p.write_text(json.dumps(overlay), encoding="utf-8")
                return {f["kind"] for f in validate_coverage.validate_overlay_file(p)["findings"]}

            def set_pred(overlay, field_index_in_proto: int, predicate):
                overlay["protocols"]["postgresql"]["fields"][field_index_in_proto][
                    "applicability_predicate"
                ] = predicate

            self.assertIn(
                "predicate_op",
                findings_for(lambda o: set_pred(o, 0, {"op": "regex", "pattern": "x"})),
            )
            self.assertIn(
                "predicate_self_reference",
                findings_for(
                    lambda o: set_pred(
                        o,
                        0,
                        {"op": "present", "field": "postgresql.error_phase"},
                    )
                ),
            )
            self.assertIn(
                "predicate_cross_protocol",
                findings_for(
                    lambda o: set_pred(
                        o,
                        0,
                        {"op": "present", "field": "mysql.connection_outcome"},
                    )
                ),
            )
            self.assertIn(
                "predicate_unknown_field",
                findings_for(
                    lambda o: set_pred(
                        o,
                        0,
                        {"op": "present", "field": "postgresql.does_not_exist"},
                    )
                ),
            )

            def make_cycle(o):
                set_pred(o, 0, {"op": "present", "field": "postgresql.ssl_negotiated"})
                set_pred(o, 1, {"op": "present", "field": "postgresql.error_phase"})

            self.assertIn("predicate_cycle", findings_for(make_cycle))

            def deep(o):
                node: dict[str, Any] = {"op": "always"}
                for _ in range(9):
                    node = {"op": "not", "arg": node}
                set_pred(o, 0, node)

            self.assertIn("predicate_depth", findings_for(deep))

            def bad_enum_value(o):
                set_pred(
                    o,
                    0,
                    {"op": "eq", "field": "postgresql.error_phase", "value": "bogus"},
                )

            self.assertIn("predicate_enum_value", findings_for(bad_enum_value))

            self.assertIn(
                "predicate_extra_keys",
                findings_for(
                    lambda o: set_pred(
                        o,
                        0,
                        {"op": "always", "script": "return true"},
                    )
                ),
            )

    def test_pre_encryption_whitelist_refs_and_strict_missing_columns(self) -> None:
        overlay = synthetic_overlay()
        overlay["pre_encryption_preserved_fields"] = {
            "postgresql": ["postgresql.ssl_negotiated", "postgresql.missing"],
            "mysql": ["postgresql.ssl_negotiated"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            path.write_text(json.dumps(overlay), encoding="utf-8")
            report = validate_coverage.validate_overlay_file(path)
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("pre_encryption_unknown_field", kinds)
            self.assertIn("pre_encryption_cross_protocol", kinds)
            broken = synthetic_overlay()
            del broken["protocols"]["postgresql"]["fields"][0]["field_role"]
            broken["protocols"]["oracle"]["fields"][0]["python_kind"] = "enum"
            broken["protocols"]["oracle"]["fields"][0].pop("enum", None)
            p = Path(tmp) / "strict.json"
            p.write_text(json.dumps(broken), encoding="utf-8")
            strict = validate_coverage.validate_overlay_file(p, strict_structured=True)
            strict_kinds = {f["kind"] for f in strict["findings"]}
            self.assertIn("structured_column_missing", strict_kinds)
            self.assertIn("enum_missing", strict_kinds)

    def test_schema_and_algorithms_validation_only_consumes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=root / "missing_schema.json",
                algorithms_path=root / "missing_algorithms.json",
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            kinds = {f["kind"] for f in missing["findings"]}
            self.assertIn("schema_missing", kinds)
            self.assertIn("algorithms_missing", kinds)
            bad_schema = root / "schema.json"
            bad_schema.write_text(json.dumps({"$id": "wrong", "properties": {}}), encoding="utf-8")
            bad_algorithms = root / "algorithms.json"
            bad_algorithms.write_text(json.dumps({"schema": "xbits.db-algorithms/v1"}), encoding="utf-8")
            report = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=bad_schema,
                algorithms_path=bad_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("schema_id_missing", kinds)
            self.assertIn("schema_reason_codes_missing", kinds)
            self.assertIn("algorithm_missing", kinds)
            self.assertIn("golden_vectors_missing", kinds)


def requested_protocol_counts(overlay: dict[str, Any]) -> dict[str, tuple[int, int, int]]:
    protocols, declaration = validate_coverage.extract_overlay_fields(overlay)
    counts = declaration.get("protocol_counts", {})
    result: dict[str, tuple[int, int, int]] = {}
    for proto, entries in protocols.items():
        must = declaration.get("protocol_must_fields", {}).get(proto)
        must_count = len(must) if isinstance(must, list) else sum(
            1 for e in entries if e.get("overlay_severity") == "must"
        )
        result[proto] = (
            int(counts.get(proto, {}).get("overlay_field_count", len(entries))),
            int(counts.get(proto, {}).get("overlay_must_count", must_count)),
            int(counts.get(proto, {}).get("overlay_should_count", len(entries) - must_count)),
        )
    return result


if __name__ == "__main__":
    unittest.main()
