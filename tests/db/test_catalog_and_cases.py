from __future__ import annotations

import json
import unittest
from pathlib import Path

from xbits_ntm.db import (
    ALL_DB_FIELDS,
    BLIND_PROTOCOLS,
    DB_ENUM_FAMILIES,
    DB_FIELD_PATTERNS,
    DB_FIELD_SPECS,
    DB_MUST_FIELDS,
    DB_PROTOCOL_FIELDS,
    DB_PROTOCOL_NAMES,
    DB_PROTOCOL_SPECS,
    IMPLEMENTED_PROTOCOLS,
    TOTAL_FIELDS,
    TOTAL_MUST_FIELDS,
    TOTAL_SHOULD_FIELDS,
    map_observation,
    map_values,
)
from xbits_ntm.db.common import CATALOG, validate_catalog

FIXTURE = Path(__file__).with_name("fixtures") / "db_protocol_cases_v0.7.json"


class DatabaseCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_catalog_counts_come_from_machine_manifest(self) -> None:
        validate_catalog()
        self.assertEqual(130, TOTAL_FIELDS)
        self.assertEqual(90, TOTAL_MUST_FIELDS)
        self.assertEqual(40, TOTAL_SHOULD_FIELDS)
        self.assertEqual(5, len(DB_PROTOCOL_NAMES))
        self.assertEqual(130, len(ALL_DB_FIELDS))
        self.assertEqual(130, len(DB_FIELD_SPECS))
        self.assertEqual(130, sum(len(fields) for fields in DB_PROTOCOL_FIELDS.values()))
        self.assertEqual(90, sum(len(fields) for fields in DB_MUST_FIELDS.values()))
        self.assertEqual([27, 21, 26, 30, 26], [
            len(DB_PROTOCOL_FIELDS[name]) for name in DB_PROTOCOL_NAMES
        ])
        self.assertEqual([17, 16, 20, 20, 17], [
            len(DB_MUST_FIELDS[name]) for name in DB_PROTOCOL_NAMES
        ])
        self.assertEqual(130, len(DB_FIELD_PATTERNS[0].strip("^$").split("|")))
        self.assertIn("redis.auth_success", DB_PROTOCOL_FIELDS["redis"])
        self.assertIn("postgresql.error_message_sha256", DB_PROTOCOL_FIELDS["postgresql"])
        self.assertNotIn("postgresql.error_message", DB_PROTOCOL_FIELDS["postgresql"])
        self.assertIn("mssql.error_message_sha256", DB_PROTOCOL_FIELDS["mssql"])
        self.assertTrue(CATALOG["source"]["z2_z8_delta"]["sha256"])

    def test_batch1_implemented_and_blind_protocol_sets(self) -> None:
        self.assertEqual(frozenset({"postgresql", "redis", "mysql"}), IMPLEMENTED_PROTOCOLS)
        self.assertEqual(frozenset({"mssql", "oracle"}), BLIND_PROTOCOLS)
        self.assertNotIn("mssql", IMPLEMENTED_PROTOCOLS)
        self.assertNotIn("oracle", IMPLEMENTED_PROTOCOLS)

    def test_every_case_maps_states_values_reasons_and_sensitive_boundary(self) -> None:
        self.assertGreaterEqual(len(self.fixture["cases"]), 30)
        for case in self.fixture["cases"]:
            with self.subTest(case=case["case_id"]):
                result = map_values(
                    case["protocol"],
                    case.get("fields", {}),
                    visibility=case.get("visibility", "clear"),
                    analyzer_available=case.get("analyzer_available", True),
                    protocol_missing=case.get("protocol_missing", False),
                )
                self.assertEqual(
                    set(DB_PROTOCOL_FIELDS[case["protocol"]]),
                    set(result.fields),
                )
                for name, state in result.fields.items():
                    self.assertEqual(
                        {"value", "state", "source", "derived", "reason_code", "loss_window_pct"},
                        set(state),
                        name,
                    )
                for name, expected in case.get("expected_present", {}).items():
                    state = result.fields[name]
                    self.assertEqual("present", state["state"], name)
                    self.assertEqual(expected, state["value"], name)
                    self.assertIsNone(state["reason_code"], name)
                for name, (expected_state, expected_reason) in case.get("expected_missing", {}).items():
                    state = result.fields[name]
                    self.assertEqual(expected_state, state["state"], name)
                    self.assertEqual(expected_reason, state["reason_code"], name)
                    self.assertIsNone(state["value"], name)
                for name in case.get("expected_present_prefix_fields", []):
                    state = result.fields[name]
                    self.assertEqual("present", state["state"], name)
                    self.assertTrue(state["value"], name)
                if "expected_health" in case:
                    self.assertEqual(
                        set(case["expected_health"]),
                        set(result.health_reason_codes),
                        case["case_id"],
                    )
                for key in case.get("expected_dropped_sensitive_keys", []):
                    self.assertIn(key, result.dropped_sensitive_keys, case["case_id"])
                serialized = json.dumps(result.to_json(), ensure_ascii=False)
                for forbidden in case.get("forbidden_substrings", []):
                    self.assertNotIn(forbidden, serialized, case["case_id"])
                if case["protocol"] in BLIND_PROTOCOLS:
                    for name, state in result.fields.items():
                        self.assertEqual("not_observed", state["state"], name)
                        self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)

    def test_observation_wrapper_and_validation(self) -> None:
        result = map_observation(
            {
                "protocol": "mysql",
                "visibility": "clear",
                "fields": {"server_version": "8.0.36", "connection_outcome": "ok"},
            }
        )
        self.assertEqual("8.0.36", result.fields["mysql.server_version"]["value"])
        with self.assertRaises(ValueError):
            map_observation({"protocol": "sqlite", "fields": {}})
        with self.assertRaises(ValueError):
            map_observation({"protocol": "mysql", "visibility": "weird", "fields": {}})
        with self.assertRaises(ValueError):
            map_values("sqlite", {})
        with self.assertRaises(ValueError):
            map_values("mysql", {}, visibility="weird")


if __name__ == "__main__":
    unittest.main()
