from __future__ import annotations

import hashlib
import json
import unittest

from xbits_ntm.db import map_values
from xbits_ntm.db.common import validate_value


class EmptyObservationFailClosedTests(unittest.TestCase):
    def test_empty_clear_observations_do_not_derive_ok_or_redis_none(self) -> None:
        for protocol in ("postgresql", "mysql", "redis"):
            with self.subTest(protocol=protocol):
                result = map_values(protocol, {})
                outcome = result.fields[f"{protocol}.connection_outcome"]
                self.assertEqual("not_observed", outcome["state"])
                self.assertIsNone(outcome["value"])
                self.assertEqual("R_ANALYZER_RECORD_MISSING", outcome["reason_code"])
                self.assertIn("R_ANALYZER_RECORD_MISSING", result.health_reason_codes)
        redis = map_values("redis", {})
        mechanism = redis.fields["redis.auth_mechanism"]
        self.assertEqual("not_observed", mechanism["state"])
        self.assertEqual("R_ANALYZER_RECORD_MISSING", mechanism["reason_code"])


class B7IncompleteOutcomeTests(unittest.TestCase):
    def test_malformed_delivered_protocols_emit_incomplete_outcome(self) -> None:
        for protocol in ("postgresql", "mysql", "redis"):
            with self.subTest(protocol=protocol):
                result = map_values(protocol, None, visibility="malformed")
                outcome = result.fields[f"{protocol}.connection_outcome"]
                self.assertEqual("present", outcome["state"])
                self.assertEqual("incomplete", outcome["value"])
                self.assertIsNone(outcome["reason_code"])
                for name, state in result.fields.items():
                    if name == f"{protocol}.connection_outcome":
                        continue
                    self.assertEqual("not_observed", state["state"], name)
                    self.assertIsNone(state["value"], name)
                    self.assertEqual("R_MALFORMED_RECORD", state["reason_code"], name)
                self.assertEqual(("R_MALFORMED_RECORD",), result.health_reason_codes)
                self.assertNotIn("R_FIELD_NOT_APPLICABLE", result.health_reason_codes)

    def test_analyzer_unavailable_outranks_b7_for_blind_protocols(self) -> None:
        for protocol in ("mssql", "oracle"):
            with self.subTest(protocol=protocol):
                result = map_values(protocol, None, visibility="malformed")
                for name, state in result.fields.items():
                    self.assertEqual("not_observed", state["state"], name)
                    self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)
                self.assertEqual(("R_ANALYZER_UNAVAILABLE",), result.health_reason_codes)


class ValueValidationFailClosedTests(unittest.TestCase):
    def test_missing_enum_metadata_degrades_without_key_error(self) -> None:
        health: list[str] = []
        state = validate_value(
            "oracle.auth_mechanism",
            "password",
            reason_if_invalid="R_MALFORMED_RECORD",
            health_reasons=health,
        )
        self.assertEqual("not_observed", state["state"])
        self.assertIsNone(state["value"])
        self.assertEqual("R_FIELD_DECODE_UNSUPPORTED", state["reason_code"])
        self.assertEqual(["R_FIELD_DECODE_UNSUPPORTED"], health)

    def test_sqlstate_and_raw_sql_ref_are_strictly_validated(self) -> None:
        for value in ("28p01", "28P0", "28P011", "28P0!", ""):
            with self.subTest(sqlstate=value):
                result = map_values("mysql", {"sqlstate": value})
                state = result.fields["mysql.sqlstate"]
                self.assertEqual("not_observed", state["state"])
                self.assertIsNone(state["value"])
                self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])

        for value in (
            "raw-sql-ref:v1:sha256:" + "A" * 64,
            "raw-sql-ref:v2:sha256:" + "a" * 64,
            "raw-sql-ref:v1:sha256:" + "a" * 63,
        ):
            with self.subTest(raw_sql_ref=value):
                result = map_values("postgresql", {"raw_sql_ref": value})
                state = result.fields["postgresql.raw_sql_ref"]
                self.assertEqual("not_observed", state["state"])
                self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])

        valid = map_values(
            "postgresql", {"raw_sql_ref": "raw-sql-ref:v1:sha256:" + "a" * 64}
        )
        self.assertEqual(
            "present", valid.fields["postgresql.raw_sql_ref"]["state"]
        )

    def test_overlong_sql_and_health_are_fail_closed_and_ordered(self) -> None:
        result = map_values(
            "postgresql",
            {
                "sql": "A" * 4097,
                "sqlstate": "bad",
                "raw_sql_ref": "not-a-governed-ref",
                "error_message": {"not": "bytes"},
            },
        )
        for name in ("postgresql.sql_template", "postgresql.sql_sha256"):
            state = result.fields[name]
            self.assertEqual("not_observed", state["state"], name)
            self.assertIsNone(state["value"], name)
            self.assertEqual(
                "R_FIELD_DECODE_UNSUPPORTED", state["reason_code"], name
            )
        self.assertEqual(
            ("R_MALFORMED_RECORD", "R_FIELD_DECODE_UNSUPPORTED"),
            result.health_reason_codes,
        )
        self.assertNotIn("R_FIELD_STRUCTURALLY_ABSENT", result.health_reason_codes)
        self.assertNotIn("R_FIELD_NOT_APPLICABLE", result.health_reason_codes)

    def test_redis_binary_script_hash_and_invalid_script_type(self) -> None:
        raw_script = b'redis.call("GET", KEYS[1])\n\x00\xff'
        result = map_values("redis", {"eval_script": raw_script})
        self.assertEqual(
            hashlib.sha256(raw_script).hexdigest(),
            result.fields["redis.eval_script_sha256"]["value"],
        )
        invalid = map_values("redis", {"eval_script": 123})
        state = invalid.fields["redis.eval_script_sha256"]
        self.assertEqual("not_observed", state["state"])
        self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
        self.assertIn("R_MALFORMED_RECORD", invalid.health_reason_codes)
        self.assertNotIn("123", json.dumps(invalid.to_json()))

    def test_redis_resp_version_integer_is_emitted_as_string_enum(self) -> None:
        result = map_values(
            "redis",
            {"resp_version": 3, "command": "GET", "argc": 2, "key": "k"},
        )
        state = result.fields["redis.resp_version"]
        self.assertEqual("present", state["state"])
        self.assertEqual("3", state["value"])


if __name__ == "__main__":
    unittest.main()
