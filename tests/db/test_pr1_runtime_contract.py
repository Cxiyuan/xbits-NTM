from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from xbits_ntm.db import DB_PROTOCOL_FIELDS, map_values
from xbits_ntm.db.common import (
    PRE_ENCRYPTION_FIELDS,
    normalize_sql_template,
    validate_present_value,
    validate_value,
)


ROOT = Path(__file__).resolve().parents[2]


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


class PreEncryptionRuntimeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.overlay = json.loads(
            (ROOT / "src/xbits_ntm/db/field_overlay_v0.7_r4.json").read_text(
                encoding="utf-8"
            )
        )
        cls.coverage = json.loads(
            (
                ROOT
                / "poc/zeek-site/field-coverage-db-v0.7-r4.json"
            ).read_text(encoding="utf-8")
        )

    def test_runtime_whitelist_matches_overlay_and_effective_catalog(self) -> None:
        overlay_whitelist = {
            protocol: frozenset(self.overlay["pre_encryption_preserved_fields"][protocol])
            for protocol in PRE_ENCRYPTION_FIELDS
        }
        effective_whitelist = {
            protocol: frozenset(self.coverage["pre_encryption_preserved_fields"][protocol])
            for protocol in PRE_ENCRYPTION_FIELDS
        }
        self.assertEqual(overlay_whitelist, dict(PRE_ENCRYPTION_FIELDS))
        self.assertEqual(effective_whitelist, dict(PRE_ENCRYPTION_FIELDS))
        self.assertNotIn("oracle.command_code", PRE_ENCRYPTION_FIELDS["oracle"])

    def test_complete_encrypted_sessions_retain_observed_whitelist_fields(self) -> None:
        cases = {
            "postgresql": (
                {
                    "ssl_requested": True,
                    "username": "alice",
                    "sql": "SELECT 1",
                },
                {"postgresql.ssl_requested": True},
            ),
            "mysql": (
                {
                    "server_version": "8.0.36",
                    "ssl_requested": True,
                    "capability_flags": "0x800",
                    "username": "alice",
                    "sql": "SELECT 1",
                },
                {
                    "mysql.server_version": "8.0.36",
                    "mysql.ssl_requested": True,
                    "mysql.capability_flags": "0x800",
                },
            ),
            "redis": (
                {"command": "get", "key": "encrypted-key"},
                {},
            ),
        }
        for protocol, (values, expected_retained) in cases.items():
            with self.subTest(protocol=protocol):
                result = map_values(protocol, values, visibility="encrypted")
                outcome = result.fields[f"{protocol}.connection_outcome"]
                self.assertEqual("present", outcome["state"])
                self.assertEqual("encrypted", outcome["value"])
                runtime_whitelist = (
                    PRE_ENCRYPTION_FIELDS[protocol]
                    & set(DB_PROTOCOL_FIELDS[protocol])
                )
                self.assertTrue(set(expected_retained) <= runtime_whitelist)
                for name, expected_value in expected_retained.items():
                    self.assertEqual("present", result.fields[name]["state"], name)
                    self.assertEqual(expected_value, result.fields[name]["value"], name)
                for name, state in result.fields.items():
                    if name == f"{protocol}.connection_outcome" or name in expected_retained:
                        continue
                    self.assertEqual("not_observed", state["state"], name)
                    self.assertEqual("R_ENCRYPTED_CONTENT", state["reason_code"], name)
                self.assertEqual(("R_ENCRYPTED_CONTENT",), result.health_reason_codes)

    def test_fault_wins_but_established_encryption_still_hides_inner_fields(self) -> None:
        for fault_visibility, fault_reason in (
            ("truncated", "R_REASSEMBLY_INCOMPLETE"),
            ("malformed", "R_MALFORMED_RECORD"),
        ):
            with self.subTest(fault_visibility=fault_visibility):
                result = map_values(
                    "postgresql",
                    {
                        "ssl_requested": True,
                        "username": "alice",
                        "encrypted": True,
                    },
                    visibility=fault_visibility,
                )
                outcome = result.fields["postgresql.connection_outcome"]
                self.assertEqual("present", outcome["state"])
                self.assertEqual("incomplete", outcome["value"])
                self.assertTrue(result.fields["postgresql.ssl_requested"]["value"])
                self.assertEqual(
                    "R_ENCRYPTED_CONTENT",
                    result.fields["postgresql.username"]["reason_code"],
                )
                self.assertEqual(
                    ("R_ENCRYPTED_CONTENT", fault_reason),
                    result.health_reason_codes,
                )

    def test_clienthello_only_never_emits_encrypted_content_reason(self) -> None:
        result = map_values(
            "postgresql",
            {"ssl_requested": True, "encrypted": False},
            visibility="truncated",
        )
        self.assertEqual(
            "incomplete", result.fields["postgresql.connection_outcome"]["value"]
        )
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE",
            result.fields["postgresql.database"]["reason_code"],
        )
        self.assertEqual(("R_REASSEMBLY_INCOMPLETE",), result.health_reason_codes)

    def test_fault_reasons_use_ranked_field_reason_but_health_is_full_union(self) -> None:
        result = map_values(
            "redis",
            {
                "command": "get",
                "argc": 2,
                "pipeline_index": 1,
                "capture_loss": True,
                "malformed": True,
            },
            visibility="truncated",
        )
        self.assertEqual(
            "R_CAPTURE_LOSS",
            result.fields["redis.reply_type"]["reason_code"],
        )
        self.assertEqual("incomplete", result.fields["redis.connection_outcome"]["value"])
        self.assertEqual(
            (
                "R_CAPTURE_LOSS",
                "R_REASSEMBLY_INCOMPLETE",
                "R_MALFORMED_RECORD",
            ),
            result.health_reason_codes,
        )

    def test_false_negotiation_conflicts_with_encrypted_evidence_fail_closed(self) -> None:
        for protocol, values in (
            ("postgresql", {"ssl_requested": False}),
            ("redis", {"tls_detected": False}),
        ):
            with self.subTest(protocol=protocol):
                result = map_values(protocol, values, visibility="encrypted")
                outcome = result.fields[f"{protocol}.connection_outcome"]
                self.assertEqual("incomplete", outcome["value"])
                self.assertEqual("malformed", result.visibility)
                self.assertEqual(("R_MALFORMED_RECORD",), result.health_reason_codes)
                self.assertNotIn("encrypted", json.dumps(result.to_json()))


class ProtocolDecodeFailureOutcomeTests(unittest.TestCase):
    def test_protocol_decode_failure_is_incomplete_and_preserves_earlier_fields(self) -> None:
        result = map_values(
            "postgresql",
            {"username": "alice", "sql": "SELECT 1"},
            visibility="protocol_decode_failure",
        )
        outcome = result.fields["postgresql.connection_outcome"]
        self.assertEqual("present", outcome["state"])
        self.assertEqual("incomplete", outcome["value"])
        self.assertEqual("malformed", result.visibility)
        self.assertEqual("alice", result.fields["postgresql.username"]["value"])
        for name in ("postgresql.sql_template", "postgresql.sql_sha256"):
            self.assertEqual("not_observed", result.fields[name]["state"], name)
            self.assertEqual(
                "R_FIELD_DECODE_UNSUPPORTED",
                result.fields[name]["reason_code"],
                name,
            )
        self.assertEqual(
            ("R_FIELD_DECODE_UNSUPPORTED",), result.health_reason_codes
        )
        self.assertNotIn('"value": "ok"', json.dumps(result.to_json()))

    def test_protocol_decode_failure_flag_has_same_semantics(self) -> None:
        result = map_values(
            "mysql",
            {
                "server_version": "8.0.36",
                "sql": "SELECT 1",
                "protocol_decode_failure": True,
            },
        )
        self.assertEqual(
            "incomplete",
            result.fields["mysql.connection_outcome"]["value"],
        )
        self.assertEqual(
            "R_FIELD_DECODE_UNSUPPORTED",
            result.fields["mysql.sql_template"]["reason_code"],
        )
        self.assertEqual("8.0.36", result.fields["mysql.server_version"]["value"])

    def test_protocol_decode_failure_under_established_encryption_stays_hidden(self) -> None:
        result = map_values(
            "postgresql",
            {
                "ssl_requested": True,
                "username": "alice",
                "encrypted": True,
                "protocol_decode_failure": True,
            },
        )
        self.assertEqual(
            "incomplete",
            result.fields["postgresql.connection_outcome"]["value"],
        )
        self.assertEqual("malformed", result.visibility)
        self.assertEqual(
            "R_ENCRYPTED_CONTENT",
            result.fields["postgresql.username"]["reason_code"],
        )
        self.assertEqual(
            ("R_ENCRYPTED_CONTENT", "R_FIELD_DECODE_UNSUPPORTED"),
            result.health_reason_codes,
        )

    def test_decodable_auth_or_protocol_errors_keep_their_outcomes(self) -> None:
        auth_failed = map_values(
            "postgresql", {"auth_success": False, "sqlstate": "28P01"}
        )
        self.assertEqual(
            "auth_failed", auth_failed.fields["postgresql.connection_outcome"]["value"]
        )
        error = map_values(
            "postgresql", {"auth_success": True, "sqlstate": "42000"}
        )
        self.assertEqual(
            "error", error.fields["postgresql.connection_outcome"]["value"]
        )


class ValueValidationFailClosedTests(unittest.TestCase):
    def test_invalid_unicode_scalars_and_nul_are_fail_closed(self) -> None:
        for field_name in (
            "postgresql.database",
            "postgresql.error_phase",
            "oracle.auth_mechanism",
        ):
            for value in ("sp_\ud800", "sp_\x00x"):
                with self.subTest(field_name=field_name, value=repr(value)):
                    self.assertEqual(
                        (None, "R_MALFORMED_RECORD"),
                        validate_present_value(field_name, value),
                    )

        for sql in ("SELECT \ud800 FROM t", "SELECT \x00 FROM t"):
            with self.subTest(sql=repr(sql)):
                self.assertIsNone(normalize_sql_template(sql))

        for values, expected_fields in (
            (
                {"database": "sp_\ud800"},
                ("postgresql.database",),
            ),
            (
                {"sql": "SELECT \ud800 FROM t"},
                ("postgresql.sql_template", "postgresql.sql_sha256"),
            ),
            (
                {"sql": "SELECT \x00 FROM t"},
                ("postgresql.sql_template", "postgresql.sql_sha256"),
            ),
            (
                {"error_message": "err_\ud800"},
                ("postgresql.error_message_sha256",),
            ),
        ):
            with self.subTest(values=repr(values)):
                result = map_values("postgresql", values)
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                for name in expected_fields:
                    state = result.fields[name]
                    self.assertEqual("not_observed", state["state"], name)
                    self.assertIsNone(state["value"], name)
                    self.assertEqual(
                        "R_MALFORMED_RECORD", state["reason_code"], name
                    )
                json.dumps(result.to_json(), ensure_ascii=False)

        for values, expected_field in (
            ({"key": "k_\ud800"}, "redis.key_sha256"),
            ({"eval_script": "return 1 \ud800"}, "redis.eval_script_sha256"),
        ):
            with self.subTest(redis_values=repr(values)):
                result = map_values("redis", values)
                state = result.fields[expected_field]
                self.assertEqual("not_observed", state["state"])
                self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                json.dumps(result.to_json(), ensure_ascii=False)

    def test_closed_oracle_enum_present_value_validates(self) -> None:
        health: list[str] = []
        state = validate_value(
            "oracle.auth_mechanism",
            "password",
            reason_if_invalid="R_MALFORMED_RECORD",
            health_reasons=health,
        )
        self.assertEqual("present", state["state"])
        self.assertEqual("password", state["value"])
        self.assertIsNone(state["reason_code"])
        self.assertEqual([], health)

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
