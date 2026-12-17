from __future__ import annotations

import json
import unittest

from xbits_ntm.db import map_observation, map_values, normalize_sql_template


class PostgreSQLMappingTests(unittest.TestCase):
    def test_positive_boundary_and_sql_template(self) -> None:
        first = map_values(
            "postgresql",
            {
                "protocol_version": "3.0",
                "ssl_requested": False,
                "database": "appdb",
                "username": "alice",
                "auth_mechanism": "scram-sha-256",
                "auth_success": True,
                "query_kind": "simple",
                "sql": "SELECT * FROM users WHERE phone='+10000000000' AND email='a@example.test'",
                "command_tag": "SELECT",
                "row_count": 1,
                "connection_outcome": "ok",
                "password": "SuperSecretPg123",
            },
        )
        second = map_values(
            "postgresql",
            {
                "sql": "SELECT * FROM users WHERE phone='999' AND email='b@example.test'",
            },
        )
        self.assertEqual(
            "SELECT * FROM users WHERE phone=? AND email=?",
            first.fields["postgresql.sql_template"]["value"],
        )
        self.assertEqual(
            first.fields["postgresql.sql_template"]["value"],
            second.fields["postgresql.sql_template"]["value"],
        )
        self.assertEqual(
            first.fields["postgresql.sql_sha256"]["value"],
            second.fields["postgresql.sql_sha256"]["value"],
        )
        self.assertIn("password", first.dropped_sensitive_keys)
        serialized = json.dumps(first.to_json(), ensure_ascii=False)
        for forbidden in ("+10000000000", "a@example.test", "SuperSecretPg123"):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(
            "not_applicable", first.fields["postgresql.raw_sql_ref"]["state"]
        )
        self.assertEqual(
            "R_FIELD_NOT_APPLICABLE", first.fields["postgresql.raw_sql_ref"]["reason_code"]
        )
        self.assertEqual(
            "absent", first.fields["postgresql.sqlstate"]["state"]
        )
        self.assertEqual(
            "R_FIELD_STRUCTURALLY_ABSENT",
            first.fields["postgresql.sqlstate"]["reason_code"],
        )

    def test_error_message_is_hashed_never_emitted(self) -> None:
        result = map_values(
            "postgresql",
            {"postgresql.error_message": "relation users_private does not exist"},
        )
        self.assertEqual(
            "present", result.fields["postgresql.error_message_sha256"]["state"]
        )
        self.assertNotIn(
            "relation users_private",
            json.dumps(result.to_json(), ensure_ascii=False),
        )
        self.assertNotIn("postgresql.error_message", result.fields)

    def test_auth_failure_and_outcome_mapping(self) -> None:
        result = map_values(
            "postgresql",
            {
                "auth_mechanism": "md5",
                "auth_success": False,
                "password": "WrongPgSecret",
            },
        )
        self.assertEqual(False, result.fields["postgresql.auth_success"]["value"])
        self.assertEqual("auth_failed", result.fields["postgresql.connection_outcome"]["value"])
        self.assertNotIn("WrongPgSecret", json.dumps(result.to_json()))

    def test_encrypted_truncated_malformed_unavailable_and_enum(self) -> None:
        encrypted = map_values(
            "postgresql",
            {"ssl_requested": True, "username": "alice", "sql": "SELECT 1"},
            visibility="encrypted",
        )
        self.assertTrue(encrypted.fields["postgresql.ssl_requested"]["value"])
        self.assertEqual(
            "encrypted",
            encrypted.fields["postgresql.connection_outcome"]["value"],
        )
        self.assertEqual(
            "present",
            encrypted.fields["postgresql.connection_outcome"]["state"],
        )
        for name in ("postgresql.username", "postgresql.sql_template"):
            self.assertEqual("not_observed", encrypted.fields[name]["state"])
            self.assertEqual("R_ENCRYPTED_CONTENT", encrypted.fields[name]["reason_code"])
        self.assertEqual(("R_ENCRYPTED_CONTENT",), encrypted.health_reason_codes)

        truncated = map_values(
            "postgresql",
            {"database": "appdb", "username": "alice", "command_tag": "SELECT"},
            visibility="truncated",
        )
        self.assertEqual("incomplete", truncated.fields["postgresql.connection_outcome"]["value"])
        self.assertEqual("not_observed", truncated.fields["postgresql.sql_template"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE",
            truncated.fields["postgresql.sql_template"]["reason_code"],
        )

        malformed = map_values(
            "postgresql",
            {"username": "guessed", "sql": "SELECT 1", "connection_outcome": "ok"},
            visibility="malformed",
        )
        self.assertEqual("present", malformed.fields["postgresql.username"]["state"])
        self.assertEqual("guessed", malformed.fields["postgresql.username"]["value"])
        self.assertEqual("not_observed", malformed.fields["postgresql.sql_template"]["state"])
        self.assertEqual(
            "R_MALFORMED_RECORD", malformed.fields["postgresql.sql_template"]["reason_code"]
        )
        self.assertEqual("incomplete", malformed.fields["postgresql.connection_outcome"]["value"])
        self.assertNotIn("SELECT 1", json.dumps(malformed.to_json()))

        unavailable = map_values(
            "postgresql",
            {"username": "alice", "connection_outcome": "ok"},
            analyzer_available=False,
        )
        for state in unavailable.fields.values():
            self.assertEqual("not_observed", state["state"])
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"])

        unknown = map_values("postgresql", {"auth_mechanism": "future_mech"})
        self.assertEqual("not_observed", unknown.fields["postgresql.auth_mechanism"]["state"])
        self.assertEqual(
            "R_FIELD_ENUM_UNKNOWN",
            unknown.fields["postgresql.auth_mechanism"]["reason_code"],
        )
        self.assertEqual(("R_FIELD_ENUM_UNKNOWN",), unknown.health_reason_codes)

    def test_sql_normalization_variants(self) -> None:
        for query in (
            "SELECT $$secret$$ FROM t",
            "SELECT * FROM \"users\" WHERE id=42 -- comment",
            "select 1",
        ):
            template = normalize_sql_template(query)
            self.assertIn("?", template)
            self.assertNotIn("secret", template)
            self.assertNotIn("42", template)
        self.assertNotIn("+10000000000", normalize_sql_template("SELECT '+10000000000'"))


if __name__ == "__main__":
    unittest.main()
