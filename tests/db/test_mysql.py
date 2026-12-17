from __future__ import annotations

import json
import unittest

from xbits_ntm.db import map_values


class MySQLMappingTests(unittest.TestCase):
    def test_positive_sql_boundary_and_materials_dropped(self) -> None:
        result = map_values(
            "mysql",
            {
                "server_version": "8.0.36",
                "capability_flags": "0x800",
                "ssl_requested": False,
                "auth_plugin": "caching_sha2_password",
                "username": "alice",
                "schema": "appdb",
                "command": "COM_QUERY",
                "stmt_id": 1,
                "sql": "SELECT * FROM users WHERE phone='+10000000000'",
                "affected_rows": 0,
                "returned_rows": 1,
                "connection_outcome": "ok",
                "password": "SuperSecretMysql123",
                "caching_sha2": "fast-auth-material",
            },
        )
        self.assertEqual("caching_sha2_password", result.fields["mysql.auth_plugin"]["value"])
        self.assertEqual("COM_QUERY", result.fields["mysql.command"]["value"])
        self.assertEqual(
            "SELECT * FROM users WHERE phone=?", result.fields["mysql.sql_template"]["value"]
        )
        self.assertEqual("present", result.fields["mysql.sql_sha256"]["state"])
        self.assertEqual("absent", result.fields["mysql.errno"]["state"])
        self.assertEqual(
            "R_FIELD_STRUCTURALLY_ABSENT", result.fields["mysql.errno"]["reason_code"]
        )
        self.assertEqual(
            "not_applicable", result.fields["mysql.raw_sql_ref"]["state"]
        )
        serialized = json.dumps(result.to_json(), ensure_ascii=False)
        for forbidden in ("+10000000000", "SuperSecretMysql123", "fast-auth-material"):
            self.assertNotIn(forbidden, serialized)
        self.assertTrue({"password", "caching_sha2"} <= set(result.dropped_sensitive_keys))

    def test_capability_flags_int_normalizes_to_hex(self) -> None:
        result = map_values("mysql", {"capability_flags": 2048})
        self.assertEqual("0x800", result.fields["mysql.capability_flags"]["value"])

    def test_auth_failure_and_error_fields(self) -> None:
        result = map_values(
            "mysql",
            {
                "server_version": "8.0.36",
                "ssl_requested": False,
                "auth_plugin": "mysql_native_password",
                "username": "alice",
                "errno": 1045,
                "sqlstate": "28000",
                "connection_outcome": "auth_failed",
                "password": "WrongMysqlSecret",
            },
        )
        self.assertEqual(1045, result.fields["mysql.errno"]["value"])
        self.assertEqual("auth_failed", result.fields["mysql.connection_outcome"]["value"])
        self.assertNotIn("WrongMysqlSecret", json.dumps(result.to_json()))
        derived = map_values(
            "mysql",
            {"errno": 1146, "sqlstate": "42S02"},
        )
        self.assertEqual("error", derived.fields["mysql.connection_outcome"]["value"])

    def test_encrypted_truncated_malformed_unavailable_unknown(self) -> None:
        encrypted = map_values(
            "mysql",
            {
                "server_version": "8.0.36",
                "capability_flags": "0x800",
                "ssl_requested": True,
                "auth_plugin": "caching_sha2_password",
                "username": "alice",
                "command": "COM_QUERY",
                "sql": "SELECT 1",
                "password": "EncryptedMysqlSecret",
            },
            visibility="encrypted",
        )
        self.assertEqual("8.0.36", encrypted.fields["mysql.server_version"]["value"])
        self.assertTrue(encrypted.fields["mysql.ssl_requested"]["value"])
        self.assertEqual("0x800", encrypted.fields["mysql.capability_flags"]["value"])
        self.assertEqual(
            "encrypted",
            encrypted.fields["mysql.connection_outcome"]["value"],
        )
        for name in (
            "mysql.auth_plugin",
            "mysql.username",
            "mysql.sql_template",
            "mysql.command",
        ):
            self.assertEqual("not_observed", encrypted.fields[name]["state"], name)
            self.assertEqual("R_ENCRYPTED_CONTENT", encrypted.fields[name]["reason_code"], name)
        self.assertEqual(("R_ENCRYPTED_CONTENT",), encrypted.health_reason_codes)

        truncated = map_values(
            "mysql",
            {
                "server_version": "8.0.36",
                "capability_flags": "0x800",
                "ssl_requested": False,
                "auth_plugin": "mysql_native_password",
                "username": "alice",
                "command": "COM_QUERY",
            },
            visibility="truncated",
        )
        self.assertEqual("incomplete", truncated.fields["mysql.connection_outcome"]["value"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", truncated.fields["mysql.sql_template"]["reason_code"]
        )

        malformed = map_values(
            "mysql",
            {"server_version": "8.0.36", "username": "guessed", "sql": "SELECT 1"},
            visibility="malformed",
        )
        self.assertEqual("R_MALFORMED_RECORD", malformed.health_reason_codes[0])
        self.assertEqual("present", malformed.fields["mysql.server_version"]["state"])
        self.assertEqual("guessed", malformed.fields["mysql.username"]["value"])
        self.assertEqual("incomplete", malformed.fields["mysql.connection_outcome"]["value"])
        self.assertNotIn("SELECT 1", json.dumps(malformed.to_json()))

        unavailable = map_values("mysql", {"server_version": "8.0.36"}, analyzer_available=False)
        for state in unavailable.fields.values():
            self.assertEqual("not_observed", state["state"])
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"])

        unknown = map_values(
            "mysql",
            {"command": "COM_FUTURE", "connection_outcome": "mystery"},
        )
        self.assertEqual("not_observed", unknown.fields["mysql.command"]["state"])
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", unknown.fields["mysql.command"]["reason_code"])
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", unknown.fields["mysql.connection_outcome"]["reason_code"])


if __name__ == "__main__":
    unittest.main()
