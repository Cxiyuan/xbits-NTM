from __future__ import annotations

import json
import unittest

from xbits_ntm.db import map_observation, map_values, normalize_sql_template


SECRETS = ("Hunter2", "rawkey123", "+10000000000", "SuperSecret")


class B1SqlTemplateFailClosedTests(unittest.TestCase):
    def _assert_no_secret(self, result, secret=SECRETS[0]):
        self.assertNotIn(secret, json.dumps(result.to_json(), ensure_ascii=False))

    def test_malformed_sql_variants_are_not_normalized(self) -> None:
        for query in (
            "SELECT * FROM users WHERE name='Hunter2",
            "SELECT $$Hunter2 FROM users",
            "SELECT $tag$Hunter2 FROM users",
            "SELECT /* Hunter2",
            "SELECT /* outer /* Hunter2 */ outer */ FROM users",
            "SELECT * FROM users # Hunter2",
            "SELECT `Hunter2 FROM users",
        ):
            with self.subTest(query=query):
                self.assertIsNone(normalize_sql_template(query))

    def test_malformed_sql_drops_template_and_digest_with_malformed_reason(self) -> None:
        for protocol in ("postgresql", "mysql"):
            for query in (
                "SELECT * FROM users WHERE name='Hunter2",
                "SELECT $$Hunter2 FROM users",
                "SELECT /* Hunter2",
                "SELECT /* outer /* Hunter2 */ outer */ FROM users",
                "SELECT * FROM users # Hunter2",
            ):
                with self.subTest(protocol=protocol, query=query):
                    result = map_values(protocol, {"sql": query})
                    template = result.fields[f"{protocol}.sql_template"]
                    digest = result.fields[f"{protocol}.sql_sha256"]
                    self.assertEqual("not_observed", template["state"])
                    self.assertEqual("R_MALFORMED_RECORD", template["reason_code"])
                    self.assertEqual("not_observed", digest["state"])
                    self.assertEqual("R_MALFORMED_RECORD", digest["reason_code"])
                    self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                    self._assert_no_secret(result)

    def test_canonical_template_input_is_also_fail_closed(self) -> None:
        result = map_values(
            "postgresql",
            {"sql_template": "SELECT 'Hunter2", "sql_sha256": "a" * 64},
        )
        self.assertEqual(
            "not_observed", result.fields["postgresql.sql_template"]["state"]
        )
        self.assertEqual("not_observed", result.fields["postgresql.sql_sha256"]["state"])
        self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
        self._assert_no_secret(result)

    def test_truncated_sql_never_emits_template_or_digest(self) -> None:
        for visibility, reason in (
            ("truncated", "R_REASSEMBLY_INCOMPLETE"),
            ("capture_loss", "R_CAPTURE_LOSS"),
        ):
            with self.subTest(visibility=visibility):
                result = map_values(
                    "postgresql",
                    {"sql": "SELECT * FROM users WHERE name='Hunter2"},
                    visibility=visibility,
                )
                for name in ("postgresql.sql_template", "postgresql.sql_sha256"):
                    self.assertEqual("not_observed", result.fields[name]["state"], name)
                    self.assertEqual(reason, result.fields[name]["reason_code"], name)
                self.assertIn(reason, result.health_reason_codes)
                self._assert_no_secret(result)

    def test_complete_sql_comments_and_quoted_comment_markers_still_normalize(self) -> None:
        self.assertEqual(
            "SELECT * FROM t WHERE x=?", normalize_sql_template("SELECT * FROM t WHERE x=1 /* ok */")
        )
        self.assertEqual(
            "SELECT * FROM t WHERE x=?",
            normalize_sql_template("SELECT * FROM t WHERE x='--ok'"),
        )
        self.assertEqual(
            "SELECT * FROM t WHERE x=?", normalize_sql_template("SELECT * FROM t WHERE x=E'Hunter2'")
        )
        # Secret in a complete -- comment is stripped, not emitted.
        self.assertEqual(
            "SELECT * FROM t WHERE x=?",
            normalize_sql_template("SELECT * FROM t WHERE x=1 -- Hunter2"),
        )


class B2RedisAuthFailedErratumTests(unittest.TestCase):
    def test_auth_failure_error_codes_map_to_auth_failed_and_success_false(self) -> None:
        cases = (
            ("WRONGPASS", "WRONGPASS"),
            ("NOAUTH", "NOAUTH"),
            ("ERR invalid password for user Hunter2", "ERR invalid password"),
        )
        for raw_code, canonical in cases:
            with self.subTest(raw_code=raw_code):
                result = map_values(
                    "redis",
                    {"auth_mechanism": "auth", "error_code": raw_code},
                )
                self.assertEqual(
                    "auth_failed", result.fields["redis.connection_outcome"]["value"]
                )
                self.assertIs(False, result.fields["redis.auth_success"]["value"])
                self.assertEqual("present", result.fields["redis.error_code"]["state"])
                self.assertEqual(canonical, result.fields["redis.error_code"]["value"])
                self.assertNotIn(
                    "Hunter2", json.dumps(result.to_json(), ensure_ascii=False)
                )

    def test_missing_auth_success_is_not_guessed_false(self) -> None:
        result = map_values("redis", {"auth_mechanism": "auth", "command": "get"})
        state = result.fields["redis.auth_success"]
        self.assertEqual("not_observed", state["state"])
        self.assertEqual("R_ANALYZER_RECORD_MISSING", state["reason_code"])
        self.assertIsNone(state["value"])
        self.assertNotEqual(
            "present", result.fields["redis.connection_outcome"]["state"]
        )

    def test_auth_failed_requires_error_code(self) -> None:
        result = map_values(
            "redis",
            {"auth_mechanism": "auth", "auth_success": False},
        )
        self.assertEqual("auth_failed", result.fields["redis.connection_outcome"]["value"])
        self.assertEqual("not_observed", result.fields["redis.error_code"]["state"])
        self.assertEqual(
            "R_ANALYZER_RECORD_MISSING",
            result.fields["redis.error_code"]["reason_code"],
        )
        self.assertIn("R_ANALYZER_RECORD_MISSING", result.health_reason_codes)

    def test_mechanism_none_only_without_auth_evidence(self) -> None:
        clean = map_values("redis", {"command": "get", "argc": 2})
        self.assertEqual("none", clean.fields["redis.auth_mechanism"]["value"])
        self.assertEqual("absent", clean.fields["redis.auth_success"]["state"])
        self.assertEqual("ok", clean.fields["redis.connection_outcome"]["value"])

        for fields in (
            {"auth_success": True},
            {"auth_success": False},
            {"username": "alice", "command": "get"},
            {"error_code": "WRONGPASS"},
        ):
            with self.subTest(fields=fields):
                result = map_values("redis", fields)
                self.assertNotEqual(
                    "none", result.fields["redis.auth_mechanism"].get("value")
                )

        conflict = map_values(
            "redis",
            {"auth_mechanism": "none", "auth_success": False, "error_code": "WRONGPASS"},
        )
        self.assertEqual(
            "R_MALFORMED_RECORD", conflict.fields["redis.auth_mechanism"]["reason_code"]
        )
        self.assertIn("R_MALFORMED_RECORD", conflict.health_reason_codes)
        self.assertNotEqual(
            "ok", conflict.fields["redis.connection_outcome"].get("value")
        )


class B3RedisOutcomeContradictionTests(unittest.TestCase):
    def test_auth_success_false_with_outcome_ok_conflicts(self) -> None:
        result = map_values(
            "redis",
            {
                "auth_mechanism": "auth",
                "auth_success": False,
                "error_code": "WRONGPASS",
                "connection_outcome": "ok",
            },
        )
        self.assertEqual(
            "not_observed", result.fields["redis.connection_outcome"]["state"]
        )
        self.assertEqual(
            "R_MALFORMED_RECORD", result.fields["redis.connection_outcome"]["reason_code"]
        )
        self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)

    def test_auth_success_false_with_outcome_error_normalizes_auth_failed(self) -> None:
        result = map_values(
            "redis",
            {
                "auth_mechanism": "auth",
                "auth_success": False,
                "error_code": "WRONGPASS",
                "connection_outcome": "error",
            },
        )
        self.assertEqual(
            "auth_failed", result.fields["redis.connection_outcome"]["value"]
        )
        self.assertNotIn("R_MALFORMED_RECORD", result.health_reason_codes)

    def test_contradictory_true_and_auth_failed_is_fail_closed(self) -> None:
        for fields in (
            {"auth_mechanism": "auth", "auth_success": True, "connection_outcome": "auth_failed"},
            {"auth_mechanism": "auth", "auth_success": True, "error_code": "WRONGPASS"},
            {"auth_mechanism": "auth", "auth_success": True, "connection_outcome": "ok", "error_code": "NOAUTH"},
        ):
            with self.subTest(fields=fields):
                result = map_values("redis", fields)
                outcome = result.fields["redis.connection_outcome"]
                self.assertEqual("not_observed", outcome["state"])
                self.assertEqual("R_MALFORMED_RECORD", outcome["reason_code"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)


class B4SqlOutcomeContradictionTests(unittest.TestCase):
    def test_postgres_auth_success_false_with_outcome_ok_conflicts(self) -> None:
        result = map_values(
            "postgresql", {"auth_success": False, "connection_outcome": "ok"}
        )
        outcome = result.fields["postgresql.connection_outcome"]
        self.assertEqual("not_observed", outcome["state"])
        self.assertEqual("R_MALFORMED_RECORD", outcome["reason_code"])
        self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)

    def test_postgres_sqlstate_28p01_rules(self) -> None:
        conflict = map_values(
            "postgresql", {"sqlstate": "28P01", "connection_outcome": "ok"}
        )
        self.assertEqual(
            "not_observed", conflict.fields["postgresql.connection_outcome"]["state"]
        )
        self.assertIn("R_MALFORMED_RECORD", conflict.health_reason_codes)

        normalized = map_values(
            "postgresql", {"sqlstate": "28P01", "connection_outcome": "error"}
        )
        self.assertEqual(
            "auth_failed", normalized.fields["postgresql.connection_outcome"]["value"]
        )
        self.assertIs(False, normalized.fields["postgresql.auth_success"]["value"])

        derived = map_values("postgresql", {"sqlstate": "28P01"})
        self.assertEqual(
            "auth_failed", derived.fields["postgresql.connection_outcome"]["value"]
        )
        self.assertIs(False, derived.fields["postgresql.auth_success"]["value"])

        auth_conflict = map_values(
            "postgresql", {"sqlstate": "28P01", "auth_success": True}
        )
        self.assertEqual(
            "not_observed", auth_conflict.fields["postgresql.auth_success"]["state"]
        )
        self.assertEqual(
            "R_MALFORMED_RECORD",
            auth_conflict.fields["postgresql.auth_success"]["reason_code"],
        )
        self.assertIn("R_MALFORMED_RECORD", auth_conflict.health_reason_codes)

    def test_postgres_explicit_auth_failed_without_auth_success_derives_false(self) -> None:
        result = map_values("postgresql", {"connection_outcome": "auth_failed"})
        self.assertEqual(
            "auth_failed", result.fields["postgresql.connection_outcome"]["value"]
        )
        self.assertEqual("present", result.fields["postgresql.auth_success"]["state"])
        self.assertIs(False, result.fields["postgresql.auth_success"]["value"])

    def test_mysql_errno_1045_and_sqlstate_rules(self) -> None:
        conflict = map_values(
            "mysql",
            {"errno": 1045, "sqlstate": "28000", "connection_outcome": "ok"},
        )
        self.assertEqual(
            "not_observed", conflict.fields["mysql.connection_outcome"]["state"]
        )
        self.assertIn("R_MALFORMED_RECORD", conflict.health_reason_codes)

        normalized = map_values(
            "mysql",
            {"errno": 1045, "sqlstate": "28000", "connection_outcome": "error"},
        )
        self.assertEqual(
            "auth_failed", normalized.fields["mysql.connection_outcome"]["value"]
        )

        derived = map_values("mysql", {"errno": 1045})
        self.assertEqual(
            "auth_failed", derived.fields["mysql.connection_outcome"]["value"]
        )

        generic = map_values("mysql", {"errno": 1146, "sqlstate": "42S02"})
        self.assertEqual("error", generic.fields["mysql.connection_outcome"]["value"])


class B5RedisErrorCodeAndKeyRedactionTests(unittest.TestCase):
    def test_error_code_full_text_is_reduced_to_safe_whitelist_code(self) -> None:
        cases = (
            ("WRONGPASS invalid password Hunter2", "WRONGPASS"),
            ("NOAUTH Authentication required for Hunter2", "NOAUTH"),
            ("ERR invalid password Hunter2", "ERR invalid password"),
            ("ERR unknown command 'Hunter2'", "ERR"),
        )
        for raw_code, expected in cases:
            with self.subTest(raw_code=raw_code):
                result = map_values("redis", {"error_code": raw_code, "command": "get"})
                self.assertEqual("present", result.fields["redis.error_code"]["state"])
                self.assertEqual(expected, result.fields["redis.error_code"]["value"])
                serialized = json.dumps(result.to_json(), ensure_ascii=False)
                self.assertNotIn("Hunter2", serialized)

    def test_unknown_error_code_is_enum_unknown_without_leak(self) -> None:
        result = map_values("redis", {"error_code": "Hunter2 secret", "command": "get"})
        state = result.fields["redis.error_code"]
        self.assertEqual("not_observed", state["state"])
        self.assertEqual("R_FIELD_ENUM_UNKNOWN", state["reason_code"])
        self.assertIn("R_FIELD_ENUM_UNKNOWN", result.health_reason_codes)
        self.assertNotIn("Hunter2", json.dumps(result.to_json(), ensure_ascii=False))

    def test_key_redacted_rejects_raw_key_and_accepts_masked_forms(self) -> None:
        raw_direct = map_values(
            "redis", {"command": "get", "key_redacted": "rawkey123"}
        )
        state = raw_direct.fields["redis.key_redacted"]
        self.assertEqual("not_observed", state["state"])
        self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
        self.assertIn("R_MALFORMED_RECORD", raw_direct.health_reason_codes)
        self.assertNotIn("rawkey123", json.dumps(raw_direct.to_json()))

        raw_key = map_values(
            "redis",
            {"command": "get", "key": "rawkey123", "key_redacted": "rawkey123"},
        )
        self.assertEqual(
            "not_observed", raw_key.fields["redis.key_redacted"]["state"]
        )
        self.assertEqual("present", raw_key.fields["redis.key_sha256"]["state"])
        serialized = json.dumps(raw_key.to_json(), ensure_ascii=False)
        self.assertNotIn("rawkey123", serialized)

        embedded = map_values(
            "redis",
            {"command": "get", "key": "rawkey123", "key_redacted": "rawkey123***"},
        )
        self.assertEqual(
            "not_observed", embedded.fields["redis.key_redacted"]["state"]
        )
        self.assertNotIn("rawkey123", json.dumps(embedded.to_json()))

        for masked in (
            "***",
            "sess***",
            "Abcdefgh***",
            "session:****",
            "[redacted]",
        ):
            with self.subTest(masked=masked):
                ok = map_values("redis", {"command": "get", "key_redacted": masked})
                self.assertEqual("present", ok.fields["redis.key_redacted"]["state"])
                self.assertEqual(masked, ok.fields["redis.key_redacted"]["value"])

        for masked in ("AbcdefghX***", "Abcdefghi***"):
            with self.subTest(masked=masked):
                rejected = map_values(
                    "redis", {"command": "get", "key_redacted": masked}
                )
                self.assertEqual(
                    "not_observed", rejected.fields["redis.key_redacted"]["state"]
                )
                self.assertEqual(
                    "R_MALFORMED_RECORD",
                    rejected.fields["redis.key_redacted"]["reason_code"],
                )


class B6StrictBooleanFlagTests(unittest.TestCase):
    def test_map_observation_rejects_string_booleans_fail_closed(self) -> None:
        observations = (
            {
                "protocol": "postgresql",
                "fields": {
                    "encrypted": "false",
                    "truncated": "false",
                    "malformed": "false",
                    "username": "alice",
                },
            },
            {
                "protocol": "postgresql",
                "analyzer_available": "false",
                "fields": {"username": "alice"},
            },
            {
                "protocol": "redis",
                "fields": {"analyzer_available": "false", "command": "get"},
            },
            {
                "protocol": "redis",
                "fields": {"command": "get", "flags": {"truncated": "false"}},
            },
            {
                "protocol": "mysql",
                "flags": {"encrypted": "false", "malformed": "false"},
                "fields": {"server_version": "8.0.36"},
            },
        )
        for observation in observations:
            with self.subTest(observation=observation):
                result = map_observation(observation)
                self.assertEqual("malformed", result.visibility)
                self.assertEqual(("R_MALFORMED_RECORD",), result.health_reason_codes)
                protocol = observation["protocol"]
                outcome = result.fields[f"{protocol}.connection_outcome"]
                self.assertEqual("present", outcome["state"])
                self.assertEqual("incomplete", outcome["value"])
                self.assertIsNone(outcome["reason_code"])
                for name, state in result.fields.items():
                    if name == f"{protocol}.connection_outcome":
                        continue
                    self.assertEqual("not_observed", state["state"], name)
                    self.assertEqual("R_MALFORMED_RECORD", state["reason_code"], name)

    def test_map_values_direct_non_boolean_flags_fail_closed(self) -> None:
        for protocol in ("postgresql", "redis", "mysql"):
            for flag in (
                "encrypted",
                "truncated",
                "malformed",
                "capture_loss",
                "analyzer_available",
                "protocol_missing",
            ):
                with self.subTest(protocol=protocol, flag=flag):
                    result = map_values(protocol, {"command": "get", flag: "false"})
                    self.assertEqual("malformed", result.visibility)
                    self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                    outcome = result.fields[f"{protocol}.connection_outcome"]
                    self.assertEqual("present", outcome["state"])
                    self.assertEqual("incomplete", outcome["value"])
                    for name, state in result.fields.items():
                        if name != f"{protocol}.connection_outcome":
                            self.assertEqual("not_observed", state["state"], name)

    def test_real_boolean_flags_still_work(self) -> None:
        encrypted = map_observation(
            {"protocol": "redis", "flags": {"encrypted": True}, "fields": {"command": "get"}}
        )
        self.assertEqual("encrypted", encrypted.visibility)
        self.assertEqual(("R_ENCRYPTED_CONTENT",), encrypted.health_reason_codes)

        malformed = map_observation(
            {
                "protocol": "postgresql",
                "analyzer_available": False,
                "fields": {"username": "alice"},
            }
        )
        self.assertEqual("analyzer_unavailable", malformed.visibility)
        self.assertEqual(("R_ANALYZER_UNAVAILABLE",), malformed.health_reason_codes)


class TruncatedSemanticsTests(unittest.TestCase):
    def test_truncated_withholds_derived_raw_digests(self) -> None:
        pg = map_values(
            "postgresql",
            {"sql": "SELECT * FROM t WHERE x='ok'", "error_message": "partial error"},
            visibility="truncated",
        )
        for name in (
            "postgresql.sql_template",
            "postgresql.sql_sha256",
            "postgresql.error_message_sha256",
        ):
            self.assertEqual("not_observed", pg.fields[name]["state"], name)
            self.assertEqual(
                "R_REASSEMBLY_INCOMPLETE", pg.fields[name]["reason_code"], name
            )

        redis = map_values(
            "redis",
            {"command": "get", "key": "rawkey123", "eval_script": "return 1"},
            visibility="truncated",
        )
        for name in (
            "redis.key_sha256",
            "redis.key_bytes",
            "redis.eval_script_sha256",
        ):
            self.assertEqual("not_observed", redis.fields[name]["state"], name)
            self.assertEqual(
                "R_REASSEMBLY_INCOMPLETE", redis.fields[name]["reason_code"], name
            )
        self.assertNotIn("rawkey123", json.dumps(redis.to_json(), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
