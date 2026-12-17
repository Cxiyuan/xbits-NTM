from __future__ import annotations

import json
import unittest

from xbits_ntm.db import map_values
from xbits_ntm.db.common import is_redacted_key


class MySqlExplicitAuthSuccessResidualTests(unittest.TestCase):
    def test_explicit_false_with_ok_is_rejected(self) -> None:
        for fields in (
            {"auth_success": False, "connection_outcome": "ok"},
            {"mysql.auth_success": False, "connection_outcome": "ok"},
        ):
            with self.subTest(fields=fields):
                result = map_values("mysql", fields)
                outcome = result.fields["mysql.connection_outcome"]
                self.assertEqual("not_observed", outcome["state"])
                self.assertEqual("R_MALFORMED_RECORD", outcome["reason_code"])
                self.assertIsNone(outcome["value"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                auth = result.fields["mysql.auth_success"]
                self.assertEqual("present", auth["state"])
                self.assertIs(auth["value"], False)
                self.assertNotIn("auth_success", result.refused_fields)

    def test_explicit_false_without_outcome_derives_auth_failed(self) -> None:
        for fields in ({"auth_success": False}, {"mysql.auth_success": False}):
            with self.subTest(fields=fields):
                result = map_values("mysql", fields)
                self.assertEqual(
                    "auth_failed",
                    result.fields["mysql.connection_outcome"]["value"],
                )
                self.assertEqual((), result.health_reason_codes)

    def test_explicit_false_with_error_normalizes_and_explicit_auth_failed_passes(self) -> None:
        normalized = map_values(
            "mysql", {"auth_success": False, "connection_outcome": "error"}
        )
        self.assertEqual(
            "auth_failed",
            normalized.fields["mysql.connection_outcome"]["value"],
        )
        explicit = map_values(
            "mysql", {"auth_success": False, "connection_outcome": "auth_failed"}
        )
        self.assertEqual(
            "auth_failed",
            explicit.fields["mysql.connection_outcome"]["value"],
        )
        self.assertEqual((), explicit.health_reason_codes)

    def test_explicit_true_contradicts_auth_failure_and_is_fail_closed(self) -> None:
        for fields in (
            {"auth_success": True, "connection_outcome": "auth_failed"},
            {"auth_success": True, "errno": 1045},
            {"mysql.auth_success": True, "sqlstate": "28P01"},
        ):
            with self.subTest(fields=fields):
                result = map_values("mysql", fields)
                outcome = result.fields["mysql.connection_outcome"]
                self.assertEqual("not_observed", outcome["state"])
                self.assertEqual("R_MALFORMED_RECORD", outcome["reason_code"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)

    def test_invalid_explicit_auth_success_fails_closed(self) -> None:
        for bad in ("false", 0, None):
            with self.subTest(bad=bad):
                result = map_values("mysql", {"auth_success": bad})
                outcome = result.fields["mysql.connection_outcome"]
                self.assertEqual("not_observed", outcome["state"])
                self.assertEqual("R_MALFORMED_RECORD", outcome["reason_code"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)

    def test_errno_1045_and_sqlstate_28p01_consistency_remains(self) -> None:
        conflict = map_values(
            "mysql",
            {"auth_success": False, "errno": 1045, "connection_outcome": "ok"},
        )
        self.assertEqual(
            "not_observed", conflict.fields["mysql.connection_outcome"]["state"]
        )
        self.assertIn("R_MALFORMED_RECORD", conflict.health_reason_codes)

        normalized = map_values(
            "mysql",
            {"auth_success": False, "errno": 1045, "connection_outcome": "error"},
        )
        self.assertEqual(
            "auth_failed",
            normalized.fields["mysql.connection_outcome"]["value"],
        )

        derived_errno = map_values("mysql", {"errno": 1045, "auth_success": False})
        self.assertEqual(
            "auth_failed",
            derived_errno.fields["mysql.connection_outcome"]["value"],
        )
        derived_sqlstate = map_values(
            "mysql", {"sqlstate": "28P01", "auth_success": False}
        )
        self.assertEqual(
            "auth_failed",
            derived_sqlstate.fields["mysql.connection_outcome"]["value"],
        )

        ok = map_values(
            "mysql", {"sqlstate": "28P01", "auth_success": False, "connection_outcome": "auth_failed"}
        )
        self.assertEqual("auth_failed", ok.fields["mysql.connection_outcome"]["value"])
        self.assertEqual((), ok.health_reason_codes)


class RedactedKeyTighteningTests(unittest.TestCase):
    def test_valid_redacted_forms_pass(self) -> None:
        for value in (
            "***",
            "[redacted]",
            "sess***",
            "session:****",
            "prefix***",
            "a\u2026",
            "ab\u2026\u2026",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_redacted_key(value))
                result = map_values("redis", {"command": "get", "key_redacted": value})
                state = result.fields["redis.key_redacted"]
                self.assertEqual("present", state["state"])
                self.assertEqual(value.strip(), state["value"])
                self.assertEqual((), result.health_reason_codes)

    def test_raw_literal_and_partial_mask_forms_are_rejected(self) -> None:
        for value in (
            "rawkey123",
            "Hunter2",
            "known-key",
            "redacted-key",
            "****",
            "\u2026",
            "<redacted>",
            "redacted",
            "REDACTED",
            "**",
            "prefix*",
            "abc**def",
            "sess***xyz",
            "raw***123",
            "rawkey123***",
            "Hunter2***",
            "***raw",
            "session:****tail",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_redacted_key(value))
                result = map_values("redis", {"command": "get", "key_redacted": value})
                state = result.fields["redis.key_redacted"]
                self.assertEqual("not_observed", state["state"])
                self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)
                self.assertNotIn(
                    f'"value": "{value}"',
                    json.dumps(result.to_json(), ensure_ascii=False),
                )

    def test_raw_key_embedded_in_previously_valid_mask_still_rejected(self) -> None:
        for masked in ("rawkey123***", "rawkey123***tail", "sess***"):
            with self.subTest(masked=masked):
                result = map_values(
                    "redis",
                    {"command": "get", "key": "rawkey123", "key_redacted": masked},
                )
                state = result.fields["redis.key_redacted"]
                if masked == "sess***":
                    self.assertEqual("present", state["state"])
                else:
                    self.assertEqual("not_observed", state["state"])
                    self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
                self.assertNotIn("rawkey123", json.dumps(result.to_json(), ensure_ascii=False))


class MySqlCapabilityFlagsHexTests(unittest.TestCase):
    def test_valid_hex_and_uint_forms_normalize(self) -> None:
        cases = (
            ("0x800", "0x800"),
            ("0X0008", "0x8"),
            ("0x0", "0x0"),
            ("0xffffffffffffffff", "0xffffffffffffffff"),
            (2048, "0x800"),
            (0, "0x0"),
            (0xFFFFFFFFFFFFFFFF, "0xffffffffffffffff"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                result = map_values("mysql", {"capability_flags": raw})
                state = result.fields["mysql.capability_flags"]
                self.assertEqual("present", state["state"])
                self.assertEqual(expected, state["value"])
                self.assertIsNone(state["reason_code"])
                self.assertEqual((), result.health_reason_codes)

    def test_invalid_capability_flags_forms_fail_closed(self) -> None:
        for bad in (
            "800",
            "0x",
            "0xG",
            "0xZZ",
            "-0x1",
            "0x10000000000000000",
            "0x1234567890abcdef0",
            "0x800 ",
            "0x800\n",
            "not-hex",
            2**64,
            -1,
            True,
            False,
            None,
            b"0x800",
        ):
            with self.subTest(bad=bad):
                result = map_values("mysql", {"capability_flags": bad})
                state = result.fields["mysql.capability_flags"]
                self.assertEqual("not_observed", state["state"])
                self.assertEqual("R_MALFORMED_RECORD", state["reason_code"])
                self.assertIsNone(state["value"])
                self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)


if __name__ == "__main__":
    unittest.main()
