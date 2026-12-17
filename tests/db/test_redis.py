from __future__ import annotations

import json
import unittest

from xbits_ntm.db import map_values


class RedisMappingTests(unittest.TestCase):
    def test_positive_key_hashing_auth_and_pipeline_fields(self) -> None:
        result = map_values(
            "redis",
            {
                "resp_version": "2",
                "command": "set",
                "argc": 3,
                "db_index": 0,
                "username": "alice",
                "auth_mechanism": "acl",
                "auth_success": True,
                "key": "session:alice@example.test",
                "payload_bytes": 32,
                "reply_type": "simple",
                "pipeline_index": 1,
                "password": "SuperSecretRedis123",
            },
        )
        self.assertEqual("SET", result.fields["redis.command"]["value"])
        self.assertEqual("present", result.fields["redis.key_sha256"]["state"])
        self.assertEqual("present", result.fields["redis.key_bytes"]["state"])
        self.assertEqual("ok", result.fields["redis.connection_outcome"]["value"])
        self.assertEqual(1, result.fields["redis.pipeline_index"]["value"])
        self.assertEqual("absent", result.fields["redis.error_code"]["state"])
        self.assertEqual(
            "R_FIELD_STRUCTURALLY_ABSENT", result.fields["redis.error_code"]["reason_code"]
        )
        self.assertIn("password", result.dropped_sensitive_keys)
        serialized = json.dumps(result.to_json(), ensure_ascii=False)
        for forbidden in ("session:alice@example.test", "SuperSecretRedis123"):
            self.assertNotIn(forbidden, serialized)

    def test_erratum01_no_auth_is_none_and_absent(self) -> None:
        result = map_values(
            "redis",
            {"resp_version": 3, "command": "get", "argc": 2, "key": "plain-key", "reply_type": "bulk"},
        )
        self.assertEqual("none", result.fields["redis.auth_mechanism"]["value"])
        self.assertEqual("absent", result.fields["redis.auth_success"]["state"])
        self.assertEqual(
            "R_FIELD_STRUCTURALLY_ABSENT",
            result.fields["redis.auth_success"]["reason_code"],
        )
        self.assertEqual("ok", result.fields["redis.connection_outcome"]["value"])
        self.assertNotIn("plain-key", json.dumps(result.to_json()))

    def test_erratum01_auth_failure_mapping(self) -> None:
        result = map_values(
            "redis",
            {
                "auth_mechanism": "auth",
                "auth_success": False,
                "error_code": "WRONGPASS",
                "password": "WrongRedisSecret",
            },
        )
        self.assertEqual(False, result.fields["redis.auth_success"]["value"])
        self.assertEqual("WRONGPASS", result.fields["redis.error_code"]["value"])
        self.assertEqual("auth_failed", result.fields["redis.connection_outcome"]["value"])
        explicit = map_values(
            "redis",
            {
                "auth_mechanism": "auth",
                "auth_success": False,
                "error_code": "WRONGPASS",
                "connection_outcome": "auth_failed",
            },
        )
        self.assertEqual("auth_failed", explicit.fields["redis.connection_outcome"]["value"])
        self.assertFalse(explicit.health_reason_codes)

    def test_encrypted_truncated_malformed_unavailable_unknown(self) -> None:
        encrypted = map_values(
            "redis",
            {"command": "set", "argc": 3, "key": "tls-key", "auth_success": True},
            visibility="encrypted",
        )
        self.assertEqual(("R_ENCRYPTED_CONTENT",), encrypted.health_reason_codes)
        self.assertEqual(
            "encrypted", encrypted.fields["redis.connection_outcome"]["value"]
        )
        for name, state in encrypted.fields.items():
            if name == "redis.connection_outcome":
                continue
            self.assertEqual("not_observed", state["state"])
            self.assertEqual("R_ENCRYPTED_CONTENT", state["reason_code"])

        truncated = map_values(
            "redis",
            {"resp_version": "2", "command": "ping", "argc": 1, "pipeline_index": 1},
            visibility="truncated",
        )
        self.assertEqual("PING", truncated.fields["redis.command"]["value"])
        self.assertEqual("incomplete", truncated.fields["redis.connection_outcome"]["value"])
        self.assertEqual("not_observed", truncated.fields["redis.reply_type"]["state"])
        self.assertEqual(
            "R_REASSEMBLY_INCOMPLETE", truncated.fields["redis.reply_type"]["reason_code"]
        )

        malformed = map_values(
            "redis",
            {"command": "set", "argc": 3, "key": "bad-key", "connection_outcome": "ok"},
            visibility="malformed",
        )
        self.assertEqual("R_MALFORMED_RECORD", malformed.health_reason_codes[0])
        self.assertEqual("SET", malformed.fields["redis.command"]["value"])
        self.assertEqual(3, malformed.fields["redis.argc"]["value"])
        self.assertEqual("incomplete", malformed.fields["redis.connection_outcome"]["value"])
        self.assertEqual("not_observed", malformed.fields["redis.key_sha256"]["state"])
        self.assertNotIn("bad-key", json.dumps(malformed.to_json()))

        unavailable = map_values("redis", {"command": "get"}, analyzer_available=False)
        for state in unavailable.fields.values():
            self.assertEqual("not_observed", state["state"])
            self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"])

        unknown = map_values(
            "redis",
            {
                "reply_type": "future_reply",
                "resp_version": "4",
                "auth_mechanism": "future",
                "command": "get",
                "argc": 2,
                "key": "k",
            },
        )
        for name in ("redis.reply_type", "redis.resp_version", "redis.auth_mechanism"):
            self.assertEqual("not_observed", unknown.fields[name]["state"], name)
            self.assertEqual("R_FIELD_ENUM_UNKNOWN", unknown.fields[name]["reason_code"], name)
        self.assertEqual(("R_FIELD_ENUM_UNKNOWN",), unknown.health_reason_codes)

    def test_negative_counter_is_malformed_not_present(self) -> None:
        result = map_values("redis", {"argc": -1, "command": "get", "key": "k"})
        self.assertEqual("not_observed", result.fields["redis.argc"]["state"])
        self.assertEqual("R_MALFORMED_RECORD", result.fields["redis.argc"]["reason_code"])
        self.assertIn("R_MALFORMED_RECORD", result.health_reason_codes)


if __name__ == "__main__":
    unittest.main()
