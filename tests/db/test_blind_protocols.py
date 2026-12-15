from __future__ import annotations

import json
import unittest

from xbits_ntm.db import DB_PROTOCOL_FIELDS, map_observation, map_values


class BlindProtocolTests(unittest.TestCase):
    def test_mssql_and_oracle_are_always_blind_in_batch1(self) -> None:
        for protocol in ("mssql", "oracle"):
            for visibility in ("clear", "encrypted", "truncated", "malformed"):
                with self.subTest(protocol=protocol, visibility=visibility):
                    result = map_values(
                        protocol,
                        {
                            "command_code": 3,
                            "tds_version": "7.4",
                            "prelogin_encryption": "ENCRYPT_REQ",
                            "username": "guessed",
                            "sql": "SELECT * FROM secret",
                            "connection_outcome": "ok",
                            "password": "BlindSecret",
                        },
                        visibility=visibility,
                        analyzer_available=True,
                    )
                    self.assertEqual(("R_ANALYZER_UNAVAILABLE",), result.health_reason_codes)
                    for name in DB_PROTOCOL_FIELDS[protocol]:
                        state = result.fields[name]
                        self.assertEqual("not_observed", state["state"], name)
                        self.assertEqual("R_ANALYZER_UNAVAILABLE", state["reason_code"], name)
                    self.assertNotIn("BlindSecret", json.dumps(result.to_json()))
                    self.assertNotIn("SELECT * FROM secret", json.dumps(result.to_json()))

    def test_mssql_and_oracle_observation_wrapper_ignores_delivered_flag(self) -> None:
        for protocol in ("mssql", "oracle"):
            result = map_observation(
                {
                    "protocol": protocol,
                    "visibility": "clear",
                    "oracle_parser_delivered": True,
                    "fields": {"connection_outcome": "ok"},
                }
            )
            self.assertEqual(("R_ANALYZER_UNAVAILABLE",), result.health_reason_codes)
            self.assertEqual(
                "not_observed",
                result.fields[f"{protocol}.connection_outcome"]["state"],
            )


if __name__ == "__main__":
    unittest.main()
