from __future__ import annotations

import copy
import unittest

from tests.normalize.support import (
    CID_SEED,
    RUN_MARKER,
    ContractFixture,
    observation_draft,
)
from xbits_ntm.db import map_values
from xbits_ntm.db.common import ANALYZER_COMPONENTS, DB_FIELD_SPECS
from xbits_ntm.db.session import build_tuple_session, build_uid_session
from xbits_ntm.normalize import E_FIELD_UNKNOWN, Normalizer


class DatabaseNormalizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        cls.normalizer = Normalizer(
            cls.contract.bundle, run_marker=RUN_MARKER, cid_seed=CID_SEED
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def _draft(self, fields: dict, health_reasons=()):
        draft = copy.deepcopy(observation_draft())
        draft["draft_id"] = "00000000-0000-4000-8000-00000000d001"
        draft["event_kind"] = "protocol_observation"
        draft["producer"] = {
            "engine": "zeek",
            "engine_version": "9.0.2",
            "instance_id": "zeek-1",
            "binary_sha256": "1" * 64,
            "config_sha256": "2" * 64,
        }
        draft["correlation"]["community_id_source"] = "zeek_policy"
        draft["correlation"]["instance_id"] = "zeek-1"
        draft["fields"] = fields
        protocols = {
            name.split(".", 1)[0] for name in fields if name in DB_FIELD_SPECS
        }
        if len(protocols) == 1:
            protocol = next(iter(protocols))
            draft["db_session"] = build_uid_session(
                engine_id="zeek-1",
                capture_scope_id="scope-1",
                analyzer_component=ANALYZER_COMPONENTS[protocol],
                analyzer_version="test-1",
                zeek_uid="C1234567890abcdef",
                session_start_ts_ns=100,
            )
        draft["raw_ref"]["source_path"] = "postgresql.log"
        draft["raw_ref"]["record_line"] = 3
        draft["raw_ref"]["raw_sha256"] = "3" * 64
        draft["health"]["reason_codes"] = list(health_reasons)
        return draft

    def test_postgresql_fields_normalize_and_raw_sql_is_absent(self) -> None:
        result = map_values(
            "postgresql",
            {
                "protocol_version": "3.0",
                "ssl_requested": False,
                "database": "appdb",
                "username": "alice",
                "auth_mechanism": "scram-sha-256",
                "auth_success": True,
                "query_kind": "simple",
                "sql": "SELECT * FROM users WHERE phone='+10000000000'",
                "command_tag": "SELECT",
                "connection_outcome": "ok",
                "password": "SuperSecretPg123",
            },
        )
        event = self.normalizer.normalize_draft(
            self._draft(dict(result.fields), result.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        self.assertEqual(
            "SELECT * FROM users WHERE phone=?",
            event["fields"]["postgresql.sql_template"]["value"],
        )
        self.assertEqual("present", event["fields"]["postgresql.sql_sha256"]["state"])
        self.assertEqual(
            "not_applicable", event["fields"]["postgresql.raw_sql_ref"]["state"]
        )
        self.assertEqual(
            "R_FIELD_NOT_APPLICABLE",
            event["fields"]["postgresql.raw_sql_ref"]["reason_code"],
        )
        import json

        serialized = json.dumps(event, ensure_ascii=False)
        self.assertNotIn("+10000000000", serialized)
        self.assertNotIn("SuperSecretPg123", serialized)

    def test_encrypted_db_event_is_not_clean(self) -> None:
        result = map_values(
            "postgresql",
            {
                "ssl_requested": True,
                "database": "appdb",
                "username": "alice",
                "sql": "SELECT 1",
                "connection_outcome": "ok",
            },
            visibility="encrypted",
        )
        event = self.normalizer.normalize_draft(
            self._draft(dict(result.fields), result.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        self.assertTrue(event["fields"]["postgresql.ssl_requested"]["value"])
        self.assertEqual(
            "encrypted",
            event["fields"]["postgresql.connection_outcome"]["value"],
        )
        for name in (
            "postgresql.database",
            "postgresql.username",
            "postgresql.sql_template",
        ):
            self.assertEqual("not_observed", event["fields"][name]["state"], name)
            self.assertEqual(
                "R_ENCRYPTED_CONTENT", event["fields"][name]["reason_code"], name
            )
        self.assertIn("R_ENCRYPTED_CONTENT", event["health"]["reason_codes"])

    def test_blind_mssql_event_uses_analyzer_unavailable(self) -> None:
        result = map_values("mssql", {"connection_outcome": "ok"})
        event = self.normalizer.normalize_draft(
            self._draft(dict(result.fields), result.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        self.assertEqual(
            "not_observed", event["fields"]["mssql.connection_outcome"]["state"]
        )
        self.assertEqual(
            "R_ANALYZER_UNAVAILABLE",
            event["fields"]["mssql.connection_outcome"]["reason_code"],
        )
        self.assertIn("R_ANALYZER_UNAVAILABLE", event["health"]["reason_codes"])

    def test_unknown_db_field_is_rejected_by_normalizer_registry(self) -> None:
        result = map_values("mysql", {"server_version": "8.0.36"})
        fields = dict(result.fields)
        fields["mysql.not_registered"] = {
            "value": "x",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        batch = self.normalizer.normalize_batch([self._draft(fields)])
        self.assertFalse(batch.events)
        self.assertEqual(E_FIELD_UNKNOWN, batch.failures[0].code)

    def test_non_string_field_names_fail_before_sorting(self) -> None:
        result = map_values("postgresql", {"connection_outcome": "ok"})
        draft = self._draft(dict(result.fields), result.health_reason_codes)
        draft["fields"][1] = copy.deepcopy(next(iter(draft["fields"].values())))
        with self.assertRaisesRegex(Exception, "field names must be strings"):
            self.normalizer.normalize_draft(draft)

    def test_malformed_sql_and_boolean_flags_normalize_fail_closed(self) -> None:
        malformed_sql = map_values("postgresql", {"sql": "SELECT * FROM t WHERE x='Hunter2"})
        event = self.normalizer.normalize_draft(
            self._draft(dict(malformed_sql.fields), malformed_sql.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        self.assertEqual(
            "not_observed",
            event["fields"]["postgresql.sql_template"]["state"],
        )
        self.assertEqual(
            "R_MALFORMED_RECORD",
            event["fields"]["postgresql.sql_template"]["reason_code"],
        )
        self.assertIn("R_MALFORMED_RECORD", event["health"]["reason_codes"])

        bad_flags = map_values(
            "redis", {"encrypted": "false", "truncated": "false", "command": "get"}
        )
        event = self.normalizer.normalize_draft(
            self._draft(dict(bad_flags.fields), bad_flags.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        outcome = event["fields"]["redis.connection_outcome"]
        self.assertEqual("present", outcome["state"])
        self.assertEqual("incomplete", outcome["value"])
        self.assertIsNone(outcome["reason_code"])
        for name, state in event["fields"].items():
            if name == "redis.connection_outcome":
                continue
            self.assertEqual("not_observed", state["state"], name)
            self.assertEqual("R_MALFORMED_RECORD", state["reason_code"], name)
        self.assertIn("R_MALFORMED_RECORD", event["health"]["reason_codes"])

    def test_unknown_enum_reason_is_accepted_by_normalizer_overlay(self) -> None:
        result = map_values("redis", {"reply_type": "future_reply"})
        event = self.normalizer.normalize_draft(
            self._draft(dict(result.fields), result.health_reason_codes)
        )
        self.normalizer.event_validator.validate(event)
        self.assertEqual(
            "R_FIELD_ENUM_UNKNOWN",
            event["fields"]["redis.reply_type"]["reason_code"],
        )
        self.assertIn("R_FIELD_ENUM_UNKNOWN", event["health"]["reason_codes"])

    def test_db_session_binding_is_required_and_bound_to_producer(self) -> None:
        result = map_values("postgresql", {"connection_outcome": "ok"})
        draft = self._draft(dict(result.fields), result.health_reason_codes)
        missing = copy.deepcopy(draft)
        missing.pop("db_session")
        with self.assertRaisesRegex(Exception, "E_ENVELOPE_INCOMPLETE"):
            self.normalizer.normalize_draft(missing)

        wrong_engine = copy.deepcopy(draft)
        wrong_engine["db_session"]["engine_id"] = "other-engine"
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            self.normalizer.normalize_draft(wrong_engine)

        wrong_protocol = copy.deepcopy(draft)
        wrong_protocol["db_session"] = build_uid_session(
            engine_id="zeek-1",
            capture_scope_id="scope-1",
            analyzer_component=ANALYZER_COMPONENTS["mysql"],
            analyzer_version="test-1",
            zeek_uid="C1234567890abcdef",
            session_start_ts_ns=100,
        )
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            self.normalizer.normalize_draft(wrong_protocol)

        mixed = copy.deepcopy(draft)
        mysql = map_values("mysql", {"connection_outcome": "ok"})
        mixed["fields"].update(mysql.fields)
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            self.normalizer.normalize_draft(mixed)

    def test_db_session_binding_is_rejected_on_non_db_events(self) -> None:
        draft = self._draft({})
        draft["db_session"] = build_uid_session(
            engine_id="zeek-1",
            capture_scope_id="scope-1",
            analyzer_component=ANALYZER_COMPONENTS["postgresql"],
            analyzer_version="test-1",
            zeek_uid="C1234567890abcdef",
            session_start_ts_ns=100,
        )
        with self.assertRaisesRegex(Exception, "E_AUTHORITY_CONFLICT"):
            self.normalizer.normalize_draft(draft)

    def test_db_session_batch_conflict_fails_closed(self) -> None:
        result = map_values("postgresql", {"connection_outcome": "ok"})
        first = self._draft(dict(result.fields), result.health_reason_codes)
        second = copy.deepcopy(first)
        second["draft_id"] = "00000000-0000-4000-8000-00000000d002"
        second["db_session"]["analyzer_version"] = "test-2"
        batch = self.normalizer.normalize_batch([first, second])
        self.assertEqual((), batch.events)
        self.assertEqual(2, len(batch.failures))
        self.assertTrue(
            all(failure.code == "E_AUTHORITY_CONFLICT" for failure in batch.failures)
        )

        for method in ("uid", "tuple"):
            drafts = []
            for index, scope in enumerate(("scope-1", "scope-2"), start=1):
                draft = self._draft(dict(result.fields), result.health_reason_codes)
                draft["draft_id"] = f"00000000-0000-4000-8000-00000000d10{index}"
                if method == "uid":
                    draft["db_session"] = build_uid_session(
                        engine_id="zeek-1",
                        capture_scope_id=scope,
                        analyzer_component=ANALYZER_COMPONENTS["postgresql"],
                        analyzer_version="test-1",
                        zeek_uid="C1234567890abcdef",
                        session_start_ts_ns=100,
                    )
                else:
                    draft["db_session"] = build_tuple_session(
                        engine_id="zeek-1",
                        capture_scope_id=scope,
                        analyzer_component=ANALYZER_COMPONENTS["postgresql"],
                        analyzer_version="test-1",
                        transport="tcp",
                        orig_h="10.0.0.1",
                        orig_p=50000,
                        resp_h="10.0.0.2",
                        resp_p=5432,
                        first_packet_ts_ns=100,
                    )
                drafts.append(draft)
            natural_conflict = self.normalizer.normalize_batch(drafts)
            self.assertEqual((), natural_conflict.events, method)
            self.assertEqual(2, len(natural_conflict.failures), method)
            self.assertTrue(
                all(
                    failure.code == "E_AUTHORITY_CONFLICT"
                    and "one natural session identity maps to multiple session_keys"
                    in failure.message
                    for failure in natural_conflict.failures
                ),
                method,
            )


if __name__ == "__main__":
    unittest.main()
