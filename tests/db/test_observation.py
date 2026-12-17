from __future__ import annotations

import copy
import hashlib
import json
import unittest
from typing import Any, Mapping

from xbits_ntm.db.common import (
    ANALYZER_COMPONENTS,
    DB_FIELD_SPECS,
    PARSE_BLIND_B,
    extract_values,
    normalize_rpc_proc_name,
)
from xbits_ntm.db.observation import (
    DBObservationError,
    finalize_observation,
    merge_multi_error_fields,
    observation_to_json,
    parse_blind_reasons,
    parse_observation,
    validate_observation,
)
from xbits_ntm.db.session import (
    SessionBindingError,
    build_uid_session,
    validate_session_binding,
)


def field_cell(
    name: str,
    value: Any = None,
    *,
    state: str = "present",
    reason: str | None = None,
) -> dict[str, Any]:
    spec = DB_FIELD_SPECS[name]
    cell: dict[str, Any] = {
        "state": state,
        "value": value if state == "present" else None,
        "reason_code": reason,
        "witness_type": spec["witness_type"],
    }
    version = spec.get("normalization_version")
    if state == "present" and isinstance(version, str) and version:
        cell["normalization_version"] = version
    return cell


def present(name: str, value: Any) -> dict[str, Any]:
    return field_cell(name, value)


def missing(name: str, reason: str, *, state: str = "not_observed") -> dict[str, Any]:
    return field_cell(name, None, state=state, reason=reason)


def absent(name: str) -> dict[str, Any]:
    return missing(name, "R_FIELD_STRUCTURALLY_ABSENT", state="absent")


def na(name: str) -> dict[str, Any]:
    return missing(name, "R_FIELD_NOT_APPLICABLE", state="not_applicable")


def session(protocol: str, *, version: str = "test-1") -> dict[str, Any]:
    return build_uid_session(
        engine_id="engine-1",
        capture_scope_id="scope-1",
        analyzer_component=ANALYZER_COMPONENTS[protocol],
        analyzer_version=version,
        zeek_uid="C1234567890abcdef",
        session_start_ts_ns=100,
    )


def observation(
    protocol: str,
    record_kind: str = "db.session",
    fields: Mapping[str, Mapping[str, Any]] | None = None,
    *,
    visibility: str = "clear",
    record_reasons: list[str] | None = None,
    finalize: bool = True,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "schema": "xbits.db-observation/v1",
        "db_session": session(protocol),
        "protocol": protocol,
        "record_kind": record_kind,
        "capture_ts_ns": 100,
        "visibility": visibility,
        "fields": copy.deepcopy(dict(fields or {})),
        "record_reason_codes": list(record_reasons or []),
        "health": {},
        "security": {},
    }
    return finalize_observation(value) if finalize else value


def with_index(
    protocol: str, record_kind: str, fields: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    result = copy.deepcopy(dict(fields))
    if record_kind == "db.command":
        result["redis.pipeline_index"] = present("redis.pipeline_index", 1)
    elif record_kind == "db.statement":
        result[f"{protocol}.statement_index"] = present(
            f"{protocol}.statement_index", 1
        )
    elif record_kind == "db.result_set" and protocol != "redis":
        result[f"{protocol}.statement_index"] = present(
            f"{protocol}.statement_index", 1
        )
        result[f"{protocol}.resultset_index"] = present(
            f"{protocol}.resultset_index", 1
        )
    elif record_kind == "db.result_set":
        result["redis.pipeline_index"] = present("redis.pipeline_index", 1)
    return result


class ObservationContractTests(unittest.TestCase):
    def assertValid(self, value: Mapping[str, Any]) -> None:
        self.assertEqual((), validate_observation(value), value)

    def assertInvalid(self, value: Mapping[str, Any], fragment: str = "") -> None:
        issues = validate_observation(value)
        self.assertTrue(issues, "observation unexpectedly validated")
        if fragment:
            self.assertTrue(
                any(fragment in issue for issue in issues),
                f"expected {fragment!r} in {issues!r}",
            )

    def test_minimal_session_and_exact_record_scopes(self) -> None:
        valid = observation(
            "postgresql",
            fields={"postgresql.connection_outcome": present("postgresql.connection_outcome", "ok")},
        )
        self.assertValid(valid)

        statement_on_session = observation(
            "postgresql",
            fields={"postgresql.sql_template": present("postgresql.sql_template", "SELECT ?")},
        )
        self.assertInvalid(statement_on_session, "session record may contain session-scoped fields")

        outcome_on_statement = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.connection_outcome": present(
                        "postgresql.connection_outcome", "ok"
                    )
                },
            ),
        )
        self.assertInvalid(outcome_on_statement, "statement record may contain statement-scoped fields")

        result_with_sql = observation(
            "postgresql",
            "db.result_set",
            with_index(
                "postgresql",
                "db.result_set",
                {"postgresql.sql_template": present("postgresql.sql_template", "SELECT ?")},
            ),
        )
        self.assertInvalid(result_with_sql, "result-set record may contain result-scoped fields")

        redis_command = observation(
            "redis",
            "db.command",
            with_index(
                "redis",
                "db.command",
                {"redis.command": present("redis.command", "GET")},
            ),
        )
        self.assertValid(redis_command)

    def test_faulted_child_record_keeps_cells_without_session_field(self) -> None:
        child = observation(
            "postgresql",
            "db.result_set",
            with_index(
                "postgresql",
                "db.result_set",
                {
                    "postgresql.row_count": missing(
                        "postgresql.row_count", "R_CAPTURE_LOSS"
                    )
                },
            ),
            visibility="capture_loss",
        )
        self.assertValid(child)

        parent = observation(
            "postgresql",
            fields={
                "postgresql.protocol_version": missing(
                    "postgresql.protocol_version", "R_CAPTURE_LOSS"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "incomplete"
                ),
            },
            visibility="capture_loss",
        )
        self.assertValid(parent)

    def test_parse_blind_is_applicable_must_only_and_excludes_encryption(self) -> None:
        pg = observation(
            "postgresql",
            fields={
                "postgresql.protocol_version": missing(
                    "postgresql.protocol_version", "R_ANALYZER_RECORD_MISSING"
                )
            },
        )
        self.assertEqual(
            ["R_ANALYZER_RECORD_MISSING"],
            parse_blind_reasons(pg),
        )
        self.assertEqual(list(PARSE_BLIND_B), [
            "R_ANALYZER_UNAVAILABLE",
            "R_ANALYZER_RECORD_MISSING",
            "R_OBJECT_MISSING",
            "R_OBJECT_TRUNCATED",
            "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE",
            "R_MALFORMED_RECORD",
            "R_FIELD_DECODE_UNSUPPORTED",
            "R_FIELD_ENUM_UNKNOWN",
        ])

        false_predicate = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": present("mssql.tds_packet_type", "rpc"),
                    "mssql.sql_template": missing(
                        "mssql.sql_template", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                },
            ),
        )
        self.assertNotIn("R_FIELD_DECODE_UNSUPPORTED", parse_blind_reasons(false_predicate))

        unknown_predicate = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": missing(
                        "mssql.tds_packet_type", "R_ANALYZER_RECORD_MISSING"
                    ),
                    "mssql.sql_template": missing(
                        "mssql.sql_template", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                },
            ),
            visibility="analyzer_unavailable",
        )
        self.assertIn("R_FIELD_DECODE_UNSUPPORTED", parse_blind_reasons(unknown_predicate))

        encrypted = observation(
            "redis",
            fields={
                "redis.auth_mechanism": missing(
                    "redis.auth_mechanism", "R_ENCRYPTED_CONTENT"
                ),
                "redis.tls_detected": present("redis.tls_detected", True),
                "redis.connection_outcome": present(
                    "redis.connection_outcome", "encrypted"
                ),
            },
            visibility="encrypted",
        )
        self.assertValid(encrypted)
        self.assertEqual([], parse_blind_reasons(encrypted))

    def test_predicate_logic_is_three_valued(self) -> None:
        proc = "dbo.sp_GetUser"
        proc_hash = hashlib.sha256(proc.encode("utf-8")).hexdigest()
        valid = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": present("mssql.tds_packet_type", "rpc"),
                    "mssql.rpc_proc_name": present("mssql.rpc_proc_name", proc),
                    "mssql.rpc_proc_name_sha256": present(
                        "mssql.rpc_proc_name_sha256", proc_hash
                    ),
                    "mssql.sql_template": na("mssql.sql_template"),
                    "mssql.sql_sha256": na("mssql.sql_sha256"),
                    "mssql.sql_class": na("mssql.sql_class"),
                },
            ),
        )
        self.assertValid(valid)

        for proc_name, expected in (
            ("dbo.sp_GetUser", "dbo.sp_GetUser"),
            ("sp_ü", "sp_ü"),
            ("a" * 300, "a" * 256),
        ):
            self.assertEqual(expected, normalize_rpc_proc_name(proc_name))
        for invalid_proc in ("", "sp\x00x", "\ud800"):
            self.assertIsNone(normalize_rpc_proc_name(invalid_proc))

        raw_proc = "a" * 300
        bad_proc_name = copy.deepcopy(valid)
        bad_proc_name["fields"]["mssql.rpc_proc_name"] = present(
            "mssql.rpc_proc_name", raw_proc
        )
        bad_proc_name["fields"]["mssql.rpc_proc_name_sha256"] = present(
            "mssql.rpc_proc_name_sha256",
            hashlib.sha256(raw_proc.encode("utf-8")).hexdigest(),
        )
        bad_proc_name = finalize_observation(bad_proc_name)
        self.assertInvalid(
            bad_proc_name,
            "must equal the exact proc-name-v1 output",
        )

        wrong = copy.deepcopy(valid)
        wrong["fields"]["mssql.sql_class"] = present("mssql.sql_class", "call")
        wrong = finalize_observation(wrong)
        self.assertInvalid(wrong, "must be not_applicable when its predicate is false")

        unknown = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": missing(
                        "mssql.tds_packet_type", "R_ANALYZER_RECORD_MISSING"
                    ),
                    "mssql.rpc_proc_name": present("mssql.rpc_proc_name", proc),
                },
            ),
            visibility="analyzer_unavailable",
        )
        self.assertInvalid(unknown, "must be not_observed when its applicability predicate is unknown")

    def test_encrypted_visibility_is_wire_evidenced_and_fault_wins(self) -> None:
        encrypted = observation(
            "postgresql",
            fields={
                "postgresql.ssl_requested": present("postgresql.ssl_requested", True),
                "postgresql.ssl_negotiated": present("postgresql.ssl_negotiated", True),
                "postgresql.database": missing(
                    "postgresql.database", "R_ENCRYPTED_CONTENT"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "encrypted"
                ),
            },
            visibility="encrypted",
        )
        self.assertValid(encrypted)

        child = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.sql_template": missing(
                        "postgresql.sql_template", "R_ENCRYPTED_CONTENT"
                    ),
                    "postgresql.sql_sha256": missing(
                        "postgresql.sql_sha256", "R_ENCRYPTED_CONTENT"
                    ),
                },
            ),
            visibility="encrypted",
        )
        self.assertInvalid(child, "encrypted visibility is only allowed on db.session")

        without_evidence = observation(
            "postgresql",
            fields={
                "postgresql.database": missing(
                    "postgresql.database", "R_ENCRYPTED_CONTENT"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                ),
            },
        )
        self.assertInvalid(without_evidence, "R_ENCRYPTED_CONTENT requires established")

        faulted = observation(
            "postgresql",
            fields={
                "postgresql.ssl_requested": present("postgresql.ssl_requested", True),
                "postgresql.ssl_negotiated": present("postgresql.ssl_negotiated", True),
                "postgresql.database": missing(
                    "postgresql.database", "R_ENCRYPTED_CONTENT"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "incomplete"
                ),
            },
            visibility="capture_loss",
            record_reasons=["R_CAPTURE_LOSS"],
        )
        self.assertValid(faulted)

        encrypted_wins = copy.deepcopy(faulted)
        encrypted_wins["fields"]["postgresql.connection_outcome"] = present(
            "postgresql.connection_outcome", "encrypted"
        )
        encrypted_wins["visibility"] = "encrypted"
        self.assertInvalid(encrypted_wins, "fault evidence requires present connection_outcome=incomplete")

    def test_oracle_nne_tcps_and_parser_gaps(self) -> None:
        nne = observation(
            "oracle",
            fields={
                "oracle.native_encryption": present("oracle.native_encryption", True),
                "oracle.tls_negotiated": present("oracle.tls_negotiated", False),
                "oracle.service_name": present("oracle.service_name", "XEPDB1"),
                "oracle.username": present("oracle.username", "oracle"),
                "oracle.client_program": present("oracle.client_program", "sqlplus@nss"),
                "oracle.client_machine": present("oracle.client_machine", "nss"),
                "oracle.command_code": missing("oracle.command_code", "R_ENCRYPTED_CONTENT"),
                "oracle.auth_success": missing("oracle.auth_success", "R_ENCRYPTED_CONTENT"),
                "oracle.connection_outcome": present("oracle.connection_outcome", "encrypted"),
            },
            visibility="encrypted",
        )
        self.assertValid(nne)

        bad_command = copy.deepcopy(nne)
        bad_command["fields"]["oracle.command_code"] = present(
            "oracle.command_code", "DATA"
        )
        bad_command = finalize_observation(bad_command)
        self.assertInvalid(bad_command, "non-whitelisted field cannot be present")

        tcps = observation(
            "oracle",
            fields={
                "oracle.tls_negotiated": present("oracle.tls_negotiated", True),
                "oracle.native_encryption": missing(
                    "oracle.native_encryption", "R_ENCRYPTED_CONTENT"
                ),
                "oracle.service_name": missing(
                    "oracle.service_name", "R_ENCRYPTED_CONTENT"
                ),
                "oracle.connection_outcome": present("oracle.connection_outcome", "encrypted"),
            },
            visibility="encrypted",
        )
        self.assertValid(tcps)

        client_hello_only = observation(
            "oracle",
            fields={
                "oracle.tls_negotiated": missing(
                    "oracle.tls_negotiated", "R_OBJECT_TRUNCATED"
                ),
                "oracle.connection_outcome": present(
                    "oracle.connection_outcome", "incomplete"
                ),
            },
            visibility="truncated",
        )
        self.assertValid(client_hello_only)

        clear_gap = observation(
            "oracle",
            "db.statement",
            with_index(
                "oracle",
                "db.statement",
                {
                    "oracle.statement_kind": missing(
                        "oracle.statement_kind", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "oracle.sql_class": missing(
                        "oracle.sql_class", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                },
            ),
        )
        self.assertValid(clear_gap)

        encrypted_gap = copy.deepcopy(clear_gap)
        encrypted_gap["visibility"] = "encrypted"
        for name in ("oracle.statement_kind", "oracle.sql_class"):
            encrypted_gap["fields"][name] = missing(name, "R_ENCRYPTED_CONTENT")
        encrypted_gap = finalize_observation(encrypted_gap)
        self.assertInvalid(
            encrypted_gap,
            "encrypted visibility is only allowed on db.session",
        )

    def test_mssql_login_only_0x0f_and_error_ownership(self) -> None:
        login_only = observation(
            "mssql",
            fields={
                "mssql.prelogin_encryption": present(
                    "mssql.prelogin_encryption", "ENCRYPT_ON"
                ),
                "mssql.tls_negotiated": present("mssql.tls_negotiated", True),
                "mssql.session_encryption": present(
                    "mssql.session_encryption", "login_only"
                ),
                "mssql.connection_outcome": present("mssql.connection_outcome", "ok"),
            },
        )
        self.assertValid(login_only)

        encrypted_login_only = copy.deepcopy(login_only)
        encrypted_login_only["fields"]["mssql.connection_outcome"] = present(
            "mssql.connection_outcome", "encrypted"
        )
        encrypted_login_only["visibility"] = "encrypted"
        self.assertInvalid(encrypted_login_only, "login_only cannot emit encrypted")

        error_names = (
            "mssql.error_number",
            "mssql.error_message_sha256",
            "mssql.error_phase",
            "mssql.error_severity",
            "mssql.error_state",
            "mssql.error_line",
        )

        def errors(phase: str) -> dict[str, Mapping[str, Any]]:
            return {
                "mssql.error_number": present("mssql.error_number", 18456),
                "mssql.error_message_sha256": present(
                    "mssql.error_message_sha256", "a" * 64
                ),
                "mssql.error_phase": present("mssql.error_phase", phase),
                "mssql.error_severity": present("mssql.error_severity", 14),
                "mssql.error_state": present("mssql.error_state", 1),
                "mssql.error_line": present("mssql.error_line", 1),
            }

        auth = observation(
            "mssql",
            fields={
                **errors("auth"),
                "mssql.connection_outcome": present(
                    "mssql.connection_outcome", "auth_failed"
                ),
            },
        )
        self.assertValid(auth)

        lone_protocol_phase = observation(
            "mssql",
            fields={"mssql.error_phase": present("mssql.error_phase", "protocol")},
        )
        self.assertValid(lone_protocol_phase)

        lone_auth_phase = observation(
            "mssql",
            fields={"mssql.error_phase": present("mssql.error_phase", "auth")},
        )
        self.assertInvalid(
            lone_auth_phase,
            "cell is required when a TDS ERROR token is attached",
        )

        lone_statement_phase = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {"mssql.error_phase": present("mssql.error_phase", "statement")},
            ),
        )
        self.assertInvalid(
            lone_statement_phase,
            "cell is required when a TDS ERROR token is attached",
        )

        protocol_error = observation(
            "mssql",
            fields={
                **errors("protocol"),
                "mssql.connection_outcome": present(
                    "mssql.connection_outcome", "error"
                ),
            },
        )
        self.assertValid(protocol_error)

        statement = observation(
            "mssql",
            "db.statement",
            with_index("mssql", "db.statement", errors("statement")),
        )
        self.assertValid(statement)

        resultset = observation(
            "mssql",
            "db.result_set",
            with_index("mssql", "db.result_set", errors("statement")),
        )
        self.assertValid(resultset)

        misplaced = copy.deepcopy(resultset)
        misplaced["fields"].update(errors("auth"))
        misplaced = finalize_observation(misplaced)
        self.assertInvalid(misplaced, "auth-phase TDS error must attach to a session")

        incomplete = copy.deepcopy(auth)
        incomplete["fields"].pop("mssql.error_line")
        incomplete = finalize_observation(incomplete)
        self.assertInvalid(incomplete, "cell is required when a TDS ERROR token is attached")

        ambiguous = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": missing(
                        "mssql.tds_packet_type", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.rpc_proc_name": missing(
                        "mssql.rpc_proc_name", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.rpc_proc_name_sha256": missing(
                        "mssql.rpc_proc_name_sha256", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.sql_template": missing(
                        "mssql.sql_template", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.sql_sha256": missing(
                        "mssql.sql_sha256", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.sql_class": missing(
                        "mssql.sql_class", "R_FIELD_DECODE_UNSUPPORTED"
                    ),
                    "mssql.error_phase": present("mssql.error_phase", "protocol"),
                },
            ),
            visibility="malformed",
        )
        self.assertValid(ambiguous)

        guessed = copy.deepcopy(ambiguous)
        guessed["fields"]["mssql.rpc_proc_name"] = present(
            "mssql.rpc_proc_name", "dbo.sp_x"
        )
        guessed = finalize_observation(guessed)
        self.assertInvalid(guessed, "0x0F-affected SQL/RPC field must fail closed")

        wrong_reason = copy.deepcopy(ambiguous)
        wrong_reason["fields"]["mssql.sql_class"] = missing(
            "mssql.sql_class", "R_OBJECT_TRUNCATED"
        )
        wrong_reason = finalize_observation(wrong_reason)
        self.assertInvalid(
            wrong_reason, "0x0F-affected SQL/RPC field must fail closed"
        )

        reserved = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {"mssql.tds_packet_type": present("mssql.tds_packet_type", "rpc_batch")},
            ),
        )
        self.assertInvalid(reserved, "0x0F is ambiguous")

    def test_protocol_error_response_is_not_a_decode_fault(self) -> None:
        protocol_error = observation(
            "postgresql",
            fields={
                "postgresql.sqlstate": present("postgresql.sqlstate", "08P01"),
                "postgresql.error_message_sha256": present(
                    "postgresql.error_message_sha256", "a" * 64
                ),
                "postgresql.error_phase": present(
                    "postgresql.error_phase", "protocol"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "error"
                ),
            },
        )
        self.assertValid(protocol_error)

        phase_without_fault = observation(
            "postgresql",
            fields={
                "postgresql.error_phase": present(
                    "postgresql.error_phase", "protocol"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "incomplete"
                ),
            },
            visibility="malformed",
        )
        self.assertInvalid(
            phase_without_fault,
            "incomplete requires a fault or protocol decode-failure reason",
        )

        explicit_decode_fault = observation(
            "postgresql",
            fields={
                "postgresql.error_phase": present(
                    "postgresql.error_phase", "protocol"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "incomplete"
                ),
            },
            visibility="malformed",
            record_reasons=["R_FIELD_DECODE_UNSUPPORTED"],
        )
        self.assertValid(explicit_decode_fault)

    def test_normalization_versions_and_recompute(self) -> None:
        digest = hashlib.sha256(b"SELECT ?").hexdigest()
        value = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.sql_template": present(
                        "postgresql.sql_template", "SELECT ?"
                    ),
                    "postgresql.sql_sha256": present(
                        "postgresql.sql_sha256", digest
                    ),
                },
            ),
        )
        self.assertEqual(
            {
                "postgresql.sql_sha256": "sql-template-v1",
                "postgresql.sql_template": "sql-template-v1",
            },
            value["normalization_versions"],
        )
        self.assertValid(value)

        raw_sql = copy.deepcopy(value)
        raw_sql["fields"]["postgresql.sql_template"] = present(
            "postgresql.sql_template", "SELECT 'alice'"
        )
        raw_sql["fields"]["postgresql.sql_sha256"] = present(
            "postgresql.sql_sha256",
            hashlib.sha256(b"SELECT 'alice'").hexdigest(),
        )
        raw_sql = finalize_observation(raw_sql)
        self.assertInvalid(
            raw_sql,
            "must equal the exact sql-template-v1 output",
        )

        tampered = copy.deepcopy(value)
        tampered["normalization_versions"].pop("postgresql.sql_template")
        self.assertInvalid(tampered, "normalization_versions")

        no_version = copy.deepcopy(value)
        no_version["fields"]["postgresql.sql_template"].pop("normalization_version")
        no_version = finalize_observation(no_version)
        self.assertInvalid(no_version, "present normalized fields require")

    def test_multierror_merge_is_per_field_and_ranked(self) -> None:
        names = ("oracle.error_code", "oracle.error_phase", "oracle.error_message_sha256")
        first = {
            "oracle.error_code": present("oracle.error_code", "ORA-00942"),
            "oracle.error_phase": present("oracle.error_phase", "statement"),
            "oracle.error_message_sha256": present(
                "oracle.error_message_sha256", "a" * 64
            ),
        }
        second = copy.deepcopy(first)
        second["oracle.error_code"] = present("oracle.error_code", "ORA-01403")
        merged = merge_multi_error_fields(names, [first, second])
        self.assertEqual("not_observed", merged["oracle.error_code"]["state"])
        self.assertEqual(
            "R_FIELD_DECODE_UNSUPPORTED", merged["oracle.error_code"]["reason_code"]
        )
        self.assertEqual("present", merged["oracle.error_phase"]["state"])
        self.assertEqual("present", merged["oracle.error_message_sha256"]["state"])

        identical = merge_multi_error_fields(names, [first, copy.deepcopy(first)])
        self.assertTrue(all(cell["state"] == "present" for cell in identical.values()))

        incomplete = merge_multi_error_fields(names, [first, {}])
        self.assertTrue(
            all(
                cell["state"] == "not_observed"
                and cell["reason_code"] == "R_FIELD_DECODE_UNSUPPORTED"
                for cell in incomplete.values()
            )
        )

        fault_block = {
            "oracle.error_code": missing(
                "oracle.error_code", "R_OBJECT_TRUNCATED"
            )
        }
        faulted = merge_multi_error_fields(
            ("oracle.error_code",), [first, fault_block]
        )
        self.assertEqual("R_OBJECT_TRUNCATED", faulted["oracle.error_code"]["reason_code"])

    def test_session_binding_and_json_fail_closed(self) -> None:
        value = observation(
            "postgresql",
            fields={
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                )
            },
        )
        self.assertValid(parse_observation(observation_to_json(value)))

        wrong_key = copy.deepcopy(value)
        wrong_key["db_session"]["session_key"] = "dbk1:" + "0" * 64
        self.assertInvalid(wrong_key, "session_key does not match")

        duplicate = observation_to_json(value)[:-1] + ',"protocol":"postgresql"}'
        with self.assertRaises(DBObservationError):
            parse_observation(duplicate)
        with self.assertRaises(DBObservationError):
            parse_observation(b"\xff")

        bad_scalar = observation(
            "postgresql",
            fields={
                "postgresql.database": present(
                    "postgresql.database", "sp_\ud800"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                ),
            },
        )
        self.assertInvalid(bad_scalar, "fields/postgresql.database/value")
        with self.assertRaises(DBObservationError):
            observation_to_json(bad_scalar)

        bad_hash_scalar = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.sql_template": present(
                        "postgresql.sql_template", "SELECT \ud800"
                    ),
                    "postgresql.sql_sha256": present(
                        "postgresql.sql_sha256", "a" * 64
                    ),
                },
            ),
        )
        self.assertInvalid(bad_hash_scalar, "fields/postgresql.sql_template/value")

        tuple_binding = {
            "schema": "xbits.db-session/v1",
            "engine_id": "engine-1",
            "capture_scope_id": "scope-1",
            "analyzer_component": "xbits/db/postgresql",
            "analyzer_version": "test-1",
            "session_start_ts_ns": 100,
            "method": "tuple",
            "zeek_uid": None,
            "fallback": {
                "transport": "tcp",
                "orig_h": "fe80::1%eth0",
                "orig_p": 50000,
                "resp_h": "10.0.0.2",
                "resp_p": 5432,
                "first_packet_ts_ns": 100,
            },
        }
        zone = copy.deepcopy(value)
        zone["db_session"] = tuple_binding
        self.assertInvalid(zone, "valid IP text")

    def test_diagnostics_never_echo_observation_contents(self) -> None:
        sentinel = "SQL-secret-7c2f-user-password-row-error-original"
        value = observation(
            "postgresql",
            fields={
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "invalid-" + sentinel
                ),
                "postgresql.database": present("postgresql.database", sentinel),
                "postgresql.username": present("postgresql.username", sentinel),
                "postgresql.sql_template": present(
                    "postgresql.sql_template", "SELECT '" + sentinel + "'"
                ),
                "postgresql.error_message_sha256": present(
                    "postgresql.error_message_sha256", "a" * 64
                ),
                "unexpected-" + sentinel: {
                    "state": "present",
                    "value": sentinel,
                    "reason_code": None,
                    "witness_type": "wire_field",
                },
            },
            finalize=False,
        )
        issues = validate_observation(value)
        rendered = "\n".join(issues)
        self.assertTrue(issues)
        self.assertNotIn(sentinel, rendered)
        self.assertIn("fields/postgresql.connection_outcome/value", rendered)

        with self.assertRaises(DBObservationError) as serialized:
            observation_to_json(value)
        self.assertNotIn(sentinel, str(serialized.exception))

        with self.assertRaises(DBObservationError) as parsed:
            parse_observation(json.dumps(value, ensure_ascii=False))
        self.assertNotIn(sentinel, str(parsed.exception))

        for payload in (
            '{"' + sentinel + '":1,"' + sentinel + '":2}',
            '{"secret":"' + sentinel + '"',
        ):
            with self.subTest(payload=payload[:40]):
                with self.assertRaises(DBObservationError) as failure:
                    parse_observation(payload)
                self.assertNotIn(sentinel, str(failure.exception))

        with self.assertRaises(ValueError) as merged:
            merge_multi_error_fields((sentinel,), [])
        self.assertNotIn(sentinel, str(merged.exception))

        encrypted_unknown = observation(
            "postgresql",
            fields={
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                ),
                "encrypted-" + sentinel: {
                    "state": "not_observed",
                    "value": None,
                    "reason_code": "R_ENCRYPTED_CONTENT",
                    "witness_type": "wire_field",
                },
            },
            finalize=False,
        )
        encrypted_issues = validate_observation(encrypted_unknown)
        encrypted_rendered = "\n".join(encrypted_issues)
        self.assertIn("fields/<redacted>", encrypted_rendered)
        self.assertIn(
            "R_ENCRYPTED_CONTENT requires established wire encryption evidence",
            encrypted_rendered,
        )
        self.assertNotIn(sentinel, encrypted_rendered)

    def test_malformed_shapes_and_strict_json_never_raise(self) -> None:
        base = observation(
            "postgresql",
            fields={
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                )
            },
        )

        malformed_cases: list[tuple[str, Any]] = [
            ("record_reason_codes", ["R_UNKNOWN"]),
            ("record_reason_codes", [["R_CAPTURE_LOSS"]]),
            ("record_reason_codes", [{}]),
            ("visibility", ["clear"]),
            ("record_kind", ["db.session"]),
        ]
        for key, value in malformed_cases:
            with self.subTest(key=key, value=value):
                candidate = copy.deepcopy(base)
                candidate[key] = value
                issues = validate_observation(candidate)
                self.assertTrue(issues)

        cell_cases: list[tuple[str, Any]] = [
            ("state", ["present"]),
            ("state", {"value": "present"}),
            ("reason_code", ["R_MALFORMED_RECORD"]),
        ]
        for field_name, value in cell_cases:
            with self.subTest(field_name=field_name, value=value):
                candidate = copy.deepcopy(base)
                candidate["fields"]["postgresql.connection_outcome"][field_name] = value
                issues = validate_observation(candidate)
                self.assertTrue(issues)

        mssql = observation(
            "mssql",
            "db.statement",
            with_index(
                "mssql",
                "db.statement",
                {
                    "mssql.tds_packet_type": {
                        **missing(
                            "mssql.tds_packet_type", "R_FIELD_DECODE_UNSUPPORTED"
                        ),
                        "value": ["unhashable"],
                    }
                },
            ),
            finalize=False,
        )
        self.assertTrue(validate_observation(mssql))

        for payload in (
            '{"a":NaN}',
            '{"a":Infinity}',
            '{"a":-Infinity}',
            '{"a":1e400}',
            '{"a":"\\ud800"}',
            "[" * 300 + "]" * 300,
        ):
            with self.subTest(payload=payload[:40]):
                with self.assertRaises(DBObservationError):
                    parse_observation(payload)

        bad_hash = merge_multi_error_fields(
            ("oracle.error_code",),
            [
                {"oracle.error_code": present("oracle.error_code", "ORA-00942")},
                {"oracle.error_code": present("oracle.error_code", object())},
            ],
        )
        self.assertEqual("not_observed", bad_hash["oracle.error_code"]["state"])
        self.assertEqual(
            "R_FIELD_DECODE_UNSUPPORTED",
            bad_hash["oracle.error_code"]["reason_code"],
        )

        bad_finalize = copy.deepcopy(base)
        bad_finalize["fields"][3] = {"state": "not_observed"}
        cleaned = finalize_observation(bad_finalize)
        self.assertEqual(
            {"postgresql.connection_outcome"}, set(cleaned["fields"])
        )

    def test_session_validation_rejects_unhashable_or_nonstring_shapes(self) -> None:
        valid = session("postgresql")
        cases: list[dict[Any, Any]] = []
        nonstring_key = copy.deepcopy(valid)
        nonstring_key[1] = "extra"  # type: ignore[index]
        cases.append(nonstring_key)
        bad_component = copy.deepcopy(valid)
        bad_component["analyzer_component"] = ["xbits/db/postgresql"]
        cases.append(bad_component)
        bad_fallback = copy.deepcopy(valid)
        bad_fallback["method"] = "tuple"
        bad_fallback["zeek_uid"] = None
        bad_fallback["fallback"] = {
            "transport": "tcp",
            "orig_h": "10.0.0.1",
            "orig_p": 50000,
            "resp_h": "10.0.0.2",
            "resp_p": 5432,
            "first_packet_ts_ns": 100,
            1: "extra",
        }
        cases.append(bad_fallback)
        for candidate in cases:
            with self.subTest(candidate=candidate):
                with self.assertRaises(SessionBindingError):
                    validate_session_binding(candidate)

    def test_refused_field_labels_are_utf8_safe(self) -> None:
        _, _, refused, _ = extract_values(
            "postgresql",
            {
                "unknown-\ud800": 1,
                7: 2,
                ("tuple", b"x"): 3,
            },
        )
        self.assertTrue(refused)
        encoded = json.dumps({"refused": refused}, ensure_ascii=False).encode("utf-8")
        self.assertIn(b"unknown-", encoded)
        self.assertIn(b"\\ud800", encoded)


if __name__ == "__main__":
    unittest.main()
