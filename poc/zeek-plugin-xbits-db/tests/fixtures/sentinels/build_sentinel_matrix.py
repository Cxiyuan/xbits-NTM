#!/usr/bin/env python3
"""Generate the xbits-db redaction/sentinel negative-test matrix.

Every sensitive value in this file is an explicit TEST-ONLY sentinel with the
prefix XBITS_TEST_ONLY_SENTINEL_.  This directory is the only allowlisted path
for such sentinels in the secret-scan gate.  No production credential, real
pcap, or real engine output is present.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent.parent))

from lib.normalization import (  # noqa: E402
    R_FIELD_DECODE_UNSUPPORTED,
    R_MALFORMED_RECORD,
    NormalizationError,
    field_json,
    proc_id_unmapped,
    proc_name_from_utf16le,
    proc_name_v1,
    redis_error_message_sha256,
    redis_eval_script_sha256,
    redis_key_v1,
    sha256_bytes,
    sha256_text,
    sql_template_fields,
    sql_template_v1,
)

PREFIX = "XBITS_TEST_ONLY_" + "SENTINEL_"
NOTICE = (
    "TEST-ONLY redaction sentinel matrix. All sensitive values use the "
    "XBITS_TEST_ONLY_SENTINEL_ prefix and exist only for zero-hit negative tests. "
    "This path is narrowly allowlisted by poc/zeek-plugin-xbits-db/tests/tools/secret_scan.py; no real "
    "credential, real pcap, or engine output belongs here."
)
SCHEMA = "xbits.db-redaction-sentinel-matrix/v1"
FIXTURE_DIR = "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/"


def f(state: str, value: Any = None, reason: str | None = None) -> dict[str, Any]:
    if state == "present":
        assert reason is None
    else:
        assert value is None and reason is not None
    return {"state": state, "value": value, "reason_code": reason}


def present(value: Any) -> dict[str, Any]:
    return f("present", value)


def missing(state: str, reason: str) -> dict[str, Any]:
    return f(state, None, reason)


def safe_projection(fields: dict[str, Any]) -> dict[str, Any]:
    """Return only sanitized JSON-safe fields and reject db.encrypted."""

    assert "db.encrypted" not in fields
    return fields


def case(
    case_id: str,
    protocol: str,
    raw_input: dict[str, Any],
    forbidden_tokens: list[str],
    expected_fields: dict[str, Any],
    *,
    witness: list[str],
    expected_logs: list[dict[str, Any]] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    expected_logs = expected_logs or [
        {
            "path": f"xbits_db_{protocol}",
            "record": {
                "protocol": protocol,
                "schema": "xbits.db-observation/v1",
                "fields": expected_fields,
            },
        }
    ]
    return {
        "case_id": case_id,
        "protocol": protocol,
        "sensitivity": "test_only_synthetic_sentinel",
        "raw_input": raw_input,
        "forbidden_sentinel_tokens": forbidden_tokens,
        "safe_witnesses": witness,
        "expected_safe_fields": safe_projection(expected_fields),
        "expected_safe_logs": expected_logs,
        "notes": notes,
    }


def main() -> int:
    cases: list[dict[str, Any]] = []

    # ---------------- PostgreSQL ----------------
    pg_pw = PREFIX + "PG_PASSWORD_4d7a"
    pg_auth = PREFIX + "PG_SCRAM_CLIENT_PROOF_91ce"
    pg_sql_lit = PREFIX + "PG_SQL_LITERAL_77b1"
    pg_row = PREFIX + "PG_RESULT_ROW_VALUE_8a2f"
    pg_err = f"ERROR: relation \"{pg_sql_lit}\" does not exist ({PREFIX}PG_ERROR_TEXT_bb31)"
    pg_sql = f"SELECT id, name FROM users WHERE name = '{pg_sql_lit}' AND token = 4242"
    pg_norm = sql_template_fields(pg_sql)
    cases.append(
        case(
            "pg_clear_sql_redaction",
            "postgresql",
            {
                "password": pg_pw,
                "auth_material": pg_auth,
                "raw_sql": pg_sql,
                "result_row_value": pg_row,
                "raw_error": pg_err,
                "wire_transport": "plaintext_tcp",
            },
            [pg_pw, pg_auth, pg_sql_lit, pg_sql, pg_row, pg_err, PREFIX + "PG_ERROR_TEXT_bb31"],
            {
                "postgresql.sql_template": present(pg_norm["sql_template"].value),
                "postgresql.sql_sha256": present(pg_norm["sql_sha256"].value),
                "postgresql.row_count": present(1),
                "postgresql.error_message_sha256": present(sha256_text(pg_err)),
                "postgresql.connection_outcome": present("ok"),
                "postgresql.raw_sql_ref": missing("not_applicable", "R_FIELD_NOT_APPLICABLE"),
            },
            witness=["plaintext_sql_batch_hash_before_emit"],
        )
    )
    cases.append(
        case(
            "pg_ssl_requested_only_not_encrypted",
            "postgresql",
            {"raw_sql": pg_sql, "wire_transport": "ssl_request_without_server_reply"},
            [pg_sql_lit, pg_sql],
            {
                "postgresql.ssl_requested": present(True),
                "postgresql.ssl_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "postgresql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "postgresql.sql_template": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "postgresql.sql_sha256": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
            },
            witness=["ssl_request_plaintext_only"],
            notes="Request/capability/port alone never establishes encrypted; outcome must not be ok/encrypted.",
        )
    )
    cases.append(
        case(
            "pg_ssl_negotiated_encrypted_witness",
            "postgresql",
            {
                "password": pg_pw,
                "raw_sql": pg_sql,
                "wire_transport": "ssl_request_S_plus_tls_client_hello_server_hello",
                "ciphertext": PREFIX + "PG_TLS_CIPHERTEXT_0f0f",
            },
            [pg_pw, pg_sql_lit, pg_sql, PREFIX + "PG_TLS_CIPHERTEXT_0f0f"],
            {
                "postgresql.ssl_requested": present(True),
                "postgresql.ssl_negotiated": present(True),
                "postgresql.connection_outcome": present("encrypted"),
                "postgresql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "postgresql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "postgresql.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "postgresql.error_message_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["ssl_reply_S", "tls_server_hello"],
            notes="Pre-encryption whitelist retains only ssl_requested/ssl_negotiated/outcome=encrypted.",
        )
    )

    # ---------------- MySQL ----------------
    my_pw = PREFIX + "MYSQL_PASSWORD_2c9e"
    my_auth = PREFIX + "MYSQL_AUTH_RESPONSE_6b70"
    my_sql_lit = PREFIX + "MYSQL_SQL_LITERAL_3ad8"
    my_row = PREFIX + "MYSQL_RESULT_ROW_VALUE_c114"
    my_err = f"Access denied for user alice ({PREFIX}MYSQL_ERROR_TEXT_50aa)"
    my_sql = f"SELECT id FROM accounts WHERE email = '{my_sql_lit}' AND id = 9"
    my_norm = sql_template_fields(my_sql)
    cases.append(
        case(
            "mysql_clear_sql_auth_redaction",
            "mysql",
            {
                "password": my_pw,
                "auth_material": my_auth,
                "raw_sql": my_sql,
                "result_row_value": my_row,
                "raw_error": my_err,
                "wire_transport": "plaintext_tcp",
            },
            [my_pw, my_auth, my_sql_lit, my_sql, my_row, my_err, PREFIX + "MYSQL_ERROR_TEXT_50aa"],
            {
                "mysql.sql_template": present(my_norm["sql_template"].value),
                "mysql.sql_sha256": present(my_norm["sql_sha256"].value),
                "mysql.returned_rows": present(1),
                "mysql.errno": present(1045),
                "mysql.sqlstate": present("28000"),
                "mysql.auth_success": present(False),
                "mysql.connection_outcome": present("auth_failed"),
            },
            witness=["com_query_literal_parameterized_before_emit"],
        )
    )
    cases.append(
        case(
            "mysql_ssl_requested_only_not_encrypted",
            "mysql",
            {
                "auth_material": my_auth,
                "raw_sql": my_sql,
                "wire_transport": "server_greeting_plus_client_ssl_request_no_tls_handshake",
            },
            [my_auth, my_sql_lit, my_sql],
            {
                "mysql.server_version": present("8.4.0"),
                "mysql.capability_flags": present("0x800000"),
                "mysql.ssl_requested": present(True),
                "mysql.ssl_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "mysql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "mysql.username": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
            },
            witness=["mysql_handshake_plaintext", "mysql_ssl_request"],
            notes="CLIENT_SSL/capability alone is not proof of negotiated TLS.",
        )
    )
    cases.append(
        case(
            "mysql_ssl_negotiated_encrypted_witness",
            "mysql",
            {
                "password": my_pw,
                "auth_material": my_auth,
                "raw_sql": my_sql,
                "wire_transport": "handshake_plus_ssl_request_plus_tls_hello",
                "ciphertext": PREFIX + "MYSQL_TLS_CIPHERTEXT_4e1a",
            },
            [my_pw, my_auth, my_sql_lit, my_sql, PREFIX + "MYSQL_TLS_CIPHERTEXT_4e1a"],
            {
                "mysql.server_version": present("8.4.0"),
                "mysql.capability_flags": present("0x800000"),
                "mysql.ssl_requested": present(True),
                "mysql.ssl_negotiated": present(True),
                "mysql.connection_outcome": present("encrypted"),
                "mysql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "mysql.auth_plugin": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "mysql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "mysql.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["mysql_handshake_plaintext", "mysql_ssl_request", "tls_server_hello"],
        )
    )

    # ---------------- Redis ----------------
    rd_pw = PREFIX + "REDIS_PASSWORD_9c21"
    rd_user = PREFIX + "REDIS_ACL_USERNAME_7a15"
    rd_key = (PREFIX + "REDIS_KEY_\xff\x00").encode("latin1")
    rd_key_token = PREFIX + "REDIS_KEY_"
    rd_val = PREFIX + "REDIS_VALUE_f01d"
    rd_script = f"return redis.call('SET', KEYS[1], '{PREFIX}REDIS_SCRIPT_LITERAL_33dd')"
    rd_script_lit = PREFIX + "REDIS_SCRIPT_LITERAL_33dd"
    rd_err_payload = f"WRONGPASS invalid password {rd_pw} {PREFIX}REDIS_ERROR_TEXT_fe42".encode()
    rd_err_token = PREFIX + "REDIS_ERROR_TEXT_fe42"
    rd_key_state = redis_key_v1(rd_key)
    cases.append(
        case(
            "redis_resp2_clear_key_value_script_drop",
            "redis",
            {
                "password": rd_pw,
                "auth_material": rd_pw,
                "raw_key_bytes_hex": rd_key.hex(),
                "raw_value": rd_val,
                "eval_script": rd_script,
                "raw_error": rd_err_payload.decode(),
                "wire_transport": "plaintext_tcp",
            },
            [rd_pw, rd_key.decode("latin1"), rd_key_token, rd_val, rd_script, rd_script_lit, rd_err_payload.decode(), rd_err_token],
            {
                "redis.key_bytes": present(rd_key_state["key_bytes"].value),
                "redis.key_sha256": present(rd_key_state["key_sha256"].value),
                "redis.key_redacted": present("XBITS***"),
                "redis.payload_bytes": present(len(rd_key) + len(rd_val.encode())),
                "redis.reply_payload_bytes": present(len(rd_val.encode())),
                "redis.eval_script_sha256": present(redis_eval_script_sha256(rd_script.encode()).value),
                "redis.error_code": present("WRONGPASS"),
                "redis.error_message_sha256": present(redis_error_message_sha256(rd_err_payload).value),
                "redis.connection_outcome": present("auth_failed"),
            },
            witness=["resp_raw_key_bytes_hash_before_emit", "resp_error_raw_bytes_hash"],
            notes="key_sha256 is SHA-256 of exact raw RESP bulk bytes (binary-safe, includes 0xff/0x00).",
        )
    )
    cases.append(
        case(
            "redis_tls_detected_encrypted_witness",
            "redis",
            {
                "password": rd_pw,
                "raw_key_bytes_hex": rd_key.hex(),
                "raw_value": rd_val,
                "wire_transport": "tls_client_hello_server_hello",
                "ciphertext": PREFIX + "REDIS_TLS_CIPHERTEXT_1b6b",
            },
            [rd_pw, rd_key.decode("latin1"), rd_key_token, rd_val, PREFIX + "REDIS_TLS_CIPHERTEXT_1b6b"],
            {
                "redis.tls_detected": present(True),
                "redis.connection_outcome": present("encrypted"),
                "redis.command": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "redis.key_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "redis.reply_type": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "redis.resp_version": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["tls_server_hello"],
        )
    )
    cases.append(
        case(
            "redis_evalsha_without_script_absent",
            "redis",
            {
                "command": "EVALSHA",
                "sha1": "0" * 40,
                "wire_transport": "resp_array_evalsha_no_script_body",
            },
            [],
            {
                "redis.command": present("EVALSHA"),
                "redis.eval_script_sha256": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                "redis.reply_type": present("integer"),
                "redis.connection_outcome": present("ok"),
            },
            witness=["resp_evalsha_has_no_script_payload"],
            notes="EVALSHA/EVALSHA_RO without script body is absent + R_FIELD_STRUCTURALLY_ABSENT; do not rehash SHA1 or guess script.",
        )
    )
    cases.append(
        case(
            "redis_port_only_not_evidence",
            "redis",
            {"wire_transport": "no_packets_captured", "transport_port": 6379},
            [],
            {
                "redis.tls_detected": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
                "redis.connection_outcome": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
                "redis.command": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
            },
            witness=[],
            notes="Port 6379 alone must not create present encrypted/tls_detected/ok fields.",
        )
    )

    # ---------------- MSSQL ----------------
    ms_pw = PREFIX + "MSSQL_PASSWORD_7f2e"
    ms_sql_lit = PREFIX + "MSSQL_SQL_LITERAL_e5a1"
    ms_row = PREFIX + "MSSQL_RESULT_ROW_VALUE_ab39"
    ms_err = f"Invalid object name '{PREFIX}MSSQL_ERROR_TEXT_d04c'"
    ms_sql = f"SELECT id FROM dbo.accounts WHERE name = N'{ms_sql_lit}' AND id = 77"
    ms_norm = sql_template_fields(ms_sql)
    ms_ntlm_token = PREFIX + "MSSQL_NTLM_TOKEN_a1b2"
    ms_krb_token = PREFIX + "MSSQL_KERBEROS_TOKEN_c3d4"
    cases.append(
        case(
            "mssql_sql_utf16le_template_redaction",
            "mssql",
            {
                "password": ms_pw,
                "raw_sql_utf16le_hex": ms_sql.encode("utf-16-le").hex(),
                "raw_sql_text": ms_sql,
                "result_row_value": ms_row,
                "raw_error": ms_err,
                "wire_transport": "tds7.4_plaintext_prelogin_login7_sqlbatch",
            },
            [ms_pw, ms_sql_lit, ms_sql, ms_row, ms_err, PREFIX + "MSSQL_ERROR_TEXT_d04c"],
            {
                "mssql.sql_template": present(ms_norm["sql_template"].value),
                "mssql.sql_sha256": present(ms_norm["sql_sha256"].value),
                "mssql.error_message_sha256": present(sha256_bytes(ms_err.encode("utf-16-le"))),
                "mssql.done_rowcount": present(1),
                "mssql.connection_outcome": present("ok"),
                "mssql.session_encryption": present("none"),
            },
            witness=["tds_sqlbatch_utf16le_decoded_then_parameterized", "tds_error_message_hashed"],
            notes="TDS Unicode SQL is decoded from UTF-16LE before sql-template-v1 and UTF-8 SHA-256; MSSQL error_message_sha256 hashes raw UTF-16LE ERROR message payload bytes per error-message-v1.",
        )
    )
    cases.append(
        case(
            "mssql_error_token_severity_state_line_redaction",
            "mssql",
            {
                "raw_error_utf16le_hex": ms_err.encode("utf-16-le").hex(),
                "raw_error": ms_err,
                "error_number": 208,
                "error_severity": 16,
                "error_state": 1,
                "error_line": 7,
                "wire_transport": "tds74_plaintext_sqlbatch_error_token_0xaa",
            },
            [ms_err, PREFIX + "MSSQL_ERROR_TEXT_d04c"],
            {
                "mssql.error_number": present(208),
                "mssql.error_severity": present(16),
                "mssql.error_state": present(1),
                "mssql.error_line": present(7),
                "mssql.error_phase": present("statement"),
                "mssql.error_message_sha256": present(
                    sha256_bytes(ms_err.encode("utf-16-le"))
                ),
                "mssql.connection_outcome": present("error"),
            },
            witness=["tds_error_token_0xAA", "error_message_hash_utf16le_only"],
            notes="error_severity/error_state/error_line are independent P1 overlay fields; raw ERROR MsgText UTF-16LE bytes are only hashed for error_message_sha256 and never emitted.",
        )
    )
    cases.append(
        case(
            "mssql_ntlm_kerberos_username_decode_unsupported",
            "mssql",
            {
                "auth_material_ntlm": ms_ntlm_token,
                "auth_material_kerberos": ms_krb_token,
                "wire_transport": "tds7.4_login7_integrated_security",
            },
            [ms_ntlm_token, ms_krb_token],
            {
                "mssql.auth_mechanism": present("ntlm"),
                "mssql.auth_success": present(True),
                "mssql.username": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                "mssql.connection_outcome": present("ok"),
            },
            witness=["login7_sspi_ntlm_token"],
            notes="Healthy parser with opaque NTLM/Kerberos token uses field-level R_FIELD_DECODE_UNSUPPORTED, never R_ANALYZER_UNAVAILABLE.",
        )
    )
    cases.append(
        case(
            "mssql_kerberos_username_decode_unsupported",
            "mssql",
            {"auth_material_kerberos": ms_krb_token, "wire_transport": "tds7.4_login7_integrated_security"},
            [ms_krb_token],
            {
                "mssql.auth_mechanism": present("kerberos"),
                "mssql.auth_success": present(True),
                "mssql.username": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                "mssql.connection_outcome": present("ok"),
            },
            witness=["login7_sspi_kerberos_token"],
        )
    )
    cases.append(
        case(
            "mssql_prelogin_encrypt_req_only_not_encrypted",
            "mssql",
            {
                "raw_sql": ms_sql,
                "wire_transport": "prelogin_encryption_req_only_no_tls_handshake",
            },
            [ms_sql_lit, ms_sql],
            {
                "mssql.prelogin_encryption": present("ENCRYPT_REQ"),
                "mssql.tls_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "mssql.session_encryption": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "mssql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
            },
            witness=["prelogin_plaintext_encryption_option"],
            notes="PRELOGIN option alone cannot prove TLS, login_only/full, or ok.",
        )
    )
    cases.append(
        case(
            "mssql_tds74_login_only_tls_witness",
            "mssql",
            {
                "password": ms_pw,
                "raw_sql": ms_sql,
                "wire_transport": "prelogin_plaintext_plus_tls_handshake_login_packet_encrypted",
                "ciphertext": PREFIX + "MSSQL_TLS_CIPHERTEXT_90cd",
            },
            [ms_pw, ms_sql_lit, ms_sql, PREFIX + "MSSQL_TLS_CIPHERTEXT_90cd"],
            {
                "mssql.tds_version": present("7.4"),
                "mssql.prelogin_encryption": present("ENCRYPT_ON"),
                "mssql.tls_negotiated": present(True),
                "mssql.session_encryption": present("login_only"),
                "mssql.connection_outcome": present("encrypted"),
                "mssql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "mssql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "mssql.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["prelogin_plaintext", "tls_server_hello", "login_only_encrypted_login7"],
        )
    )
    cases.append(
        case(
            "mssql_analyzer_unavailable_only_when_not_deployed",
            "mssql",
            {"analyzer_component": "xbits/db/mssql", "analyzer_state": "not_deployed_or_crashed"},
            [],
            {
                "mssql.username": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                "mssql.connection_outcome": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                "mssql.auth_mechanism": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
            },
            witness=["analyzer_component_unavailable"],
            notes="R_ANALYZER_UNAVAILABLE is only for not deployed/disabled/crashed component, not NTLM decode gaps.",
        )
    )

    # ---------------- Oracle ----------------
    or_pw = PREFIX + "ORACLE_PASSWORD_5b6c"
    or_sql_lit = PREFIX + "ORACLE_SQL_LITERAL_8d7e"
    or_row = PREFIX + "ORACLE_RESULT_ROW_VALUE_2f91"
    or_err = f"ORA-00942: table or view does not exist {PREFIX}ORACLE_ERROR_TEXT_6a30"
    or_sql = f"SELECT id FROM hr.employees WHERE name = '{or_sql_lit}' AND id = 21"
    or_norm = sql_template_fields(or_sql)
    or_auth_err = f"ORA-01017: invalid credential {or_pw}"
    cases.append(
        case(
            "oracle_ttc_sql_error_redaction",
            "oracle",
            {
                "password": or_pw,
                "raw_sql": or_sql,
                "result_row_value": or_row,
                "raw_error": or_err,
                "wire_transport": "tns_connect_data_ttc_plaintext",
            },
            [or_pw, or_sql_lit, or_sql, or_row, or_err, PREFIX + "ORACLE_ERROR_TEXT_6a30"],
            {
                "oracle.sql_template": present(or_norm["sql_template"].value),
                "oracle.sql_sha256": present(or_norm["sql_sha256"].value),
                "oracle.error_code": present("ORA-00942"),
                "oracle.error_phase": present("statement"),
                "oracle.error_message_sha256": present(sha256_text(or_err)),
                "oracle.row_count": present(2),
                "oracle.connection_outcome": present("error"),
                "oracle.raw_sql_ref": missing("not_applicable", "R_FIELD_NOT_APPLICABLE"),
            },
            witness=["tns_plaintext_ttc_sql_hash_before_emit"],
        )
    )
    cases.append(
        case(
            "oracle_native_encryption_witness",
            "oracle",
            {
                "password": or_pw,
                "raw_sql": or_sql,
                "wire_transport": "tns_connect_plaintext_native_encryption_accepted_ciphertext",
                "connect_descriptor": (
                    "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=1521))"
                    "(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(SID=ORCL)(USER=SCOTT)"
                    "(PROGRAM=sqlplus)(TERMINAL=xterm)(MACHINE=clienthost)))"
                ),
                "ciphertext": PREFIX + "ORACLE_NATIVE_CIPHERTEXT_12ab",
            },
            [or_pw, or_sql_lit, or_sql, PREFIX + "ORACLE_NATIVE_CIPHERTEXT_12ab"],
            {
                "oracle.command_code": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.service_name": present("ORCLPDB1"),
                "oracle.sid": present("ORCL"),
                "oracle.username": present("SCOTT"),
                "oracle.client_program": present("sqlplus"),
                "oracle.client_machine": present("clienthost"),
                "oracle.terminal": present("xterm"),
                "oracle.native_encryption": present(True),
                "oracle.tls_negotiated": present(False),
                "oracle.connection_outcome": present("encrypted"),
                "oracle.auth_mechanism": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.auth_success": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["tns_connect_plaintext", "ttc_native_encryption_accepted"],
        )
    )
    cases.append(
        case(
            "oracle_tcps_tls_witness",
            "oracle",
            {
                "password": or_pw,
                "raw_sql": or_sql,
                "wire_transport": "tls_client_hello_server_hello_tcps",
                "ciphertext": PREFIX + "ORACLE_TCPS_CIPHERTEXT_44aa",
            },
            [or_pw, or_sql_lit, or_sql, PREFIX + "ORACLE_TCPS_CIPHERTEXT_44aa"],
            {
                "oracle.tls_negotiated": present(True),
                "oracle.connection_outcome": present("encrypted"),
                "oracle.native_encryption": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.command_code": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.service_name": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.sid": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.client_program": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.client_machine": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.terminal": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                "oracle.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
            },
            witness=["tls_server_hello_tcps"],
        )
    )
    cases.append(
        case(
            "oracle_analyzer_unavailable_pre_delivery",
            "oracle",
            {
                "password": or_pw,
                "raw_sql": or_sql,
                "analyzer_state": "not_delivered_or_disabled_or_crashed",
            },
            [or_pw, or_sql_lit, or_sql],
            {
                "oracle.command_code": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                "oracle.username": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                "oracle.sql_template": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                "oracle.connection_outcome": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
            },
            witness=["analyzer_component_not_delivered"],
        )
    )
    cases.append(
        case(
            "oracle_auth_failure_error_redaction",
            "oracle",
            {"password": or_pw, "raw_error": or_auth_err, "wire_transport": "tns_ttc_auth_error"},
            [or_pw, or_auth_err, PREFIX + "ORACLE_PASSWORD_5b6c"],
            {
                "oracle.error_code": present("ORA-01017"),
                "oracle.error_phase": present("auth"),
                "oracle.error_message_sha256": present(sha256_text(or_auth_err)),
                "oracle.auth_success": present(False),
                "oracle.connection_outcome": present("auth_failed"),
            },
            witness=["ttc_auth_error_0x07"],
        )
    )

    # ---------------- Normalization edge cases shared by protocols ----------------
    overlong_sql = "SELECT " + ("a" * 4100)
    try:
        sql_template_v1(overlong_sql)
        raise AssertionError("overlong SQL must fail closed")
    except NormalizationError as exc:
        assert exc.reason_code == R_FIELD_DECODE_UNSUPPORTED
    cases.append(
        case(
            "sql_template_overlong_4096_fail_closed",
            "postgresql",
            {"raw_sql": overlong_sql, "limit_unicode_scalars": 4096},
            ["a" * 100],
            {
                "postgresql.sql_template": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                "postgresql.sql_sha256": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
            },
            witness=["normalized_length_exceeds_4096"],
            notes="Overlong template and hash are both not_observed + R_FIELD_DECODE_UNSUPPORTED; no partial hash.",
        )
    )
    for bad_sql, label in (
        ("SELECT 'unterminated", "unterminated_quote"),
        ("SELECT 1 # hidden", "hash_comment"),
        ("SELECT /* nested /* comment */ 1", "nested_block_comment"),
    ):
        norm = sql_template_fields(bad_sql)
        assert norm["sql_template"].reason_code == R_MALFORMED_RECORD
        cases.append(
            case(
                f"sql_template_malformed_{label}",
                "postgresql",
                {"raw_sql": bad_sql},
                [bad_sql]
                + (["unterminated"] if "unterminated" in bad_sql else [])
                + (["# hidden"] if "# hidden" in bad_sql else [])
                + (["/*"] if "/*" in bad_sql else []),
                {
                    "postgresql.sql_template": missing("not_observed", R_MALFORMED_RECORD),
                    "postgresql.sql_sha256": missing("not_observed", R_MALFORMED_RECORD),
                },
                witness=["sql_template_fail_closed"],
                notes="Malformed SQL yields no template/hash fragment.",
            )
        )

    # proc-name-v1: 300 code points truncated to 256; SHA over emitted value
    long_proc = "P_" + ("x" * 299)
    long_proc_norm = proc_name_v1(long_proc)
    assert len(long_proc_norm.value) == 256
    cases.append(
        case(
            "proc_name_v1_truncate_256_sha",
            "mssql",
            {
                "raw_proc_name": long_proc,
                "rpc_proc_name": long_proc,
                "raw_proc_name_utf16le_hex": long_proc.encode("utf-16-le").hex(),
                "encoding": "utf-16-le",
            },
            [long_proc],
            {
                "mssql.rpc_proc_name": present(long_proc_norm.value),
                "mssql.rpc_proc_name_sha256": present(sha256_text(long_proc_norm.value)),
            },
            witness=["proc_name_v1_truncate_256"],
            notes="SHA-256 is over UTF-8 bytes of the truncated emitted proc name, not the original full input.",
        )
    )
    odd = proc_name_from_utf16le(b"s\x00p\x00\x00")
    assert odd["proc_name"].reason_code == R_MALFORMED_RECORD
    unpaired = proc_name_from_utf16le(b"\x00\xd8A\x00")
    assert unpaired["proc_name"].reason_code == R_MALFORMED_RECORD
    cases.append(
        case(
            "proc_name_v1_odd_utf16le_and_surrogate_malformed",
            "mssql",
            {"raw_proc_name_utf16le_hex": "7300700000", "surrogate_hex": "00d84100"},
            [],
            {
                "mssql.rpc_proc_name": missing("not_observed", R_MALFORMED_RECORD),
                "mssql.rpc_proc_name_sha256": missing("not_observed", R_MALFORMED_RECORD),
            },
            witness=["odd_utf16le_length", "unpaired_surrogate"],
        )
    )
    unmapped = proc_id_unmapped()
    cases.append(
        case(
            "proc_id_unmapped_decode_unsupported",
            "mssql",
            {"proc_id": 999, "proc_name": ""},
            [],
            {
                "mssql.rpc_proc_name": missing("not_observed", R_FIELD_DECODE_UNSUPPORTED),
                "mssql.rpc_proc_name_sha256": missing("not_observed", R_FIELD_DECODE_UNSUPPORTED),
            },
            witness=["tds_rpc_procid_without_frozen_name"],
        )
    )

    # Unknown enum must not be present as "unknown"; sqlstate is a 5-char
    # string (not enum), so test its valid/invalid catalog states separately.
    cases.append(
        case(
            "error_phase_unknown_enum_not_present",
            "postgresql",
            {"raw_error_phase": "unknown", "unknown_enum_wire_value": "X"},
            ["unknown_enum_wire_value"],
            {
                "postgresql.error_phase": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
            },
            witness=["unknown_error_phase_wire_enum"],
            notes="postgresql.error_phase is enum(auth|statement|protocol); unknown wire enum -> not_observed + R_FIELD_ENUM_UNKNOWN + null, never present 'unknown'.",
        )
    )
    cases.append(
        case(
            "sqlstate_invalid_string_malformed",
            "postgresql",
            {"raw_sqlstate": "INVALID", "raw_error": "bad sqlstate"},
            ["INVALID"],
            {
                "postgresql.sqlstate": missing("not_observed", "R_MALFORMED_RECORD"),
            },
            witness=["sqlstate_non_5char_string"],
            notes="postgresql.sqlstate is a 5-char SQLSTATE string (non-enum); invalid shape uses catalog-allowed not_observed + R_MALFORMED_RECORD.",
        )
    )
    cases.append(
        case(
            "sqlstate_valid_string_present",
            "postgresql",
            {"raw_sqlstate": "42P01"},
            [],
            {
                "postgresql.sqlstate": present("42P01"),
            },
            witness=["sqlstate_5char_wire_value"],
            notes="Valid 5-char SQLSTATE stays present as a normal non-enum string field.",
        )
    )

    # No encrypted outcome without real handshake witness
    cases.append(
        case(
            "connection_outcome_encrypted_requires_witness",
            "postgresql",
            {"raw_sql": pg_sql, "wire_transport": "request_or_port_only", "port": 5432},
            [pg_sql_lit, pg_sql],
            {
                "postgresql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                "postgresql.ssl_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
            },
            witness=["request_only_no_tls_server_hello"],
            notes="Encrypted outcome requires real handshake/frame evidence; port/SSLRequest/capability alone insufficient.",
        )
    )

    payload = {
        "schema": SCHEMA,
        "notice": NOTICE,
        "source_kind": "test_only_synthetic_sentinels",
        "allowlist": {
            "path_prefix": FIXTURE_DIR,
            "sentinel_token_prefix": PREFIX,
            "rules": [
                "only files under the exact fixture path may contain test-only sentinel tokens",
                "real credentials/keys/pcaps are forbidden even in this path",
                "safe outputs/logs/events must contain zero sentinel hits",
            ],
        },
        "forbidden_field_names": ["db.encrypted"],
        "cases": cases,
    }
    out = ROOT / "redaction_sentinels.json"
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out.relative_to(ROOT.parents[3])} ({out.stat().st_size} bytes, {len(cases)} cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
