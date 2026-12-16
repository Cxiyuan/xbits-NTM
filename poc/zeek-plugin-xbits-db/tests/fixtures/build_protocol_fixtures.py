#!/usr/bin/env python3
"""Generate deterministic synthetic protocol-frame fixtures for xbits-db.

All frames in the generated JSON files are parser unit-test fixtures built from
public protocol formats.  They are NOT real engine acceptance evidence and must
not be described as real captures.  Real pcaps are collected by the probe under
/root/xbits-db-real-corpus/restricted/ and never enter the repository or CI.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from lib.normalization import (  # noqa: E402
    R_FIELD_DECODE_UNSUPPORTED,
    R_MALFORMED_RECORD,
    NormalizationError,
    field_json,
    proc_name_from_utf16le,
    proc_name_v1,
    proc_id_unmapped,
    redis_error_message_sha256,
    redis_eval_script_sha256,
    redis_key_v1,
    sha256_bytes,
    sha256_text,
    sql_template_fields,
)

NOTICE = (
    "PARSER UNIT-TEST FIXTURES ONLY: synthetic protocol frames derived from "
    "public wire formats; not real engine acceptance captures. Real pcaps live "
    "only under /root/xbits-db-real-corpus/restricted/ and never enter the repo or CI."
)
SCHEMA = "xbits.db-protocol-frame-fixtures/v1"
TS0 = 1_770_000_000_000_000_000
SPFX = "FIXTURE_PLACEHOLDER_"


def sha256_utf16le(text: str) -> str:
    return sha256_bytes(text.encode("utf-16-le"))


def field(state: str, value: Any = None, reason: str | None = None) -> dict[str, Any]:
    if state == "present":
        assert reason is None
    else:
        assert value is None and reason is not None
    return {"state": state, "value": value, "reason_code": reason}


def present(value: Any) -> dict[str, Any]:
    return field("present", value)


def missing(state: str, reason: str) -> dict[str, Any]:
    return field(state, None, reason)


def wire(direction: str, data: bytes, ts: int, *, fragments: list[bytes] | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "direction": direction,
        "capture_ts_ns": ts,
        "bytes_hex": data.hex(),
    }
    if fragments is not None:
        assert b"".join(fragments) == data
        item["fragment_hex"] = [part.hex() for part in fragments]
    return item


def split_fragments(data: bytes, sizes: list[int]) -> list[bytes]:
    parts: list[bytes] = []
    pos = 0
    idx = 0
    while pos < len(data):
        size = sizes[idx % len(sizes)] if sizes else len(data)
        end = min(pos + size, len(data))
        if end == pos:
            break
        parts.append(data[pos:end])
        pos = end
        idx += 1
    return parts


def scenario(
    case_id: str,
    title: str,
    tags: list[str],
    frames: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    *,
    notes: str = "",
    reason_codes: list[str] | None = None,
    additive_fields_pending_pr1: list[str] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "case_id": case_id,
        "title": title,
        "coverage_tags": tags,
        "capture_evidence": "synthetic_protocol_frames_unit_test_only",
        "frames": frames,
        "expected_observations": observations,
        "expected_reason_codes": sorted(
            reason_codes
            if reason_codes is not None
            else {
                f["reason_code"]
                for obs in observations
                for f in obs.get("fields", {}).values()
                if f.get("reason_code")
            }
        ),
    }
    if notes:
        result["notes"] = notes
    if additive_fields_pending_pr1:
        result["additive_fields_pending_pr1"] = additive_fields_pending_pr1
    return result


def obs(
    record_kind: str,
    fields: dict[str, dict[str, Any]],
    *,
    statement_index: int | None = None,
    resultset_index: int | None = None,
    pipeline_index: int | None = None,
    witness: list[str] | None = None,
    forbidden_tokens: list[str] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "record_kind": record_kind,
        "fields": fields,
        "present_witnesses": witness or [],
    }
    if statement_index is not None:
        item["statement_index"] = statement_index
    if resultset_index is not None:
        item["resultset_index"] = resultset_index
    if pipeline_index is not None:
        item["pipeline_index"] = pipeline_index
    if forbidden_tokens:
        item["forbidden_tokens"] = forbidden_tokens
    return item


def tls_records() -> tuple[bytes, bytes]:
    """Return synthetic TLS record bytes (ClientHello, ServerHello)."""
    client_random = bytes(range(32))
    client_body = (
        b"\x03\x03"
        + client_random
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + b"\x00\x00"
    )
    client_hs = b"\x01" + struct.pack("!I", len(client_body))[1:] + client_body
    client = b"\x16\x03\x01" + struct.pack("!H", len(client_hs)) + client_hs

    server_random = bytes(range(32, 64))
    server_body = (
        b"\x03\x03"
        + server_random
        + b"\x00"
        + b"\x13\x01"
        + b"\x00"
        + b"\x00\x00"
    )
    server_hs = b"\x02" + struct.pack("!I", len(server_body))[1:] + server_body
    server = b"\x16\x03\x03" + struct.pack("!H", len(server_hs)) + server_hs
    return client, server


TLS_CLIENT, TLS_SERVER = tls_records()
TLS_APP_CIPHERTEXT = b"\x17\x03\x03\x00\x08" + b"ENCBLIND" + b"\x00\x01"


# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------

def pg_msg(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack("!I", len(body) + 4) + body


def pg_ssl_request() -> bytes:
    return struct.pack("!II", 8, 80877103)


def pg_startup(params: dict[str, str]) -> bytes:
    body = b"".join(
        key.encode() + b"\x00" + value.encode() + b"\x00" for key, value in params.items()
    ) + b"\x00"
    return struct.pack("!II", len(body) + 8, 196608) + body


def pg_error_fields(code: str, message: str, severity: str = "ERROR") -> bytes:
    return (
        b"S" + severity.encode() + b"\x00"
        + b"V" + severity.encode() + b"\x00"
        + b"C" + code.encode() + b"\x00"
        + b"M" + message.encode("utf-8") + b"\x00"
        + b"\x00"
    )


def pg_copy_in_response() -> bytes:
    return pg_msg(b"G", b"\x00" + struct.pack("!H", 1) + struct.pack("!H", 0))


def build_postgresql() -> dict[str, Any]:
    t = TS0
    cases: list[dict[str, Any]] = []
    sentinel_pw = SPFX + "PG_PASSWORD"
    sentinel_sql_lit = SPFX + "PG_SQL_LITERAL"
    sentinel_table = SPFX + "PG_TABLE"
    sentinel_copy = SPFX + "PG_COPY_ROW"
    sentinel_err = f'relation "{sentinel_table}" does not exist {sentinel_sql_lit}'

    # 1. Clear startup + password auth + simple query
    sql_simple = f"SELECT * FROM users WHERE name = '{sentinel_sql_lit}' AND id = 42"
    sql_simple_norm = sql_template_fields(sql_simple)
    frames = [
        wire("c2s", pg_startup({"user": "alice", "database": "appdb", "application_name": "psql", "client_encoding": "UTF8"}), t),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 3)), t + 1_000_000),  # cleartext password requested
        wire("c2s", pg_msg(b"p", sentinel_pw.encode() + b"\x00"), t + 2_000_000),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 3_000_000),  # AuthenticationOk
        wire("s2c", pg_msg(b"S", b"server_version\x0016.4\x00"), t + 4_000_000),
        wire("s2c", pg_msg(b"S", b"client_encoding\x00UTF8\x00"), t + 4_100_000),
        wire("s2c", pg_msg(b"K", struct.pack("!II", 1234, 5678)), t + 5_000_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 6_000_000),
        wire("c2s", pg_msg(b"Q", sql_simple.encode() + b"\x00"), t + 7_000_000),
        wire("s2c", pg_msg(b"T", struct.pack("!H", 1) + b"name\x00" + struct.pack("!I", 0) + struct.pack("!HIhIH", 0, 0, 25, 25, 0)), t + 8_000_000),
        wire("s2c", pg_msg(b"D", struct.pack("!H", 1) + struct.pack("!I", 7) + b"bobrow1"), t + 8_100_000),
        wire("s2c", pg_msg(b"C", b"SELECT 1\x00"), t + 9_000_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 10_000_000),
    ]
    cases.append(
        scenario(
            "pg_clear_startup_password_auth_simple_query",
            "StartupMessage + cleartext password auth (sentinel dropped) + Simple Query + DataRow/CommandComplete",
            ["simple_query", "auth_password", "present", "absent", "statement_index", "row_count"],
            frames,
            [
                obs(
                    "session",
                    {
                        "postgresql.protocol_version": present("3.0"),
                        "postgresql.ssl_requested": present(False),
                        "postgresql.ssl_negotiated": present(False),
                        "postgresql.database": present("appdb"),
                        "postgresql.username": present("alice"),
                        "postgresql.application_name": present("psql"),
                        "postgresql.client_encoding": present("UTF8"),
                        "postgresql.auth_mechanism": present("password"),
                        "postgresql.auth_success": present(True),
                        "postgresql.server_version": present("16.4"),
                        "postgresql.connection_outcome": present("ok"),
                    },
                    witness=["startup_message_plaintext", "authentication_ok", "ready_for_query"],
                    forbidden_tokens=[sentinel_pw],
                ),
                obs(
                    "statement",
                    {
                        "postgresql.query_kind": present("simple"),
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": present(sql_simple_norm["sql_template"].value),
                        "postgresql.sql_sha256": present(sql_simple_norm["sql_sha256"].value),
                        "postgresql.command_tag": present("SELECT"),
                        "postgresql.row_count": present(1),
                        "postgresql.transaction_status": present("idle"),
                        "postgresql.raw_sql_ref": missing("not_applicable", "R_FIELD_NOT_APPLICABLE"),
                    },
                    statement_index=1,
                    witness=["simple_query_Q", "command_complete"],
                    forbidden_tokens=[sentinel_sql_lit, sql_simple],
                ),
            ],
        )
    )

    # 2. Extended query: Parse/Bind/Describe/Execute/Sync; only Execute increments statement_index
    sql_ext = f"SELECT id FROM accounts WHERE token = '{sentinel_sql_lit}' AND id = $1"
    sql_ext_norm = sql_template_fields(sql_ext)
    parse_body = b"stmt1\x00" + sql_ext.encode() + b"\x00" + struct.pack("!H", 1) + struct.pack("!I", 23)
    bind_body = b"p1\x00stmt1\x00" + struct.pack("!HHH", 1, 0, 1) + struct.pack("!H", 0) + struct.pack("!H", 1) + struct.pack("!I", 5) + b"12345"
    describe_body = b"P" + b"p1\x00"
    execute_body = b"p1\x00" + struct.pack("!I", 0)
    frames = [
        wire("c2s", pg_startup({"user": "alice", "database": "appdb", "client_encoding": "UTF8"}), t),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 2_000),
        wire("c2s", pg_msg(b"P", parse_body), t + 3_000),
        wire("c2s", pg_msg(b"B", bind_body), t + 4_000),
        wire("c2s", pg_msg(b"D", describe_body), t + 5_000),
        wire("c2s", pg_msg(b"E", execute_body), t + 6_000),
        wire("c2s", pg_msg(b"S", b""), t + 7_000),
        wire("s2c", pg_msg(b"1", b""), t + 8_000),
        wire("s2c", pg_msg(b"2", b""), t + 9_000),
        wire("s2c", pg_msg(b"T", struct.pack("!H", 1) + b"id\x00" + struct.pack("!I", 0) + struct.pack("!HIhIH", 0, 0, 23, 4, 0)), t + 10_000),
        wire("s2c", pg_msg(b"C", b"SELECT 1\x00"), t + 11_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 12_000),
    ]
    cases.append(
        scenario(
            "pg_extended_query_single_execute",
            "Extended Query Parse/Bind/Describe/Execute/Sync emits one statement only at Execute",
            ["extended_query", "statement_index", "present"],
            frames,
            [
                obs(
                    "session",
                    {
                        "postgresql.auth_success": present(True),
                        "postgresql.connection_outcome": present("ok"),
                    },
                    witness=["startup_message_plaintext", "authentication_ok"],
                ),
                obs(
                    "statement",
                    {
                        "postgresql.query_kind": present("extended"),
                        "postgresql.statement_index": present(1),
                        "postgresql.portal_name": present("p1"),
                        "postgresql.sql_template": present(sql_ext_norm["sql_template"].value),
                        "postgresql.sql_sha256": present(sql_ext_norm["sql_sha256"].value),
                        "postgresql.command_tag": present("SELECT"),
                        "postgresql.row_count": present(1),
                    },
                    statement_index=1,
                    witness=["parse_message", "bind_message", "execute_message"],
                    forbidden_tokens=[sentinel_sql_lit, "12345"],
                ),
            ],
        )
    )

    # 3. COPY FROM STDIN
    sql_copy = "COPY users FROM STDIN"
    sql_copy_norm = sql_template_fields(sql_copy)
    frames = [
        wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 2_000),
        wire("c2s", pg_msg(b"Q", sql_copy.encode() + b"\x00"), t + 3_000),
        wire("s2c", pg_copy_in_response(), t + 4_000),
        wire("c2s", pg_msg(b"d", (sentinel_copy + "\t1\n").encode()), t + 5_000),
        wire("c2s", pg_msg(b"d", b"second\t2\n"), t + 6_000),
        wire("c2s", pg_msg(b"c", b""), t + 7_000),
        wire("s2c", pg_msg(b"C", b"COPY 2\x00"), t + 8_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 9_000),
    ]
    cases.append(
        scenario(
            "pg_copy_from_stdin_counts_only",
            "COPY FROM STDIN records mode/direction/bytes/rows; COPY payload sentinel never emitted",
            ["copy", "present", "statement_index", "row_count"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "postgresql.query_kind": present("simple"),
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": present(sql_copy_norm["sql_template"].value),
                        "postgresql.sql_sha256": present(sql_copy_norm["sql_sha256"].value),
                        "postgresql.command_tag": present("COPY"),
                        "postgresql.copy_mode": present(True),
                        "postgresql.copy_direction": present("from_client"),
                        "postgresql.copy_bytes": present(len((sentinel_copy + "\t1\n").encode()) + len(b"second\t2\n")),
                        "postgresql.row_count": present(2),
                    },
                    statement_index=1,
                    witness=["copy_in_response", "copy_data", "copy_done"],
                    forbidden_tokens=[sentinel_copy, "second\t2"],
                )
            ],
        )
    )

    # 4. ErrorResponse with ORA-like PG sqlstate; hash only
    sql_err = f"SELECT * FROM users WHERE name = '{sentinel_sql_lit}'"
    sql_err_norm = sql_template_fields(sql_err)
    err_payload = pg_error_fields("42P01", sentinel_err)
    frames = [
        wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 2_000),
        wire("c2s", pg_msg(b"Q", (sql_err + "\x00").encode()), t + 3_000),
        wire("s2c", pg_msg(b"E", err_payload), t + 4_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 5_000),
    ]
    cases.append(
        scenario(
            "pg_error_response_hash_only",
            "ErrorResponse keeps sqlstate/error_phase and error_message_sha256 only",
            ["error", "present", "statement_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": present(sql_err_norm["sql_template"].value),
                        "postgresql.sql_sha256": present(sql_err_norm["sql_sha256"].value),
                        "postgresql.sqlstate": present("42P01"),
                        "postgresql.error_phase": present("statement"),
                        "postgresql.error_message_sha256": present(sha256_text(sentinel_err)),
                        "postgresql.connection_outcome": present("error"),
                    },
                    statement_index=1,
                    witness=["error_response_C_field", "error_response_M_hashed"],
                    forbidden_tokens=[sentinel_err, sentinel_table],
                )
            ],
        )
    )

    # 5. SSLRequest rejected -> plaintext continues; ssl_negotiated false
    frames = [
        wire("c2s", pg_ssl_request(), t),
        wire("s2c", b"N", t + 1_000),
        wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t + 2_000),
        wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 3_000),
        wire("c2s", pg_msg(b"Q", b"SELECT 1\x00"), t + 4_000),
        wire("s2c", pg_msg(b"C", b"SELECT 1\x00"), t + 5_000),
        wire("s2c", pg_msg(b"Z", b"I"), t + 6_000),
    ]
    cases.append(
        scenario(
            "pg_ssl_request_rejected_then_plaintext",
            "SSLRequest followed by 'N' proves ssl_negotiated=false; plaintext parsing continues",
            ["ssl", "present", "statement_index"],
            frames,
            [
                obs(
                    "session",
                    {
                        "postgresql.ssl_requested": present(True),
                        "postgresql.ssl_negotiated": present(False),
                        "postgresql.username": present("alice"),
                        "postgresql.connection_outcome": present("ok"),
                    },
                    witness=["ssl_request_plaintext", "ssl_reply_N"],
                )
            ],
        )
    )

    # 6. Encryption established: SSLRequest + 'S' + TLS handshake; inner content blind
    frames = [
        wire("c2s", pg_ssl_request(), t),
        wire("s2c", b"S", t + 1_000),
        wire("c2s", TLS_CLIENT, t + 2_000),
        wire("s2c", TLS_SERVER, t + 3_000),
        wire("c2s", TLS_APP_CIPHERTEXT, t + 4_000),
    ]
    cases.append(
        scenario(
            "pg_ssl_negotiated_encrypted_blind",
            "SSLRequest + 'S' + real TLS handshake records prove encryption; inner fields become R_ENCRYPTED_CONTENT",
            ["tls", "encrypted", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "postgresql.ssl_requested": present(True),
                        "postgresql.ssl_negotiated": present(True),
                        "postgresql.connection_outcome": present("encrypted"),
                        "postgresql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "postgresql.database": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "postgresql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "postgresql.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "postgresql.row_count": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["ssl_request", "ssl_reply_S", "tls_server_hello"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
        )
    )

    # 7. SSLRequest only (no reply): incomplete, not encrypted, not ok
    cases.append(
        scenario(
            "pg_ssl_request_only_incomplete",
            "SSLRequest without response stays not_observed+R_REASSEMBLY_INCOMPLETE; not encrypted/ok",
            ["ssl", "truncated", "not_observed"],
            [wire("c2s", pg_ssl_request(), t)],
            [
                obs(
                    "session",
                    {
                        "postgresql.ssl_requested": present(True),
                        "postgresql.ssl_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "postgresql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                    },
                    witness=["ssl_request_plaintext"],
                )
            ],
        )
    )

    # 8. Fragmented frames reassemble cleanly
    query_packet = pg_msg(b"Q", (sql_simple + "\x00").encode())
    full = pg_startup({"user": "alice", "database": "appdb", "client_encoding": "UTF8"}) + query_packet
    parts = split_fragments(full, [3, 5, 7, 11])
    frames = [
        wire("c2s", pg_startup({"user": "alice", "database": "appdb", "client_encoding": "UTF8"}), t),
        wire("c2s", pg_msg(b"Q", b"SELECT 1\x00"), t + 1_000),
    ]
    # Represent framing fragmentation explicitly on the first client frame.
    frames[0]["fragment_hex"] = [
        part.hex() for part in split_fragments(bytes.fromhex(frames[0]["bytes_hex"]), [2, 3, 5])
    ]
    cases.append(
        scenario(
            "pg_fragmented_tcp_reassembly",
            "TCP-fragmented StartupMessage + Query reassembles to complete frames",
            ["fragmented", "present", "statement_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": present("SELECT ?"),
                        "postgresql.sql_sha256": present(sha256_text("SELECT ?")),
                    },
                    statement_index=1,
                    witness=["tcp_reassembly_complete"],
                )
            ],
        )
    )

    # 9. Truncated message
    trunc = sql_simple.encode() + b"\x00"
    trunc_packet = pg_msg(b"Q", trunc)[:9]
    cases.append(
        scenario(
            "pg_truncated_query_frame",
            "Truncated frontend message gives R_REASSEMBLY_INCOMPLETE (not malformed, not present)",
            ["truncated", "not_observed"],
            [
                wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
                wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
                wire("s2c", pg_msg(b"Z", b"I"), t + 2_000),
                wire("c2s", trunc_packet, t + 3_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "postgresql.sql_sha256": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "postgresql.connection_outcome": present("incomplete"),
                    },
                    statement_index=1,
                    witness=["truncated_message"],
                )
            ],
        )
    )

    # 10. Malformed length (too short)
    cases.append(
        scenario(
            "pg_malformed_length",
            "Invalid message length bytes fail closed with R_MALFORMED_RECORD",
            ["malformed", "not_observed"],
            [wire("c2s", b"Q\x00\x00\x00\x02ab", t)],
            [
                obs(
                    "session",
                    {
                        "postgresql.protocol_version": missing("not_observed", "R_MALFORMED_RECORD"),
                        "postgresql.connection_outcome": missing("not_observed", "R_MALFORMED_RECORD"),
                    },
                    witness=["invalid_message_length"],
                )
            ],
        )
    )

    # 11. Unknown enum value (transaction status / auth code): not present unknown
    cases.append(
        scenario(
            "pg_unknown_enum_not_present",
            "Unknown ReadyForQuery enum byte yields not_observed + R_FIELD_ENUM_UNKNOWN, never present 'unknown'",
            ["unknown_enum", "not_observed"],
            [
                wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
                wire("s2c", pg_msg(b"R", struct.pack("!I", 99)), t + 1_000),
                wire("s2c", pg_msg(b"Z", b"X"), t + 2_000),
            ],
            [
                obs(
                    "session",
                    {
                        "postgresql.transaction_status": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                        "postgresql.auth_mechanism": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                    },
                    witness=["ready_for_query_unknown_status"],
                )
            ],
        )
    )

    # 12. Statement fields structurally absent when no result set
    cases.append(
        scenario(
            "pg_no_resultset_structurally_absent",
            "Command with no result set has resultset_index absent + R_FIELD_STRUCTURALLY_ABSENT",
            ["absent", "statement_index", "resultset_index"],
            [
                wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
                wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
                wire("c2s", pg_msg(b"Q", b"BEGIN\x00"), t + 2_000),
                wire("s2c", pg_msg(b"C", b"BEGIN\x00"), t + 3_000),
                wire("s2c", pg_msg(b"Z", b"T"), t + 4_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(1),
                        "postgresql.command_tag": present("BEGIN"),
                        "postgresql.transaction_status": present("in_transaction"),
                        "postgresql.resultset_index": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "postgresql.error_phase": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                    },
                    statement_index=1,
                    witness=["command_complete"],
                )
            ],
        )
    )

    # 13. Multi-statement simple query and multi-resultset
    sql_multi = "SELECT 1; SELECT 'sentinel_multi' FROM t"
    cases.append(
        scenario(
            "pg_multi_statement_simple_query",
            "Simple Query with two statements emits statement_index 1 then 2; literals parameterized",
            ["multi_statement", "statement_index", "resultset_index", "present"],
            [
                wire("c2s", pg_startup({"user": "alice", "database": "appdb"}), t),
                wire("s2c", pg_msg(b"R", struct.pack("!I", 0)), t + 1_000),
                wire("c2s", pg_msg(b"Q", (sql_multi + "\x00").encode()), t + 2_000),
                wire("s2c", pg_msg(b"C", b"SELECT 1\x00"), t + 3_000),
                wire("s2c", pg_msg(b"C", b"SELECT 1\x00"), t + 4_000),
                wire("s2c", pg_msg(b"Z", b"I"), t + 5_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(1),
                        "postgresql.sql_template": present("SELECT ?"),
                        "postgresql.sql_sha256": present(sha256_text("SELECT ?")),
                        "postgresql.resultset_index": present(1),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["simple_query_multi_split"],
                    forbidden_tokens=["sentinel_multi"],
                ),
                obs(
                    "statement",
                    {
                        "postgresql.statement_index": present(2),
                        "postgresql.sql_template": present("SELECT ? FROM t"),
                        "postgresql.sql_sha256": present(sha256_text("SELECT ? FROM t")),
                        "postgresql.resultset_index": present(1),
                    },
                    statement_index=2,
                    resultset_index=1,
                    witness=["simple_query_multi_split"],
                    forbidden_tokens=["sentinel_multi"],
                ),
            ],
        )
    )

    return {
        "schema": SCHEMA,
        "notice": NOTICE,
        "protocol": "postgresql",
        "analyzer_component": "xbits/db/postgresql",
        "source_kind": "synthetic_protocol_frames_unit_test_only",
        "real_pcap_policy": "real pcaps are restricted to /root/xbits-db-real-corpus/restricted/ and are never committed",
        "scenarios": cases,
    }


# ---------------------------------------------------------------------------
# MySQL
# ---------------------------------------------------------------------------

MYSQL_COM_QUERY = 0x03
MYSQL_COM_QUIT = 0x01
MYSQL_COM_INIT_DB = 0x02
MYSQL_COM_PING = 0x0E
MYSQL_COM_CHANGE_USER = 0x11
MYSQL_COM_STMT_PREPARE = 0x16
MYSQL_COM_STMT_EXECUTE = 0x17
MYSQL_COM_STMT_CLOSE = 0x19

CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_FOUND_ROWS = 0x00000002
CLIENT_LONG_FLAG = 0x00000004
CLIENT_CONNECT_WITH_DB = 0x00000008
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_TRANSACTIONS = 0x00002000
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_MULTI_STATEMENTS = 0x00010000
CLIENT_MULTI_RESULTS = 0x00020000
CLIENT_PLUGIN_AUTH = 0x00080000
CLIENT_SSL = 0x00000800

CAP_CLEAR = (
    CLIENT_LONG_PASSWORD
    | CLIENT_FOUND_ROWS
    | CLIENT_LONG_FLAG
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_TRANSACTIONS
    | CLIENT_SECURE_CONNECTION
    | CLIENT_MULTI_STATEMENTS
    | CLIENT_MULTI_RESULTS
    | CLIENT_PLUGIN_AUTH
)
CAP_SSL = CAP_CLEAR | CLIENT_SSL


def mysql_packet(payload: bytes, seq: int) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq & 0xFF]) + payload


def mysql_lenenc(value: int) -> bytes:
    if value < 0xFB:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfc" + struct.pack("<H", value)
    if value <= 0xFFFFFF:
        return b"\xfd" + struct.pack("<I", value)[:3]
    return b"\xfe" + struct.pack("<Q", value)


def mysql_lenenc_str(value: bytes) -> bytes:
    return mysql_lenenc(len(value)) + value


def mysql_handshake(conn_id: int = 77, caps: int = CAP_CLEAR) -> bytes:
    auth1 = b"ABCDEFGH"
    auth2 = b"123456789012"
    payload = (
        b"\x0a"
        + b"8.4.0\x00"
        + struct.pack("<I", conn_id)
        + auth1
        + b"\x00"
        + struct.pack("<H", caps & 0xFFFF)
        + b"\x2d"
        + struct.pack("<H", 0x0002)
        + struct.pack("<H", (caps >> 16) & 0xFFFF)
        + bytes([21])
        + b"\x00" * 10
        + auth2
        + b"\x00"
        + b"mysql_native_password\x00"
    )
    return mysql_packet(payload, 0)


def mysql_ssl_request(caps: int = CAP_SSL) -> bytes:
    payload = (
        struct.pack("<I", caps)
        + struct.pack("<I", 16 * 1024 * 1024)
        + b"\x2d"
        + b"\x00" * 23
    )
    return mysql_packet(payload, 1)


def mysql_handshake_response(
    caps: int,
    username: bytes,
    auth_response: bytes,
    database: bytes | None,
    plugin: bytes,
    seq: int = 1,
) -> bytes:
    payload = (
        struct.pack("<I", caps)
        + struct.pack("<I", 16 * 1024 * 1024)
        + b"\x2d"
        + b"\x00" * 23
        + username
        + b"\x00"
        + mysql_lenenc_str(auth_response)
    )
    if database is not None:
        payload += database + b"\x00"
    if plugin:
        payload += plugin + b"\x00"
    return mysql_packet(payload, seq)


def mysql_ok(seq: int, affected: int = 0, status: int = 0x0002, warnings: int = 0) -> bytes:
    payload = (
        b"\x00"
        + mysql_lenenc(affected)
        + mysql_lenenc(0)
        + struct.pack("<H", status)
        + struct.pack("<H", warnings)
    )
    return mysql_packet(payload, seq)


def mysql_eof(seq: int, status: int = 0x0002, warnings: int = 0) -> bytes:
    return mysql_packet(b"\xfe" + struct.pack("<H", warnings) + struct.pack("<H", status), seq)


def mysql_err(seq: int, errno: int, sqlstate: bytes, message: bytes) -> bytes:
    return mysql_packet(
        b"\xff" + struct.pack("<H", errno) + b"#" + sqlstate + message, seq
    )


def mysql_coldef(seq: int, name: bytes = b"id") -> bytes:
    payload = (
        mysql_lenenc_str(b"def")
        + mysql_lenenc_str(b"")
        + mysql_lenenc_str(b"t")
        + mysql_lenenc_str(b"t")
        + mysql_lenenc_str(name)
        + mysql_lenenc_str(name)
        + b"\x0c"
        + struct.pack("<H", 0x21)
        + struct.pack("<I", 11)
        + b"\x03"
        + struct.pack("<H", 0)
        + b"\x00"
        + b"\x00\x00"
    )
    return mysql_packet(payload, seq)


def mysql_row(seq: int, value: bytes) -> bytes:
    return mysql_packet(mysql_lenenc_str(value), seq)


def mysql_resultset(seq: int, rows: list[bytes], status: int = 0x0002) -> tuple[list[bytes], int]:
    packets = [mysql_packet(b"\x01", seq)]
    seq += 1
    packets.append(mysql_coldef(seq))
    seq += 1
    packets.append(mysql_eof(seq, status=status))
    seq += 1
    for row in rows:
        packets.append(mysql_row(seq, row))
        seq += 1
    packets.append(mysql_eof(seq, status=status))
    seq += 1
    return packets, seq


def split_sql_statements(sql: str) -> list[str]:
    statements: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(sql):
        ch = sql[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(sql):
                i += 1
                buf.append(sql[i])
            elif ch == quote:
                if i + 1 < len(sql) and sql[i + 1] == quote:
                    i += 1
                    buf.append(sql[i])
                else:
                    quote = None
        else:
            if ch in ("'", '"', "`"):
                quote = ch
                buf.append(ch)
            elif ch == ";":
                statement = "".join(buf).strip()
                if statement:
                    statements.append(statement)
                buf = []
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def build_mysql() -> dict[str, Any]:
    t = TS0
    cases: list[dict[str, Any]] = []
    sentinel_auth = SPFX + "MYSQL_AUTH_MATERIAL"
    sentinel_sql_lit = SPFX + "MYSQL_SQL_LITERAL"
    sentinel_pw = SPFX + "MYSQL_PASSWORD"
    sentinel_err = f"Access denied for user alice using {sentinel_auth}"

    # 1. Clear handshake + auth response + COM_QUERY resultset
    sql = f"SELECT id FROM accounts WHERE name = '{sentinel_sql_lit}' AND id = 42"
    sql_norm = sql_template_fields(sql)
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", sentinel_auth.encode(), b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_QUERY]) + sql.encode(), 0), t + 3_000),
        *[wire("s2c", packet, t + 4_000 + idx) for idx, packet in enumerate(mysql_resultset(1, [b"1"])[0])],
    ]
    cases.append(
        scenario(
            "mysql_clear_handshake_query_resultset",
            "Handshake v10 + HandshakeResponse41 (auth material discarded) + COM_QUERY resultset",
            ["handshake", "capability", "query", "present", "statement_index", "resultset_index"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mysql.server_version": present("8.4.0"),
                        "mysql.connection_id": present(77),
                        "mysql.capability_flags": present(f"0x{CAP_CLEAR:x}"),
                        "mysql.ssl_requested": present(False),
                        "mysql.ssl_negotiated": present(False),
                        "mysql.auth_plugin": present("mysql_native_password"),
                        "mysql.username": present("alice"),
                        "mysql.schema": present("appdb"),
                        "mysql.auth_success": present(True),
                        "mysql.connection_outcome": present("ok"),
                    },
                    witness=["mysql_handshake_plaintext", "mysql_ok_auth"],
                    forbidden_tokens=[sentinel_auth],
                ),
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_QUERY"),
                        "mysql.statement_index": present(1),
                        "mysql.sql_template": present(sql_norm["sql_template"].value),
                        "mysql.sql_sha256": present(sql_norm["sql_sha256"].value),
                        "mysql.sql_class": present("select"),
                        "mysql.resultset_index": present(1),
                        "mysql.returned_rows": present(1),
                        "mysql.raw_sql_ref": missing("not_applicable", "R_FIELD_NOT_APPLICABLE"),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["com_query", "resultset_column_count"],
                    forbidden_tokens=[sentinel_sql_lit, sql],
                ),
            ],
        )
    )

    # 2. SSL request + TLS handshake -> encrypted blind; pre-encryption fields preserved
    frames = [
        wire("s2c", mysql_handshake(caps=CAP_SSL), t),
        wire("c2s", mysql_ssl_request(CAP_SSL), t + 1_000),
        wire("c2s", TLS_CLIENT, t + 2_000),
        wire("s2c", TLS_SERVER, t + 3_000),
        wire("c2s", TLS_APP_CIPHERTEXT, t + 4_000),
        wire("s2c", TLS_APP_CIPHERTEXT, t + 5_000),
    ]
    cases.append(
        scenario(
            "mysql_ssl_capability_tls_encrypted",
            "CLIENT_SSL request + real TLS handshake -> ssl_negotiated=true and inner login/query blind",
            ["ssl", "capability", "tls", "encrypted", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mysql.server_version": present("8.4.0"),
                        "mysql.capability_flags": present(f"0x{CAP_SSL:x}"),
                        "mysql.ssl_requested": present(True),
                        "mysql.ssl_negotiated": present(True),
                        "mysql.connection_outcome": present("encrypted"),
                        "mysql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mysql.auth_plugin": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mysql.schema": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mysql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mysql.sql_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["mysql_handshake_plaintext", "mysql_ssl_request", "tls_server_hello"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
        )
    )

    # 3. Capability only / SSLRequest only: not encrypted, incomplete
    cases.append(
        scenario(
            "mysql_ssl_request_only_not_encrypted",
            "CLIENT_SSL capability/request without TLS evidence must not produce outcome=encrypted or ok",
            ["ssl", "capability", "truncated", "not_observed"],
            [
                wire("s2c", mysql_handshake(caps=CAP_SSL), t),
                wire("c2s", mysql_ssl_request(CAP_SSL), t + 1_000),
            ],
            [
                obs(
                    "session",
                    {
                        "mysql.capability_flags": present(f"0x{CAP_SSL:x}"),
                        "mysql.ssl_requested": present(True),
                        "mysql.ssl_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mysql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                    },
                    witness=["mysql_ssl_request"],
                )
            ],
        )
    )

    # 4. auth failure error packet
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", sentinel_auth.encode(), None, b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_err(2, 1045, b"28000", sentinel_err.encode()), t + 2_000),
    ]
    cases.append(
        scenario(
            "mysql_auth_failure_errno_sqlstate",
            "ERR 1045/28000 maps to auth_failed; raw error text only hashed/never emitted",
            ["handshake", "error", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mysql.errno": present(1045),
                        "mysql.sqlstate": present("28000"),
                        "mysql.error_phase": present("auth"),
                        "mysql.auth_success": present(False),
                        "mysql.connection_outcome": present("auth_failed"),
                    },
                    witness=["mysql_err_packet_1045"],
                    forbidden_tokens=[sentinel_err, sentinel_auth],
                )
            ],
        )
    )

    # 5. Multi-statement COM_QUERY
    sql_multi = f"SELECT '{sentinel_sql_lit}'; SELECT 2"
    parts = split_sql_statements(sql_multi)
    norm1 = sql_template_fields(parts[0])
    norm2 = sql_template_fields(parts[1])
    resp1, seq = mysql_resultset(1, [b"1"], status=0x0008)
    resp2, seq = mysql_resultset(seq, [b"2"], status=0x0002)
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_QUERY]) + sql_multi.encode(), 0), t + 3_000),
        *[wire("s2c", p, t + 4_000 + i) for i, p in enumerate(resp1 + resp2)],
    ]
    cases.append(
        scenario(
            "mysql_multi_statement_query_split",
            "COM_QUERY multi-statement split quote-aware into statement_index 1..2, no concatenation",
            ["multi_statement", "query", "statement_index", "resultset_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_QUERY"),
                        "mysql.statement_index": present(1),
                        "mysql.sql_template": present(norm1["sql_template"].value),
                        "mysql.sql_sha256": present(norm1["sql_sha256"].value),
                        "mysql.resultset_index": present(1),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["query_multi_split"],
                    forbidden_tokens=[sentinel_sql_lit],
                ),
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_QUERY"),
                        "mysql.statement_index": present(2),
                        "mysql.sql_template": present(norm2["sql_template"].value),
                        "mysql.sql_sha256": present(norm2["sql_sha256"].value),
                        "mysql.resultset_index": present(1),
                    },
                    statement_index=2,
                    resultset_index=1,
                    witness=["query_multi_split"],
                    forbidden_tokens=[sentinel_sql_lit],
                ),
            ],
        )
    )

    # 6. Multi resultset (CALL)
    resp1, seq = mysql_resultset(1, [b"10"], status=0x0008)
    resp2, seq = mysql_resultset(seq, [b"20", b"30"], status=0x0002)
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_QUERY]) + b"CALL p_orders()", 0), t + 3_000),
        *[wire("s2c", p, t + 4_000 + i) for i, p in enumerate(resp1 + resp2)],
    ]
    cases.append(
        scenario(
            "mysql_multi_resultset_indices",
            "Multiple result sets keep (statement_index=1, resultset_index=1..2) separately",
            ["query", "multi_resultset", "statement_index", "resultset_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mysql.statement_index": present(1),
                        "mysql.command": present("COM_QUERY"),
                        "mysql.resultset_index": present(1),
                        "mysql.returned_rows": present(1),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["resultset_boundary_eof_more"],
                ),
                obs(
                    "statement",
                    {
                        "mysql.statement_index": present(1),
                        "mysql.command": present("COM_QUERY"),
                        "mysql.resultset_index": present(2),
                        "mysql.returned_rows": present(2),
                    },
                    statement_index=1,
                    resultset_index=2,
                    witness=["resultset_boundary_eof_final"],
                ),
            ],
        )
    )

    # 7. COM_STMT_PREPARE + COM_STMT_EXECUTE
    prepare_sql = f"SELECT id FROM t WHERE token = '{sentinel_sql_lit}' AND id = ?"
    prepare_norm = sql_template_fields(prepare_sql)
    stmt_id = 42
    prepare_resp = mysql_packet(
        b"\x00" + struct.pack("<I", stmt_id) + struct.pack("<H", 1) + struct.pack("<H", 1) + b"\x00" + struct.pack("<H", 0),
        1,
    )
    param_def = mysql_coldef(2, b"?")
    param_eof = mysql_eof(3)
    col_def = mysql_coldef(4, b"id")
    col_eof = mysql_eof(5)
    # execute: one string param sentinel
    param_value = sentinel_pw.encode()
    execute_payload = (
        bytes([MYSQL_COM_STMT_EXECUTE])
        + struct.pack("<I", stmt_id)
        + b"\x00"
        + struct.pack("<I", 1)
        + b"\x00"
        + b"\x01"
        + struct.pack("<H", 0xFE)
        + mysql_lenenc_str(param_value)
    )
    result_packets, _ = mysql_resultset(1, [b"42"])
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_STMT_PREPARE]) + prepare_sql.encode(), 0), t + 3_000),
        wire("s2c", prepare_resp, t + 4_000),
        wire("s2c", param_def, t + 4_100),
        wire("s2c", param_eof, t + 4_200),
        wire("s2c", col_def, t + 4_300),
        wire("s2c", col_eof, t + 4_400),
        wire("c2s", mysql_packet(execute_payload, 0), t + 5_000),
        *[wire("s2c", p, t + 6_000 + i) for i, p in enumerate(result_packets)],
    ]
    cases.append(
        scenario(
            "mysql_prepare_execute_stmt_id",
            "COM_STMT_PREPARE and COM_STMT_EXECUTE each get statement_index and share stmt_id; params dropped",
            ["prepare", "execute", "statement_index", "resultset_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_STMT_PREPARE"),
                        "mysql.stmt_id": present(stmt_id),
                        "mysql.statement_index": present(1),
                        "mysql.sql_template": present(prepare_norm["sql_template"].value),
                        "mysql.sql_sha256": present(prepare_norm["sql_sha256"].value),
                    },
                    statement_index=1,
                    witness=["com_stmt_prepare", "prepare_ok_stmt_id"],
                    forbidden_tokens=[sentinel_sql_lit],
                ),
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_STMT_EXECUTE"),
                        "mysql.stmt_id": present(stmt_id),
                        "mysql.statement_index": present(2),
                        "mysql.resultset_index": present(1),
                        "mysql.returned_rows": present(1),
                    },
                    statement_index=2,
                    resultset_index=1,
                    witness=["com_stmt_execute", "stmt_id_link"],
                    forbidden_tokens=[sentinel_pw],
                ),
            ],
        )
    )

    # 8. COM_CHANGE_USER
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth1", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire(
            "c2s",
            mysql_packet(
                bytes([MYSQL_COM_CHANGE_USER])
                + b"bob\x00"
                + mysql_lenenc_str(sentinel_auth.encode())
                + b"otherdb\x00"
                + struct.pack("<H", 0x2D)
                + b"mysql_native_password\x00",
                0,
            ),
            t + 3_000,
        ),
        wire("s2c", mysql_ok(1), t + 4_000),
    ]
    cases.append(
        scenario(
            "mysql_change_user",
            "COM_CHANGE_USER updates username/schema and drops auth response",
            ["change_user", "statement_index", "present"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mysql.username": present("bob"),
                        "mysql.schema": present("otherdb"),
                        "mysql.auth_success": present(True),
                        "mysql.connection_outcome": present("ok"),
                    },
                    witness=["change_user_ok"],
                    forbidden_tokens=[sentinel_auth],
                ),
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_CHANGE_USER"),
                        "mysql.statement_index": present(1),
                    },
                    statement_index=1,
                    witness=["com_change_user"],
                ),
            ],
        )
    )

    # 9. Multi resultset on same statement is covered; multi-statement covered.
    # Local infile request negative/positive: server sends 0xfb filename after COM_QUERY LOAD DATA LOCAL INFILE
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_QUERY]) + b"LOAD DATA LOCAL INFILE '/tmp/x.txt' INTO TABLE t", 0), t + 3_000),
        wire("s2c", mysql_packet(b"\xfb" + b"/tmp/x.txt", 1), t + 4_000),
        wire("c2s", mysql_packet(b"", 2), t + 5_000),
        wire("s2c", mysql_ok(3), t + 6_000),
    ]
    cases.append(
        scenario(
            "mysql_local_infile_requested",
            "LOAD DATA LOCAL INFILE request sets local_infile_requested without row contents",
            ["query", "local_infile", "statement_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_QUERY"),
                        "mysql.statement_index": present(1),
                        "mysql.local_infile_requested": present(True),
                        "mysql.sql_template": present("LOAD DATA LOCAL INFILE ? INTO TABLE t"),
                        "mysql.sql_sha256": present(sha256_text("LOAD DATA LOCAL INFILE ? INTO TABLE t")),
                    },
                    statement_index=1,
                    witness=["local_infile_request_packet"],
                    forbidden_tokens=["/tmp/x.txt"],
                )
            ],
        )
    )

    # 10. Fragmented handshake response
    hs = mysql_handshake()
    hr = mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password")
    cases.append(
        scenario(
            "mysql_fragmented_handshake_reassembly",
            "TCP-fragmented handshake response reassembles to valid packet",
            ["fragmented", "handshake", "present"],
            [
                wire("s2c", hs, t),
                wire("c2s", hr, t + 1_000, fragments=split_fragments(hr, [2, 5, 9])),
                wire("s2c", mysql_ok(2), t + 2_000),
            ],
            [
                obs(
                    "session",
                    {
                        "mysql.server_version": present("8.4.0"),
                        "mysql.username": present("alice"),
                        "mysql.auth_success": present(True),
                    },
                    witness=["tcp_reassembly_complete"],
                )
            ],
        )
    )

    # 11. Truncated packet
    full_pkt = mysql_packet(bytes([MYSQL_COM_QUERY]) + b"SELECT 1", 0)
    cases.append(
        scenario(
            "mysql_truncated_query_packet",
            "Truncated COM_QUERY packet gives R_REASSEMBLY_INCOMPLETE",
            ["truncated", "not_observed", "statement_index"],
            [
                wire("s2c", mysql_handshake(), t),
                wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
                wire("s2c", mysql_ok(2), t + 2_000),
                wire("c2s", full_pkt[:-2], t + 3_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "mysql.statement_index": present(1),
                        "mysql.sql_template": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mysql.sql_sha256": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mysql.connection_outcome": present("incomplete"),
                    },
                    statement_index=1,
                    witness=["truncated_packet"],
                )
            ],
        )
    )

    # 12. Malformed length
    cases.append(
        scenario(
            "mysql_malformed_packet_length",
            "Packet length larger than captured bytes / malformed header fails closed",
            ["malformed", "not_observed"],
            [wire("s2c", b"\xff\xff\xff\x00\x0aBAD", t)],
            [
                obs(
                    "session",
                    {
                        "mysql.server_version": missing("not_observed", "R_MALFORMED_RECORD"),
                        "mysql.connection_outcome": missing("not_observed", "R_MALFORMED_RECORD"),
                    },
                    witness=["malformed_packet_header"],
                )
            ],
        )
    )

    # 12b. No result set: structural absence for resultset_index/returned_rows/error fields
    frames = [
        wire("s2c", mysql_handshake(), t),
        wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
        wire("s2c", mysql_ok(2), t + 2_000),
        wire("c2s", mysql_packet(bytes([MYSQL_COM_QUERY]) + b"SET @x = 1", 0), t + 3_000),
        wire("s2c", mysql_ok(1), t + 4_000),
    ]
    cases.append(
        scenario(
            "mysql_no_resultset_structurally_absent",
            "OK response without resultset proves resultset_index/returned_rows/errno absent + structural reason",
            ["query", "absent", "statement_index", "resultset_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mysql.command": present("COM_QUERY"),
                        "mysql.statement_index": present(1),
                        "mysql.sql_template": present("SET @x = ?"),
                        "mysql.sql_sha256": present(sha256_text("SET @x = ?")),
                        "mysql.resultset_index": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mysql.returned_rows": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mysql.errno": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mysql.error_phase": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                    },
                    statement_index=1,
                    witness=["mysql_ok_no_resultset"],
                )
            ],
        )
    )

    # 13. Unknown enum command
    cases.append(
        scenario(
            "mysql_unknown_command_enum",
            "Unknown COM_* code yields not_observed + R_FIELD_ENUM_UNKNOWN, never present 'unknown'",
            ["unknown_enum", "not_observed"],
            [
                wire("s2c", mysql_handshake(), t),
                wire("c2s", mysql_handshake_response(CAP_CLEAR, b"alice", b"auth", b"appdb", b"mysql_native_password"), t + 1_000),
                wire("s2c", mysql_ok(2), t + 2_000),
                wire("c2s", mysql_packet(bytes([0xFE]) + b"SELECT 1", 0), t + 3_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "mysql.command": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                        "mysql.statement_index": present(1),
                    },
                    statement_index=1,
                    witness=["unknown_command_byte"],
                )
            ],
        )
    )

    return {
        "schema": SCHEMA,
        "notice": NOTICE,
        "protocol": "mysql",
        "analyzer_component": "xbits/db/mysql",
        "source_kind": "synthetic_protocol_frames_unit_test_only",
        "real_pcap_policy": "real pcaps are restricted to /root/xbits-db-real-corpus/restricted/ and are never committed",
        "scenarios": cases,
    }


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------

def resp_bulk(data: bytes) -> bytes:
    return b"$" + str(len(data)).encode() + b"\r\n" + data + b"\r\n"


def resp_array(items: list[bytes]) -> bytes:
    return b"*" + str(len(items)).encode() + b"\r\n" + b"".join(items)


def resp_command(*argv: bytes) -> bytes:
    return resp_array([resp_bulk(arg) for arg in argv])


def redis_request_payload_bytes(argv: list[bytes]) -> int:
    # argv[0] is command name and excluded; RESP framing excluded.
    return sum(len(arg) for arg in argv[1:])


def redis_reply_payload_bytes(reply: bytes) -> int:
    """Recursively count bulk/verbatim payload bytes (verbatim excludes 'txt:')."""

    if not reply:
        return 0
    kind = reply[:1]
    if kind in (b"$",):
        header, _, rest = reply[1:].partition(b"\r\n")
        length = int(header)
        return max(length, 0)
    if kind == b"=":
        header, _, rest = reply[1:].partition(b"\r\n")
        length = int(header)
        payload = rest[:length]
        # RESP3 verbatim payload: 3-byte format + ':' + data; framing marker excluded.
        if len(payload) >= 4 and payload[3:4] == b":":
            return max(length - 4, 0)
        return max(length, 0)
    if kind in (b"*", b"~", b">", b"%"):
        header, _, rest = reply[1:].partition(b"\r\n")
        count = int(header)
        if kind == b"%":
            count *= 2
        total = 0
        pos = 0
        for _ in range(count):
            next_pos = _resp_element_end(rest, pos)
            total += redis_reply_payload_bytes(rest[pos:next_pos])
            pos = next_pos
        return total
    return 0


def _resp_element_end(data: bytes, pos: int) -> int:
    kind = data[pos:pos + 1]
    crlf = data.find(b"\r\n", pos)
    if crlf == -1:
        raise ValueError("unterminated RESP fixture element")
    if kind in (b"+", b"-", b":", b",", b"#", b"_", b"("):
        return crlf + 2
    if kind == b"$" or kind == b"!" or kind == b"=":
        length = int(data[pos + 1:crlf])
        if length < 0:
            return crlf + 2
        return crlf + 2 + length + 2
    if kind in (b"*", b"~", b">", b"%"):
        count = int(data[pos + 1:crlf])
        if kind == b"%":
            count *= 2
        cursor = crlf + 2
        for _ in range(count):
            cursor = _resp_element_end(data, cursor)
        return cursor
    raise ValueError(f"unknown RESP fixture type {kind!r}")


def build_redis() -> dict[str, Any]:
    t = TS0
    cases: list[dict[str, Any]] = []
    sentinel_pw = SPFX + "REDIS_PASSWORD"
    sentinel_key = SPFX.encode() + b"REDIS_KEY_\xff\x00"
    sentinel_value = SPFX + "REDIS_VALUE"
    sentinel_script = f"return redis.call('SET', KEYS[1], '{sentinel_value}')"
    sentinel_err = f"ERR invalid password {sentinel_pw}"

    # 1. RESP2 clear commands, binary key, value dropped
    get_cmd = resp_command(b"GET", sentinel_key)
    set_cmd = resp_command(b"SET", sentinel_key, sentinel_value.encode())
    reply_get = resp_bulk(sentinel_value.encode())
    reply_set = b"+OK\r\n"
    raw_frames = [
        wire("c2s", get_cmd + set_cmd, t),
        wire("s2c", reply_get + reply_set, t + 1_000),
    ]
    key_state = redis_key_v1(sentinel_key)
    cases.append(
        scenario(
            "redis_resp2_get_set_binary_key",
            "RESP2 GET/SET pipeline: raw binary key hashed, value discarded, replies counted",
            ["resp2", "pipeline", "present", "absent", "pipeline_index"],
            raw_frames,
            [
                obs(
                    "statement",
                    {
                        "redis.resp_version": present("2"),
                        "redis.command": present("GET"),
                        "redis.argc": present(2),
                        "redis.key_bytes": present(key_state["key_bytes"].value),
                        "redis.key_sha256": present(key_state["key_sha256"].value),
                        "redis.key_redacted": present("XBITS***"),
                        "redis.payload_bytes": present(redis_request_payload_bytes([b"GET", sentinel_key])),
                        "redis.reply_type": present("bulk"),
                        "redis.reply_payload_bytes": present(redis_reply_payload_bytes(reply_get)),
                        "redis.auth_mechanism": present("none"),
                        "redis.auth_success": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.error_code": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.error_phase": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["resp_bulk_request", "resp_bulk_reply"],
                    forbidden_tokens=[sentinel_key.decode("latin1"), "SENTINEL_REDIS_KEY", sentinel_value],
                ),
                obs(
                    "statement",
                    {
                        "redis.resp_version": present("2"),
                        "redis.command": present("SET"),
                        "redis.argc": present(3),
                        "redis.key_bytes": present(key_state["key_bytes"].value),
                        "redis.key_sha256": present(key_state["key_sha256"].value),
                        "redis.payload_bytes": present(redis_request_payload_bytes([b"SET", sentinel_key, sentinel_value.encode()])),
                        "redis.reply_type": present("simple"),
                        "redis.reply_payload_bytes": present(0),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=2,
                    witness=["resp_bulk_request", "resp_simple_reply"],
                    forbidden_tokens=[sentinel_key.decode("latin1"), "SENTINEL_REDIS_KEY", sentinel_value],
                ),
            ],
        )
    )

    # 2. RESP3 HELLO AUTH ACL
    hello_cmd = resp_command(b"HELLO", b"3", b"AUTH", b"default", sentinel_pw.encode())
    hello_reply = (
        b"%3\r\n"
        + resp_bulk(b"server") + resp_bulk(b"redis")
        + resp_bulk(b"proto") + b":3\r\n"
        + resp_bulk(b"role") + resp_bulk(b"master")
    )
    cases.append(
        scenario(
            "redis_resp3_hello_acl_auth",
            "HELLO 3 AUTH maps to resp_version=3, auth_mechanism=acl, username/auth_success present; password dropped",
            ["resp3", "acl_hello_auth", "present", "pipeline_index", "reply_type"],
            [
                wire("c2s", hello_cmd, t),
                wire("s2c", hello_reply, t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.resp_version": present("3"),
                        "redis.command": present("HELLO"),
                        "redis.subcommand": present("AUTH"),
                        "redis.username": present("default"),
                        "redis.auth_mechanism": present("acl"),
                        "redis.auth_success": present(True),
                        "redis.payload_bytes": present(redis_request_payload_bytes([b"HELLO", b"3", b"AUTH", b"default", sentinel_pw.encode()])),
                        "redis.reply_type": present("map"),
                        "redis.reply_payload_bytes": present(redis_reply_payload_bytes(hello_reply)),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["resp3_hello_map", "hello_auth_ok"],
                    forbidden_tokens=[sentinel_pw],
                )
            ],
        )
    )

    # 3. Redis AUTH failure
    auth_cmd = resp_command(b"AUTH", sentinel_pw.encode())
    auth_err_payload = sentinel_err.encode()
    auth_reply = b"-" + auth_err_payload + b"\r\n"
    err_hash = redis_error_message_sha256(auth_err_payload)
    cases.append(
        scenario(
            "redis_auth_failure_error_hash",
            "AUTH failure maps WRONGPASS/auth_failed and stores only error_message_sha256/error_code",
            ["error", "present", "not_observed"],
            [
                wire("c2s", auth_cmd, t),
                wire("s2c", auth_reply, t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("AUTH"),
                        "redis.auth_mechanism": present("auth"),
                        "redis.auth_success": present(False),
                        "redis.reply_type": present("error"),
                        "redis.error_code": present("WRONGPASS"),
                        "redis.error_phase": present("auth"),
                        "redis.error_message_sha256": present(err_hash.value),
                        "redis.connection_outcome": present("auth_failed"),
                    },
                    pipeline_index=1,
                    witness=["resp_error_reply"],
                    forbidden_tokens=[sentinel_pw, sentinel_err],
                )
            ],
        )
    )

    # 4. RESP3 all reply types pipeline
    reply_cases: list[tuple[str, bytes, bytes, str, int]] = [
        ("PING", b"+OK\r\n", b"", "simple", 0),
        ("GET", resp_bulk(b"v1"), b"", "bulk", 2),
        ("INCR", b":1\r\n", b"", "integer", 0),
        ("LRANGE", resp_array([resp_bulk(b"a"), resp_bulk(b"bc")]), b"", "array", 3),
        ("GETNULL", b"_\r\n", b"", "null", 0),
        ("EXISTS", b"#t\r\n", b"", "boolean", 0),
        ("ZSCORE", b",1.5\r\n", b"", "double", 0),
        ("BIG", b"(12345678901234567890\r\n", b"", "big_number", 0),
        ("EVAL", resp_bulk(b"v2"), b"", "bulk", 2),
        ("DEBUG", b"!20\r\nSYNTAX invalid error\r\n", b"", "bulk_error", 0),
        ("VERBATIM", b"=15\r\ntxt:hello world\r\n", b"", "verbatim", 11),
        ("HGETALL", b"%1\r\n" + resp_bulk(b"k") + resp_bulk(b"v"), b"", "map", 2),
        ("SMEMBERS", b"~2\r\n" + resp_bulk(b"a") + resp_bulk(b"b"), b"", "set", 2),
        ("SUB", b">3\r\n" + resp_bulk(b"message") + resp_bulk(b"chan") + resp_bulk(b"payload"), b"", "push", 19),
    ]
    # Make each command unique with simple bulk key where useful.
    c2s = b""
    s2c = b""
    expected_obs: list[dict[str, Any]] = []
    for idx, (cmd, reply, extra, rtype, rbytes) in enumerate(reply_cases, start=1):
        if cmd in ("PING", "INCR", "EXISTS", "ZSCORE", "BIG", "DEBUG", "VERBATIM", "SUB"):
            argv = [cmd.encode()]
        elif cmd == "HGETALL":
            argv = [b"HGETALL", b"hashkey"]
        elif cmd == "SMEMBERS":
            argv = [b"SMEMBERS", b"setkey"]
        elif cmd == "LRANGE":
            argv = [b"LRANGE", b"listkey", b"0", b"-1"]
        elif cmd == "EVAL":
            argv = [b"EVAL", b"return 1", b"0"]
        else:
            argv = [cmd.encode(), b"k"]
        c2s += resp_command(*argv)
        s2c += reply
        fields = {
            "redis.resp_version": present("3"),
            "redis.command": present(cmd),
            "redis.argc": present(len(argv)),
            "redis.payload_bytes": present(redis_request_payload_bytes(argv)),
            "redis.reply_type": present(rtype),
            "redis.reply_payload_bytes": present(redis_reply_payload_bytes(reply)),
        }
        if cmd == "DEBUG":
            fields.update(
                {
                    "redis.error_code": present("ERR"),
                    "redis.error_phase": present("statement"),
                    "redis.error_message_sha256": present(redis_error_message_sha256(b"SYNTAX invalid error").value),
                    "redis.connection_outcome": present("error"),
                }
            )
        else:
            fields["redis.connection_outcome"] = present("ok")
        expected_obs.append(
            obs(
                "statement",
                fields,
                pipeline_index=idx,
                witness=[f"resp3_reply_type_{rtype}"],
                forbidden_tokens=["SYNTAX invalid error"],
            )
        )
    cases.append(
        scenario(
            "redis_resp3_reply_types",
            "RESP3 reply type coverage: simple/error/integer/bulk/array/null/boolean/double/big_number/bulk_error/verbatim/map/set/push",
            ["resp3", "reply_types", "pipeline", "present", "pipeline_index"],
            [
                wire("c2s", c2s, t),
                wire("s2c", s2c, t + 1_000),
            ],
            expected_obs,
        )
    )

    # 5. EVAL pipeline with raw script hash
    eval_cmd = resp_command(b"EVAL", sentinel_script.encode(), b"1", sentinel_key, sentinel_value.encode())
    eval_reply = resp_bulk(b"OK")
    script_hash = redis_eval_script_sha256(sentinel_script.encode())
    key_state = redis_key_v1(sentinel_key)
    cases.append(
        scenario(
            "redis_eval_pipeline_script_hash",
            "EVAL script hashed from exact raw bytes; pipeline_index and payload_bytes kept, script/key/value dropped",
            ["resp2", "pipeline", "present", "pipeline_index"],
            [
                wire("c2s", eval_cmd, t),
                wire("s2c", eval_reply, t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("EVAL"),
                        "redis.argc": present(5),
                        "redis.pipeline_index": present(1),
                        "redis.key_bytes": present(key_state["key_bytes"].value),
                        "redis.key_sha256": present(key_state["key_sha256"].value),
                        "redis.eval_script_sha256": present(script_hash.value),
                        "redis.payload_bytes": present(
                            redis_request_payload_bytes(
                                [b"EVAL", sentinel_script.encode(), b"1", sentinel_key, sentinel_value.encode()]
                            )
                        ),
                        "redis.reply_type": present("bulk"),
                        "redis.reply_payload_bytes": present(2),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["eval_raw_script_hash"],
                    forbidden_tokens=[sentinel_script, sentinel_value, "SENTINEL_REDIS_KEY"],
                )
            ],
        )
    )

    # 6. Fragmented TCP RESP command
    frag_cmd = resp_command(b"GET", b"fragkey")
    frag_reply = resp_bulk(b"fragvalue")
    cases.append(
        scenario(
            "redis_fragmented_tcp_reassembly",
            "TCP-fragmented RESP command reassembles before RESP parsing",
            ["fragmented", "present", "pipeline_index"],
            [
                wire("c2s", frag_cmd, t, fragments=split_fragments(frag_cmd, [1, 2, 3])),
                wire("s2c", frag_reply, t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("GET"),
                        "redis.key_bytes": present(len(b"fragkey")),
                        "redis.key_sha256": present(redis_key_v1(b"fragkey")["key_sha256"].value),
                        "redis.reply_type": present("bulk"),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["tcp_reassembly_complete"],
                    forbidden_tokens=["fragkey", "fragvalue"],
                )
            ],
        )
    )

    # 7. Truncated pipeline: first command complete, second incomplete
    trunc = resp_command(b"GET", b"secondkey")[:-3]
    cases.append(
        scenario(
            "redis_truncated_pipeline_incomplete",
            "Truncated next command occupies next pipeline_index with R_REASSEMBLY_INCOMPLETE; earlier intact",
            ["truncated", "pipeline", "not_observed", "pipeline_index"],
            [
                wire("c2s", resp_command(b"GET", b"firstkey") + trunc, t),
                wire("s2c", resp_bulk(b"firstval"), t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("GET"),
                        "redis.key_sha256": present(redis_key_v1(b"firstkey")["key_sha256"].value),
                        "redis.reply_type": present("bulk"),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["resp_command_complete"],
                    forbidden_tokens=["firstkey", "firstval"],
                ),
                obs(
                    "statement",
                    {
                        "redis.command": present("GET"),
                        "redis.key_sha256": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "redis.reply_type": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "redis.connection_outcome": present("incomplete"),
                    },
                    pipeline_index=2,
                    witness=["truncated_resp_command"],
                    forbidden_tokens=["secondkey"],
                ),
            ],
        )
    )

    # 8. Malformed RESP
    cases.append(
        scenario(
            "redis_malformed_resp",
            "Malformed RESP framing yields R_MALFORMED_RECORD",
            ["malformed", "not_observed"],
            [wire("c2s", b"*x\r\n$3\r\nGET\r\n", t)],
            [
                obs(
                    "statement",
                    {
                        "redis.resp_version": missing("not_observed", "R_MALFORMED_RECORD"),
                        "redis.command": missing("not_observed", "R_MALFORMED_RECORD"),
                        "redis.connection_outcome": missing("not_observed", "R_MALFORMED_RECORD"),
                    },
                    witness=["malformed_resp_array_header"],
                )
            ],
        )
    )

    # 9. Unknown reply type
    cases.append(
        scenario(
            "redis_unknown_reply_type_enum",
            "Unknown RESP3 reply type byte yields not_observed + R_FIELD_ENUM_UNKNOWN",
            ["unknown_enum", "not_observed"],
            [
                wire("c2s", resp_command(b"PING"), t),
                wire("s2c", b"?unknown\r\n", t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("PING"),
                        "redis.reply_type": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                    },
                    pipeline_index=1,
                    witness=["unknown_resp_type_byte"],
                )
            ],
        )
    )

    # 10. TLS handshake -> encrypted blind
    cases.append(
        scenario(
            "redis_tls_detected_encrypted_blind",
            "TLS handshake records prove tls_detected=true and outcome=encrypted; RESP inner content blind",
            ["tls", "encrypted", "present", "not_observed"],
            [
                wire("c2s", TLS_CLIENT, t),
                wire("s2c", TLS_SERVER, t + 1_000),
                wire("c2s", TLS_APP_CIPHERTEXT, t + 2_000),
            ],
            [
                obs(
                    "session",
                    {
                        "redis.tls_detected": present(True),
                        "redis.connection_outcome": present("encrypted"),
                        "redis.resp_version": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "redis.command": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "redis.key_sha256": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "redis.reply_type": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["tls_server_hello"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
        )
    )

    # 11. Port-only negative (no frames, only port metadata)
    port_only = scenario(
        "redis_port_only_no_tls_evidence",
        "Port 6379 alone proves nothing: no present tls_detected/encrypted or ok",
        ["port_only_negative", "not_observed"],
        [],
        [
            obs(
                "session",
                {
                    "redis.tls_detected": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
                    "redis.connection_outcome": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
                    "redis.command": missing("not_observed", "R_ANALYZER_RECORD_MISSING"),
                },
                witness=[],
            )
        ],
    )
    port_only["context"] = {"port": 6379, "port_is_evidence_only": True, "note": "port metadata is not encryption or protocol evidence"}
    cases.append(port_only)

    # 12. No AUTH -> structural absences
    cases.append(
        scenario(
            "redis_no_auth_structural_absent",
            "Clear session with no AUTH has auth_success/error fields absent + structural reason",
            ["absent", "present", "pipeline_index"],
            [
                wire("c2s", resp_command(b"PING"), t),
                wire("s2c", b"+PONG\r\n", t + 1_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "redis.command": present("PING"),
                        "redis.auth_mechanism": present("none"),
                        "redis.auth_success": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.error_code": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.error_phase": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "redis.reply_type": present("simple"),
                        "redis.connection_outcome": present("ok"),
                    },
                    pipeline_index=1,
                    witness=["resp_simple_ok"],
                )
            ],
        )
    )

    for case in cases:
        for observation in case["expected_observations"]:
            if observation["record_kind"] == "statement":
                observation["record_kind"] = "command"

    return {
        "schema": SCHEMA,
        "notice": NOTICE,
        "protocol": "redis",
        "analyzer_component": "xbits/db/redis",
        "source_kind": "synthetic_protocol_frames_unit_test_only",
        "real_pcap_policy": "real pcaps are restricted to /root/xbits-db-real-corpus/restricted/ and are never committed",
        "scenarios": cases,
    }


# ---------------------------------------------------------------------------
# MSSQL / TDS
# ---------------------------------------------------------------------------

TDS_TYPE_PRELOGIN = 0x12
TDS_TYPE_SQL_BATCH = 0x01
TDS_TYPE_RPC = 0x03
TDS_TYPE_RESPONSE = 0x04
TDS_TYPE_LOGIN7 = 0x10
TDS_TYPE_TM = 0x0E

TDS_ENCRYPT_OFF = 0x00
TDS_ENCRYPT_ON = 0x01
TDS_ENCRYPT_NOT_SUP = 0x02
TDS_ENCRYPT_REQ = 0x03


def tds_packet(pkt_type: int, payload: bytes, packet_id: int = 1, status: int = 0x01) -> bytes:
    length = 8 + len(payload)
    return struct.pack(">BBHHBB", pkt_type, status, length, 0, packet_id, 0) + payload


def tds_prelogin(encryption: int, version: bytes = b"\x0f\x00\x07\xd0\x00\x00") -> bytes:
    options = [(0x00, version), (0x01, bytes([encryption]))]
    header_size = sum(5 for _ in options) + 5
    headers = bytearray()
    data = bytearray()
    offset = header_size
    for token, value in options:
        headers += bytes([token]) + struct.pack(">HH", offset, len(value))
        offset += len(value)
        data += value
    headers += b"\xff\x00\x00\x00\x00"
    return bytes(headers + data)


def tds_login7(
    username: str,
    password_plain: str,
    database: str,
    app: str,
    host: str,
    server: str,
    *,
    tds_version: int = 0x74000004,
    integrated_sspi: bytes | None = None,
) -> bytes:
    # TDS Login7 password is obfuscated on the wire; never decoded by parser.
    def obfuscate(raw: bytes) -> bytes:
        return bytes((((b << 4) | (b >> 4)) & 0xFF) ^ 0xA5 for b in raw)

    password = obfuscate(password_plain.encode("utf-8"))
    fields: list[tuple[str, bytes, bool]] = [
        ("host", host.encode("utf-16-le"), False),
        ("username", username.encode("utf-16-le"), False),
        ("password", password, True),
        ("app", app.encode("utf-16-le"), False),
        ("server", server.encode("utf-16-le"), False),
        ("extension", b"", False),
        ("client_int", b"", False),
        ("language", b"", False),
        ("database", database.encode("utf-16-le"), False),
        ("client_id", b"\x00" * 6, True),
        ("sspi", integrated_sspi or b"", True),
        ("attach_db", b"", False),
        ("change_password", b"", False),
    ]
    fixed_size = 94
    offsets: dict[str, tuple[int, int]] = {}
    cursor = fixed_size
    variable = bytearray()
    for name, data, is_bytes in fields:
        if name in ("client_id", "sspi"):
            offsets[name] = (cursor, len(data))
        else:
            offsets[name] = (cursor, len(data) // 2)
            data = data
        variable += data
        cursor += len(data)
    host_off, host_len = offsets["host"]
    user_off, user_len = offsets["username"]
    pw_off, pw_len = offsets["password"]
    app_off, app_len = offsets["app"]
    srv_off, srv_len = offsets["server"]
    ext_off, ext_len = offsets["extension"]
    ci_off, ci_len = offsets["client_int"]
    lang_off, lang_len = offsets["language"]
    db_off, db_len = offsets["database"]
    sspi_off, sspi_len = offsets["sspi"]
    attach_off, attach_len = offsets["attach_db"]
    change_off, change_len = offsets["change_password"]

    option_flags1 = 0x00
    option_flags2 = 0x80 if integrated_sspi is not None else 0x00  # INTEGRATED_SECURITY
    type_flags = 0x00
    option_flags3 = 0x00
    header = bytearray(fixed_size)
    struct.pack_into("<I", header, 0, fixed_size + len(variable))
    struct.pack_into("<I", header, 4, tds_version)
    struct.pack_into("<I", header, 8, 4096)
    struct.pack_into("<I", header, 12, 0x00000007)
    struct.pack_into("<I", header, 16, 1234)
    struct.pack_into("<I", header, 20, 0)
    header[24] = option_flags1
    header[25] = option_flags2
    header[26] = type_flags
    header[27] = option_flags3
    struct.pack_into("<i", header, 28, 0)
    struct.pack_into("<I", header, 32, 0x00000409)
    for off_val, len_val, base in (
        (host_off, host_len, 36),
        (user_off, user_len, 40),
        (pw_off, pw_len, 44),
        (app_off, app_len, 48),
        (srv_off, srv_len, 52),
        (ext_off, ext_len, 56),
        (ci_off, ci_len, 60),
        (lang_off, lang_len, 64),
        (db_off, db_len, 68),
    ):
        struct.pack_into("<HH", header, base, off_val, len_val)
    header[72:78] = b"\x00" * 6
    struct.pack_into("<HH", header, 78, sspi_off, sspi_len if integrated_sspi is None else len(integrated_sspi) & 0xFFFF)
    struct.pack_into("<HH", header, 82, attach_off, attach_len)
    struct.pack_into("<HH", header, 86, change_off, change_len)
    struct.pack_into("<I", header, 90, 0)
    return bytes(header) + bytes(variable)


def tds_all_headers(tx_desc: int = 1) -> bytes:
    # Total length (22), transaction descriptor header (length 18, type 2),
    # transaction descriptor (8 bytes), outstanding requests (4 bytes).
    return (
        struct.pack("<I", 22)
        + struct.pack("<I", 18)
        + struct.pack("<H", 0x0002)
        + struct.pack("<Q", tx_desc)
        + struct.pack("<I", 0)
    )


def tds_sql_batch(sql: str) -> bytes:
    return tds_all_headers() + sql.encode("utf-16-le")


def tds_rpc(proc_name: str, *, proc_id: tuple[int, int] | None = None, param_bytes: bytes = b"") -> bytes:
    payload = bytearray(tds_all_headers())
    if proc_id is not None and not proc_name:
        payload += b"\xff\xff" + struct.pack("<H", proc_id[0] and 0 or 0)
        # Explicit unmapped ProcID form: two-byte 0xFFFF marker + uint16 ProcID.
        payload = bytearray(tds_all_headers()) + b"\xff\xff" + struct.pack("<H", proc_id[0])
    else:
        encoded = proc_name.encode("utf-16-le")
        char_len = len(proc_name)
        if char_len <= 255:
            payload += bytes([char_len])
        else:
            payload += b"\xff" + struct.pack("<H", char_len)
        payload += encoded
    payload += struct.pack("<H", 0)  # option flags
    payload += param_bytes
    return bytes(payload)


def tds_done(status: int = 0x0000, curcmd: int = 0, rowcount: int = 0) -> bytes:
    return b"\xfd" + struct.pack("<HHI", status, curcmd, rowcount)


def tds_error_token(number: int, state: int, severity: int, message: str, line: int, server: str = "sqlsrv", proc: str = "") -> bytes:
    msg_utf16 = message.encode("utf-16-le")
    srv_utf16 = server.encode("utf-16-le")
    proc_utf16 = proc.encode("utf-16-le")
    body = (
        struct.pack("<IBB", number, state, severity)
        + struct.pack("<H", len(message))
        + msg_utf16
        + bytes([len(server)])
        + srv_utf16
        + bytes([len(proc)])
        + proc_utf16
        + struct.pack("<I", line)
    )
    return b"\xaa" + struct.pack("<H", len(body)) + body


def tds_login_ack(prog_name: str = "Microsoft SQL Server") -> bytes:
    prog_utf16 = prog_name.encode("utf-16-le")
    body = b"\x01" + struct.pack(">I", 0x74000004) + bytes([len(prog_name)]) + prog_utf16
    return b"\xad" + struct.pack("<H", len(body)) + body


def tds_colmetadata(column_names: list[str]) -> bytes:
    out = bytearray(b"\x81" + struct.pack("<H", len(column_names)))
    for name in column_names:
        encoded = name.encode("utf-16-le")
        out += struct.pack("<IHB", 0, 0, 0x38)  # INT4
        out += bytes([len(name)]) + encoded
    return bytes(out)


def tds_row(values: list[int]) -> bytes:
    out = bytearray(b"\xd1")
    for value in values:
        out += struct.pack("<i", value)
    return bytes(out)


def tds_resultset(columns: list[str], rows: list[list[int]], done_status: int = 0x0010) -> bytes:
    out = bytearray(tds_colmetadata(columns))
    for row in rows:
        out += tds_row(row)
    out += tds_done(done_status, rowcount=len(rows))
    return bytes(out)


def build_mssql() -> dict[str, Any]:
    t = TS0
    cases: list[dict[str, Any]] = []
    sentinel_pw = SPFX + "MSSQL_PASSWORD"
    sentinel_sql_lit = SPFX + "MSSQL_SQL_LITERAL"
    sentinel_table = SPFX + "MSSQL_TABLE"
    sentinel_err = f"Invalid object name '{sentinel_table}' {sentinel_sql_lit}"
    sentinel_auth = SPFX + "MSSQL_AUTH_SSPI"

    # 1. PreLogin plaintext + SQL auth Login7 + SQLBatch + resultset
    sql = f"SELECT id FROM dbo.accounts WHERE name = N'{sentinel_sql_lit}' AND id = 42"
    sql_norm = sql_template_fields(sql)
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_REQ)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", sentinel_pw, "master", "sqlcmd", "clienthost", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_SQL_BATCH, tds_sql_batch(sql)), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_resultset(["id"], [[1]])), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_prelogin_login7_sqlbatch",
            "PreLogin plaintext + Login7 SQL auth (password dropped) + SQLBatch UTF-16LE + resultset",
            ["prelogin", "login7", "sqlbatch", "present", "statement_index", "resultset_index"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.tds_version": present("7.4"),
                        "mssql.prelogin_encryption": present("ENCRYPT_REQ"),
                        "mssql.auth_mechanism": present("sql"),
                        "mssql.username": present("sa"),
                        "mssql.database": present("master"),
                        "mssql.client_hostname": present("clienthost"),
                        "mssql.program_name": present("sqlcmd"),
                        "mssql.auth_success": present(True),
                        "mssql.tls_negotiated": present(False),
                        "mssql.session_encryption": present("none"),
                        "mssql.connection_outcome": present("ok"),
                    },
                    witness=["prelogin_plaintext", "login7_plaintext", "login_ack"],
                    forbidden_tokens=[sentinel_pw],
                ),
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("sql_batch"),
                        "mssql.statement_index": present(1),
                        "mssql.sql_template": present(sql_norm["sql_template"].value),
                        "mssql.sql_sha256": present(sql_norm["sql_sha256"].value),
                        "mssql.sql_class": present("select"),
                        "mssql.resultset_index": present(1),
                        "mssql.result_column_count": present(1),
                        "mssql.done_rowcount": present(1),
                        "mssql.done_status_flags": present(0x0010),
                        "mssql.raw_sql_ref": missing("not_applicable", "R_FIELD_NOT_APPLICABLE"),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["tds_sql_batch_0x01", "tds_colmetadata", "tds_done"],
                    forbidden_tokens=[sentinel_sql_lit, sql],
                ),
            ],
        )
    )

    # 2. NTLM login: username decode unsupported but mechanism/auth_success present
    ntlm_blob = b"NTLMSSP\x00" + sentinel_auth.encode()
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("", sentinel_pw, "master", "app", "host", "sqlsrv", integrated_sspi=ntlm_blob)), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
    ]
    cases.append(
        scenario(
            "mssql_ntlm_username_decode_unsupported",
            "NTLM Login7: username not_observed+R_FIELD_DECODE_UNSUPPORTED; auth_mechanism/auth_success still present",
            ["login7", "ntlm", "not_observed", "present"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.auth_mechanism": present("ntlm"),
                        "mssql.auth_success": present(True),
                        "mssql.username": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                        "mssql.database": present("master"),
                        "mssql.connection_outcome": present("ok"),
                    },
                    witness=["login7_integrated_security_sspi", "login_ack"],
                    forbidden_tokens=[sentinel_auth],
                )
            ],
        )
    )

    # 3. Kerberos login
    krb_blob = b"KRB_AP_REQ\x00" + sentinel_auth.encode()
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("", sentinel_pw, "master", "app", "host", "sqlsrv", integrated_sspi=krb_blob)), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
    ]
    cases.append(
        scenario(
            "mssql_kerberos_username_decode_unsupported",
            "Kerberos Login7: username not_observed+R_FIELD_DECODE_UNSUPPORTED; auth fields still present",
            ["login7", "kerberos", "not_observed", "present"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.auth_mechanism": present("kerberos"),
                        "mssql.auth_success": present(True),
                        "mssql.username": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                        "mssql.connection_outcome": present("ok"),
                    },
                    witness=["login7_integrated_security_sspi", "login_ack"],
                    forbidden_tokens=[sentinel_auth],
                )
            ],
        )
    )

    # 4. Login failure ERROR severity/state/line
    login_err = tds_error_token(18456, 1, 14, f"Login failed {sentinel_pw}", 4060, server="sqlsrv")
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", sentinel_pw, "master", "sqlcmd", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, login_err + tds_done(0x0002)), t + 3_000),
    ]
    cases.append(
        scenario(
            "mssql_login_error_severity_state_line",
            "ERROR token exposes number/severity/state/line + message hash only; auth_failed outcome",
            ["login7", "error", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.error_number": present(18456),
                        "mssql.error_severity": present(14),
                        "mssql.error_state": present(1),
                        "mssql.error_line": present(4060),
                        "mssql.error_phase": present("auth"),
                        "mssql.error_message_sha256": present(sha256_utf16le(f"Login failed {sentinel_pw}")),
                        "mssql.auth_success": present(False),
                        "mssql.connection_outcome": present("auth_failed"),
                    },
                    witness=["tds_error_token_0xAA"],
                    forbidden_tokens=[sentinel_pw, f"Login failed {sentinel_pw}"],
                )
            ],

        )
    )

    # 5. SQLBatch error ORA-like error
    sql_err_text = f"SELECT * FROM users WHERE name = N'{sentinel_sql_lit}'"
    sql_err_norm = sql_template_fields(sql_err_text)
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "sqlcmd", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_SQL_BATCH, tds_sql_batch(sql_err_text)), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_error_token(208, 1, 16, sentinel_err, 7) + tds_done(0x0002)), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_sqlbatch_error_token",
            "SQLBatch ERROR token keeps number/severity/state/line and message hash; raw SQL/error dropped",
            ["sqlbatch", "error", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("sql_batch"),
                        "mssql.statement_index": present(1),
                        "mssql.sql_template": present(sql_err_norm["sql_template"].value),
                        "mssql.sql_sha256": present(sql_err_norm["sql_sha256"].value),
                        "mssql.error_number": present(208),
                        "mssql.error_severity": present(16),
                        "mssql.error_state": present(1),
                        "mssql.error_line": present(7),
                        "mssql.error_phase": present("statement"),
                        "mssql.error_message_sha256": present(sha256_utf16le(sentinel_err)),
                        "mssql.connection_outcome": present("error"),
                    },
                    statement_index=1,
                    witness=["tds_sql_batch_0x01", "tds_error_token_0xAA"],
                    forbidden_tokens=[sentinel_sql_lit, sentinel_table, sentinel_err],
                )
            ],

        )
    )

    # 6. RPC sp_executesql + xp_cmdshell + long proc name truncation
    proc_sp = "sp_executesql"
    proc_sp_norm = proc_name_v1(proc_sp)
    proc_xp = "xp_cmdshell"
    proc_xp_norm = proc_name_v1(proc_xp)
    proc_long = "XBITS_PROC_" + ("A" * 300)
    proc_long_norm = proc_name_v1(proc_long)
    param_sentinel = ("sentinel_param_value_" + sentinel_sql_lit).encode("utf-8")
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "app", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_RPC, tds_rpc(proc_sp, param_bytes=param_sentinel)), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_resultset(["id"], [[1]])), t + 5_000),
        wire("c2s", tds_packet(TDS_TYPE_RPC, tds_rpc(proc_xp, param_bytes=b"whoami " + param_sentinel)), t + 6_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_resultset(["out"], [[2]])), t + 7_000),
        wire("c2s", tds_packet(TDS_TYPE_RPC, tds_rpc(proc_long, param_bytes=b"")), t + 8_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_done()), t + 9_000),
    ]
    cases.append(
        scenario(
            "mssql_rpc_proc_name_truncation_hash",
            "TDS RPC Request exposes proc-name-v1 (<=256 code points) + SHA-256; parameter values dropped",
            ["rpc", "present", "statement_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("rpc"),
                        "mssql.statement_index": present(1),
                        "mssql.rpc_proc_name": present(proc_sp_norm.value),
                        "mssql.rpc_proc_name_sha256": present(sha256_text(proc_sp_norm.value)),
                        "mssql.sql_template": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                        "mssql.sql_sha256": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                    },
                    statement_index=1,
                    witness=["tds_rpc_0x03", "proc_name_utf16le"],
                    forbidden_tokens=[param_sentinel.decode("utf-8", "ignore"), sentinel_sql_lit],
                ),
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("rpc"),
                        "mssql.statement_index": present(2),
                        "mssql.rpc_proc_name": present(proc_xp_norm.value),
                        "mssql.rpc_proc_name_sha256": present(sha256_text(proc_xp_norm.value)),
                    },
                    statement_index=2,
                    witness=["tds_rpc_0x03", "proc_name_utf16le"],
                    forbidden_tokens=[param_sentinel.decode("utf-8", "ignore")],
                ),
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("rpc"),
                        "mssql.statement_index": present(3),
                        "mssql.rpc_proc_name": present(proc_long_norm.value),
                        "mssql.rpc_proc_name_sha256": present(sha256_text(proc_long_norm.value)),
                    },
                    statement_index=3,
                    witness=["tds_rpc_0x03", "proc_name_truncated_256"],
                    forbidden_tokens=[proc_long],
                ),
            ],
        )
    )

    # 7. RPC unmapped ProcID -> R_FIELD_DECODE_UNSUPPORTED
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "app", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_RPC, tds_rpc("", proc_id=(999, 0))), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_done()), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_rpc_procid_unmapped",
            "RPC ProcID without frozen name mapping -> not_observed + R_FIELD_DECODE_UNSUPPORTED",
            ["rpc", "not_observed"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("rpc"),
                        "mssql.statement_index": present(1),
                        "mssql.rpc_proc_name": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                        "mssql.rpc_proc_name_sha256": missing("not_observed", "R_FIELD_DECODE_UNSUPPORTED"),
                    },
                    statement_index=1,
                    witness=["tds_rpc_procid_only"],
                )
            ],
        )
    )

    # 8. Multi-resultset and multi-statement
    multi_response = (
        tds_resultset(["id"], [[1]], done_status=0x0011)
        + tds_resultset(["name"], [[2], [3]], done_status=0x0010)
    )
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "app", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_SQL_BATCH, tds_sql_batch("SELECT 1; SELECT 2")), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, multi_response), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_multi_resultset_statement_indices",
            "DONE(DONE_MORE) boundaries keep (statement_index, resultset_index) separate, no aggregation",
            ["sqlbatch", "multi_resultset", "multi_statement", "statement_index", "resultset_index", "present"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("sql_batch"),
                        "mssql.statement_index": present(1),
                        "mssql.resultset_index": present(1),
                        "mssql.result_column_count": present(1),
                        "mssql.done_rowcount": present(1),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["tds_done_more_boundary"],
                ),
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("sql_batch"),
                        "mssql.statement_index": present(1),
                        "mssql.resultset_index": present(2),
                        "mssql.result_column_count": present(1),
                        "mssql.done_rowcount": present(2),
                    },
                    statement_index=1,
                    resultset_index=2,
                    witness=["tds_done_final_boundary"],
                ),
                obs(
                    "statement",
                    {
                        "mssql.statement_index": present(2),
                        "mssql.sql_template": present("SELECT ?"),
                        "mssql.sql_sha256": present(sha256_text("SELECT ?")),
                    },
                    statement_index=2,
                    witness=["sql_batch_multi_statement_done_aligned"],
                ),
            ],
        )
    )

    # 9. TDS 7.4 TLS login_only: prelogin plaintext preserved, login payload blind
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_ON)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_ON)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, TLS_CLIENT), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, TLS_SERVER), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, TLS_APP_CIPHERTEXT), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, TLS_APP_CIPHERTEXT), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_tds74_tls_login_only_encrypted",
            "TDS 7.4 PreLogin plaintext + TLS handshake proves tls_negotiated/login_only; login fields blind",
            ["prelogin", "tls", "encrypted", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.tds_version": present("7.4"),
                        "mssql.prelogin_encryption": present("ENCRYPT_ON"),
                        "mssql.tls_negotiated": present(True),
                        "mssql.session_encryption": present("login_only"),
                        "mssql.connection_outcome": present("encrypted"),
                        "mssql.auth_mechanism": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mssql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mssql.database": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["prelogin_plaintext", "tls_server_hello"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
        )
    )

    # 10. TDS 8 strict TLS first: no plaintext prelogin
    frames = [
        wire("c2s", TLS_CLIENT, t),
        wire("s2c", TLS_SERVER, t + 1_000),
        wire("c2s", TLS_APP_CIPHERTEXT, t + 2_000),
    ]
    cases.append(
        scenario(
            "mssql_tds8_strict_tls_first",
            "TDS 8 strict TLS has no plaintext PreLogin; handshake proves full encryption and prelogin fields blind",
            ["tls", "tds8", "encrypted", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "mssql.tls_negotiated": present(True),
                        "mssql.session_encryption": present("full"),
                        "mssql.connection_outcome": present("encrypted"),
                        "mssql.tds_version": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mssql.prelogin_encryption": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mssql.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "mssql.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["tls_server_hello_tds8"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
        )
    )

    # 11. Prelogin request only / port-only not encrypted/ok
    cases.append(
        scenario(
            "mssql_prelogin_encrypt_req_only_not_encrypted",
            "PreLogin ENCRYPT_REQ alone does not prove encryption or ok",
            ["prelogin", "truncated", "not_observed"],
            [wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_REQ)), t)],
            [
                obs(
                    "session",
                    {
                        "mssql.prelogin_encryption": present("ENCRYPT_REQ"),
                        "mssql.tls_negotiated": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mssql.connection_outcome": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                    },
                    witness=["prelogin_encrypt_option_only"],
                )
            ],
        )
    )

    # 12. Fragmented TDS Login7
    login7 = tds_login7("sa", sentinel_pw, "master", "sqlcmd", "host", "sqlsrv")
    cases.append(
        scenario(
            "mssql_fragmented_login7_reassembly",
            "TCP-fragmented Login7 reassembles before TDS message parsing",
            ["fragmented", "login7", "present"],
            [
                wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
                wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
                wire("c2s", tds_packet(TDS_TYPE_LOGIN7, login7), t + 2_000, fragments=split_fragments(tds_packet(TDS_TYPE_LOGIN7, login7), [3, 7, 13])),
                wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
            ],
            [
                obs(
                    "session",
                    {
                        "mssql.auth_mechanism": present("sql"),
                        "mssql.username": present("sa"),
                        "mssql.auth_success": present(True),
                    },
                    witness=["tcp_reassembly_complete"],
                    forbidden_tokens=[sentinel_pw],
                )
            ],
        )
    )

    # 13. Truncated TDS packet
    full_batch = tds_packet(TDS_TYPE_SQL_BATCH, tds_sql_batch(sql))
    cases.append(
        scenario(
            "mssql_truncated_tds_packet",
            "Truncated SQLBatch TDS packet yields R_REASSEMBLY_INCOMPLETE",
            ["truncated", "not_observed"],
            [
                wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
                wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
                wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "app", "host", "sqlsrv")), t + 2_000),
                wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
                wire("c2s", full_batch[:-5], t + 4_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "mssql.statement_index": present(1),
                        "mssql.sql_template": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mssql.sql_sha256": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "mssql.connection_outcome": present("incomplete"),
                    },
                    statement_index=1,
                    witness=["truncated_tds_message"],
                )
            ],
        )
    )

    # 14. Malformed TDS header length
    cases.append(
        scenario(
            "mssql_malformed_tds_header",
            "Invalid TDS packet length (<8 or beyond frame) -> R_MALFORMED_RECORD",
            ["malformed", "not_observed"],
            [wire("c2s", b"\x01\x01\x00\x04\x00\x00\x01\x00", t)],
            [
                obs(
                    "session",
                    {
                        "mssql.tds_version": missing("not_observed", "R_MALFORMED_RECORD"),
                        "mssql.connection_outcome": missing("not_observed", "R_MALFORMED_RECORD"),
                    },
                    witness=["malformed_tds_length"],
                )
            ],
        )
    )

    # 15. Unknown enum error_phase / prelogin encryption byte
    cases.append(
        scenario(
            "mssql_unknown_enum_not_present",
            "Unknown prelogin encryption byte / error_phase yields R_FIELD_ENUM_UNKNOWN, never 'unknown'",
            ["unknown_enum", "not_observed"],
            [
                wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(0x7F)), t),
            ],
            [
                obs(
                    "session",
                    {
                        "mssql.prelogin_encryption": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                        "mssql.error_phase": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                    },
                    witness=["unknown_prelogin_encryption_byte"],
                )
            ],
        )
    )

    # 16. No result set structural absence
    frames = [
        wire("c2s", tds_packet(TDS_TYPE_PRELOGIN, tds_prelogin(TDS_ENCRYPT_OFF)), t),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_prelogin(TDS_ENCRYPT_OFF)), t + 1_000),
        wire("c2s", tds_packet(TDS_TYPE_LOGIN7, tds_login7("sa", "pw", "master", "app", "host", "sqlsrv")), t + 2_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_login_ack() + tds_done()), t + 3_000),
        wire("c2s", tds_packet(TDS_TYPE_SQL_BATCH, tds_sql_batch("SET NOCOUNT ON")), t + 4_000),
        wire("s2c", tds_packet(TDS_TYPE_RESPONSE, tds_done()), t + 5_000),
    ]
    cases.append(
        scenario(
            "mssql_no_resultset_structurally_absent",
            "Response with no COLMETADATA proves resultset_index/result_column_count structurally absent",
            ["sqlbatch", "absent", "statement_index", "resultset_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "mssql.tds_packet_type": present("sql_batch"),
                        "mssql.statement_index": present(1),
                        "mssql.resultset_index": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mssql.result_column_count": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mssql.error_number": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mssql.error_severity": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mssql.error_state": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "mssql.error_line": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                    },
                    statement_index=1,
                    witness=["tds_done_no_colmetadata"],
                )
            ],
        )
    )

    # 17. Analyzer unavailable scenario (only for not-deployed/disabled/crashed)
    blind = scenario(
        "mssql_analyzer_unavailable_blind",
        "Analyzer not deployed/disabled/crashed -> all fields not_observed + R_ANALYZER_UNAVAILABLE",
        ["analyzer_unavailable", "not_observed"],
        [],
        [
            obs(
                "session",
                {
                    "mssql.tds_version": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                    "mssql.connection_outcome": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                    "mssql.username": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                },
                witness=["analyzer_component_absent_or_crashed"],
            )
        ],
    )
    blind["context"] = {"analyzer_available": False, "cause": "component_not_deployed_or_crashed"}
    cases.append(blind)

    return {
        "schema": SCHEMA,
        "notice": NOTICE,
        "protocol": "mssql",
        "analyzer_component": "xbits/db/mssql",
        "source_kind": "synthetic_protocol_frames_unit_test_only",
        "real_pcap_policy": "real pcaps are restricted to /root/xbits-db-real-corpus/restricted/ and are never committed",
        "scenarios": cases,
    }


# ---------------------------------------------------------------------------
# Oracle / TNS / TTC (synthetic TTC skeleton; parser unit-test fixtures only)
# ---------------------------------------------------------------------------

TNS_TYPE_CONNECT = 1
TNS_TYPE_ACCEPT = 2
TNS_TYPE_REFUSE = 4
TNS_TYPE_DATA = 6
TNS_TYPE_NULL = 7
TNS_TYPE_RESEND = 11


def tns_packet(pkt_type: int, payload: bytes) -> bytes:
    return struct.pack(">HHBBH", 8 + len(payload), 0, pkt_type, 0, 0) + payload


def tns_connect(connect_data: str) -> bytes:
    data = connect_data.encode("utf-8")
    header = (
        struct.pack(">HHHHHHHHHH", 0x0139, 0x0139, 0, 8192, 8192, 0, 0, len(data), 74, 0)
        + b"\x00"
        + b"\x00" * 45
    )
    assert len(header) == 66
    return tns_packet(TNS_TYPE_CONNECT, header + data)


def tns_accept(connect_data: str = "") -> bytes:
    data = connect_data.encode("utf-8")
    header = struct.pack(">HHHHHHHH", 0x0139, 0x0139, 0, 8192, 8192, 0, len(data), 26)
    return tns_packet(TNS_TYPE_ACCEPT, header + data)


def ttc_message(msg_type: int, tlvs: list[tuple[bytes, bytes]]) -> bytes:
    body = b"".join(tag + struct.pack(">H", len(value)) + value for tag, value in tlvs)
    return b"TTC\x01" + bytes([msg_type]) + struct.pack(">H", len(body)) + body


def ttc_payload(msg_type: int, tlvs: list[tuple[bytes, bytes]]) -> bytes:
    return b"\x00\x00" + ttc_message(msg_type, tlvs)


def tds_like_error_payload(message: str) -> str:
    return message


def build_oracle() -> dict[str, Any]:
    t = TS0
    cases: list[dict[str, Any]] = []
    sentinel_pw = SPFX + "ORACLE_PASSWORD"
    sentinel_sql_lit = SPFX + "ORACLE_SQL_LITERAL"
    sentinel_table = SPFX + "ORACLE_TABLE"
    sentinel_row = SPFX + "ORACLE_ROW_VALUE"
    sentinel_err = f"ORA-00942: table or view does not exist {sentinel_table} {sentinel_sql_lit}"
    sentinel_auth_err = f"ORA-01017: invalid credential {sentinel_pw}"

    connect_desc = (
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=1521))"
        "(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(SID=ORCL)(PROGRAM=sqlplus)"
        "(TERMINAL=xterm)(MACHINE=clienthost)))"
    )
    login_msg = ttc_payload(
        0x05,
        [
            (b"USER", b"SCOTT"),
            (b"AUTH", b"password"),
            (b"PASS", sentinel_pw.encode()),
        ],
    )
    auth_ok_msg = ttc_payload(0x06, [(b"AUTH", b"ok"), (b"SERVER", b"21.3.0.0.0")])

    # 1. TNS CONNECT/ACCEPT + TTC login/auth success
    frames = [
        wire("c2s", tns_connect(connect_desc), t),
        wire("s2c", tns_accept(), t + 1_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, auth_ok_msg), t + 3_000),
    ]
    cases.append(
        scenario(
            "oracle_tns_connect_accept_auth_success",
            "TNS CONNECT/ACCEPT descriptor fields + TTC login (password dropped) auth success",
            ["tns_connect", "accept", "auth", "present", "not_observed"],
            frames,
            [
                obs(
                    "session",
                    {
                        "oracle.command_code": present(1),
                        "oracle.service_name": present("ORCLPDB1"),
                        "oracle.sid": present("ORCL"),
                        "oracle.client_program": present("sqlplus"),
                        "oracle.terminal": present("xterm"),
                        "oracle.client_machine": present("clienthost"),
                        "oracle.username": present("SCOTT"),
                        "oracle.auth_mechanism": present("password"),
                        "oracle.auth_success": present(True),
                        "oracle.native_encryption": present(False),
                        "oracle.tls_negotiated": present(False),
                        "oracle.server_version": present("21.3.0.0.0"),
                        "oracle.connection_outcome": present("ok"),
                    },
                    witness=["tns_connect_descriptor_plaintext", "ttc_login", "ttc_auth_ok"],
                    forbidden_tokens=[sentinel_pw],
                )
            ],
            notes="Upper TTC layer is a synthetic public-format skeleton for parser unit tests; not real Oracle 21c capture evidence.",
        )
    )

    # 2. TTC execute SELECT + fetch rows
    sql = f"SELECT id FROM hr.employees WHERE name = '{sentinel_sql_lit}' AND id = 42"
    sql_norm = sql_template_fields(sql)
    exec_msg = ttc_payload(
        0x03,
        [
            (b"KIND", b"sql"),
            (b"SQL", sql.encode()),
            (b"STMT", b"1"),
        ],
    )
    exec_ack = ttc_payload(0x06, [(b"ROWS", b"0"), (b"COLS", b"1"), (b"STATUS", b"execute_ok")])
    fetch_msg = ttc_payload(0x04, [(b"CURSOR", b"1")])
    fetch_reply = ttc_payload(
        0x06,
        [
            (b"ROWS", b"2"),
            (b"COLS", b"1"),
            (b"ROW", (sentinel_row + "1").encode()),
            (b"ROW", (sentinel_row + "2").encode()),
            (b"STATUS", b"fetch_eof"),
        ],
    )
    frames = [
        wire("c2s", tns_connect(connect_desc), t),
        wire("s2c", tns_accept(), t + 1_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, auth_ok_msg), t + 3_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, exec_msg), t + 4_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, exec_ack), t + 5_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, fetch_msg), t + 6_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, fetch_reply), t + 7_000),
    ]
    cases.append(
        scenario(
            "oracle_ttc_execute_fetch_row_count",
            "TTC execute/fetch exposes sql_template/sql_sha256, statement/resultset indices and row count only",
            ["ttc_execute", "fetch", "present", "statement_index", "resultset_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "oracle.statement_index": present(1),
                        "oracle.statement_kind": present("sql"),
                        "oracle.sql_class": present("select"),
                        "oracle.sql_template": present(sql_norm["sql_template"].value),
                        "oracle.sql_sha256": present(sql_norm["sql_sha256"].value),
                        "oracle.resultset_index": present(1),
                        "oracle.row_count": present(2),
                        "oracle.connection_outcome": present("ok"),
                    },
                    statement_index=1,
                    resultset_index=1,
                    witness=["ttc_execute_0x03", "ttc_fetch_0x04", "ttc_cursor_rows"],
                    forbidden_tokens=[sentinel_sql_lit, sentinel_row, sql],
                )
            ],
        )
    )

    # 3. PL/SQL block and procedure call, multi statements
    plsql = "BEGIN dbms_output.put_line('" + sentinel_sql_lit + "'); END;"
    call = "BEGIN hr.pkg.proc(:1); END;"
    plsql_norm = sql_template_fields(plsql)
    call_norm = sql_template_fields(call)
    frames = [
        wire("c2s", tns_connect(connect_desc), t),
        wire("s2c", tns_accept(), t + 1_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, auth_ok_msg), t + 3_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, ttc_payload(0x03, [(b"KIND", b"plsql"), (b"SQL", plsql.encode())])), t + 4_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x06, [(b"STATUS", b"execute_ok")])), t + 5_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, ttc_payload(0x03, [(b"KIND", b"call"), (b"SQL", call.encode())])), t + 6_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x06, [(b"STATUS", b"execute_ok")])), t + 7_000),
    ]
    cases.append(
        scenario(
            "oracle_plsql_block_and_call_statement_kinds",
            "PL/SQL block and procedure call each increment statement_index; no result set is structurally absent",
            ["ttc_execute", "plsql", "multi_statement", "statement_index", "absent"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "oracle.statement_index": present(1),
                        "oracle.statement_kind": present("plsql"),
                        "oracle.sql_class": present("plsql"),
                        "oracle.sql_template": present(plsql_norm["sql_template"].value),
                        "oracle.sql_sha256": present(plsql_norm["sql_sha256"].value),
                        "oracle.resultset_index": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                        "oracle.error_phase": missing("absent", "R_FIELD_STRUCTURALLY_ABSENT"),
                    },
                    statement_index=1,
                    witness=["ttc_execute_plsql"],
                    forbidden_tokens=[sentinel_sql_lit],
                ),
                obs(
                    "statement",
                    {
                        "oracle.statement_index": present(2),
                        "oracle.statement_kind": present("call"),
                        "oracle.sql_class": present("call"),
                        "oracle.sql_template": present(call_norm["sql_template"].value),
                        "oracle.sql_sha256": present(call_norm["sql_sha256"].value),
                    },
                    statement_index=2,
                    witness=["ttc_execute_call"],
                ),
            ],
        )
    )

    # 4. ORA-00942 statement error
    frames = [
        wire("c2s", tns_connect(connect_desc), t),
        wire("s2c", tns_accept(), t + 1_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, auth_ok_msg), t + 3_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, ttc_payload(0x03, [(b"KIND", b"sql"), (b"SQL", (f"SELECT * FROM {sentinel_table}").encode())])), t + 4_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x07, [(b"CODE", b"ORA-00942"), (b"MSG", sentinel_err.encode())])), t + 5_000),
    ]
    cases.append(
        scenario(
            "oracle_ora_00942_error_hash_only",
            "TTC ORA-00942 error keeps code/phase and message SHA-256 only",
            ["ora_error", "ttc_execute", "error", "present", "statement_index"],
            frames,
            [
                obs(
                    "statement",
                    {
                        "oracle.statement_index": present(1),
                        "oracle.statement_kind": present("sql"),
                        "oracle.sql_class": present("select"),
                        "oracle.error_code": present("ORA-00942"),
                        "oracle.error_phase": present("statement"),
                        "oracle.error_message_sha256": present(sha256_text(sentinel_err)),
                        "oracle.connection_outcome": present("error"),
                    },
                    statement_index=1,
                    witness=["ttc_error_0x07"],
                    forbidden_tokens=[sentinel_sql_lit, sentinel_table, sentinel_err],
                )
            ],
        )
    )

    # 5. ORA-01017 auth error
    frames = [
        wire("c2s", tns_connect(connect_desc), t),
        wire("s2c", tns_accept(), t + 1_000),
        wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
        wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x07, [(b"CODE", b"ORA-01017"), (b"MSG", sentinel_auth_err.encode())])), t + 3_000),
    ]
    cases.append(
        scenario(
            "oracle_ora_01017_auth_failed",
            "TTC ORA-01017 maps to auth_failed; credential/error text never emitted",
            ["ora_error", "auth", "error", "present"],
            frames,
            [
                obs(
                    "session",
                    {
                        "oracle.username": present("SCOTT"),
                        "oracle.auth_success": present(False),
                        "oracle.error_code": present("ORA-01017"),
                        "oracle.error_phase": present("auth"),
                        "oracle.error_message_sha256": present(sha256_text(sentinel_auth_err)),
                        "oracle.connection_outcome": present("auth_failed"),
                    },
                    witness=["ttc_auth_error_0x07"],
                    forbidden_tokens=[sentinel_pw, sentinel_auth_err],
                )
            ],
        )
    )

    # 6. Native encryption negotiation -> encrypted blind, outer fields preserved
    enc_desc = (
        "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=127.0.0.1)(PORT=1521))"
        "(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(SID=ORCL)(USER=SCOTT)"
        "(PROGRAM=sqlplus)(TERMINAL=xterm)(MACHINE=clienthost)))"
    )
    enc_connect = ttc_payload(0x08, [(b"ENCRYPTION", b"ACCEPTED"), (b"ALGORITHM", b"AES256")])
    cases.append(
        scenario(
            "oracle_native_encryption_blind",
            "TNS native encryption negotiation proves native_encryption=true; inner auth/SQL blind R_ENCRYPTED_CONTENT",
            ["native_encryption", "encrypted", "present", "not_observed"],
            [
                wire("c2s", tns_connect(enc_desc), t),
                wire("s2c", tns_accept(), t + 1_000),
                wire("c2s", tns_packet(TNS_TYPE_DATA, enc_connect), t + 2_000),
                wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x08, [(b"ENCRYPTION", b"ACCEPTED")])), t + 3_000),
                wire("c2s", tns_packet(TNS_TYPE_DATA, TLS_APP_CIPHERTEXT), t + 4_000),
            ],
            [
                obs(
                    "session",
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
                    forbidden_tokens=[sentinel_pw, "ENCBLIND"],
                )
            ],
            notes="Synthetic TTC negotiation token; real Oracle 21c native encryption must be verified from restricted capture.",
        )
    )

    # 7. TCPS (TLS first) -> encrypted blind
    cases.append(
        scenario(
            "oracle_tcps_tls_first_encrypted",
            "TCPS TLS handshake proves tls_negotiated=true; TNS/TTC inner fields blind and outcome encrypted",
            ["tcps", "tls", "encrypted", "present", "not_observed"],
            [
                wire("c2s", TLS_CLIENT, t),
                wire("s2c", TLS_SERVER, t + 1_000),
                wire("c2s", TLS_APP_CIPHERTEXT, t + 2_000),
            ],
            [
                obs(
                    "session",
                    {
                        "oracle.tls_negotiated": present(True),
                        "oracle.connection_outcome": present("encrypted"),
                        "oracle.native_encryption": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "oracle.command_code": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "oracle.service_name": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "oracle.username": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                        "oracle.sql_template": missing("not_observed", "R_ENCRYPTED_CONTENT"),
                    },
                    witness=["tls_server_hello_tcps"],
                    forbidden_tokens=["ENCBLIND"],
                )
            ],
            notes="TCPS fixture is a parser blind-spot unit fixture; Oracle 21c TCPS availability is tracked separately.",
        )
    )

    # 8. Fragmented TNS DATA reassembly
    full_connect = tns_connect(connect_desc)
    cases.append(
        scenario(
            "oracle_fragmented_tns_connect_reassembly",
            "TCP-fragmented TNS CONNECT reassembles before TNS header/descriptor parse",
            ["fragmented", "tns_connect", "present"],
            [wire("c2s", full_connect, t, fragments=split_fragments(full_connect, [2, 5, 11]))],
            [
                obs(
                    "session",
                    {
                        "oracle.command_code": present(1),
                        "oracle.service_name": present("ORCLPDB1"),
                        "oracle.sid": present("ORCL"),
                    },
                    witness=["tcp_reassembly_complete"],
                )
            ],
        )
    )

    # 9. Truncated TNS packet
    short_connect = tns_connect(connect_desc)[:20]
    cases.append(
        scenario(
            "oracle_truncated_tns_connect",
            "Truncated TNS packet yields R_REASSEMBLY_INCOMPLETE",
            ["truncated", "not_observed"],
            [wire("c2s", short_connect, t)],
            [
                obs(
                    "session",
                    {
                        "oracle.command_code": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "oracle.service_name": missing("not_observed", "R_REASSEMBLY_INCOMPLETE"),
                        "oracle.connection_outcome": present("incomplete"),
                    },
                    witness=["truncated_tns_packet_length"],
                )
            ],
        )
    )

    # 10. Malformed TNS header length
    cases.append(
        scenario(
            "oracle_malformed_tns_length",
            "TNS header length smaller than 8 / invalid packet -> R_MALFORMED_RECORD",
            ["malformed", "not_observed"],
            [wire("c2s", b"\x00\x04\x00\x00\x01\x00\x00\x00", t)],
            [
                obs(
                    "session",
                    {
                        "oracle.command_code": missing("not_observed", "R_MALFORMED_RECORD"),
                        "oracle.connection_outcome": missing("not_observed", "R_MALFORMED_RECORD"),
                    },
                    witness=["malformed_tns_length"],
                )
            ],
        )
    )

    # 11. Unknown enum sql_class/error_phase
    cases.append(
        scenario(
            "oracle_unknown_enum_not_present",
            "Unknown TTC sql_class/error_phase yields R_FIELD_ENUM_UNKNOWN, never present 'unknown'",
            ["unknown_enum", "ttc_execute", "not_observed"],
            [
                wire("c2s", tns_connect(connect_desc), t),
                wire("s2c", tns_accept(), t + 1_000),
                wire("c2s", tns_packet(TNS_TYPE_DATA, login_msg), t + 2_000),
                wire("s2c", tns_packet(TNS_TYPE_DATA, auth_ok_msg), t + 3_000),
                wire("c2s", tns_packet(TNS_TYPE_DATA, ttc_payload(0x03, [(b"KIND", b"sql"), (b"SQL", b"VACUUM UNKNOWN"), (b"CLASS", b"unknown")])), t + 4_000),
                wire("s2c", tns_packet(TNS_TYPE_DATA, ttc_payload(0x06, [(b"STATUS", b"execute_ok")])), t + 5_000),
            ],
            [
                obs(
                    "statement",
                    {
                        "oracle.statement_index": present(1),
                        "oracle.sql_class": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                        "oracle.error_phase": missing("not_observed", "R_FIELD_ENUM_UNKNOWN"),
                    },
                    statement_index=1,
                    witness=["unknown_ttc_enum_token"],
                )
            ],
        )
    )

    # 12. Pre-delivery analyzer unavailable (all oracle.* fixed blind)
    blind = scenario(
        "oracle_analyzer_unavailable_pre_delivery",
        "Before Oracle parser delivery all oracle.* stay not_observed + R_ANALYZER_UNAVAILABLE even for clear frames",
        ["analyzer_unavailable", "not_observed"],
        [wire("c2s", tns_connect(connect_desc), t)],
        [
            obs(
                "session",
                {
                    "oracle.command_code": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                    "oracle.service_name": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                    "oracle.connection_outcome": missing("not_observed", "R_ANALYZER_UNAVAILABLE"),
                },
                witness=["analyzer_component_not_delivered"],
            )
        ],
    )
    blind["context"] = {
        "analyzer_available": False,
        "cause": "not_deployed_or_disabled_or_crashed",
        "profile_target": "oracle_21c_first_real_corpus_19c_unverified_boundary",
    }
    cases.append(blind)

    return {
        "schema": SCHEMA,
        "notice": NOTICE,
        "protocol": "oracle",
        "analyzer_component": "xbits/db/oracle",
        "source_kind": "synthetic_protocol_frames_unit_test_only",
        "real_pcap_policy": "real pcaps are restricted to /root/xbits-db-real-corpus/restricted/ and are never committed",
        "ttc_skeleton_notice": "Oracle TTC upper-layer bytes are a synthetic development skeleton, not real Oracle 21c evidence.",
        "scenarios": cases,
    }


def main() -> int:
    out_dir = ROOT / "protocol_frames"
    out_dir.mkdir(parents=True, exist_ok=True)
    builders = {
        "postgresql": build_postgresql,
        "mysql": build_mysql,
        "redis": build_redis,
        "mssql": build_mssql,
        "oracle": build_oracle,
    }
    for name, builder in builders.items():
        payload = builder()
        path = out_dir / f"{name}.json"
        path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {path.relative_to(ROOT.parent.parent)} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
