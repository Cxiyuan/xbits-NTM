#!/usr/bin/env python3
"""Fail-closed verifier for the DB v0.7-r4 contract artifacts.

This script intentionally uses only the Python standard library and never
imports production xbits_ntm modules.  It independently checks the approved
bindings, the deterministic three-layer catalog merge, the typed observation
schema, and the published algorithm golden vectors.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Mapping


class VerificationError(AssertionError):
    """Raised when any v0.7-r4 contract invariant fails closed."""


ROOT = Path(__file__).resolve().parents[2]
BASE_REL = Path("src/xbits_ntm/db/field_catalog_v0.7.json")
OVERLAY_REL = Path("src/xbits_ntm/db/field_overlay_v0.7_r4.json")
ALGORITHMS_REL = Path("src/xbits_ntm/db/db_algorithms_v1.json")
SCHEMA_REL = Path("src/xbits_ntm/db/db_observation_v1.schema.json")
COVERAGE_REL = Path("poc/zeek-site/field-coverage-db-v0.7-r4.json")

BASE_SHA = "c64f58dc0365f50db83d7739340dd9ef308a84648c39a076441857d1330a683f"
GATE0_DOC_SHA = "3f8e571eb3091f4ecb4792ab0055d08fd82971948c39378858b5ae92412bb385"
GATE0_INPUTS_SHA = "baa8b7b070b84c57839f4ab13e4d0f9521515812bd52cd2ef062270b00298f39"
GATE0_APPROVAL_SHA = "5a7588dfdc54d5c857d36936150a4165ff8f6254813172c92a701962da72fb95"
V031_SHA = "961ce0619d369024b7292286cfdedf2ba8e417a750982f33aefc84ddcf6c4f55"
V033_SHA = "af77a1c09c781d22029e8805d9c6904656d99191b82b06ecce994060ce917d9b"
V034_SHA = "dc60f67e9dd60722eebf6c06b087c7b2c43b2a7ccedab1d2554e51941f3f1566"
V034_MD_SHA = "aa1947b57c45e66decc30918b7bbf66b56937ef3e4b7c6ce3decc4283edb1c09"
V034_APPROVAL_SHA = "2ea114091b2a90ce432e6afffffc570ef40316f7461a63282e8ec3981b750ded"
TDS_ERROR_DECISION_SHA = "3115bf8a8c5a833d23033a7a8ce91f309c49284cffc51aecd6c1c500ea12d7ad"
ORACLE_FAULT_MULTI_ERROR_DECISION_SHA = "4875ae5dff82f3a491aab8c4e143734d0a8c5b3ec73024df5c46d73a1bc76a59"
PROTOCOL_DECODE_FAILURE_DECISION_SHA = "a993237902244d099e3ff9e4134aa9d688fe4c0ef30249a15b980de22be6d732"
PROTOCOL_DECODE_FAILURE_RULE = (
    "protocol-level decode failure or ambiguous packet is a fault: connection_outcome=present incomplete "
    "(never ok), error_phase=protocol where error fields apply, record/health reasons include "
    "R_FIELD_DECODE_UNSUPPORTED or the ranked fault reason, and earlier complete fields are preserved; "
    "a decodable protocol ERROR response is error, auth failure is auth_failed, and ok is allowed only "
    "after complete decoding with no unresolved protocol fault"
)

PROTOCOLS = ("postgresql", "redis", "mysql", "mssql", "oracle")
TARGET_COUNTS = {
    "postgresql": (27, 17, 10),
    "redis": (21, 16, 5),
    "mysql": (26, 20, 6),
    "mssql": (30, 20, 10),
    "oracle": (26, 17, 9),
}
ANALYZERS = {
    "postgresql": "xbits/db/postgresql",
    "redis": "xbits/db/redis",
    "mysql": "xbits/db/mysql",
    "mssql": "xbits/db/mssql",
    "oracle": "xbits/db/oracle",
}

REASON_ORDER = (
    "R_ANALYZER_UNAVAILABLE",
    "R_ANALYZER_RECORD_MISSING",
    "R_OBJECT_MISSING",
    "R_ENCRYPTED_CONTENT",
    "R_OBJECT_TRUNCATED",
    "R_CAPTURE_LOSS",
    "R_REASSEMBLY_INCOMPLETE",
    "R_MALFORMED_RECORD",
    "R_FIELD_DECODE_UNSUPPORTED",
    "R_FIELD_ENUM_UNKNOWN",
    "R_FIELD_STRUCTURALLY_ABSENT",
    "R_FIELD_NOT_APPLICABLE",
)
NOT_OBSERVED_CODES = REASON_ORDER[:10]
PARSE_BLIND_CODES = tuple(
    code for code in NOT_OBSERVED_CODES if code != "R_ENCRYPTED_CONTENT"
)
HEALTH_CODES = NOT_OBSERVED_CODES

MSSQL_ERROR_FIELDS = (
    "mssql.error_number",
    "mssql.error_message_sha256",
    "mssql.error_phase",
    "mssql.error_severity",
    "mssql.error_state",
    "mssql.error_line",
)

EXPECTED_TDS_ERROR_GOLDEN_FIXTURES = [
    {"id": "tds-error-auth-session", "record_kind": "session", "error_phase": "auth", "expected_state": "present"},
    {"id": "tds-error-statement-no-result", "record_kind": "statement", "error_phase": "statement", "expected_state": "present"},
    {
        "id": "tds-error-resultset-child",
        "record_kind": "result_set",
        "error_phase": "statement",
        "expected_event_key": ["session_key", "statement_index", "resultset_index"],
    },
    {"id": "tds-error-protocol", "record_kind": "session", "error_phase": "protocol", "expected_state": "present"},
    {
        "id": "tds-error-multi-partial-diff",
        "field_rule": "only differing fields become not_observed+R_FIELD_DECODE_UNSUPPORTED; identical fields remain present",
    },
    {
        "id": "tds-error-severity-over-25",
        "error_severity": {"state": "not_observed", "reason": "R_MALFORMED_RECORD"},
        "connection_outcome": {"state": "present", "value": "incomplete"},
    },
    {
        "id": "tds-error-line-profile-unsupported",
        "error_line": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "other_error_fields": "independent",
    },
    {
        "id": "tds-packet-type-0x0f-ambiguous",
        "tds_packet_type": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "parse_as_rpc_batch": False,
    },
]

EXPECTED_ORACLE_FAULT_GOLDEN_FIXTURES = [
    {
        "id": "oracle-fault-over-encrypted-outcome",
        "connection_outcome": {"state": "present", "value": "incomplete"},
        "inner_field_reason": "R_ENCRYPTED_CONTENT",
        "health_contains": ["R_ENCRYPTED_CONTENT", "R_REASSEMBLY_INCOMPLETE"],
    },
    {
        "id": "oracle-clienthello-only-fault",
        "encryption_established": False,
        "connection_outcome": {"state": "present", "value": "incomplete"},
        "field_reason": "R_REASSEMBLY_INCOMPLETE",
        "r_encrypted_content_forbidden": True,
    },
    {
        "id": "oracle-complete-clear-false",
        "connection_complete": True,
        "encryption_evidence": False,
        "tls_negotiated": {"state": "present", "value": False},
        "native_encryption": {"state": "present", "value": False},
    },
    {
        "id": "oracle-ranked-cooccurrence",
        "evidence": ["R_OBJECT_TRUNCATED", "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD"],
        "selected_field_reason": "R_OBJECT_TRUNCATED",
        "health_order": ["R_OBJECT_TRUNCATED", "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD"],
    },
    {
        "id": "oracle-multi-error-different-code-same-message",
        "error_code": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "error_phase": {"state": "present", "value": "statement"},
        "error_message_sha256": {"state": "present", "value_relation": "identical_raw_bytes"},
    },
    {
        "id": "oracle-multi-error-different-phase",
        "error_phase": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "other_error_fields": "independent",
    },
    {
        "id": "oracle-auth-error-no-last-wins",
        "owning_record": "session/auth",
        "identical_code": "present",
        "different_code": "not_observed+R_FIELD_DECODE_UNSUPPORTED",
    },
    {
        "id": "ora-01403-fetch-end-only",
        "fetch_end_context": "suppress",
        "non_fetch_0x10_or_0x06": "record real error",
    },
    {
        "id": "oracle-auth-mechanism-unknown",
        "auth_mechanism": {"state": "not_observed", "reason": "R_FIELD_ENUM_UNKNOWN"},
    },
    {
        "id": "oracle-nne-descriptor-only",
        "allowed_fields": [
            "oracle.service_name", "oracle.sid", "oracle.username", "oracle.client_program",
            "oracle.client_machine", "oracle.terminal",
        ],
        "ttc_auth_backfill_forbidden": True,
        "command_code_present_forbidden": True,
    },
    {
        "id": "oracle-parser-gap-fields",
        "statement_kind": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "sql_class": {"state": "not_observed", "reason": "R_FIELD_DECODE_UNSUPPORTED"},
        "keyword_heuristics_forbidden": True,
    },
]

EXPECTED_PROTOCOL_DECODE_GOLDEN_FIXTURES = [
    {
        "id": "tds-0x0f-ambiguous-outcome",
        "connection_outcome": {"state": "present", "value": "incomplete"},
        "error_phase": "protocol",
        "reason": "R_FIELD_DECODE_UNSUPPORTED",
        "parse_as_rpc_batch": False,
        "preserve_earlier_fields": True,
    },
    {
        "id": "unknown-response-token-outcome",
        "connection_outcome": {"state": "present", "value": "incomplete"},
        "error_phase": "protocol",
        "reason": "R_FIELD_DECODE_UNSUPPORTED",
        "preserve_earlier_fields": True,
    },
    {
        "id": "decodable-error-response-outcome",
        "connection_outcome": {"state": "present", "value": "error"},
        "authentication_failed": False,
    },
    {
        "id": "auth-failure-error-outcome",
        "connection_outcome": {"state": "present", "value": "auth_failed"},
        "authentication_failed": True,
    },
    {
        "id": "complete-clean-session-outcome",
        "connection_outcome": {"state": "present", "value": "ok"},
        "unresolved_protocol_faults": [],
    },
    {
        "id": "earlier-complete-field-preserved",
        "connection_outcome": {"state": "present", "value": "incomplete"},
        "earlier_field": {"state": "present", "value_relation": "exact_observed_value"},
    },
]

ALL_STATES = ("present", "not_observed", "absent", "not_applicable")
REQUIRED_COLUMNS = (
    "canonical_name",
    "field_role",
    "producer",
    "output_location",
    "type",
    "nullable",
    "allowed_states",
    "allowed_reason_codes_per_state",
    "witness_type",
    "scope",
    "applicability_predicate",
    "sensitivity",
    "persistence_boundary",
    "derivation",
    "normalization_version",
    "analyzer_version_state",
    "delivery_state",
)
COVERAGE_ONLY_KEYS = {
    "analyzer_component",
    "analyzer_version",
    "source_anchor",
    "source_anchor_state",
    "implementation_state",
    "verification_state",
    "evidence_refs",
    "pre_delivery_state",
    "pre_delivery_reason",
}

PRE_ENCRYPTION_SHORT = {
    "postgresql": ("ssl_requested", "ssl_negotiated"),
    "redis": ("tls_detected",),
    "mysql": ("server_version", "ssl_requested", "capability_flags", "ssl_negotiated"),
    "mssql": ("tds_version", "prelogin_encryption", "tls_negotiated", "session_encryption"),
    "oracle": (
        "native_encryption",
        "tls_negotiated",
        "service_name",
        "sid",
        "username",
        "client_program",
        "client_machine",
        "terminal",
    ),
}

SOURCE_EXPECTATIONS = {
    "gate0_document": (GATE0_DOC_SHA, 28986, 179),
    "gate0_inputs": (GATE0_INPUTS_SHA, 14245, 380),
    "approval_record": (GATE0_APPROVAL_SHA, 3189, 15),
    "advisor_final_decisions_v0_3_1": (V031_SHA, 26305, 168),
    "advisor_overlay_v0_3_3_json": (V033_SHA, 160815, 3651),
    "advisor_overlay_v0_3_4_json": (V034_SHA, 168999, 3756),
    "advisor_overlay_v0_3_4_md": (V034_MD_SHA, 38165, 182),
    "advisor_overlay_v0_3_4_approval_record": (V034_APPROVAL_SHA, 4907, 40),
    "tds_error_ownership_0f_pm_decision": (TDS_ERROR_DECISION_SHA, 3812, 25),
    "oracle_fault_encryption_multi_error_pm_decision": (ORACLE_FAULT_MULTI_ERROR_DECISION_SHA, 5306, 32),
    "protocol_decode_failure_outcome_pm_decision": (PROTOCOL_DECODE_FAILURE_DECISION_SHA, 1527, 11),
}

NORMALIZATION_INDEX = {
    "*.sql_template": "sql-template-v1",
    "*.sql_sha256": "sql-template-v1",
    "mssql.rpc_proc_name": "proc-name-v1",
    "mssql.rpc_proc_name_sha256": "proc-name-v1",
    "redis.key_sha256": "redis-key-v1",
    "redis.key_bytes": "redis-key-v1",
    "redis.key_redacted": "redis-key-v1",
    "redis.eval_script_sha256": "redis-script-v1",
    "postgresql.error_message_sha256": "error-message-v1",
    "redis.error_message_sha256": "error-message-v1",
    "mssql.error_message_sha256": "error-message-v1",
    "oracle.error_message_sha256": "error-message-v1",
    "redis.payload_bytes": "redis-payload-bytes-v1",
    "redis.reply_payload_bytes": "redis-payload-bytes-v1",
}

SQL_IDENT = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$")
SQL_DIGITS = frozenset("0123456789")
SQL_WS = frozenset(" \t\n\r\f\v")
SQL_INTRODUCERS = frozenset("EeNnBbXx")
SQL_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
SQL_HEX_RE = re.compile(r"0x[0-9A-Fa-f]+")
SQL_DEC_RE = re.compile(r"(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SESSION_KEY_RE = re.compile(r"^dbk1:[0-9a-f]{64}$")
RAW_SQL_REF_RE = re.compile(r"^raw-sql-ref:v1:sha256:[0-9a-f]{64}$")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json(path: Path) -> dict[str, Any]:
    require(path.is_file(), f"required artifact is missing: {path}")
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_pairs_no_duplicates
        )
    except VerificationError:
        raise
    except Exception as exc:  # noqa: BLE001 - convert parser failures to verifier failures
        raise VerificationError(f"cannot parse JSON {path}: {exc}") from exc
    require(isinstance(value, dict), f"artifact root must be an object: {path}")
    return value


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def _check_sources(overlay: Mapping[str, Any], coverage: Mapping[str, Any]) -> None:
    require(overlay.get("sources") == coverage.get("sources"), "overlay/coverage sources differ")
    sources = overlay.get("sources")
    require(isinstance(sources, dict), "sources must be an object")
    require(set(sources) == set(SOURCE_EXPECTATIONS), "source binding key set drifted")
    for key, (digest, size, lines) in SOURCE_EXPECTATIONS.items():
        entry = sources.get(key)
        require(isinstance(entry, dict), f"source {key} must be an object")
        require(entry.get("sha256") == digest, f"source {key} sha256 drifted")
        require(entry.get("size_bytes") == size, f"source {key} size drifted")
        require(entry.get("lines") == lines, f"source {key} line count drifted")
        require("path" not in entry, f"source {key} must not carry a host path")
        require(isinstance(entry.get("role"), str) and entry["role"], f"source {key} role missing")
        # External notes are not CI inputs.  Their approved bytes are pinned by
        # embedded digests, sizes, and line counts without host-path metadata.
    require("/root/" not in json.dumps(sources, sort_keys=True), "sources must not expose host absolute paths")


def _check_approval(overlay: Mapping[str, Any], coverage: Mapping[str, Any]) -> None:
    require(overlay.get("approval") == coverage.get("approval"), "overlay/coverage approval differs")
    approval = overlay.get("approval")
    require(isinstance(approval, dict), "approval binding must be an object")
    exact = {
        "approval_record_sha256": GATE0_APPROVAL_SHA,
        "gate0_document_sha256": GATE0_DOC_SHA,
        "gate0_inputs_sha256": GATE0_INPUTS_SHA,
        "advisor_overlay_sha256": V034_SHA,
        "advisor_overlay_md_sha256": V034_MD_SHA,
        "v0_3_4_approval_record_sha256": V034_APPROVAL_SHA,
        "tds_error_ownership_0f_decision_sha256": TDS_ERROR_DECISION_SHA,
        "oracle_fault_encryption_multi_error_decision_sha256": ORACLE_FAULT_MULTI_ERROR_DECISION_SHA,
        "protocol_decode_failure_outcome_decision_sha256": PROTOCOL_DECODE_FAILURE_DECISION_SHA,
        "advisor_overlay_version": "v0.3.4",
    }
    for key, expected in exact.items():
        require(approval.get(key) == expected, f"approval.{key} drifted")
    require(
        approval.get("approved_totals") == {"fields": 130, "must_fields": 90, "should_fields": 40},
        "approved totals drifted",
    )
    require(
        approval.get("priority_counts") == {"P0": 90, "P1": 36, "P2": 4},
        "approved priority counts drifted",
    )
    expected_protocol_counts = {
        protocol: {"fields": values[0], "must": values[1], "should": values[2]}
        for protocol, values in TARGET_COUNTS.items()
    }
    require(approval.get("protocol_counts") == expected_protocol_counts, "approved protocol counts drifted")

    revision = approval.get("oracle_pre_encryption_whitelist_revision")
    require(isinstance(revision, dict), "Oracle whitelist revision binding missing")
    require(revision.get("approval_record_sha256") == V034_APPROVAL_SHA, "v0.3.4 revision approval binding missing")
    require(revision.get("revised_whitelist") == list(PRE_ENCRYPTION_SHORT["oracle"]), "Oracle revised whitelist drifted")
    require(revision.get("explicitly_excluded") == ["command_code"], "command_code exclusion drifted")
    require(
        "PR-1 effective catalog/schema/relations/golden pins"
        in str(approval.get("tds_error_ownership_0f_scope", "")),
        "TDS decision scope binding missing",
    )
    require(
        "PR-1 effective catalog/schema/relations/golden pins"
        in str(approval.get("oracle_fault_encryption_multi_error_scope", ""))
        and "PR-1A" in str(approval.get("oracle_fault_encryption_multi_error_scope", "")),
        "Oracle fault/multi-error decision scope binding missing",
    )
    require(
        "PR-1 relations/golden pins"
        in str(approval.get("protocol_decode_failure_outcome_scope", ""))
        and "PR-2" in str(approval.get("protocol_decode_failure_outcome_scope", "")),
        "protocol decode-failure decision scope binding missing",
    )

    versions = approval.get("target_runtime_versions")
    require(
        versions
        == {
            "postgresql": "16.16",
            "mysql": "8.4.13",
            "redis": "7.4.12",
            "mssql": "SQL Server 2022 / TDS 7.4 and TDS 8.0",
            "oracle": {
                "first_real_corpus": "21c",
                "19c_profile": "retained_untested_boundary",
                "23ai": "unverified_fail_closed",
            },
        },
        "target runtime version boundaries drifted",
    )


def _scan_sql_quote(sql: str, start: int, quote: str) -> int:
    index = start + 1
    while index < len(sql):
        if sql[index] == "\\":
            require(index + 1 < len(sql), "sql-template-v1 escaped EOF must fail")
            index += 2
            continue
        if sql[index] == quote:
            if index + 1 < len(sql) and sql[index + 1] == quote:
                index += 2
                continue
            return index + 1
        index += 1
    raise ValueError("R_MALFORMED_RECORD")


def normalize_sql_template(sql: str) -> tuple[str | None, str | None]:
    """Independent sql-template-v1 implementation used by verifier vectors."""

    out: list[str] = []
    index = 0
    try:
        while index < len(sql):
            char = sql[index]
            nxt = sql[index + 1] if index + 1 < len(sql) else ""
            prev = sql[index - 1] if index else None
            if char in SQL_INTRODUCERS and nxt == "'" and (prev is None or prev not in SQL_IDENT):
                index = _scan_sql_quote(sql, index + 1, "'")
                out.append("?")
                continue
            if char in "'\"`":
                index = _scan_sql_quote(sql, index, char)
                out.append("?")
                continue
            if char == "$":
                match = SQL_TAG_RE.match(sql, index)
                if match:
                    tag = match.group(0)
                    end = sql.find(tag, match.end())
                    if end < 0:
                        raise ValueError("R_MALFORMED_RECORD")
                    out.append("?")
                    index = end + len(tag)
                    continue
                out.append(char)
                index += 1
                continue
            if char == "-" and nxt == "-":
                newline = sql.find("\n", index + 2)
                out.append(" ")
                index = len(sql) if newline < 0 else newline
                continue
            if char == "#":
                raise ValueError("R_MALFORMED_RECORD")
            if char == "/" and nxt == "*":
                cursor = index + 2
                while cursor < len(sql):
                    if sql.startswith("/*", cursor):
                        raise ValueError("R_MALFORMED_RECORD")
                    if sql.startswith("*/", cursor):
                        out.append(" ")
                        index = cursor + 2
                        break
                    cursor += 1
                else:
                    raise ValueError("R_MALFORMED_RECORD")
                continue
            if (char in SQL_DIGITS or (char == "." and nxt in SQL_DIGITS)) and (
                prev is None or prev not in SQL_IDENT
            ):
                match = SQL_HEX_RE.match(sql, index) if char == "0" and nxt == "x" else None
                if match is None:
                    match = SQL_DEC_RE.match(sql, index)
                if match is not None:
                    end = match.end()
                    after = sql[end] if end < len(sql) else None
                    if after is None or after not in SQL_IDENT:
                        out.append("?")
                        index = end
                        continue
            out.append(char)
            index += 1
    except ValueError:
        return None, "R_MALFORMED_RECORD"

    collapsed: list[str] = []
    previous_ws = False
    for char in out:
        if char in SQL_WS:
            if not previous_ws:
                collapsed.append(" ")
            previous_ws = True
        else:
            collapsed.append(char)
            previous_ws = False
    text = "".join(collapsed).strip(" ")
    if text.endswith(";"):
        text = text[:-1].rstrip(" ")
    if not text:
        return None, "R_MALFORMED_RECORD"
    if len(text) > 4096:
        return None, "R_FIELD_DECODE_UNSUPPORTED"
    return text, None


def _decode_proc_name(raw: bytes) -> tuple[str | None, str | None]:
    if len(raw) % 2:
        return None, "R_MALFORMED_RECORD"
    try:
        decoded = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return None, "R_MALFORMED_RECORD"
    return decoded[:256], None


def _redis_reply_bytes(node: Mapping[str, Any]) -> int:
    kind = node.get("type")
    if kind in {"bulk", "verbatim"}:
        return len(bytes.fromhex(str(node["bytes_hex"])))
    if kind == "array":
        return sum(_redis_reply_bytes(item) for item in node["items"])
    return 0


def _check_algorithms(algorithms: Mapping[str, Any]) -> None:
    require(algorithms.get("schema") == "xbits.db-algorithms/v1", "algorithm schema drifted")
    require(algorithms.get("version") == "v1", "algorithm version drifted")
    require(
        algorithms.get("status") == "frozen_contract_vectors_pending_runtime_verification",
        "algorithm status must stay pre-runtime-verification",
    )
    require(algorithms.get("no_partial_output") is True, "no_partial_output must remain true")
    require(algorithms.get("normalization_version_index") == NORMALIZATION_INDEX, "normalization index drifted")
    require(
        algorithms.get("approved_bindings")
        == {
            "gate0_approval_sha256": GATE0_APPROVAL_SHA,
            "gate0_document_sha256": GATE0_DOC_SHA,
            "gate0_inputs_sha256": GATE0_INPUTS_SHA,
            "advisor_overlay_v0_3_4_sha256": V034_SHA,
            "advisor_overlay_v0_3_4_approval_sha256": V034_APPROVAL_SHA,
            "tds_error_ownership_0f_decision_sha256": TDS_ERROR_DECISION_SHA,
            "oracle_fault_encryption_multi_error_decision_sha256": ORACLE_FAULT_MULTI_ERROR_DECISION_SHA,
            "protocol_decode_failure_outcome_decision_sha256": PROTOCOL_DECODE_FAILURE_DECISION_SHA,
        },
        "algorithm approved bindings drifted",
    )

    entries = algorithms.get("algorithms")
    require(isinstance(entries, list), "algorithms must be a list")
    by_id: dict[str, dict[str, Any]] = {}
    for entry in entries:
        require(isinstance(entry, dict), "algorithm entry must be an object")
        algo_id = entry.get("id")
        require(isinstance(algo_id, str) and algo_id not in by_id, "duplicate or missing algorithm id")
        by_id[algo_id] = entry
    require(
        set(by_id) == {
            "session-key-v1",
            "sql-template-v1",
            "proc-name-v1",
            "redis-key-v1",
            "redis-script-v1",
            "error-message-v1",
            "redis-payload-bytes-v1",
        },
        "algorithm id set drifted",
    )

    session = by_id["session-key-v1"]
    require(
        session.get("uid_formula")
        == ["dbk-v1", "uid", "engine_id", "analyzer_component", "capture_scope_id", "zeek_uid"],
        "session uid formula drifted",
    )
    require(
        session.get("tuple_formula")
        == [
            "dbk-v1",
            "tuple",
            "engine_id",
            "analyzer_component",
            "capture_scope_id",
            "transport",
            "orig_h",
            "orig_p",
            "resp_h",
            "resp_p",
            "first_packet_ts_ns",
        ],
        "session tuple formula drifted",
    )
    session_vectors = session.get("golden_vectors")
    require(isinstance(session_vectors, list) and len(session_vectors) == 2, "session key vectors missing")
    expected_known = {
        "session-key-uid": ("uid", "dbk1:ffa2d3dd8a047caf9c64abe4d3dcbad81ecebd1ef58f91b4f46d6351736891d0"),
        "session-key-tuple": ("tuple", "dbk1:c0c74e014c0b04335adf70027b9ec7c128773eb4696ebb9f9771d607b2820b49"),
    }
    for vector in session_vectors:
        vid = vector.get("id")
        require(vid in expected_known, "unexpected session-key vector")
        method, expected = expected_known[vid]
        require(vector.get("method") == method, f"{vid} method drifted")
        args = vector.get("args")
        require(isinstance(args, list), f"{vid} args missing")
        canonical = json.dumps(["dbk-v1", method, *args], ensure_ascii=False, separators=(",", ":"))
        computed = "dbk1:" + sha256_text(canonical)
        require(vector.get("expected") == expected == computed, f"{vid} golden mismatch")

    sql = by_id["sql-template-v1"]
    require(sql.get("introducers") == ["E", "e", "N", "n", "B", "b", "X", "x"], "SQL introducers drifted")
    require(sql.get("max_code_points") == 4096, "SQL max code points drifted")
    require(
        sql.get("ascii_sets")
        == {"IDENT": "[A-Za-z0-9_$]", "DIGIT": "[0-9]", "WS": "[ \\t\\n\\r\\f\\v]"},
        "SQL ASCII sets drifted",
    )
    sql_vectors = sql.get("golden_vectors")
    require(isinstance(sql_vectors, list) and len(sql_vectors) == 5, "SQL golden vectors missing")
    for vector in sql_vectors:
        template, reason = normalize_sql_template(str(vector.get("input", "")))
        require(reason is None, f"{vector.get('id')} unexpectedly failed")
        require(template == vector.get("expected_template"), f"{vector.get('id')} template mismatch")
        require(sha256_text(str(template)) == vector.get("expected_sha256"), f"{vector.get('id')} sha mismatch")
        require(vector.get("expected_state") == "present", f"{vector.get('id')} state drifted")
    failure_vectors = sql.get("failure_vectors")
    require(isinstance(failure_vectors, list) and len(failure_vectors) >= 5, "SQL failure vectors missing")
    seen_failures: set[str] = set()
    for vector in failure_vectors:
        vid = str(vector.get("id"))
        seen_failures.add(vid)
        if "input" in vector:
            source = str(vector["input"])
        else:
            source = str(vector.get("input_fill", "")) * int(vector.get("input_code_points", 0))
        template, reason = normalize_sql_template(source)
        require(template is None and reason == vector.get("expected_reason"), f"{vid} failure mismatch")
        require(vector.get("expected_template") is None and vector.get("expected_sha256") is None, f"{vid} partial output forbidden")
        require(vector.get("expected_state") == "not_observed", f"{vid} state drifted")
    require(
        {"sql-fail-unterminated", "sql-fail-nested", "sql-fail-hash", "sql-fail-empty", "sql-fail-overlong"}
        <= seen_failures,
        "required SQL failure vectors missing",
    )
    decode_vectors = sql.get("decode_failure_vectors")
    require(isinstance(decode_vectors, list) and len(decode_vectors) == 2, "SQL decode failure vectors missing")
    for vector in decode_vectors:
        charset = str(vector.get("charset", ""))
        if charset.upper().replace("_", "-") in {"UTF-8", "UTF8"}:
            try:
                bytes.fromhex(str(vector.get("bytes_hex", ""))).decode("utf-8")
            except UnicodeDecodeError:
                reason = "R_MALFORMED_RECORD"
            else:
                reason = None
        else:
            reason = "R_FIELD_DECODE_UNSUPPORTED"
        require(reason == vector.get("expected_reason"), f"{vector.get('id')} decode failure mismatch")

    proc = by_id["proc-name-v1"]
    require(
        "packet type 0x0F is ambiguous" in str(proc.get("input_domain", ""))
        and "never parsed as RPC Batch" in str(proc.get("input_domain", "")),
        "proc-name 0x0F input-domain boundary drifted",
    )
    require(
        proc.get("interface_precondition")
        == {
            "accepted_packet_types": ["rpc"],
            "ambiguous_packet_types": {
                "0x0f": {
                    "classification": "rpc_batch_or_federated_auth",
                    "expected_state": "not_observed",
                    "expected_reason": "R_FIELD_DECODE_UNSUPPORTED",
                    "parse_as_rpc_batch": False,
                    "rpc_batch_and_federated_auth_status": "reserved_unemitted_until_verified_discriminator",
                }
            },
            "rule": "parse procedure name only after unambiguous RPC classification",
        },
        "proc-name interface precondition drifted",
    )
    proc_negative = proc.get("negative_vectors")
    require(
        isinstance(proc_negative, list)
        and proc_negative
        == [
            {
                "id": "proc-packet-type-0x0f-ambiguous",
                "packet_type": "0x0f",
                "expected_state": "not_observed",
                "expected_reason": "R_FIELD_DECODE_UNSUPPORTED",
                "parse_as_rpc_batch": False,
            }
        ],
        "proc-name 0x0F negative vector drifted",
    )
    proc_vectors = proc.get("golden_vectors")
    require(isinstance(proc_vectors, list) and len(proc_vectors) == 6, "proc-name vectors missing")
    for vector in proc_vectors:
        vid = str(vector.get("id"))
        if vid == "proc-unknown-procid":
            require(
                vector.get("proc_id_map_hit") is False
                and vector.get("expected_state") == "not_observed"
                and vector.get("expected_reason") == "R_FIELD_DECODE_UNSUPPORTED",
                "unknown ProcID vector drifted",
            )
            continue
        raw = bytes.fromhex(str(vector.get("input_utf16le_hex", "")))
        emitted, reason = _decode_proc_name(raw)
        if "expected_name" in vector:
            require(reason is None and emitted == vector.get("expected_name"), f"{vid} decoded name mismatch")
            require(sha256_text(str(emitted)) == vector.get("expected_sha256"), f"{vid} name sha mismatch")
            require(vector.get("max_code_points") == 256, f"{vid} max code points drifted")
        else:
            require(reason == vector.get("expected_reason"), f"{vid} failure reason mismatch")
            require(vector.get("expected_state") == "not_observed", f"{vid} state drifted")

    redis_key = by_id["redis-key-v1"]
    key_policy = redis_key.get("redacted_policy")
    require(isinstance(key_policy, dict), "redis key redaction policy missing")
    redaction_re = re.compile(str(key_policy.get("pattern", "")))
    for value in key_policy.get("allowed_examples", []):
        require(redaction_re.fullmatch(str(value)) is not None, "allowed redis key redaction example rejected")
    for value in key_policy.get("rejected_examples", []):
        require(redaction_re.fullmatch(str(value)) is None, "rejected redis key redaction example accepted")
    require(key_policy.get("must_not_contain_raw_key") is True, "redis key policy must forbid raw keys")
    key_vectors = redis_key.get("golden_vectors")
    require(isinstance(key_vectors, list) and len(key_vectors) == 3, "redis key vectors missing")
    for vector in key_vectors:
        raw = bytes.fromhex(str(vector.get("raw_bytes_hex", "")))
        require(len(raw) == vector.get("expected_key_bytes"), "redis key byte count mismatch")
        require(sha256_bytes(raw) == vector.get("expected_key_sha256"), "redis key sha mismatch")

    redis_script = by_id["redis-script-v1"]
    script_vectors = redis_script.get("golden_vectors")
    require(isinstance(script_vectors, list) and len(script_vectors) == 3, "redis script vectors missing")
    for vector in script_vectors:
        if "raw_bytes_hex" in vector:
            raw = bytes.fromhex(str(vector["raw_bytes_hex"]))
            require(sha256_bytes(raw) == vector.get("expected_sha256"), "redis script sha mismatch")
        else:
            require(vector.get("command") == "EVALSHA", "evalsha vector command drifted")
            require(
                vector.get("expected_state") == "absent"
                and vector.get("expected_reason") == "R_FIELD_STRUCTURALLY_ABSENT",
                "evalsha no-body rule drifted",
            )

    error = by_id["error-message-v1"]
    error_vectors = error.get("golden_vectors")
    require(isinstance(error_vectors, list) and len(error_vectors) == 4, "error-message vectors missing")
    for vector in error_vectors:
        raw = bytes.fromhex(str(vector.get("raw_bytes_hex", "")))
        require(sha256_bytes(raw) == vector.get("expected_sha256"), f"{vector.get('id')} error sha mismatch")
    require(
        error.get("slice_rules", {}).get("mssql")
        == "ERROR token 0xAA message-text raw UTF-16LE payload only",
        "MSSQL error-message byte domain drifted",
    )
    require(
        str(error.get("multi_error_rule", "")).endswith("never concatenate or select"),
        "multi-error rule drifted",
    )
    mssql_error_owner = error.get("mssql_token_owner_rule")
    require(
        isinstance(mssql_error_owner, dict)
        and "auth ERROR -> session/auth" in str(mssql_error_owner.get("record_attachment", ""))
        and "result_set child" in str(mssql_error_owner.get("record_attachment", ""))
        and "independently" in str(mssql_error_owner.get("message_field_independence", "")),
        "MSSQL error-message token owner rule drifted",
    )

    payload = by_id["redis-payload-bytes-v1"]
    payload_vectors = payload.get("golden_vectors")
    require(isinstance(payload_vectors, list) and len(payload_vectors) == 4, "redis payload vectors missing")
    for vector in payload_vectors:
        if "argv_hex" in vector:
            argv = [bytes.fromhex(str(item)) for item in vector["argv_hex"]]
            require(len(argv) == vector.get("expected_argc"), "redis argc mismatch")
            require(sum(len(item) for item in argv[1:]) == vector.get("expected_payload_bytes"), "redis request bytes mismatch")
        else:
            require(
                _redis_reply_bytes(vector["reply"]) == vector.get("expected_reply_payload_bytes"),
                "redis reply bytes mismatch",
            )

    # Exercise the tri-valued predicate evaluator on fixed vectors so an
    # accidental two-valued rewrite cannot pass this verifier.
    obs = {"mssql.tds_packet_type": {"state": "present", "value": "sql_batch"}}
    require(_eval_predicate({"op": "eq", "field": "mssql.tds_packet_type", "value": "sql_batch"}, obs) is True,
            "predicate eq self-check failed")
    require(_eval_predicate({"op": "not", "arg": {"op": "present", "field": "mssql.sql_template"}}, {}) is None,
            "predicate unknown inversion self-check failed")
    require(_eval_predicate({"op": "and", "args": [{"op": "present", "field": "missing"}, {"op": "always"}]}, {}) is None,
            "predicate and unknown self-check failed")
    require(_eval_predicate({"op": "or", "args": [{"op": "present", "field": "missing"}, {"op": "always"}]}, {}) is True,
            "predicate or true self-check failed")


def _expected_normalization(name: str) -> str | None:
    if name in NORMALIZATION_INDEX:
        return NORMALIZATION_INDEX[name]
    for pattern, version in NORMALIZATION_INDEX.items():
        if pattern.startswith("*.") and name.endswith(pattern[1:]):
            return version
    return None


def _validate_type(name: str, field_type: Any) -> None:
    require(isinstance(field_type, dict), f"{name} type must be an object")
    require(
        set(field_type)
        == {"kind", "json_type", "enum", "range", "min", "max", "min_chars", "max_chars", "pattern"},
        f"{name} type fields drifted",
    )
    kind = field_type.get("kind")
    json_type = field_type.get("json_type")
    require(kind in {"string", "integer", "boolean", "enum"}, f"{name} invalid type kind")
    expected_json = "integer" if kind == "integer" else "boolean" if kind == "boolean" else "string"
    require(json_type == expected_json, f"{name} json_type disagrees with kind")
    if kind == "integer":
        minimum = field_type.get("min")
        maximum = field_type.get("max")
        require(isinstance(minimum, int) and not isinstance(minimum, bool), f"{name} integer minimum missing")
        require(isinstance(maximum, int) and not isinstance(maximum, bool), f"{name} integer maximum missing")
        require(minimum <= maximum, f"{name} integer range inverted")
        require(field_type.get("range") == {"minimum": minimum, "maximum": maximum}, f"{name} integer range drifted")
        require(field_type.get("enum") is None, f"{name} integer enum must be null")
        require(field_type.get("pattern") is None, f"{name} integer pattern must be null")
    elif kind == "boolean":
        for key in ("enum", "range", "min", "max", "min_chars", "max_chars", "pattern"):
            require(field_type.get(key) is None, f"{name} boolean.{key} must be null")
    elif kind == "enum":
        enum = field_type.get("enum")
        require(isinstance(enum, list) and enum, f"{name} enum must be non-empty")
        require(all(isinstance(item, str) for item in enum), f"{name} enum values must be strings")
        require(len(enum) == len(set(enum)), f"{name} enum values must be unique")
        require(field_type.get("range") is None and field_type.get("min") is None and field_type.get("max") is None, f"{name} enum range must be null")
        require(field_type.get("pattern") is None, f"{name} enum pattern must be null")
    else:
        require(field_type.get("enum") is None and field_type.get("range") is None, f"{name} string enum/range must be null")
        require(field_type.get("min") is None and field_type.get("max") is None, f"{name} string numeric bounds must be null")
        minimum_chars = field_type.get("min_chars")
        maximum_chars = field_type.get("max_chars")
        if minimum_chars is not None:
            require(isinstance(minimum_chars, int) and minimum_chars >= 0, f"{name} min_chars invalid")
        if maximum_chars is not None:
            require(isinstance(maximum_chars, int) and maximum_chars >= 0, f"{name} max_chars invalid")
        if minimum_chars is not None and maximum_chars is not None:
            require(minimum_chars <= maximum_chars, f"{name} string length range inverted")
        pattern = field_type.get("pattern")
        if pattern is not None:
            require(isinstance(pattern, str) and pattern, f"{name} pattern invalid")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise VerificationError(f"{name} pattern does not compile: {exc}") from exc


def _eval_predicate(node: Any, observations: Mapping[str, Mapping[str, Any]]) -> bool | None:
    require(isinstance(node, dict) and isinstance(node.get("op"), str), "invalid predicate node")
    op = node["op"]
    if op == "always":
        return True
    if op in {"present", "eq", "in"}:
        field = node.get("field")
        state = observations.get(str(field), {})
        field_state = state.get("state")
        if field_state == "not_observed" or field_state is None:
            return None
        if field_state != "present":
            return False
        value = state.get("value")
        if op == "present":
            return True
        if op == "eq":
            return value == node.get("value") and type(value) is type(node.get("value"))
        values = node.get("values")
        return any(value == item and type(value) is type(item) for item in values)
    if op in {"and", "or"}:
        values = [_eval_predicate(item, observations) for item in node["args"]]
        if op == "and":
            if False in values:
                return False
            return None if None in values else True
        if True in values:
            return True
        return None if None in values else False
    if op == "not":
        value = _eval_predicate(node["arg"], observations)
        return None if value is None else not value
    raise VerificationError(f"unknown predicate op: {op}")


def _validate_predicate(
    node: Any,
    *,
    owner: str,
    protocol: str,
    protocol_fields: set[str],
    depth: int = 1,
    counter: list[int] | None = None,
) -> set[str]:
    if counter is None:
        counter = [0]
    counter[0] += 1
    require(depth <= 8, f"{owner} predicate exceeds max depth 8")
    require(counter[0] <= 32, f"{owner} predicate exceeds max nodes 32")
    require(isinstance(node, dict) and isinstance(node.get("op"), str), f"{owner} predicate node invalid")
    op = node["op"]
    require(op in {"always", "present", "eq", "in", "and", "or", "not"}, f"{owner} predicate op forbidden: {op}")
    refs: set[str] = set()
    if op == "always":
        require(set(node) == {"op"}, f"{owner} always predicate has extra properties")
    elif op in {"present", "eq", "in"}:
        allowed = {"op", "field"}
        if op == "eq":
            allowed.add("value")
        elif op == "in":
            allowed.add("values")
        require(set(node) == allowed, f"{owner} {op} predicate properties drifted")
        field = node.get("field")
        require(isinstance(field, str) and field in protocol_fields, f"{owner} predicate references unknown/cross-protocol field")
        require(field != owner, f"{owner} predicate self-reference forbidden")
        refs.add(field)
        constants: list[Any]
        if op == "eq":
            constants = [node["value"]]
        elif op == "in":
            values = node.get("values")
            require(isinstance(values, list) and values, f"{owner} in predicate values missing")
            constants = list(values)
        else:
            constants = []
        for value in constants:
            require(value is None or isinstance(value, (str, int, bool)), f"{owner} predicate constant type forbidden")
            if isinstance(value, str):
                require(len(value) <= 128, f"{owner} predicate string constant exceeds 128")
    elif op in {"and", "or"}:
        require(set(node) == {"op", "args"}, f"{owner} {op} predicate properties drifted")
        args = node.get("args")
        require(isinstance(args, list) and args, f"{owner} {op} predicate args missing")
        for child in args:
            refs |= _validate_predicate(
                child,
                owner=owner,
                protocol=protocol,
                protocol_fields=protocol_fields,
                depth=depth + 1,
                counter=counter,
            )
    else:
        require(set(node) == {"op", "arg"}, f"{owner} not predicate properties drifted")
        refs |= _validate_predicate(
            node.get("arg"),
            owner=owner,
            protocol=protocol,
            protocol_fields=protocol_fields,
            depth=depth + 1,
            counter=counter,
        )
    return refs


def _validate_field(field: Mapping[str, Any], protocol_fields: set[str]) -> None:
    name = field.get("canonical_name")
    require(isinstance(name, str) and "." in name, "field canonical_name invalid")
    protocol = name.split(".", 1)[0]
    require(protocol in PROTOCOLS and name in protocol_fields, f"{name} protocol membership invalid")
    for column in (*REQUIRED_COLUMNS, "redaction_class", "priority", "severity"):
        require(column in field, f"{name} missing structured column {column}")
    require(field.get("field_role") == "observation", f"{name} field_role must be observation")
    require(field.get("nullable") is False, f"{name} nullable must be false")
    require(field.get("producer") in {"zeek_plugin", "zeek_site_script", "db_adapter_derived"}, f"{name} producer invalid")
    require(field.get("output_location") == f"/fields/{name}", f"{name} output_location drifted")
    require(field.get("scope") in {"session", "statement", "result"}, f"{name} scope invalid")
    require(
        field.get("witness_type") in {"wire_field", "derived_protocol_state", "count_only", "hash_only", "none"},
        f"{name} witness_type invalid",
    )
    require(field.get("sensitivity") in {"none", "low", "medium", "high"}, f"{name} sensitivity invalid")
    require(
        field.get("persistence_boundary")
        in {
            "event_field",
            "hash_only",
            "count_or_code_only",
            "redacted_form_only",
            "normalized_template_no_literals",
            "identifier_truncate_no_secret",
        },
        f"{name} persistence_boundary invalid",
    )
    require(
        field.get("redaction_class")
        in {
            "event_safe",
            "count_or_code_only",
            "hash_only",
            "identifier_truncate_no_secret",
            "normalized_template_no_literals",
            "restricted_ref_only_default_off",
            "redacted_form_only",
        },
        f"{name} redaction_class invalid",
    )
    require(field.get("priority") in {"P0", "P1", "P2"}, f"{name} priority invalid")
    require(
        field.get("severity") == ("must" if field.get("priority") == "P0" else "should"),
        f"{name} severity must equal must iff P0",
    )
    require(field.get("analyzer_version_state") == "planned", f"{name} analyzer version must remain planned")
    require(
        field.get("delivery_state")
        in {"planned", "planned_pending_PR4_real_TDS_capture"},
        f"{name} delivery state must remain planned/not delivered",
    )
    _validate_type(name, field.get("type"))

    states = field.get("allowed_states")
    require(isinstance(states, list) and states, f"{name} allowed_states missing")
    require(len(states) == len(set(states)), f"{name} allowed_states has duplicates")
    require(set(states) <= set(ALL_STATES), f"{name} allowed_states has unknown value")
    require(states == [state for state in ALL_STATES if state in set(states)], f"{name} allowed_states order drifted")
    reason_map = field.get("allowed_reason_codes_per_state")
    require(isinstance(reason_map, dict) and list(reason_map) == states, f"{name} reason map keys must equal allowed states")
    require(reason_map.get("present") == [], f"{name} present reason_code list must be empty")
    without_enum_unknown = [
        code
        for code in NOT_OBSERVED_CODES
        if code != "R_FIELD_ENUM_UNKNOWN"
    ]
    if "not_observed" in states:
        actual_not_observed = reason_map.get("not_observed")
        kind = field["type"]["kind"]
        if kind == "enum":
            allowed_not_observed = [list(NOT_OBSERVED_CODES)]
        elif kind in {"integer", "boolean"}:
            allowed_not_observed = [without_enum_unknown]
        else:
            # Closed string whitelists (for example redis.error_code) can
            # legitimately emit R_FIELD_ENUM_UNKNOWN; other strings cannot.
            allowed_not_observed = [without_enum_unknown, list(NOT_OBSERVED_CODES)]
        require(actual_not_observed in allowed_not_observed, f"{name} not_observed reason set/order drifted")
    if "absent" in states:
        require(reason_map.get("absent") == ["R_FIELD_STRUCTURALLY_ABSENT"], f"{name} absent reason drifted")
    if "not_applicable" in states:
        require(reason_map.get("not_applicable") == ["R_FIELD_NOT_APPLICABLE"], f"{name} not_applicable reason drifted")

    expected_norm = _expected_normalization(name)
    require(field.get("normalization_version") == expected_norm, f"{name} normalization_version drifted")
    derivation = field.get("derivation")
    if expected_norm is not None:
        require(isinstance(derivation, dict) and derivation.get("algorithm") == expected_norm, f"{name} derivation/algorithm missing")
    if name.endswith(".raw_sql_ref"):
        require(field.get("allowed_states") == ["present", "not_observed", "not_applicable"], f"{name} raw_sql_ref states drifted")
        require(field.get("type", {}).get("pattern") == RAW_SQL_REF_RE.pattern, f"{name} raw_sql_ref pattern drifted")
        require(
            isinstance(derivation, dict)
            and derivation.get("enabled_by_default") is False
            and derivation.get("format") == RAW_SQL_REF_RE.pattern,
            f"{name} raw_sql_ref must remain disabled",
        )


def _check_catalog(overlay: Mapping[str, Any], coverage: Mapping[str, Any], base: Mapping[str, Any]) -> None:
    require(overlay.get("schema") == "xbits.db-field-overlay/v0.7-r4", "overlay schema drifted")
    require(overlay.get("version") == "v0.7-r4", "overlay version drifted")
    require(overlay.get("status") == "approved_contract_pending_pr_ci_and_review", "overlay status drifted")
    require(overlay.get("base_catalog_sha256") == BASE_SHA, "overlay base binding drifted")
    base_binding = overlay.get("base_catalog")
    require(isinstance(base_binding, dict), "overlay base_catalog binding missing")
    require(base_binding.get("sha256") == BASE_SHA and base_binding.get("immutable") is True, "base catalog immutable binding drifted")
    require(base.get("totals") == {"protocols": 5, "fields": 80, "must_fields": 34}, "base totals drifted")
    require(coverage.get("schema") == "xbits.db-effective-catalog/v0.7-r4", "coverage schema drifted")
    require(coverage.get("version") == "v0.7-r4", "coverage version drifted")
    require(coverage.get("status") == "contract_ready_not_verified", "coverage status drifted")
    require(coverage.get("deployment_surface") == "contract_metadata_not_deployed", "coverage deployment surface drifted")
    require(coverage.get("base_catalog", {}).get("sha256") == BASE_SHA, "coverage base binding drifted")

    policy = overlay.get("policy")
    require(policy == coverage.get("policy"), "overlay/coverage policy differs")
    require(isinstance(policy, dict), "policy missing")
    structuring = policy.get("structuring")
    require(isinstance(structuring, dict), "structuring policy missing")
    require(
        structuring.get("three_layer_files")
        == [
            "src/xbits_ntm/db/field_catalog_v0.7.json",
            "src/xbits_ntm/db/field_overlay_v0.7_r4.json",
            "poc/zeek-site/field-coverage-db-v0.7-r4.json",
        ],
        "three layer file list drifted",
    )
    require(structuring.get("required_structured_columns") == list(REQUIRED_COLUMNS), "required structured columns drifted")
    require(structuring.get("field_role_allowlist") == ["observation"], "field role allowlist drifted")
    require(structuring.get("nullable_rule") == "present value is never null; non-present state owns null", "nullable rule drifted")
    require(structuring.get("planned_never_verified") is True, "planned_never_verified drifted")

    require(overlay.get("totals") == coverage.get("totals"), "overlay/coverage totals differ")
    require(
        overlay.get("totals")
        == {
            "base_fields": 80,
            "base_must_fields": 34,
            "field_additions": 50,
            "fields": 130,
            "must_fields": 90,
            "should_fields": 40,
            "protocols": 5,
        },
        "effective totals drifted",
    )
    require(overlay.get("priority_counts") == coverage.get("priority_counts") == {"P0": 90, "P1": 36, "P2": 4}, "priority counts drifted")

    coverage_fields = coverage.get("fields")
    require(isinstance(coverage_fields, list) and len(coverage_fields) == 130, "coverage must contain 130 fields")
    field_names = [field.get("canonical_name") for field in coverage_fields]
    require(all(isinstance(name, str) for name in field_names), "field name must be a string")
    require(len(field_names) == len(set(field_names)), "duplicate effective field name")
    require("db.encrypted" not in field_names, "db.encrypted must not be registered")
    require({name.split(".", 1)[0] for name in field_names} == set(PROTOCOLS), "unknown protocol field found")
    priority_counts = Counter(field.get("priority") for field in coverage_fields)
    require(priority_counts == Counter({"P0": 90, "P1": 36, "P2": 4}), "effective priority distribution drifted")

    base_protocols = base.get("protocols")
    overlay_protocols = overlay.get("protocols")
    coverage_protocols = coverage.get("protocols")
    require(all(isinstance(value, dict) for value in (base_protocols, overlay_protocols, coverage_protocols)), "protocol maps missing")
    require(list(overlay_protocols) == list(PROTOCOLS), "overlay protocol order drifted")

    expected_effective: list[dict[str, Any]] = []
    for protocol in PROTOCOLS:
        base_fields = base_protocols[protocol]["fields"]
        base_names = [item["canonical_name"] for item in base_fields]
        require(len(base_names) == len(set(base_names)), f"{protocol} baseline has duplicate fields")
        base_by_name = {item["canonical_name"]: item for item in base_fields}
        base_must = [name for name in base_names if base_by_name[name]["severity"] == "must"]
        require(base_protocols[protocol]["must_fields"] == base_must, f"{protocol} baseline must list drifted")
        op = overlay_protocols[protocol]
        require(op.get("base_field_count") == len(base_fields), f"{protocol} base field count drifted")
        require(op.get("base_must_count") == len(base_must), f"{protocol} base must count drifted")
        require(op.get("field_count") == TARGET_COUNTS[protocol][0], f"{protocol} overlay field count drifted")
        require(op.get("must_count") == TARGET_COUNTS[protocol][1], f"{protocol} overlay must count drifted")
        require(op.get("should_count") == TARGET_COUNTS[protocol][2], f"{protocol} overlay should count drifted")
        require(op.get("overlay_field_count") == op.get("field_count"), f"{protocol} overlay_field_count drifted")
        require(op.get("overlay_must_count") == op.get("must_count"), f"{protocol} overlay_must_count drifted")
        require(op.get("overlay_should_count") == op.get("should_count"), f"{protocol} overlay_should_count drifted")

        patch = op.get("metadata_patch")
        require(isinstance(patch, dict) and list(patch) == base_names, f"{protocol} metadata_patch must cover baseline in order")
        forbidden_patch_keys = {"canonical_name", "source_spec_name", "spec_type", "python_kind", "value_kind", "enum", "min", "max", "severity", "baseline_severity"}
        for name, changes in patch.items():
            require(isinstance(changes, dict), f"{protocol} patch for {name} must be an object")
            require(not (set(changes) & forbidden_patch_keys), f"{protocol} patch illegally changes immutable metadata for {name}")
            merged = copy.deepcopy(base_by_name[name])
            merged.update(copy.deepcopy(changes))
            merged["severity"] = "must" if merged.get("priority") == "P0" else "should"
            merged["baseline_severity"] = base_by_name[name]["severity"]
            if base_by_name[name]["severity"] == "must":
                require(merged["severity"] == "must", f"{protocol} demotes baseline must field {name}")
            expected_effective.append(merged)

        additions = op.get("field_additions")
        require(isinstance(additions, list), f"{protocol} field_additions missing")
        addition_names = [item.get("canonical_name") for item in additions]
        require(all(isinstance(name, str) for name in addition_names), f"{protocol} addition name invalid")
        require(len(addition_names) == len(set(addition_names)), f"{protocol} duplicate addition")
        require(not (set(addition_names) & set(base_names)), f"{protocol} addition overlaps baseline")
        require(op.get("field_addition_names") == addition_names, f"{protocol} field_addition_names drifted")
        for addition in additions:
            expected = copy.deepcopy(addition)
            expected["severity"] = "must" if expected.get("priority") == "P0" else "should"
            expected.pop("baseline_severity", None)
            require(expected == addition, f"{protocol} addition {addition.get('canonical_name')} severity/metadata not deterministic")
            expected_effective.append(expected)

        expected_names = base_names + addition_names
        expected_proto_fields = [field for field in expected_effective if field.get("canonical_name", "").startswith(protocol + ".")]
        require([field["canonical_name"] for field in expected_proto_fields] == expected_names, f"{protocol} effective order drifted")
        expected_must = [field["canonical_name"] for field in expected_proto_fields if field.get("severity") == "must"]
        expected_should = [field["canonical_name"] for field in expected_proto_fields if field.get("severity") == "should"]
        require(len(expected_proto_fields) == TARGET_COUNTS[protocol][0], f"{protocol} effective field count drifted")
        require(len(expected_must) == TARGET_COUNTS[protocol][1], f"{protocol} effective must count drifted")
        require(len(expected_should) == TARGET_COUNTS[protocol][2], f"{protocol} effective should count drifted")
        require(op.get("must_fields") == expected_must, f"{protocol} overlay must_fields drifted")
        require(op.get("should_fields") == expected_should, f"{protocol} overlay should_fields drifted")
        expected_promotions = [
            name for name in base_names
            if base_by_name[name]["severity"] == "should"
            and next(field for field in expected_proto_fields if field["canonical_name"] == name)["severity"] == "must"
        ]
        expected_new_must = [name for name in addition_names if next(field for field in expected_proto_fields if field["canonical_name"] == name)["severity"] == "must"]
        require(op.get("must_promotions") == expected_promotions, f"{protocol} must_promotions drifted")
        require(op.get("new_must_fields") == expected_new_must, f"{protocol} new_must_fields drifted")

        cp = coverage_protocols.get(protocol)
        require(isinstance(cp, dict), f"coverage protocol {protocol} missing")
        require(cp.get("field_names") == expected_names, f"{protocol} coverage field names drifted")
        require(cp.get("must_fields") == expected_must, f"{protocol} coverage must fields drifted")
        require(cp.get("should_fields") == expected_should, f"{protocol} coverage should fields drifted")
        require(cp.get("field_count") == TARGET_COUNTS[protocol][0], f"{protocol} coverage field count drifted")
        require(cp.get("must_count") == TARGET_COUNTS[protocol][1], f"{protocol} coverage must count drifted")
        require(cp.get("should_count") == TARGET_COUNTS[protocol][2], f"{protocol} coverage should count drifted")
        require(cp.get("analyzer_component") == ANALYZERS[protocol], f"{protocol} analyzer component drifted")
        require(cp.get("analyzer_version_state") == "planned" and cp.get("delivery_state") == "planned", f"{protocol} coverage status drifted")

    require([field["canonical_name"] for field in expected_effective] == field_names, "coverage field order does not equal deterministic merge")
    expected_by_name = {field["canonical_name"]: field for field in expected_effective}
    for coverage_field in coverage_fields:
        name = coverage_field["canonical_name"]
        core = {key: value for key, value in coverage_field.items() if key not in COVERAGE_ONLY_KEYS}
        require(core == expected_by_name[name], f"coverage field {name} differs from baseline+patch/additions merge")
        require(coverage_field.get("implementation_state") == "planned", f"{name} implementation_state must remain planned")
        require(coverage_field.get("verification_state") == "not_verified", f"{name} must not be marked verified")
        require(coverage_field.get("source_anchor_state") == "planned", f"{name} source anchor state drifted")
        require(coverage_field.get("evidence_refs") == [], f"{name} must not invent evidence refs")
        protocol = name.split(".", 1)[0]
        require(coverage_field.get("analyzer_component") == ANALYZERS[protocol], f"{name} analyzer component drifted")
        require(str(coverage_field.get("analyzer_version", "")).endswith("-planned-" + protocol), f"{name} planned analyzer version drifted")
        if protocol == "oracle":
            require(coverage_field.get("pre_delivery_state") == "not_observed", f"{name} Oracle pre-delivery state drifted")
            expected_pre_delivery_reason = (
                "R_FIELD_DECODE_UNSUPPORTED"
                if name in {"oracle.statement_kind", "oracle.sql_class"}
                else "R_ANALYZER_UNAVAILABLE"
            )
            require(
                coverage_field.get("pre_delivery_reason") == expected_pre_delivery_reason,
                f"{name} Oracle pre-delivery reason drifted",
            )
        else:
            require("pre_delivery_state" not in coverage_field and "pre_delivery_reason" not in coverage_field, f"{name} unexpected pre-delivery override")

    protocol_sets = {protocol: {name for name in field_names if name.startswith(protocol + ".")} for protocol in PROTOCOLS}
    for coverage_field in coverage_fields:
        protocol = coverage_field["canonical_name"].split(".", 1)[0]
        _validate_field(coverage_field, protocol_sets[protocol])

    predicates: dict[str, Any] = {}
    dependency_graph: dict[str, set[str]] = {}
    for coverage_field in coverage_fields:
        name = coverage_field["canonical_name"]
        protocol = name.split(".", 1)[0]
        predicate = coverage_field.get("applicability_predicate")
        refs = _validate_predicate(
            predicate,
            owner=name,
            protocol=protocol,
            protocol_fields=protocol_sets[protocol],
        )
        predicates[name] = predicate
        dependency_graph[name] = refs

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visited:
            return
        require(name not in visiting, f"predicate reference graph contains a cycle at {name}")
        visiting.add(name)
        for target in dependency_graph.get(name, set()):
            visit(target)
        visiting.remove(name)
        visited.add(name)

    for name in dependency_graph:
        visit(name)

    sql_predicate = {"op": "eq", "field": "mssql.tds_packet_type", "value": "sql_batch"}
    for name in ("mssql.sql_template", "mssql.sql_sha256", "mssql.sql_class"):
        require(predicates.get(name) == sql_predicate, f"{name} must be applicable only to SQL batch")
    rpc_predicate = {"op": "in", "field": "mssql.tds_packet_type", "values": ["rpc"]}
    for name in ("mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256"):
        require(predicates.get(name) == rpc_predicate, f"{name} must be synchronized to RPC packets")


def _check_special_semantics(overlay: Mapping[str, Any], coverage: Mapping[str, Any]) -> None:
    fields = {field["canonical_name"]: field for field in coverage["fields"]}
    policy = overlay["policy"]

    predicate_policy = policy.get("applicability_predicate")
    require(
        isinstance(predicate_policy, dict)
        and "ambiguous TDS 0x0F" in str(predicate_policy.get("mssql_packet_type_0x0f_rule", ""))
        and "applicable=true" in str(predicate_policy.get("mssql_packet_type_0x0f_rule", ""))
        and "R_FIELD_DECODE_UNSUPPORTED" in str(predicate_policy.get("mssql_packet_type_0x0f_rule", "")),
        "MSSQL 0x0F tri-valued predicate pin drifted",
    )
    require(
        "ambiguous packet type 0x0F" in str(policy.get("sql_template", {}).get("mssql_rpc_rule", "")),
        "MSSQL SQL-batch predicate/0x0F pin drifted",
    )

    tds_policy = policy.get("tds_error_ownership_and_0x0f")
    require(isinstance(tds_policy, dict), "TDS error ownership/0x0F policy missing")
    require(tds_policy.get("decision_record_sha256") == TDS_ERROR_DECISION_SHA, "TDS decision binding drifted")
    require(
        tds_policy.get("status") == "approved_contract_interpretation_without_v0_3_4_byte_change",
        "TDS decision scope/status drifted",
    )
    require(tds_policy.get("mssql_error_fields") == list(MSSQL_ERROR_FIELDS), "MSSQL error field ownership set drifted")
    owner = tds_policy.get("token_owner_rule")
    require(
        owner
        == {
            "auth_error": {"record_kind": "session", "error_phase": "auth", "example_error_number": 18456},
            "statement_error_without_result_set": {
                "record_kind": "statement",
                "error_phase": "statement",
                "packets": ["sql_batch", "rpc"],
            },
            "resultset_error": {
                "record_kind": "result_set",
                "error_phase": "statement",
                "event_key": ["session_key", "statement_index", "resultset_index"],
            },
            "protocol_error": {
                "error_phase": "protocol",
                "otherwise": "not_observed+R_FIELD_DECODE_UNSUPPORTED",
            },
            "v0_3_4_scope_result_interpretation": "scope=result means response/result-phase ownership; token-owner placement above controls record attachment in the typed observation",
        },
        "TDS ERROR token-owner mapping drifted",
    )
    packet_0x0f = tds_policy.get("packet_type_0x0f")
    require(
        packet_0x0f
        == {
            "classification": "ambiguous_between_rpc_batch_and_federated_auth",
            "field": "mssql.tds_packet_type",
            "resulting_state": "not_observed",
            "resulting_reason": "R_FIELD_DECODE_UNSUPPORTED",
            "payload_rule": "do not parse as RPC Batch; affected payload fields fail closed with not_observed+R_FIELD_DECODE_UNSUPPORTED and never present/guessed",
            "reserved_unemitted_enum_values": {
                "rpc_batch": {
                    "wire_byte": "0x0F",
                    "status": "reserved_unemitted_until_verified_discriminator",
                },
                "federated_auth": {
                    "wire_byte": "0x0F",
                    "status": "reserved_unemitted_until_verified_discriminator",
                },
            },
            "gap_id": "mssql_rpc_batch_type15_not_captured",
            "unknown_registered_type_rule": "unknown/unregistered packet types remain R_FIELD_ENUM_UNKNOWN",
        },
        "TDS 0x0F fail-closed policy drifted",
    )
    branches = tds_policy.get("ownership_branches")
    require(isinstance(branches, dict), "TDS ERROR ownership branches missing")
    expected_required_attachments = {
        "auth_error": {
            "record_kind": "session",
            "error_phase": "auth",
            "required_record_keys": ["session_key"],
            "forbidden_record_keys": ["statement_index", "resultset_index"],
            "forbidden_record_kinds": ["statement", "result_set"],
        },
        "statement_error_without_result_set": {
            "record_kind": "statement",
            "packet_types": ["sql_batch", "rpc"],
            "error_phase": "statement",
            "required_record_keys": ["session_key", "statement_index"],
            "forbidden_record_keys": ["resultset_index"],
            "forbidden_record_kinds": ["session", "result_set"],
        },
        "resultset_error": {
            "record_kind": "result_set",
            "error_phase": "statement",
            "required_record_keys": ["session_key", "statement_index", "resultset_index"],
            "forbidden_record_keys": [],
            "forbidden_record_kinds": ["session", "statement"],
        },
    }
    for branch_name, expected_subset in expected_required_attachments.items():
        branch = branches.get(branch_name)
        require(isinstance(branch, dict), f"TDS ownership branch missing: {branch_name}")
        for key, value in expected_subset.items():
            require(branch.get(key) == value, f"TDS ownership branch drifted: {branch_name}.{key}")
        require(
            branch.get("allowed_error_fields") == list(MSSQL_ERROR_FIELDS)
            and branch.get("required_field_cells_when_error_token_is_attached") == list(MSSQL_ERROR_FIELDS),
            f"TDS ownership branch field set drifted: {branch_name}",
        )
    require(
        tds_policy.get("golden_fixtures") == EXPECTED_TDS_ERROR_GOLDEN_FIXTURES,
        "TDS ownership/0x0F golden fixtures drifted",
    )

    oracle_policy = policy.get("oracle_fault_encryption_and_multi_error")
    require(isinstance(oracle_policy, dict), "Oracle fault/encryption/multi-error policy missing")
    require(
        oracle_policy.get("decision_record_sha256") == ORACLE_FAULT_MULTI_ERROR_DECISION_SHA
        and oracle_policy.get("status")
        == "approved_contract_interpretation_without_v0_3_4_byte_change",
        "Oracle fault/multi-error decision binding drifted",
    )
    require(
        oracle_policy.get("fault_encryption_precedence")
        == {
            "fault_reason_codes": [
                "R_OBJECT_TRUNCATED", "R_CAPTURE_LOSS", "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD",
            ],
            "connection_outcome_on_fault": {"state": "present", "value": "incomplete"},
            "fault_wins_over_encrypted_outcome": True,
            "encrypted_outcome_requires_complete_session": True,
            "preserve_encryption_state_fields": [
                "oracle.native_encryption", "oracle.tls_negotiated",
                "postgresql.ssl_negotiated", "mysql.ssl_negotiated",
                "mssql.tls_negotiated", "mssql.session_encryption", "redis.tls_detected",
            ],
            "inner_hidden_reason_precedence": [
                "R_ENCRYPTED_CONTENT", "R_OBJECT_TRUNCATED", "R_CAPTURE_LOSS",
                "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD",
            ],
            "incomplete_encryption_evidence_rule": "ClientHello-only or unestablished encryption must not emit R_ENCRYPTED_CONTENT; affected fields use the incomplete/fault reason and connection_outcome is incomplete",
            "false_encryption_value_rule": "tls_negotiated=false or native_encryption=false is present only for a complete clear observation that proves absence; a fault session takes the fault reason",
            "reason_coexistence_rule": "one ranked reason set drives field and record reasons; smallest rank number wins for a field and health.reason_codes is the deduplicated ranked union of actually emitted reasons",
        },
        "Oracle fault-vs-encryption precedence drifted",
    )
    require(
        oracle_policy.get("multi_error_fields")
        == {
            "owning_events": ["session auth", "no-result statement", "result-set child"],
            "per_field_independent": True,
            "identical_values": "idempotent present",
            "differing_values": "only that field is not_observed+R_FIELD_DECODE_UNSUPPORTED; never first-wins, last-wins, overwrite, pick, or concatenate",
            "oracle_fields": ["oracle.error_code", "oracle.error_phase", "oracle.error_message_sha256"],
            "message_independence": "different code with identical raw message bytes keeps error_message_sha256 present; compare code, phase, and message independently",
            "session_auth_last_wins_forbidden": True,
            "ora_01403_rule": "suppress only in a real fetch-end context; never apply a blanket suppression to non-fetch 0x10/0x06 responses",
            "token_owner_binding": TDS_ERROR_DECISION_SHA,
        },
        "Oracle per-field multi-error policy drifted",
    )
    require(
        oracle_policy.get("oracle_auth_mechanism")
        == {
            "enum": ["password", "o5logon", "os_auth", "kerberos", "ssl_cert", "external", "other"],
            "status": "closed_candidate_pending_real_oracle_corpus_confirmation",
            "unknown_rule": "unknown or unlisted mechanism -> not_observed+R_FIELD_ENUM_UNKNOWN; never fabricate other",
        },
        "Oracle auth-mechanism candidate enum drifted",
    )
    require(
        oracle_policy.get("nne_descriptor_only")
        == {
            "fields": [
                "oracle.service_name", "oracle.sid", "oracle.username", "oracle.client_program",
                "oracle.client_machine", "oracle.terminal",
            ],
            "allowed_source": "plaintext TNS CONNECT descriptor actually observed in this session",
            "missing_value_rule": "missing descriptor fields remain absent or not_observed per four-state rules; never fabricate or backfill from later TTC auth globals",
            "command_code_excluded": True,
        },
        "Oracle NNE descriptor-only rule drifted",
    )
    require(
        oracle_policy.get("parser_gap_fields")
        == {
            "fields": ["oracle.statement_kind", "oracle.sql_class"],
            "state": "not_observed",
            "reason": "R_FIELD_DECODE_UNSUPPORTED",
            "rule": "remain not_observed+R_FIELD_DECODE_UNSUPPORTED until a real SQL/PLSQL parser is implemented; keyword heuristics are forbidden",
            "gap_tracking": ["Gate2", "Gate3"],
        },
        "Oracle SQL parser-gap policy drifted",
    )
    require(
        oracle_policy.get("golden_fixtures") == EXPECTED_ORACLE_FAULT_GOLDEN_FIXTURES,
        "Oracle fault/encryption/multi-error golden fixtures drifted",
    )

    decode_policy = policy.get("protocol_decode_failure_outcome")
    require(isinstance(decode_policy, dict), "protocol decode-failure policy missing")
    require(
        decode_policy.get("decision_record_sha256")
        == PROTOCOL_DECODE_FAILURE_DECISION_SHA
        and decode_policy.get("status")
        == "approved_contract_interpretation_without_v0_3_4_byte_change"
        and decode_policy.get("rule") == PROTOCOL_DECODE_FAILURE_RULE,
        "protocol decode-failure decision binding drifted",
    )
    require(
        decode_policy.get("fault_conditions")
        == [
            "ambiguous packet type or framing that cannot be disambiguated (for example TDS 0x0F between rpc_batch and federated_auth)",
            "unknown or undecodable response token",
            "unsupported framing or profile that prevents the session content from being fully trusted",
        ]
        and decode_policy.get("outcome_rules")
        == {
            "protocol_fault": "connection_outcome=present incomplete, never ok",
            "decodable_protocol_error": "connection_outcome=present error when a decodable driver/server ERROR response is present",
            "auth_failure": "connection_outcome=present auth_failed when authentication failed",
            "ok": "connection_outcome=present ok only when decoding is complete and no unresolved protocol fault remains",
        }
        and decode_policy.get("fault_effects")
        == {
            "error_phase": "protocol where error fields apply",
            "record_and_health_reasons": "include R_FIELD_DECODE_UNSUPPORTED or the applicable ranked fault reason",
            "earlier_complete_fields": "preserved",
            "uncertainty_default": "never ok",
        },
        "protocol decode-failure outcome rules drifted",
    )
    require(
        decode_policy.get("golden_fixtures")
        == EXPECTED_PROTOCOL_DECODE_GOLDEN_FIXTURES,
        "protocol decode-failure golden fixtures drifted",
    )

    reason_delta = overlay.get("reason_code_delta")
    require(isinstance(reason_delta, dict), "reason_code_delta missing")
    registry = reason_delta.get("full_effective_registry")
    require(isinstance(registry, list) and len(registry) == 12, "effective reason registry must contain 12 codes")
    require([item.get("code") for item in registry] == list(REASON_ORDER), "reason total order drifted")
    require([item.get("rank") for item in registry] == list(range(1, 13)), "reason ranks drifted")
    decode = registry[8]
    require(decode.get("code") == "R_FIELD_DECODE_UNSUPPORTED", "decode-unsupported rank drifted")
    require(decode.get("applicable_scopes") == ["field", "health"], "decode-unsupported must apply to field and health")
    require(decode.get("allowed_field_states") == ["not_observed"], "decode-unsupported state drifted")
    require(decode.get("value_policy") == "null_only", "decode-unsupported must be null-only")
    require(reason_delta.get("full_precedence") == list(REASON_ORDER), "reason precedence drifted")
    require(reason_delta.get("not_observed_reason_codes") == list(NOT_OBSERVED_CODES), "not_observed reason set drifted")
    require(reason_delta.get("parse_blind_reason_codes") == list(PARSE_BLIND_CODES), "parse_blind_B drifted")
    require(reason_delta.get("health_reason_codes") == list(HEALTH_CODES), "health reason set drifted")
    coverage_reasons = coverage.get("reason_codes")
    require(coverage_reasons.get("registry") == registry, "coverage reason registry differs from overlay")
    require(coverage_reasons.get("precedence") == list(REASON_ORDER), "coverage reason precedence drifted")
    require(coverage_reasons.get("not_observed_reason_codes") == list(NOT_OBSERVED_CODES), "coverage not_observed set drifted")
    require(coverage_reasons.get("parse_blind_reason_codes") == list(PARSE_BLIND_CODES), "coverage parse_blind_B drifted")
    require(coverage_reasons.get("health_reason_codes") == list(HEALTH_CODES), "coverage health reason set drifted")
    require(overlay.get("parse_blind_B") == coverage.get("parse_blind_B") == list(PARSE_BLIND_CODES), "top-level parse_blind_B drifted")
    require(policy.get("blind_metrics", {}).get("parse_blind_B") == list(PARSE_BLIND_CODES), "policy parse_blind_B drifted")
    require(policy.get("reason_codes", {}).get("full_precedence") == list(REASON_ORDER), "policy reason precedence drifted")

    outcome_policy = policy.get("connection_outcome")
    require(isinstance(outcome_policy, dict), "connection_outcome policy missing")
    b7_reasons = ["R_OBJECT_TRUNCATED", "R_CAPTURE_LOSS", "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD"]
    require(outcome_policy.get("incomplete_value") == "incomplete", "B7 incomplete value drifted")
    require(outcome_policy.get("incomplete_reason_codes") == b7_reasons, "B7 incomplete reason set drifted")
    require("affected field cells" in str(outcome_policy.get("incomplete_rule", "")), "B7 affected-field rule missing")
    require("never invent values" in str(outcome_policy.get("incomplete_rule", "")), "B7 sentinel prohibition missing")
    require(
        "always emits present incomplete"
        in str(outcome_policy.get("fault_wins_over_encrypted_outcome", ""))
        and outcome_policy.get("fault_preserves_encryption_state_fields")
        == ["tls_negotiated", "native_encryption", "session_encryption"]
        and outcome_policy.get("inner_hidden_reason_precedence")
        == [
            "R_ENCRYPTED_CONTENT",
            "R_OBJECT_TRUNCATED",
            "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE",
            "R_MALFORMED_RECORD",
        ]
        and "never selects R_ENCRYPTED_CONTENT"
        in str(outcome_policy.get("incomplete_encryption_evidence", ""))
        and outcome_policy.get("false_encryption_values_require_complete_clear_absence") is True
        and "smallest rank number wins"
        in str(outcome_policy.get("coexisting_fault_reasons", ""))
        and "login-packet inner fields remain R_ENCRYPTED_CONTENT"
        in str(outcome_policy.get("mssql_login_only_rule", "")),
        "fault-vs-encryption outcome policy drifted",
    )
    for protocol in PROTOCOLS:
        name = f"{protocol}.connection_outcome"
        field = fields.get(name)
        require(field is not None, f"{name} missing")
        enum = field["type"].get("enum") or []
        require({"ok", "auth_failed", "error", "incomplete", "encrypted"} <= set(enum), f"{name} enum drifted")
        derivation = field.get("derivation")
        require(isinstance(derivation, dict), f"{name} derivation missing")
        require(derivation.get("incomplete_value") == "incomplete", f"{name} B7 value missing")
        require(derivation.get("incomplete_reason_codes") == b7_reasons, f"{name} B7 reasons missing")
        require("affected fields are not_observed" in str(derivation.get("incomplete_rule", "")), f"{name} B7 field rule missing")
        require(
            derivation.get("protocol_decode_failure_rule")
            == PROTOCOL_DECODE_FAILURE_RULE,
            f"{name} protocol decode-failure rule missing",
        )

    expected_pre_encryption = {
        protocol: [f"{protocol}.{short}" for short in PRE_ENCRYPTION_SHORT[protocol]]
        for protocol in PROTOCOLS
    }
    retained = {f"{protocol}.connection_outcome": ["encrypted"] for protocol in PROTOCOLS}
    for document_name, document in (("overlay", overlay), ("coverage", coverage)):
        require(document.get("pre_encryption_preserved_fields") == expected_pre_encryption, f"{document_name} pre-encryption whitelist drifted")
        require(document.get("pre_encryption_retained_values") == retained, f"{document_name} retained pre-encryption values drifted")
        require(isinstance(document.get("pre_encryption_rule"), str) and document["pre_encryption_rule"], f"{document_name} pre-encryption rule missing")
        rules = document.get("oracle_pre_encryption_mode_rules")
        require(isinstance(rules, dict), f"{document_name} Oracle mode rules missing")
        require(rules.get("nne_native_encryption", {}).get("connection_outcome") == "present encrypted", f"{document_name} Oracle NNE outcome drifted")
        require(rules.get("tcps_tls", {}).get("connection_outcome") == "present encrypted", f"{document_name} Oracle TCPS outcome drifted")
        require(rules.get("tcps_tls", {}).get("allowed_present_fields") == ["tls_negotiated"], f"{document_name} Oracle TCPS whitelist drifted")
    require(policy.get("pre_encryption_preserved_fields") == expected_pre_encryption, "policy pre-encryption whitelist drifted")
    require(policy.get("pre_encryption_retained_values") == retained, "policy retained values drifted")
    require("command_code" not in expected_pre_encryption["oracle"], "command_code must remain excluded")
    require(expected_pre_encryption["oracle"] == ["oracle.native_encryption", "oracle.tls_negotiated", "oracle.service_name", "oracle.sid", "oracle.username", "oracle.client_program", "oracle.client_machine", "oracle.terminal"], "Oracle whitelist exact set drifted")

    resultset_policy = policy.get("resultset_index")
    require(resultset_policy.get("mode") == "adopted_unconditionally", "resultset_index must stay adopted unconditionally")
    require(resultset_policy.get("protocols") == ["postgresql", "mysql", "mssql", "oracle"], "resultset_index protocol set drifted")
    require(resultset_policy.get("event_key") == ["session_key", "statement_index", "resultset_index"], "resultset event key drifted")
    for protocol in ("postgresql", "mysql", "mssql", "oracle"):
        field = fields[f"{protocol}.resultset_index"]
        require(field.get("priority") == "P1" and field.get("severity") == "should", f"{protocol}.resultset_index priority drifted")
        require(field["type"]["kind"] == "integer" and field["type"]["min"] == 1, f"{protocol}.resultset_index type drifted")
        require(field["allowed_states"] == ["present", "not_observed", "absent"], f"{protocol}.resultset_index states drifted")

    raw_sql_policy = policy.get("raw_sql_ref")
    require(raw_sql_policy.get("enabled") is False, "raw_sql_ref must remain disabled")
    require(raw_sql_policy.get("phase_default_state") == "not_applicable", "raw_sql_ref default state drifted")
    require(raw_sql_policy.get("phase_default_reason") == "R_FIELD_NOT_APPLICABLE", "raw_sql_ref default reason drifted")
    require([name for name in fields if name.endswith(".raw_sql_ref")] == [f"{p}.raw_sql_ref" for p in ("postgresql", "mysql", "mssql", "oracle")], "raw_sql_ref field set drifted")

    rpc_policy = policy.get("rpc_proc_name")
    require(rpc_policy.get("mode") == "synchronized_present_pair", "RPC pair mode drifted")
    require(rpc_policy.get("fields") == ["mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256"], "RPC pair fields drifted")
    for name in rpc_policy["fields"]:
        require(fields[name].get("priority") == "P0" and fields[name].get("severity") == "must", f"{name} must remain P0/must")

    require({name for name in fields if name.endswith(".error_message_sha256")} == {"postgresql.error_message_sha256", "redis.error_message_sha256", "mssql.error_message_sha256", "oracle.error_message_sha256"}, "error-message field set drifted")
    require("mysql.error_message_sha256" not in fields, "MySQL must not add error_message_sha256")
    require(policy["pre_encryption_preserved_fields"]["oracle"] == expected_pre_encryption["oracle"], "Oracle whitelist copy drifted")
    for protocol in PROTOCOLS:
        require(overlay["protocols"][protocol].get("pre_encryption_preserved_fields") == expected_pre_encryption[protocol], f"{protocol} overlay whitelist drifted")
        require(overlay["protocols"][protocol].get("pre_encryption_retained_values") == {f"{protocol}.connection_outcome": ["encrypted"]}, f"{protocol} overlay retained values drifted")
        require(coverage["protocols"][protocol].get("pre_encryption_preserved_fields") == expected_pre_encryption[protocol], f"{protocol} coverage whitelist drifted")
        require(coverage["protocols"][protocol].get("pre_encryption_retained_values") == {f"{protocol}.connection_outcome": ["encrypted"]}, f"{protocol} coverage retained values drifted")

    expected_error_fields = {
        "mssql.error_severity": (0, 25),
        "mssql.error_state": (0, 255),
        "mssql.error_line": (0, 4294967295),
    }
    for name, (minimum, maximum) in expected_error_fields.items():
        field = fields[name]
        require(field["priority"] == "P1" and field["severity"] == "should", f"{name} must remain P1/should")
        require(field["type"]["kind"] == "integer" and field["type"]["min"] == minimum and field["type"]["max"] == maximum, f"{name} type range drifted")
        require(field["allowed_states"] == ["present", "not_observed", "absent"], f"{name} states drifted")
        require(field["normalization_version"] is None, f"{name} must not add a hash normalization")
        require(field["delivery_state"] == "planned_pending_PR4_real_TDS_capture", f"{name} must remain pending PR-4 real TDS evidence")

    expected_record_attachment = {
        "session_auth": {"record_kind": "session", "error_phase": "auth"},
        "statement_without_result_set": {"record_kind": "statement", "error_phase": "statement"},
        "result_set": {"record_kind": "result_set", "error_phase": "statement"},
        "protocol": {"error_phase": "protocol", "otherwise": "not_observed+R_FIELD_DECODE_UNSUPPORTED"},
    }
    for name in MSSQL_ERROR_FIELDS:
        field = fields[name]
        require(field.get("scope") == "result", f"{name} v0.3.4 scope=result metadata drifted")
        derivation = field.get("derivation")
        require(isinstance(derivation, dict), f"{name} token-owner derivation missing")
        require(derivation.get("token_owner_rule") == "tds-error-ownership-v1", f"{name} token-owner rule missing")
        require(derivation.get("record_attachment") == expected_record_attachment, f"{name} record attachment drifted")
        require(
            "scope=result is response/result-phase ownership" in str(derivation.get("scope_interpretation", "")),
            f"{name} scope interpretation missing",
        )
    require(
        "Class>25" in str(fields["mssql.error_severity"].get("derivation", {}).get("profile_rule", ""))
        and "R_MALFORMED_RECORD" in str(fields["mssql.error_severity"].get("derivation", {}).get("profile_rule", "")),
        "mssql.error_severity Class>25 rule drifted",
    )
    require(
        "4-byte" in str(fields["mssql.error_line"].get("derivation", {}).get("profile_rule", ""))
        and "R_FIELD_DECODE_UNSUPPORTED" in str(fields["mssql.error_line"].get("derivation", {}).get("profile_rule", "")),
        "mssql.error_line profile rule drifted",
    )
    require(
        fields["mssql.error_phase"].get("derivation", {}).get("allowed_values")
        == ["auth", "statement", "protocol"],
        "mssql.error_phase token-owner enum drifted",
    )
    oracle_multi_error_rule = (
        "same owning event (session auth, no-result statement, or result-set child) with multiple Oracle error codes: "
        "identical ORA-xxxxx values are idempotent present; any two observed codes that differ "
        "(including the same message text with different codes) emit not_observed+R_FIELD_DECODE_UNSUPPORTED; "
        "never choose the first or last, overwrite, or concatenate"
    )
    oracle_error_code = fields["oracle.error_code"]
    require(
        oracle_error_code.get("multi_error_rule") == oracle_multi_error_rule
        and oracle_error_code.get("derivation", {}).get("multi_error_rule")
        == oracle_multi_error_rule,
        "oracle.error_code multi-error fail-closed rule drifted",
    )
    oracle_error_phase_rule = (
        "same owning event with multiple Oracle ERROR blocks: all errors with the same "
        "auth/statement/protocol phase are idempotently present; differing phases emit "
        "not_observed+R_FIELD_DECODE_UNSUPPORTED; never present unknown and never use first-wins or last-wins"
    )
    oracle_error_phase = fields["oracle.error_phase"]
    require(
        oracle_error_phase.get("multi_error_rule") == oracle_error_phase_rule
        and oracle_error_phase.get("derivation", {}).get("multi_error_rule")
        == oracle_error_phase_rule
        and oracle_error_phase.get("derivation", {}).get("allowed_values")
        == ["auth", "statement", "protocol"],
        "oracle.error_phase multi-error rule drifted",
    )
    oracle_message_rule = (
        "same owning event with multiple Oracle ERROR blocks: compare each message independently from code "
        "and phase; identical raw message bytes are idempotently present as one hash; differing messages emit "
        "only this field as not_observed+R_FIELD_DECODE_UNSUPPORTED; never choose first/last, overwrite, "
        "concatenate, or select"
    )
    oracle_error_message = fields["oracle.error_message_sha256"]
    require(
        oracle_error_message.get("multi_error_rule") == oracle_message_rule
        and oracle_error_message.get("derivation", {}).get("multi_error_rule")
        == oracle_message_rule
        and "does not change the message hash outcome"
        in str(oracle_error_message.get("derivation", {}).get("per_field_independence", "")),
        "oracle.error_message_sha256 independent multi-error rule drifted",
    )
    for name in ("oracle.statement_kind", "oracle.sql_class"):
        require(
            fields[name].get("derivation")
            == {
                "kind": "derived_protocol_state",
                "implementation_gap": "oracle-sql-plsql-parser-pending",
                "required_state": "not_observed",
                "required_reason": "R_FIELD_DECODE_UNSUPPORTED",
                "keyword_heuristics_forbidden": True,
            },
            f"{name} parser-gap derivation drifted",
        )

    sql_batch_predicate = {
        "op": "eq",
        "field": "mssql.tds_packet_type",
        "value": "sql_batch",
    }
    for name in ("mssql.sql_template", "mssql.sql_sha256", "mssql.sql_class"):
        require(fields[name].get("applicability_predicate") == sql_batch_predicate, f"{name} SQL-batch predicate drifted")
    rpc_predicate = {
        "op": "in",
        "field": "mssql.tds_packet_type",
        "values": ["rpc"],
    }
    for name in ("mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256"):
        require(fields[name].get("applicability_predicate") == rpc_predicate, f"{name} RPC predicate drifted")
    packet_enum = fields["mssql.tds_packet_type"]["type"].get("enum") or []
    require(
        {"rpc_batch", "federated_auth"} <= set(packet_enum),
        "MSSQL packet-type enum values must remain registered for 0x0F fail-closed policy",
    )
    packet_type_derivation = fields["mssql.tds_packet_type"].get("derivation")
    require(
        isinstance(packet_type_derivation, dict)
        and "ambiguous between rpc_batch and federated_auth"
        in str(packet_type_derivation.get("packet_type_0x0f_rule", ""))
        and "not_observed+R_FIELD_DECODE_UNSUPPORTED"
        in str(packet_type_derivation.get("packet_type_0x0f_rule", ""))
        and "never present rpc_batch/federated_auth"
        in str(packet_type_derivation.get("packet_type_0x0f_rule", ""))
        and packet_type_derivation.get("reserved_unemitted_enum_values")
        == {
            "rpc_batch": {
                "wire_byte": "0x0F",
                "status": "reserved_unemitted_until_verified_discriminator",
            },
            "federated_auth": {
                "wire_byte": "0x0F",
                "status": "reserved_unemitted_until_verified_discriminator",
            },
        }
        and packet_type_derivation.get("gap_id") == "mssql_rpc_batch_type15_not_captured",
        "MSSQL packet-type 0x0F field derivation drifted",
    )
    for name, field in fields.items():
        if name not in expected_error_fields:
            require(field["delivery_state"] == "planned", f"{name} must remain planned")

    done_flags = fields["mssql.done_status_flags"]
    require(done_flags["type"]["kind"] == "integer" and done_flags["type"]["max"] == 4294967295, "mssql.done_status_flags must remain uint32 numeric")
    mysql_statement = fields["mysql.statement_index"]
    require("多语句" in str(mysql_statement.get("blind_spot_and_boundary", "")), "MySQL multiple-statement pin missing")
    require("stmt_id" in str(mysql_statement.get("blind_spot_and_boundary", "")), "MySQL prepared statement pin missing")

    oracle_auth = fields["oracle.auth_mechanism"]
    expected_oracle_auth = ["password", "o5logon", "os_auth", "kerberos", "ssl_cert", "external", "other"]
    require(oracle_auth["type"].get("enum") == expected_oracle_auth, "Oracle auth enum drifted")
    require(oracle_auth["normalization_version"] is None, "Oracle auth enum must not invent normalization")
    error_phase = fields["postgresql.error_phase"]
    require(error_phase["type"].get("enum") == ["auth", "statement", "protocol"], "error_phase enum drifted")
    for name, field in fields.items():
        if name.endswith(".error_phase"):
            require("unknown" not in (field["type"].get("enum") or []), f"{name} must not include unknown enum fallback")
            require(
                (field.get("derivation") or {}).get("protocol_decode_failure_rule")
                == PROTOCOL_DECODE_FAILURE_RULE,
                f"{name} protocol decode-failure phase rule missing",
            )

    pins = policy.get("appendix_a_implementation_pins")
    require(isinstance(pins, dict), "Appendix A implementation pins missing")
    mssql_pins = pins.get("mssql", {})
    require("token-owner" in str(mssql_pins.get("error_token_owner", "")).lower() or "ERROR token ownership" in str(mssql_pins.get("error_token_owner", "")), "MSSQL error token-owner pin missing")
    require(
        "0x0F" in str(mssql_pins.get("packet_type_0x0f", ""))
        and "R_FIELD_DECODE_UNSUPPORTED" in str(mssql_pins.get("packet_type_0x0f", ""))
        and "never guess" in str(mssql_pins.get("packet_type_0x0f", "")),
        "MSSQL 0x0F fail-closed pin missing",
    )
    require("per-field independent" in str(mssql_pins.get("multi_error_fields", "")), "MSSQL per-field error independence pin missing")
    require("DONEINPROC" in str(pins.get("mssql", {}).get("done_rowcount", "")), "DONEINPROC pin missing")
    require("numeric" in str(pins.get("mssql", {}).get("done_status_flags", "")), "uint32 numeric pin missing")
    require("03 00 01" in str(pins.get("mysql", {}).get("com_query_multistatement", "")), "MySQL prefix pin missing")
    require("COM_STMT_PREPARE" in str(pins.get("mysql", {}).get("prepared_statement", "")), "MySQL prepared pin missing")
    require("successful COM_CHANGE_USER" in str(pins.get("mysql", {}).get("change_user", "")), "MySQL change-user pin missing")
    require("client-supplied" in str(pins.get("oracle", {}).get("username_identity", "")), "Oracle username pin missing")
    oracle_pins = pins.get("oracle", {})
    require(
        "connection_outcome=present incomplete"
        in str(oracle_pins.get("fault_vs_encryption", ""))
        and "ClientHello-only" in str(oracle_pins.get("fault_vs_encryption", ""))
        and "compare error_code, error_phase, and error_message_sha256 independently"
        in str(oracle_pins.get("multi_error_fields", "")),
        "Oracle fault/encryption and multi-error implementation pins drifted",
    )
    require(
        "password,o5logon,os_auth,kerberos,ssl_cert,external,other"
        in str(oracle_pins.get("auth_mechanism", ""))
        and "service_name,sid,username,client_program,client_machine,terminal"
        in str(oracle_pins.get("nne_descriptor_only", ""))
        and "statement_kind and sql_class remain not_observed+R_FIELD_DECODE_UNSUPPORTED"
        in str(oracle_pins.get("parser_gap", "")),
        "Oracle enum/NNE/parser-gap implementation pins drifted",
    )


def _cell_present_schema(field: Mapping[str, Any]) -> dict[str, Any]:
    field_type = field["type"]
    kind = field_type["kind"]
    if kind == "enum":
        return {"type": "string", "enum": field_type["enum"]}
    if kind == "string":
        schema: dict[str, Any] = {"type": "string"}
        if field_type.get("min_chars") is not None:
            schema["minLength"] = field_type["min_chars"]
        if field_type.get("max_chars") is not None:
            schema["maxLength"] = field_type["max_chars"]
        if field_type.get("pattern") is not None:
            schema["pattern"] = field_type["pattern"]
        return schema
    if kind == "integer":
        return {"type": "integer", "minimum": field_type["min"], "maximum": field_type["max"]}
    return {"type": "boolean"}


def _check_schema(schema: Mapping[str, Any], coverage: Mapping[str, Any]) -> None:
    require(schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema", "schema dialect drifted")
    require(schema.get("$id") == "urn:xbits:db-observation:v1", "schema id drifted")
    require(schema.get("type") == "object" and schema.get("additionalProperties") is False, "top-level schema must be closed object")
    required_top = ["schema", "db_session", "protocol", "record_kind", "capture_ts_ns", "visibility", "fields", "health", "security"]
    require(schema.get("required") == required_top, "top-level required list drifted")
    properties = schema.get("properties")
    require(isinstance(properties, dict), "top-level properties missing")
    require(set(properties) == {"schema", "db_session", "protocol", "record_kind", "capture_ts_ns", "visibility", "fields", "record_reason_codes", "health", "security", "normalization_versions"}, "top-level properties drifted")
    require(properties.get("schema", {}).get("const") == "xbits.db-observation/v1", "observation schema const drifted")
    require(properties.get("db_session", {}).get("$ref") == "#/$defs/db_session", "db_session must be top-level in every record")
    require(properties.get("protocol", {}).get("enum") == list(PROTOCOLS), "schema protocol enum drifted")
    require(properties.get("record_kind", {}).get("enum") == ["db.session", "db.statement", "db.command", "db.result_set"], "record kind enum drifted")
    require(properties.get("visibility", {}).get("enum") == ["clear", "encrypted", "truncated", "capture_loss", "malformed", "analyzer_unavailable"], "visibility enum drifted")
    capture = properties.get("capture_ts_ns", {})
    require(capture.get("type") == "integer" and capture.get("minimum") == 1 and capture.get("maximum") == 18446744073709551615, "capture timestamp range drifted")
    record_reasons = properties.get("record_reason_codes", {})
    require(record_reasons.get("items", {}).get("enum") == list(NOT_OBSERVED_CODES), "record reason enum drifted")
    require(record_reasons.get("uniqueItems") is True, "record reasons must be unique")
    security = properties.get("security", {})
    require(security.get("additionalProperties") is False, "security object must be closed")
    require(security.get("properties", {}).get("contains_raw_payload", {}).get("const") is False, "schema must forbid raw payloads")
    require(security.get("properties", {}).get("redaction_policy", {}).get("const") == "xbits.db-safe-observation-v1", "redaction policy const drifted")

    defs = schema.get("$defs")
    require(isinstance(defs, dict), "$defs missing")
    db_session = defs.get("db_session")
    require(isinstance(db_session, dict), "db_session definition missing")
    require(db_session.get("additionalProperties") is False, "db_session must be closed")
    required_db = ["schema", "engine_id", "capture_scope_id", "analyzer_component", "analyzer_version", "session_start_ts_ns", "method", "session_key"]
    require(db_session.get("required") == required_db, "db_session required paths drifted")
    db_session_properties = db_session.get("properties")
    require(set(db_session_properties) == {"schema", "engine_id", "capture_scope_id", "analyzer_component", "analyzer_version", "session_start_ts_ns", "method", "zeek_uid", "fallback", "session_key"}, "db_session property set drifted")
    require(db_session_properties.get("schema", {}).get("const") == "xbits.db-session/v1", "db_session schema const drifted")
    require(db_session_properties.get("engine_id", {}).get("$ref") == "#/$defs/event_id", "db_session engine_id ref drifted")
    require(db_session_properties.get("capture_scope_id", {}).get("$ref") == "#/$defs/event_id", "db_session capture_scope_id ref drifted")
    require(db_session_properties.get("analyzer_component", {}).get("enum") == [ANALYZERS[protocol] for protocol in PROTOCOLS], "analyzer component enum drifted")
    require(db_session_properties.get("session_start_ts_ns", {}).get("$ref") == "#/$defs/timestamp_ns", "session_start_ts_ns ref drifted")
    require(db_session_properties.get("method", {}).get("enum") == ["uid", "tuple"], "db_session method enum drifted")
    require(db_session_properties.get("session_key", {}).get("pattern") == SESSION_KEY_RE.pattern, "session_key pattern drifted")
    method_branches = db_session.get("oneOf")
    require(isinstance(method_branches, list) and len(method_branches) == 2, "db_session method oneOf drifted")
    uid_branch = next((branch for branch in method_branches if branch.get("properties", {}).get("method", {}).get("const") == "uid"), None)
    tuple_branch = next((branch for branch in method_branches if branch.get("properties", {}).get("method", {}).get("const") == "tuple"), None)
    require(uid_branch is not None and tuple_branch is not None, "db_session uid/tuple branches missing")
    require(uid_branch.get("properties", {}).get("zeek_uid", {}).get("type") == "string", "uid method must require string zeek_uid")
    require(uid_branch.get("properties", {}).get("fallback") == {"type": "null"}, "uid method must require null/absent fallback")
    require({"method", "zeek_uid"} <= set(uid_branch.get("required", [])), "uid branch required fields drifted")
    require(tuple_branch.get("properties", {}).get("zeek_uid") == {"type": "null"}, "tuple method must require null/absent zeek_uid")
    require(tuple_branch.get("properties", {}).get("fallback", {}).get("$ref") == "#/$defs/fallback", "tuple method fallback ref drifted")
    require({"method", "fallback"} <= set(tuple_branch.get("required", [])), "tuple branch required fields drifted")

    fallback = defs.get("fallback")
    require(isinstance(fallback, dict) and fallback.get("additionalProperties") is False, "fallback must be closed")
    require(fallback.get("required") == ["transport", "orig_h", "orig_p", "resp_h", "resp_p", "first_packet_ts_ns"], "fallback required paths drifted")
    ff = fallback.get("properties")
    require(set(ff) == {"transport", "orig_h", "orig_p", "resp_h", "resp_p", "first_packet_ts_ns"}, "fallback properties drifted")
    require(ff.get("transport", {}).get("const") == "tcp", "fallback transport must be tcp")
    require(ff.get("orig_h", {}).get("$ref") == "#/$defs/ip_text" and ff.get("resp_h", {}).get("$ref") == "#/$defs/ip_text", "fallback IP refs drifted")
    for port_name in ("orig_p", "resp_p"):
        port = ff.get(port_name, {})
        require(port.get("type") == "integer" and port.get("minimum") == 1 and port.get("maximum") == 65535, f"fallback {port_name} range drifted")
    require(ff.get("first_packet_ts_ns", {}).get("$ref") == "#/$defs/timestamp_ns", "fallback first packet timestamp ref drifted")
    timestamp = defs.get("timestamp_ns", {})
    require(timestamp.get("type") == "integer" and timestamp.get("minimum") == 1 and timestamp.get("maximum") == 18446744073709551615, "timestamp_ns range drifted")

    fields = {field["canonical_name"]: field for field in coverage["fields"]}
    field_names = list(fields)
    field_cells = defs.get("field_cells")
    require(isinstance(field_cells, dict) and list(field_cells) == field_names, "schema field cell set/order drifted")
    for name, field in fields.items():
        cell = field_cells[name]
        require(cell.get("type") == "object" and cell.get("additionalProperties") is False, f"{name} cell must be closed")
        require(set(cell.get("required", [])) == {"state", "value", "reason_code", "witness_type"}, f"{name} cell required fields drifted")
        cell_props = cell.get("properties")
        require(isinstance(cell_props, dict), f"{name} cell properties missing")
        require(cell_props.get("state", {}).get("enum") == field["allowed_states"], f"{name} cell states drifted")
        require(cell_props.get("witness_type", {}).get("const") == field["witness_type"], f"{name} cell witness drifted")
        require(set(cell_props.get("value", {}).get("type", [])) == {"boolean", "integer", "string", "null"}, f"{name} cell value domain drifted")
        expected_norm_enum = [field["normalization_version"], None] if field["normalization_version"] is not None else [None]
        require(cell_props.get("normalization_version", {}).get("enum") == expected_norm_enum, f"{name} cell normalization enum drifted")
        all_of = cell.get("allOf")
        require(isinstance(all_of, list) and len(all_of) == 1, f"{name} cell state union missing")
        one_of = all_of[0].get("oneOf")
        require(isinstance(one_of, list) and len(one_of) == len(field["allowed_states"]), f"{name} cell state branch count drifted")
        branch_by_state = {branch.get("properties", {}).get("state", {}).get("const"): branch for branch in one_of}
        require(set(branch_by_state) == set(field["allowed_states"]), f"{name} cell branch states drifted")
        for state in field["allowed_states"]:
            branch = branch_by_state.get(state)
            require(branch is not None, f"{name} missing {state} branch")
            require({"state", "value", "reason_code"} <= set(branch.get("required", [])), f"{name} {state} branch required fields drifted")
            branch_props = branch.get("properties", {})
            if state == "present":
                require(branch_props.get("value") == _cell_present_schema(field), f"{name} present value schema drifted")
                require(branch_props.get("reason_code") == {"type": "null"}, f"{name} present reason must be null")
            else:
                require(branch_props.get("value") == {"type": "null"}, f"{name} {state} value must be null")
                expected_codes = field["allowed_reason_codes_per_state"][state]
                if state == "not_observed":
                    require(branch_props.get("reason_code") == {"enum": expected_codes}, f"{name} not_observed reason enum drifted")
                else:
                    require(branch_props.get("reason_code") == {"const": expected_codes[0]}, f"{name} {state} reason const drifted")

    field_maps = defs.get("fields_by_protocol")
    require(isinstance(field_maps, dict) and list(field_maps) == list(PROTOCOLS), "schema protocol field maps drifted")
    for protocol in PROTOCOLS:
        protocol_fields = [name for name in field_names if name.startswith(protocol + ".")]
        mapping = field_maps[protocol]
        require(mapping.get("type") == "object" and mapping.get("additionalProperties") is False, f"{protocol} field map must be closed")
        props = mapping.get("properties")
        require(isinstance(props, dict) and list(props) == protocol_fields, f"{protocol} field map order drifted")
        for name in protocol_fields:
            require(props[name] == {"$ref": f"#/$defs/field_cells/{name}"}, f"{name} field map ref drifted")

    branches = schema.get("oneOf")
    require(isinstance(branches, list) and len(branches) == 15, "schema must have 15 protocol/record branches")
    expected_record_kinds = {
        "postgresql": {"db.session", "db.statement", "db.result_set"},
        "redis": {"db.session", "db.command", "db.result_set"},
        "mysql": {"db.session", "db.statement", "db.result_set"},
        "mssql": {"db.session", "db.statement", "db.result_set"},
        "oracle": {"db.session", "db.statement", "db.result_set"},
    }
    seen_branches: set[tuple[str, str]] = set()
    for branch in branches:
        props = branch.get("properties", {})
        protocol = props.get("protocol", {}).get("const")
        record_kind = props.get("record_kind", {}).get("const")
        key = (str(protocol), str(record_kind))
        require(key not in seen_branches, f"duplicate schema branch {key}")
        seen_branches.add(key)
        require(protocol in PROTOCOLS, "schema branch protocol invalid")
        require(record_kind in expected_record_kinds[protocol], f"schema branch record kind invalid for {protocol}")
        require({"protocol", "record_kind", "fields", "db_session"} <= set(branch.get("required", [])), f"{protocol}/{record_kind} branch must require db_session")
        require(props.get("db_session", {}).get("properties", {}).get("analyzer_component", {}).get("const") == ANALYZERS[protocol], f"{protocol}/{record_kind} analyzer binding drifted")
        fields_schema = props.get("fields")
        if record_kind == "db.result_set":
            require(isinstance(fields_schema, dict) and isinstance(fields_schema.get("allOf"), list), f"{protocol} result_set fields schema drifted")
            required_indexes = [f"{protocol}.pipeline_index"] if protocol == "redis" else [f"{protocol}.statement_index", f"{protocol}.resultset_index"]
        elif record_kind in {"db.statement", "db.command"}:
            require(isinstance(fields_schema, dict) and isinstance(fields_schema.get("allOf"), list), f"{protocol}/{record_kind} fields schema drifted")
            required_indexes = [f"{protocol}.pipeline_index"] if protocol == "redis" else [f"{protocol}.statement_index"]
        else:
            required_indexes = []
        if required_indexes:
            actual_required: set[str] = set()
            present_constraints: dict[str, Any] = {}
            for item in fields_schema.get("allOf", []):
                actual_required.update(item.get("required", []))
                present_constraints.update(item.get("properties", {}))
            require(set(required_indexes) <= actual_required, f"{protocol}/{record_kind} required index missing")
            for index_name in required_indexes:
                constraint = present_constraints.get(index_name, {})
                require(
                    constraint.get("properties", {}).get("state", {}).get("const") == "present",
                    f"{protocol}/{record_kind} {index_name} must require present",
                )
                value_schema = constraint.get("properties", {}).get("value", {})
                require(
                    value_schema.get("type") == "integer"
                    and value_schema.get("minimum") == fields[index_name]["type"]["min"],
                    f"{protocol}/{record_kind} {index_name} minimum disagrees with its field contract",
                )
    expected_branch_pairs = {(protocol, kind) for protocol in PROTOCOLS for kind in expected_record_kinds[protocol]}
    require(seen_branches == expected_branch_pairs, "schema protocol/record branch coverage drifted")

    health = defs.get("health")
    require(isinstance(health, dict) and health.get("additionalProperties") is False, "health schema must be closed")
    hprops = health.get("properties", {})
    primary = hprops.get("primary_reason_code", {})
    require(primary.get("anyOf") == [{"type": "null"}, {"enum": list(HEALTH_CODES)}], "health primary reason schema drifted")
    reasons = hprops.get("reason_codes", {})
    require(reasons.get("items", {}).get("enum") == list(HEALTH_CODES), "health reason enum drifted")
    require(reasons.get("uniqueItems") is True, "health reasons must be unique")
    require("ordered by full precedence" in " ".join(health.get("x-xbits-invariants", [])), "health ordering invariant missing")
    require("parse_blind is computed from field cells" in " ".join(health.get("x-xbits-invariants", [])), "health parse-blind boundary missing")

    relations = schema.get("x-xbits-relations")
    require(isinstance(relations, list), "schema relations missing")
    relation_ids = [relation.get("id") for relation in relations if isinstance(relation, dict)]
    require(len(relation_ids) == len(set(relation_ids)), "duplicate schema relation id")
    expected_relations = {
        "db-session-identity",
        "session-key-recompute",
        "sql-template-sha-sync",
        "rpc-proc-name-sha-sync",
        "redis-key-raw-bytes",
        "error-message-raw-bytes",
        "tds-error-token-owner-and-0x0f",
        "oracle-fault-encryption-multi-error",
        "oracle-error-code-multi-error",
        "protocol-decode-failure-outcome",
        "health-reason-union",
        "connection-outcome-incomplete-b7",
        "appendix-a-implementation-pins",
        "resultset-index-unconditional",
        "pre-encryption-whitelist",
    }
    require(expected_relations <= set(relation_ids), "required schema relations missing")
    relation_by_id = {relation["id"]: relation for relation in relations}
    b7_relation = str(relation_by_id["connection-outcome-incomplete-b7"].get("behavior", ""))
    require("value=incomplete" in b7_relation and "not_observed" in b7_relation and "no sentinel values" in b7_relation, "B7 schema relation drifted")
    tds_relation = relation_by_id["tds-error-token-owner-and-0x0f"]
    tds_behavior = str(tds_relation.get("behavior", ""))
    require(tds_relation.get("protocol") == "mssql", "TDS error schema relation protocol drifted")
    require(
        set(
            MSSQL_ERROR_FIELDS
            + (
                "mssql.tds_packet_type",
                "mssql.rpc_proc_name",
                "mssql.rpc_proc_name_sha256",
                "mssql.sql_template",
                "mssql.sql_sha256",
                "mssql.sql_class",
            )
        )
        <= set(tds_relation.get("fields", [])),
        "TDS error schema relation field set drifted",
    )
    for required_text in (
        "auth ERROR attaches to session",
        "no-result SQLBatch/RPC ERROR attaches to statement",
        "result_set child",
        "error_phase=protocol",
        "scope=result means response/result-phase ownership",
        "per-field independent",
        "Class>25 is R_MALFORMED_RECORD",
        "0x0F is ambiguous",
        "not_observed+R_FIELD_DECODE_UNSUPPORTED",
    ):
        require(required_text in tds_behavior, f"TDS schema relation missing {required_text}")
    tds_relation_policy = coverage.get("policy", {}).get("tds_error_ownership_and_0x0f", {})
    require(
        tds_relation.get("ownership_branches") == tds_relation_policy.get("ownership_branches"),
        "TDS schema ownership branches differ from policy",
    )
    require(
        tds_relation.get("enum_value_rules")
        == tds_relation_policy.get("packet_type_0x0f", {}).get("reserved_unemitted_enum_values"),
        "TDS schema 0x0F reserved enum rules differ from policy",
    )
    require(
        "byte 0x0F emits mssql.tds_packet_type=not_observed+R_FIELD_DECODE_UNSUPPORTED"
        in str(tds_relation.get("packet_type_0x0f_rule", ""))
        and "reserved_unemitted_until_verified_discriminator"
        in str(tds_relation.get("packet_type_0x0f_rule", ""))
        and "affected rpc/sql fields fail closed" in str(tds_relation.get("packet_type_0x0f_rule", "")),
        "TDS schema 0x0F payload fail-closed rule drifted",
    )
    require(
        "scope=result means response/result-phase ownership"
        in str(tds_relation.get("scope_interpretation", "")),
        "TDS schema scope=result interpretation drifted",
    )
    oracle_fault_relation = relation_by_id["oracle-fault-encryption-multi-error"]
    oracle_policy = coverage.get("policy", {}).get("oracle_fault_encryption_and_multi_error", {})
    require(
        oracle_fault_relation.get("protocol") == "oracle"
        and oracle_fault_relation.get("decision_record_sha256")
        == ORACLE_FAULT_MULTI_ERROR_DECISION_SHA
        and oracle_fault_relation.get("fault_encryption_precedence")
        == oracle_policy.get("fault_encryption_precedence")
        and oracle_fault_relation.get("multi_error_fields")
        == oracle_policy.get("multi_error_fields")
        and oracle_fault_relation.get("oracle_auth_mechanism")
        == oracle_policy.get("oracle_auth_mechanism")
        and oracle_fault_relation.get("nne_descriptor_only")
        == oracle_policy.get("nne_descriptor_only")
        and oracle_fault_relation.get("parser_gap_fields")
        == oracle_policy.get("parser_gap_fields"),
        "Oracle fault/encryption/multi-error schema relation differs from policy",
    )
    oracle_fault_behavior = str(oracle_fault_relation.get("behavior", ""))
    for required_text in (
        "fault always wins connection_outcome=present incomplete",
        "inner hidden fields prefer R_ENCRYPTED_CONTENT",
        "ClientHello-only",
        "error_code/error_phase/error_message_sha256 compare independently",
        "ORA-01403",
        "auth_mechanism uses the closed candidate enum",
        "command_code is excluded",
        "statement_kind/sql_class stay not_observed+R_FIELD_DECODE_UNSUPPORTED",
    ):
        require(required_text in oracle_fault_behavior, f"Oracle schema relation missing {required_text}")
    oracle_relation = relation_by_id["oracle-error-code-multi-error"]
    require(
        oracle_relation.get("protocol") == "oracle"
        and oracle_relation.get("fields") == ["oracle.error_code"],
        "Oracle multi-error schema relation target drifted",
    )
    oracle_relation_rule = str(oracle_relation.get("behavior", ""))
    require(
        "same statement with multiple Oracle error codes" in oracle_relation_rule
        and "identical ORA-xxxxx values are idempotent present" in oracle_relation_rule
        and "including the same message text with different codes" in oracle_relation_rule
        and "not_observed+R_FIELD_DECODE_UNSUPPORTED" in oracle_relation_rule
        and "never choose the first, overwrite, or concatenate" in oracle_relation_rule,
        "Oracle multi-error schema relation rule drifted",
    )
    decode_relation = relation_by_id["protocol-decode-failure-outcome"]
    decode_policy = coverage.get("policy", {}).get(
        "protocol_decode_failure_outcome", {}
    )
    require(
        decode_relation.get("protocols") == list(PROTOCOLS)
        and decode_relation.get("decision_record_sha256")
        == PROTOCOL_DECODE_FAILURE_DECISION_SHA
        and decode_relation.get("fields")
        == ["*.connection_outcome", "*.error_phase", "mssql.tds_packet_type"]
        and decode_relation.get("rule") == PROTOCOL_DECODE_FAILURE_RULE
        and decode_relation.get("outcome_rules")
        == decode_policy.get("outcome_rules")
        and decode_relation.get("fault_effects")
        == decode_policy.get("fault_effects"),
        "protocol decode-failure schema relation differs from policy",
    )
    decode_behavior = str(decode_relation.get("behavior", ""))
    for required_text in (
        "connection_outcome=present incomplete",
        "never ok",
        "error_phase=protocol",
        "R_FIELD_DECODE_UNSUPPORTED",
        "earlier complete fields are preserved",
        "decodable protocol ERROR response is present error",
        "auth_failed",
        "ok requires complete decoding",
    ):
        require(
            required_text in decode_behavior,
            f"protocol decode-failure schema relation missing {required_text}",
        )


def verify(root: Path | str = ROOT) -> dict[str, Any]:
    root_path = Path(root).resolve()
    paths = {
        "base": root_path / BASE_REL,
        "overlay": root_path / OVERLAY_REL,
        "algorithms": root_path / ALGORITHMS_REL,
        "schema": root_path / SCHEMA_REL,
        "coverage": root_path / COVERAGE_REL,
    }
    for label, path in paths.items():
        require(path.is_file(), f"required {label} artifact is missing: {path}")

    base_bytes = paths["base"].read_bytes()
    require(sha256_bytes(base_bytes) == BASE_SHA, "immutable baseline field_catalog_v0.7.json sha256 drifted")
    overlay = load_json(paths["overlay"])
    algorithms = load_json(paths["algorithms"])
    schema = load_json(paths["schema"])
    coverage = load_json(paths["coverage"])
    base = load_json(paths["base"])

    overlay_sha = sha256_bytes(paths["overlay"].read_bytes())
    algorithms_sha = sha256_bytes(paths["algorithms"].read_bytes())
    schema_sha = sha256_bytes(paths["schema"].read_bytes())
    coverage_sha = sha256_bytes(paths["coverage"].read_bytes())
    require(coverage.get("overlay", {}).get("sha256") == overlay_sha, "coverage overlay sha binding drifted")
    require(coverage.get("algorithms", {}).get("sha256") == algorithms_sha, "coverage algorithms sha binding drifted")
    require(coverage.get("observation_schema", {}).get("sha256") == schema_sha, "coverage observation schema sha binding drifted")
    require(overlay.get("normalization_algorithms", {}).get("sha256") == algorithms_sha, "overlay algorithms sha binding drifted")
    require(overlay.get("observation_schema", {}).get("sha256") == schema_sha, "overlay observation schema sha binding drifted")

    _check_sources(overlay, coverage)
    _check_approval(overlay, coverage)
    _check_algorithms(algorithms)
    _check_catalog(overlay, coverage, base)
    _check_special_semantics(overlay, coverage)
    _check_schema(schema, coverage)

    return {
        "status": "pass",
        "fields": 130,
        "must_fields": 90,
        "should_fields": 40,
        "base_catalog_sha256": BASE_SHA,
        "overlay_sha256": overlay_sha,
        "algorithms_sha256": algorithms_sha,
        "observation_schema_sha256": schema_sha,
        "effective_catalog_sha256": coverage_sha,
        "advisor_overlay_v0_3_4_sha256": V034_SHA,
        "advisor_overlay_v0_3_4_approval_record_sha256": V034_APPROVAL_SHA,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    args = parser.parse_args(argv)
    try:
        summary = verify(args.root)
    except VerificationError as exc:
        print(f"DB v0.7-r4 verification failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
