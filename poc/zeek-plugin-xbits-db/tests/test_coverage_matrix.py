from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib.artifacts import (  # noqa: E402
    REPO_ROOT,
    TOOLS_DIR,
    V0_3_4_JSON_SHA256,
    V0_3_4_MD_SHA256,
    field_index,
    find_overlay_path,
)

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import db_contract_check  # noqa: E402
import validate_coverage  # noqa: E402

PREDICATE_SCHEMA = "xbits.db-predicate/v1"
SESSION_UID_ARGS = [
    "dbk-v1",
    "uid",
    "zeek-probe01",
    "xbits/db/postgresql",
    "cap-20261217-a",
    "C1234567890abcdef",
]
SESSION_UID_KEY = "dbk1:ffa2d3dd8a047caf9c64abe4d3dcbad81ecebd1ef58f91b4f46d6351736891d0"
SESSION_TUPLE_ARGS = [
    "dbk-v1",
    "tuple",
    "zeek-probe01",
    "xbits/db/postgresql",
    "cap-20261217-a",
    "tcp",
    "10.0.0.1",
    54321,
    "10.0.0.2",
    5432,
    1765950000000000000,
]
SESSION_TUPLE_KEY = "dbk1:c0c74e014c0b04335adf70027b9ec7c128773eb4696ebb9f9771d607b2820b49"


def _structured_field(name: str, **overrides: Any) -> dict[str, Any]:
    protocol = name.split(".", 1)[0]
    field: dict[str, Any] = {
        "canonical_name": name,
        "field_role": "observation",
        "producer": "zeek_plugin",
        "output_location": f"/fields/{name}",
        "python_kind": "string",
        "type": "string",
        "nullable": False,
        "allowed_states": ["present", "absent", "not_observed", "not_applicable"],
        "allowed_reason_codes_per_state": {
            "present": [],
            "absent": ["R_FIELD_STRUCTURALLY_ABSENT"],
            "not_applicable": ["R_FIELD_NOT_APPLICABLE"],
            "not_observed": [
                "R_ENCRYPTED_CONTENT",
                "R_FIELD_DECODE_UNSUPPORTED",
                "R_FIELD_ENUM_UNKNOWN",
            ],
        },
        "witness_type": "wire_field",
        "scope": "session",
        "applicability_predicate": {"schema": PREDICATE_SCHEMA, "op": "always"},
        "sensitivity": "none",
        "persistence_boundary": "event_field",
        "overlay_severity": "must",
        "severity": "must",
        "delivery_state": "planned",
        "analyzer_version_state": "planned",
        "analyzer_component": f"xbits/db/{protocol}",
    }
    field.update(overrides)
    return field


def _reason_order() -> list[dict[str, Any]]:
    order = [
        ("R_ANALYZER_UNAVAILABLE", 1, ["not_observed"]),
        ("R_ANALYZER_RECORD_MISSING", 2, ["not_observed"]),
        ("R_OBJECT_MISSING", 3, ["not_observed"]),
        ("R_ENCRYPTED_CONTENT", 4, ["not_observed"]),
        ("R_OBJECT_TRUNCATED", 5, ["not_observed"]),
        ("R_CAPTURE_LOSS", 6, ["not_observed"]),
        ("R_REASSEMBLY_INCOMPLETE", 7, ["not_observed"]),
        ("R_MALFORMED_RECORD", 8, ["not_observed"]),
        ("R_FIELD_DECODE_UNSUPPORTED", 9, ["not_observed"]),
        ("R_FIELD_ENUM_UNKNOWN", 10, ["not_observed"]),
        ("R_FIELD_STRUCTURALLY_ABSENT", 11, ["absent"]),
        ("R_FIELD_NOT_APPLICABLE", 12, ["not_applicable"]),
    ]
    return [
        {"code": code, "rank": rank, "allowed_states": states}
        for code, rank, states in order
    ]


def _parse_blind_codes() -> list[str]:
    return [
        item["code"]
        for item in _reason_order()
        if item["code"]
        in {
            "R_ANALYZER_UNAVAILABLE",
            "R_ANALYZER_RECORD_MISSING",
            "R_OBJECT_MISSING",
            "R_OBJECT_TRUNCATED",
            "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE",
            "R_MALFORMED_RECORD",
            "R_FIELD_DECODE_UNSUPPORTED",
            "R_FIELD_ENUM_UNKNOWN",
        }
    ]


def _gate0_bindings() -> dict[str, Any]:
    return {
        "approval_record": {
            "sha256": validate_coverage.GATE0_BINDINGS_SHA256["approval_record"],
        },
        "gate0_doc": {
            "sha256": validate_coverage.GATE0_BINDINGS_SHA256["gate0_doc"],
        },
        "gate0_inputs": {
            "sha256": validate_coverage.GATE0_BINDINGS_SHA256["gate0_inputs"],
        },
        "target_totals": {
            "P0": 90,
            "P1": 36,
            "P2": 4,
            "fields": 130,
            "must_fields": 90,
            "should_fields": 40,
        },
        "target_protocol_counts": {
            "postgresql": {"fields": 27, "must": 17, "should": 10},
            "mysql": {"fields": 26, "must": 20, "should": 6},
            "redis": {"fields": 21, "must": 16, "should": 5},
            "mssql": {"fields": 30, "must": 20, "should": 10},
            "oracle": {"fields": 26, "must": 17, "should": 9},
        },
    }


SYNTHETIC_FIELDS = {
    "postgresql": [
        _structured_field(
            "postgresql.error_phase",
            python_kind="enum",
            type="enum",
            enum=["auth", "statement", "protocol"],
        ),
        _structured_field("postgresql.ssl_requested", python_kind="boolean", type="boolean"),
        _structured_field("postgresql.ssl_negotiated", python_kind="boolean", type="boolean"),
        _structured_field("postgresql.connection_outcome"),
    ],
    "mysql": [
        _structured_field("mysql.connection_outcome"),
        _structured_field("mysql.server_version"),
        _structured_field("mysql.ssl_requested", python_kind="boolean", type="boolean"),
        _structured_field("mysql.capability_flags"),
        _structured_field("mysql.ssl_negotiated", python_kind="boolean", type="boolean"),
    ],
    "redis": [
        _structured_field("redis.connection_outcome"),
        _structured_field("redis.tls_detected", python_kind="boolean", type="boolean"),
    ],
    "mssql": [
        _structured_field("mssql.connection_outcome"),
        _structured_field("mssql.tds_version"),
        _structured_field("mssql.prelogin_encryption"),
        _structured_field("mssql.tls_negotiated", python_kind="boolean", type="boolean"),
        _structured_field("mssql.session_encryption"),
        _structured_field("mssql.rpc_proc_name"),
        _structured_field("mssql.rpc_proc_name_sha256"),
        _structured_field(
            "mssql.error_severity",
            python_kind="integer",
            type="integer",
            min=0,
            max=25,
        ),
    ],
    "oracle": [
        _structured_field("oracle.connection_outcome"),
        _structured_field("oracle.native_encryption", python_kind="boolean", type="boolean"),
        _structured_field("oracle.tls_negotiated", python_kind="boolean", type="boolean"),
        _structured_field("oracle.service_name"),
        _structured_field("oracle.sid"),
        _structured_field("oracle.username"),
        _structured_field("oracle.client_program"),
        _structured_field("oracle.client_machine"),
        _structured_field("oracle.terminal"),
    ],
}
SYNTHETIC_PRE_ENCRYPTION = {
    "postgresql": ["ssl_requested", "ssl_negotiated"],
    "mysql": ["server_version", "ssl_requested", "capability_flags", "ssl_negotiated"],
    "redis": ["tls_detected"],
    "mssql": ["tds_version", "prelogin_encryption", "tls_negotiated", "session_encryption"],
    "oracle": [
        "native_encryption",
        "tls_negotiated",
        "service_name",
        "sid",
        "username",
        "client_program",
        "client_machine",
        "terminal",
    ],
}


def synthetic_overlay() -> dict[str, Any]:
    protocols: dict[str, Any] = {}
    total_fields = 0
    for protocol, fields in SYNTHETIC_FIELDS.items():
        entries = copy.deepcopy(fields)
        protocols[protocol] = {
            "protocol": protocol,
            "fields": entries,
            "overlay_must_fields": [f["canonical_name"] for f in entries],
            "overlay_field_count": len(entries),
            "overlay_must_count": len(entries),
            "overlay_should_count": 0,
        }
        total_fields += len(entries)
    order = _reason_order()
    return {
        "schema": "xbits.db-field-overlay/v0.7-r4-test-synthetic",
        "protocols": protocols,
        "totals": {
            "fields": total_fields,
            "must_fields": total_fields,
            "should_fields": 0,
        },
        "db_reason_code_total_order": order,
        "parse_blind_B": _parse_blind_codes(),
        "pre_encryption_preserved_fields": copy.deepcopy(SYNTHETIC_PRE_ENCRYPTION),
        "gate0_bindings": _gate0_bindings(),
        "final_decisions_ref": {
            "sha256": validate_coverage.GATE0_BINDINGS_SHA256["v0_3_1_final_decisions"]
        },
        "observation_schema": {
            "path": "src/xbits_ntm/db/db_observation_v1.schema.json",
            "sha256": hashlib.sha256(json.dumps(synthetic_schema()).encode()).hexdigest(),
            "id": "urn:xbits:db-observation:v1:test-synthetic",
        },
        "normalization_algorithms": {
            "path": "src/xbits_ntm/db/db_algorithms_v1.json",
            "sha256": hashlib.sha256(json.dumps(synthetic_algorithms()).encode()).hexdigest(),
            "schema": "xbits.db-algorithms/v1",
        },
        "semantics_decisions": {
            "3_db_encrypted_removed": {
                "pre_encryption_preserved_fields": copy.deepcopy(SYNTHETIC_PRE_ENCRYPTION)
            }
        },
    }


def synthetic_totals(overlay: dict[str, Any]) -> tuple[int, int, int]:
    fields = sum(len(p["fields"]) for p in overlay["protocols"].values())
    return fields, fields, 0


def synthetic_coverage() -> dict[str, Any]:
    fields = []
    for entries in SYNTHETIC_FIELDS.values():
        for field in entries:
            entry = copy.deepcopy(field)
            entry["delivery_state"] = "planned"
            fields.append(entry)
    return {"schema": "xbits.db-effective-catalog/v0.7-r4-test-synthetic", "fields": fields}


def _synthetic_field_cell() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["state", "value", "reason_code", "witness_type"],
        "properties": {
            "state": {"enum": ["present", "not_observed", "absent", "not_applicable"]},
            "value": {"type": ["boolean", "integer", "string", "null"]},
            "reason_code": {"type": ["string", "null"]},
            "witness_type": {"const": "wire_field"},
            "source_anchor": {"type": ["string", "null"]},
            "normalization_version": {"type": ["string", "null"]},
        },
        "allOf": [
            {
                "oneOf": [
                    {
                        "properties": {
                            "state": {"const": "present"},
                            "value": {"type": ["boolean", "integer", "string"]},
                            "reason_code": {"type": "null"},
                        },
                        "required": ["state", "value", "reason_code"],
                    },
                    {
                        "properties": {
                            "state": {"const": "not_observed"},
                            "value": {"type": "null"},
                            "reason_code": {
                                "enum": sorted(validate_coverage.NOT_OBSERVED_REASONS)
                            },
                        },
                        "required": ["state", "value", "reason_code"],
                    },
                    {
                        "properties": {
                            "state": {"const": "absent"},
                            "value": {"type": "null"},
                            "reason_code": {"const": "R_FIELD_STRUCTURALLY_ABSENT"},
                        },
                        "required": ["state", "value", "reason_code"],
                    },
                    {
                        "properties": {
                            "state": {"const": "not_applicable"},
                            "value": {"type": "null"},
                            "reason_code": {"const": "R_FIELD_NOT_APPLICABLE"},
                        },
                        "required": ["state", "value", "reason_code"],
                    },
                ]
            }
        ],
    }


def synthetic_schema() -> dict[str, Any]:
    field_cells = {}
    for entries in SYNTHETIC_FIELDS.values():
        for field in entries:
            field_cells[field["canonical_name"]] = _synthetic_field_cell()
    fields_by_protocol = {}
    for protocol, entries in SYNTHETIC_FIELDS.items():
        fields_by_protocol[protocol] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                field["canonical_name"]: {
                    "$ref": f"#/$defs/field_cells/{field['canonical_name']}"
                }
                for field in entries
            },
        }
    root_oneof = []
    for protocol in ("postgresql", "mysql", "redis", "mssql", "oracle"):
        for record_kind in (
            "db.session",
            "db.statement",
            "db.command",
            "db.result_set",
        ):
            root_oneof.append(
                {
                    "properties": {
                        "protocol": {"const": protocol},
                        "record_kind": {"const": record_kind},
                        "fields": {
                            "$ref": f"#/$defs/fields_by_protocol/{protocol}"
                        },
                        "db_session": {
                            "properties": {
                                "analyzer_component": {
                                    "const": f"xbits/db/{protocol}"
                                }
                            }
                        },
                    },
                    "required": ["protocol", "record_kind", "fields", "db_session"],
                }
            )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:xbits:db-observation:v1:test-synthetic",
        "title": "synthetic test-only observation schema",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema",
            "db_session",
            "protocol",
            "record_kind",
            "capture_ts_ns",
            "visibility",
            "fields",
            "health",
            "security",
        ],
        "properties": {
            "schema": {"const": "xbits.db-observation/v1"},
            "db_session": {"$ref": "#/$defs/db_session"},
            "protocol": {
                "enum": ["postgresql", "mysql", "redis", "mssql", "oracle"]
            },
            "record_kind": {
                "enum": ["db.session", "db.statement", "db.command", "db.result_set"]
            },
            "capture_ts_ns": {"$ref": "#/$defs/timestamp_ns"},
            "visibility": {
                "enum": [
                    "clear",
                    "encrypted",
                    "truncated",
                    "capture_loss",
                    "malformed",
                    "analyzer_unavailable",
                ]
            },
            "fields": {"type": "object"},
            "record_reason_codes": {"type": "array"},
            "health": {"$ref": "#/$defs/health"},
            "security": {"$ref": "#/$defs/security"},
            "normalization_versions": {"type": "object"},
        },
        "oneOf": root_oneof,
        "$defs": {
            "timestamp_ns": {
                "type": "integer",
                "minimum": 1,
                "maximum": 18446744073709551615,
            },
            "fallback": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "transport",
                    "orig_h",
                    "orig_p",
                    "resp_h",
                    "resp_p",
                    "first_packet_ts_ns",
                ],
                "properties": {
                    "transport": {"const": "tcp"},
                    "orig_h": {"type": "string"},
                    "orig_p": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "resp_h": {"type": "string"},
                    "resp_p": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "first_packet_ts_ns": {"$ref": "#/$defs/timestamp_ns"},
                },
            },
            "db_session": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "schema",
                    "engine_id",
                    "capture_scope_id",
                    "analyzer_component",
                    "analyzer_version",
                    "session_start_ts_ns",
                    "method",
                    "session_key",
                ],
                "properties": {
                    "schema": {"const": "xbits.db-session/v1"},
                    "engine_id": {"type": "string"},
                    "capture_scope_id": {"type": "string"},
                    "analyzer_component": {
                        "enum": [
                            "xbits/db/postgresql",
                            "xbits/db/redis",
                            "xbits/db/mysql",
                            "xbits/db/mssql",
                            "xbits/db/oracle",
                        ]
                    },
                    "analyzer_version": {"type": "string"},
                    "session_start_ts_ns": {"$ref": "#/$defs/timestamp_ns"},
                    "method": {"enum": ["uid", "tuple"]},
                    "zeek_uid": {"type": ["string", "null"]},
                    "fallback": {
                        "oneOf": [
                            {"type": "null"},
                            {"$ref": "#/$defs/fallback"},
                        ]
                    },
                    "session_key": {
                        "type": "string",
                        "pattern": "^dbk1:[0-9a-f]{64}$",
                    },
                },
                "oneOf": [
                    {
                        "properties": {
                            "method": {"const": "uid"},
                            "zeek_uid": {"type": "string"},
                            "fallback": {"type": "null"},
                        },
                        "required": ["method", "zeek_uid"],
                    },
                    {
                        "properties": {
                            "method": {"const": "tuple"},
                            "zeek_uid": {"type": "null"},
                            "fallback": {"$ref": "#/$defs/fallback"},
                        },
                        "required": ["method", "fallback"],
                    },
                ],
            },
            "health": {
                "type": "object",
                "additionalProperties": False,
                "required": ["primary_reason_code", "reason_codes"],
                "properties": {
                    "primary_reason_code": {
                        "anyOf": [
                            {"type": "null"},
                            {"enum": sorted(validate_coverage.NOT_OBSERVED_REASONS)},
                        ]
                    },
                    "reason_codes": {
                        "type": "array",
                        "uniqueItems": True,
                        "items": {
                            "enum": sorted(validate_coverage.NOT_OBSERVED_REASONS)
                        },
                    },
                },
            },
            "security": {
                "type": "object",
                "additionalProperties": False,
                "required": ["contains_raw_payload", "redaction_policy"],
                "properties": {
                    "contains_raw_payload": {"const": False},
                    "redaction_policy": {"const": "xbits.db-safe-observation-v1"},
                },
            },
            "field_cells": field_cells,
            "fields_by_protocol": fields_by_protocol,
        },
    }

def synthetic_algorithms() -> dict[str, Any]:
    return {
        "algorithms": {
            "sql-template-v1": {
                "golden_vectors": [
                    {"input": sql, "template": template, "sha256": sha}
                    for sql, template, sha in validate_coverage.FROZEN_SQL_SUCCESS
                ]
                + [
                    {
                        "input": sql,
                        "expected_fail": True,
                        "reason_code": reason,
                    }
                    for sql, reason in validate_coverage.FROZEN_SQL_FAIL
                ]
            },
            "proc-name-v1": {
                "golden_vectors": [
                    {"input": text, "proc_name": emitted, "sha256": sha}
                    for text, emitted, sha in validate_coverage.FROZEN_PROC
                ]
            },
            "redis-key-v1": {
                "golden_vectors": [
                    {"key_bytes_hex": hex_raw, "key_bytes": length, "sha256": sha}
                    for hex_raw, length, sha in validate_coverage.FROZEN_REDIS_KEY
                ]
            },
            "redis-script-v1": {
                "golden_vectors": [
                    {"script_bytes_hex": hex_raw, "sha256": sha}
                    for hex_raw, sha in validate_coverage.FROZEN_REDIS_SCRIPT
                ]
            },
            "error-message-v1": {
                "golden_vectors": [
                    {"raw_bytes_hex": hex_raw, "sha256": sha}
                    for hex_raw, sha in validate_coverage.FROZEN_ERROR_MESSAGE
                ]
            },
            "session-key": {
                "golden_vectors": [
                    {"args": args, "session_key": key}
                    for args, key in validate_coverage.FROZEN_SESSION_KEY
                ]
            },
        }
    }

def synthetic_pr1_algorithms() -> dict[str, Any]:
    sql_success = [
        {
            "id": f"sql-{i + 1}",
            "input": sql,
            "expected_template": template,
            "expected_sha256": sha,
            "expected_state": "present",
        }
        for i, (sql, template, sha) in enumerate(validate_coverage.FROZEN_SQL_SUCCESS)
    ]
    sql_fail = [
        {
            "id": f"sql-fail-{i + 1}",
            "input": sql,
            "expected_template": None,
            "expected_sha256": None,
            "expected_state": "not_observed",
            "expected_reason": reason,
        }
        for i, (sql, reason) in enumerate(validate_coverage.FROZEN_SQL_FAIL)
    ]
    proc_vectors = [
        {
            "id": f"proc-{i + 1}",
            "input_utf16le_hex": text.encode("utf-16-le").hex(),
            "decoded_unicode": text,
            "expected_name": emitted,
            "expected_sha256": sha,
            "max_code_points": 256,
        }
        for i, (text, emitted, sha) in enumerate(validate_coverage.FROZEN_PROC)
    ] + [
        {
            "id": "proc-fail-odd",
            "input_utf16le_hex": "4100ff",
            "expected_state": "not_observed",
            "expected_reason": "R_MALFORMED_RECORD",
        },
        {
            "id": "proc-fail-surrogate",
            "input_utf16le_hex": "3dd8",
            "expected_state": "not_observed",
            "expected_reason": "R_MALFORMED_RECORD",
        },
        {
            "id": "proc-unknown-procid",
            "proc_id": 12345,
            "proc_id_map_hit": False,
            "expected_state": "not_observed",
            "expected_reason": "R_FIELD_DECODE_UNSUPPORTED",
        },
    ]
    key_vectors = [
        {
            "id": f"key-{i + 1}",
            "raw_bytes_hex": hex_raw,
            "expected_key_bytes": length,
            "expected_key_sha256": sha,
        }
        for i, (hex_raw, length, sha) in enumerate(validate_coverage.FROZEN_REDIS_KEY)
    ]
    script_vectors = [
        {
            "id": f"script-{i + 1}",
            "raw_bytes_hex": hex_raw,
            "expected_sha256": sha,
        }
        for i, (hex_raw, sha) in enumerate(validate_coverage.FROZEN_REDIS_SCRIPT)
    ] + [
        {
            "id": "evalsha-no-body",
            "command": "EVALSHA",
            "expected_state": "absent",
            "expected_reason": "R_FIELD_STRUCTURALLY_ABSENT",
        }
    ]
    error_vectors = [
        {
            "id": f"error-{i + 1}",
            "raw_bytes_hex": hex_raw,
            "expected_sha256": sha,
        }
        for i, (hex_raw, sha) in enumerate(validate_coverage.FROZEN_ERROR_MESSAGE)
    ]
    session_vectors = []
    for args, key in validate_coverage.FROZEN_SESSION_KEY:
        method = args[1]
        session_vectors.append(
            {
                "id": f"session-key-{method}",
                "method": method,
                "args": list(args[2:]),
                "expected": key,
            }
        )
    return {
        "schema": "xbits.db-algorithms/v1",
        "version": "v1",
        "algorithms": [
            {
                "id": "session-key-v1",
                "normalization_version": "session-key-v1",
                "golden_vectors": session_vectors,
            },
            {
                "id": "sql-template-v1",
                "normalization_version": "sql-template-v1",
                "golden_vectors": sql_success,
                "failure_vectors": sql_fail,
                "decode_failure_vectors": [
                    {
                        "id": "sql-decode-invalid-utf8",
                        "bytes_hex": "ff",
                        "charset": "UTF-8",
                        "expected_reason": "R_MALFORMED_RECORD",
                    },
                    {
                        "id": "sql-decode-unsupported-charset",
                        "bytes_hex": "41",
                        "charset": "X-UNSUPPORTED",
                        "expected_reason": "R_FIELD_DECODE_UNSUPPORTED",
                    },
                ],
            },
            {
                "id": "proc-name-v1",
                "normalization_version": "proc-name-v1",
                "golden_vectors": proc_vectors,
            },
            {
                "id": "redis-key-v1",
                "normalization_version": "redis-key-v1",
                "golden_vectors": key_vectors,
            },
            {
                "id": "redis-script-v1",
                "normalization_version": "redis-script-v1",
                "golden_vectors": script_vectors,
            },
            {
                "id": "error-message-v1",
                "normalization_version": "error-message-v1",
                "golden_vectors": error_vectors,
            },
            {
                "id": "redis-payload-bytes-v1",
                "normalization_version": "redis-payload-bytes-v1",
                "golden_vectors": [
                    {
                        "id": "request-set",
                        "argv_hex": ["534554", "6b6579", "76616c7565"],
                        "expected_argc": 3,
                        "expected_payload_bytes": 8,
                    },
                    {
                        "id": "reply-nested-bulk",
                        "reply": {
                            "type": "array",
                            "items": [
                                {"type": "bulk", "bytes_hex": "616263"},
                                {"type": "integer", "value": 7},
                                {"type": "verbatim", "bytes_hex": "6465"},
                            ],
                        },
                        "expected_reply_payload_bytes": 5,
                    },
                ],
            },
        ],
    }

def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


class CoverageValidatorTests(unittest.TestCase):
    def test_v0_3_4_or_pr1_overlay_artifact_and_no_skip_fallback(self) -> None:
        path = find_overlay_path()
        if path is None:
            report = db_contract_check.run_check(REPO_ROOT)
            self.assertEqual("fail", report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in report["findings"]})
            return
        overlay = json.loads(path.read_text(encoding="utf-8"))
        schema = str(overlay.get("schema", ""))
        if "v0.3.4-candidate" in schema:
            self.assertEqual(
                V0_3_4_JSON_SHA256,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
            md_candidate = path.with_name("db-five-protocol-fields-overlay-v0.3.4.md")
            try:
                md_exists = md_candidate.is_file()
            except OSError:
                md_exists = False
            if md_exists:
                self.assertEqual(
                    V0_3_4_MD_SHA256,
                    hashlib.sha256(md_candidate.read_bytes()).hexdigest(),
                )
        report = validate_coverage.validate_overlay_file(path, strict_structured=False)
        self.assertEqual("pass", report["status"], report["findings"])
        computed = report["computed"]
        self.assertEqual(computed["fields"], sum(p["fields"] for p in computed["protocols"].values()))
        if "v0.3.4-candidate" in schema:
            self.assertEqual((130, 90, 40), (computed["fields"], computed["must"], computed["should"]))
            self.assertEqual(
                {
                    "postgresql": (27, 17, 10),
                    "mysql": (26, 20, 6),
                    "redis": (21, 16, 5),
                    "mssql": (30, 20, 10),
                    "oracle": (26, 17, 9),
                },
                {
                    k: (v["fields"], v["must"], v["should"])
                    for k, v in computed["protocols"].items()
                },
            )
            self.assertEqual(9, len(overlay.get("parse_blind_B", [])))
            self.assertIn("R_FIELD_ENUM_UNKNOWN", overlay["parse_blind_B"])
            self.assertNotIn("R_ENCRYPTED_CONTENT", overlay["parse_blind_B"])
            self.assertEqual(12, len(overlay.get("db_reason_code_total_order", [])))
            pre = overlay.get("pre_encryption_preserved_fields", {})
            self.assertEqual({"ssl_requested", "ssl_negotiated"}, set(pre["postgresql"]))
            self.assertEqual(
                {"server_version", "ssl_requested", "capability_flags", "ssl_negotiated"},
                set(pre["mysql"]),
            )
            self.assertEqual(
                {"tds_version", "prelogin_encryption", "tls_negotiated", "session_encryption"},
                set(pre["mssql"]),
            )
            self.assertEqual({"tls_detected"}, set(pre["redis"]))
            self.assertEqual(
                {
                    "native_encryption",
                    "tls_negotiated",
                    "service_name",
                    "sid",
                    "username",
                    "client_program",
                    "client_machine",
                    "terminal",
                },
                set(pre["oracle"]),
            )
            self.assertNotIn("command_code", pre["oracle"])
            gate = overlay.get("gate0_bindings", {})
            for key in ("approval_record", "gate0_doc", "gate0_inputs"):
                self.assertEqual(
                    validate_coverage.GATE0_BINDINGS_SHA256[key],
                    gate[key]["sha256"],
                )
            fields_mssql = {
                f["canonical_name"]
                for f in validate_coverage.extract_overlay_fields(overlay)[0]["mssql"]
            }
            for required in (
                "mssql.error_severity",
                "mssql.error_state",
                "mssql.error_line",
            ):
                self.assertIn(required, fields_mssql)
            strict_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertEqual("fail", strict_report["status"])
            kinds = {finding["kind"] for finding in strict_report["findings"]}
            self.assertIn("structured_column_missing", kinds)
            self.assertIn("enum_missing", kinds)
        if "v0.7-r4" in schema:
            self.assertEqual((130, 90, 40), (computed["fields"], computed["must"], computed["should"]))
            strict_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertEqual("pass", strict_report["status"], strict_report["findings"])
        protocol_entries, _ = validate_coverage.extract_overlay_fields(overlay)
        self.assertFalse(
            any(
                str(entry.get("canonical_name", "")) == "db.encrypted"
                for entries in protocol_entries.values()
                for entry in entries
            )
        )

    def test_formal_pr1_artifacts_strict_checker_no_skip(self) -> None:
        report = db_contract_check.run_check(REPO_ROOT)
        artifacts = report["artifacts"]
        all_present = all(Path(p).is_file() for p in artifacts.values())
        if all_present:
            self.assertEqual("pass", report["status"], report["findings"])
        else:
            self.assertEqual("fail", report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in report["findings"]})

    def test_strict_checker_fails_closed_missing_partial_empty_dir_and_forged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = db_contract_check.run_check(root)
            self.assertEqual("fail", empty["status"])
            missing_kinds = {f["kind"] for f in empty["findings"]}
            self.assertIn("pr1_artifact_missing", missing_kinds)
            self.assertEqual(4, sum(1 for f in empty["findings"] if f["kind"] == "pr1_artifact_missing"))

            # Only one of four artifacts present still fails.
            overlay_path = root / db_contract_check.REQUIRED_PR1_PATHS["overlay"]
            write_json(overlay_path, synthetic_overlay())
            partial = db_contract_check.run_check(root)
            self.assertEqual("fail", partial["status"])
            self.assertEqual(
                3,
                sum(1 for f in partial["findings"] if f["kind"] == "pr1_artifact_missing"),
            )

            # Directory in place of artifact file fails.
            root2 = Path(tmp) / "dirs"
            for rel in db_contract_check.REQUIRED_PR1_PATHS.values():
                (root2 / rel).mkdir(parents=True)
            dir_report = db_contract_check.run_check(root2)
            self.assertEqual("fail", dir_report["status"])
            self.assertIn(
                "pr1_artifact_not_file",
                {f["kind"] for f in dir_report["findings"]},
            )

            # Empty files fail.
            root3 = Path(tmp) / "empty"
            for rel in db_contract_check.REQUIRED_PR1_PATHS.values():
                p = root3 / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("", encoding="utf-8")
            empty_report = db_contract_check.run_check(root3)
            self.assertEqual("fail", empty_report["status"])
            self.assertIn("pr1_artifact_empty", {f["kind"] for f in empty_report["findings"]})

            # Invalid JSON fails.
            root4 = Path(tmp) / "invalid"
            for rel in db_contract_check.REQUIRED_PR1_PATHS.values():
                p = root4 / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("{not json", encoding="utf-8")
            invalid_report = db_contract_check.run_check(root4)
            self.assertEqual("fail", invalid_report["status"])
            self.assertIn(
                "pr1_artifact_invalid_json",
                {f["kind"] for f in invalid_report["findings"]},
            )

            # Forged artifacts that only contain expected substrings/names fail.
            root5 = Path(tmp) / "forged"
            forged_schema_text = (
                "xbits.db-observation/v1 xbits.db-session/v1 session_key "
                "R_ENCRYPTED_CONTENT R_FIELD_ENUM_UNKNOWN R_FIELD_DECODE_UNSUPPORTED"
            )
            forged = {
                "overlay": {"schema": forged_schema_text, "fields": []},
                "schema": {"note": forged_schema_text},
                "algorithms": {
                    "note": "sql-template-v1 proc-name-v1 redis-key-v1 redis-script-v1 error-message-v1 session-key golden",
                },
                "coverage": {"fields": []},
            }
            for label, rel in db_contract_check.REQUIRED_PR1_PATHS.items():
                write_json(root5 / rel, forged[label])
            forged_report = db_contract_check.run_check(root5)
            self.assertEqual("fail", forged_report["status"])
            forged_kinds = {f["kind"] for f in forged_report["findings"]}
            self.assertTrue(
                {"schema_invalid_structure", "algorithm_vectors_missing", "algorithm_missing"}
                & forged_kinds,
                forged_kinds,
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "db_contract_check.py"),
                    "--root",
                    str(root5),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(0, proc.returncode)
            self.assertEqual("fail", json.loads(proc.stdout)["status"])

    def test_strict_checker_rejects_forged_distribution_missing_targets_toy_schema_vectors(self) -> None:
        overlay = synthetic_overlay()
        desired_fields = {
            "postgresql": 24,
            "mysql": 29,
            "redis": 20,
            "mssql": 31,
            "oracle": 26,
        }
        must_counts = {
            "postgresql": 17,
            "mysql": 20,
            "redis": 16,
            "mssql": 20,
            "oracle": 17,
        }
        for proto, target_fields in desired_fields.items():
            entries = overlay["protocols"][proto]["fields"]
            idx = 0
            while len(entries) < target_fields:
                entries.append(_structured_field(f"{proto}.synthetic_extra_{idx}"))
                idx += 1
            must_n = must_counts[proto]
            for i, entry in enumerate(entries):
                if i < must_n:
                    entry["overlay_severity"] = "must"
                    entry["severity"] = "must"
                else:
                    entry["overlay_severity"] = "should"
                    entry["severity"] = "should"
            overlay["protocols"][proto]["overlay_field_count"] = len(entries)
            overlay["protocols"][proto]["overlay_must_count"] = must_n
            overlay["protocols"][proto]["overlay_should_count"] = len(entries) - must_n
            overlay["protocols"][proto]["overlay_must_fields"] = [
                e["canonical_name"] for e in entries[:must_n]
            ]
        overlay["totals"] = {
            "fields": 130,
            "must_fields": 90,
            "should_fields": 40,
        }
        del overlay["gate0_bindings"]["target_totals"]
        del overlay["gate0_bindings"]["target_protocol_counts"]
        toy_algorithms = synthetic_algorithms()
        for algo in toy_algorithms["algorithms"].values():
            algo["golden_vectors"] = algo["golden_vectors"][:1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_json(root / db_contract_check.REQUIRED_PR1_PATHS["overlay"], overlay)
            write_json(
                root / db_contract_check.REQUIRED_PR1_PATHS["schema"],
                {"note": "toy schema with xbits.db-observation/v1 text only"},
            )
            write_json(
                root / db_contract_check.REQUIRED_PR1_PATHS["schema"],
                {"note": "toy schema with xbits.db-observation/v1 text only"},
            )
            write_json(root / db_contract_check.REQUIRED_PR1_PATHS["algorithms"], toy_algorithms)
            coverage = synthetic_coverage()
            coverage["fields"] = [
                {"canonical_name": entry["canonical_name"], "delivery_state": "planned"}
                for entries in overlay["protocols"].values()
                for entry in entries["fields"]
            ]
            write_json(root / db_contract_check.REQUIRED_PR1_PATHS["coverage"], coverage)
            report = db_contract_check.run_check(root)
            self.assertEqual("fail", report["status"])
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("gate0_target_totals_missing", kinds)
            self.assertIn("gate0_target_protocol_counts_missing", kinds)
            self.assertIn("frozen_golden_missing", kinds)
            self.assertIn("schema_invalid_structure", kinds)
            # Also reject forged fixed target_protocol_counts distribution.
            overlay2 = copy.deepcopy(overlay)
            overlay2["gate0_bindings"]["target_protocol_counts"] = {
                "postgresql": {"fields": 24, "must": 17, "should": 7},
                "mysql": {"fields": 29, "must": 20, "should": 9},
                "redis": {"fields": 20, "must": 16, "should": 4},
                "mssql": {"fields": 31, "must": 20, "should": 11},
                "oracle": {"fields": 26, "must": 17, "should": 9},
            }
            write_json(root / db_contract_check.REQUIRED_PR1_PATHS["overlay"], overlay2)
            report2 = db_contract_check.run_check(root)
            self.assertEqual("fail", report2["status"])
            self.assertIn(
                "gate0_target_protocol_counts_mismatch",
                {f["kind"] for f in report2["findings"]},
            )

    def test_synthetic_valid_overlay_coverage_schema_algorithms_strict_pass(self) -> None:
        overlay = synthetic_overlay()
        totals = synthetic_totals(overlay)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay_path = root / "overlay.json"
            write_json(overlay_path, overlay)
            report = validate_coverage.validate_overlay_file(
                overlay_path,
                strict_structured=True,
                expected_totals=totals,
            )
            self.assertEqual("pass", report["status"], report["findings"])
            coverage_path = root / "coverage.json"
            schema_path = root / "db_observation_v1.schema.json"
            algorithms_path = root / "db_algorithms_v1.json"
            write_json(coverage_path, synthetic_coverage())
            write_json(schema_path, synthetic_schema())
            write_json(algorithms_path, synthetic_algorithms())
            combined = validate_coverage.validate_artifacts(
                overlay=overlay_path,
                coverage=coverage_path,
                schema_path=schema_path,
                algorithms_path=algorithms_path,
                baseline=None,
                strict_structured=True,
                expected_totals=totals,
            )
            self.assertEqual("pass", combined["status"], combined["findings"])

    def test_synthetic_checker_pass_and_count_mismatch_fail(self) -> None:
        overlay = synthetic_overlay()
        totals = synthetic_totals(overlay)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, rel in db_contract_check.REQUIRED_PR1_PATHS.items():
                write_json(root / rel, {
                    "overlay": overlay,
                    "schema": synthetic_schema(),
                    "algorithms": synthetic_algorithms(),
                    "coverage": synthetic_coverage(),
                }[label])
            # The checker requires the frozen 130/90/40 totals for real PR-1
            # input; a synthetic overlay with different totals must fail.
            report = db_contract_check.run_check(root)
            self.assertEqual("fail", report["status"])
            self.assertIn("expected_totals_mismatch", {f["kind"] for f in report["findings"]})

        broken = synthetic_overlay()
        broken["totals"]["fields"] = 999
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            write_json(path, broken)
            report = validate_coverage.validate_overlay_file(path, expected_totals=totals)
            self.assertIn("totals_mismatch", {f["kind"] for f in report["findings"]})

    def test_coverage_missing_extra_planned_verified_and_db_encrypted(self) -> None:
        overlay = synthetic_overlay()
        names = [f["canonical_name"] for entries in SYNTHETIC_FIELDS.values() for f in entries]
        index = {name: {} for name in names}
        findings = validate_coverage.validate_coverage_map(
            index,
            {"fields": [{"canonical_name": name, "delivery_state": "planned"} for name in names[:-1]]},
            path="coverage.json",
        )
        self.assertIn("coverage_missing_field", {f["kind"] for f in findings})
        extra = validate_coverage.validate_coverage_map(
            index,
            {"fields": [{"canonical_name": name, "delivery_state": "planned"} for name in names]
             + [{"canonical_name": "postgresql.unregistered", "delivery_state": "planned"}]},
            path="coverage.json",
        )
        self.assertIn("coverage_unregistered_field", {f["kind"] for f in extra})
        planned = validate_coverage.validate_coverage_map(
            index,
            {"fields": [
                {"canonical_name": names[0], "delivery_state": "planned", "verified": True}
            ] + [{"canonical_name": name, "delivery_state": "planned"} for name in names[1:]]},
            path="coverage.json",
        )
        self.assertIn("planned_marked_verified", {f["kind"] for f in planned})
        verified_no_evidence = validate_coverage.validate_coverage_map(
            index,
            {"fields": [
                {"canonical_name": names[0], "delivery_state": "verified"}
            ] + [{"canonical_name": name, "delivery_state": "planned"} for name in names[1:]]},
            path="coverage.json",
        )
        self.assertIn(
            "verified_witness_invalid",
            {f["kind"] for f in verified_no_evidence},
        )
        verified_with_evidence = validate_coverage.validate_coverage_map(
            index,
            {"fields": [
                {
                    "canonical_name": names[0],
                    "delivery_state": "verified",
                    "witness": "restricted-pcap:case-1",
                }
            ] + [{"canonical_name": name, "delivery_state": "planned"} for name in names[1:]]},
            path="coverage.json",
        )
        self.assertNotIn(
            "verified_without_evidence",
            {f["kind"] for f in verified_with_evidence},
        )
        nested_encrypted = validate_coverage.validate_coverage_map(
            index,
            {"fields": [{"canonical_name": name, "delivery_state": "planned", "note": "db.encrypted"} for name in names]},
            path="coverage.json",
        )
        self.assertIn(
            "forbidden_db_encrypted",
            {f["kind"] for f in nested_encrypted},
        )
        # Direct recursive helper catches nested value.
        self.assertIn(
            "/fields/0/note[value]",
            validate_coverage._find_db_encrypted_paths(
                {"fields": [{"note": "db.encrypted"}]}
            ),
        )
        broken = synthetic_overlay()
        broken["protocols"]["postgresql"]["fields"].append({"canonical_name": "db.encrypted"})
        broken["protocols"]["postgresql"]["overlay_field_count"] += 1
        broken["totals"]["fields"] += 1
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            write_json(path, broken)
            report = validate_coverage.validate_overlay_file(path)
            kinds = {f["kind"] for f in report["findings"]}
            self.assertIn("forbidden_db_encrypted", kinds)
            self.assertIn("forbidden_field", kinds)

    def test_structured_columns_output_location_and_planned_verified(self) -> None:
        base = synthetic_overlay()
        missing_cols = [
            "producer",
            "output_location",
            "type",
            "python_kind",
            "delivery_state",
            "overlay_severity",
            "field_role",
            "nullable",
            "analyzer_version_state",
        ]
        broken = copy.deepcopy(base)
        field = broken["protocols"]["postgresql"]["fields"][0]
        for column in missing_cols:
            field.pop(column, None)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"
            write_json(path, broken)
            report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            missing_messages = " ".join(
                f.get("message", "") for f in report["findings"] if f["kind"] == "structured_column_missing"
            )
            for column in missing_cols:
                self.assertIn(column, missing_messages)
            enum_bad = synthetic_overlay()
            enum_bad["protocols"]["postgresql"]["fields"][0].pop("enum", None)
            write_json(path, enum_bad)
            enum_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertIn("enum_missing", {f["kind"] for f in enum_report["findings"]})
            # All-should field severities with a non-empty overlay_must_fields list rejected.
            must_bad = synthetic_overlay()
            for entry in must_bad["protocols"]["postgresql"]["fields"]:
                entry["overlay_severity"] = "should"
                entry["severity"] = "should"
            write_json(path, must_bad)
            must_report = validate_coverage.validate_overlay_file(path)
            self.assertIn(
                "overlay_must_fields_mismatch",
                {f["kind"] for f in must_report["findings"]},
            )
            # Duplicate output_location rejected.
            dup = synthetic_overlay()
            dup["protocols"]["postgresql"]["fields"][0]["output_location"] = "/fields/dup"
            dup["protocols"]["postgresql"]["fields"][1]["output_location"] = "/fields/dup"
            write_json(path, dup)
            dup_report = validate_coverage.validate_overlay_file(path)
            self.assertIn("output_location_duplicate", {f["kind"] for f in dup_report["findings"]})
            # Non-observation field_role rejected.
            role_bad = synthetic_overlay()
            role_bad["protocols"]["postgresql"]["fields"][0]["field_role"] = "verdict"
            role_bad["protocols"]["postgresql"]["fields"][0]["nullable"] = True
            role_bad["protocols"]["postgresql"]["fields"][0]["delivery_state"] = "verified"
            role_bad["protocols"]["postgresql"]["fields"][0]["planned"] = True
            write_json(path, role_bad)
            role_report = validate_coverage.validate_overlay_file(path)
            kinds = {f["kind"] for f in role_report["findings"]}
            self.assertIn("field_role_non_observation", kinds)
            self.assertIn("nullable_must_be_false", kinds)
            self.assertIn("planned_marked_verified", kinds)
            # Empty reason map / missing per-state reason list rejected under strict.
            empty_reasons = synthetic_overlay()
            empty_reasons["protocols"]["postgresql"]["fields"][0][
                "allowed_reason_codes_per_state"
            ] = {}
            write_json(path, empty_reasons)
            reason_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            reason_kinds = {f["kind"] for f in reason_report["findings"]}
            self.assertIn("reason_map_empty", reason_kinds)
            self.assertIn("reason_map_state_missing", reason_kinds)
            # Non-present allowed states need non-empty reason lists.
            empty_nonpresent = synthetic_overlay()
            empty_nonpresent["protocols"]["postgresql"]["fields"][0][
                "allowed_reason_codes_per_state"
            ]["absent"] = []
            write_json(path, empty_nonpresent)
            empty_report = validate_coverage.validate_overlay_file(path, strict_structured=True)
            self.assertIn("reason_map_state_empty", {f["kind"] for f in empty_report["findings"]})

    def test_unknown_enum_reason_catalog_and_observation_boundaries(self) -> None:
        overlay = synthetic_overlay()
        index = field_index(overlay)
        good = {
            "fields": {
                "postgresql.error_phase": {
                    "state": "present",
                    "value": "auth",
                    "reason_code": None,
                }
            }
        }
        self.assertEqual([], validate_coverage.validate_observation_record(good, index))
        for bad_value, expected_kind in (
            ("unknown", "unknown_enum_placeholder_present"),
            ("bogus", "unknown_enum_present"),
        ):
            findings = validate_coverage.validate_observation_record(
                {
                    "fields": {
                        "postgresql.error_phase": {
                            "state": "present",
                            "value": bad_value,
                            "reason_code": None,
                        }
                    }
                },
                index,
            )
            self.assertIn(expected_kind, {f["kind"] for f in findings})

        # Catalog allowed_reason_codes_per_state enforced.
        disallowed = validate_coverage.validate_observation_record(
            {
                "fields": {
                    "postgresql.error_phase": {
                        "state": "not_observed",
                        "value": None,
                        "reason_code": "R_MALFORMED_RECORD",
                    }
                }
            },
            index,
        )
        self.assertIn("reason_not_allowed_by_catalog", {f["kind"] for f in disallowed})
        # Catalog allowed_states enforced.
        restricted = copy.deepcopy(index)
        restricted["postgresql.error_phase"]["allowed_states"] = ["present", "not_observed"]
        state_bad = validate_coverage.validate_observation_record(
            {
                "fields": {
                    "postgresql.error_phase": {
                        "state": "absent",
                        "value": None,
                        "reason_code": "R_FIELD_STRUCTURALLY_ABSENT",
                    }
                }
            },
            restricted,
        )
        self.assertIn("state_not_allowed_by_catalog", {f["kind"] for f in state_bad})
        # Present type/range checks.
        type_bad = validate_coverage.validate_observation_record(
            {
                "fields": {
                    "postgresql.ssl_negotiated": {
                        "state": "present",
                        "value": "yes",
                        "reason_code": None,
                    }
                }
            },
            index,
        )
        self.assertIn("present_value_type_invalid", {f["kind"] for f in type_bad})
        range_bad = validate_coverage.validate_observation_record(
            {
                "fields": {
                    "mssql.error_severity": {
                        "state": "present",
                        "value": 26,
                        "reason_code": None,
                    }
                }
            },
            index,
        )
        self.assertIn("present_value_range_invalid", {f["kind"] for f in range_bad})

        # Encrypted sessions may only present pre-encryption whitelist fields.
        encrypted_ok = validate_coverage.validate_observation_record(
            {
                "protocol": "postgresql",
                "visibility": "encrypted",
                "fields": {
                    "postgresql.ssl_requested": {"state": "present", "value": True, "reason_code": None},
                    "postgresql.ssl_negotiated": {"state": "present", "value": True, "reason_code": None},
                    "postgresql.connection_outcome": {"state": "present", "value": "encrypted", "reason_code": None},
                    "postgresql.sql_template": {
                        "state": "not_observed",
                        "value": None,
                        "reason_code": "R_ENCRYPTED_CONTENT",
                    },
                },
            },
            index,
        )
        self.assertNotIn("encrypted_inner_field_present", {f["kind"] for f in encrypted_ok})
        encrypted_bad = validate_coverage.validate_observation_record(
            {
                "protocol": "postgresql",
                "visibility": "encrypted",
                "fields": {
                    "postgresql.unregistered": {"state": "not_observed", "value": None, "reason_code": "R_ENCRYPTED_CONTENT"},
                    "postgresql.connection_outcome": {"state": "present", "value": "encrypted", "reason_code": None},
                    "postgresql.sql_template": {"state": "present", "value": "SELECT ?", "reason_code": None},
                },
            },
            index,
        )
        kinds = {f["kind"] for f in encrypted_bad}
        self.assertIn("encrypted_inner_field_present", kinds)
        self.assertIn("unregistered_field_emitted", kinds)

    def test_rpc_resultset_session_key_and_health_validation(self) -> None:
        index = field_index(synthetic_overlay())
        # RPC proc-name/sha synchronization and hash matching.
        good_rpc = {
            "protocol": "mssql",
            "fields": {
                "mssql.rpc_proc_name": {"state": "present", "value": "dbo.sp", "reason_code": None},
                "mssql.rpc_proc_name_sha256": {
                    "state": "present",
                    "value": validate_coverage.norm.sha256_text("dbo.sp"),
                    "reason_code": None,
                },
            },
        }
        self.assertEqual([], validate_coverage.validate_observation_record(good_rpc, index))
        missing_sha = {
            "protocol": "mssql",
            "fields": {"mssql.rpc_proc_name": {"state": "present", "value": "dbo.sp", "reason_code": None}},
        }
        self.assertIn(
            "rpc_proc_name_sha_sync",
            {f["kind"] for f in validate_coverage.validate_observation_record(missing_sha, index)},
        )
        wrong_sha = copy.deepcopy(good_rpc)
        wrong_sha["fields"]["mssql.rpc_proc_name_sha256"]["value"] = "0" * 64
        self.assertIn(
            "rpc_proc_name_sha_mismatch",
            {f["kind"] for f in validate_coverage.validate_observation_record(wrong_sha, index)},
        )
        # resultset_index present requires statement_index; must be >=1.
        result_index = copy.deepcopy(index)
        result_index["postgresql.statement_index"] = _structured_field(
            "postgresql.statement_index", python_kind="integer", type="integer", min=1, max=4294967295
        )
        missing_statement = {
            "protocol": "postgresql",
            "fields": {
                "postgresql.statement_index": {"state": "not_observed", "value": None, "reason_code": "R_FIELD_DECODE_UNSUPPORTED"},
                "postgresql.resultset_index": {"state": "present", "value": 1, "reason_code": None},
            },
        }
        self.assertIn(
            "resultset_index_requires_statement",
            {f["kind"] for f in validate_coverage.validate_observation_record(missing_statement, result_index)},
        )
        zero_result = {
            "protocol": "postgresql",
            "fields": {
                "postgresql.statement_index": {"state": "present", "value": 1, "reason_code": None},
                "postgresql.resultset_index": {"state": "present", "value": 0, "reason_code": None},
            },
        }
        self.assertIn(
            "resultset_index_invalid",
            {f["kind"] for f in validate_coverage.validate_observation_record(zero_result, result_index)},
        )
        # Session key formula (uid and tuple).
        uid_binding = {
            "schema": "xbits.db-session/v1",
            "engine_id": "zeek-probe01",
            "capture_scope_id": "cap-20261217-a",
            "analyzer_component": "xbits/db/postgresql",
            "analyzer_version": "0.7.4",
            "session_start_ts_ns": 1765950000000000000,
            "method": "uid",
            "zeek_uid": "C1234567890abcdef",
            "fallback": None,
            "session_key": SESSION_UID_KEY,
        }
        self.assertEqual(
            [],
            validate_coverage.validate_observation_record(
                {"protocol": "postgresql", "db_session": uid_binding, "fields": {}}, index
            ),
        )
        bad_uid = copy.deepcopy(uid_binding)
        bad_uid["session_key"] = "dbk1:" + "0" * 64
        self.assertIn(
            "session_key_mismatch",
            {
                f["kind"]
                for f in validate_coverage.validate_observation_record(
                    {"protocol": "postgresql", "db_session": bad_uid, "fields": {}}, index
                )
            },
        )
        bad_uid["fallback"] = {"transport": "tcp"}
        self.assertIn(
            "session_key_invalid",
            {
                f["kind"]
                for f in validate_coverage.validate_observation_record(
                    {"protocol": "postgresql", "db_session": bad_uid, "fields": {}}, index
                )
            },
        )
        tuple_binding = {
            "schema": "xbits.db-session/v1",
            "engine_id": "zeek-probe01",
            "capture_scope_id": "cap-20261217-a",
            "analyzer_component": "xbits/db/postgresql",
            "analyzer_version": "0.7.4",
            "session_start_ts_ns": 1765950000000000000,
            "method": "tuple",
            "zeek_uid": None,
            "fallback": {
                "transport": "tcp",
                "orig_h": "10.0.0.1",
                "orig_p": 54321,
                "resp_h": "10.0.0.2",
                "resp_p": 5432,
                "first_packet_ts_ns": 1765950000000000000,
            },
            "session_key": SESSION_TUPLE_KEY,
        }
        self.assertEqual(
            [],
            validate_coverage.validate_observation_record(
                {"protocol": "postgresql", "db_session": tuple_binding, "fields": {}}, index
            ),
        )
        bad_tuple = copy.deepcopy(tuple_binding)
        bad_tuple["fallback"]["first_packet_ts_ns"] = 1765950000000000001
        self.assertIn(
            "session_key_invalid",
            {
                f["kind"]
                for f in validate_coverage.validate_observation_record(
                    {"protocol": "postgresql", "db_session": bad_tuple, "fields": {}}, index
                )
            },
        )
        # Health reason code ranking/completeness.
        health_ok = {
            "protocol": "postgresql",
            "fields": {
                "postgresql.error_phase": {
                    "state": "not_observed",
                    "value": None,
                    "reason_code": "R_FIELD_ENUM_UNKNOWN",
                }
            },
            "health_reason_codes": ["R_FIELD_ENUM_UNKNOWN"],
        }
        self.assertEqual([], validate_coverage.validate_observation_record(health_ok, index))
        health_bad = copy.deepcopy(health_ok)
        health_bad["health_reason_codes"] = ["R_FIELD_ENUM_UNKNOWN", "R_FIELD_STRUCTURALLY_ABSENT"]
        self.assertIn(
            "health_reason_codes_invalid",
            {f["kind"] for f in validate_coverage.validate_observation_record(health_bad, index)},
        )
        health_missing = copy.deepcopy(health_ok)
        health_missing["health_reason_codes"] = []
        self.assertIn(
            "health_reason_codes_incomplete",
            {f["kind"] for f in validate_coverage.validate_observation_record(health_missing, index)},
        )

    def test_predicates_pre_encryption_parse_blind_reason_order_gate0_and_fail_closed(self) -> None:
        base = synthetic_overlay()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "overlay.json"

            def kinds_for(overlay: dict[str, Any], strict: bool = False) -> set[str]:
                write_json(path, overlay)
                return {
                    f["kind"]
                    for f in validate_coverage.validate_overlay_file(
                        path, strict_structured=strict
                    )["findings"]
                }

            self.assertEqual(set(), kinds_for(base, strict=True))
            cases = []
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "regex",
                "pattern": "x",
            }
            cases.append((overlay, "predicate_op"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": "wrong-predicate-schema",
                "op": "present",
                "field": "postgresql.ssl_negotiated",
            }
            cases.append((overlay, "predicate_schema"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "postgresql.error_phase",
            }
            cases.append((overlay, "predicate_self_reference"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "mysql.connection_outcome",
            }
            cases.append((overlay, "predicate_cross_protocol"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "postgresql.does_not_exist",
            }
            cases.append((overlay, "predicate_unknown_field"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "postgresql.ssl_negotiated",
            }
            overlay["protocols"]["postgresql"]["fields"][2]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "postgresql.error_phase",
            }
            cases.append((overlay, "predicate_cycle"))
            overlay = copy.deepcopy(base)
            node: dict[str, Any] = {"schema": PREDICATE_SCHEMA, "op": "always"}
            for _ in range(9):
                node = {"schema": PREDICATE_SCHEMA, "op": "not", "arg": node}
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = node
            cases.append((overlay, "predicate_depth"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "eq",
                "field": "postgresql.error_phase",
                "value": "bogus",
            }
            cases.append((overlay, "predicate_enum_value"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "always",
                "script": "return true",
            }
            cases.append((overlay, "predicate_extra_keys"))
            overlay = copy.deepcopy(base)
            overlay["protocols"]["postgresql"]["fields"][0]["field_role"] = "verdict"
            overlay["protocols"]["postgresql"]["fields"][1]["applicability_predicate"] = {
                "schema": PREDICATE_SCHEMA,
                "op": "present",
                "field": "postgresql.error_phase",
            }
            cases.append((overlay, "predicate_target_field_role"))
            # parse_blind and reason order mismatches.
            for field_name, bad_value, expected_kind in (
                ("parse_blind_B", _parse_blind_codes()[:-1], "parse_blind_mismatch"),
                ("parse_blind_B", _parse_blind_codes() + ["R_ENCRYPTED_CONTENT"], "parse_blind_mismatch"),
                ("db_reason_code_total_order", _reason_order()[:-1], "reason_order_mismatch"),
                ("db_reason_code_total_order", [], "reason_order_mismatch"),
            ):
                overlay = copy.deepcopy(base)
                overlay[field_name] = bad_value
                cases.append((overlay, expected_kind))
            # Gate0 bindings / frozen references.
            overlay = copy.deepcopy(base)
            overlay["gate0_bindings"]["approval_record"]["sha256"] = "0" * 64
            cases.append((overlay, "gate0_binding_mismatch"))
            overlay = copy.deepcopy(base)
            overlay["gate0_bindings"]["target_totals"] = {
                "fields": 127,
                "must_fields": 90,
                "should_fields": 37,
            }
            cases.append((overlay, "gate0_target_totals_mismatch"))
            overlay = copy.deepcopy(base)
            overlay["gate0_bindings"]["target_protocol_counts"] = {
                proto: {"fields": 1, "must": 1, "should": 0}
                for proto in ("postgresql", "mysql", "redis", "mssql", "oracle")
            }
            cases.append((overlay, "gate0_target_protocol_counts_mismatch"))
            overlay = copy.deepcopy(base)
            overlay["gate0_bindings"]["target_protocol_counts"] = {
                "postgresql": {"fields": 24, "must": 17, "should": 7},
                "mysql": {"fields": 29, "must": 20, "should": 9},
                "redis": {"fields": 20, "must": 16, "should": 4},
                "mssql": {"fields": 31, "must": 20, "should": 11},
                "oracle": {"fields": 26, "must": 17, "should": 9},
            }
            cases.append((overlay, "gate0_target_protocol_counts_mismatch"))
            overlay = copy.deepcopy(base)
            del overlay["gate0_bindings"]["target_totals"]
            cases.append((overlay, "gate0_target_totals_missing"))
            overlay = copy.deepcopy(base)
            del overlay["gate0_bindings"]["target_protocol_counts"]
            cases.append((overlay, "gate0_target_protocol_counts_missing"))
            overlay = copy.deepcopy(base)
            del overlay["gate0_bindings"]
            cases.append((overlay, "gate0_bindings_missing"))
            overlay = copy.deepcopy(base)
            overlay["final_decisions_ref"]["sha256"] = "0" * 64
            cases.append((overlay, "final_decisions_ref_mismatch"))
            # Pre-encryption whitelist missing/empty/extra/copy mismatch.
            overlay = copy.deepcopy(base)
            del overlay["pre_encryption_preserved_fields"]
            del overlay["semantics_decisions"]["3_db_encrypted_removed"]["pre_encryption_preserved_fields"]
            cases.append((overlay, "pre_encryption_missing"))
            overlay = copy.deepcopy(base)
            overlay["pre_encryption_preserved_fields"] = {}
            overlay["semantics_decisions"]["3_db_encrypted_removed"]["pre_encryption_preserved_fields"] = {}
            cases.append((overlay, "pre_encryption_protocol_missing"))
            overlay = copy.deepcopy(base)
            overlay["pre_encryption_preserved_fields"]["postgresql"] = ["ssl_requested"]
            overlay["semantics_decisions"]["3_db_encrypted_removed"]["pre_encryption_preserved_fields"]["postgresql"] = ["ssl_requested"]
            cases.append((overlay, "pre_encryption_whitelist_mismatch"))
            overlay = copy.deepcopy(base)
            overlay["pre_encryption_preserved_fields"]["postgresql"] = ["ssl_requested", "ssl_negotiated", "error_phase"]
            overlay["semantics_decisions"]["3_db_encrypted_removed"]["pre_encryption_preserved_fields"]["postgresql"] = ["ssl_requested", "ssl_negotiated", "error_phase"]
            cases.append((overlay, "pre_encryption_whitelist_extra"))
            overlay = copy.deepcopy(base)
            overlay["semantics_decisions"]["3_db_encrypted_removed"]["pre_encryption_preserved_fields"]["redis"] = []
            cases.append((overlay, "pre_encryption_copy_mismatch"))
            # Nested db.encrypted values and planned+verified.
            overlay = copy.deepcopy(base)
            overlay["semantics_decisions"]["note"] = "db.encrypted"
            cases.append((overlay, "forbidden_db_encrypted"))
            overlay = copy.deepcopy(base)
            overlay["semantics_decisions"]["note"] = {"planned": True, "verified": True}
            cases.append((overlay, "planned_marked_verified"))
            for idx, (overlay, expected_kind) in enumerate(cases):
                with self.subTest(case=idx, expected_kind=expected_kind):
                    kinds = kinds_for(overlay, strict=expected_kind == "predicate_schema")
                    self.assertIn(expected_kind, kinds)

    def test_coverage_strict_columns_and_verified_witness_format(self) -> None:
        overlay = synthetic_overlay()
        index = field_index(overlay)
        base_entries = synthetic_coverage()["fields"]
        names = [entry["canonical_name"] for entry in base_entries]

        # Fully structured planned coverage passes strict mode.
        strict_ok = validate_coverage.validate_coverage_map(
            index,
            {"fields": copy.deepcopy(base_entries)},
            path="coverage.json",
            strict=True,
        )
        self.assertEqual([], strict_ok)

        bad_values = (
            "x",
            "verified",
            "todo",
            "TBD",
            "n/a",
            {"foo": "bar"},
            ["x"],
            "restricted-pcap:x",
            "sha256:not-a-hash",
            {"type": "restricted-pcap", "case_id": "x"},
        )
        for bad_witness in bad_values:
            entries = copy.deepcopy(base_entries)
            entries[0]["delivery_state"] = "verified"
            entries[0]["witness"] = bad_witness
            findings = validate_coverage.validate_coverage_map(
                index,
                {"fields": entries},
                path="coverage.json",
                strict=True,
            )
            with self.subTest(witness=bad_witness):
                self.assertIn(
                    "verified_witness_invalid",
                    {f["kind"] for f in findings},
                )

        valid_witnesses = (
            "restricted-pcap:pg_clear_query_01",
            "pr1-evidence:case/db-001@sha256:" + "a" * 64,
            "sha256:" + "b" * 64,
            {"type": "restricted-pcap", "case_id": "pg_clear_query_01", "sha256": "c" * 64},
            [{"type": "pr1-evidence", "ref": "evidence/case-01", "sha256": "d" * 64}],
        )
        for good_witness in valid_witnesses:
            entries = copy.deepcopy(base_entries)
            entries[0]["delivery_state"] = "verified"
            entries[0]["witness"] = good_witness
            findings = validate_coverage.validate_coverage_map(
                index,
                {"fields": entries},
                path="coverage.json",
                strict=True,
            )
            with self.subTest(valid_witness=good_witness):
                self.assertNotIn(
                    "verified_witness_invalid",
                    {f["kind"] for f in findings},
                )

        # Minimal entries missing required structured columns rejected in strict mode.
        entries = copy.deepcopy(base_entries)
        entries[0] = {
            "canonical_name": names[0],
            "field_role": "observation",
            "delivery_state": "verified",
            "witness": "x",
        }
        findings = validate_coverage.validate_coverage_map(
            index,
            {"fields": entries},
            path="coverage.json",
            strict=True,
        )
        missing_kinds = {f["kind"] for f in findings}
        self.assertIn("coverage_structured_column_missing", missing_kinds)
        self.assertIn("verified_witness_invalid", missing_kinds)
        missing_messages = " ".join(
            f["message"]
            for f in findings
            if f["kind"] == "coverage_structured_column_missing"
        )
        for column in (
            "producer",
            "output_location",
            "python_kind",
            "type",
            "nullable",
            "allowed_states",
            "allowed_reason_codes_per_state",
            "witness_type",
            "scope",
            "applicability_predicate",
            "sensitivity",
            "persistence_boundary",
            "analyzer_version_state",
        ):
            self.assertIn(column, missing_messages)

    def test_schema_strict_structure_negative_matrix_and_pr1_binding(self) -> None:
        # Minimal loose/token-only schema (root no required, fields no
        # required/additionalProperties, values {}, reason_code unregistered).
        loose = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:xbits:db-observation:v1",
            "type": "object",
            "properties": {
                "schema": {"const": "xbits.db-observation/v1"},
                "protocol": {"enum": ["postgresql", "mysql", "redis", "mssql", "oracle"]},
                "record_kind": {
                    "enum": ["db.session", "db.statement", "db.command", "db.result_set"]
                },
                "fields": {
                    "type": "object",
                    "properties": {
                        "state": {
                            "enum": ["present", "not_observed", "absent", "not_applicable"]
                        },
                        "value": {},
                        "reason_code": {
                            "enum": sorted(validate_coverage.REGISTERED_REASON_CODES)
                            + ["R_NOT_REGISTERED"]
                        },
                        "sql_template": {},
                        "sql_sha256": {},
                        "mssql.rpc_proc_name": {},
                        "mssql.rpc_proc_name_sha256": {},
                        "postgresql.resultset_index": {},
                    },
                },
                "db_session": {
                    "type": "object",
                    "properties": {"session_key": {"type": "string"}},
                },
            },
        }
        loose_findings = validate_coverage.validate_schema_payload(loose)
        loose_kinds = {f["kind"] for f in loose_findings}
        for expected in (
            "schema_root_required_missing",
            "schema_root_additional_properties",
            "schema_field_cell_missing",
            "schema_reason_codes_missing",
            "schema_session_required_missing",
        ):
            self.assertIn(expected, loose_kinds)

        def kinds_after(mutator) -> set[str]:
            schema = copy.deepcopy(synthetic_schema())
            mutator(schema)
            return {f["kind"] for f in validate_coverage.validate_schema_payload(schema)}

        def first_cell(schema):
            return next(iter(schema["$defs"]["field_cells"].values()))

        def remove_required(root):
            del root["required"]

        def root_addl_true(root):
            root["additionalProperties"] = True

        def remove_db_required(root):
            del root["$defs"]["db_session"]["required"]

        def db_addl_true(root):
            root["$defs"]["db_session"]["additionalProperties"] = True

        def empty_cell_value(root):
            first_cell(root)["properties"]["value"] = {}

        def present_reason_not_null(root):
            branch = first_cell(root)["allOf"][0]["oneOf"][0]
            branch["properties"]["reason_code"] = {"type": ["string", "null"]}

        def unregistered_reason_in_cell(root):
            branch = first_cell(root)["allOf"][0]["oneOf"][1]
            branch["properties"]["reason_code"]["enum"] = list(
                branch["properties"]["reason_code"]["enum"]
            ) + ["R_NOT_REGISTERED"]

        def remove_all_enum_unknown(root):
            def strip(obj):
                if isinstance(obj, dict):
                    for key, value in obj.items():
                        if key == "enum" and isinstance(value, list):
                            obj[key] = [x for x in value if x != "R_FIELD_ENUM_UNKNOWN"]
                        else:
                            strip(value)
                elif isinstance(obj, list):
                    for item in obj:
                        strip(item)

            strip(root["$defs"]["field_cells"])

        def health_structural_reason(root):
            root["$defs"]["health"]["properties"]["reason_codes"]["items"]["enum"] = list(
                root["$defs"]["health"]["properties"]["reason_codes"]["items"]["enum"]
            ) + ["R_FIELD_STRUCTURALLY_ABSENT"]

        def unresolved_ref(root):
            root["properties"]["bad_ref"] = {"$ref": "#/$defs/does_not_exist"}

        def protocol_enum_missing(root):
            root["properties"]["protocol"]["enum"] = [
                p for p in root["properties"]["protocol"]["enum"] if p != "oracle"
            ]

        def security_const_wrong(root):
            root["$defs"]["security"]["properties"]["contains_raw_payload"][
                "const"
            ] = True

        def state_enum_extra(root):
            first_cell(root)["properties"]["state"]["enum"] = [
                "present",
                "not_observed",
                "absent",
                "not_applicable",
                "unknown",
            ]

        def absent_branch_wrong_reason(root):
            branches = first_cell(root)["allOf"][0]["oneOf"]
            for branch in branches:
                if branch["properties"]["state"].get("const") == "absent":
                    branch["properties"]["reason_code"] = {
                        "const": "R_FIELD_NOT_APPLICABLE"
                    }

        cases = (
            (remove_required, "schema_root_required_missing"),
            (root_addl_true, "schema_root_additional_properties"),
            (remove_db_required, "schema_session_required_missing"),
            (db_addl_true, "schema_db_session_additional_properties"),
            (empty_cell_value, "schema_field_cell_missing"),
            (present_reason_not_null, "schema_field_cell_missing"),
            (unregistered_reason_in_cell, "schema_reason_codes_missing"),
            (remove_all_enum_unknown, "schema_reason_codes_missing"),
            (health_structural_reason, "schema_reason_codes_missing"),
            (unresolved_ref, "schema_ref_unresolved"),
            (protocol_enum_missing, "schema_protocol_enum_missing"),
            (security_const_wrong, "schema_invalid_structure"),
            (state_enum_extra, "schema_field_state_enum_missing"),
            (absent_branch_wrong_reason, "schema_reason_codes_missing"),
        )
        for mutator, expected_kind in cases:
            with self.subTest(case=mutator.__name__, expected=expected_kind):
                self.assertIn(expected_kind, kinds_after(mutator))

        # Schema/algorithm sha binding: no hardcoded old schema sha; bind actual
        # file sha to the declared overlay observation_schema/normalization_algorithms.
        schema_repo_path = REPO_ROOT / "src/xbits_ntm/db/db_observation_v1.schema.json"
        overlay_repo_path = REPO_ROOT / "src/xbits_ntm/db/field_overlay_v0.7_r4.json"
        if schema_repo_path.is_file():
            actual_digest = hashlib.sha256(schema_repo_path.read_bytes()).hexdigest()
            if overlay_repo_path.is_file():
                repo_overlay = json.loads(overlay_repo_path.read_text(encoding="utf-8"))
                declared = repo_overlay.get("observation_schema", {}).get("sha256")
                self.assertEqual(declared, actual_digest)
            self.assertEqual(
                [],
                validate_coverage.validate_schema_payload(
                    json.loads(schema_repo_path.read_text(encoding="utf-8"))
                ),
            )
        else:
            pending = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=schema_repo_path,
                algorithms_path=None,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            self.assertIn(
                "schema_missing", {f["kind"] for f in pending["findings"]}
            )
        # Mismatched declared sha fails binding closed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wrong_schema = root / "db_observation_v1.schema.json"
            wrong_algorithms = root / "db_algorithms_v1.json"
            write_json(wrong_schema, synthetic_schema())
            write_json(wrong_algorithms, synthetic_algorithms())
            bad_overlay = synthetic_overlay()
            bad_overlay["observation_schema"]["sha256"] = "0" * 64
            bad_overlay["normalization_algorithms"]["sha256"] = "1" * 64
            overlay_path = root / "overlay.json"
            write_json(overlay_path, bad_overlay)
            coverage_path = root / "coverage.json"
            write_json(coverage_path, synthetic_coverage())
            sha_report = validate_coverage.validate_artifacts(
                overlay=overlay_path,
                coverage=coverage_path,
                schema_path=wrong_schema,
                algorithms_path=wrong_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=synthetic_totals(bad_overlay),
            )
            sha_kinds = {f["kind"] for f in sha_report["findings"]}
            self.assertIn("schema_sha_mismatch", sha_kinds)
            self.assertIn("algorithms_sha_mismatch", sha_kinds)

    def test_pr1_additive_overlay_extraction_and_algorithm_list_interop(self) -> None:
        pr1_like = {
            "schema": "xbits.db-field-overlay/v0.7-r4-test-synthetic",
            "protocols": {
                "postgresql": {
                    "must_fields": [
                        "postgresql.auth_mechanism",
                        "postgresql.ssl_negotiated",
                    ],
                    "metadata_patch": {
                        "postgresql.auth_mechanism": {
                            "priority": "P0",
                            "field_role": "observation",
                            "producer": "zeek_plugin",
                            "output_location": "/fields/postgresql.auth_mechanism",
                            "type": {"kind": "enum", "enum": ["trust", "password"]},
                            "nullable": False,
                            "scope": "session",
                            "allowed_states": [
                                "present",
                                "not_observed",
                                "absent",
                                "not_applicable",
                            ],
                            "allowed_reason_codes_per_state": {
                                "present": [],
                                "not_observed": sorted(
                                    validate_coverage.NOT_OBSERVED_REASONS
                                ),
                                "absent": ["R_FIELD_STRUCTURALLY_ABSENT"],
                                "not_applicable": ["R_FIELD_NOT_APPLICABLE"],
                            },
                            "witness_type": "wire_field",
                            "applicability_predicate": {"op": "always"},
                            "persistence_boundary": "event_field",
                            "sensitivity": "none",
                            "analyzer_version_state": "planned",
                            "delivery_state": "planned",
                        }
                    },
                    "field_additions": [
                        {
                            "canonical_name": "postgresql.ssl_negotiated",
                            "python_kind": "boolean",
                            "priority": "P0",
                            "severity": "must",
                            "field_role": "observation",
                            "producer": "zeek_plugin",
                            "output_location": "/fields/postgresql.ssl_negotiated",
                            "type": {"kind": "boolean", "enum": None},
                            "nullable": False,
                            "scope": "session",
                            "allowed_states": [
                                "present",
                                "not_observed",
                                "absent",
                                "not_applicable",
                            ],
                            "allowed_reason_codes_per_state": {
                                "present": [],
                                "not_observed": sorted(
                                    validate_coverage.NOT_OBSERVED_REASONS
                                ),
                                "absent": ["R_FIELD_STRUCTURALLY_ABSENT"],
                                "not_applicable": ["R_FIELD_NOT_APPLICABLE"],
                            },
                            "witness_type": "derived_protocol_state",
                            "applicability_predicate": {"op": "always"},
                            "persistence_boundary": "event_field",
                            "sensitivity": "none",
                            "analyzer_version_state": "planned",
                            "delivery_state": "planned",
                        }
                    ],
                }
            },
        }
        protocols, declaration = validate_coverage.extract_overlay_fields(pr1_like)
        entries = protocols["postgresql"]
        self.assertEqual(2, len(entries))
        by_name = {e["canonical_name"]: e for e in entries}
        self.assertEqual(
            ["trust", "password"],
            by_name["postgresql.auth_mechanism"].get("enum"),
        )
        self.assertEqual(
            "enum", by_name["postgresql.auth_mechanism"].get("python_kind")
        )
        self.assertEqual("must", by_name["postgresql.auth_mechanism"]["overlay_severity"])
        self.assertEqual(
            "must", by_name["postgresql.ssl_negotiated"]["overlay_severity"]
        )
        self.assertEqual(
            ["postgresql.auth_mechanism", "postgresql.ssl_negotiated"],
            declaration["protocol_must_fields"]["postgresql"],
        )

        pr1_algos = synthetic_pr1_algorithms()
        self.assertEqual([], validate_coverage.verify_algorithms_vectors(pr1_algos))
        mutated = copy.deepcopy(pr1_algos)
        for item in mutated["algorithms"]:
            if item["id"] == "redis-key-v1":
                item["golden_vectors"][0]["expected_key_sha256"] = "0" * 64
        self.assertIn(
            "algorithm_vector_mismatch",
            {
                f["kind"]
                for f in validate_coverage.verify_algorithms_vectors(mutated)
            },
        )
        missing_payload = copy.deepcopy(pr1_algos)
        for item in missing_payload["algorithms"]:
            if item["id"] == "redis-payload-bytes-v1":
                item["golden_vectors"] = []
        self.assertIn(
            "algorithm_vectors_missing",
            {
                f["kind"]
                for f in validate_coverage.verify_algorithms_vectors(missing_payload)
            },
        )

    def test_schema_and_algorithms_structural_forged_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=root / "missing_schema.json",
                algorithms_path=root / "missing_algorithms.json",
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            kinds = {f["kind"] for f in missing["findings"]}
            self.assertIn("schema_missing", kinds)
            self.assertIn("algorithms_missing", kinds)
            fake_schema = root / "fake_schema.json"
            write_json(fake_schema, {"note": "xbits.db-observation/v1 xbits.db-session/v1 session_key R_ENCRYPTED_CONTENT R_FIELD_ENUM_UNKNOWN R_FIELD_DECODE_UNSUPPORTED"})
            fake_algorithms = root / "fake_algorithms.json"
            write_json(
                fake_algorithms,
                {
                    "note": "sql-template-v1 proc-name-v1 redis-key-v1 redis-script-v1 error-message-v1 session-key",
                    "golden": True,
                },
            )
            forged = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=fake_schema,
                algorithms_path=fake_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            forged_kinds = {f["kind"] for f in forged["findings"]}
            self.assertIn("schema_invalid_structure", forged_kinds)
            self.assertIn("algorithm_vectors_missing", forged_kinds)
            half_forged_schema = root / "half_forged_schema.json"
            write_json(
                half_forged_schema,
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": {
                        "schema": {"type": "string"},
                        "protocol": {"type": "string"},
                        "record_kind": {"type": "string"},
                        "fields": {
                            "type": "object",
                            "properties": {
                                "state": {"type": "string"},
                                "value": {},
                                "reason_code": {"type": "string"},
                                "sql_template": {},
                                "sql_sha256": {},
                                "rpc_proc_name": {},
                                "rpc_proc_name_sha256": {},
                                "resultset_index": {},
                            },
                        },
                        "db_session": {
                            "type": "object",
                            "properties": {"session_key": {"type": "string"}},
                        },
                    },
                },
            )
            half = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=half_forged_schema,
                algorithms_path=fake_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            half_kinds = {f["kind"] for f in half["findings"]}
            self.assertIn("schema_contract_token_missing", half_kinds)
            self.assertIn("schema_protocol_enum_missing", half_kinds)
            self.assertIn("schema_field_cell_missing", half_kinds)
            self.assertIn("schema_reason_codes_missing", half_kinds)
            self.assertIn("schema_session_required_missing", half_kinds)
            valid_schema = root / "valid_schema.json"
            write_json(valid_schema, synthetic_schema())
            valid_algorithms = root / "valid_algorithms.json"
            write_json(valid_algorithms, synthetic_algorithms())
            ok = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=valid_schema,
                algorithms_path=valid_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            self.assertEqual("pass", ok["status"], ok["findings"])
            bad_algorithms = synthetic_algorithms()
            bad_algorithms["algorithms"]["sql-template-v1"]["golden_vectors"][0]["sha256"] = "0" * 64
            write_json(valid_algorithms, bad_algorithms)
            mismatch = validate_coverage.validate_artifacts(
                overlay=None,
                coverage=None,
                schema_path=valid_schema,
                algorithms_path=valid_algorithms,
                baseline=None,
                strict_structured=False,
                expected_totals=None,
            )
            self.assertIn(
                "algorithm_vector_mismatch",
                {f["kind"] for f in mismatch["findings"]},
            )


if __name__ == "__main__":
    unittest.main()
