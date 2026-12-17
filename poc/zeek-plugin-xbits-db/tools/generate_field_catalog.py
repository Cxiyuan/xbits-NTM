#!/usr/bin/env python3
"""Generate the checked-in C++ field catalog from the approved effective JSON."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


EFFECTIVE_SHA256 = (
    "648e95fcaee8f87cff216ab12b8162a1a9d710db31afc1a15473008fe719f27d"
)

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PLUGIN_ROOT.parents[1]
SOURCE = REPO_ROOT / "poc/zeek-site/field-coverage-db-v0.7-r4.json"
OUTPUT = PLUGIN_ROOT / "src/common/field_catalog.inc"

PROTOCOLS = {
    "postgresql": "Protocol::kPostgresql",
    "mysql": "Protocol::kMysql",
    "redis": "Protocol::kRedis",
    "mssql": "Protocol::kMssql",
    "oracle": "Protocol::kOracle",
}
TYPES = {
    "string": "FieldValueType::kString",
    "integer": "FieldValueType::kInteger",
    "enum": "FieldValueType::kEnum",
    "boolean": "FieldValueType::kBoolean",
}
SCOPES = {
    "session": "FieldScope::kSession",
    "statement": "FieldScope::kStatement",
    "result": "FieldScope::kResult",
}
WITNESSES = {
    "wire_field": "WitnessType::kWireField",
    "derived_protocol_state": "WitnessType::kDerivedProtocolState",
    "count_only": "WitnessType::kCountOnly",
    "hash_only": "WitnessType::kHashOnly",
    "none": "WitnessType::kNone",
}
PATTERNS = {
    "^[0-9a-f]{64}$": "FieldPattern::kSha256Hex",
    "^raw-sql-ref:v1:sha256:[0-9a-f]{64}$": "FieldPattern::kRawSqlRef",
    "^[0-9A-Z]{5}$": "FieldPattern::kSqlstate",
    "^[A-Z][A-Z0-9_.-]*$": "FieldPattern::kIdentifier",
    "^(?:\\*\\*\\*|\\[redacted\\]|[A-Za-z][A-Za-z_.:/@-]{0,7}(?:\\*{3,}|\\u2026{1,3}))$": (
        "FieldPattern::kRedisRedactedKey"
    ),
    "^(?:ERR|ERR invalid password|WRONGPASS|NOAUTH|NOPERM|EXECABORT|BUSY|BUSYKEY|BUSYGROUP|LOADING|MISCONF|MASTERDOWN|READONLY|NOQUOTA|CROSSSLOT|TRYAGAIN|MOVED|ASK|CLUSTERDOWN|NOSCRIPT|NOTBUSY|UNKILLABLE|WRONGTYPE|OOM|NOGROUP|NOHELLO|NOPROTO)$": (
        "FieldPattern::kRedisErrorCode"
    ),
    "^0x[0-9a-f]{1,16}$": "FieldPattern::kHexCode",
    "^ORA-[0-9]{5}$": "FieldPattern::kOraCode",
}

STATES = ("present", "not_observed", "absent", "not_applicable")
REASONS = (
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


def cpp_string(value: str) -> str:
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        raise ValueError(f"non-ASCII catalog token cannot be emitted: {value!r}")
    return json.dumps(value, ensure_ascii=True)


def reason_mask(values: list[str]) -> int:
    mask = 0
    for value in values:
        mask |= 1 << REASONS.index(value)
    return mask


def state_mask(states: list[str]) -> int:
    mask = 0
    for state in states:
        mask |= 1 << STATES.index(state)
    return mask


def uint64_literal(value: int) -> str:
    return f"{value}ULL"


def load_source() -> tuple[bytes, dict[str, Any]]:
    raw = SOURCE.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if actual != EFFECTIVE_SHA256:
        raise ValueError(
            f"effective catalog SHA-256 drift: expected {EFFECTIVE_SHA256}, got {actual}"
        )
    return raw, json.loads(raw)


def generate() -> str:
    _, data = load_source()
    fields = data["fields"]
    if len(fields) != 130:
        raise ValueError(f"expected 130 fields, got {len(fields)}")

    preserved = {
        name
        for names in data["pre_encryption_preserved_fields"].values()
        for name in names
    }

    enum_values: list[str] = []
    predicate_values: list[str] = []
    rows: list[str] = []

    for field in fields:
        name = field["canonical_name"]
        protocol_name = field.get("protocol", name.split(".", 1)[0])
        protocol = PROTOCOLS[protocol_name]
        field_type = TYPES[field["type"]["kind"]]
        scope = SCOPES[field["scope"]]
        witness = WITNESSES[field["witness_type"]]
        must = "true" if field["severity"] == "must" else "false"

        enums = field["type"]["enum"] or []
        enum_offset = len(enum_values)
        enum_values.extend(enums)

        predicate = field["applicability_predicate"]
        op = predicate["op"]
        if op == "always":
            predicate_op = "PredicateOp::kAlways"
            predicate_field = ""
            values: list[str] = []
        elif op == "eq":
            predicate_op = "PredicateOp::kEq"
            predicate_field = predicate["field"]
            values = [predicate["value"]]
        elif op == "in":
            predicate_op = "PredicateOp::kIn"
            predicate_field = predicate["field"]
            values = list(predicate["values"])
        else:
            raise ValueError(f"unsupported predicate op {op!r}")
        predicate_offset = len(predicate_values)
        predicate_values.extend(values)

        type_data = field["type"]
        if type_data["pattern"] is None:
            pattern = "FieldPattern::kNone"
        else:
            pattern = PATTERNS[type_data["pattern"]]

        range_data = type_data["range"]
        has_min = range_data is not None and range_data.get("minimum") is not None
        has_max = range_data is not None and range_data.get("maximum") is not None
        minimum = range_data["minimum"] if has_min else 0
        maximum = range_data["maximum"] if has_max else 0
        min_chars = type_data["min_chars"]
        max_chars = type_data["max_chars"]
        min_chars_value = 0xFFFFFFFF if min_chars is None else min_chars
        max_chars_value = 0xFFFFFFFF if max_chars is None else max_chars

        reasons = field["allowed_reason_codes_per_state"]
        reason_masks = [reason_mask(reasons.get(state, [])) for state in STATES]

        rows.append(
            "    {" + ", ".join(
                [
                    cpp_string(name),
                    protocol,
                    field_type,
                    scope,
                    must,
                    f"std::uint8_t{{0x{state_mask(field['allowed_states']):02x}}}",
                    "{" + ", ".join(
                        f"std::uint16_t{{0x{mask:04x}}}" for mask in reason_masks
                    ) + "}",
                    witness,
                    field["normalization_version"] is not None and "true" or "false",
                    cpp_string(field["normalization_version"] or ""),
                    "true" if has_min else "false",
                    uint64_literal(minimum),
                    "true" if has_max else "false",
                    uint64_literal(maximum),
                    f"std::uint32_t{{{min_chars_value}U}}",
                    f"std::uint32_t{{{max_chars_value}U}}",
                    pattern,
                    predicate_op,
                    cpp_string(predicate_field),
                    f"std::uint16_t{{{predicate_offset}}}",
                    f"std::uint16_t{{{len(values)}}}",
                    f"std::uint16_t{{{enum_offset}}}",
                    f"std::uint16_t{{{len(enums)}}}",
                    "true" if name in preserved else "false",
                ]
            ) + "},"
        )

    lines = [
        "// Generated by tools/generate_field_catalog.py. Do not edit by hand.",
        f"// Source SHA-256: {EFFECTIVE_SHA256}",
        "",
        "inline constexpr std::array<std::string_view, "
        f"{len(enum_values)}> kCatalogEnumValues{{{{",
    ]
    lines.extend(f"    {cpp_string(value)}," for value in enum_values)
    lines.extend(
        [
            "}};",
            "",
            f"inline constexpr std::array<std::string_view, {len(predicate_values)}> "
            "kCatalogPredicateValues{{",
        ]
    )
    lines.extend(f"    {cpp_string(value)}," for value in predicate_values)
    lines.extend(
        [
            "}};",
            "",
            "inline constexpr std::array<CatalogField, "
            f"{len(rows)}> kCatalogFields{{{{",
            *rows,
            "}};",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the checked-in output instead of rewriting it",
    )
    args = parser.parse_args()
    rendered = generate()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8")
        if current != rendered:
            raise SystemExit(f"{OUTPUT} is out of date; rerun {Path(__file__).name}")
        return 0
    OUTPUT.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
