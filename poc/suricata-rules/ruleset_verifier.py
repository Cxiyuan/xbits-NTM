#!/usr/bin/env python3
"""Verifier for a built xbits Suricata ruleset snapshot."""

from __future__ import annotations

import csv
import os
import re
import tempfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from ruleset_builder import (
    CLASSIFICATION_CONFIG_PATH,
    EXCLUDED_LEDGER_FIELDS,
    INCLUDED_LEDGER_FIELDS,
    LEDGER_EXCLUDED_PATH,
    LEDGER_RULES_PATH,
    LEDGER_SCHEMA,
    LEDGER_SUMMARY_PATH,
    MANIFEST_PATH,
    MANIFEST_SCHEMA,
    METADATA_BASELINE_PATH,
    METADATA_MAPPING_PATH,
    METADATA_POLICY_PATH,
    RULES_BY_EVENT_TYPE_DIR,
    SHA256SUMS_PATH,
    XBITS_RULES_PATH,
    build_ruleset,
    render_rule_file,
)
from ruleset_common import (
    BSD_LICENSE_LABEL,
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    FROZEN_EXCLUSIONS,
    HEX64_RE,
    RulesetError,
    evaluate_exclusions,
    exclusion_match_evidence,
    load_baseline,
    load_json_object,
    parse_classification_config,
    parse_rule_line,
    require,
    require_int,
    require_list,
    require_object,
    require_str,
    sha256_bytes,
    sha256_file,
    validate_event_type_mapping,
    validate_license_block,
    validate_policy,
)


SHA256SUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
INT_RE = re.compile(r"^[0-9]+$")


def _safe_relpath(value: Any, label: str) -> str:
    path_text = require_str(value, label)
    require("\\" not in path_text and "\x00" not in path_text, f"{label} contains an unsafe character")
    pure = PurePosixPath(path_text)
    require(not pure.is_absolute(), f"{label} must be relative")
    require(
        bool(pure.parts) and all(part not in ("", ".", "..") for part in pure.parts),
        f"{label} contains an unsafe path segment",
    )
    normalized = "/".join(pure.parts)
    require(normalized == path_text, f"{label} is not normalized: {path_text!r}")
    return normalized


def _read_reference_bytes(path: Path, label: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise RulesetError(f"cannot read {label} {path}: {exc}") from exc


def _collect_files(root: Path) -> dict[str, Path]:
    if root.is_symlink() or not root.is_dir():
        raise RulesetError(f"package root must be a real directory: {root}")
    files: dict[str, Path] = {}
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        directory_path = Path(directory)
        for dirname in list(dirnames):
            candidate = directory_path / dirname
            if candidate.is_symlink():
                raise RulesetError(f"package contains a symlink directory: {candidate}")
        for filename in filenames:
            candidate = directory_path / filename
            if candidate.is_symlink() or not candidate.is_file():
                raise RulesetError(f"package contains a non-regular file: {candidate}")
            relative = candidate.relative_to(root).as_posix()
            if relative.endswith(".pyc") or "__pycache__" in PurePosixPath(relative).parts:
                raise RulesetError(f"package must not contain Python bytecode: {relative}")
            files[relative] = candidate
    return dict(sorted(files.items()))


def _parse_sha256sums(path: Path, files: dict[str, Path]) -> dict[str, str]:
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesetError(f"SHA256SUMS is not valid UTF-8: {exc}") from exc
    require(text.endswith("\n"), "SHA256SUMS must end with a newline")
    digests: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), 1):
        match = SHA256SUM_LINE_RE.fullmatch(line)
        if match is None:
            raise RulesetError(f"SHA256SUMS:{line_number}: malformed checksum line")
        digest, raw_path = match.groups()
        relative = _safe_relpath(raw_path, f"SHA256SUMS:{line_number} path")
        require(relative != SHA256SUMS_PATH, "SHA256SUMS must not list itself")
        require(relative not in digests, f"SHA256SUMS contains duplicate path: {relative}")
        require(relative in files, f"SHA256SUMS references a missing file: {relative}")
        actual = sha256_file(files[relative])
        require(
            actual == digest,
            f"SHA256SUMS digest mismatch for {relative}: expected {digest}, got {actual}",
        )
        digests[relative] = digest
    expected_paths = set(files) - {SHA256SUMS_PATH}
    require(
        set(digests) == expected_paths,
        "SHA256SUMS must cover every package file except itself",
    )
    return digests


def _verify_metadata_digest(data: bytes, metadata: dict[str, Any], label: str) -> None:
    require(
        len(data) == metadata["bytes"],
        f"{label} size mismatch: expected {metadata['bytes']}, got {len(data)}",
    )
    actual = sha256_bytes(data)
    require(
        actual == metadata["sha256"],
        f"{label} sha256 mismatch: expected {metadata['sha256']}, got {actual}",
    )


def _parse_csv_int(raw: Any, label: str, *, allow_zero: bool = False) -> int:
    require(isinstance(raw, str) and INT_RE.fullmatch(raw) is not None, f"{label} must be a decimal integer")
    value = int(raw)
    require(str(value) == raw, f"{label} must not contain leading zeroes")
    if not allow_zero:
        require(value > 0, f"{label} must be positive")
    return value


def _parse_csv_bool(raw: Any, label: str) -> bool:
    require(raw in ("true", "false"), f"{label} must be 'true' or 'false'")
    return raw == "true"


def _read_csv_rows(
    path: Path, expected_fields: tuple[str, ...], label: str
) -> list[dict[str, str]]:
    try:
        handle = path.open("r", encoding="utf-8", newline="")
    except OSError as exc:
        raise RulesetError(f"cannot read {label}: {exc}") from exc
    with handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != expected_fields:
            raise RulesetError(
                f"{label} columns drifted: expected {list(expected_fields)}, got {reader.fieldnames}"
            )
        rows: list[dict[str, str]] = []
        for line_number, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise RulesetError(f"{label}:{line_number}: row has a different column count")
            rows.append({key: str(value) for key, value in row.items()})
    return rows


def _validate_manifest(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    files: dict[str, Path],
    sums_digests: dict[str, str],
) -> None:
    expected_keys = {
        "schema",
        "ruleset_version",
        "ruleset_sha256",
        "ruleset_sha256_basis",
        "ruleset_file",
        "rule_count",
        "event_type_count",
        "source",
        "policy",
        "license",
        "files",
    }
    require(set(manifest) == expected_keys, "manifest key set drifted")
    require(manifest.get("schema") == MANIFEST_SCHEMA, "manifest schema drifted")
    require(manifest.get("ruleset_version") == baseline["ruleset_version"], "manifest ruleset_version drifted")
    require(
        manifest.get("ruleset_sha256_basis") == "sha256 of xbits.rules raw bytes",
        "manifest ruleset_sha256_basis drifted",
    )
    require(manifest.get("ruleset_file") == XBITS_RULES_PATH, "manifest ruleset_file drifted")
    require(manifest.get("rule_count") == baseline["expected"]["included_rules"], "manifest rule_count drifted")
    require(manifest.get("event_type_count") == baseline["expected"]["event_types"], "manifest event_type_count drifted")
    require(manifest.get("source") == baseline["source"], "manifest source metadata drifted")
    require(manifest.get("policy") == baseline["policy"], "manifest policy metadata drifted")
    require(manifest.get("license") == baseline["license"], "manifest license metadata drifted")

    actual_xbits_sha = sha256_file(files[XBITS_RULES_PATH])
    require(
        manifest.get("ruleset_sha256") == actual_xbits_sha,
        f"manifest ruleset_sha256 mismatch: expected {manifest.get('ruleset_sha256')}, got {actual_xbits_sha}",
    )

    entries = require_list(manifest.get("files"), "manifest.files")
    manifest_paths: list[str] = []
    for index, raw_entry in enumerate(entries):
        entry = require_object(raw_entry, f"manifest.files[{index}]")
        require(
            set(entry) == {"path", "size", "sha256"},
            f"manifest.files[{index}] key set drifted",
        )
        relative = _safe_relpath(entry.get("path"), f"manifest.files[{index}].path")
        require(relative not in (MANIFEST_PATH, SHA256SUMS_PATH), "manifest must not list itself or SHA256SUMS")
        require(relative not in manifest_paths, f"manifest contains duplicate path: {relative}")
        require(relative in files, f"manifest lists a missing file: {relative}")
        size = require_int(entry.get("size"), f"manifest.files[{index}].size")
        require(size >= 0, f"manifest.files[{index}].size must be non-negative")
        require(files[relative].stat().st_size == size, f"manifest size mismatch for {relative}")
        digest = require_str(entry.get("sha256"), f"manifest.files[{index}].sha256")
        require(HEX64_RE.fullmatch(digest) is not None, f"manifest digest for {relative} is invalid")
        require(sha256_file(files[relative]) == digest, f"manifest digest mismatch for {relative}")
        manifest_paths.append(relative)
    require(manifest_paths == sorted(manifest_paths), "manifest.files must be sorted by path")
    expected_manifest_paths = set(files) - {MANIFEST_PATH, SHA256SUMS_PATH}
    require(
        set(manifest_paths) == expected_manifest_paths,
        "manifest.files must cover every content file exactly once",
    )
    xbits_entries = [entry for entry in entries if entry["path"] == XBITS_RULES_PATH]
    require(len(xbits_entries) == 1, "manifest must list xbits.rules once")
    require(
        xbits_entries[0]["sha256"] == actual_xbits_sha,
        "manifest xbits.rules digest differs from ruleset_sha256",
    )
    require(
        sums_digests.get(MANIFEST_PATH) == sha256_file(files[MANIFEST_PATH]),
        "SHA256SUMS manifest digest mismatch",
    )


def _parse_xbits_rules(path: Path, mapping: dict[str, str], baseline: dict[str, Any]) -> list[Any]:
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesetError(f"xbits.rules is not valid UTF-8: {exc}") from exc
    rules: list[Any] = []
    previous_sid: int | None = None
    min_sid = baseline["license"]["min_sid"]
    max_sid = baseline["license"]["max_sid"]
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        rule = parse_rule_line(raw_line, XBITS_RULES_PATH, line_number)
        if rule is None:
            continue
        if previous_sid is not None and rule.sid <= previous_sid:
            raise RulesetError(
                f"xbits.rules:{line_number}: SIDs must be strictly ascending and unique"
            )
        previous_sid = rule.sid
        require(
            min_sid <= rule.sid <= max_sid,
            f"xbits.rules:{line_number}: SID {rule.sid} is outside the BSD range",
        )
        require(
            rule.classtype in mapping,
            f"xbits.rules:{line_number}: unknown/unmapped classtype {rule.classtype!r}",
        )
        require(
            not rule.message.startswith("ET INFO") and not rule.message.startswith("ET HUNTING"),
            f"xbits.rules:{line_number}: excluded ET INFO/ET HUNTING message leaked into threat pool",
        )
        rules.append(rule)
    expected_count = baseline["expected"]["included_rules"]
    require(
        len(rules) == expected_count,
        f"xbits.rules active rule count mismatch: expected {expected_count}, got {len(rules)}",
    )
    return rules


def _validate_included_ledger(
    rows: list[dict[str, str]],
    xbits_rules: list[Any],
    mapping: dict[str, str],
) -> Counter[str]:
    require(len(rows) == len(xbits_rules), "rules.csv row count differs from xbits.rules")
    by_source: Counter[str] = Counter()
    seen_sids: set[int] = set()
    for index, (row, rule) in enumerate(zip(rows, xbits_rules), 2):
        label = f"rules.csv:{index}"
        sid = _parse_csv_int(row["sid"], f"{label}.sid")
        rev = _parse_csv_int(row["rev"], f"{label}.rev", allow_zero=True)
        gid = _parse_csv_int(row["gid"], f"{label}.gid")
        source_line = _parse_csv_int(row["source_line"], f"{label}.source_line")
        has_noalert = _parse_csv_bool(row["has_noalert"], f"{label}.has_noalert")
        emits_alert = _parse_csv_bool(row["emits_alert"], f"{label}.emits_alert")
        source_file = row["source_file"]
        require(
            source_file.endswith(".rules")
            and "/" not in source_file
            and "\\" not in source_file
            and source_file not in (".", ".."),
            f"{label}.source_file is unsafe: {source_file!r}",
        )
        require(sid not in seen_sids, f"{label}: duplicate SID {sid}")
        seen_sids.add(sid)
        require(sid == rule.sid, f"{label}: SID differs from xbits.rules row {index}")
        require(rev == rule.rev, f"{label}: rev differs from xbits.rules")
        require(gid == rule.gid, f"{label}: gid differs from xbits.rules")
        require(row["action"] == rule.action, f"{label}: action differs from xbits.rules")
        require(row["classtype"] == rule.classtype, f"{label}: classtype differs from xbits.rules")
        require(
            row["classtype"] in mapping and row["event_type_zh"] == mapping[row["classtype"]],
            f"{label}: event_type_zh does not match mapping",
        )
        require(row["msg"] == rule.message, f"{label}: msg differs from xbits.rules")
        require(has_noalert == rule.has_noalert, f"{label}: has_noalert differs from xbits.rules")
        require(emits_alert == rule.emits_alert, f"{label}: emits_alert differs from xbits.rules")
        require(emits_alert == (rule.action == "alert" and not has_noalert), f"{label}: emits_alert inconsistent")
        require(row["license"] == BSD_LICENSE_LABEL, f"{label}: license must be {BSD_LICENSE_LABEL}")
        require(
            HEX64_RE.fullmatch(row["rule_sha256"]) is not None
            and row["rule_sha256"] == rule.rule_sha256,
            f"{label}: rule_sha256 differs from xbits.rules",
        )
        require(
            evaluate_exclusions(source_file, row["msg"]) == [],
            f"{label}: excluded rule leaked into included ledger",
        )
        by_source[source_file] += 1
    return by_source


def _validate_excluded_ledger(
    rows: list[dict[str, str]],
    xbits_rules: list[Any],
    baseline: dict[str, Any],
) -> tuple[Counter[str], dict[str, Counter[str]], Counter[str], int]:
    expected_excluded = baseline["expected"]["excluded_rules"]
    require(
        len(rows) == expected_excluded,
        f"excluded.csv row count mismatch: expected {expected_excluded}, got {len(rows)}",
    )
    included_sids = {rule.sid for rule in xbits_rules}
    seen_excluded: set[int] = set()
    category_counts: Counter[str] = Counter()
    evidence_counts: dict[str, Counter[str]] = {
        category: Counter() for category in FROZEN_EXCLUSIONS
    }
    by_source: Counter[str] = Counter()
    overlap_rules = 0
    for index, row in enumerate(rows, 2):
        label = f"excluded.csv:{index}"
        sid = _parse_csv_int(row["sid"], f"{label}.sid")
        rev = _parse_csv_int(row["rev"], f"{label}.rev", allow_zero=True)
        gid = _parse_csv_int(row["gid"], f"{label}.gid")
        _parse_csv_int(row["source_line"], f"{label}.source_line")
        has_noalert = _parse_csv_bool(row["has_noalert"], f"{label}.has_noalert")
        emits_alert = _parse_csv_bool(row["emits_alert"], f"{label}.emits_alert")
        require(sid not in included_sids, f"{label}: SID {sid} is both included and excluded")
        require(sid not in seen_excluded, f"{label}: duplicate excluded SID {sid}")
        seen_excluded.add(sid)
        require(rev >= 0 and gid > 0, f"{label}: invalid rev/gid")
        require(row["action"] in {"alert", "drop", "pass", "reject"}, f"{label}: invalid action")
        require(emits_alert == (row["action"] == "alert" and not has_noalert), f"{label}: emits_alert inconsistent")
        source_file = row["source_file"]
        require(
            source_file.endswith(".rules")
            and "/" not in source_file
            and "\\" not in source_file
            and source_file not in (".", ".."),
            f"{label}.source_file is unsafe: {source_file!r}",
        )
        require(row["license"] == BSD_LICENSE_LABEL, f"{label}: license must be {BSD_LICENSE_LABEL}")
        require(HEX64_RE.fullmatch(row["rule_sha256"]) is not None, f"{label}: invalid rule_sha256")
        expected_reasons = evaluate_exclusions(source_file, row["msg"])
        actual_reasons = row["exclusion_reasons"].split("|") if row["exclusion_reasons"] else []
        require(actual_reasons == expected_reasons and bool(actual_reasons), f"{label}: exclusion reasons do not match policy")
        if len(actual_reasons) > 1:
            overlap_rules += 1
        for category in actual_reasons:
            category_counts[category] += 1
            evidence = exclusion_match_evidence(source_file, row["msg"], category)
            if evidence is not None:
                evidence_counts[category][evidence] += 1
        by_source[source_file] += 1

    require(
        len(seen_excluded) + len(included_sids) == baseline["expected"]["active_rules"],
        "included and excluded SID counts do not conserve active_rules",
    )
    for category in FROZEN_EXCLUSIONS:
        require(
            category_counts[category] == baseline["expected"]["exclusion_counts"][category],
            f"excluded category count mismatch for {category!r}",
        )
    return category_counts, evidence_counts, by_source, overlap_rules


def _ratio(numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "decimal_12": f"{numerator / denominator:.12f}",
    }


def _validate_summary(
    summary: dict[str, Any],
    baseline: dict[str, Any],
    mapping: dict[str, str],
    classification: dict[str, dict[str, Any]],
    xbits_rules: list[Any],
    excluded_rows: list[dict[str, str]],
    category_counts: Counter[str],
    evidence_counts: dict[str, Counter[str]],
    excluded_by_source: Counter[str],
    included_by_source: Counter[str],
    overlap_rules: int,
    actual_xbits_sha256: str,
) -> None:
    expected_keys = {
        "schema",
        "ruleset_version",
        "ruleset_sha256",
        "ruleset_sha256_basis",
        "ruleset_file",
        "rule_count",
        "event_type_count",
        "source",
        "policy",
        "counts",
        "exclusions",
        "license",
        "by_event_type",
        "by_source_file",
        "five_percent_cap",
    }
    require(set(summary) == expected_keys, "ledger summary key set drifted")
    require(summary.get("schema") == LEDGER_SCHEMA, "ledger summary schema drifted")
    require(summary.get("ruleset_version") == baseline["ruleset_version"], "ledger ruleset_version drifted")
    require(summary.get("ruleset_file") == XBITS_RULES_PATH, "ledger ruleset_file drifted")
    require(
        summary.get("ruleset_sha256_basis") == "sha256 of xbits.rules raw bytes",
        "ledger ruleset_sha256_basis drifted",
    )
    require(
        summary.get("ruleset_sha256") == actual_xbits_sha256,
        "ledger ruleset_sha256 does not match xbits.rules raw bytes",
    )

    require(summary.get("rule_count") == len(xbits_rules), "ledger rule_count mismatch")
    require(summary.get("event_type_count") == len(mapping), "ledger event_type_count mismatch")
    require(summary.get("source") == baseline["source"], "ledger source metadata drifted")
    expected_policy = {
        **dict(baseline["policy"]),
        "required_exclusions": list(FROZEN_EXCLUSIONS),
    }
    require(summary.get("policy") == expected_policy, "ledger policy metadata drifted")

    counts = require_object(summary.get("counts"), "ledger.counts")
    expected_action_counts = dict(sorted(Counter(rule.action for rule in xbits_rules).items()))
    expected_count_keys = {
        "source_rule_files",
        "active_rules",
        "unique_sids",
        "excluded_rules",
        "included_rules",
        "commented_action_rule_lines",
        "included_actions",
        "included_with_noalert",
        "included_emits_alert",
    }
    require(set(counts) == expected_count_keys, "ledger counts key set drifted")
    require(
        counts["source_rule_files"] == baseline["expected"]["rule_files"],
        "ledger source_rule_files mismatch",
    )
    require(
        counts["active_rules"] == baseline["expected"]["active_rules"],
        "ledger active_rules mismatch",
    )
    require(
        counts["unique_sids"] == baseline["expected"]["unique_sids"],
        "ledger unique_sids mismatch",
    )
    require(
        counts["excluded_rules"] == baseline["expected"]["excluded_rules"],
        "ledger excluded_rules mismatch",
    )
    require(
        counts["included_rules"] == baseline["expected"]["included_rules"],
        "ledger included_rules mismatch",
    )
    commented_action_rule_lines = counts["commented_action_rule_lines"]
    require(
        isinstance(commented_action_rule_lines, int)
        and not isinstance(commented_action_rule_lines, bool)
        and commented_action_rule_lines >= 0,
        "ledger commented_action_rule_lines must be a non-negative integer",
    )
    require(counts["included_actions"] == expected_action_counts, "ledger included_actions mismatch")
    require(
        counts["included_with_noalert"] == sum(1 for rule in xbits_rules if rule.has_noalert),
        "ledger included_with_noalert mismatch",
    )
    require(
        counts["included_emits_alert"] == sum(1 for rule in xbits_rules if rule.emits_alert),
        "ledger included_emits_alert mismatch",
    )

    exclusions = require_object(summary.get("exclusions"), "ledger.exclusions")
    expected_exclusions = {
        "required_exclusions": list(FROZEN_EXCLUSIONS),
        "total_excluded": len(excluded_rows),
        "category_counts": {cat: category_counts[cat] for cat in FROZEN_EXCLUSIONS},
        "category_match_evidence": {
            cat: dict(sorted(evidence_counts[cat].items())) for cat in FROZEN_EXCLUSIONS
        },
        "overlap_rules": overlap_rules,
        "composition": "any-match union; category counts are per-category memberships",
        "by_source_file": dict(sorted(excluded_by_source.items())),
    }
    require(exclusions == expected_exclusions, "ledger exclusions do not match computed values")

    expected_license = {
        **dict(baseline["license"]),
        "all_active_rules_in_bsd_range": True,
    }
    require(summary.get("license") == expected_license, "ledger license metadata drifted")

    groups: dict[str, list[Any]] = {ct: [] for ct in mapping}
    for rule in xbits_rules:
        groups[rule.classtype].append(rule)
    expected_by_event_type: list[dict[str, Any]] = []
    for classtype in sorted(mapping):
        name_zh = mapping[classtype]
        meta = classification[classtype]
        expected_by_event_type.append(
            {
                "classtype": classtype,
                "event_type_zh": name_zh,
                "priority": meta["priority"],
                "description_en": meta["description_en"],
                "rule_count": len(groups[classtype]),
                "directory": f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}",
                "file": f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}/{classtype}.rules",
            }
        )
    require(summary.get("by_event_type") == expected_by_event_type, "ledger by_event_type drifted")
    require(
        summary.get("by_source_file") == dict(sorted(included_by_source.items())),
        "ledger by_source_file drifted",
    )

    cap = baseline["expected"]["five_percent_cap"]
    expected_cap = {
        "denominator_fixed": cap["denominator_fixed"],
        "absolute_cap": cap["absolute_cap"],
        "separate_denominator": cap["separate_denominator"],
        "cap_ratio_of_threat_pool": _ratio(cap["absolute_cap"], cap["separate_denominator"]),
        "threat_pool_ratio_of_original": _ratio(len(xbits_rules), cap["denominator_fixed"]),
    }
    require(summary.get("five_percent_cap") == expected_cap, "ledger five_percent_cap drifted")


def _validate_event_type_files(
    package_dir: Path,
    files: dict[str, Path],
    mapping: dict[str, str],
    xbits_rules: list[Any],
    bsd_license: bytes,
    baseline: dict[str, Any],
) -> None:
    root = package_dir / RULES_BY_EVENT_TYPE_DIR
    require(root.is_dir() and not root.is_symlink(), "rules-by-event-type directory is missing")
    direct_entries = sorted(root.iterdir(), key=lambda item: item.name)
    require(
        all(entry.is_dir() and not entry.is_symlink() for entry in direct_entries),
        "rules-by-event-type must contain only real Chinese event type directories",
    )
    require(
        {entry.name for entry in direct_entries} == set(mapping.values()),
        "rules-by-event-type directories do not match the Chinese event type mapping",
    )

    by_type: dict[str, list[Any]] = {ct: [] for ct in mapping}
    for rule in xbits_rules:
        by_type[rule.classtype].append(rule)

    inverse = {name_zh: classtype for classtype, name_zh in mapping.items()}
    for directory in direct_entries:
        classtype = inverse[directory.name]
        entries = list(directory.iterdir())
        expected_filename = f"{classtype}.rules"
        require(
            len(entries) == 1
            and entries[0].name == expected_filename
            and entries[0].is_file()
            and not entries[0].is_symlink(),
            f"event type directory {directory.name!r} must contain only {expected_filename}",
        )
        relative = f"{RULES_BY_EVENT_TYPE_DIR}/{directory.name}/{expected_filename}"
        require(relative in files, f"server mapping path is missing from package files: {relative}")
        data = files[relative].read_bytes()
        expected = by_type[classtype]
        expected_bytes = render_rule_file(
            [
                "# xbits Suricata ruleset event type",
                f"# ruleset_version: {baseline['ruleset_version']}",
                f"# event_type_zh: {directory.name}",
                f"# classtype: {classtype}",
                f"# rule_count: {len(expected)}",
            ],
            bsd_license,
            expected,
        )
        require(
            data == expected_bytes,
            f"{relative} bytes do not match the deterministic {classtype} event type file",
        )


def verify_ruleset(
    package_dir: Path,
    *,
    reference_baseline_path: Path = DEFAULT_BASELINE_PATH,
    reference_policy_path: Path = DEFAULT_POLICY_PATH,
    reference_mapping_path: Path = DEFAULT_MAPPING_PATH,
    source_tarball_path: Path | None = None,
) -> dict[str, Any]:
    package_dir = Path(package_dir)
    files = _collect_files(package_dir)
    required_paths = {
        MANIFEST_PATH,
        SHA256SUMS_PATH,
        XBITS_RULES_PATH,
        METADATA_BASELINE_PATH,
        METADATA_POLICY_PATH,
        METADATA_MAPPING_PATH,
        CLASSIFICATION_CONFIG_PATH,
        "license/LICENSE",
        "license/BSD-License.txt",
        LEDGER_RULES_PATH,
        LEDGER_EXCLUDED_PATH,
        LEDGER_SUMMARY_PATH,
    }
    missing = sorted(required_paths - set(files))
    if missing:
        raise RulesetError("package is missing required files: " + ", ".join(missing))

    reference_baseline_bytes = _read_reference_bytes(Path(reference_baseline_path), "reference baseline")
    reference_baseline = load_baseline(Path(reference_baseline_path))
    reference_policy_bytes = _read_reference_bytes(Path(reference_policy_path), "reference policy")
    reference_policy = load_json_object(Path(reference_policy_path), "reference exclusion policy")
    validate_policy(reference_policy_bytes, reference_policy, reference_baseline)
    reference_mapping_bytes = _read_reference_bytes(Path(reference_mapping_path), "reference mapping")
    reference_mapping_doc = load_json_object(Path(reference_mapping_path), "reference event type mapping")
    mapping = validate_event_type_mapping(reference_mapping_doc, reference_baseline)

    expected_paths = set(required_paths)
    expected_paths.update(
        f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}/{classtype}.rules"
        for classtype, name_zh in mapping.items()
    )
    unexpected_paths = sorted(set(files) - expected_paths)
    require(
        not unexpected_paths,
        "package contains unexpected files: " + ", ".join(unexpected_paths),
    )

    packaged_baseline_bytes = files[METADATA_BASELINE_PATH].read_bytes()
    require(
        packaged_baseline_bytes == reference_baseline_bytes,
        "packaged source-baseline.json differs from the trusted reference baseline",
    )
    packaged_baseline = load_baseline(files[METADATA_BASELINE_PATH])
    require(
        packaged_baseline == reference_baseline,
        "packaged source-baseline.json differs from the trusted reference baseline",
    )
    packaged_policy_bytes = files[METADATA_POLICY_PATH].read_bytes()
    require(
        packaged_policy_bytes == reference_policy_bytes,
        "packaged exclusion policy differs from the trusted reference policy",
    )
    packaged_mapping_bytes = files[METADATA_MAPPING_PATH].read_bytes()
    require(
        packaged_mapping_bytes == reference_mapping_bytes,
        "packaged event type mapping differs from the trusted reference mapping",
    )
    packaged_mapping_doc = load_json_object(files[METADATA_MAPPING_PATH], "packaged event type mapping")
    require(
        packaged_mapping_doc == reference_mapping_doc,
        "packaged event type mapping differs from the trusted reference mapping",
    )

    classification_bytes = files[CLASSIFICATION_CONFIG_PATH].read_bytes()
    _verify_metadata_digest(
        classification_bytes,
        reference_baseline["classification_config"],
        CLASSIFICATION_CONFIG_PATH,
    )
    classification = parse_classification_config(classification_bytes)

    bsd_license: bytes | None = None
    for license_entry in reference_baseline["license"]["files"]:
        output_path = license_entry["output_path"]
        require(output_path in files, f"missing license file: {output_path}")
        license_bytes = files[output_path].read_bytes()
        _verify_metadata_digest(license_bytes, license_entry, output_path)
        if output_path == "license/BSD-License.txt":
            bsd_license = license_bytes
    require(bsd_license is not None, "BSD-License.txt was not verified")
    validate_license_block(bsd_license)

    sums_digests = _parse_sha256sums(files[SHA256SUMS_PATH], files)
    manifest = load_json_object(files[MANIFEST_PATH], "ruleset manifest")
    _validate_manifest(manifest, reference_baseline, files, sums_digests)

    xbits_path = files[XBITS_RULES_PATH]
    xbits_rules = _parse_xbits_rules(xbits_path, mapping, reference_baseline)
    xbits_bytes = xbits_path.read_bytes()
    expected_xbits_bytes = render_rule_file(
        [
            "# xbits Suricata ruleset",
            f"# ruleset_version: {reference_baseline['ruleset_version']}",
            f"# source_tarball_sha256: {reference_baseline['source']['tarball_sha256']}",
            f"# exclusion_policy_sha256: {reference_baseline['policy']['sha256']}",
            f"# rule_count: {len(xbits_rules)}",
        ],
        bsd_license,
        xbits_rules,
    )
    require(
        xbits_bytes == expected_xbits_bytes,
        "xbits.rules bytes do not match the deterministic package header and sorted rule set",
    )

    included_rows = _read_csv_rows(files[LEDGER_RULES_PATH], INCLUDED_LEDGER_FIELDS, LEDGER_RULES_PATH)
    included_by_source = _validate_included_ledger(included_rows, xbits_rules, mapping)
    excluded_rows = _read_csv_rows(files[LEDGER_EXCLUDED_PATH], EXCLUDED_LEDGER_FIELDS, LEDGER_EXCLUDED_PATH)
    category_counts, evidence_counts, excluded_by_source, overlap_rules = _validate_excluded_ledger(
        excluded_rows, xbits_rules, reference_baseline
    )

    summary = load_json_object(files[LEDGER_SUMMARY_PATH], "ruleset ledger summary")
    require(
        summary.get("ruleset_sha256") == manifest["ruleset_sha256"],
        "ledger ruleset_sha256 differs from manifest",
    )
    _validate_summary(
        summary,
        reference_baseline,
        mapping,
        classification,
        xbits_rules,
        excluded_rows,
        category_counts,
        evidence_counts,
        excluded_by_source,
        included_by_source,
        overlap_rules,
        sha256_file(xbits_path),
    )
    _validate_event_type_files(
        package_dir,
        files,
        mapping,
        xbits_rules,
        bsd_license,
        reference_baseline,
    )

    if source_tarball_path is not None:
        with tempfile.TemporaryDirectory(prefix="xbits-ruleset-verify-") as temporary:
            rebuilt_dir = Path(temporary) / "rebuilt"
            build_ruleset(
                Path(source_tarball_path),
                rebuilt_dir,
                baseline_path=Path(reference_baseline_path),
                policy_path=Path(reference_policy_path),
                mapping_path=Path(reference_mapping_path),
            )
            rebuilt_files = _collect_files(rebuilt_dir)
            require(
                set(rebuilt_files) == set(files),
                "package file set differs from deterministic rebuild from source tarball",
            )
            differing: list[str] = []
            for relative in sorted(files):
                original = files[relative]
                rebuilt = rebuilt_files[relative]
                if not (
                    original.stat().st_size == rebuilt.stat().st_size
                    and sha256_file(original) == sha256_file(rebuilt)
                ):
                    differing.append(relative)
            require(
                not differing,
                "rebuilt files differ from package: " + ", ".join(differing),
            )

    return {
        "status": "pass",
        "package_dir": str(package_dir),
        "ruleset_version": reference_baseline["ruleset_version"],
        "ruleset_sha256": manifest["ruleset_sha256"],
        "manifest_sha256": sha256_file(files[MANIFEST_PATH]),
        "sha256sums_sha256": sha256_file(files[SHA256SUMS_PATH]),
        "rule_count": len(xbits_rules),
        "excluded_count": len(excluded_rows),
        "event_type_count": len(mapping),
        "file_count": len(files),
        "total_bytes": sum(path.stat().st_size for path in files.values()),
        "source_rebuild_verified": source_tarball_path is not None,
    }
