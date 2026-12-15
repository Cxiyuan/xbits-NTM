#!/usr/bin/env python3
"""Deterministic builder for the xbits Suricata rule snapshot."""

from __future__ import annotations

import csv
import json
import os
import shutil
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from ruleset_common import (
    BSD_LICENSE_LABEL,
    COMMENTED_ACTION_RE,
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    FROZEN_EXCLUSIONS,
    RulesetError,
    evaluate_exclusions,
    exclusion_match_evidence,
    load_baseline,
    load_json_object,
    parse_classification_config,
    parse_rule_line,
    read_etopen_tarball,
    require,
    sha256_bytes,
    sha256_file,
    validate_event_type_mapping,
    validate_license_block,
    validate_policy,
)


MANIFEST_SCHEMA = "xbits.suricata-ruleset-manifest/v1"
LEDGER_SCHEMA = "xbits.suricata-ruleset-ledger/v1"

XBITS_RULES_PATH = "xbits.rules"
RULES_BY_EVENT_TYPE_DIR = "rules-by-event-type"
CLASSIFICATION_CONFIG_PATH = "config/classification.config"
METADATA_BASELINE_PATH = "metadata/source-baseline.json"
METADATA_POLICY_PATH = "metadata/exclusion-policy-v1.json"
METADATA_MAPPING_PATH = "metadata/event-types.zh.json"
LEDGER_RULES_PATH = "ledger/rules.csv"
LEDGER_EXCLUDED_PATH = "ledger/excluded.csv"
LEDGER_SUMMARY_PATH = "ledger/summary.json"
MANIFEST_PATH = "manifest.json"
SHA256SUMS_PATH = "SHA256SUMS"

INCLUDED_LEDGER_FIELDS = (
    "sid",
    "rev",
    "gid",
    "action",
    "classtype",
    "event_type_zh",
    "source_file",
    "source_line",
    "msg",
    "has_noalert",
    "emits_alert",
    "license",
    "rule_sha256",
)

EXCLUDED_LEDGER_FIELDS = (
    "sid",
    "rev",
    "gid",
    "action",
    "classtype",
    "source_file",
    "source_line",
    "msg",
    "has_noalert",
    "emits_alert",
    "exclusion_reasons",
    "license",
    "rule_sha256",
)


@dataclass(frozen=True)
class BuildResult:
    output_dir: Path
    ruleset_version: str
    ruleset_sha256: str
    manifest_sha256: str
    sha256sums_sha256: str
    rule_count: int
    excluded_count: int
    event_type_count: int
    file_count: int
    total_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "output_dir": str(self.output_dir),
            "ruleset_version": self.ruleset_version,
            "ruleset_sha256": self.ruleset_sha256,
            "manifest_sha256": self.manifest_sha256,
            "sha256sums_sha256": self.sha256sums_sha256,
            "rule_count": self.rule_count,
            "excluded_count": self.excluded_count,
            "event_type_count": self.event_type_count,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
        }


def _json_bytes(document: dict[str, Any]) -> bytes:
    return (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def _ratio(numerator: int, denominator: int) -> dict[str, Any]:
    require(denominator > 0, "ratio denominator must be positive")
    return {
        "numerator": numerator,
        "denominator": denominator,
        "decimal_12": f"{numerator / denominator:.12f}",
    }


def render_rule_file(
    header_lines: list[str],
    bsd_license: bytes,
    rules: Iterable[Any],
) -> bytes:
    header = ("\n".join(header_lines) + "\n\n").encode("utf-8")
    chunks = [header, bsd_license]
    if not bsd_license.endswith(b"\n"):
        chunks.append(b"\n")
    chunks.append(b"\n# --- rules ---\n")
    for rule in rules:
        chunks.append(rule.rule_text.encode("utf-8"))
        chunks.append(b"\n")
    return b"".join(chunks)


def _write_rule_file(
    path: Path,
    header_lines: list[str],
    bsd_license: bytes,
    rules: Iterable[Any],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render_rule_file(header_lines, bsd_license, rules))


def _write_csv(
    path: Path,
    fieldnames: tuple[str, ...],
    rows: Iterable[dict[str, Any]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _included_ledger_row(rule: Any, mapping: dict[str, str]) -> dict[str, Any]:
    return {
        "sid": rule.sid,
        "rev": rule.rev,
        "gid": rule.gid,
        "action": rule.action,
        "classtype": rule.classtype,
        "event_type_zh": mapping[rule.classtype],
        "source_file": rule.source_file,
        "source_line": rule.source_line,
        "msg": rule.message,
        "has_noalert": "true" if rule.has_noalert else "false",
        "emits_alert": "true" if rule.emits_alert else "false",
        "license": BSD_LICENSE_LABEL,
        "rule_sha256": rule.rule_sha256,
    }


def _excluded_ledger_row(rule: Any, reasons: list[str]) -> dict[str, Any]:
    return {
        "sid": rule.sid,
        "rev": rule.rev,
        "gid": rule.gid,
        "action": rule.action,
        "classtype": rule.classtype,
        "source_file": rule.source_file,
        "source_line": rule.source_line,
        "msg": rule.message,
        "has_noalert": "true" if rule.has_noalert else "false",
        "emits_alert": "true" if rule.emits_alert else "false",
        "exclusion_reasons": "|".join(reasons),
        "license": BSD_LICENSE_LABEL,
        "rule_sha256": rule.rule_sha256,
    }


def _validate_and_split_rules(
    source: Any,
    baseline: dict[str, Any],
    mapping: dict[str, str],
    classification: dict[str, dict[str, Any]],
) -> tuple[list[Any], list[tuple[Any, list[str]]], dict[str, Any]]:
    all_rules: list[Any] = []
    commented_action_lines = 0
    for source_file, raw_bytes in sorted(source.rule_files.items()):
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RulesetError(f"{source_file} is not valid UTF-8: {exc}") from exc
        for line_number, raw_line in enumerate(text.splitlines(), 1):
            if COMMENTED_ACTION_RE.match(raw_line.strip()):
                commented_action_lines += 1
            parsed = parse_rule_line(raw_line, source_file, line_number)
            if parsed is not None:
                all_rules.append(parsed)

    expected = baseline["expected"]
    active_count = len(all_rules)
    require(
        active_count == expected["active_rules"],
        f"active rule count mismatch: expected {expected['active_rules']}, got {active_count}",
    )

    seen_sids: dict[int, Any] = {}
    duplicate_sids: list[int] = []
    for rule in all_rules:
        if rule.sid in seen_sids:
            duplicate_sids.append(rule.sid)
        else:
            seen_sids[rule.sid] = rule
    if duplicate_sids:
        duplicate_sids = sorted(set(duplicate_sids))
        raise RulesetError(
            "duplicate SID(s) in source package: "
            + ", ".join(str(sid) for sid in duplicate_sids[:10])
        )
    require(
        len(seen_sids) == expected["unique_sids"],
        f"unique SID count mismatch: expected {expected['unique_sids']}, got {len(seen_sids)}",
    )

    unknown_classtypes = sorted(
        {rule.classtype for rule in all_rules if rule.classtype not in classification}
    )
    if unknown_classtypes:
        raise RulesetError(
            "source rules reference undefined classtype(s): "
            + ", ".join(unknown_classtypes)
        )

    min_sid = baseline["license"]["min_sid"]
    max_sid = baseline["license"]["max_sid"]
    non_bsd = [
        f"{rule.sid} ({rule.source_file}:{rule.source_line})"
        for rule in all_rules
        if not min_sid <= rule.sid <= max_sid
    ]
    if non_bsd:
        raise RulesetError(
            "source contains rule(s) outside the ET Open BSD SID range: "
            + ", ".join(non_bsd[:10])
        )

    included: list[Any] = []
    excluded: list[tuple[Any, list[str]]] = []
    category_counts: Counter[str] = Counter()
    evidence_counts: dict[str, Counter[str]] = {
        category: Counter() for category in FROZEN_EXCLUSIONS
    }
    overlap_rules = 0
    for rule in all_rules:
        reasons = evaluate_exclusions(rule.source_file, rule.message)
        if not reasons:
            included.append(rule)
            continue
        excluded.append((rule, reasons))
        if len(reasons) > 1:
            overlap_rules += 1
        for category in reasons:
            category_counts[category] += 1
            evidence = exclusion_match_evidence(rule.source_file, rule.message, category)
            if evidence is not None:
                evidence_counts[category][evidence] += 1

    require(
        len(included) == expected["included_rules"],
        f"included threat pool count mismatch: expected {expected['included_rules']}, got {len(included)}",
    )
    require(
        len(excluded) == expected["excluded_rules"],
        f"excluded rule count mismatch: expected {expected['excluded_rules']}, got {len(excluded)}",
    )
    for category in FROZEN_EXCLUSIONS:
        expected_count = expected["exclusion_counts"][category]
        actual_count = category_counts[category]
        require(
            actual_count == expected_count,
            f"exclusion count mismatch for {category!r}: expected {expected_count}, got {actual_count}",
        )

    included_types = {rule.classtype for rule in included}
    mapped_types = set(mapping)
    if included_types != mapped_types:
        missing = sorted(included_types - mapped_types)
        unused = sorted(mapped_types - included_types)
        detail: list[str] = []
        if missing:
            detail.append("missing mappings: " + ", ".join(missing))
        if unused:
            detail.append("unused mappings: " + ", ".join(unused))
        raise RulesetError("event type mapping does not match threat pool: " + "; ".join(detail))

    included.sort(key=lambda rule: (rule.sid, rule.source_file, rule.source_line))
    excluded.sort(key=lambda item: (item[0].sid, item[0].source_file, item[0].source_line))
    stats = {
        "all_rules_count": len(all_rules),
        "unique_sids": len(seen_sids),
        "commented_action_lines": commented_action_lines,
        "category_counts": {cat: category_counts[cat] for cat in FROZEN_EXCLUSIONS},
        "evidence_counts": {
            cat: dict(sorted(evidence_counts[cat].items())) for cat in FROZEN_EXCLUSIONS
        },
        "overlap_rules": overlap_rules,
    }
    return included, excluded, stats


def _build_summary(
    baseline: dict[str, Any],
    classification: dict[str, dict[str, Any]],
    mapping: dict[str, str],
    included: list[Any],
    excluded: list[tuple[Any, list[str]]],
    stats: dict[str, Any],
    ruleset_sha256: str,
    source_rule_file_count: int,
) -> dict[str, Any]:
    action_counts = Counter(rule.action for rule in included)
    noalert_count = sum(1 for rule in included if rule.has_noalert)
    emits_alert_count = sum(1 for rule in included if rule.emits_alert)
    included_by_type: dict[str, list[Any]] = {ct: [] for ct in mapping}
    included_by_source: Counter[str] = Counter()
    for rule in included:
        included_by_type[rule.classtype].append(rule)
        included_by_source[rule.source_file] += 1

    by_event_type: list[dict[str, Any]] = []
    for classtype in sorted(mapping):
        name_zh = mapping[classtype]
        meta = classification[classtype]
        by_event_type.append(
            {
                "classtype": classtype,
                "event_type_zh": name_zh,
                "priority": meta["priority"],
                "description_en": meta["description_en"],
                "rule_count": len(included_by_type[classtype]),
                "directory": f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}",
                "file": f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}/{classtype}.rules",
            }
        )

    excluded_by_source = Counter(rule.source_file for rule, _ in excluded)
    cap_expected = baseline["expected"]["five_percent_cap"]
    denominator_fixed = cap_expected["denominator_fixed"]
    absolute_cap = cap_expected["absolute_cap"]
    separate_denominator = cap_expected["separate_denominator"]

    return {
        "schema": LEDGER_SCHEMA,
        "ruleset_version": baseline["ruleset_version"],
        "ruleset_sha256": ruleset_sha256,
        "ruleset_sha256_basis": "sha256 of xbits.rules raw bytes",
        "ruleset_file": XBITS_RULES_PATH,
        "rule_count": len(included),
        "event_type_count": len(mapping),
        "source": dict(baseline["source"]),
        "policy": {
            **dict(baseline["policy"]),
            "required_exclusions": list(FROZEN_EXCLUSIONS),
        },
        "counts": {
            "source_rule_files": source_rule_file_count,
            "active_rules": stats["all_rules_count"],
            "unique_sids": stats["unique_sids"],
            "excluded_rules": len(excluded),
            "included_rules": len(included),
            "commented_action_rule_lines": stats["commented_action_lines"],
            "included_actions": dict(sorted(action_counts.items())),
            "included_with_noalert": noalert_count,
            "included_emits_alert": emits_alert_count,
        },
        "exclusions": {
            "required_exclusions": list(FROZEN_EXCLUSIONS),
            "total_excluded": len(excluded),
            "category_counts": stats["category_counts"],
            "category_match_evidence": stats["evidence_counts"],
            "overlap_rules": stats["overlap_rules"],
            "composition": "any-match union; category counts are per-category memberships",
            "by_source_file": dict(sorted(excluded_by_source.items())),
        },
        "license": {
            **dict(baseline["license"]),
            "all_active_rules_in_bsd_range": True,
        },
        "by_event_type": by_event_type,
        "by_source_file": dict(sorted(included_by_source.items())),
        "five_percent_cap": {
            "denominator_fixed": denominator_fixed,
            "absolute_cap": absolute_cap,
            "separate_denominator": separate_denominator,
            "cap_ratio_of_threat_pool": _ratio(absolute_cap, separate_denominator),
            "threat_pool_ratio_of_original": _ratio(len(included), denominator_fixed),
        },
    }


def build_ruleset(
    tarball_path: Path,
    output_dir: Path,
    *,
    baseline_path: Path = DEFAULT_BASELINE_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    mapping_path: Path = DEFAULT_MAPPING_PATH,
) -> BuildResult:
    tarball_path = Path(tarball_path)
    output_dir = Path(output_dir)
    if output_dir.exists():
        raise RulesetError(f"output directory already exists: {output_dir}")

    baseline_bytes = Path(baseline_path).read_bytes()
    baseline = load_baseline(Path(baseline_path))
    policy_bytes = Path(policy_path).read_bytes()
    policy = load_json_object(Path(policy_path), "exclusion policy")
    validate_policy(policy_bytes, policy, baseline)
    mapping_bytes = Path(mapping_path).read_bytes()
    mapping_doc = load_json_object(Path(mapping_path), "event type mapping")
    mapping = validate_event_type_mapping(mapping_doc, baseline)

    source = read_etopen_tarball(tarball_path, baseline)
    classification = parse_classification_config(source.classification_config)
    included, excluded, stats = _validate_and_split_rules(
        source, baseline, mapping, classification
    )

    bsd_license = source.license_files["rules/BSD-License.txt"]
    validate_license_block(bsd_license)

    parent = output_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(
        tempfile.mkdtemp(prefix=f".{output_dir.name}.tmp-", dir=parent)
    )
    built = False
    try:
        common_header = [
            "# xbits Suricata ruleset",
            f"# ruleset_version: {baseline['ruleset_version']}",
            f"# source_tarball_sha256: {baseline['source']['tarball_sha256']}",
            f"# exclusion_policy_sha256: {baseline['policy']['sha256']}",
            f"# rule_count: {len(included)}",
        ]
        _write_rule_file(
            temp_dir / XBITS_RULES_PATH,
            common_header,
            bsd_license,
            included,
        )
        ruleset_sha256 = sha256_file(temp_dir / XBITS_RULES_PATH)

        rules_by_type: dict[str, list[Any]] = {ct: [] for ct in mapping}
        for rule in included:
            rules_by_type[rule.classtype].append(rule)
        for classtype in sorted(mapping):
            name_zh = mapping[classtype]
            rel_path = f"{RULES_BY_EVENT_TYPE_DIR}/{name_zh}/{classtype}.rules"
            header = [
                "# xbits Suricata ruleset event type",
                f"# ruleset_version: {baseline['ruleset_version']}",
                f"# event_type_zh: {name_zh}",
                f"# classtype: {classtype}",
                f"# rule_count: {len(rules_by_type[classtype])}",
            ]
            _write_rule_file(
                temp_dir / rel_path,
                header,
                bsd_license,
                rules_by_type[classtype],
            )

        metadata_targets = {
            METADATA_BASELINE_PATH: baseline_bytes,
            METADATA_POLICY_PATH: policy_bytes,
            METADATA_MAPPING_PATH: mapping_bytes,
        }
        for relative_path, data in metadata_targets.items():
            destination = temp_dir / relative_path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        classification_destination = temp_dir / CLASSIFICATION_CONFIG_PATH
        classification_destination.parent.mkdir(parents=True, exist_ok=True)
        classification_destination.write_bytes(source.classification_config)
        for entry in baseline["license"]["files"]:
            destination = temp_dir / entry["output_path"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.license_files[entry["source_member"]])

        _write_csv(
            temp_dir / LEDGER_RULES_PATH,
            INCLUDED_LEDGER_FIELDS,
            (_included_ledger_row(rule, mapping) for rule in included),
        )
        _write_csv(
            temp_dir / LEDGER_EXCLUDED_PATH,
            EXCLUDED_LEDGER_FIELDS,
            (_excluded_ledger_row(rule, reasons) for rule, reasons in excluded),
        )

        summary = _build_summary(
            baseline,
            classification,
            mapping,
            included,
            excluded,
            stats,
            ruleset_sha256,
            len(source.rule_files),
        )
        (temp_dir / LEDGER_SUMMARY_PATH).write_bytes(_json_bytes(summary))

        content_files: list[dict[str, Any]] = []
        for path in sorted(temp_dir.rglob("*")):
            if not path.is_file():
                continue
            relative_path = path.relative_to(temp_dir).as_posix()
            content_files.append(
                {
                    "path": relative_path,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )
        content_files.sort(key=lambda entry: entry["path"])
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "ruleset_version": baseline["ruleset_version"],
            "ruleset_sha256": ruleset_sha256,
            "ruleset_sha256_basis": "sha256 of xbits.rules raw bytes",
            "ruleset_file": XBITS_RULES_PATH,
            "rule_count": len(included),
            "event_type_count": len(mapping),
            "source": dict(baseline["source"]),
            "policy": dict(baseline["policy"]),
            "license": dict(baseline["license"]),
            "files": content_files,
        }
        manifest_bytes = _json_bytes(manifest)
        (temp_dir / MANIFEST_PATH).write_bytes(manifest_bytes)
        manifest_sha256 = sha256_bytes(manifest_bytes)

        sums_files = sorted(temp_dir.rglob("*"))
        sums_lines: list[str] = []
        for path in sums_files:
            if not path.is_file():
                continue
            relative_path = path.relative_to(temp_dir).as_posix()
            if relative_path == SHA256SUMS_PATH:
                continue
            sums_lines.append(f"{sha256_file(path)}  {relative_path}\n")
        sums_lines.sort(key=lambda line: line.split("  ", 1)[1])
        sums_bytes = "".join(sums_lines).encode("utf-8")
        (temp_dir / SHA256SUMS_PATH).write_bytes(sums_bytes)
        sha256sums_sha256 = sha256_bytes(sums_bytes)

        all_files = [path for path in temp_dir.rglob("*") if path.is_file()]
        total_bytes = sum(path.stat().st_size for path in all_files)
        if output_dir.exists():
            raise RulesetError(f"output directory appeared during build: {output_dir}")
        os.rename(temp_dir, output_dir)
        built = True
        return BuildResult(
            output_dir=output_dir,
            ruleset_version=baseline["ruleset_version"],
            ruleset_sha256=ruleset_sha256,
            manifest_sha256=manifest_sha256,
            sha256sums_sha256=sha256sums_sha256,
            rule_count=len(included),
            excluded_count=len(excluded),
            event_type_count=len(mapping),
            file_count=len(all_files),
            total_bytes=total_bytes,
        )
    finally:
        if not built and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)
