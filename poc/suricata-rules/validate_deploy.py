#!/usr/bin/env python3
"""Validate the Suricata rules include fragment against a built ruleset."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from ruleset_common import RulesetError


EXPECTED_RULE_PATH = "/var/lib/xbits/suricata/rules/current"
EXPECTED_CLASSIFICATION_PATH = (
    "/var/lib/xbits/suricata/rules/current/config/classification.config"
)
EXPECTED_SOCKET_PATH = "/var/run/suricata/suricata-command.socket"
TOP_LEVEL_KEYS = frozenset(
    {
        "vars",
        "default-rule-path",
        "rule-files",
        "classification-file",
        "unix-command",
    }
)
VAR_GROUP_NAMES = frozenset({"address-groups", "port-groups"})
VAR_NAME_RE = re.compile(r"^    ([A-Z0-9_]+):\s+(\S.*)$")
RULE_ACTION_RE = re.compile(
    r"^(?:alert|drop|pass|reject|rejectsrc|rejectdst|rejectboth)\s+"
)
RULE_VAR_RE = re.compile(r"\$([A-Za-z0-9_]+)")


def _strip_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    return line.rstrip()


def parse_deploy_config(text: str) -> dict[str, Any]:
    if "\t" in text:
        raise RulesetError("Suricata rules include must not contain tab characters")
    lines = text.splitlines()
    if len(lines) < 2 or lines[0] != "%YAML 1.1" or lines[1] != "---":
        raise RulesetError(
            "Suricata rules include must begin with '%YAML 1.1' and '---'"
        )

    top: dict[str, list[tuple[int, str]]] = {}
    current_top: str | None = None
    for line_number, raw in enumerate(lines[2:], 3):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        if line[0] not in (" ", "-"):
            match = re.fullmatch(r"([A-Za-z0-9_-]+):(?:\s+(.*))?", line)
            if match is None:
                raise RulesetError(
                    f"deploy config line {line_number} is not a supported mapping key"
                )
            key = match.group(1)
            if key in top:
                raise RulesetError(f"deploy config duplicates top-level key {key!r}")
            if key not in TOP_LEVEL_KEYS:
                raise RulesetError(
                    f"deploy config contains unexpected top-level key {key!r}"
                )
            top[key] = []
            current_top = key
            if match.group(2) is not None:
                top[key].append((line_number, line))
            continue
        if current_top is None:
            raise RulesetError(
                f"deploy config line {line_number} appears before any mapping key"
            )
        top[current_top].append((line_number, line))

    if set(top) != TOP_LEVEL_KEYS:
        missing = sorted(TOP_LEVEL_KEYS - set(top))
        raise RulesetError(f"deploy config is missing top-level keys: {missing}")

    groups: dict[str, dict[str, str]] = {}
    current_group: str | None = None
    for line_number, line in top["vars"]:
        if line.startswith("  ") and not line.startswith("    "):
            match = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)
            if match is None:
                raise RulesetError(
                    f"deploy config vars line {line_number} is malformed"
                )
            group = match.group(1)
            if group not in VAR_GROUP_NAMES:
                raise RulesetError(
                    f"deploy config contains unexpected var group {group!r}"
                )
            if group in groups:
                raise RulesetError(f"deploy config duplicates var group {group!r}")
            groups[group] = {}
            current_group = group
            continue
        match = VAR_NAME_RE.fullmatch(line)
        if match is None or current_group is None:
            raise RulesetError(
                f"deploy config vars line {line_number} is malformed"
            )
        name = match.group(1)
        if name in groups[current_group]:
            raise RulesetError(f"deploy config duplicates variable {name}")
        groups[current_group][name] = match.group(2).strip()

    if set(groups) != VAR_GROUP_NAMES:
        raise RulesetError("deploy config must define address-groups and port-groups")
    overlapping_vars = sorted(
        set(groups["address-groups"]) & set(groups["port-groups"])
    )
    if overlapping_vars:
        raise RulesetError(
            "deploy config defines variables in both address-groups and port-groups: "
            + ", ".join(overlapping_vars)
        )

    def scalar(key: str) -> str:
        entries = top[key]
        if len(entries) != 1 or entries[0][1].startswith("  "):
            raise RulesetError(f"deploy config {key} must be a single scalar value")
        return entries[0][1].split(":", 1)[1].strip()

    default_rule_path = scalar("default-rule-path")
    if default_rule_path != EXPECTED_RULE_PATH:
        raise RulesetError(
            f"default-rule-path must be {EXPECTED_RULE_PATH!r}, got {default_rule_path!r}"
        )

    classification_file = scalar("classification-file")
    if classification_file != EXPECTED_CLASSIFICATION_PATH:
        raise RulesetError(
            "classification-file must be "
            f"{EXPECTED_CLASSIFICATION_PATH!r}, got {classification_file!r}"
        )

    rule_files = []
    for line_number, line in top["rule-files"]:
        match = re.fullmatch(r"  -\s+(\S+)", line)
        if match is None:
            raise RulesetError(
                f"deploy config rule-files line {line_number} is malformed"
            )
        rule_files.append(match.group(1))
    if rule_files != ["xbits.rules"]:
        raise RulesetError("deploy config rule-files must be exactly [xbits.rules]")

    unix_command: dict[str, str] = {}
    for line_number, line in top["unix-command"]:
        match = re.fullmatch(r"  ([a-z][a-z0-9_-]*):\s*(\S+)", line)
        if match is None:
            raise RulesetError(
                f"deploy config unix-command line {line_number} is malformed"
            )
        key, value = match.groups()
        if key in unix_command:
            raise RulesetError(f"deploy config duplicates unix-command.{key}")
        unix_command[key] = value
    if unix_command != {"enabled": "yes", "filename": EXPECTED_SOCKET_PATH}:
        raise RulesetError(
            "deploy config unix-command must enable the standard Suricata socket path"
        )

    defined_vars = set(groups["address-groups"]) | set(groups["port-groups"])
    return {
        "defined_vars": sorted(defined_vars),
        "address_groups": groups["address-groups"],
        "port_groups": groups["port-groups"],
        "default_rule_path": default_rule_path,
        "classification_file": classification_file,
        "rule_files": rule_files,
        "unix_command": unix_command,
    }


def collect_rule_header_variables(rules_path: Path) -> tuple[int, set[str]]:
    try:
        text = Path(rules_path).read_bytes().decode("utf-8")
    except OSError as exc:
        raise RulesetError(f"cannot read rules file {rules_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise RulesetError(f"rules file {rules_path} is not valid UTF-8: {exc}") from exc

    count = 0
    variables: set[str] = set()
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if RULE_ACTION_RE.match(line) is None:
            raise RulesetError(
                f"rules file {rules_path}:{line_number} is not a supported rule line"
            )
        if "(" not in line:
            raise RulesetError(
                f"rules file {rules_path}:{line_number} is missing an option block"
            )
        header = line.split("(", 1)[0]
        variables.update(RULE_VAR_RE.findall(header))
        count += 1
    if count == 0:
        raise RulesetError(f"rules file {rules_path} contains no rules")
    return count, variables


def validate_deploy(
    config_path: Path, *, rules_path: Path | None = None
) -> dict[str, Any]:
    try:
        text = Path(config_path).read_bytes().decode("utf-8")
    except OSError as exc:
        raise RulesetError(f"cannot read deploy config {config_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise RulesetError(
            f"deploy config {config_path} is not valid UTF-8: {exc}"
        ) from exc
    parsed = parse_deploy_config(text)

    referenced: list[str] = []
    rule_count = 0
    if rules_path is not None:
        rule_count, used = collect_rule_header_variables(rules_path)
        missing = sorted(used - set(parsed["defined_vars"]))
        if missing:
            raise RulesetError(
                "deploy config is missing variables referenced by rule headers: "
                + ", ".join(missing)
            )
        referenced = sorted(used)

    return {
        "status": "pass",
        "config": str(config_path),
        "defined_var_count": len(parsed["defined_vars"]),
        "rule_count": rule_count,
        "referenced_vars": referenced,
        "default_rule_path": parsed["default_rule_path"],
        "classification_file": parsed["classification_file"],
        "rule_files": parsed["rule_files"],
        "unix_command": parsed["unix_command"],
        "outputs_defined": False,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate the Suricata rules include fragment, including its YAML "
            "header and variable coverage for a built xbits.rules file."
        )
    )
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--rules", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = validate_deploy(args.config, rules_path=args.rules)
    except RulesetError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
