#!/usr/bin/env python3
"""Shared validation and parsing logic for the xbits Suricata ruleset builder."""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any


DEFAULT_BASELINE_PATH = Path(__file__).resolve().with_name("source-baseline.json")
DEFAULT_POLICY_PATH = Path(__file__).resolve().with_name("exclusion-policy-v1.json")
DEFAULT_MAPPING_PATH = Path(__file__).resolve().with_name("event-types.zh.json")

SCHEMA_BASELINE = "xbits.suricata-rules-source-baseline/v1"
SCHEMA_MAPPING = "xbits.suricata-event-types.zh/v1"
MAPPING_DIRECTORY_LAYOUT = "rules-by-event-type/<name_zh>/<classtype>.rules"

BSD_LICENSE_LABEL = "BSD (ET Open)"
BSD_MIN_SID = 2_000_000
BSD_MAX_SID = 2_799_999

FROZEN_EXCLUSIONS = (
    "ET INFO",
    "ET HUNTING",
    "chat",
    "games",
    "current events",
)

FROZEN_EXCLUSION_CRITERIA = {
    "ET INFO": "source_file == emerging-info.rules OR message begins with the literal ASCII prefix ET INFO",
    "ET HUNTING": "source_file == emerging-hunting.rules OR message begins with the literal ASCII prefix ET HUNTING",
    "chat": "source_file == emerging-chat.rules",
    "games": "source_file == emerging-games.rules",
    "current events": "source_file == emerging-current_events.rules",
}

EXCLUDED_SOURCE_FILES = {
    "emerging-info.rules": "ET INFO",
    "emerging-hunting.rules": "ET HUNTING",
    "emerging-chat.rules": "chat",
    "emerging-games.rules": "games",
    "emerging-current_events.rules": "current events",
}

RULESET_VERSION_RE = re.compile(r"^[A-Za-z0-9._:+-]{1,128}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CLASSTYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
CHINESE_FOLDER_RE = re.compile(r"^[\u4e00-\u9fff]{1,32}$")
OPTION_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
ACTION_RE = re.compile(r"^(alert|drop|pass|reject)\s+")
COMMENTED_ACTION_RE = re.compile(r"^#\s*(?:alert|drop|pass|reject)\s+")
UINT32_MAX = (1 << 32) - 1
MAX_TAR_MEMBER_BYTES = 256 * 1024 * 1024
MAX_TAR_UNCOMPRESSED_BYTES = 512 * 1024 * 1024


class RulesetError(ValueError):
    """Raised when a source package, mapping, baseline, or output is invalid."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RulesetError(message)


def require_str(value: Any, label: str) -> str:
    require(isinstance(value, str) and bool(value.strip()), f"{label} must be a non-empty string")
    return value


def require_int(value: Any, label: str) -> int:
    require(isinstance(value, int) and not isinstance(value, bool), f"{label} must be an integer")
    return value


def require_positive_int(value: Any, label: str) -> int:
    parsed = require_int(value, label)
    require(parsed > 0, f"{label} must be positive")
    return parsed


def require_sha256(value: Any, label: str) -> str:
    parsed = require_str(value, label)
    require(HEX64_RE.fullmatch(parsed) is not None, f"{label} must be a lowercase 64-hex SHA-256")
    return parsed


def require_object(value: Any, label: str) -> dict[str, Any]:
    require(isinstance(value, dict), f"{label} must be a JSON object")
    return value


def require_list(value: Any, label: str) -> list[Any]:
    require(isinstance(value, list), f"{label} must be a JSON array")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RulesetError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except OSError as exc:
        raise RulesetError(f"cannot read {label} {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise RulesetError(f"{label} {path} is not valid UTF-8: {exc}") from exc
    try:
        document = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise RulesetError(f"{label} {path} is not valid JSON: {exc}") from exc
    return require_object(document, label)


def load_baseline(path: Path = DEFAULT_BASELINE_PATH) -> dict[str, Any]:
    baseline = load_json_object(path, "source baseline")
    require(baseline.get("schema") == SCHEMA_BASELINE, "source baseline schema drifted")
    version = require_str(baseline.get("ruleset_version"), "baseline.ruleset_version")
    require(
        RULESET_VERSION_RE.fullmatch(version) is not None,
        "baseline.ruleset_version must match ^[A-Za-z0-9._:+-]{1,128}$",
    )

    source = require_object(baseline.get("source"), "baseline.source")
    require_str(source.get("provider"), "baseline.source.provider")
    require_str(source.get("release_date"), "baseline.source.release_date")
    require_str(source.get("official_release_time_utc"), "baseline.source.official_release_time_utc")
    require_str(source.get("source_url"), "baseline.source.source_url")
    require_sha256(source.get("tarball_sha256"), "baseline.source.tarball_sha256")
    require_positive_int(source.get("tarball_bytes"), "baseline.source.tarball_bytes")

    policy = require_object(baseline.get("policy"), "baseline.policy")
    require_str(policy.get("policy_id"), "baseline.policy.policy_id")
    require_int(policy.get("policy_version"), "baseline.policy.policy_version")
    require_str(policy.get("file"), "baseline.policy.file")
    require_sha256(policy.get("sha256"), "baseline.policy.sha256")

    license_block = require_object(baseline.get("license"), "baseline.license")
    require_str(license_block.get("scope"), "baseline.license.scope")
    require_str(license_block.get("license_gate"), "baseline.license.license_gate")
    require_str(license_block.get("license_gate_decision_date"), "baseline.license.license_gate_decision_date")
    require(
        require_int(license_block.get("min_sid"), "baseline.license.min_sid") == BSD_MIN_SID,
        f"baseline.license.min_sid must equal {BSD_MIN_SID}",
    )
    require(
        require_int(license_block.get("max_sid"), "baseline.license.max_sid") == BSD_MAX_SID,
        f"baseline.license.max_sid must equal {BSD_MAX_SID}",
    )
    license_files = require_list(license_block.get("files"), "baseline.license.files")
    require(len(license_files) == 2, "baseline.license.files must contain LICENSE and BSD-License.txt")
    expected_license_pairs = {
        ("rules/LICENSE", "license/LICENSE"),
        ("rules/BSD-License.txt", "license/BSD-License.txt"),
    }
    actual_license_pairs: set[tuple[str, str]] = set()
    for index, raw_entry in enumerate(license_files):
        entry = require_object(raw_entry, f"baseline.license.files[{index}]")
        source_member = require_str(entry.get("source_member"), f"baseline.license.files[{index}].source_member")
        output_path = require_str(entry.get("output_path"), f"baseline.license.files[{index}].output_path")
        require_sha256(entry.get("sha256"), f"baseline.license.files[{index}].sha256")
        require_positive_int(entry.get("bytes"), f"baseline.license.files[{index}].bytes")
        actual_license_pairs.add((source_member, output_path))
    require(actual_license_pairs == expected_license_pairs, "baseline.license.files paths drifted")

    classification = require_object(
        baseline.get("classification_config"), "baseline.classification_config"
    )
    require(
        classification.get("source_member") == "rules/classification.config",
        "baseline.classification_config.source_member must be rules/classification.config",
    )
    require(
        classification.get("output_path") == "config/classification.config",
        "baseline.classification_config.output_path must be config/classification.config",
    )
    require_sha256(classification.get("sha256"), "baseline.classification_config.sha256")
    require_positive_int(classification.get("bytes"), "baseline.classification_config.bytes")

    expected = require_object(baseline.get("expected"), "baseline.expected")
    for field in (
        "rule_files",
        "active_rules",
        "unique_sids",
        "excluded_rules",
        "included_rules",
        "event_types",
    ):
        require_positive_int(expected.get(field), f"baseline.expected.{field}")
    require(
        expected["unique_sids"] == expected["active_rules"],
        "baseline.expected.unique_sids must equal active_rules",
    )
    require(
        expected["excluded_rules"] + expected["included_rules"] == expected["active_rules"],
        "baseline expected counts must conserve active_rules",
    )

    exclusion_counts = require_object(
        expected.get("exclusion_counts"), "baseline.expected.exclusion_counts"
    )
    require(
        set(exclusion_counts) == set(FROZEN_EXCLUSIONS),
        "baseline.expected.exclusion_counts keys must match frozen exclusion categories",
    )
    for category in FROZEN_EXCLUSIONS:
        count = require_int(exclusion_counts[category], f"baseline.expected.exclusion_counts[{category!r}]")
        require(count >= 0, f"baseline.expected.exclusion_counts[{category!r}] must be non-negative")

    cap = require_object(
        expected.get("five_percent_cap"), "baseline.expected.five_percent_cap"
    )
    denominator_fixed = require_positive_int(
        cap.get("denominator_fixed"), "baseline.expected.five_percent_cap.denominator_fixed"
    )
    absolute_cap = require_int(
        cap.get("absolute_cap"), "baseline.expected.five_percent_cap.absolute_cap"
    )
    separate_denominator = require_positive_int(
        cap.get("separate_denominator"), "baseline.expected.five_percent_cap.separate_denominator"
    )
    require(
        denominator_fixed == expected["active_rules"],
        "five_percent_cap.denominator_fixed must equal active_rules",
    )
    require(
        separate_denominator == expected["included_rules"],
        "five_percent_cap.separate_denominator must equal included_rules",
    )
    require(
        absolute_cap == denominator_fixed * 5 // 100,
        "five_percent_cap.absolute_cap must equal floor(denominator_fixed * 5 / 100)",
    )
    return baseline


def validate_policy(
    policy_bytes: bytes,
    policy: dict[str, Any],
    baseline: dict[str, Any],
) -> None:
    actual_sha = sha256_bytes(policy_bytes)
    expected_sha = baseline["policy"]["sha256"]
    require(
        actual_sha == expected_sha,
        f"exclusion policy sha256 mismatch: expected {expected_sha}, got {actual_sha}",
    )
    require(
        policy.get("policy_id") == baseline["policy"]["policy_id"],
        "exclusion policy_id drifted from baseline",
    )
    require(
        policy.get("policy_version") == baseline["policy"]["policy_version"],
        "exclusion policy_version drifted from baseline",
    )
    require(
        policy.get("required_exclusions") == list(FROZEN_EXCLUSIONS),
        "exclusion policy required_exclusions drifted from frozen v1 categories",
    )
    criteria = require_list(policy.get("criteria"), "exclusion policy criteria")
    require(
        len(criteria) == len(FROZEN_EXCLUSIONS),
        "exclusion policy criteria count drifted",
    )
    by_category: dict[str, str] = {}
    for index, raw_entry in enumerate(criteria):
        entry = require_object(raw_entry, f"exclusion policy criteria[{index}]")
        category = require_str(entry.get("category"), f"criteria[{index}].category")
        match = require_str(entry.get("match"), f"criteria[{index}].match")
        require(category not in by_category, f"duplicate exclusion criterion {category!r}")
        by_category[category] = match
    require(
        set(by_category) == set(FROZEN_EXCLUSIONS),
        "exclusion policy criteria categories drifted",
    )
    for category in FROZEN_EXCLUSIONS:
        require(
            by_category[category] == FROZEN_EXCLUSION_CRITERIA[category],
            f"exclusion criterion for {category!r} drifted",
        )


def validate_event_type_mapping(
    mapping: dict[str, Any], baseline: dict[str, Any]
) -> dict[str, str]:
    require(mapping.get("schema") == SCHEMA_MAPPING, "event type mapping schema drifted")
    require(mapping.get("mapping_version") == 1, "event type mapping_version must be 1")
    require(
        mapping.get("directory_layout") == MAPPING_DIRECTORY_LAYOUT,
        "event type mapping directory_layout drifted",
    )
    entries = require_list(mapping.get("event_types"), "event type mapping event_types")
    expected_count = baseline["expected"]["event_types"]
    require(
        len(entries) == expected_count,
        f"event type mapping count mismatch: expected {expected_count}, got {len(entries)}",
    )
    result: dict[str, str] = {}
    seen_chinese: set[str] = set()
    for index, raw_entry in enumerate(entries):
        entry = require_object(raw_entry, f"event type mapping entry[{index}]")
        require(
            set(entry) == {"classtype", "name_zh"},
            f"event type mapping entry[{index}] must contain exactly classtype and name_zh",
        )
        classtype = require_str(entry.get("classtype"), f"event_types[{index}].classtype")
        name_zh = require_str(entry.get("name_zh"), f"event_types[{index}].name_zh")
        require(
            CLASSTYPE_RE.fullmatch(classtype) is not None,
            f"invalid classtype identifier {classtype!r}",
        )
        require(
            unicodedata.normalize("NFC", name_zh) == name_zh,
            f"event type Chinese name is not NFC-normalized: {name_zh!r}",
        )
        require(
            CHINESE_FOLDER_RE.fullmatch(name_zh) is not None,
            f"event type Chinese folder name must contain 1-32 Chinese characters: {name_zh!r}",
        )
        require(classtype not in result, f"duplicate classtype mapping: {classtype}")
        require(name_zh not in seen_chinese, f"duplicate Chinese event type folder: {name_zh}")
        result[classtype] = name_zh
        seen_chinese.add(name_zh)
    return result


def parse_classification_config(data: bytes) -> dict[str, dict[str, Any]]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesetError(f"classification.config is not valid UTF-8: {exc}") from exc
    prefix = "config classification:"
    result: dict[str, dict[str, Any]] = {}
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith(prefix):
            raise RulesetError(
                f"classification.config:{line_number}: unexpected non-comment line"
            )
        parts = line[len(prefix) :].strip().split(",", 2)
        if len(parts) != 3:
            raise RulesetError(
                f"classification.config:{line_number}: malformed classification definition"
            )
        shortname, description, priority_raw = (part.strip() for part in parts)
        if CLASSTYPE_RE.fullmatch(shortname) is None:
            raise RulesetError(
                f"classification.config:{line_number}: invalid shortname {shortname!r}"
            )
        if not description:
            raise RulesetError(
                f"classification.config:{line_number}: empty description"
            )
        if not priority_raw.isdigit():
            raise RulesetError(
                f"classification.config:{line_number}: invalid priority {priority_raw!r}"
            )
        if shortname in result:
            raise RulesetError(
                f"classification.config:{line_number}: duplicate shortname {shortname}"
            )
        result[shortname] = {
            "description_en": description,
            "priority": int(priority_raw),
        }
    if not result:
        raise RulesetError("classification.config contains no classification definitions")
    return result


def validate_license_block(data: bytes, label: str = "BSD-License.txt") -> None:
    if b"\x00" in data:
        raise RulesetError(f"{label} contains a NUL byte")
    if not data.startswith(b"#"):
        raise RulesetError(f"{label} must be comment-formatted for rule-file inclusion")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesetError(f"{label} is not valid UTF-8: {exc}") from exc
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            raise RulesetError(
                f"{label}:{line_number}: every non-empty line must be a comment"
            )


@dataclass(frozen=True)
class ParsedRule:
    sid: int
    rev: int
    gid: int
    action: str
    message: str
    classtype: str
    source_file: str
    source_line: int
    rule_text: str
    rule_sha256: str
    has_noalert: bool

    @property
    def emits_alert(self) -> bool:
        return self.action == "alert" and not self.has_noalert


def _parse_u32(raw: str | None, label: str, where: str, *, allow_zero: bool = False) -> int:
    if raw is None or not raw.isdigit():
        raise RulesetError(f"{where}: {label} must be an unsigned decimal integer")
    value = int(raw)
    if value > UINT32_MAX:
        raise RulesetError(f"{where}: {label} exceeds uint32 range")
    if value == 0 and not allow_zero:
        raise RulesetError(f"{where}: {label} must be positive")
    return value


def _split_suricata_options(body: str, where: str) -> list[str]:
    # Suricata's SigParseOptions splits at the first semicolon not immediately
    # preceded by a backslash. Quote state does not change delimiter handling
    # (real ET Open rules include raw double quotes inside pcre values).
    options: list[str] = []
    start = 0
    for index, character in enumerate(body):
        if character != ";":
            continue
        if index > 0 and body[index - 1] == "\\":
            continue
        segment = body[start:index].strip()
        if not segment:
            raise RulesetError(f"{where}: empty rule option")
        options.append(segment)
        start = index + 1
    tail = body[start:].strip()
    if tail:
        raise RulesetError(f"{where}: rule options must end with an unescaped semicolon")
    if not options:
        raise RulesetError(f"{where}: active rule has no options")
    return options


def _parse_msg_value(value: str | None, where: str) -> str:
    if value is None or len(value) < 2 or not value.startswith('"') or not value.endswith('"'):
        raise RulesetError(f"{where}: msg value must be double-quoted")
    inner = value[1:-1]
    escaped = False
    for character in inner:
        if escaped:
            escaped = False
            continue
        if character == "\\":
            escaped = True
            continue
        if character == '"':
            raise RulesetError(f"{where}: msg contains an unescaped double quote")
    if escaped:
        raise RulesetError(f"{where}: msg ends with a dangling escape")
    if not inner:
        raise RulesetError(f"{where}: msg must not be empty")
    return inner


def parse_rule_line(
    raw_line: str, source_file: str, source_line: int
) -> ParsedRule | None:
    line = raw_line.rstrip("\r\n")
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    action_match = ACTION_RE.match(stripped)
    if action_match is None:
        return None

    action = action_match.group(1)
    where = f"{source_file}:{source_line}"
    if "\x00" in line:
        raise RulesetError(f"{where}: NUL byte in active rule")
    open_paren = stripped.find("(")
    if open_paren < 0 or not stripped.endswith(")"):
        raise RulesetError(f"{where}: malformed active rule option block")
    header = stripped[len(action) : open_paren].strip()
    if not header or not (("->" in header) ^ ("<>" in header)):
        raise RulesetError(f"{where}: malformed active rule header")
    body = stripped[open_paren + 1 : -1]

    sid_values: list[str | None] = []
    rev_values: list[str | None] = []
    gid_values: list[str | None] = []
    msg_values: list[str | None] = []
    classtype_values: list[str | None] = []
    has_noalert = False

    for option in _split_suricata_options(body, where):
        if ":" in option:
            raw_name, raw_value = option.split(":", 1)
            name = raw_name.strip()
            value: str | None = raw_value.strip()
        else:
            name = option.strip()
            value = None
        if OPTION_NAME_RE.fullmatch(name) is None:
            raise RulesetError(f"{where}: invalid rule option name {name!r}")
        lowered = name.lower()
        if lowered == "sid":
            sid_values.append(value)
        elif lowered == "rev":
            rev_values.append(value)
        elif lowered == "gid":
            gid_values.append(value)
        elif lowered == "msg":
            msg_values.append(value)
        elif lowered == "classtype":
            classtype_values.append(value)
        if lowered == "noalert":
            if value not in (None, ""):
                raise RulesetError(f"{where}: noalert option must not take a value")
            has_noalert = True
        elif lowered == "flowbits" and value:
            tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
            if tokens and tokens[0] == "noalert":
                has_noalert = True

    for label, values in (
        ("sid", sid_values),
        ("rev", rev_values),
        ("msg", msg_values),
        ("classtype", classtype_values),
    ):
        if len(values) != 1:
            raise RulesetError(
                f"{where}: active rule must contain exactly one {label} option, found {len(values)}"
            )
    if len(gid_values) > 1:
        raise RulesetError(f"{where}: active rule contains duplicate gid options")

    sid = _parse_u32(sid_values[0], "sid", where)
    rev = _parse_u32(rev_values[0], "rev", where, allow_zero=True)
    gid = (
        _parse_u32(gid_values[0], "gid", where)
        if gid_values
        else 1
    )
    message = _parse_msg_value(msg_values[0], where)
    classtype = classtype_values[0] or ""
    if CLASSTYPE_RE.fullmatch(classtype) is None:
        raise RulesetError(f"{where}: invalid classtype {classtype!r}")

    return ParsedRule(
        sid=sid,
        rev=rev,
        gid=gid,
        action=action,
        message=message,
        classtype=classtype,
        source_file=source_file,
        source_line=source_line,
        rule_text=line,
        rule_sha256=sha256_bytes(line.encode("utf-8")),
        has_noalert=has_noalert,
    )


def evaluate_exclusions(source_file: str, message: str) -> list[str]:
    matched: list[str] = []
    for category in FROZEN_EXCLUSIONS:
        file_match = EXCLUDED_SOURCE_FILES.get(source_file) == category
        message_match = (
            category == "ET INFO" and message.startswith("ET INFO")
        ) or (
            category == "ET HUNTING" and message.startswith("ET HUNTING")
        )
        if file_match or message_match:
            matched.append(category)
    return matched


def exclusion_match_evidence(
    source_file: str, message: str, category: str
) -> str | None:
    file_match = EXCLUDED_SOURCE_FILES.get(source_file) == category
    message_match = (
        category == "ET INFO" and message.startswith("ET INFO")
    ) or (
        category == "ET HUNTING" and message.startswith("ET HUNTING")
    )
    if file_match and message_match:
        return "both"
    if file_match:
        return "file"
    if message_match:
        return "message"
    return None


@dataclass(frozen=True)
class SourceArchive:
    rule_files: dict[str, bytes]
    classification_config: bytes
    license_files: dict[str, bytes]
    uncompressed_bytes: int


def read_etopen_tarball(path: Path, baseline: dict[str, Any]) -> SourceArchive:
    expected_source = baseline["source"]
    if not path.is_file():
        raise RulesetError(f"source tarball is missing: {path}")
    actual_size = path.stat().st_size
    if actual_size != expected_source["tarball_bytes"]:
        raise RulesetError(
            "source tarball size mismatch: "
            f"expected {expected_source['tarball_bytes']}, got {actual_size}"
        )
    actual_sha = sha256_file(path)
    if actual_sha != expected_source["tarball_sha256"]:
        raise RulesetError(
            "source tarball sha256 mismatch: "
            f"expected {expected_source['tarball_sha256']}, got {actual_sha}"
        )

    classification_meta = baseline["classification_config"]
    license_by_member = {
        entry["source_member"]: entry for entry in baseline["license"]["files"]
    }
    required_members = {
        classification_meta["source_member"],
        *license_by_member.keys(),
    }
    rule_files: dict[str, bytes] = {}
    classification_config: bytes | None = None
    license_files: dict[str, bytes] = {}
    seen_names: set[str] = set()
    uncompressed_bytes = 0

    try:
        with tarfile.open(path, mode="r:gz") as archive:
            for member in archive.getmembers():
                if (
                    not member.name
                    or member.name.startswith("/")
                    or "\\" in member.name
                    or "\x00" in member.name
                ):
                    raise RulesetError(f"unsafe source tar member name: {member.name!r}")
                path_parts = PurePosixPath(member.name).parts
                if not path_parts or any(part in ("", ".", "..") for part in path_parts):
                    raise RulesetError(f"unsafe source tar member path: {member.name!r}")
                normalized = "/".join(path_parts)
                if normalized in seen_names:
                    raise RulesetError(f"duplicate source tar member: {normalized}")
                seen_names.add(normalized)
                if member.isdir():
                    if normalized != "rules":
                        raise RulesetError(f"unexpected source tar directory: {normalized}")
                    continue
                if not member.isreg():
                    raise RulesetError(
                        f"source tar member must be a regular file: {normalized}"
                    )
                if len(path_parts) != 2 or path_parts[0] != "rules":
                    raise RulesetError(f"unexpected source tar member path: {normalized}")
                if member.size < 0 or member.size > MAX_TAR_MEMBER_BYTES:
                    raise RulesetError(f"source tar member size out of bounds: {normalized}")
                uncompressed_bytes += member.size
                if uncompressed_bytes > MAX_TAR_UNCOMPRESSED_BYTES:
                    raise RulesetError("source tar uncompressed size exceeds safety limit")

                extracted = archive.extractfile(member)
                if extracted is None:
                    raise RulesetError(f"cannot read source tar member: {normalized}")
                data = extracted.read()
                if len(data) != member.size:
                    raise RulesetError(f"short read for source tar member: {normalized}")

                basename = path_parts[1]
                if basename.endswith(".rules"):
                    rule_files[basename] = data
                if normalized == classification_meta["source_member"]:
                    classification_config = data
                if normalized in license_by_member:
                    license_files[normalized] = data
    except (OSError, tarfile.TarError) as exc:
        raise RulesetError(f"cannot read source tarball {path}: {exc}") from exc

    expected_rule_files = baseline["expected"]["rule_files"]
    if len(rule_files) != expected_rule_files:
        raise RulesetError(
            f"source rule file count mismatch: expected {expected_rule_files}, got {len(rule_files)}"
        )
    missing_members = sorted(required_members - set(seen_names))
    if missing_members:
        raise RulesetError(
            "source tarball is missing required members: " + ", ".join(missing_members)
        )

    if classification_config is None:
        raise RulesetError("classification.config was not extracted")
    _verify_member_digest(
        classification_config,
        classification_meta,
        "classification.config",
    )
    for member, meta in license_by_member.items():
        if member not in license_files:
            raise RulesetError(f"license member was not extracted: {member}")
        _verify_member_digest(license_files[member], meta, member)

    return SourceArchive(
        rule_files=dict(sorted(rule_files.items())),
        classification_config=classification_config,
        license_files=dict(sorted(license_files.items())),
        uncompressed_bytes=uncompressed_bytes,
    )


def _verify_member_digest(
    data: bytes, metadata: dict[str, Any], label: str
) -> None:
    actual_sha = sha256_bytes(data)
    if len(data) != metadata["bytes"]:
        raise RulesetError(
            f"{label} size mismatch: expected {metadata['bytes']}, got {len(data)}"
        )
    if actual_sha != metadata["sha256"]:
        raise RulesetError(
            f"{label} sha256 mismatch: expected {metadata['sha256']}, got {actual_sha}"
        )
