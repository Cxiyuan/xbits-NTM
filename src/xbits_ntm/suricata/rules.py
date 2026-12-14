"""Parse Suricata rule files and rule-load traces without guessing identity."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable, Iterator

from .errors import RuleIdentityError
from .types import ParseFailure, RuleIdentity, RuleLoadReport, sha256_text

_RULE_LINE_RE = re.compile(
    r"^\s*(?P<action>alert|drop|reject|pass)\s+.*\((?P<options>.*)\)\s*$",
    re.IGNORECASE | re.DOTALL,
)
_LOADED_FILE_RE = re.compile(r"Loading rule file\s+['\"]?(?P<path>.+?)['\"]?\s*$", re.IGNORECASE)
_RULES_LOADED_RE = re.compile(r"(?P<count>\d+)\s+rules?\s+successfully\s+loaded", re.IGNORECASE)
_RULES_FAILED_RE = re.compile(r"(?P<count>\d+)\s+rules?\s+failed", re.IGNORECASE)


def split_rule_options(options: str) -> tuple[str, ...]:
    """Split rule options on semicolons outside quoted strings."""

    tokens: list[str] = []
    buffer: list[str] = []
    quoted = False
    escaped = False
    for character in options:
        if escaped:
            buffer.append(character)
            escaped = False
            continue
        if character == "\\":
            buffer.append(character)
            escaped = True
            continue
        if character == '"':
            quoted = not quoted
            buffer.append(character)
            continue
        if character == ";" and not quoted:
            token = "".join(buffer).strip()
            if token:
                tokens.append(token)
            buffer = []
            continue
        buffer.append(character)
    token = "".join(buffer).strip()
    if token:
        tokens.append(token)
    return tuple(tokens)


def _option_value(tokens: Iterable[str], key: str) -> str | None:
    prefix = key.lower() + ":"
    for token in tokens:
        if token.lower().startswith(prefix):
            return token[len(prefix) :].strip()
    return None


def _option_noalert(tokens: Iterable[str]) -> bool:
    for token in tokens:
        lowered = token.strip().lower()
        if lowered == "noalert":
            return True
        if lowered.startswith("flowbits:"):
            values = [item.strip() for item in lowered.split(":", 1)[1].split(",")]
            if "noalert" in values:
                return True
    return False


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return value


def parse_rule_line(
    line: str,
    *,
    source_path: str | None = None,
    line_no: int | None = None,
    rule_set_id: str | None = None,
) -> RuleIdentity:
    match = _RULE_LINE_RE.match(line)
    if match is None:
        raise RuleIdentityError("line is not a Suricata rule")
    action = match.group("action").lower()
    tokens = split_rule_options(match.group("options"))
    sid_text = _option_value(tokens, "sid")
    rev_text = _option_value(tokens, "rev")
    if sid_text is None or not sid_text.isdigit() or int(sid_text) <= 0:
        raise RuleIdentityError("rule has no positive sid")
    if rev_text is None or not rev_text.isdigit() or int(rev_text) <= 0:
        raise RuleIdentityError("rule has no positive rev")
    message = _option_value(tokens, "msg")
    return RuleIdentity(
        sid=int(sid_text),
        rev=int(rev_text),
        action=action,
        noalert=_option_noalert(tokens),
        message=_unquote(message) if message is not None else None,
        source_path=source_path,
        line_no=line_no,
        raw_sha256=sha256_text(line),
        rule_set_id=rule_set_id,
    )


def parse_rule_file(text: str, *, source_path: str | None = None, rule_set_id: str | None = None) -> tuple[RuleIdentity, ...]:
    identities: list[RuleIdentity] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        identities.append(
            parse_rule_line(stripped, source_path=source_path, line_no=line_no, rule_set_id=rule_set_id)
        )
    return tuple(identities)


def read_rule_file(path: Path, *, rule_set_id: str | None = None) -> tuple[RuleIdentity, ...]:
    path = Path(path)
    return parse_rule_file(path.read_text(encoding="utf-8"), source_path=str(path), rule_set_id=rule_set_id)


@dataclass
class RuleIdentityIndex:
    """Deterministic sid/rev index with conflict rejection."""

    _rules: dict[tuple[int, int], RuleIdentity]

    def __init__(self) -> None:
        self._rules = {}

    def add(self, identity: RuleIdentity) -> None:
        if identity.action not in {"alert", "drop", "reject", "pass"}:
            raise RuleIdentityError(f"unknown rule action {identity.action!r}")
        existing = self._rules.get(identity.key())
        if existing is not None:
            if (existing.action, existing.noalert) != (identity.action, identity.noalert):
                raise RuleIdentityError(
                    f"conflicting identity for sid={identity.sid} rev={identity.rev}: "
                    f"{existing.action}/noalert={existing.noalert} vs {identity.action}/noalert={identity.noalert}"
                )
            return
        self._rules[identity.key()] = identity

    def extend(self, identities: Iterable[RuleIdentity]) -> None:
        for identity in identities:
            self.add(identity)

    def lookup(self, sid: int, rev: int) -> RuleIdentity | None:
        return self._rules.get((int(sid), int(rev)))

    def __len__(self) -> int:
        return len(self._rules)

    def identities(self) -> tuple[RuleIdentity, ...]:
        return tuple(self._rules[key] for key in sorted(self._rules))

    @classmethod
    def from_rule_files(cls, paths: Iterable[Path], *, rule_set_id: str | None = None) -> "RuleIdentityIndex":
        index = cls()
        for path in paths:
            index.extend(read_rule_file(Path(path), rule_set_id=rule_set_id))
        return index


def _identity_from_json(value: object, *, source_path: str, line_no: int, raw_sha256: str) -> RuleIdentity:
    if not isinstance(value, dict):
        raise RuleIdentityError("JSON rule trace line is not an object")
    sid = value.get("sid", value.get("signature_id"))
    rev = value.get("rev")
    action = value.get("action")
    noalert = value.get("noalert", False)
    if not isinstance(sid, int) or sid <= 0:
        raise RuleIdentityError("JSON rule trace has no positive sid")
    if not isinstance(rev, int) or rev <= 0:
        raise RuleIdentityError("JSON rule trace has no positive rev")
    if not isinstance(action, str) or action.lower() not in {"alert", "drop", "reject", "pass"}:
        raise RuleIdentityError("JSON rule trace has no valid action")
    if not isinstance(noalert, bool):
        raise RuleIdentityError("JSON rule trace noalert must be boolean")
    return RuleIdentity(
        sid=sid,
        rev=rev,
        action=action.lower(),
        noalert=noalert,
        message=value.get("message") if isinstance(value.get("message"), str) else None,
        source_path=source_path,
        line_no=line_no,
        raw_sha256=raw_sha256,
        rule_set_id=value.get("rule_set_id") if isinstance(value.get("rule_set_id"), str) else None,
    )


def parse_rule_load_log_text(
    text: str,
    *,
    source: str = "<memory>",
    rule_set_id: str | None = None,
) -> RuleLoadReport:
    loaded_files: list[str] = []
    identities: list[RuleIdentity] = []
    failures: list[ParseFailure] = []
    errors: list[str] = []
    rules_loaded: int | None = None
    rules_failed: int | None = None
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            if stripped.startswith("{"):
                raw_sha = sha256_text(stripped)
                identity = _identity_from_json(json.loads(stripped), source_path=source, line_no=line_no, raw_sha256=raw_sha)
                if identity.rule_set_id is None:
                    identity = replace(identity, rule_set_id=rule_set_id)
                identities.append(identity)
                continue
            action_match = _RULE_LINE_RE.match(stripped)
            if action_match is not None:
                identities.append(parse_rule_line(stripped, source_path=source, line_no=line_no, rule_set_id=rule_set_id))
                continue
        except (json.JSONDecodeError, RuleIdentityError) as exc:
            failures.append(ParseFailure(source, line_no, str(exc), sha256_text(stripped), kind="rule_identity"))
            continue

        match = _LOADED_FILE_RE.search(stripped)
        if match is not None:
            loaded_files.append(match.group("path").strip())
            continue
        loaded_match = _RULES_LOADED_RE.search(stripped)
        failed_match = _RULES_FAILED_RE.search(stripped)
        if loaded_match is not None:
            rules_loaded = int(loaded_match.group("count"))
        if failed_match is not None:
            rules_failed = int(failed_match.group("count"))
        if loaded_match is not None or failed_match is not None:
            continue
        if "ERRCODE" in stripped:
            errors.append(stripped)

    return RuleLoadReport(
        source=source,
        loaded_files=tuple(loaded_files),
        rules_loaded=rules_loaded,
        rules_failed=rules_failed,
        errors=tuple(errors),
        identities=tuple(identities),
        parse_failures=tuple(failures),
        total_lines=len(lines),
    )


def read_rule_load_log(path: Path, *, rule_set_id: str | None = None) -> RuleLoadReport:
    path = Path(path)
    return parse_rule_load_log_text(path.read_text(encoding="utf-8"), source=str(path), rule_set_id=rule_set_id)


@dataclass(frozen=True)
class RuleAvailability:
    sid: int
    rev: int
    status: str
    conclusion: str | None
    reason_code: str | None
    detail: str

    def as_dict(self) -> dict[str, object]:
        return {
            "sid": self.sid,
            "rev": self.rev,
            "status": self.status,
            "conclusion": self.conclusion,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


def resolve_rule_availability(index: RuleIdentityIndex, sid: int, rev: int, *, enabled: bool) -> RuleAvailability:
    """Map missing or disabled rules to the frozen rule-availability reasons."""

    identity = index.lookup(sid, rev)
    if identity is None:
        return RuleAvailability(sid, rev, "absent", "NOT_APPLICABLE", "R_NO_SIGNATURE", "rule set has no matching signature")
    if not enabled:
        return RuleAvailability(sid, rev, "disabled", "UNDETERMINED", "R_RULE_DISABLED", "rule exists but is not enabled")
    return RuleAvailability(sid, rev, "enabled", None, None, "rule exists and is enabled")
