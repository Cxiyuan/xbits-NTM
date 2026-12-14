"""Read Suricata EVE JSONL with explicit bad-line accounting."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .types import ParseFailure, sha256_bytes


@dataclass(frozen=True)
class EveLine:
    source: str
    line_no: int
    byte_offset: int
    raw_sha256: str
    value: Mapping[str, Any]


@dataclass(frozen=True)
class EveReadResult:
    source: str
    lines: tuple[EveLine, ...]
    parse_failures: tuple[ParseFailure, ...]
    total_lines: int


def read_eve_bytes(data: bytes, *, source: str) -> EveReadResult:
    lines: list[EveLine] = []
    failures: list[ParseFailure] = []
    raw_lines = data.splitlines(keepends=True)
    offset = 0
    for line_no, raw_line in enumerate(raw_lines, start=1):
        start_offset = offset
        offset += len(raw_line)
        payload = raw_line.rstrip(b"\r\n")
        if not payload.strip():
            continue
        raw_sha = sha256_bytes(payload)
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            failures.append(ParseFailure(source, line_no, f"invalid UTF-8: {exc}", raw_sha))
            continue
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            failures.append(ParseFailure(source, line_no, f"invalid JSON: {exc}", raw_sha))
            continue
        if not isinstance(value, dict):
            failures.append(ParseFailure(source, line_no, "EVE line is not a JSON object", raw_sha))
            continue
        if not isinstance(value.get("event_type"), str) or not value["event_type"]:
            failures.append(ParseFailure(source, line_no, "EVE line has no event_type", raw_sha))
            continue
        lines.append(EveLine(source, line_no, start_offset, raw_sha, value))
    return EveReadResult(source=source, lines=tuple(lines), parse_failures=tuple(failures), total_lines=len(raw_lines))


def read_eve_text(text: str, *, source: str = "<memory>") -> EveReadResult:
    return read_eve_bytes(text.encode("utf-8"), source=source)


def read_eve(path: Path) -> EveReadResult:
    path = Path(path)
    return read_eve_bytes(path.read_bytes(), source=str(path))
