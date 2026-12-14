"""Parse Suricata EVE stats records and stats.log snapshots."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .types import ParseFailure, StatsReadResult, StatsSnapshot, sha256_text, utc_microseconds

_STATS_LOG_LINE_RE = re.compile(r"^\s*(?P<counter>[A-Za-z0-9_.]+)\s*\|\s*(?P<scope>[^|]+?)\s*\|\s*(?P<value>.+?)\s*$")


def _flatten(value: Any, prefix: str = "") -> dict[str, int]:
    counters: dict[str, int] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            counters.update(_flatten(item, name))
    elif isinstance(value, bool):
        counters[prefix] = int(value)
    elif isinstance(value, int):
        counters[prefix] = value
    elif isinstance(value, float) and value.is_integer():
        counters[prefix] = int(value)
    elif isinstance(value, str) and value.strip().lstrip("-").isdigit():
        counters[prefix] = int(value.strip())
    return counters


def _parse_eve_stats(text: str, source: str) -> StatsReadResult:
    snapshots: list[StatsSnapshot] = []
    failures: list[ParseFailure] = []
    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            value = json.loads(stripped)
        except json.JSONDecodeError as exc:
            failures.append(ParseFailure(source, line_no, f"invalid JSON: {exc}", sha256_text(stripped)))
            continue
        if not isinstance(value, dict) or value.get("event_type") != "stats" or not isinstance(value.get("stats"), dict):
            failures.append(ParseFailure(source, line_no, "JSON line is not a Suricata stats event", sha256_text(stripped)))
            continue
        timestamp = value.get("timestamp")
        try:
            normalized = utc_microseconds(timestamp) if isinstance(timestamp, str) else None
        except ValueError as exc:
            failures.append(ParseFailure(source, line_no, str(exc), sha256_text(stripped)))
            continue
        snapshots.append(StatsSnapshot(source=source, timestamp=normalized, counters=_flatten(value["stats"])))
    return StatsReadResult(tuple(snapshots), tuple(failures), len(lines))


def _parse_stats_log(text: str, source: str) -> StatsReadResult:
    snapshots: list[StatsSnapshot] = []
    failures: list[ParseFailure] = []
    counters: dict[str, int] = {}
    timestamp: str | None = None
    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("Date:"):
            if counters:
                snapshots.append(StatsSnapshot(source=source, timestamp=timestamp, counters=counters))
                counters = {}
            raw_timestamp = stripped.split(":", 1)[1].strip().split(" (", 1)[0].strip()
            # Suricata stats.log uses a local-style date; keep the raw text rather
            # than pretending it is a contract UTC microsecond timestamp.
            timestamp = raw_timestamp
            continue
        if stripped.startswith("Counter") and "Value" in stripped:
            continue
        if set(stripped) <= {"-"}:
            continue
        match = _STATS_LOG_LINE_RE.match(stripped)
        if match is None:
            failures.append(
                ParseFailure(
                    source,
                    line_no,
                    f"stats.log row does not match 'counter | scope | value': {stripped!r}",
                    sha256_text(stripped),
                )
            )
            continue
        name = match.group("counter").strip()
        value_text = match.group("value").strip()
        if not value_text.lstrip("-").isdigit():
            failures.append(ParseFailure(source, line_no, f"counter {name} has non-integer value {value_text!r}", sha256_text(stripped)))
            continue
        counters[name] = int(value_text)
    if counters:
        snapshots.append(StatsSnapshot(source=source, timestamp=timestamp, counters=counters))
    return StatsReadResult(tuple(snapshots), tuple(failures), len(lines))


def parse_stats_text(text: str, *, source: str = "<memory>") -> StatsReadResult:
    nonempty = [line for line in text.splitlines() if line.strip()]
    if nonempty and nonempty[0].lstrip().startswith("{"):
        return _parse_eve_stats(text, source)
    return _parse_stats_log(text, source)


def read_stats(path: Path) -> StatsReadResult:
    path = Path(path)
    return parse_stats_text(path.read_text(encoding="utf-8"), source=str(path))
