"""Validate recorder-owned PCAP indexes before they may resolve evidence."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker

from .errors import EvidenceIndexError

SCHEMA_PATH = Path(__file__).with_name("recorder-index-v1.schema.json")


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # pragma: no cover - guarded by unit tests
        raise EvidenceIndexError(f"recorder index schema is invalid: {exc}") from exc
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_index(index: Mapping[str, Any]) -> None:
    errors = sorted(_validator().iter_errors(index), key=lambda error: list(error.path))
    if errors:
        detail = "; ".join(f"{'/'.join(map(str, error.path)) or '$'}: {error.message}" for error in errors[:12])
        raise EvidenceIndexError(f"recorder index fails its schema: {detail}")
    if index.get("producer") != "recorder":
        raise EvidenceIndexError("recorder index producer must be 'recorder'")


def load_index(path: Path) -> dict[str, Any]:
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvidenceIndexError(f"cannot read recorder index {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise EvidenceIndexError("recorder index must be a JSON object")
    validate_index(value)
    return value
