"""Load frozen item 63 schemas from the repository fixture archive."""

from __future__ import annotations

import json
import tarfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests/fixtures/item63-contracts-v0.6.2.tar.gz"
ARCHIVE_ROOT = "item63-contracts-v0.6.2"


@lru_cache(maxsize=None)
def member_bytes(name: str) -> bytes:
    with tarfile.open(ARCHIVE, mode="r:gz") as archive:
        member = archive.extractfile(f"{ARCHIVE_ROOT}/{name}")
        if member is None:
            raise AssertionError(f"contract archive is missing {name}")
        return member.read()


@lru_cache(maxsize=None)
def member_json(name: str) -> dict[str, Any]:
    value = json.loads(member_bytes(name).decode("utf-8"))
    if not isinstance(value, dict):
        raise AssertionError(f"contract archive member {name} is not a JSON object")
    return value


@lru_cache(maxsize=None)
def event_schema() -> dict[str, Any]:
    return member_json("security-event-v1.schema.json")


@lru_cache(maxsize=None)
def event_validator() -> Draft202012Validator:
    return Draft202012Validator(event_schema(), format_checker=FormatChecker())


@lru_cache(maxsize=None)
def module_validator() -> Draft202012Validator:
    return Draft202012Validator(member_json("module-objects-v1.schema.json"), format_checker=FormatChecker())


@lru_cache(maxsize=None)
def evidence_ref_validator() -> Draft202012Validator:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "#/$defs/evidenceRef",
        "$defs": event_schema()["$defs"],
    }
    return Draft202012Validator(schema, format_checker=FormatChecker())
