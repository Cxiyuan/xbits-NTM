"""Load frozen item 63 contract bytes from the repository fixture archive."""

from __future__ import annotations

import json
import tarfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from xbits_ntm.suricata import ContractIdentity, contract_identity_from_bytes

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests/fixtures/item63-contracts-v0.6.1.tar.gz"
ARCHIVE_ROOT = "item63-contracts-v0.6.1"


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
def contract_identity() -> ContractIdentity:
    return contract_identity_from_bytes(
        member_bytes("field-registry-v1.json"),
        member_bytes("reason-codes-v1.json"),
        member_bytes("module-objects-v1.schema.json"),
    )
