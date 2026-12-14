"""Load the frozen field and reason registries used by the adapter projection."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .types import sha256_bytes


@dataclass(frozen=True)
class ContractIdentity:
    reason_registry_version: str
    reason_registry_sha256: str
    field_registry_version: str
    field_registry_sha256: str
    field_registry: Mapping[str, Any]
    reason_registry: Mapping[str, Any]


def contract_identity_from_bytes(field_registry_bytes: bytes, reason_registry_bytes: bytes) -> ContractIdentity:
    field_registry = json.loads(field_registry_bytes.decode("utf-8"))
    reason_registry = json.loads(reason_registry_bytes.decode("utf-8"))
    return ContractIdentity(
        reason_registry_version=str(reason_registry["registry_version"]),
        reason_registry_sha256=sha256_bytes(reason_registry_bytes),
        field_registry_version=str(field_registry["registry_version"]),
        field_registry_sha256=sha256_bytes(field_registry_bytes),
        field_registry=field_registry,
        reason_registry=reason_registry,
    )


def load_contract_identity(root: Path) -> ContractIdentity:
    root = Path(root)
    return contract_identity_from_bytes(
        (root / "field-registry-v1.json").read_bytes(),
        (root / "reason-codes-v1.json").read_bytes(),
    )
