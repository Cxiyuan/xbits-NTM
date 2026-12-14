from __future__ import annotations

import importlib.util
import json
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, ContractBundle, load_contract_bundle
from xbits_ntm.ndpi.mapping import EventProvenanceBinding

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests" / "fixtures" / "item63-contracts-v0.6.1.tar.gz"
ARCHIVE_ROOT = "item63-contracts-v0.6.1"
GOLDEN = ROOT / "tests" / "suricata" / "fixtures" / "golden-mapped-eve.json"
RUN_MARKER = "offline-m1-20261214"
CID_SEED = 4919


class ContractFixture:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-normalize-contract-")
        root = Path(self._temporary.name)
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(root, filter="data")
        self.bundle: ContractBundle = load_contract_bundle(
            root / ARCHIVE_ROOT,
            run_self_test=False,
            expected_pin=DEFAULT_CONTRACT_PIN_PATH,
        )
        self.records = {record.logical_name: record.sha256 for record in self.bundle.records}
        self.binding = EventProvenanceBinding(
            reason_registry_version="xbits.reason-codes/"
            + self.bundle.registries["reason"]["registry_version"],
            reason_registry_sha256=self.records["reason-codes-v1.json"],
            field_registry_version="xbits.field-registry/"
            + self.bundle.registries["field"]["registry_version"],
            field_registry_sha256=self.records["field-registry-v1.json"],
            risk_bitmap_version="ndpi-risk-v1",
            model_version="ndpi-model-2026.12",
        )
        self.validator = self._load_contract_validator()

    def _load_contract_validator(self) -> Any:
        path = self.bundle.root / "contract-validator.py"
        spec = importlib.util.spec_from_file_location("item63_normalize_contract_validator", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load contract validator")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.ContractValidator(self.bundle.root)

    def provenance(self) -> dict[str, Any]:
        return {
            "reason_registry_version": "xbits.reason-codes/"
            + self.bundle.registries["reason"]["registry_version"],
            "field_registry_version": "xbits.field-registry/"
            + self.bundle.registries["field"]["registry_version"],
            "rule_set_id": None,
            "enabled_list_sha256": None,
            "load_set_sha256": None,
            "effective_at": None,
            "ca_bundle_date": None,
            "risk_bitmap_version": None,
            "model_version": None,
            "reason_registry_sha256": self.records["reason-codes-v1.json"],
            "field_registry_sha256": self.records["field-registry-v1.json"],
        }

    def close(self) -> None:
        self._temporary.cleanup()


def golden_mapped() -> dict[str, Any]:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def signature_draft() -> dict[str, Any]:
    return golden_mapped()["signature_hits"][0]


def observation_draft() -> dict[str, Any]:
    return golden_mapped()["observations"][0]
