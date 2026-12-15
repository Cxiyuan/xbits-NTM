"""Shared frozen-contract fixture helpers for nDPI tests."""

from __future__ import annotations

import copy
import importlib.util
import json
import tarfile
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, load_contract_bundle
from xbits_ntm.ndpi.mapping import EventProvenanceBinding
from xbits_ntm.normalize.normalizer import Normalizer


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
NDPI_FIXTURES = ROOT / "tests" / "ndpi" / "fixtures"


class ContractFixture:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-ndpi-contract-")
        root = Path(self._temporary.name)
        with tarfile.open(FIXTURES / "item63-contracts-v0.6.1.tar.gz", mode="r:gz") as archive:
            archive.extractall(root, filter="data")
        self.bundle = load_contract_bundle(root / "item63-contracts-v0.6.1", expected_pin=DEFAULT_CONTRACT_PIN_PATH)
        records = {record.logical_name: record.sha256 for record in self.bundle.records}
        self.binding = EventProvenanceBinding(
            reason_registry_version="xbits.reason-codes/" + self.bundle.registries["reason"]["registry_version"],
            reason_registry_sha256=records["reason-codes-v1.json"],
            field_registry_version="xbits.field-registry/" + self.bundle.registries["field"]["registry_version"],
            field_registry_sha256=records["field-registry-v1.json"],
            risk_bitmap_version="ndpi-risk-v1",
            model_version="ndpi-model-2026.12",
        )
        event_schema = copy.deepcopy(self.bundle.schemas["event"])
        Normalizer._apply_z8_schema_overlay(event_schema)
        self.event_validator = Draft202012Validator(event_schema)
        self.module_validator = Draft202012Validator(self.bundle.schemas["module_objects"])
        self.contract_validator = self._load_contract_validator()

    def _load_contract_validator(self):
        spec = importlib.util.spec_from_file_location(
            "item63_ndpi_contract_validator", self.bundle.root / "contract-validator.py"
        )
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load contract validator")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.ContractValidator(self.bundle.root)

    def close(self) -> None:
        self._temporary.cleanup()


def fixture_lines() -> list[str]:
    return [
        line
        for line in (NDPI_FIXTURES / "exporter-basic.jsonl").read_text(encoding="utf-8").splitlines()
        if line
    ]


def fixture_payloads() -> list[dict]:
    return [json.loads(line) for line in fixture_lines()]
