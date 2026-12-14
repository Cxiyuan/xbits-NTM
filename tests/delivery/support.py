"""Shared frozen-contract fixture and deterministic event helpers."""

from __future__ import annotations

import json
import tarfile
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, load_contract_bundle


ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"


class ContractFixture:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-delivery-contract-")
        root = Path(self._temporary.name)
        with tarfile.open(FIXTURES / "item63-contracts-v0.6.1.tar.gz", mode="r:gz") as archive:
            archive.extractall(root, filter="data")
        self.bundle = load_contract_bundle(root / "item63-contracts-v0.6.1", expected_pin=DEFAULT_CONTRACT_PIN_PATH)
        records = {record.logical_name: record.sha256 for record in self.bundle.records}
        self.provenance = {
            "reason_registry_version": "xbits.reason-codes/" + self.bundle.registries["reason"]["registry_version"],
            "field_registry_version": "xbits.field-registry/" + self.bundle.registries["field"]["registry_version"],
            "rule_set_id": None,
            "enabled_list_sha256": None,
            "load_set_sha256": None,
            "effective_at": None,
            "ca_bundle_date": None,
            "risk_bitmap_version": "delivery-test-v1",
            "model_version": "delivery-test-v1",
            "reason_registry_sha256": records["reason-codes-v1.json"],
            "field_registry_sha256": records["field-registry-v1.json"],
        }
        self.event_validator = Draft202012Validator(self.bundle.schemas["event"])
        self.module_validator = Draft202012Validator(self.bundle.schemas["module_objects"])

    def close(self) -> None:
        self._temporary.cleanup()


class AdvancingClock:
    def __init__(self) -> None:
        self.current = datetime(2026, 12, 14, 0, 0, 0, tzinfo=timezone.utc)
        self.sleeps: list[float] = []

    def now_utc(self) -> str:
        value = self.current.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        self.current += timedelta(microseconds=1)
        return value

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


def make_event(
    *,
    event_id: str | None = None,
    confidence: str = "A",
    finding_conclusion: str = "FALSE",
) -> dict[str, Any]:
    event_id = event_id or str(uuid.uuid4())
    return {
        "schema": "xbits.security.event/v1",
        "event_id": event_id,
        "event_kind": "derived_finding",
        "producer": {
            "engine": "platform",
            "engine_version": "platform-1.0.0",
            "instance_id": "platform-1",
            "binary_sha256": "b" * 64,
            "config_sha256": "c" * 64,
        },
        "observed_at": {
            "start": "2026-12-14T00:00:00.000001Z",
            "end": "2026-12-14T00:00:00.000002Z",
            "utc": "2026-12-14T00:00:00.000003Z",
            "monotonic_ns": 1,
            "clock_offset_ms": 0,
            "precision": "microsecond",
        },
        "correlation": None,
        "fields": {},
        "finding": {
            "rule_id": "rule-delivery-1",
            "sid": 2000001,
            "rev": 1,
            "conclusion": finding_conclusion,
            "reason_code": None,
            "missing_fields": [],
            "confidence": confidence if finding_conclusion in {"TRUE", "FALSE"} else None,
            "granularity": "flow",
            "track": "flow",
            "granule_id": None,
            "suppressed_by": None,
        },
        "evidence_key": {
            "run_marker": "offline-m1-20261214",
            "community_id": "1:delivery",
            "cid_seed": 4919,
            "direction": "client_to_server",
            "flow_time": {
                "start": "2026-12-14T00:00:00.000001Z",
                "end": "2026-12-14T00:00:00.000002Z",
            },
            "local_flow_id": "delivery-flow-1",
        },
        "evidence_ref": None,
        "provenance": copy_provenance(),
        "health": {
            "loss_domain": "none",
            "loss_window_pct": 0,
            "engine_state": "RUNNING",
            "clock_state": "ok",
            "evidence_status": "not_applicable",
            "reason_codes": [],
        },
        "raw_ref": {
            "source_path": "/var/log/platform/events.jsonl",
            "record_line": 1,
            "byte_offset": 0,
            "raw_sha256": "d" * 64,
            "rotation_id": None,
            "rotation_state": "not_rotated",
        },
    }


_PROVENANCE: dict[str, Any] | None = None


def copy_provenance() -> dict[str, Any]:
    if _PROVENANCE is None:
        raise RuntimeError("provenance not initialized")
    return dict(_PROVENANCE)


def init_provenance(value: dict[str, Any]) -> None:
    global _PROVENANCE
    _PROVENANCE = dict(value)
