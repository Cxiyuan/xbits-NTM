"""Validator adapter bound to a frozen item 63 contract bundle."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .errors import MetricsValidationError
from .model import MetricsProvenance
from .validation import validate_metrics, validate_metrics_stream


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MetricsValidationError("SCHEMA-METRICS", f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise MetricsValidationError("SCHEMA-METRICS", f"{path} must contain an object")
    return value


@dataclass(frozen=True)
class FrozenContractAdapter:
    bundle_dir: Path
    metrics_schema: Mapping[str, Any]
    runtime_registry: Mapping[str, Any]
    invariants: Mapping[str, Any]
    provenance: MetricsProvenance
    metrics_schema_sha256: str

    @classmethod
    def from_bundle(cls, bundle_dir: Path | str) -> "FrozenContractAdapter":
        root = Path(bundle_dir)
        schema_path = root / "security-metrics-v1.schema.json"
        runtime_path = root / "runtime-reason-codes-v1.json"
        invariants_path = root / "contract-invariants-v1.json"
        schema = _load(schema_path)
        runtime = _load(runtime_path)
        invariants = _load(invariants_path)
        provenance = MetricsProvenance(
            metric_registry_version=f"xbits.runtime-reason-codes/{runtime['registry_version']}",
            metric_registry_sha256=_sha256(runtime_path),
            contract_invariants_version=str(invariants["version"]),
            contract_invariants_sha256=_sha256(invariants_path),
        )
        return cls(
            bundle_dir=root,
            metrics_schema=schema,
            runtime_registry=runtime,
            invariants=invariants,
            provenance=provenance,
            metrics_schema_sha256=_sha256(schema_path),
        )

    def validate(self, metrics: Any) -> None:
        validate_metrics(
            metrics,
            schema=self.metrics_schema,
            runtime_registry=self.runtime_registry,
            expected_provenance=self.provenance,
        )

    def validate_stream(self, metrics: Iterable[Any]) -> None:
        validate_metrics_stream(
            metrics,
            schema=self.metrics_schema,
            runtime_registry=self.runtime_registry,
            expected_provenance=self.provenance,
        )

    def versions(self) -> dict[str, str]:
        return {
            "metric_registry_version": self.provenance.metric_registry_version,
            "contract_invariants_version": self.provenance.contract_invariants_version,
            "metrics_schema_sha256": self.metrics_schema_sha256,
        }
