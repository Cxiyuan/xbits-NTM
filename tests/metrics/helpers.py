from __future__ import annotations

import copy
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests" / "fixtures" / "item63-contracts-v0.6.2.tar.gz"
OFFLINE_MANIFEST = ROOT / "tests" / "fixtures" / "run-manifest-offline.json"

_BUNDLE: Path | None = None
_ADAPTER: Any = None


def contract_bundle() -> Path:
    global _BUNDLE
    if _BUNDLE is None:
        temporary = Path(tempfile.mkdtemp(prefix="item63-metrics-contracts-"))
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(temporary)
        _BUNDLE = temporary / "item63-contracts-v0.6.2"
    return _BUNDLE


def adapter() -> Any:
    global _ADAPTER
    if _ADAPTER is None:
        from xbits_ntm.metrics.adapter import FrozenContractAdapter

        _ADAPTER = FrozenContractAdapter.from_bundle(contract_bundle())
    return _ADAPTER


def provenance() -> Any:
    return adapter().provenance


def manifest() -> dict[str, Any]:
    return json.loads(OFFLINE_MANIFEST.read_text(encoding="utf-8"))


def series() -> Any:
    from xbits_ntm.metrics.snapshots import build_deterministic_series

    return build_deterministic_series(run_marker="run-1", epoch=1, provenance=provenance())


def injection() -> Any:
    from xbits_ntm.metrics.snapshots import build_injection_comparison

    return build_injection_comparison(run_marker="run-1", epoch=1, provenance=provenance())


def frozen_metrics_stream_validation(documents: Iterable[dict[str, Any]]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="item63-metrics-stream-") as temporary:
        path = Path(temporary) / "metrics-stream.json"
        path.write_text(json.dumps(list(documents), indent=2) + "\n", encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(contract_bundle() / "contract-validator.py"),
                "--metrics-stream",
                str(path),
                "--json",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        raise AssertionError(f"frozen validator rejected the stream: {result.stdout} {result.stderr}")
    return json.loads(result.stdout)


def frozen_metrics_validation(document: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="item63-metrics-") as temporary:
        path = Path(temporary) / "metrics.json"
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(contract_bundle() / "contract-validator.py"),
                "--metrics",
                str(path),
                "--json",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        raise AssertionError(f"frozen validator rejected the snapshot: {result.stdout} {result.stderr}")
    return json.loads(result.stdout)


def clone(document: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(document)
