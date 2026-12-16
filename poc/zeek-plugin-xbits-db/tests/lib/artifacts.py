"""Helpers to locate PR-1 formal artifacts or an explicitly supplied overlay.

No host-private input paths are probed.  Resolution order is:
1. XBITS_DB_OVERLAY_JSON env path (local/operator supplied; OSError-safe);
2. repository PR-1 formal artifact paths only.
When neither exists, callers run fail-closed strict-check assertions instead
of depending on a host-only overlay file; no schema/algorithm is copied.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = TESTS_DIR / "tools"
REPO_ROOT = Path(__file__).resolve().parents[4]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import validate_coverage  # noqa: E402

OVERLAY_CANDIDATES = (
    "src/xbits_ntm/db/field_overlay_v0.7_r4.json",
    "poc/zeek-site/field-coverage-db-v0.7-r4.json",
)
V0_3_4_JSON_SHA256 = "dc60f67e9dd60722eebf6c06b087c7b2c43b2a7ccedab1d2554e51941f3f1566"
V0_3_4_MD_SHA256 = "aa1947b57c45e66decc30918b7bbf66b56937ef3e4b7c6ce3decc4283edb1c09"


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def find_overlay_path() -> Path | None:
    env_path = os.environ.get("XBITS_DB_OVERLAY_JSON", "").strip()
    if env_path:
        path = Path(env_path)
        if _safe_is_file(path):
            return path
    for relative in OVERLAY_CANDIDATES:
        path = REPO_ROOT / relative
        if _safe_is_file(path):
            return path
    return None


def load_overlay() -> tuple[Path | None, dict[str, Any] | None]:
    path = find_overlay_path()
    if path is None:
        return None, None
    return path, json.loads(path.read_text(encoding="utf-8"))


def field_index(overlay: dict[str, Any]) -> dict[str, dict[str, Any]]:
    protocols, _ = validate_coverage.extract_overlay_fields(overlay)
    out: dict[str, dict[str, Any]] = {}
    for entries in protocols.values():
        for entry in entries:
            name = entry.get("canonical_name")
            if name:
                out[str(name)] = entry
    return out


def computed_protocol_fields(overlay: dict[str, Any]) -> dict[str, list[str]]:
    protocols, _ = validate_coverage.extract_overlay_fields(overlay)
    return {
        proto: [str(e.get("canonical_name")) for e in entries if e.get("canonical_name")]
        for proto, entries in protocols.items()
    }
