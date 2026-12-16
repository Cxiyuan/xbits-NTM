"""Helpers to locate PR-1 formal artifacts or the frozen v0.3.3 advisory overlay.

No fallback to older v0.3/v0.3.2 (127/90/37 or superseded 130/90/40 copies).
The local advisory v0.3.3 file is used only when present in the controller
workspace; repo PR-1 formal artifacts take precedence and are never copied.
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
LOCAL_ADVISORY_CANDIDATES = (
    Path("/root/xbits-notes/s1-phase2/db-five-protocol-fields-overlay-v0.3.3.json"),
)
V0_3_3_JSON_SHA256 = "af77a1c09c781d22029e8805d9c6904656d99191b82b06ecce994060ce917d9b"
V0_3_3_MD_SHA256 = "49281371655ecac6457bbbb54a247a6e7de1d4715636ad8abc0cb53b9250dc8e"
V0_3_3_MD_PATH = Path(
    "/root/xbits-notes/s1-phase2/db-five-protocol-fields-overlay-v0.3.3.md"
)


def find_overlay_path() -> Path | None:
    env_path = os.environ.get("XBITS_DB_OVERLAY_JSON", "").strip()
    if env_path:
        path = Path(env_path)
        if path.is_file():
            return path
    for relative in OVERLAY_CANDIDATES:
        path = REPO_ROOT / relative
        if path.is_file():
            return path
    for candidate in LOCAL_ADVISORY_CANDIDATES:
        if candidate.is_file():
            return candidate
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
