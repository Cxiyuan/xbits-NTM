#!/usr/bin/env python3
"""Strict fail-closed PR-1 A-input contract checker (test-side verifier).

Unlike the advisory pre-PR-1 scanner, this checker never passes by default:
all four PR-1 A inputs must exist as non-empty valid JSON files and validate
structurally plus by independent golden-vector recomputation:

- src/xbits_ntm/db/field_overlay_v0.7_r4.json (or effective catalog)
- src/xbits_ntm/db/db_observation_v1.schema.json
- src/xbits_ntm/db/db_algorithms_v1.json
- poc/zeek-site/field-coverage-db-v0.7-r4.json

Any missing file, directory in place of a file, empty file, invalid JSON,
wrong 130/90/40 totals, missing structured column, duplicate output_location,
pre-encryption whitelist mismatch, db.encrypted leak, planned+verified flag,
unregistered/missing coverage field or golden-vector mismatch fails closed with
a non-zero exit code.  It does not duplicate the overlay/schema/algorithms; it
consumes those artifacts by path and verifies them independently.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_TOOLS_DIR = Path(__file__).resolve().parent
_TESTS_DIR = _TOOLS_DIR.parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import validate_coverage  # noqa: E402

DEFAULT_ROOT = _TOOLS_DIR.parents[3]
REQUIRED_PR1_PATHS = {
    "overlay": "src/xbits_ntm/db/field_overlay_v0.7_r4.json",
    "schema": "src/xbits_ntm/db/db_observation_v1.schema.json",
    "algorithms": "src/xbits_ntm/db/db_algorithms_v1.json",
    "coverage": "poc/zeek-site/field-coverage-db-v0.7-r4.json",
}
BASELINE_PATH = "src/xbits_ntm/db/field_catalog_v0.7.json"
EXPECTED_TOTALS = (130, 90, 40)


def _resolve(root: Path, explicit: Path | None, relative: str) -> Path:
    if explicit is not None:
        return explicit
    return root / relative


def _validate_artifact_file(path: Path, label: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not path.exists():
        findings.append(
            {
                "kind": "pr1_artifact_missing",
                "path": str(path),
                "message": f"required PR-1 artifact {label} is missing",
            }
        )
        return findings
    if not path.is_file():
        findings.append(
            {
                "kind": "pr1_artifact_not_file",
                "path": str(path),
                "message": f"required PR-1 artifact {label} is not a regular file",
            }
        )
        return findings
    size = path.stat().st_size
    if size == 0:
        findings.append(
            {
                "kind": "pr1_artifact_empty",
                "path": str(path),
                "message": f"required PR-1 artifact {label} is empty",
            }
        )
        return findings
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        findings.append(
            {
                "kind": "pr1_artifact_invalid_json",
                "path": str(path),
                "message": f"required PR-1 artifact {label} is invalid JSON: {exc}",
            }
        )
        return findings
    if not isinstance(payload, dict) or not payload:
        findings.append(
            {
                "kind": "pr1_artifact_invalid_structure",
                "path": str(path),
                "message": f"required PR-1 artifact {label} must be a non-empty JSON object",
            }
        )
    return findings


def run_check(
    root: Path,
    *,
    overlay: Path | None = None,
    coverage: Path | None = None,
    schema: Path | None = None,
    algorithms: Path | None = None,
    baseline: Path | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    paths = {
        "overlay": _resolve(root, overlay, REQUIRED_PR1_PATHS["overlay"]),
        "schema": _resolve(root, schema, REQUIRED_PR1_PATHS["schema"]),
        "algorithms": _resolve(root, algorithms, REQUIRED_PR1_PATHS["algorithms"]),
        "coverage": _resolve(root, coverage, REQUIRED_PR1_PATHS["coverage"]),
    }
    baseline_path = baseline if baseline is not None else root / BASELINE_PATH
    findings: list[dict[str, Any]] = []
    for label, path in paths.items():
        findings.extend(_validate_artifact_file(path, label))
    all_ready = not findings
    validation: dict[str, Any] | None = None
    if all_ready:
        validation = validate_coverage.validate_artifacts(
            overlay=paths["overlay"],
            coverage=paths["coverage"],
            schema_path=paths["schema"],
            algorithms_path=paths["algorithms"],
            baseline=baseline_path if baseline_path.is_file() else None,
            strict_structured=True,
            expected_totals=EXPECTED_TOTALS,
        )
        findings.extend(validation["findings"])
    return {
        "schema": "xbits.db-pr1-contract-check-report/v1",
        "status": "pass" if not findings else "fail",
        "root": str(root),
        "artifacts": {label: str(path) for label, path in paths.items()},
        "baseline": str(baseline_path),
        "expected_totals": {
            "fields": EXPECTED_TOTALS[0],
            "must_fields": EXPECTED_TOTALS[1],
            "should_fields": EXPECTED_TOTALS[2],
        },
        "validation": validation,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strict fail-closed PR-1 A-input checker (no default pass, no artifact duplication)"
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--schema", type=Path)
    parser.add_argument("--algorithms", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run_check(
        args.root,
        overlay=args.overlay,
        coverage=args.coverage,
        schema=args.schema,
        algorithms=args.algorithms,
        baseline=args.baseline,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"db-contract-check: {report['status']} "
            f"({len(report['findings'])} findings)"
        )
        for finding in report["findings"]:
            print(
                f"  - [{finding['kind']}] {finding.get('path') or finding.get('field', '')}: "
                f"{finding['message']}"
            )
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
