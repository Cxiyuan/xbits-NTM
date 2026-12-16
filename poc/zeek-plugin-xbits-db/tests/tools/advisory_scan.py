#!/usr/bin/env python3
"""Explicitly advisory pre-PR-1 scanner (NOT a release gate).

Scans the plugin tests tree with the limited pattern/sentinel scanner and
reports status:
- ``fail`` (exit 1) if hygiene/secret-pattern/sentinel findings exist;
- ``pending_pr1_artifacts`` (exit 2) when any PR-1 A input is missing/empty,
  so the advisory run can never masquerade as a green release gate;
- ``advisory_scan_clean_pr1_present`` (exit 0, gate=false) only when the tests
  tree scan is clean and all four PR-1 A inputs exist (still not a release
  gate; run db_contract_check.py for strict fail-closed validation).

Limitations: pattern/signature + explicit test-only sentinel prefix matching
only; it does not prove absence of arbitrary raw SQL/RESP/real engine output
that lacks sentinel markers. Real acceptance/release gates are owned by
PR-1/PR-6 and the operations verifier.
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

import db_contract_check  # noqa: E402
import secret_scan  # noqa: E402

DEFAULT_ROOT = _TOOLS_DIR.parents[3]


def run_advisory(
    root: Path,
    paths: list[str] | None = None,
    *,
    overlay: Path | None = None,
    coverage: Path | None = None,
    schema: Path | None = None,
    algorithms: Path | None = None,
) -> dict[str, Any]:
    scan_report = secret_scan.scan_paths(
        root, paths if paths is not None else list(secret_scan.DEFAULT_PATHS)
    )
    resolved = {
        "overlay": overlay if overlay is not None else root / db_contract_check.REQUIRED_PR1_PATHS["overlay"],
        "schema": schema if schema is not None else root / db_contract_check.REQUIRED_PR1_PATHS["schema"],
        "algorithms": algorithms if algorithms is not None else root / db_contract_check.REQUIRED_PR1_PATHS["algorithms"],
        "coverage": coverage if coverage is not None else root / db_contract_check.REQUIRED_PR1_PATHS["coverage"],
    }
    missing_or_invalid: list[str] = []
    for label, path in resolved.items():
        if not path.is_file() or path.stat().st_size == 0:
            missing_or_invalid.append(label)
    if scan_report["findings"]:
        status = "fail"
        exit_code = 1
    elif missing_or_invalid:
        status = "pending_pr1_artifacts"
        exit_code = 2
    else:
        status = "advisory_scan_clean_pr1_present"
        exit_code = 0
    return {
        "schema": "xbits.db-tests-advisory-scan-report/v1",
        "tool_kind": "advisory_not_release_gate",
        "gate": False,
        "status": status,
        "exit_code": exit_code,
        "pending_pr1_artifacts": missing_or_invalid,
        "scan": scan_report,
        "notes": (
            "Advisory only; not a release gate. Pattern/sentinel scanner cannot prove "
            "absence of arbitrary raw SQL/RESP without sentinel markers. Use "
            "db_contract_check.py for strict fail-closed PR-1 A-input validation."
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Advisory pre-PR-1 tests-tree scan (pending exit 2 until PR-1 artifacts exist; NOT a release gate)"
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--paths", nargs="+", default=list(secret_scan.DEFAULT_PATHS))
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--schema", type=Path)
    parser.add_argument("--algorithms", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run_advisory(
        args.root,
        args.paths,
        overlay=args.overlay,
        coverage=args.coverage,
        schema=args.schema,
        algorithms=args.algorithms,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"advisory-scan: {report['status']} "
            f"(advisory only, gate=false; pending PR-1: {report['pending_pr1_artifacts']}; "
            f"scan findings: {len(report['scan']['findings'])})"
        )
        for finding in report["scan"]["findings"]:
            print(f"  - [{finding['kind']}] {finding['path']}: {finding['message']}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
