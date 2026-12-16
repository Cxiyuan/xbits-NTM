#!/usr/bin/env python3
"""Offline release gate wrapper for xbits-db fixtures/scripts.

Runs:
1. narrow secret/redaction/binary/pcap scan over poc/zeek-plugin-xbits-db and
   scripts/db (see secret_scan.py);
2. PR-1 coverage/schema/algorithms validation when artifacts are present or
   explicitly supplied (no schema/algorithm duplication);
3. repo-health compatible file hygiene checks for the scanned paths.

Exit code 0 only when every executed gate passes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from secret_scan import DEFAULT_PATHS, scan_paths  # noqa: E402
from validate_coverage import validate_artifacts  # noqa: E402


def _discover_first(root: Path, candidates: list[str]) -> Path | None:
    for relative in candidates:
        path = root / relative
        if path.is_file():
            return path
    return None


def run_gate(
    root: Path,
    paths: list[str],
    *,
    overlay: Path | None = None,
    coverage: Path | None = None,
    schema: Path | None = None,
    algorithms: Path | None = None,
    baseline: Path | None = None,
    strict_structured: bool = False,
    expect_pr1_artifacts: bool = False,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    secret_report = scan_paths(root, paths)
    findings.extend(secret_report["findings"])

    if overlay is None:
        discovered_overlay = _discover_first(
            root,
            [
                "src/xbits_ntm/db/field_overlay_v0.7_r4.json",
                "poc/zeek-site/field-coverage-db-v0.7-r4.json",
            ],
        )
    else:
        discovered_overlay = overlay
    discovered_coverage = coverage
    if discovered_coverage is None:
        discovered_coverage = _discover_first(
            root,
            [
                "poc/zeek-site/field-coverage-db-v0.7-r4.json",
            ],
        )
        # Avoid treating an effective catalog as coverage if same file.
        if discovered_coverage == discovered_overlay:
            discovered_coverage = None
    discovered_schema = schema
    if discovered_schema is None:
        discovered_schema = _discover_first(
            root,
            [
                "src/xbits_ntm/db/db_observation_v1.schema.json",
            ],
        )
    discovered_algorithms = algorithms
    if discovered_algorithms is None:
        discovered_algorithms = _discover_first(
            root,
            [
                "src/xbits_ntm/db/db_algorithms_v1.json",
            ],
        )
    discovered_baseline = baseline
    if discovered_baseline is None:
        discovered_baseline = _discover_first(
            root,
            [
                "src/xbits_ntm/db/field_catalog_v0.7.json",
            ],
        )

    dependency_pending: list[str] = []
    artifacts_present = any(
        item is not None
        for item in (
            discovered_overlay,
            discovered_coverage,
            discovered_schema,
            discovered_algorithms,
        )
    )
    if discovered_overlay is None:
        dependency_pending.append("PR-1 src/xbits_ntm/db/field_overlay_v0.7_r4.json (not yet landed)")
    if discovered_schema is None:
        dependency_pending.append("PR-1 src/xbits_ntm/db/db_observation_v1.schema.json (not yet landed)")
    if discovered_algorithms is None:
        dependency_pending.append("PR-1 src/xbits_ntm/db/db_algorithms_v1.json (not yet landed)")
    if discovered_coverage is None:
        dependency_pending.append("PR-1 poc/zeek-site/field-coverage-db-v0.7-r4.json (not yet landed)")

    coverage_report: dict[str, Any] | None = None
    if artifacts_present:
        coverage_report = validate_artifacts(
            overlay=discovered_overlay,
            coverage=discovered_coverage,
            schema_path=discovered_schema,
            algorithms_path=discovered_algorithms,
            baseline=discovered_baseline,
            strict_structured=strict_structured,
            expected_totals=None,
        )
        findings.extend(coverage_report["findings"])
    if expect_pr1_artifacts:
        for item in dependency_pending:
            findings.append(
                {
                    "kind": "pr1_artifact_missing",
                    "message": item,
                }
            )
    return {
        "schema": "xbits.db-release-gate-report/v1",
        "status": "pass" if not findings else "fail",
        "root": str(root.resolve()),
        "paths": paths,
        "secret_scan": secret_report,
        "coverage_validation": coverage_report,
        "dependency_pending": dependency_pending,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline xbits-db secret/redaction/coverage release gate")
    parser.add_argument("--root", type=Path, default=SCRIPT_DIR.parents[1])
    parser.add_argument("--paths", nargs="+", default=list(DEFAULT_PATHS))
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--schema", type=Path)
    parser.add_argument("--algorithms", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--strict-structured", action="store_true")
    parser.add_argument("--expect-pr1-artifacts", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--report", type=Path, help="optional path to write JSON report")
    args = parser.parse_args(argv)
    report = run_gate(
        args.root,
        args.paths,
        overlay=args.overlay,
        coverage=args.coverage,
        schema=args.schema,
        algorithms=args.algorithms,
        baseline=args.baseline,
        strict_structured=args.strict_structured,
        expect_pr1_artifacts=args.expect_pr1_artifacts,
    )
    text = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text + "\n", encoding="utf-8")
    if args.json:
        print(text)
    else:
        secret = report["secret_scan"]
        print(
            f"db-release-gate: {report['status']} "
            f"(secret scan: {secret['scanned_files']} files/{len(secret['findings'])} findings, "
            f"{len(report['findings'])} total findings)"
        )
        for item in report["dependency_pending"]:
            print(f"  dependency: {item}")
        for finding in report["findings"]:
            loc = finding.get("path", "")
            if "line" in finding:
                loc += f":{finding['line']}"
            print(f"  - [{finding['kind']}] {loc}: {finding['message']}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
