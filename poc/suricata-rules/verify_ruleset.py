#!/usr/bin/env python3
"""Verify a built xbits Suricata ruleset snapshot."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ruleset_common import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    RulesetError,
)
from ruleset_verifier import verify_ruleset


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify package integrity, ledgers, event type files, and optional source rebuild."
    )
    parser.add_argument("--package-dir", required=True, type=Path)
    parser.add_argument("--source-tarball", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING_PATH)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = verify_ruleset(
            args.package_dir,
            reference_baseline_path=args.baseline,
            reference_policy_path=args.policy,
            reference_mapping_path=args.mapping,
            source_tarball_path=args.source_tarball,
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
