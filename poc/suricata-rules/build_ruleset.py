#!/usr/bin/env python3
"""Build a deterministic xbits Suricata ruleset snapshot."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ruleset_builder import build_ruleset
from ruleset_common import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    RulesetError,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build the deterministic ET Open threat-pool ruleset snapshot."
    )
    parser.add_argument("--source-tarball", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING_PATH)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = build_ruleset(
            args.source_tarball,
            args.output_dir,
            baseline_path=args.baseline,
            policy_path=args.policy,
            mapping_path=args.mapping,
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
