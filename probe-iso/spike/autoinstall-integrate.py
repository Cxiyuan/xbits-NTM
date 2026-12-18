#!/usr/bin/env python3
"""WP0 spike: add the hardware gate and network-answer capture to autoinstall.

The base autoinstall is unattended.  This integration keeps the disk/identity
choices automatic, enables only the supported subiquity network screen, runs
the hardware gate before partitioning, and captures the operator's management
interface/IP plus the inferred listening interface after install.

This is a prototype; the real build must place the referenced spike scripts on
the media and re-run the full installer acceptance.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

import yaml


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    document = yaml.safe_load(args.input.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("autoinstall"), dict):
        raise SystemExit("input is not an autoinstall mapping")
    autoinstall = document["autoinstall"]

    # Only the network screen is interactive.  Storage stays whole-disk and
    # automatic, identity stays built-in, and no account/SSH prompt is shown.
    autoinstall["interactive-sections"] = ["network"]

    early = autoinstall.setdefault("early-commands", [])
    if not isinstance(early, list):
        raise SystemExit("early-commands is not a list")
    gate = "/bin/bash /cdrom/xbits/spike/installer-early-command.sh"
    if gate not in early:
        early.append(gate)

    late = autoinstall.setdefault("late-commands", [])
    if not isinstance(late, list):
        raise SystemExit("late-commands is not a list")
    capture = "/bin/bash /cdrom/xbits/spike/installer-late-capture.sh /target"
    if capture not in late:
        late.append(capture)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        yaml.safe_dump(document, sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    print(f"wrote integrated autoinstall to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
