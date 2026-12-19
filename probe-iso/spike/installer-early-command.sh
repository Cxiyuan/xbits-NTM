#!/usr/bin/env bash
# WP0/P1 spike: subiquity early-command wrapper for the hardware gate.
#
# early-commands run before partitioning.  The gate must exit non-zero to stop
# the install before any disk change.
set -euo pipefail

script=""
for candidate in /cdrom/xbits/spike/hardware-check.sh \
    /run/xbits-spike/hardware-check.sh \
    "$(dirname "$0")/hardware-check.sh"; do
    if [ -f "$candidate" ]; then
        script="$candidate"
        break
    fi
done
if [ -z "$script" ]; then
    echo "hardware gate script not found on the install media" >&2
    exit 1
fi

report=/run/xbits-hardware.json
if ! bash "$script" --json >"$report"; then
    cat "$report" >&2 || true
    echo "hardware gate failed; aborting before partitioning" >&2
    exit 1
fi
python3 - "$report" <<'PY' >&2
import json
import pathlib
import sys

document = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print("hardware gate passed:", document.get("cpu_cores"), "cores,", document.get("memory_gib"), "GiB,", document.get("nic_count"), "NICs")
PY
