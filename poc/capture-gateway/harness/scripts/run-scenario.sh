#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <manifest.json> <capture-gateway-binary> <evidence-dir>" >&2
  exit 2
fi

manifest="$1"
gateway="$2"
evidence_dir="$3"

if [[ ! -f "$manifest" ]]; then
  echo "manifest does not exist: $manifest" >&2
  exit 2
fi
if [[ ! -x "$gateway" ]]; then
  echo "capture gateway binary is not executable: $gateway" >&2
  exit 2
fi
mkdir -p "$evidence_dir"

if [[ -z "${CAPTURE_GATEWAY_HARNESS_RUNNER:-}" ]]; then
  echo "NOT IMPLEMENTED: P1 isolated harness runner is unavailable; set CAPTURE_GATEWAY_HARNESS_RUNNER. This script will not synthesize a passing result." >&2
  exit 3
fi
if [[ ! -x "$CAPTURE_GATEWAY_HARNESS_RUNNER" ]]; then
  echo "CAPTURE_GATEWAY_HARNESS_RUNNER is not executable: $CAPTURE_GATEWAY_HARNESS_RUNNER" >&2
  exit 2
fi

exec "$CAPTURE_GATEWAY_HARNESS_RUNNER" \
  --manifest "$manifest" \
  --gateway "$gateway" \
  --evidence-dir "$evidence_dir"
