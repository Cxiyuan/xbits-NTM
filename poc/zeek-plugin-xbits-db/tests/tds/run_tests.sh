#!/usr/bin/env bash
# Local standalone TDS decoder protocol tests (synthetic fixtures plus
# explicit opt-in restricted replay; not real Zeek acceptance evidence).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_ROOT="$(cd "$HERE/../.." && pwd)"

BUILD_DIR="$(mktemp -d /tmp/xbits-tds-test.XXXXXX)"
trap 'rm -rf "$BUILD_DIR"' EXIT
CLI="$BUILD_DIR/tds_cli"
g++ -std=c++20 -O2 -Wall -Wextra -Werror \
  -I"$PLUGIN_ROOT/src" \
  "$PLUGIN_ROOT/src/common/observation.cc" \
  "$PLUGIN_ROOT/src/common/field_catalog.cc" \
  "$PLUGIN_ROOT/src/common/algorithms.cc" \
  "$PLUGIN_ROOT/src/common/sha256.cc" \
  "$PLUGIN_ROOT/src/common/unicode.cc" \
  "$PLUGIN_ROOT/src/common/session.cc" \
  "$PLUGIN_ROOT/src/common/tls_state_machine.cc" \
  "$PLUGIN_ROOT/src/analyzer/decoder.cc" \
  "$PLUGIN_ROOT/src/analyzer/registry.cc" \
  "$PLUGIN_ROOT/src/tds/tds_decoder.cc" \
  "$HERE/tds_cli.cc" \
  -o "$CLI"
TDS_CLI="$CLI" PYTHONDONTWRITEBYTECODE=1 \
  python3 "$HERE/test_tds_protocol.py" -v
