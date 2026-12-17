#!/usr/bin/env bash
# Local standalone mysql decoder protocol tests (shared xbits::db runtime;
# explicit opt-in restricted replay is never enabled here).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_ROOT="$(cd "$HERE/../.." && pwd)"

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xbits-mysql-test.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT
TEST_BIN="$BUILD_DIR/xbits_mysql_decoder_test"
g++ -std=c++20 -O2 -Wall -Wextra -Werror \
  -I"$PLUGIN_ROOT/src" \
  -I"$PLUGIN_ROOT/src/mysql" \
  "$PLUGIN_ROOT/src/common/observation.cc" \
  "$PLUGIN_ROOT/src/common/field_catalog.cc" \
  "$PLUGIN_ROOT/src/common/algorithms.cc" \
  "$PLUGIN_ROOT/src/common/sha256.cc" \
  "$PLUGIN_ROOT/src/common/unicode.cc" \
  "$PLUGIN_ROOT/src/common/session.cc" \
  "$PLUGIN_ROOT/src/common/tls_state_machine.cc" \
  "$PLUGIN_ROOT/src/analyzer/decoder.cc" \
  "$PLUGIN_ROOT/src/analyzer/registry.cc" \
  "$PLUGIN_ROOT/src/log/emitter.cc" \
  "$PLUGIN_ROOT/src/postgresql/Decoder.cc" \
  "$PLUGIN_ROOT/src/mysql/Decoder.cc" \
  "$PLUGIN_ROOT/src/redis/Decoder.cc" \
  "$HERE/test_decoder.cpp" \
  -o "$TEST_BIN"
"$TEST_BIN"
