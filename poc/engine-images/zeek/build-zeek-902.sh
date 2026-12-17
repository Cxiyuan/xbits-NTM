#!/usr/bin/env bash
# Build the self-contained xbits-zeek:9.0.2 image from the repository tree.
# CI uses the GitHub Actions OCI release workflow; this script is a developer
# convenience and consumes the same pinned public source definition.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VERSION=9.0.2
SHA=6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a
URL="https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz"
REVISION="98e0626d6dd9cc2169adce66628d49f88e523cc5"
PLUGIN_VERSION="$(tr -d '[:space:]' < "$ROOT/poc/zeek-plugin-xbits-logwriter/VERSION")"
python3 "$ROOT/scripts/ci/verify_zeek_site.py" --pre-build
docker build \
  --build-arg VERSION="$VERSION" \
  --build-arg REVISION="$REVISION" \
  --build-arg SOURCE_SHA256="$SHA" \
  --build-arg SOURCE_URL="$URL" \
  --build-arg BUILT_AT="$BUILT_AT" \
  --build-arg PLUGIN_VERSION="$PLUGIN_VERSION" \
  -f "$ROOT/poc/engine-images/zeek/Dockerfile.zeek-902" \
  -t xbits-zeek:9.0.2 \
  "$ROOT"
docker image inspect --format '{{.Id}}' xbits-zeek:9.0.2
