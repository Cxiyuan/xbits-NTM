#!/usr/bin/env bash
# Build the fixed xbits-ndpi:6.0.0 image from the repository tree (local only).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VERSION=6.0.0
EXPORTER_VERSION=0.1.0
docker build --network=host \
  --build-arg VERSION="$VERSION" \
  --build-arg EXPORTER_VERSION="$EXPORTER_VERSION" \
  --build-arg BUILT_AT="$BUILT_AT" \
  -f "$ROOT/poc/engine-images/ndpi/Dockerfile.ndpi-exporter" \
  -t xbits-ndpi:6.0.0 \
  -t xbits-ndpi:6.0.0-exporter \
  "$ROOT"
docker image inspect --format '{{.Id}}' xbits-ndpi:6.0.0
