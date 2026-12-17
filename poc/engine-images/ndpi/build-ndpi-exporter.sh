#!/usr/bin/env bash
# Build the self-contained xbits-ndpi:6.0.0 image from the repository tree.
# CI uses the GitHub Actions OCI release workflow; this script is a developer
# convenience and consumes the same pinned public source definition.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VERSION=6.0.0
EXPORTER_VERSION=0.1.0
docker build \
  --build-arg VERSION="$VERSION" \
  --build-arg EXPORTER_VERSION="$EXPORTER_VERSION" \
  --build-arg BUILT_AT="$BUILT_AT" \
  -f "$ROOT/poc/engine-images/ndpi/Dockerfile.ndpi-exporter" \
  -t xbits-ndpi:6.0.0 \
  -t xbits-ndpi:6.0.0-exporter \
  "$ROOT"
docker image inspect --format '{{.Id}}' xbits-ndpi:6.0.0
