#!/bin/sh
# Bounded readiness probe for the capture gateway management API.
#
# This only polls the existing GET /readyz endpoint (registered in
# poc/capture-gateway/internal/api/server.go); it adds no field and no route.
# The default listen address is the deploy/config.example.json default
# 127.0.0.1:8081; override XBITS_CAPTURE_GATEWAY_READY_URL when the management
# listen address differs.
#
# Usage (systemd ExecStartPost or by hand):
#   xbits-capture-gateway-ready.sh
# Exit 0 when /readyz answered 200 before the deadline, 1 otherwise.
set -eu

url="${XBITS_CAPTURE_GATEWAY_READY_URL:-http://127.0.0.1:8081/readyz}"
timeout="${XBITS_CAPTURE_GATEWAY_READY_TIMEOUT:-15}"
deadline=$(( $(date +%s) + timeout ))

while :; do
    if python3 - "$url" <<'PY'
import sys
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=2) as response:
        sys.exit(0 if response.status == 200 else 1)
except Exception:
    sys.exit(1)
PY
    then
        exit 0
    fi
    [ "$(date +%s)" -lt "$deadline" ] || break
    sleep 1
done

echo "capture gateway /readyz did not report ready within ${timeout}s (${url})" >&2
exit 1
