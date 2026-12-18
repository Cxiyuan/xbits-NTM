#!/bin/bash
# Verify an installed offline xbits probe.
#
# Read-only: checks the offline payload checksums, the loaded engine image IDs,
# the installed unit/config files and then runs the shared deployment preflight.
# Safe to run at any time; it never creates, moves or enables anything.
set -u
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

INSTALL_ROOT=/opt/xbits-ntm
STATE=/var/lib/xbits-ntm/installer
CONFIG_ROOT=/etc/xbits-ntm
EXPECTED_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
failures=0

fail() {
    failures=$((failures + 1))
    printf 'FAIL %s\n' "$*" >&2
}
pass() {
    printf 'PASS %s\n' "$*"
}

check_payload() {
    if [ ! -f "$STATE/SHA256SUMS" ]; then
        fail "payload checksum file $STATE/SHA256SUMS is missing"
        return
    fi
    if (cd "$STATE" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
        pass "offline payload checksums"
    else
        fail "offline payload checksum verification failed"
    fi
}

check_images() {
    local inventory="$INSTALL_ROOT/capture-gateway/engine-images.json"
    [ -f "$inventory" ] || {
        fail "image inventory $inventory is missing"
        return
    }
    local engine tag expected actual
    while IFS=$'\t' read -r engine tag expected; do
        [ -n "$engine" ] || continue
        if ! actual="$(docker image inspect --format '{{.Id}}' "$tag" 2>/dev/null)"; then
            fail "$engine image $tag is not loaded"
            continue
        fi
        if [ "$actual" = "$expected" ]; then
            pass "$engine image $tag id $actual"
        else
            fail "$engine image $tag id $actual differs from $expected"
        fi
    done < <(python3 - "$inventory" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)
for entry in document.get("images", []):
    if entry.get("engine") in ("suricata", "zeek", "ndpi"):
        print(f"{entry['engine']}\t{entry.get('image')}\t{entry.get('image_id')}")
PY
)
}

check_installation() {
    local unit
    for unit in capture-gateway.service xbits-kafka-connector-gateway.service \
        xbits-engines.service xbits-preflight.service xbits-probe-firstboot.service; do
        if [ -f "/etc/systemd/system/$unit" ]; then
            pass "unit $unit"
        else
            fail "unit $unit is missing"
        fi
    done
    local file
    for file in "$CONFIG_ROOT/capture-gateway/config.json" \
        "$CONFIG_ROOT/connector-gateway/config.json" \
        "$CONFIG_ROOT/capture-gateway/engines.env" \
        "$INSTALL_ROOT/bin/xbits-deploy-preflight.sh" \
        "$INSTALL_ROOT/capture-gateway/bin/capture-gateway" \
        "$INSTALL_ROOT/connector-gateway/bin/xbits-kafka-connector-gateway"; do
        if [ -e "$file" ]; then
            pass "file $file"
        else
            fail "file $file is missing"
        fi
    done
    local mode
    mode="$(stat -c '%a' "$CONFIG_ROOT/capture-gateway/engines.env" 2>/dev/null || echo '?')"
    if [ "$mode" = "600" ]; then
        pass "engines.env mode 600"
    else
        fail "engines.env mode is $mode, expected 600"
    fi
}

run_preflight() {
    local output rc=0
    output="$(env -i PATH="$EXPECTED_PATH" LC_ALL=C \
        "$INSTALL_ROOT/bin/xbits-deploy-preflight.sh" --all 2>&1)" || rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "deployment preflight --all"
    else
        fail "deployment preflight --all failed"
        printf '%s\n' "$output" | sed 's/^/  /' >&2
    fi
}

report() {
    echo "xbits probe verification"
    echo "  release: $(python3 - "$STATE/probe-release-manifest.json" <<'PY'
import json
import sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        print(json.load(handle).get("release_version", "unknown"))
except (OSError, ValueError):
    print("unknown")
PY
)"
    echo "  install report: $CONFIG_ROOT/install-report.txt"
    echo "  first boot log: /var/log/xbits-probe-firstboot.log"
}

check_payload
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    check_images
else
    fail "docker is not available or not running"
fi
check_installation
run_preflight
report

if [ "$failures" -ne 0 ]; then
    echo "xbits probe verification FAILED ($failures check(s))" >&2
    exit 1
fi
echo "xbits probe verification passed"
exit 0
