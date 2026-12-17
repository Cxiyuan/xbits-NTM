#!/bin/sh
# xbits deployment preflight: read-only, fail-closed checks for one component.
#
# It never creates, moves or chmods anything. Every FAIL prints the reason on
# stderr and the script exits 1, so a systemd ExecStartPre or a manual run stops
# the deployment instead of starting with a missing state, a legacy marker or an
# incomplete engines.env.
#
# Usage: xbits-deploy-preflight.sh [--capture|--connector|--engines|--all]
#
# Paths can be overridden through XBITS_PREFLIGHT_* variables (used by the unit
# tests); the defaults match DEPLOYMENT.txt section 6.
set -u

UID_EXPECTED="${XBITS_PREFLIGHT_UID:-1000}"
LEGACY_MARKER="${XBITS_PREFLIGHT_LEGACY_MARKER:-/etc/xbits/gateway-config.json.state-initialized}"
CAPTURE_BIN="${XBITS_PREFLIGHT_CAPTURE_BIN:-/opt/xbits-ntm/capture-gateway/bin/capture-gateway}"
CAPTURE_CONFIG="${XBITS_PREFLIGHT_CAPTURE_CONFIG:-/etc/xbits-ntm/capture-gateway/config.json}"
CAPTURE_STATE="${XBITS_PREFLIGHT_CAPTURE_STATE:-/var/lib/xbits-ntm/capture-gateway}"
COMPOSE="${XBITS_PREFLIGHT_COMPOSE:-${XBITS_ENGINE_COMPOSE:-/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml}}"
RENDERER="${XBITS_PREFLIGHT_RENDERER:-/opt/xbits-ntm/capture-gateway/render-zeek-config.py}"
SURICATA_CONFIG="${XBITS_PREFLIGHT_SURICATA_CONFIG:-${XBITS_SURICATA_CONFIG:-/etc/suricata/suricata.yaml}}"
CONNECTOR_BIN="${XBITS_PREFLIGHT_CONNECTOR_BIN:-/opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway}"
CONNECTOR_CONFIG="${XBITS_PREFLIGHT_CONNECTOR_CONFIG:-/etc/xbits-ntm/connector-gateway/config.json}"
CONNECTOR_ENV="${XBITS_PREFLIGHT_CONNECTOR_ENV:-/etc/xbits-ntm/connector-gateway/connector-gateway.env}"
ENGINES_ENV="${XBITS_PREFLIGHT_ENGINES_ENV:-/etc/xbits-ntm/capture-gateway/engines.env}"
GROUPS="${XBITS_PREFLIGHT_GROUPS:-xbits xbits-sideband xbits-io-suricata xbits-io-zeek xbits-io-ndpi}"
ENGINE_ENV_KEYS="SURICATA_IMAGE ZEEK_IMAGE NDPI_IMAGE XBITS_XBITS_GID XBITS_IO_SURICATA_GID XBITS_IO_ZEEK_GID XBITS_IO_NDPI_GID XBITS_NDPI_BINARY_SHA256 XBITS_NDPI_CONFIG_SHA256 XBITS_EXPORTER_BINARY_SHA256 XBITS_EXPORTER_CONFIG_SHA256 XBITS_LICENSE_SHA256 XBITS_PROBE_ID XBITS_CAPTURE_POINT_ID"

fail=0

pass() {
    printf 'PASS %s\n' "$*"
}

fail_check() {
    printf 'FAIL %s\n' "$*" >&2
    fail=1
}

need_file() {
    if [ -r "$1" ]; then
        pass "file $1"
    else
        fail_check "missing or unreadable file $1"
    fi
}

need_exec() {
    if [ -x "$1" ]; then
        pass "executable $1"
    else
        fail_check "missing or not executable $1"
    fi
}

need_dir_mode_owner() {
    label=$1
    path=$2
    mode=$3
    owner=$4
    if [ ! -d "$path" ]; then
        fail_check "$label: directory $path is missing"
        return
    fi
    actual_mode=$(stat -c '%a' "$path" 2>/dev/null || echo '?')
    actual_owner=$(stat -c '%u' "$path" 2>/dev/null || echo '?')
    if [ "$actual_mode" = "$mode" ] && [ "$actual_owner" = "$owner" ]; then
        pass "$label: $path mode $actual_mode uid $actual_owner"
    else
        fail_check "$label: $path is mode $actual_mode uid $actual_owner, expected mode $mode uid $owner"
    fi
}

need_file_mode_owner() {
    label=$1
    path=$2
    mode=$3
    owner=$4
    if [ ! -f "$path" ]; then
        fail_check "$label: file $path is missing"
        return
    fi
    actual_mode=$(stat -c '%a' "$path" 2>/dev/null || echo '?')
    actual_owner=$(stat -c '%u' "$path" 2>/dev/null || echo '?')
    if [ "$actual_mode" = "$mode" ] && [ "$actual_owner" = "$owner" ]; then
        pass "$label: $path mode $actual_mode uid $actual_owner"
    else
        fail_check "$label: $path is mode $actual_mode uid $actual_owner, expected mode $mode uid $owner"
    fi
}

check_no_legacy_paths() {
    label=$1
    config=$2
    found=0
    for token in '/etc/xbits/' '/opt/xbits-deploy' 'state-acc'; do
        if grep -qF "$token" "$config" 2>/dev/null; then
            fail_check "$label config $config still references the legacy path $token; complete the section 6.1 field mapping"
            found=1
        fi
    done
    [ "$found" -eq 0 ] && pass "$label config has no legacy path reference"
}

check_groups() {
    if [ "${XBITS_PREFLIGHT_SKIP_GROUPS:-0}" = "1" ]; then
        pass "group membership check skipped"
        return
    fi
    member_of=$(id -nG "$UID_EXPECTED" 2>/dev/null || true)
    if [ -z "$member_of" ]; then
        # Numeric UID without a passwd entry: the units set SupplementaryGroups=
        # explicitly (P3), so verify that the groups exist for that declaration
        # instead of demanding an account.
        for group in $GROUPS; do
            if getent group "$group" >/dev/null 2>&1; then
                pass "group $group exists; unit SupplementaryGroups= applies it to uid $UID_EXPECTED"
            else
                fail_check "group $group is missing (create it before starting the units)"
            fi
        done
        return
    fi
    for group in $GROUPS; do
        case " $member_of " in
            *" $group "*) pass "uid $UID_EXPECTED is a member of $group" ;;
            *) fail_check "uid $UID_EXPECTED is not a member of $group (usermod -aG or the unit SupplementaryGroups=)" ;;
        esac
    done
}

preflight_capture() {
    echo "# capture-gateway"
    need_exec "$CAPTURE_BIN"
    need_file "$CAPTURE_CONFIG"
    check_no_legacy_paths "capture" "$CAPTURE_CONFIG"
    need_file "$SURICATA_CONFIG"
    need_file "$RENDERER"
    if [ -d "$CAPTURE_STATE" ]; then
        need_dir_mode_owner "capture state" "$CAPTURE_STATE" 700 "$UID_EXPECTED"
    else
        pass "capture state $CAPTURE_STATE absent; a new empty state will be created (record this decision)"
    fi
    check_groups
}

preflight_connector() {
    echo "# kafka connector gateway"
    need_exec "$CONNECTOR_BIN"
    need_file "$CONNECTOR_CONFIG"
    check_no_legacy_paths "connector" "$CONNECTOR_CONFIG"
    if [ -e "$CONNECTOR_ENV" ]; then
        need_file_mode_owner "connector env" "$CONNECTOR_ENV" 600 0
    else
        pass "optional $CONNECTOR_ENV absent (unit Environment= defaults apply)"
    fi
    state_root="${XBITS_PREFLIGHT_STATE_ROOT:-}"
    epoch_root="${XBITS_PREFLIGHT_EPOCH_ROOT:-}"
    if [ -z "$state_root" ] || [ -z "$epoch_root" ]; then
        parsed=$(python3 - "$CONNECTOR_CONFIG" <<'PY' 2>/dev/null
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)
print(config.get("state_root", ""))
print(config.get("epoch_high_water_root", ""))
PY
        )
        if [ -z "$parsed" ]; then
            fail_check "cannot read state_root/epoch_high_water_root from $CONNECTOR_CONFIG"
            return
        fi
        state_root=$(printf '%s\n' "$parsed" | sed -n '1p')
        [ -n "$epoch_root" ] || epoch_root=$(printf '%s\n' "$parsed" | sed -n '2p')
    fi
    if [ -z "$state_root" ]; then
        fail_check "connector config has no state_root"
    else
        need_dir_mode_owner "connector state_root" "$state_root" 700 "$UID_EXPECTED"
        registration="$state_root/registration.json"
        if [ -f "$registration" ]; then
            need_file_mode_owner "connector registration" "$registration" 600 "$UID_EXPECTED"
        else
            fail_check "connector registration $registration is missing; run LOCAL-STATE.txt section 8 Case A (legacy marker migration) or the confirmed --init-local-state first installation, never recover by hand"
        fi
    fi
    if [ -n "$epoch_root" ] && [ "$epoch_root" != "null" ]; then
        need_dir_mode_owner "connector epoch high-water root" "$epoch_root" 700 "$UID_EXPECTED"
    fi
    if [ -e "$LEGACY_MARKER" ]; then
        fail_check "legacy marker $LEGACY_MARKER still exists; migrate it with LOCAL-STATE.txt section 8 Case A (backup, mv, never copy) before starting"
    else
        pass "legacy marker $LEGACY_MARKER is absent"
    fi
    if [ "${XBITS_PREFLIGHT_SKIP_CHECK_CONFIG:-0}" = "1" ]; then
        pass "connector --check-config skipped"
    elif "$CONNECTOR_BIN" --config "$CONNECTOR_CONFIG" --check-config >/dev/null 2>&1; then
        pass "connector --check-config"
    else
        fail_check "connector --check-config failed for $CONNECTOR_CONFIG"
    fi
    check_groups
}

preflight_engines() {
    echo "# xbits engines"
    need_file "$COMPOSE"
    need_file "$RENDERER"
    need_file "$ENGINES_ENV"
    if [ -r "$ENGINES_ENV" ]; then
        for key in $ENGINE_ENV_KEYS; do
            value=$(sed -n "s/^$key=//p" "$ENGINES_ENV" | tail -n 1)
            if [ -n "$value" ]; then
                pass "engines.env $key is set"
            else
                fail_check "engines.env $key is empty or missing (see DEPLOYMENT.txt section 6; do not invent image tags or provenance digests)"
            fi
        done
    fi
    if [ "${XBITS_PREFLIGHT_SKIP_COMPOSE:-0}" = "1" ]; then
        pass "docker compose config check skipped"
    elif ! command -v docker >/dev/null 2>&1; then
        fail_check "docker is not available; the engine unit cannot start containers"
    elif docker compose -f "$COMPOSE" config -q >/dev/null 2>&1; then
        pass "docker compose config parses with the current engines.env"
    else
        fail_check "docker compose -f $COMPOSE config failed (missing \${VAR:?} inputs in engines.env?)"
    fi
}

mode="--all"
if [ "$#" -gt 0 ]; then
    mode=$1
fi
case "$mode" in
    --capture) preflight_capture ;;
    --connector) preflight_connector ;;
    --engines) preflight_engines ;;
    --all)
        preflight_connector
        preflight_capture
        preflight_engines
        ;;
    --help|-h)
        echo "usage: $0 [--capture|--connector|--engines|--all]"
        exit 0
        ;;
    *)
        echo "usage: $0 [--capture|--connector|--engines|--all]" >&2
        exit 2
        ;;
esac

if [ "$fail" -ne 0 ]; then
    echo "preflight FAILED: fix every FAIL above before starting the unit" >&2
    exit 1
fi
echo "preflight ok ($mode)"
