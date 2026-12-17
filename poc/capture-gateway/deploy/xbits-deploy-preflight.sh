#!/bin/sh
# xbits deployment preflight: read-only, fail-closed checks for one component.
#
# It never creates, moves or chmods anything. Every FAIL prints the reason on
# stderr and the script exits 1, so a systemd ExecStartPre or a manual run stops
# the deployment instead of starting with a missing state, a legacy marker, an
# incomplete engines.env or an image that is not the approved one.
#
# Usage: xbits-deploy-preflight.sh [--capture|--connector|--engines|--all]
#
# There is deliberately NO skip/bypass switch. XBITS_PREFLIGHT_SKIP_* variables
# are rejected even when they arrive through an EnvironmentFile, because the
# engines unit loads all of engines.env into this process: a writable env file
# must not be able to turn the preflight off.
#
# Paths can be overridden through XBITS_PREFLIGHT_* variables (used by the unit
# tests); the defaults match DEPLOYMENT.txt section 6.
set -u

UID_EXPECTED="${XBITS_PREFLIGHT_UID:-1000}"
ROOT_UID="${XBITS_PREFLIGHT_ROOT_UID:-0}"
LEGACY_MARKER="${XBITS_PREFLIGHT_LEGACY_MARKER:-/etc/xbits/gateway-config.json.state-initialized}"
CAPTURE_BIN="${XBITS_PREFLIGHT_CAPTURE_BIN:-/opt/xbits-ntm/capture-gateway/bin/capture-gateway}"
CAPTURE_CONFIG="${XBITS_PREFLIGHT_CAPTURE_CONFIG:-/etc/xbits-ntm/capture-gateway/config.json}"
CAPTURE_STATE="${XBITS_PREFLIGHT_CAPTURE_STATE:-/var/lib/xbits-ntm/capture-gateway}"
COMPOSE="${XBITS_PREFLIGHT_COMPOSE:-${XBITS_ENGINE_COMPOSE:-/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml}}"
RENDERER="${XBITS_PREFLIGHT_RENDERER:-/opt/xbits-ntm/capture-gateway/render-zeek-config.py}"
IMAGE_MANIFEST="${XBITS_PREFLIGHT_IMAGE_MANIFEST:-/opt/xbits-ntm/capture-gateway/engine-images.json}"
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

reject_bypass_variables() {
    # These are not configuration: the units load engines.env into the whole
    # process, so any bypass must fail closed instead of disabling checks.
    for name in XBITS_PREFLIGHT_SKIP_GROUPS XBITS_PREFLIGHT_SKIP_CHECK_CONFIG XBITS_PREFLIGHT_SKIP_COMPOSE; do
        eval "value=\${$name:-}"
        if [ -n "$value" ]; then
            fail_check "$name is set ($value); preflight skip/bypass variables are not supported, remove it from the environment/EnvironmentFile"
        fi
    done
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
    # Group membership is applied by the units' SupplementaryGroups=; the
    # preflight only proves the groups exist so the unit can start (R5).
    for group in $GROUPS; do
        if getent group "$group" >/dev/null 2>&1; then
            pass "group $group exists"
        else
            fail_check "group $group is missing (create it before starting the units)"
        fi
    done
}

check_registration() {
    registration=$1
    config=$2
    result=$(python3 - "$registration" "$config" <<'PY' 2>&1
import json
import sys
from datetime import datetime

sidecar_path, config_path = sys.argv[1], sys.argv[2]


def err(message):
    print(f"ERR {message}")
    sys.exit(1)


try:
    with open(sidecar_path, "r", encoding="utf-8") as handle:
        sidecar = json.load(handle)
except (OSError, ValueError) as exc:
    err(f"cannot read registration sidecar: {exc}")

if sidecar.get("schema") != "xbits.local-state.registration.v1":
    err(f"schema {sidecar.get('schema')!r} must be xbits.local-state.registration.v1")
for key in ("probe_id", "iface", "gateway_instance_id"):
    value = sidecar.get(key)
    if not isinstance(value, str) or not value.strip():
        err(f"{key} is required and must be a non-empty string")
epoch = sidecar.get("last_epoch")
if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
    err(f"last_epoch {epoch!r} must be an integer >= 1")
registered_at = sidecar.get("registered_at")
if not isinstance(registered_at, str) or not registered_at.strip():
    err("registered_at is required")
try:
    datetime.fromisoformat(registered_at.replace("Z", "+00:00"))
except ValueError as exc:
    err(f"registered_at is not RFC3339: {exc}")

try:
    with open(config_path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
except (OSError, ValueError) as exc:
    err(f"cannot read connector config: {exc}")

expected_gateway = config.get("gateway_instance_id") or "gateway-01"
actual = (
    sidecar.get("probe_id"),
    sidecar.get("iface"),
    sidecar.get("gateway_instance_id"),
)
expected = (config.get("probe_id"), config.get("iface"), expected_gateway)
if actual != expected:
    err(
        "registration identity "
        f"(probe_id={actual[0]!r}, iface={actual[1]!r}, gateway_instance_id={actual[2]!r}) "
        f"does not match the connector config "
        f"(probe_id={expected[0]!r}, iface={expected[1]!r}, gateway_instance_id={expected[2]!r})"
    )
print(f"OK last_epoch={epoch}")
PY
    )
    case "$result" in
        OK*) pass "connector registration valid ($result)" ;;
        *) fail_check "connector registration ${result#ERR }" ;;
    esac
}

check_compose_env() {
    if ! command -v docker >/dev/null 2>&1; then
        fail_check "docker is not available; the engine unit cannot start containers"
        return
    fi
    # The engines unit loads engines.env through EnvironmentFile, but a manual
    # `--all` run must work without exporting it, so pass it explicitly (R3).
    if docker compose --env-file "$ENGINES_ENV" -f "$COMPOSE" config -q >/dev/null 2>&1; then
        pass "docker compose config parses with $ENGINES_ENV"
    else
        fail_check "docker compose --env-file $ENGINES_ENV -f $COMPOSE config failed (incomplete or invalid engines.env?)"
    fi
}

check_images() {
    if ! command -v docker >/dev/null 2>&1; then
        fail_check "docker is not available; cannot verify image IDs against $IMAGE_MANIFEST"
        return
    fi
    report=$(mktemp) || {
        fail_check "cannot create a temporary file for the image identity report"
        return
    }
    if python3 - "$ENGINES_ENV" "$IMAGE_MANIFEST" >"$report" 2>&1 <<'PY'
import json
import subprocess
import sys

env_path, manifest_path = sys.argv[1], sys.argv[2]
values = {}
try:
    with open(env_path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
except OSError as exc:
    print(f"ERR cannot read {env_path}: {exc}")
    sys.exit(1)
try:
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
except (OSError, ValueError) as exc:
    print(f"ERR cannot read {manifest_path}: {exc}")
    sys.exit(1)

by_engine = {}
for item in manifest.get("images", []):
    if isinstance(item, dict):
        by_engine.setdefault(item.get("engine"), []).append(item)

failed = False
for engine, key in (
    ("suricata", "SURICATA_IMAGE"),
    ("zeek", "ZEEK_IMAGE"),
    ("ndpi", "NDPI_IMAGE"),
):
    tag = values.get(key, "")
    if not tag:
        print(f"ERR engines.env {key} is empty; cannot verify the image identity")
        failed = True
        continue
    expected = None
    for item in by_engine.get(engine, []):
        tags = item.get("tags") or {}
        if tag in tags:
            expected = tags[tag]
            break
        if tag in (item.get("image"), item.get("image_id")):
            expected = item.get("image_id")
            break
    if not expected:
        print(f"ERR {manifest_path} has no approved entry for {key}={tag}")
        failed = True
        continue
    try:
        actual = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception as exc:  # noqa: BLE001 - report the docker failure verbatim
        print(f"ERR docker image inspect {tag} failed: {exc}")
        failed = True
        continue
    if actual != expected:
        print(
            f"ERR image {tag} id {actual} does not match the approved manifest entry {expected}"
        )
        failed = True
    else:
        print(f"OK image {tag} id matches the approved manifest")
sys.exit(1 if failed else 0)
PY
    then
        while IFS= read -r line; do
            case "$line" in
                OK\ *) pass "${line#OK }" ;;
                ERR\ *) fail_check "${line#ERR }" ;;
                *) printf '%s\n' "$line" ;;
            esac
        done < "$report"
    else
        while IFS= read -r line; do
            case "$line" in
                ERR\ *) fail_check "${line#ERR }" ;;
                OK\ *) pass "${line#OK }" ;;
                *) printf '%s\n' "$line" ;;
            esac
        done < "$report"
        fail=1
    fi
    rm -f "$report"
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
        need_file_mode_owner "connector env" "$CONNECTOR_ENV" 600 "$ROOT_UID"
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
            check_registration "$registration" "$CONNECTOR_CONFIG"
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
    if "$CONNECTOR_BIN" --config "$CONNECTOR_CONFIG" --check-config >/dev/null 2>&1; then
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
    need_file "$IMAGE_MANIFEST"
    need_file "$ENGINES_ENV"
    if [ -f "$ENGINES_ENV" ]; then
        # Read by systemd as root through EnvironmentFile and overriding the
        # unit's Environment=, so it must not be writable by anyone else.
        need_file_mode_owner "engines env" "$ENGINES_ENV" 600 "$ROOT_UID"
        if grep -q '^XBITS_PREFLIGHT_SKIP_' "$ENGINES_ENV" 2>/dev/null; then
            fail_check "engines.env declares an XBITS_PREFLIGHT_SKIP_* bypass variable; remove it (the unit loads this file into the preflight process)"
        fi
        for key in $ENGINE_ENV_KEYS; do
            value=$(sed -n "s/^$key=//p" "$ENGINES_ENV" | tail -n 1)
            if [ -n "$value" ]; then
                pass "engines.env $key is set"
            else
                fail_check "engines.env $key is empty or missing (see DEPLOYMENT.txt section 6; do not invent image tags or provenance digests)"
            fi
        done
        check_images
        check_compose_env
    fi
}

mode="--all"
if [ "$#" -gt 0 ]; then
    mode=$1
fi
reject_bypass_variables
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
