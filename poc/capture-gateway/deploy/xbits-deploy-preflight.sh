#!/bin/sh
# xbits deployment preflight: read-only, fail-closed checks for one component.
#
# It never creates, moves or chmods anything. Every FAIL prints the reason on
# stderr and the script exits 1, so a systemd ExecStartPre or a manual run stops
# the deployment instead of starting with a missing state, a legacy marker, an
# incomplete engines.env, a writable env file, or an image that is not the
# approved one.
#
# Usage: xbits-deploy-preflight.sh [--capture|--connector|--engines|--db|--all]
#
# Validation roots are FIXED. The units load their EnvironmentFile as root, so
# an env file must never be able to change what is validated or where it is
# found: every XBITS_PREFLIGHT_* variable in the environment is rejected, and
# the compose path, preflight binaries and manifest are hardcoded below. The
# only way to point the checks at a temporary tree is the explicit test-only
# command line (--test-root/--test-uid/--test-gid/--test-groups/--test-docker),
# which the shipped units never pass.
set -u

# The unit runs this script with a fixed, root-owned PATH and no
# EnvironmentFile. If the environment was tampered with (e.g. through an env
# file or an inherited loader hook) the checks below would use attacker tools,
# so refuse to run before touching any external command.
EXPECTED_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [ "${PATH:-}" != "$EXPECTED_PATH" ]; then
    echo "FAIL PATH '${PATH:-}' is not the fixed preflight PATH $EXPECTED_PATH; run the xbits-preflight.service unit (or env -i PATH=$EXPECTED_PATH $0 --all)" >&2
    exit 1
fi
for loader_var in LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PYTHONPATH; do
    eval "loader_value=\${$loader_var:-}"
    if [ -n "$loader_value" ]; then
        echo "FAIL $loader_var is set in the preflight environment; the unit unsets loader hooks and refuses to validate with them present" >&2
        exit 1
    fi
done

MODE=""
TEST_ROOT=""
TEST_UID=""
TEST_GID=""
TEST_GROUPS=""
TEST_GROUP_NAME=""
TEST_DOCKER=""
PRODUCTION_UID=1000
PRODUCTION_ROOT_UID=0
PRODUCTION_ROOT_GID=0
PRODUCTION_GROUPS="xbits xbits-sideband xbits-io-suricata xbits-io-zeek xbits-io-ndpi"
PRODUCTION_DOCKER=/usr/bin/docker
ENGINE_ENV_KEYS="SURICATA_IMAGE ZEEK_IMAGE NDPI_IMAGE DB_PLUGIN_IMAGE XBITS_XBITS_GID XBITS_IO_SURICATA_GID XBITS_IO_ZEEK_GID XBITS_IO_NDPI_GID XBITS_NDPI_BINARY_SHA256 XBITS_NDPI_CONFIG_SHA256 XBITS_EXPORTER_BINARY_SHA256 XBITS_EXPORTER_CONFIG_SHA256 XBITS_LICENSE_SHA256 XBITS_PROBE_ID XBITS_CAPTURE_POINT_ID"

fail=0

usage() {
    echo "usage: $0 [--capture|--connector|--engines|--db|--all|--trust-only]" >&2
    echo "       test-only: --test-root DIR [--test-uid UID] [--test-gid GID] [--test-groups \"g1 g2\"] [--test-group-name NAME] [--test-docker PATH]" >&2
}

pass() {
    printf 'PASS %s\n' "$*"
}

fail_check() {
    printf 'FAIL %s\n' "$*" >&2
    fail=1
}

# --------------------------------------------------------------------------
# Argument parsing. Unit invocations only pass the component flag.
# --------------------------------------------------------------------------
while [ "$#" -gt 0 ]; do
    case "$1" in
        --capture|--connector|--engines|--db|--all|--trust-only)
            [ -z "$MODE" ] || { usage; exit 2; }
            MODE=$1
            shift
            ;;
        --test-root)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_ROOT=$2
            shift 2
            ;;
        --test-uid)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_UID=$2
            shift 2
            ;;
        --test-gid)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_GID=$2
            shift 2
            ;;
        --test-groups)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_GROUPS=$2
            shift 2
            ;;
        --test-docker)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_DOCKER=$2
            shift 2
            ;;
        --test-group-name)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            TEST_GROUP_NAME=$2
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done

if [ -z "$TEST_ROOT" ]; then
    if [ -n "$TEST_UID$TEST_GID$TEST_GROUPS$TEST_GROUP_NAME$TEST_DOCKER" ]; then
        echo "--test-* flags require --test-root" >&2
        usage
        exit 2
    fi
    MODE=${MODE:---all}
    UID_EXPECTED=$PRODUCTION_UID
    ROOT_UID=$PRODUCTION_ROOT_UID
    ROOT_GID=$PRODUCTION_ROOT_GID
    GROUPS=$PRODUCTION_GROUPS
    DOCKER_BIN=$PRODUCTION_DOCKER
    CONFIG_ROOT=/etc/xbits-ntm
    CONFIG_GROUP=xbits-sideband
    PARENT_STATE=/var/lib/xbits-ntm
    RUNTIME_CONFIG_ROOT=/run/xbits/config-root
    CAPTURE_BIN=/opt/xbits-ntm/capture-gateway/bin/capture-gateway
    CAPTURE_CONFIG=/etc/xbits-ntm/capture-gateway/config.json
    CAPTURE_ENV=/etc/xbits-ntm/capture-gateway/capture-gateway.env
    CAPTURE_STATE=/var/lib/xbits-ntm/capture-gateway
    PLATFORM_TRUST_DIR=/etc/xbits-ntm/platform-trust
    PLATFORM_INTENT_DIR=/var/lib/xbits-ntm/platform-trust
    PLATFORM_SETTINGS_IP_DIR=/var/lib/xbits-ntm/platform-trust-settings
    PLATFORM_INTENT_GROUP=xbits-platform-trust
    PLATFORM_CAPTURE_UNIT=/etc/systemd/system/capture-gateway.service
    PLATFORM_CONNECTOR_UNIT=/etc/systemd/system/xbits-kafka-connector-gateway.service
    COMPOSE=/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml
    RENDERER=/opt/xbits-ntm/capture-gateway/render-zeek-config.py
    IMAGE_MANIFEST=/opt/xbits-ntm/capture-gateway/engine-images.json
    SURICATA_CONFIG=/etc/suricata/suricata.yaml
    CONNECTOR_BIN=/opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway
    CONNECTOR_CONFIG=/etc/xbits-ntm/connector-gateway/config.json
    CONNECTOR_ENV=/etc/xbits-ntm/connector-gateway/connector-gateway.env
    ENGINES_ENV=/etc/xbits-ntm/capture-gateway/engines.env
    LEGACY_MARKER=/etc/xbits/gateway-config.json.state-initialized
else
    case "$TEST_ROOT" in
        /*) ;;
        *) echo "--test-root must be an absolute path" >&2; exit 2 ;;
    esac
    MODE=${MODE:---all}
    UID_EXPECTED=${TEST_UID:-$(/usr/bin/id -u)}
    ROOT_UID=${TEST_UID:-$(/usr/bin/id -u)}
    ROOT_GID=${TEST_GID:-$(/usr/bin/id -g)}
    GROUPS=${TEST_GROUPS:-$(/usr/bin/id -gn)}
    DOCKER_BIN=${TEST_DOCKER:-$PRODUCTION_DOCKER}
    CONFIG_ROOT=$TEST_ROOT/etc/xbits-ntm
    CONFIG_GROUP=${TEST_GROUP_NAME:-$(/usr/bin/id -gn)}
    PARENT_STATE=$TEST_ROOT/var/lib/xbits-ntm
    RUNTIME_CONFIG_ROOT=$TEST_ROOT/run/xbits/config-root
    CAPTURE_BIN=$TEST_ROOT/opt/xbits-ntm/capture-gateway/bin/capture-gateway
    CAPTURE_CONFIG=$TEST_ROOT/etc/xbits-ntm/capture-gateway/config.json
    CAPTURE_ENV=$TEST_ROOT/etc/xbits-ntm/capture-gateway/capture-gateway.env
    CAPTURE_STATE=$TEST_ROOT/var/lib/xbits-ntm/capture-gateway
    PLATFORM_TRUST_DIR=$TEST_ROOT/etc/xbits-ntm/platform-trust
    PLATFORM_INTENT_DIR=$TEST_ROOT/var/lib/xbits-ntm/platform-trust
    PLATFORM_SETTINGS_IP_DIR=$TEST_ROOT/var/lib/xbits-ntm/platform-trust-settings
    PLATFORM_INTENT_GROUP=xbits-platform-trust
    PLATFORM_CAPTURE_UNIT=$TEST_ROOT/etc/systemd/system/capture-gateway.service
    PLATFORM_CONNECTOR_UNIT=$TEST_ROOT/etc/systemd/system/xbits-kafka-connector-gateway.service
    COMPOSE=$TEST_ROOT/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml
    RENDERER=$TEST_ROOT/opt/xbits-ntm/capture-gateway/render-zeek-config.py
    IMAGE_MANIFEST=$TEST_ROOT/opt/xbits-ntm/capture-gateway/engine-images.json
    SURICATA_CONFIG=$TEST_ROOT/etc/suricata/suricata.yaml
    CONNECTOR_BIN=$TEST_ROOT/opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway
    CONNECTOR_CONFIG=$TEST_ROOT/etc/xbits-ntm/connector-gateway/config.json
    CONNECTOR_ENV=$TEST_ROOT/etc/xbits-ntm/connector-gateway/connector-gateway.env
    ENGINES_ENV=$TEST_ROOT/etc/xbits-ntm/capture-gateway/engines.env
    LEGACY_MARKER=$TEST_ROOT/etc/xbits/gateway-config.json.state-initialized
fi

# --------------------------------------------------------------------------
# EnvironmentFile hardening: no validation root may come from the environment.
# --------------------------------------------------------------------------
injected=$(/usr/bin/printenv | /usr/bin/sed -n 's/^\(XBITS_PREFLIGHT_[A-Za-z0-9_]*\)=.*/\1/p')
for name in $injected; do
    fail_check "$name is set in the environment; the units load EnvironmentFile as root and it must not be able to change preflight validation roots or disable checks"
done

# --------------------------------------------------------------------------
# Check helpers
# --------------------------------------------------------------------------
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
    group=${5:--}
    if [ -L "$path" ]; then
        fail_check "$label: directory $path must not be a symbolic link"
        return
    fi
    if [ ! -d "$path" ]; then
        fail_check "$label: directory $path is missing"
        return
    fi
    actual_mode=$(/usr/bin/stat -c '%a' "$path" 2>/dev/null || echo '?')
    actual_owner=$(/usr/bin/stat -c '%u' "$path" 2>/dev/null || echo '?')
    actual_group=$(/usr/bin/stat -c '%g' "$path" 2>/dev/null || echo '?')
    actual_group_name=$(/usr/bin/stat -c '%G' "$path" 2>/dev/null || echo '?')
    owner_ok=0
    group_ok=0
    [ "$actual_mode" = "$mode" ] && [ "$actual_owner" = "$owner" ] && owner_ok=1
    if [ "$group" = "-" ]; then
        group_ok=1
    else
        case "$group" in
            *[!0-9]*)
                [ "$actual_group_name" = "$group" ] && group_ok=1
                ;;
            *)
                [ "$actual_group" = "$group" ] && group_ok=1
                ;;
        esac
    fi
    if [ "$owner_ok" -eq 1 ] && [ "$group_ok" -eq 1 ]; then
        pass "$label: $path mode $actual_mode uid $actual_owner gid $actual_group_name"
    else
        expected="mode $mode uid $owner"
        [ "$group" = "-" ] || expected="$expected gid $group"
        fail_check "$label: $path is mode $actual_mode uid $actual_owner gid $actual_group_name, expected $expected"
    fi
}

need_file_mode_owner() {
    label=$1
    path=$2
    mode=$3
    owner=$4
    group=${5:--}
    if [ -L "$path" ]; then
        fail_check "$label: file $path must not be a symbolic link"
        return
    fi
    if [ ! -f "$path" ]; then
        fail_check "$label: file $path is missing"
        return
    fi
    actual_mode=$(/usr/bin/stat -c '%a' "$path" 2>/dev/null || echo '?')
    actual_owner=$(/usr/bin/stat -c '%u' "$path" 2>/dev/null || echo '?')
    actual_group=$(/usr/bin/stat -c '%g' "$path" 2>/dev/null || echo '?')
    actual_group_name=$(/usr/bin/stat -c '%G' "$path" 2>/dev/null || echo '?')
    mode_ok=0
    owner_ok=0
    group_ok=0
    [ "$actual_mode" = "$mode" ] && mode_ok=1
    [ "$actual_owner" = "$owner" ] && owner_ok=1
    if [ "$group" = "-" ]; then
        group_ok=1
    else
        case "$group" in
            *[!0-9]*)
                [ "$actual_group_name" = "$group" ] && group_ok=1
                ;;
            *)
                [ "$actual_group" = "$group" ] && group_ok=1
                ;;
        esac
    fi
    if [ "$mode_ok" -eq 1 ] && [ "$owner_ok" -eq 1 ] && [ "$group_ok" -eq 1 ]; then
        pass "$label: $path mode $actual_mode uid $actual_owner gid $actual_group"
    else
        expected="mode $mode uid $owner"
        [ "$group" = "-" ] || expected="$expected gid $group"
        fail_check "$label: $path is mode $actual_mode uid $actual_owner gid $actual_group, expected $expected"
    fi
}

check_no_legacy_paths() {
    label=$1
    config=$2
    found=0
    for token in '/etc/xbits/' '/opt/xbits-deploy' 'state-acc'; do
        if /usr/bin/grep -qF "$token" "$config" 2>/dev/null; then
            fail_check "$label config $config still references the legacy path $token; complete the section 6.1 field mapping"
            found=1
        fi
    done
    [ "$found" -eq 0 ] && pass "$label config has no legacy path reference"
}

check_parent_state_dir() {
    # B3: /var/lib/xbits-ntm must stay root:root 0755. If it is owned by UID
    # 1000 the window is already open: systemd would recursively chown a leaf
    # target through a symlink. The preflight only reports it; fixing it is a
    # privileged operator step (DEPLOYMENT.txt 6.2).
    if [ -d "$PARENT_STATE" ]; then
        need_dir_mode_owner "state parent" "$PARENT_STATE" 755 "$ROOT_UID" "$ROOT_GID"
    else
        pass "state parent $PARENT_STATE absent; systemd creates it as root:root 0755"
    fi
}

check_env_file_keys() {
    label=$1
    file=$2
    # Normalize the way systemd EnvironmentFile and docker compose --env-file
    # read keys: leading whitespace is ignored and a later duplicate wins
    # (systemd). Dangerous keys, XBITS_PREFLIGHT_* and any duplicate key fail
    # closed before a unit starts.
    #
    # NB-1b: docker compose --env-file also accepts "KEY: value" (with leading
    # whitespace and/or an "export " prefix), while systemd EnvironmentFile does
    # not. A line like "ZEEK_IMAGE: evil" therefore overrides an approved
    # "ZEEK_IMAGE=<tag>" line for compose but is invisible to the systemd view,
    # so the gate can no longer certify which value a unit loads: any ":"
    # separator fails closed here. The same holds for an "export " prefix, which
    # compose strips and systemd keeps as a plain, unmatched line: with
    # "export CAPTURE_IFACE=poc0" the renderer/unit still see the default while
    # the container is started with poc0. The resolved-config cross-check in
    # check_compose_env keeps both guarantees if the gate is ever bypassed.
    report=$(/usr/bin/mktemp) || {
        fail_check "$label env: cannot create a temporary file for the key report"
        return
    }
    if /usr/bin/python3 - "$file" >"$report" 2>&1 <<'PY'
import re
import sys

path = sys.argv[1]
dangerous = {
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "ENGINES_ENV",
}
key_pattern = re.compile(r"^[ \t]*(export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*([:=])")
seen = {}
errors = []
try:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
except OSError as exc:
    print(f"ERR cannot read {path}: {exc}")
    sys.exit(1)
for number, line in enumerate(lines, 1):
    match = key_pattern.match(line)
    if not match:
        continue
    key = match.group(2)
    if match.group(1):
        errors.append(
            f"key {key} at line {number} uses an 'export ' prefix; docker compose "
            "--env-file strips it but systemd EnvironmentFile does not, so the unit "
            "ignores the line while compose still applies it (use KEY=value)"
        )
    if match.group(3) != "=":
        errors.append(
            f"key {key} at line {number} uses ':' as its separator; docker compose "
            "--env-file accepts it but systemd EnvironmentFile does not, so the "
            "value a unit loads cannot be certified (use KEY=value)"
        )
    if key in seen:
        errors.append(
            f"duplicate key {key} at line {number} (first set at line {seen[key]}); "
            "systemd uses the last value and docker compose may resolve a different one"
        )
    else:
        seen[key] = number
    if key in dangerous:
        errors.append(f"forbidden process-control key {key} at line {number}")
    if key.startswith("XBITS_PREFLIGHT_"):
        errors.append(f"forbidden XBITS_PREFLIGHT_ key {key} at line {number}")
for message in errors:
    print(f"ERR {message}")
sys.exit(1 if errors else 0)
PY
    then
        pass "$label env file defines no control/duplicate keys"
    else
        while IFS= read -r line; do
            case "$line" in
                ERR\ *) fail_check "$label env: ${line#ERR }" ;;
                *) printf '%s\n' "$line" ;;
            esac
        done < "$report"
        fail=1
    fi
    /usr/bin/rm -f "$report"
}

check_groups() {
    # Group membership is applied by the units' SupplementaryGroups=; the
    # preflight only proves that the groups exist (R5).
    for group in $GROUPS; do
        if /usr/bin/getent group "$group" >/dev/null 2>&1; then
            pass "group $group exists"
        else
            fail_check "group $group is missing (create it before starting the units)"
        fi
    done
}

check_registration() {
    registration=$1
    config=$2
    result=$(/usr/bin/python3 - "$registration" "$config" <<'PY' 2>&1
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
    if [ ! -x "$DOCKER_BIN" ]; then
        fail_check "docker is not available at $DOCKER_BIN; the engine unit cannot start containers"
        return
    fi
    config_json=$(/usr/bin/mktemp) || {
        fail_check "cannot create a temporary file for the resolved compose config"
        return
    }
    report=$(/usr/bin/mktemp) || {
        /usr/bin/rm -f "$config_json"
        fail_check "cannot create a temporary file for the compose identity report"
        return
    }
    # The engines unit loads engines.env through EnvironmentFile but the path is
    # fixed; a manual --all run passes the same file explicitly (R3). --format
    # json (not -q) is required: the resolved document is what the containers
    # actually run, so every value below can be compared with the one the
    # preflight certified.
    if "$DOCKER_BIN" compose --env-file "$ENGINES_ENV" -f "$COMPOSE" config --format json >"$config_json" 2>/dev/null; then
        pass "docker compose config parses with $ENGINES_ENV"
    else
        fail_check "docker compose --env-file $ENGINES_ENV -f $COMPOSE config failed (incomplete or invalid engines.env?)"
        /usr/bin/rm -f "$config_json" "$report"
        return
    fi
    # NB-1b: compose --env-file resolves its own view of the file (it accepts
    # "KEY: value", strips quotes and later lines win). Read the certified file
    # with the systemd view only and compare it with the services, commands,
    # group_add and environment that compose actually resolved, so a value the
    # preflight never saw cannot reach a container.
    if /usr/bin/python3 - "$ENGINES_ENV" "$config_json" >"$report" 2>&1 <<'PY'
import json
import re
import sys

env_path, config_path = sys.argv[1], sys.argv[2]

# Exactly the lines the key gate certifies: "=" separators only, no "export "
# prefix, leading whitespace, and the last value wins (the systemd
# EnvironmentFile view). A ":" line or an "export " line is rejected by the
# gate above; neither may be accepted here either, or this cross-check would
# certify a value systemd never loads (compose strips "export ", the unit does
# not, so "export CAPTURE_IFACE=poc0" leaves the unit on the default).
certified = re.compile(r"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=")
defaults = {
    "CAPTURE_IFACE": "poc1",
    "XBITS_GATEWAY_UID": "1000",
    "XBITS_SURICATA_UID": "1001",
    "XBITS_ZEEK_UID": "1002",
    "XBITS_NDPI_UID": "1003",
}
values = {}
try:
    with open(env_path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle.read().splitlines():
            match = certified.match(line)
            if not match:
                continue
            raw = line[match.end():].strip()
            if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
                raw = raw[1:-1]
            values[match.group(1)] = raw
except OSError as exc:
    print(f"ERR cannot read {env_path}: {exc}")
    sys.exit(1)
try:
    with open(config_path, "r", encoding="utf-8") as handle:
        config = json.load(handle)
except (OSError, ValueError) as exc:
    print(f"ERR cannot read the resolved compose config: {exc}")
    sys.exit(1)
services = config.get("services")
if not isinstance(services, dict):
    print("ERR the resolved compose config has no services section")
    sys.exit(1)

errors = []


def expected(key):
    return values.get(key, defaults.get(key, ""))


def check_equal(label, actual, wanted):
    if actual != wanted:
        errors.append(
            f"{label} resolves to {actual!r} but the certified engines.env value is "
            f"{wanted!r}; docker compose would deploy a value the preflight never verified"
        )


# R3/R6-DB: the image each service really starts must be the tag whose image id
# was checked against engine-images.json above (DB_PLUGIN_IMAGE only counts when
# it is the ZEEK_IMAGE that compose expands).
for name, key in (("suricata", "SURICATA_IMAGE"), ("zeek", "ZEEK_IMAGE"), ("ndpi", "NDPI_IMAGE")):
    service = services.get(name)
    if not isinstance(service, dict):
        errors.append(f"the resolved compose config has no {name} service")
        continue
    check_equal(f"compose {name} service image", service.get("image"), expected(key))


def command_text(name):
    service = services.get(name)
    if not isinstance(service, dict):
        return None
    value = service.get("command")
    if isinstance(value, list):
        return " ".join(str(part) for part in value)
    if value is None:
        return ""
    return str(value)


def grab(text, pattern):
    match = re.search(pattern, text)
    return match.group(1) if match else None


# The host UIDs/GIDs, the capture interface and the gateway peer UID are all
# interpolated from engines.env; compare the resolved setpriv argv and the
# group_add entry with the certified values.
setpriv = {
    "suricata": ("XBITS_SURICATA_UID", "XBITS_IO_SURICATA_GID"),
    "zeek": ("XBITS_ZEEK_UID", "XBITS_IO_ZEEK_GID"),
    "ndpi": ("XBITS_NDPI_UID", "XBITS_IO_NDPI_GID"),
}
for name, (uid_key, gid_key) in setpriv.items():
    text = command_text(name)
    if text is None:
        continue
    check_equal(
        f"compose {name} command --reuid",
        grab(text, r'--reuid="?([^"\s]+)"?'),
        expected(uid_key),
    )
    check_equal(
        f"compose {name} command --regid",
        grab(text, r'--regid="?([^"\s]+)"?'),
        expected(gid_key),
    )
    check_equal(
        f"compose {name} command --groups",
        grab(text, r'--groups="?([^"\s]+)"?'),
        f"{expected(gid_key)},{expected('XBITS_XBITS_GID')}",
    )
    service = services[name]
    group_add = service.get("group_add") or []
    check_equal(
        f"compose {name} group_add",
        str(group_add[0]) if group_add else None,
        expected("XBITS_XBITS_GID"),
    )
    if name == "ndpi":
        check_equal(
            f"compose {name} command --iface",
            grab(text, r'--iface "?([^"\s]+)"?'),
            expected("CAPTURE_IFACE"),
        )
        check_equal(
            f"compose {name} command --gateway-uid",
            grab(text, r'--gateway-uid "?([^"\s]+)"?'),
            expected("XBITS_GATEWAY_UID"),
        )
    else:
        # The bare -i flag; the lookbehind keeps --inh-caps from matching.
        check_equal(
            f"compose {name} command -i",
            grab(text, r'(?<!\S)-i "?([^"\s]+)"?'),
            expected("CAPTURE_IFACE"),
        )

# R6-DB provenance: the exporter reads these from the container environment.
ndpi = services.get("ndpi")
if isinstance(ndpi, dict):
    environment = ndpi.get("environment") or {}
    if isinstance(environment, list):
        pairs = dict(item.split("=", 1) for item in environment if "=" in str(item))
    elif isinstance(environment, dict):
        pairs = {str(key): str(value) for key, value in environment.items()}
    else:
        pairs = {}
    for key in (
        "XBITS_NDPI_BINARY_SHA256",
        "XBITS_NDPI_CONFIG_SHA256",
        "XBITS_EXPORTER_BINARY_SHA256",
        "XBITS_EXPORTER_CONFIG_SHA256",
        "XBITS_LICENSE_SHA256",
    ):
        check_equal(f"compose ndpi environment {key}", pairs.get(key), expected(key))

for message in errors:
    print(f"ERR {message}")
if errors:
    sys.exit(1)
print("OK every resolved compose image, uid/gid, interface and provenance value matches the certified engines.env")
sys.exit(0)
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
                OK\ *) pass "${line#OK }" ;;
                ERR\ *) fail_check "${line#ERR }" ;;
                *) printf '%s\n' "$line" ;;
            esac
        done < "$report"
        fail=1
    fi
    /usr/bin/rm -f "$config_json" "$report"
}

check_image_manifest() {
    # Args are engine:ENV_KEY pairs. Every pair is mandatory: the DB plugin is
    # never skipped (R6-DB), and a missing manifest entry or tag fails closed
    # until the Actions build registers the approved immutable image id.
    if [ ! -x "$DOCKER_BIN" ]; then
        fail_check "docker is not available at $DOCKER_BIN; cannot verify image IDs against $IMAGE_MANIFEST"
        return
    fi
    report=$(/usr/bin/mktemp) || {
        fail_check "cannot create a temporary file for the image identity report"
        return
    }
    if /usr/bin/python3 - "$ENGINES_ENV" "$IMAGE_MANIFEST" "$DOCKER_BIN" "$@" >"$report" 2>&1 <<'PY'
import json
import subprocess
import sys

env_path, manifest_path, docker_bin = sys.argv[1], sys.argv[2], sys.argv[3]
pairs = [item.split(":", 1) for item in sys.argv[4:]]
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

if not isinstance(manifest, dict) or not isinstance(manifest.get("images"), list):
    print(f"ERR {manifest_path} must contain an images list")
    sys.exit(1)

# The historical inventory remains a local-only input. Any Actions marker makes
# the complete evidence contract mandatory, so deleting evidence_source cannot
# turn provenance verification into a silent no-op.
import hashlib
import re
import zipfile
from pathlib import Path

actions_markers = {
    "head_sha",
    "run_id",
    "run_attempt",
    "run_url",
    "workflow_run",
    "source_manifest",
    "aggregate_artifact",
    "base_inventory",
    "derived_from_aggregate",
    "evidence_source",
}
actions_intent = manifest.get("local_only") is False or any(
    field in manifest for field in actions_markers
)
local_inventory = manifest.get("local_only") is True and not any(
    field in manifest for field in actions_markers
)
provenance_errors = []


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def sha256_path(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_object(name):
    value = manifest.get(name)
    if not isinstance(value, dict):
        provenance_errors.append(f"{name} metadata is missing")
        return None
    return value


if not actions_intent and not local_inventory:
    provenance_errors.append(
        "manifest must declare local_only=true or complete GitHub Actions provenance"
    )

if actions_intent:
    if manifest.get("evidence_source") != "github_actions":
        provenance_errors.append("evidence_source must be github_actions")
    if manifest.get("status") != "pass" or manifest.get("local_only") is not False:
        provenance_errors.append("status must be pass and local_only must be false")

    head_sha = manifest.get("head_sha")
    if not isinstance(head_sha, str) or re.fullmatch(r"[0-9a-f]{40}", head_sha) is None:
        provenance_errors.append("head_sha must be a full lowercase commit SHA")
        head_sha = None
    run_id = manifest.get("run_id")
    if isinstance(run_id, bool) or not isinstance(run_id, (str, int)) or not str(
        run_id
    ).isdigit():
        provenance_errors.append("run_id must be numeric")
        run_id = None
    run_attempt = manifest.get("run_attempt")
    if isinstance(run_attempt, bool) or not isinstance(run_attempt, int) or run_attempt < 1:
        provenance_errors.append("run_attempt must be a positive integer")
        run_attempt = None
    run_url = manifest.get("run_url")
    run_url_match = (
        re.fullmatch(
            r"https://github\.com/Cxiyuan/xbits-NTM/actions/runs/[0-9]+", run_url
        )
        if isinstance(run_url, str)
        else None
    )
    if run_url_match is None:
        provenance_errors.append(
            "run_url must identify a GitHub Actions run in Cxiyuan/xbits-NTM"
        )
        run_url = None
    elif run_id is not None and run_url.rsplit("/", 1)[-1] != str(run_id):
        provenance_errors.append("run_url id must match run_id")

    workflow_run = evidence_object("workflow_run")
    if workflow_run is not None:
        if (
            run_id is None
            or str(workflow_run.get("id")) != str(run_id)
            or workflow_run.get("attempt") != run_attempt
            or workflow_run.get("head_sha") != head_sha
            or workflow_run.get("url") != run_url
            or workflow_run.get("path") != ".github/workflows/engine-images.yml"
        ):
            provenance_errors.append("workflow_run does not match the manifest coordinates")

    source_manifest = evidence_object("source_manifest")
    source_sha = None
    if source_manifest is not None:
        if source_manifest.get("name") != "images.json":
            provenance_errors.append("source_manifest.name must be images.json")
        if source_manifest.get("packaged_name") != "engine-images-source.json":
            provenance_errors.append(
                "source_manifest.packaged_name must be engine-images-source.json"
            )
        source_sha = source_manifest.get("sha256")
        if not isinstance(source_sha, str) or re.fullmatch(
            r"[0-9a-f]{64}", source_sha
        ) is None:
            provenance_errors.append("source_manifest.sha256 is invalid")
            source_sha = None

    base_inventory = evidence_object("base_inventory")
    base_sha = None
    if base_inventory is not None:
        if base_inventory.get("name") != "engine-images-base.json":
            provenance_errors.append("base_inventory.name must be engine-images-base.json")
        if base_inventory.get("packaged_name") != "engine-images-base.json":
            provenance_errors.append(
                "base_inventory.packaged_name must be engine-images-base.json"
            )
        base_sha = base_inventory.get("sha256")
        if not isinstance(base_sha, str) or re.fullmatch(r"[0-9a-f]{64}", base_sha) is None:
            provenance_errors.append("base_inventory.sha256 is invalid")
            base_sha = None

    aggregate_artifact = evidence_object("aggregate_artifact")
    aggregate_sha = None
    if aggregate_artifact is not None:
        if not str(aggregate_artifact.get("id", "")).isdigit():
            provenance_errors.append("aggregate_artifact.id must be numeric")
        expected_artifact_name = (
            f"engine-images-linux-amd64-{head_sha}" if head_sha else None
        )
        if aggregate_artifact.get("name") != expected_artifact_name:
            provenance_errors.append("aggregate_artifact.name does not match head_sha")
        if aggregate_artifact.get("packaged_name") != "engine-images-artifact.zip":
            provenance_errors.append(
                "aggregate_artifact.packaged_name must be engine-images-artifact.zip"
            )
        aggregate_digest = aggregate_artifact.get("digest")
        if not isinstance(aggregate_digest, str) or re.fullmatch(
            r"sha256:[0-9a-f]{64}", aggregate_digest
        ) is None:
            provenance_errors.append("aggregate_artifact.digest is invalid")
        else:
            aggregate_sha = aggregate_digest.removeprefix("sha256:")

    derived = evidence_object("derived_from_aggregate")
    derived_sha = None
    if derived is not None:
        if derived.get("transformation") != "capture-preflight-enrichment-v2":
            provenance_errors.append("derived_from_aggregate.transformation is invalid")
        engine_images = derived.get("engine_images")
        if not isinstance(engine_images, dict):
            provenance_errors.append("derived_from_aggregate.engine_images is missing")
        else:
            if engine_images.get("name") != "engine-images.json":
                provenance_errors.append(
                    "derived_from_aggregate.engine_images.name must be engine-images.json"
                )
            derived_sha = engine_images.get("sha256")
            if not isinstance(derived_sha, str) or re.fullmatch(
                r"[0-9a-f]{64}", derived_sha
            ) is None:
                provenance_errors.append(
                    "derived_from_aggregate.engine_images.sha256 is invalid"
                )
                derived_sha = None

    manifest_dir = Path(manifest_path).resolve().parent
    source_path = manifest_dir / "engine-images-source.json"
    base_path = manifest_dir / "engine-images-base.json"
    aggregate_path = manifest_dir / "engine-images-artifact.zip"
    for path in (source_path, base_path, aggregate_path):
        if not path.is_file() or path.is_symlink():
            provenance_errors.append(f"required evidence file is missing: {path.name}")

    if source_path.is_file() and not source_path.is_symlink() and source_sha is not None:
        if sha256_path(source_path) != source_sha:
            provenance_errors.append("engine-images-source.json sha256 mismatch")
    if base_path.is_file() and not base_path.is_symlink() and base_sha is not None:
        if sha256_path(base_path) != base_sha:
            provenance_errors.append("engine-images-base.json sha256 mismatch")
        else:
            try:
                base_document = json.loads(base_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                provenance_errors.append("engine-images-base.json is not valid JSON")
            else:
                if not isinstance(base_document, dict) or base_document.get(
                    "local_only"
                ) is not True:
                    provenance_errors.append(
                        "engine-images-base.json must be a local-only inventory"
                    )
    if aggregate_path.is_file() and not aggregate_path.is_symlink() and aggregate_sha is not None:
        if sha256_path(aggregate_path) != aggregate_sha:
            provenance_errors.append("engine-images-artifact.zip sha256 mismatch")
        elif source_sha is not None and derived_sha is not None:
            try:
                with zipfile.ZipFile(aggregate_path) as archive:
                    members = [
                        item.filename for item in archive.infolist() if not item.is_dir()
                    ]
                    required_members = {
                        "images.json",
                        "images-actions.json",
                        "engine-images.json",
                        "SHA256SUMS",
                    }
                    if len(members) != len(set(members)) or set(members) != required_members:
                        provenance_errors.append(
                            "aggregate artifact member set is not sealed"
                        )
                    else:
                        aggregate_source = archive.read("images.json")
                        aggregate_engine_images = archive.read("engine-images.json")
                        aggregate_actions = archive.read("images-actions.json")
                        aggregate_sums = archive.read("SHA256SUMS")
                        if sha256_bytes(aggregate_source) != source_sha:
                            provenance_errors.append(
                                "aggregate images.json differs from packaged source"
                            )
                        if source_path.read_bytes() != aggregate_source:
                            provenance_errors.append(
                                "packaged source bytes differ from aggregate images.json"
                            )
                        if sha256_bytes(aggregate_engine_images) != derived_sha:
                            provenance_errors.append(
                                "aggregate engine-images.json derivation sha256 mismatch"
                            )
                        if aggregate_actions != aggregate_source:
                            provenance_errors.append(
                                "aggregate images-actions.json differs from images.json"
                            )
                        expected_sums = {
                            "images.json": sha256_bytes(aggregate_source),
                            "images-actions.json": sha256_bytes(aggregate_actions),
                            "engine-images.json": sha256_bytes(aggregate_engine_images),
                        }
                        actual_sums = {}
                        for line in aggregate_sums.decode("ascii").splitlines():
                            parts = line.split()
                            if len(parts) != 2:
                                provenance_errors.append(
                                    "aggregate SHA256SUMS has an invalid line"
                                )
                                continue
                            actual_sums[parts[1]] = parts[0]
                        if actual_sums != expected_sums:
                            provenance_errors.append(
                                "aggregate SHA256SUMS does not bind the sealed members"
                            )
                        try:
                            aggregate_document = json.loads(aggregate_engine_images)
                        except (UnicodeDecodeError, ValueError):
                            provenance_errors.append(
                                "aggregate engine-images.json is not valid JSON"
                            )
                        else:
                            aggregate_entries = (
                                aggregate_document.get("images")
                                if isinstance(aggregate_document, dict)
                                else None
                            )
                            if not isinstance(aggregate_entries, list):
                                provenance_errors.append(
                                    "aggregate engine-images.json has no images list"
                                )
                            else:
                                expected_engines = {"suricata", "zeek", "ndpi"}
                                coordinate_fields = (
                                    "version",
                                    "image",
                                    "image_id",
                                    "manifest_digest",
                                    "config_digest",
                                    "oci_index_digest",
                                )

                                def valid_coordinates(entry):
                                    if not isinstance(entry, dict):
                                        return False
                                    for field in coordinate_fields:
                                        if field not in entry:
                                            return False
                                    if not isinstance(entry["version"], str) or not entry["version"]:
                                        return False
                                    if not isinstance(entry["image"], str) or not entry["image"]:
                                        return False
                                    for field in ("image_id", "manifest_digest", "config_digest", "oci_index_digest"):
                                        if not isinstance(entry[field], str) or re.fullmatch(
                                            r"sha256:[0-9a-f]{64}", entry[field]
                                        ) is None:
                                            return False
                                    return True

                                aggregate_by_engine = {}
                                for entry in aggregate_entries:
                                    engine = entry.get("engine") if isinstance(entry, dict) else None
                                    if engine not in expected_engines:
                                        provenance_errors.append(
                                            "aggregate engine-images.json has an unexpected engine"
                                        )
                                        continue
                                    if engine in aggregate_by_engine:
                                        provenance_errors.append(
                                            f"aggregate engine-images.json duplicates {engine}"
                                        )
                                        continue
                                    if not valid_coordinates(entry):
                                        provenance_errors.append(
                                            f"aggregate engine-images.json has invalid {engine} coordinates"
                                        )
                                        continue
                                    aggregate_by_engine[engine] = entry
                                missing_aggregate = sorted(expected_engines - set(aggregate_by_engine))
                                if missing_aggregate:
                                    provenance_errors.append(
                                        "aggregate engine-images.json is missing: "
                                        + ", ".join(missing_aggregate)
                                    )
                                installed_by_engine = {}
                                for entry in manifest.get("images", []):
                                    if isinstance(entry, dict) and entry.get("engine") in {
                                        "suricata",
                                        "zeek",
                                        "ndpi",
                                    }:
                                        installed_by_engine.setdefault(
                                            entry["engine"], []
                                        ).append(entry)
                                for engine in sorted(expected_engines):
                                    aggregate_entry = aggregate_by_engine.get(engine)
                                    installed_entries = installed_by_engine.get(engine, [])
                                    if aggregate_entry is None:
                                        continue
                                    if len(installed_entries) != 1:
                                        provenance_errors.append(
                                            f"installed engine-images.json must contain exactly one {engine} entry"
                                        )
                                        continue
                                    installed_entry = installed_entries[0]
                                    if not valid_coordinates(installed_entry):
                                        provenance_errors.append(
                                            f"installed engine-images.json has invalid {engine} coordinates"
                                        )
                                        continue
                                    expected = {field: aggregate_entry[field] for field in coordinate_fields}
                                    actual = {field: installed_entry[field] for field in coordinate_fields}
                                    if actual != expected:
                                        provenance_errors.append(
                                            f"installed {engine} entry differs from aggregate images.json"
                                        )
            except (OSError, zipfile.BadZipFile, RuntimeError):
                provenance_errors.append("engine-images-artifact.zip is not a valid archive")

if not actions_intent:
    print("NOTE local inventory is not GitHub Actions deployment evidence")

if actions_intent:
    db_entries = [
        item
        for item in manifest.get("images", [])
        if isinstance(item, dict) and item.get("engine") == "db_plugin"
    ]
    zeek_entries = [
        item
        for item in manifest.get("images", [])
        if isinstance(item, dict) and item.get("engine") == "zeek"
    ]
    if len(db_entries) != 1:
        provenance_errors.append(
            "install manifest must contain exactly one final DB plugin entry"
        )
    elif len(zeek_entries) != 1:
        provenance_errors.append(
            "install manifest must contain exactly one Zeek deployment entry"
        )
    else:
        db_entry = db_entries[0]
        db_source_commit = db_entry.get("source_commit")
        if not isinstance(db_source_commit, str) or re.fullmatch(
            r"[0-9a-f]{40}", db_source_commit
        ) is None:
            provenance_errors.append("DB plugin source commit is invalid")
            db_source_commit = None
        expected_tag = f"xbits-zeek-db:{db_source_commit}"
        db_id = db_entry.get("image_id")
        if db_entry.get("pending_actions_build") is True:
            provenance_errors.append("DB plugin image Actions build is still pending")
        if db_entry.get("delivery_eligible") is not True:
            provenance_errors.append("DB plugin image is not delivery eligible")
        if db_entry.get("image") != expected_tag:
            provenance_errors.append(
                "DB plugin image tag is not bound to the release head"
            )
        if not isinstance(db_id, str) or re.fullmatch(
            r"sha256:[0-9a-f]{64}", db_id
        ) is None:
            provenance_errors.append("DB plugin image id is invalid")
        elif db_entry.get("tags") != {expected_tag: db_id}:
            provenance_errors.append(
                "DB plugin tags do not bind the immutable image id"
            )
        if db_id != zeek_entries[0].get("image_id"):
            provenance_errors.append(
                "DB plugin image id differs from the Zeek deployment image id"
            )
        db_source_tree = db_entry.get("source_tree")
        if not isinstance(db_source_tree, str) or re.fullmatch(
            r"[0-9a-f]{40}", db_source_tree
        ) is None:
            provenance_errors.append("DB plugin source tree is invalid")
        db_build = db_entry.get("build")
        if not isinstance(db_build, dict):
            provenance_errors.append("DB plugin build evidence is missing")
        else:
            run_id = db_build.get("run_id")
            artifact_id = db_build.get("artifact_id")
            if (
                db_build.get("source") != "github_actions"
                or db_build.get("workflow")
                != ".github/workflows/db-plugin-image.yml"
                or db_build.get("head_sha") != db_source_commit
            ):
                provenance_errors.append(
                    "DB plugin build is not bound to the final GitHub Actions workflow"
                )
            if isinstance(run_id, bool) or not str(run_id).isdigit():
                provenance_errors.append("DB plugin run id is invalid")
            elif db_build.get("run_url") != (
                "https://github.com/Cxiyuan/xbits-NTM/actions/runs/" + str(run_id)
            ):
                provenance_errors.append(
                    "DB plugin run URL is not the current repository run"
                )
            if isinstance(artifact_id, bool) or not str(artifact_id).isdigit():
                provenance_errors.append("DB plugin artifact id is invalid")
            if db_build.get("artifact_name") != (
                "xbits-zeek-db-image-" + str(db_source_commit)
            ):
                provenance_errors.append("DB plugin artifact name is invalid")
            if not isinstance(db_build.get("artifact_digest"), str) or re.fullmatch(
                r"sha256:[0-9a-f]{64}", db_build.get("artifact_digest", "")
            ) is None:
                provenance_errors.append("DB plugin artifact digest is invalid")
            if db_build.get("archive_name") != (
                "xbits-zeek-db-" + str(db_source_commit) + ".docker.tar.zst"
            ):
                provenance_errors.append("DB plugin archive name is invalid")
            for field in (
                "archive_sha256",
                "image_release_sha256",
                "runtime_manifest_sha256",
                "packages_manifest_sha256",
            ):
                if not isinstance(db_build.get(field), str) or re.fullmatch(
                    r"[0-9a-f]{64}", db_build.get(field, "")
                ) is None:
                    provenance_errors.append(
                        f"DB plugin {field} is invalid"
                    )

if provenance_errors:
    for error in provenance_errors:
        print(f"ERR {manifest_path} provenance: {error}")
    sys.exit(1)

by_engine = {}
for item in manifest.get("images", []):
    if isinstance(item, dict):
        by_engine.setdefault(item.get("engine"), []).append(item)

failed = False
verified_ids = {}
for engine, key in pairs:
    tag = values.get(key, "")
    if not tag:
        print(f"ERR engines.env {key} is empty; cannot verify the image identity")
        failed = True
        continue
    entries = by_engine.get(engine, [])
    if not entries:
        print(f"ERR {manifest_path} has no {engine} entry; register the approved image after the Actions build")
        failed = True
        continue
    expected = None
    pending = False
    for item in entries:
        tags = item.get("tags") or {}
        if tag in tags:
            expected = tags[tag]
            break
        image_record = item.get("image")
        if isinstance(image_record, dict):
            if tag == image_record.get("tag"):
                expected = image_record.get("image_id")
                break
        elif tag == image_record:
            expected = item.get("image_id")
            break
        if tag == item.get("image_id"):
            expected = item.get("image_id")
            break
        if item.get("pending_actions_build"):
            pending = True
    if not expected:
        if pending:
            print(
                f"ERR {engine} image {key}={tag} is not registered as an approved image id in "
                f"{manifest_path} (Actions build pending; old IDs are void)"
            )
        else:
            print(f"ERR {manifest_path} has no approved entry for {engine} {key}={tag}")
        failed = True
        continue
    try:
        actual = subprocess.check_output(
            [docker_bin, "image", "inspect", "--format", "{{.Id}}", tag],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception as exc:  # noqa: BLE001 - report the docker failure verbatim
        print(f"ERR docker image inspect {tag} failed: {exc}")
        failed = True
        continue
    if actual != expected:
        print(
            f"ERR {engine} image {tag} id {actual} does not match the approved manifest entry {expected}"
        )
        failed = True
    else:
        verified_ids[engine] = actual
        print(f"OK {engine} image {tag} id matches the approved manifest")

# R6-DB runtime: the compose file starts the Zeek service with ${ZEEK_IMAGE}
# only, so a DB_PLUGIN_IMAGE tag that passes its own manifest check is useless
# unless it resolves to the same image ID (tags may differ, the ID may not).
if "zeek" in verified_ids and "db_plugin" in verified_ids:
    if verified_ids["zeek"] != verified_ids["db_plugin"]:
        print(
            "ERR DB_PLUGIN_IMAGE id "
            f"{verified_ids['db_plugin']} does not match ZEEK_IMAGE id "
            f"{verified_ids['zeek']}; docker-compose.engines.yml runs "
            "${ZEEK_IMAGE}, so both keys must resolve to the same image ID "
            "(the tags may differ)"
        )
        failed = True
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
    /usr/bin/rm -f "$report"
}

check_images() {
    # The DB plugin image is part of every engines check: DB typed logs come
    # from that image, so it must never be silently skipped (R6-DB).
    check_image_manifest \
        "suricata:SURICATA_IMAGE" \
        "zeek:ZEEK_IMAGE" \
        "ndpi:NDPI_IMAGE" \
        "db_plugin:DB_PLUGIN_IMAGE"
}

check_db_plugin() {
    # Compare against the Zeek runtime image as well: the compose file only
    # expands ${ZEEK_IMAGE}, so the DB plugin tag only matters if it is the same
    # image ID (R6-DB runtime, PM option 1).
    check_image_manifest "zeek:ZEEK_IMAGE" "db_plugin:DB_PLUGIN_IMAGE"
}

# --------------------------------------------------------------------------
# Component checks
# --------------------------------------------------------------------------
# Platform egress trust is optional before the first bind, but when present every
# path must be fail-closed: root-owned active record readable only by the gateway
# group, and a gateway-group-writable intent directory with the setgid bit so
# group ownership cannot drift.
check_platform_trust() {
    label=$1
    if [ -e "$PLATFORM_TRUST_DIR" ]; then
        need_dir_mode_owner "$label trust dir" "$PLATFORM_TRUST_DIR" 750 "$ROOT_UID" "$CONFIG_GROUP"
        trust_record="$PLATFORM_TRUST_DIR/trust.json"
        if [ -e "$trust_record" ]; then
            need_file_mode_owner "$label trust record" "$trust_record" 640 "$ROOT_UID" "$CONFIG_GROUP"
        else
            pass "$label trust record $trust_record absent; platform egress is fail-closed until a certificate is bound"
        fi
    else
        pass "$label trust dir $PLATFORM_TRUST_DIR absent; platform egress is fail-closed until the first bind"
    fi
    need_dir_mode_owner "$label settings platform_ip parent" "$(dirname "$PLATFORM_SETTINGS_IP_DIR")" 755 "$ROOT_UID" "$ROOT_GID"
    need_dir_mode_owner "$label settings platform_ip dir" "$PLATFORM_SETTINGS_IP_DIR" 750 "$UID_EXPECTED" "$CONFIG_GROUP"
    if [ -e "$PLATFORM_INTENT_DIR" ]; then
        need_dir_mode_owner "$label intent dir" "$PLATFORM_INTENT_DIR" 2770 "$ROOT_UID" "$PLATFORM_INTENT_GROUP"
        intent_record="$PLATFORM_INTENT_DIR/apply.json"
        if [ -e "$intent_record" ]; then
            actual_mode=$(/usr/bin/stat -c '%a' "$intent_record" 2>/dev/null || echo '?')
            actual_owner=$(/usr/bin/stat -c '%u' "$intent_record" 2>/dev/null || echo '?')
            if [ -L "$intent_record" ] || [ ! -f "$intent_record" ]; then
                fail_check "$label intent record $intent_record must be a regular file"
            elif [ "$actual_owner" != "$UID_EXPECTED" ] || [ "$actual_mode" != "660" ]; then
                fail_check "$label intent record $intent_record is mode $actual_mode uid $actual_owner, expected mode 660 uid $UID_EXPECTED"
            else
                pass "$label intent record $intent_record mode $actual_mode uid $actual_owner"
            fi
        else
            pass "$label intent record $intent_record absent"
        fi
    else
        pass "$label intent dir $PLATFORM_INTENT_DIR absent"
    fi
    # The dedicated intent group is granted only to capture-gateway via
    # SupplementaryGroups; its /etc/group member list must stay empty so the
    # connector (same UID 1000) never inherits write access.
    group_members=$(/usr/bin/getent group "$PLATFORM_INTENT_GROUP" 2>/dev/null | /usr/bin/cut -d: -f4)
    if [ -z "$group_members" ]; then
        pass "$label intent group $PLATFORM_INTENT_GROUP has no /etc/group members"
    else
        fail_check "$label intent group $PLATFORM_INTENT_GROUP must have an empty member list, got '$group_members'"
    fi
    if [ -f "$PLATFORM_CAPTURE_UNIT" ]; then
        if /usr/bin/grep -q '^SupplementaryGroups=.*xbits-platform-trust' "$PLATFORM_CAPTURE_UNIT"; then
            pass "$label capture-gateway unit is granted the intent group"
        else
            fail_check "$label capture-gateway unit must list xbits-platform-trust in SupplementaryGroups"
        fi
    fi
    if [ -f "$PLATFORM_CONNECTOR_UNIT" ]; then
        if /usr/bin/grep -q '^SupplementaryGroups=.*xbits-platform-trust' "$PLATFORM_CONNECTOR_UNIT"; then
            fail_check "$label connector unit must not list the intent group"
        else
            pass "$label connector unit is not granted the intent group"
        fi
    fi
}

preflight_capture() {
    echo "# capture-gateway"
    need_exec "$CAPTURE_BIN"
    need_dir_mode_owner "config root" "$CONFIG_ROOT" 750 "$ROOT_UID" "$CONFIG_GROUP"
    need_dir_mode_owner "capture config dir" "$CONFIG_ROOT/capture-gateway" 750 "$ROOT_UID" "$CONFIG_GROUP"
    need_file_mode_owner "capture config" "$CAPTURE_CONFIG" 640 "$ROOT_UID" "$CONFIG_GROUP"
    check_no_legacy_paths "capture" "$CAPTURE_CONFIG"
    if [ -e "$CAPTURE_ENV" ]; then
        need_file_mode_owner "capture env" "$CAPTURE_ENV" 600 "$ROOT_UID" "$ROOT_GID"
        check_env_file_keys "capture" "$CAPTURE_ENV"
    else
        pass "optional $CAPTURE_ENV absent (unit Environment= defaults apply)"
    fi
    check_platform_trust "capture"
    need_file "$SURICATA_CONFIG"
    need_file "$RENDERER"
    if [ -d "$CAPTURE_STATE" ]; then
        need_dir_mode_owner "capture state" "$CAPTURE_STATE" 700 "$UID_EXPECTED"
    else
        pass "capture state $CAPTURE_STATE absent; a new empty state will be created (record this decision)"
    fi
    check_parent_state_dir
    check_groups
}

check_connector_uid_contract() {
    # Peer-UID grouping is part of the local-socket trust boundary: one
    # dedicated non-zero UID per (engine, instance_id) shared by all of its
    # streams/sockets, distinct across engine groups, and never equal to the
    # sideband/capture-attestation UID.
    report=$(/usr/bin/mktemp) || {
        fail_check "cannot create a temporary file for the connector UID report"
        return
    }
    if /usr/bin/python3 - "$CONNECTOR_CONFIG" >"$report" 2>&1 <<'PY'
import json
import sys

try:
    with open(sys.argv[1], "r", encoding="utf-8") as handle:
        config = json.load(handle)
except (OSError, ValueError) as exc:
    print(f"ERR cannot read connector config: {exc}")
    sys.exit(1)

bindings = config.get("bindings")
if not isinstance(bindings, list) or not bindings:
    print("ERR connector bindings must be a non-empty list")
    sys.exit(1)
sideband_uid = config.get("sideband_uid", 0)
if sideband_uid is None:
    # Runtime JSON decoding leaves the zero value when the field is omitted;
    # an omitted raw sideband_uid is treated exactly like 0 so a configured
    # capture_attestation can supply the effective UID.
    sideband_uid = 0
if isinstance(sideband_uid, bool) or not isinstance(sideband_uid, int):
    print("ERR sideband_uid must be an integer UID when present")
    sys.exit(1)
def trimmed(value):
    return value.strip() if isinstance(value, str) else ""

attestation = config.get("capture_attestation") or {}
if not isinstance(attestation, dict):
    print("ERR capture_attestation must be an object")
    sys.exit(1)
uid = attestation.get("uid", 0)
trusted_uid = attestation.get("trusted_uid", 0)
window_ms = attestation.get("window_ms", 0)
for name, value in (("uid", uid), ("trusted_uid", trusted_uid), ("window_ms", window_ms)):
    if not isinstance(value, int) or isinstance(value, bool):
        print(f"ERR capture_attestation.{name} must be an integer")
        sys.exit(1)
if uid < 0 or trusted_uid < 0:
    print("ERR capture_attestation uid/trusted_uid must be >= 0")
    sys.exit(1)
if window_ms < 0:
    print("ERR capture_attestation.window_ms must be >= 0")
    sys.exit(1)
configured = bool(
    trimmed(attestation.get("socket_path"))
    or trimmed(attestation.get("recorder_instance_id"))
    or uid != 0
    or trusted_uid != 0
    or window_ms != 0
)
effective_sideband_uid = trusted_uid if trusted_uid != 0 else uid if configured else sideband_uid
if effective_sideband_uid <= 0:
    print("ERR effective sideband/capture_attestation UID must be a dedicated non-zero UID (raw sideband_uid may be zero only when capture_attestation supplies one)")
    sys.exit(1)

groups = {}
uids = {}
for index, binding in enumerate(bindings):
    if not isinstance(binding, dict):
        print(f"ERR binding {index} is not an object")
        sys.exit(1)
    engine = str(binding.get("engine", ""))
    instance = str(binding.get("instance_id", ""))
    peer_uid = binding.get("peer_uid")
    if not engine or not instance:
        print(f"ERR binding {index} is missing engine/instance_id")
        sys.exit(1)
    if not isinstance(peer_uid, int) or isinstance(peer_uid, bool) or peer_uid <= 0:
        print(f"ERR binding {binding.get('source_id', index)} peer_uid must be a dedicated non-zero UID")
        sys.exit(1)
    group = (engine, instance)
    label = f"(engine={engine}, instance_id={instance})"
    if group in groups and groups[group] != peer_uid:
        print(f"ERR engine group {label} must share one peer_uid")
        sys.exit(1)
    if group not in groups:
        if peer_uid in uids:
            print(f"ERR peer_uid {peer_uid} is shared by {uids[peer_uid]} and {label}; every engine group needs its own UID")
            sys.exit(1)
        groups[group] = peer_uid
        uids[peer_uid] = label
    if peer_uid == effective_sideband_uid:
        print(f"ERR sideband_uid {effective_sideband_uid} must differ from engine group {label} peer_uid")
        sys.exit(1)
print(f"OK connector peer_uid groups={len(groups)} bindings={len(bindings)} sideband_uid={effective_sideband_uid}")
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
    /usr/bin/rm -f "$report"
}

preflight_connector() {
    echo "# kafka connector gateway"
    need_exec "$CONNECTOR_BIN"
    need_dir_mode_owner "config root" "$CONFIG_ROOT" 750 "$ROOT_UID" "$CONFIG_GROUP"
    need_dir_mode_owner "connector config dir" "$CONFIG_ROOT/connector-gateway" 750 "$ROOT_UID" "$CONFIG_GROUP"
    need_file_mode_owner "connector config" "$CONNECTOR_CONFIG" 640 "$ROOT_UID" "$CONFIG_GROUP"
    check_no_legacy_paths "connector" "$CONNECTOR_CONFIG"
    if [ -e "$CONNECTOR_ENV" ]; then
        need_file_mode_owner "connector env" "$CONNECTOR_ENV" 600 "$ROOT_UID" "$ROOT_GID"
        check_env_file_keys "connector" "$CONNECTOR_ENV"
    else
        pass "optional $CONNECTOR_ENV absent (unit Environment= defaults apply)"
    fi
    state_root=$(/usr/bin/python3 - "$CONNECTOR_CONFIG" <<'PY' 2>/dev/null
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    config = json.load(handle)
print(config.get("state_root", ""))
print(config.get("epoch_high_water_root", ""))
PY
    )
    if [ -z "$state_root" ]; then
        fail_check "cannot read state_root/epoch_high_water_root from $CONNECTOR_CONFIG"
    else
        state_dir=$(printf '%s\n' "$state_root" | /usr/bin/sed -n '1p')
        epoch_dir=$(printf '%s\n' "$state_root" | /usr/bin/sed -n '2p')
        if [ -z "$state_dir" ]; then
            fail_check "connector config has no state_root"
        else
            need_dir_mode_owner "connector state_root" "$state_dir" 700 "$UID_EXPECTED"
            registration="$state_dir/registration.json"
            if [ -f "$registration" ]; then
                need_file_mode_owner "connector registration" "$registration" 600 "$UID_EXPECTED"
                check_registration "$registration" "$CONNECTOR_CONFIG"
            else
                fail_check "connector registration $registration is missing; run LOCAL-STATE.txt section 8 Case A (legacy marker migration) or the confirmed --init-local-state first installation, never recover by hand"
            fi
        fi
        if [ -n "$epoch_dir" ] && [ "$epoch_dir" != "null" ]; then
            need_dir_mode_owner "connector epoch high-water root" "$epoch_dir" 700 "$UID_EXPECTED"
        fi
    fi
    if [ -e "$LEGACY_MARKER" ]; then
        fail_check "legacy marker $LEGACY_MARKER still exists; migrate it with LOCAL-STATE.txt section 8 Case A (backup, mv, never copy) before starting"
    else
        pass "legacy marker $LEGACY_MARKER is absent"
    fi
    check_connector_uid_contract
    if "$CONNECTOR_BIN" --config "$CONNECTOR_CONFIG" --check-config >/dev/null 2>&1; then
        pass "connector --check-config"
    else
        fail_check "connector --check-config failed for $CONNECTOR_CONFIG"
    fi
    check_platform_trust "connector"
    check_parent_state_dir
    check_groups
}

preflight_engines() {
    echo "# xbits engines"
    need_file "$COMPOSE"
    need_file "$RENDERER"
    need_file "$IMAGE_MANIFEST"
    need_file_mode_owner "engine image manifest" "$IMAGE_MANIFEST" 644 "$ROOT_UID" "$ROOT_GID"
    need_file "$ENGINES_ENV"
    if [ -f "$ENGINES_ENV" ]; then
        # Read by systemd as root through EnvironmentFile and overriding the
        # unit's Environment=, so it must be root:root 0600 (uid, gid, mode).
        need_file_mode_owner "engines env" "$ENGINES_ENV" 600 "$ROOT_UID" "$ROOT_GID"
        check_env_file_keys "engines" "$ENGINES_ENV"
        for key in $ENGINE_ENV_KEYS; do
            value=$(/usr/bin/sed -n "s/^$key=//p" "$ENGINES_ENV" | /usr/bin/tail -n 1)
            if [ -n "$value" ]; then
                pass "engines.env $key is set"
            else
                fail_check "engines.env $key is empty or missing (see DEPLOYMENT.txt section 6; do not invent image tags or provenance digests)"
            fi
        done
        check_images
        check_compose_env
    fi
    check_parent_state_dir
    # N2: the rendered Zeek config must live in a root-owned directory so the
    # UID 1000 gateway cannot swap it for a symlink to another root-readable
    # file that the compose `:ro` bind would dereference.
    need_dir_mode_owner "zeek config root" "$RUNTIME_CONFIG_ROOT" 755 "$ROOT_UID" "$ROOT_GID"
    rendered="$RUNTIME_CONFIG_ROOT/zeek-plugin.conf"
    if [ -e "$rendered" ]; then
        need_file_mode_owner "zeek config" "$rendered" 644 "$ROOT_UID" "$ROOT_GID"
    else
        pass "zeek config $rendered absent; xbits-engines.service renders it before compose"
    fi
}

preflight_db() {
    echo "# zeek xbits-db plugin image"
    need_file "$IMAGE_MANIFEST"
    need_file_mode_owner "engine image manifest" "$IMAGE_MANIFEST" 644 "$ROOT_UID" "$ROOT_GID"
    need_file "$ENGINES_ENV"
    if [ -f "$ENGINES_ENV" ]; then
        need_file_mode_owner "engines env" "$ENGINES_ENV" 600 "$ROOT_UID" "$ROOT_GID"
        value=$(/usr/bin/sed -n 's/^DB_PLUGIN_IMAGE=//p' "$ENGINES_ENV" | /usr/bin/tail -n 1)
        if [ -n "$value" ]; then
            pass "engines.env DB_PLUGIN_IMAGE is set"
        else
            fail_check "engines.env DB_PLUGIN_IMAGE is empty or missing; register the approved DB plugin image tag from the Actions build"
        fi
        zeek_value=$(/usr/bin/sed -n 's/^ZEEK_IMAGE=//p' "$ENGINES_ENV" | /usr/bin/tail -n 1)
        if [ -n "$zeek_value" ]; then
            pass "engines.env ZEEK_IMAGE is set"
        else
            fail_check "engines.env ZEEK_IMAGE is empty or missing; the DB plugin image must be the Zeek runtime image and cannot be compared"
        fi
        check_db_plugin
    fi
}

case "$MODE" in
    --trust-only) check_platform_trust "trust-only" ;;
    --capture) preflight_capture ;;
    --connector) preflight_connector ;;
    --engines) preflight_engines ;;
    --db) preflight_db ;;
    --all)
        preflight_connector
        preflight_capture
        preflight_engines
        ;;
    *)
        usage
        exit 2
        ;;
esac

if [ "$fail" -ne 0 ]; then
    echo "preflight FAILED: fix every FAIL above before starting the unit" >&2
    exit 1
fi
echo "preflight ok ($MODE)"
