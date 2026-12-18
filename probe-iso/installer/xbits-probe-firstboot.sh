#!/bin/bash
# First boot for the offline xbits probe.
#
# Installs the bundled Docker packages, loads the three engine OCI archives,
# renders the runtime configuration from the shipped examples, initialises the
# connector local state, runs the read-only deployment preflight, and only then
# enables the three data-plane units.  On any failure the units stay disabled
# and the diagnostics (including the exact preflight FAIL lines) are written to
# /etc/xbits-ntm/install-report.txt and the journal/console.
#
# Re-run after fixing /etc/xbits-ntm/probe-install.env:
#   systemctl restart xbits-probe-firstboot.service
set -u
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

INSTALL_ROOT=/opt/xbits-ntm
PAYLOAD_STATE=/var/lib/xbits-ntm/installer
PAYLOAD="$PAYLOAD_STATE/payload"
CONFIG_ROOT=/etc/xbits-ntm
CONFIG_FILE="$CONFIG_ROOT/probe-install.env"
MARKER="$PAYLOAD_STATE/firstboot.pending"
MANIFEST="$PAYLOAD_STATE/probe-release-manifest.json"
LOG=/var/log/xbits-probe-firstboot.log
REPORT="$CONFIG_ROOT/install-report.txt"
EXPECTED_PREFLIGHT_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

DEFAULT_NDPI_CONFIG_SHA256=b1556cad35b780414798d624ff1f5d4fa4765c16369d75f4f3a272ca227cea08
DEFAULT_EXPORTER_CONFIG_SHA256=029193cd9030d0a9b1927653ab9c14c476c4790c284824f4e360aad64bb27104
DEFAULT_LICENSE_SHA256=9ccf26cfe845e0eb8bb58053e47366e7ab6b697ae010f7650978d4b71b7d1fc1

failures=0
enabled=0
services_started=0
VERSION="unknown"
COMMIT="unknown"
GATEWAY_USER=""
MANAGEMENT_IFACE=""
CAPTURE_IFACE=""
KAFKA_BROKERS=""
PREFLIGHT_OUTPUT=""
DOCKER_READY=0
IMAGES_LOADED=0
STATE_INITIALISED=0

log() {
    printf 'xbits-probe-firstboot: %s\n' "$*" | tee -a "$LOG"
}

fail() {
    failures=$((failures + 1))
    printf 'xbits-probe-firstboot: FAIL %s\n' "$*" | tee -a "$LOG" >&2
}

fatal() {
    fail "$*"
    printf 'xbits-probe-firstboot: giving up; services stay disabled\n' | tee -a "$LOG" >&2
    exit 1
}

write_report() {
    local status="failed (services not enabled)"
    if [ "$failures" -eq 0 ] && [ "$enabled" -eq 1 ] && [ "$services_started" -eq 1 ]; then
        status="success (services enabled and started)"
    elif [ "$enabled" -eq 1 ]; then
        status="partial (units enabled, start failed; fix the diagnostics and reboot)"
    fi
    {
        echo "xbits probe install report"
        echo "status: $status"
        echo "generated_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "probe_release_version: $VERSION"
        echo "probe_release_commit: $COMMIT"
        echo "management_interface: ${MANAGEMENT_IFACE:-unknown}"
        echo "capture_interface: ${CAPTURE_IFACE:-unknown}"
        echo "kafka_brokers: ${KAFKA_BROKERS:-unknown}"
        echo "docker_ready: $DOCKER_READY"
        echo "images_loaded: $IMAGES_LOADED"
        echo "connector_state_initialised: $STATE_INITIALISED"
        echo "services_enabled: $enabled"
        echo "services_started: $services_started"
        echo "engine_images:"
        if [ -f "$INSTALL_ROOT/capture-gateway/engine-images.json" ]; then
            python3 - "$INSTALL_ROOT/capture-gateway/engine-images.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)
for entry in document.get("images", []):
    print(f"  {entry.get('engine')}: {entry.get('image')} {entry.get('image_id')}")
PY
        fi
        echo "health_checks:"
        echo "  /usr/local/sbin/xbits-probe-verify --all"
        echo "  systemctl status capture-gateway xbits-kafka-connector-gateway xbits-engines"
        echo "  docker ps --format '{{.Names}} {{.Status}}'"
        echo "diagnostics_log: $LOG"
        echo "operator_notes: $INSTALL_ROOT/DEPLOYMENT.txt"
        if [ -n "$PREFLIGHT_OUTPUT" ]; then
            echo "preflight:"
            printf '%s\n' "$PREFLIGHT_OUTPUT" | sed 's/^/  /'
        fi
    } >"$REPORT"
    chmod 0600 "$REPORT"
}

on_exit() {
    local rc=$?
    write_report
    if [ "$rc" -ne 0 ] || [ "$failures" -ne 0 ]; then
        echo "xbits-probe-firstboot: install not activated; see $REPORT and $LOG" >&2
        exit 1
    fi
    exit 0
}
trap on_exit EXIT

require_root() {
    [ "$(id -u)" -eq 0 ] || fatal "must run as root"
}

load_config() {
    [ -f "$CONFIG_FILE" ] || fatal "missing configuration $CONFIG_FILE"
    # The file is installed root:root 0600 and only holds deployment inputs.
    # shellcheck disable=SC1090
    . "$CONFIG_FILE"
    PROBE_HOSTNAME="${PROBE_HOSTNAME:-xbits-probe}"
    PROBE_ID="${PROBE_ID:-probe-001}"
    CAPTURE_POINT_ID="${CAPTURE_POINT_ID:-cp-001}"
    MANAGEMENT_IFACE="${MANAGEMENT_IFACE:-}"
    CAPTURE_IFACE="${CAPTURE_IFACE:-}"
    # Install-time network answers (P2).  MGMT_IFACE/LISTEN_IFACE are the
    # authoritative roles; MANAGEMENT_IFACE/CAPTURE_IFACE are the older names.
    MGMT_IFACE="${MGMT_IFACE:-}"
    LISTEN_IFACE="${LISTEN_IFACE:-}"
    MGMT_MODE="${MGMT_MODE:-}"
    MGMT_ADDRESS="${MGMT_ADDRESS:-}"
    MGMT_PREFIX="${MGMT_PREFIX:-}"
    MGMT_GATEWAY="${MGMT_GATEWAY:-}"
    MGMT_DNS="${MGMT_DNS:-}"
    if [ -n "$MGMT_IFACE" ]; then
        MANAGEMENT_IFACE="$MGMT_IFACE"
    fi
    if [ -n "$LISTEN_IFACE" ]; then
        CAPTURE_IFACE="$LISTEN_IFACE"
    fi
    KAFKA_BROKERS="${KAFKA_BROKERS:-}"
    PROBE_RECONFIGURE="${PROBE_RECONFIGURE:-0}"
    ALLOW_SHARED_CAPTURE_IFACE="${ALLOW_SHARED_CAPTURE_IFACE:-0}"
}

read_manifest() {
    [ -f "$MANIFEST" ] || fatal "missing release manifest $MANIFEST"
    local values
    values="$(python3 - "$MANIFEST" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)
print(document.get("release_version", "unknown"))
print(document.get("commit", "unknown"))
PY
)" || fatal "cannot read $MANIFEST"
    VERSION="$(printf '%s\n' "$values" | sed -n '1p')"
    COMMIT="$(printf '%s\n' "$values" | sed -n '2p')"
}

check_identity() {
    for group in xbits xbits-sideband xbits-io-suricata xbits-io-zeek xbits-io-ndpi; do
        getent group "$group" >/dev/null 2>&1 || fail "group $group is missing"
    done
    GATEWAY_USER="$(getent passwd 1000 | cut -d: -f1 || true)"
    if [ -z "$GATEWAY_USER" ]; then
        fail "no UID 1000 account exists for the gateway identity"
    fi
}

issue_console_credential() {
    # PRINCIPAL SEPARATION: this function manages ONLY the OS probe account
    # (UID 1000).  The capture gateway web-console admin (admin/xbitprobe) is
    # a separate principal with its own forced-change policy, and only that
    # admin password derives the root maintenance password.  Never seed the
    # web admin password into the OS probe account or this firstboot flow.
    # The media carries no login credential and SSH password login is
    # disabled.  On the first boot only, generate a CSPRNG password, deliver
    # it to the local console (preferred; /dev/console then tty1), and only
    # after a successful delivery set it for the UID 1000 account, force a
    # change and write the secret-free marker.  If no console accepts the
    # banner, a root-only 0600 fallback file under the 0700 installer state
    # directory is used so a headless machine is not locked out; it is weaker
    # than the console and is documented for immediate removal.  The password
    # never reaches $LOG, the report or the artifact.
    local marker="$PAYLOAD_STATE/console-credential-issued"
    local fallback="$PAYLOAD_STATE/console-credential.txt"
    local console=""
    local candidate
    for candidate in /dev/console /dev/tty1; do
        if [ -w "$candidate" ]; then
            console="$candidate"
            break
        fi
    done
    if [ -e "$marker" ]; then
        if [ -n "$console" ]; then
            {
                printf '\nxbits probe: a one-time console credential was already issued on a previous first boot.\n'
                printf 'If a root-only fallback file exists it is removed by this first-boot run; retrieve it at the console/KVM if it is still needed.\n'
                printf 'Use the local console/recovery path if the password was lost.\n'
            } >"$console" 2>/dev/null || true
        fi
        if [ -f "$fallback" ]; then
            rm -f "$fallback"
            log "removed the root-only one-time credential fallback during a first-boot re-run"
        fi
        log "one-time console credential was issued on a previous first boot"
        return
    fi
    if [ -z "$GATEWAY_USER" ]; then
        fail "cannot issue a console credential without the UID 1000 account"
        return
    fi

    local password
    password="$(python3 - <<'PY'
import secrets
import string

alphabet = string.ascii_letters + string.digits + "-_=+.*!@%^"
print("".join(secrets.choice(alphabet) for _ in range(24)))
PY
)" || {
        fail "CSPRNG password generation failed"
        return
    }
    if [ -z "$password" ]; then
        fail "CSPRNG password generation returned an empty value"
        return
    fi

    local banner
    banner="$(printf '\n================================================================\n xbits probe one-time console password\n user: %s\n password: %s\n\n Shown only on the local console or the documented root-only fallback file.\n It is not stored in the journal or artifact and must be changed at first login.\n SSH password login remains disabled; inject a public key for remote access.\n================================================================' "$GATEWAY_USER" "$password")" || {
        unset password
        fail "could not build the one-time credential banner"
        return
    }
    if [ -z "$banner" ]; then
        unset password
        fail "one-time credential banner is empty"
        return
    fi

    local delivered=0
    local delivery=""
    for candidate in /dev/console /dev/tty1; do
        [ -w "$candidate" ] || continue
        if printf '%s\n' "$banner" >"$candidate" 2>/dev/null; then
            delivered=1
            delivery="console"
            break
        fi
    done
    if [ "$delivered" -ne 1 ]; then
        if ! install -d -o root -g root -m 0700 "$PAYLOAD_STATE"; then
            unset password banner
            fail "cannot prepare the root-only credential fallback directory"
            return
        fi
        if ( umask 077; printf '%s\n' "$banner" >"$fallback" ) 2>/dev/null \
            && [ -s "$fallback" ] \
            && grep -q '^ password: ' "$fallback" \
            && chown root:root "$fallback" \
            && chmod 0600 "$fallback"; then
            delivered=1
            delivery="root-only fallback file"
        else
            rm -f "$fallback"
            unset password banner
            fail "could not deliver the one-time password to a console or the root-only fallback file; not setting a password"
            return
        fi
    fi
    if [ "$delivered" -ne 1 ]; then
        unset password banner
        fail "no delivery path accepted the one-time password; not setting a password"
        return
    fi

    local credential
    printf -v credential '%s:%s\n' "$GATEWAY_USER" "$password"
    if ! printf '%s' "$credential" | chpasswd; then
        unset credential password banner
        fail "chpasswd failed for $GATEWAY_USER; rerun will reissue"
        return
    fi
    unset credential
    if ! chage -d 0 "$GATEWAY_USER"; then
        unset password banner
        fail "password was set but chage -d 0 failed; rerun will reissue and invalidate it"
        return
    fi
    if ! install -o root -g root -m 0600 /dev/null "$marker"; then
        unset password banner
        fail "password was set but the console-credential marker could not be written; rerun will reissue and invalidate it"
        return
    fi
    unset password banner
    log "issued a one-time console credential for $GATEWAY_USER via $delivery (not logged)"
}


issue_web_admin_bootstrap_token() {
    # PRINCIPAL SEPARATION: this is the Web console admin bootstrap credential,
    # independent of the OS probe account above.  The default admin/xbitprobe
    # cannot change the password or open root SSH directly; the first login
    # must present this single-use token and set a new admin password.
    #
    # Token requirements: >=128-bit CSPRNG (24 random bytes shown as hex),
    # alphabet [0-9a-f] (no ':', '/', quotes or whitespace), SHA-256 hash with
    # a version prefix, 72 h validity or first password change (whichever is
    # first), single use, console-only delivery with a root-only 0600 fallback.
    # The token never enters logs, reports, argv, environment or the artifact.
    local state_dir=/var/lib/xbits-ntm/console
    local state_file="$state_dir/bootstrap-token.json"
    local fallback="$PAYLOAD_STATE/web-admin-bootstrap-token.txt"
    local console=""
    local candidate
    for candidate in /dev/console /dev/tty1; do
        if [ -w "$candidate" ]; then
            console="$candidate"
            break
        fi
    done
    if ! install -d -o root -g root -m 0700 "$state_dir"; then
        fail "cannot prepare the console state directory"
        return
    fi

    if [ -e "$state_file" ]; then
        local status
        status="$(python3 - "$state_file" <<'PY'
import json
import sys
from datetime import datetime, timezone

try:
    document = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    print("invalid")
else:
    if document.get("used") is True:
        print("used")
    else:
        try:
            deadline = datetime.fromisoformat(str(document.get("expires_at")))
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)
        except ValueError:
            print("invalid")
        else:
            print("expired" if datetime.now(timezone.utc) >= deadline else "active")
PY
)" || status="invalid"
        case "$status" in
            used)
                rm -f "$fallback" 2>/dev/null || true
                log "Web admin bootstrap token was already used; not reissuing"
                return
                ;;
            active)
                if [ -n "$console" ]; then
                    printf '\nWeb admin bootstrap token was already issued on a previous first boot.\nRetrieve it from the local console or the documented root-only fallback file; it is single use and expires after 72 hours.\n' >"$console" 2>/dev/null || true
                fi
                log "Web admin bootstrap token already issued; not reissuing"
                return
                ;;
            expired|invalid)
                rm -f "$fallback" 2>/dev/null || true
                log "previous Web admin bootstrap token is no longer valid; issuing a new one"
                ;;
        esac
    fi

    local token hash
    token="$(python3 - <<'PY'
import secrets
print(secrets.token_hex(24))
PY
)" || {
        fail "CSPRNG Web admin bootstrap token generation failed"
        return
    }
    if [ -z "$token" ]; then
        fail "CSPRNG Web admin bootstrap token generation returned an empty value"
        return
    fi
    hash="$(printf 'sha256-v1$%s' "$(printf '%s' "$token" | sha256sum | awk '{print $1}')")"

    local temporary
    temporary="$(mktemp "$state_dir/.bootstrap-token.XXXXXX")" || {
        unset token hash
        fail "cannot create the Web admin bootstrap state file"
        return
    }
    if ! python3 - "$temporary" "$hash" <<'PY'
import json
import pathlib
import sys
from datetime import datetime, timedelta, timezone

path, token_hash = sys.argv[1:3]
now = datetime.now(timezone.utc).replace(microsecond=0)
document = {
    "schema_version": 1,
    "token_hash": token_hash,
    "hash_algorithm": "sha256-v1",
    "created_at": now.isoformat().replace("+00:00", "Z"),
    "expires_at": (now + timedelta(hours=72)).isoformat().replace("+00:00", "Z"),
    "used": False,
    "used_at": None,
    "source": "firstboot",
}
pathlib.Path(path).write_text(
    json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
PY
    then
        rm -f "$temporary"
        unset token hash
        fail "cannot write the Web admin bootstrap state file"
        return
    fi
    if ! chown root:root "$temporary" || ! chmod 0600 "$temporary"; then
        rm -f "$temporary"
        unset token hash
        fail "cannot secure the Web admin bootstrap state file"
        return
    fi

    local banner
    banner="$(printf '\n================================================================\n xbits Web console admin bootstrap token\n user: admin\n token: %s\n\n Shown only on the local console or the documented root-only fallback file.\n Single use; valid for 72 hours or until the first admin password change.\n Enter it on the Web first-login page and set a new admin password.\n The OS probe account is separate and is not used here.\n================================================================' "$token")"

    local delivered=0
    local delivery=""
    if [ -n "$console" ]; then
        if printf '%s\n' "$banner" >"$console" 2>/dev/null; then
            delivered=1
            delivery="console"
        fi
    fi
    if [ "$delivered" -ne 1 ]; then
        install -d -o root -g root -m 0700 "$PAYLOAD_STATE" || true
        if ( umask 077; printf '%s\n' "$banner" >"$fallback" ) 2>/dev/null \
            && [ -s "$fallback" ] \
            && grep -q '^ token: ' "$fallback" \
            && chown root:root "$fallback" \
            && chmod 0600 "$fallback"; then
            delivered=1
            delivery="root-only fallback file"
        else
            rm -f "$fallback"
        fi
    fi
    if [ "$delivered" -ne 1 ]; then
        rm -f "$temporary"
        unset token hash banner
        fail "could not deliver the Web admin bootstrap token to the console or the root-only fallback file; not committing state"
        return
    fi
    if ! mv "$temporary" "$state_file"; then
        rm -f "$temporary"
        unset token hash banner
        fail "could not commit the Web admin bootstrap token state"
        return
    fi
    if ! chown root:root "$state_file" || ! chmod 0600 "$state_file"; then
        unset token hash banner
        fail "cannot secure the committed Web admin bootstrap state file"
        return
    fi
    unset token hash banner
    log "issued a one-time Web admin bootstrap token via $delivery (not logged)"
}

configure_hostname() {
    if [ -n "$PROBE_HOSTNAME" ] && [ "$(hostname)" != "$PROBE_HOSTNAME" ]; then
        hostnamectl set-hostname "$PROBE_HOSTNAME" >>"$LOG" 2>&1 || fail "hostnamectl set-hostname failed"
    fi
}

detect_interfaces() {
    if [ -z "$MANAGEMENT_IFACE" ]; then
        MANAGEMENT_IFACE="$(ip -4 route show default 2>/dev/null | awk '{print $5}' | head -n 1)"
    fi
    if [ -z "$MANAGEMENT_IFACE" ] || [ ! -e "/sys/class/net/$MANAGEMENT_IFACE" ]; then
        fail "cannot determine the management interface (set MANAGEMENT_IFACE in $CONFIG_FILE)"
        return
    fi
    if [ -z "$CAPTURE_IFACE" ]; then
        local candidate
        for candidate in /sys/class/net/*; do
            candidate="$(basename "$candidate")"
            case "$candidate" in
                lo|"$MANAGEMENT_IFACE"|docker*|veth*|br-*|virbr*|tun*|tap*) continue ;;
            esac
            [ "$(cat "/sys/class/net/$candidate/type" 2>/dev/null || echo 0)" = "1" ] || continue
            CAPTURE_IFACE="$candidate"
            break
        done
    fi
    if [ -z "$CAPTURE_IFACE" ] || [ ! -e "/sys/class/net/$CAPTURE_IFACE" ]; then
        fail "cannot determine the capture interface (set CAPTURE_IFACE in $CONFIG_FILE)"
        return
    fi
    if [ "$CAPTURE_IFACE" = "$MANAGEMENT_IFACE" ] && [ "$ALLOW_SHARED_CAPTURE_IFACE" != "1" ]; then
        fail "capture interface $CAPTURE_IFACE is also the management interface; use a dedicated capture port or set ALLOW_SHARED_CAPTURE_IFACE=1"
    fi
    if [ -n "$MGMT_IFACE" ] || [ -n "$LISTEN_IFACE" ]; then
        log "using install-time network answers (management $MANAGEMENT_IFACE, listening $CAPTURE_IFACE, mode ${MGMT_MODE:-legacy})"
    else
        log "no install-time network answers; falling back to interface auto-detection"
        log "management interface: $MANAGEMENT_IFACE"
        log "capture interface: $CAPTURE_IFACE"
    fi
}


configure_network_from_answers() {
    [ -n "$MANAGEMENT_IFACE" ] && [ -n "$CAPTURE_IFACE" ] || return
    case "$MGMT_MODE" in
        dhcp|static) ;;
        *) fail "install answer MGMT_MODE must be dhcp or static"; return ;;
    esac
    local netplan_dir=/etc/netplan
    local -a other_files=()
    local candidate
    for candidate in "$netplan_dir"/*.yaml; do
        [ -e "$candidate" ] || continue
        case "$(basename "$candidate")" in
            90-xbits-probe.yaml|91-xbits-listen.yaml) continue ;;
        esac
        if grep -Eq "(^|[[:space:]])[\"']?(${MANAGEMENT_IFACE}|${CAPTURE_IFACE})[\"']?[[:space:]]*:" "$candidate"; then
            other_files+=("$candidate")
        fi
    done

    if [ "${#other_files[@]}" -gt 0 ]; then
        if grep -Eq "(^|[[:space:]])[\"']?${CAPTURE_IFACE}[\"']?[[:space:]]*:" "${other_files[@]}"; then
            log "installer netplan already defines $CAPTURE_IFACE; leaving it untouched"
        else
            cat >"$netplan_dir/91-xbits-listen.yaml" <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    "$CAPTURE_IFACE":
      dhcp4: false
      dhcp6: false
      optional: true
      addresses: []
EOF
            chmod 0600 "$netplan_dir/91-xbits-listen.yaml"
            log "wrote listening-only netplan for $CAPTURE_IFACE"
        fi
        if command -v netplan >/dev/null 2>&1; then
            netplan generate >>"$LOG" 2>&1 || fail "netplan generate failed while preserving installer netplan"
            netplan apply >>"$LOG" 2>&1 || fail "netplan apply failed while preserving installer netplan"
        fi
        log "kept installer management netplan: ${other_files[*]}"
        return
    fi

    if ! python3 - "$netplan_dir/90-xbits-probe.yaml" "$MANAGEMENT_IFACE" "$CAPTURE_IFACE" \
        "$MGMT_MODE" "$MGMT_ADDRESS" "$MGMT_PREFIX" "$MGMT_GATEWAY" "$MGMT_DNS" <<'PY'
import ipaddress
import pathlib
import sys

output, mgmt, listen, mode, address, prefix, gateway, dns = sys.argv[1:9]
lines = ["network:", "  version: 2", "  renderer: networkd", "  ethernets:", f'    "{mgmt}":']
if mode == "dhcp":
    lines += ["      dhcp4: true", "      dhcp6: false", "      optional: true"]
elif mode == "static":
    if not address or not prefix or not gateway:
        raise SystemExit("static mode requires MGMT_ADDRESS, MGMT_PREFIX and MGMT_GATEWAY")
    interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
    gw = ipaddress.IPv4Address(gateway)
    if gw not in interface.network:
        raise SystemExit("gateway is outside the management subnet")
    servers = [item.strip() for item in dns.split(",") if item.strip()]
    for item in servers:
        ipaddress.IPv4Address(item)
    lines += [
        "      dhcp4: false",
        "      dhcp6: false",
        "      optional: true",
        f'      addresses: ["{interface.with_prefixlen}"]',
        "      routes:",
        "        - to: default",
        f'          via: "{gw}"',
    ]
    if servers:
        lines += [
            "      nameservers:",
            "        addresses: [" + ", ".join(f'"{item}"' for item in servers) + "]",
        ]
else:
    raise SystemExit("MGMT_MODE must be dhcp or static")
lines += [
    f'    "{listen}":',
    "      dhcp4: false",
    "      dhcp6: false",
    "      optional: true",
    "      addresses: []",
]
pathlib.Path(output).write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
    then
        fail "rendering netplan from install answers failed"
        return
    fi
    chmod 0600 "$netplan_dir/90-xbits-probe.yaml"
    if command -v netplan >/dev/null 2>&1; then
        netplan generate >>"$LOG" 2>&1 || fail "netplan generate failed for install answers"
        netplan apply >>"$LOG" 2>&1 || fail "netplan apply failed for install answers"
    fi
    log "applied install-time netplan: management $MANAGEMENT_IFACE ($MGMT_MODE), listening $CAPTURE_IFACE"
}

configure_network() {
    if [ -n "$MGMT_MODE" ]; then
        configure_network_from_answers
    else
        configure_network_legacy
    fi
}

configure_network_legacy() {
    [ -n "$MANAGEMENT_IFACE" ] && [ -n "$CAPTURE_IFACE" ] || return
    local backup=/etc/netplan/xbits-backup
    install -d -o root -g root -m 0700 "$backup"
    local file
    for file in /etc/netplan/*.yaml; do
        [ -e "$file" ] || continue
        mv "$file" "$backup/$(basename "$file")"
    done
    cat >/etc/netplan/90-xbits-probe.yaml <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    "$MANAGEMENT_IFACE":
      dhcp4: true
      dhcp6: false
      optional: true
    "$CAPTURE_IFACE":
      dhcp4: false
      dhcp6: false
      optional: true
      addresses: []
EOF
    chmod 0600 /etc/netplan/90-xbits-probe.yaml
    if ! netplan generate >>"$LOG" 2>&1; then
        fail "netplan generate failed for $MANAGEMENT_IFACE/$CAPTURE_IFACE"
        return
    fi
    if ! netplan apply >>"$LOG" 2>&1; then
        fail "netplan apply failed for $MANAGEMENT_IFACE/$CAPTURE_IFACE"
    fi
}

install_ubuntu_dependencies() {
    local deb package missing=()
    for deb in "$PAYLOAD"/debs/ubuntu/*.deb; do
        [ -e "$deb" ] || continue
        package="$(dpkg-deb -f "$deb" Package)"
        if dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed'; then
            continue
        fi
        missing+=("$deb")
    done
    if [ "${#missing[@]}" -eq 0 ]; then
        log "all bundled Ubuntu dependencies are already installed"
        return
    fi
    log "installing ${#missing[@]} bundled Ubuntu dependency packages"
    if ! dpkg -i "${missing[@]}" >>"$LOG" 2>&1; then
        fail "installing bundled Ubuntu dependencies failed"
    fi
}

install_docker() {
    log "installing pinned Docker Engine and compose packages"
    local debs=("$PAYLOAD"/debs/docker/*.deb)
    [ -e "${debs[0]}" ] || {
        fail "the Docker packages are missing from the payload"
        return
    }
    if ! dpkg -i "${debs[@]}" >>"$LOG" 2>&1; then
        fail "installing the pinned Docker packages failed"
        return
    fi
    if ! systemctl enable containerd.service docker.service >>"$LOG" 2>&1; then
        fail "enabling containerd/docker failed"
        return
    fi
    if ! systemctl start containerd.service docker.service >>"$LOG" 2>&1; then
        fail "starting containerd/docker failed"
        return
    fi
    for _ in $(seq 1 60); do
        if docker info >/dev/null 2>&1; then
            DOCKER_READY=1
            break
        fi
        sleep 1
    done
    if [ "$DOCKER_READY" -ne 1 ]; then
        fail "docker did not become ready within 60s"
        return
    fi
    docker --version >>"$LOG" 2>&1 || true
    docker compose version >>"$LOG" 2>&1 || true
}

image_field() {
    local engine="$1" field="$2"
    python3 - "$INSTALL_ROOT/capture-gateway/engine-images.json" "$engine" "$field" <<'PY'
import json
import sys

path, engine, field = sys.argv[1:4]
with open(path, "r", encoding="utf-8") as handle:
    document = json.load(handle)
for entry in document.get("images", []):
    if entry.get("engine") == engine:
        print(entry.get(field, ""))
        break
PY
}

load_images() {
    local -a engines=(suricata zeek ndpi)
    local engine tag archive expected actual
    for engine in "${engines[@]}"; do
        tag="$(image_field "$engine" image)"
        archive="$(image_field "$engine" oci_archive)"
        expected="$(image_field "$engine" image_id)"
        if [ -z "$tag" ] || [ -z "$archive" ] || [ -z "$expected" ]; then
            fail "image inventory is missing $engine coordinates"
            continue
        fi
        log "loading $engine image $tag"
        if [ ! -f "$PAYLOAD/engines/$archive" ]; then
            fail "engine archive $archive is missing"
            continue
        fi
        if [ "${archive##*.}" = "zst" ]; then
            if ! zstd -dc "$PAYLOAD/engines/$archive" | docker load >>"$LOG" 2>&1; then
                fail "docker load failed for $engine"
                continue
            fi
        else
            if ! docker load -i "$PAYLOAD/engines/$archive" >>"$LOG" 2>&1; then
                fail "docker load failed for $engine"
                continue
            fi
        fi
        if ! actual="$(docker image inspect --format '{{.Id}}' "$tag" 2>/dev/null)"; then
            fail "docker image inspect $tag failed"
            continue
        fi
        if [ "$actual" != "$expected" ]; then
            fail "$engine image id $actual differs from the approved $expected"
            continue
        fi
        log "$engine image id verified: $actual"
    done
    # The DB plugin is the Zeek runtime image; assert the inventory agrees.
    local zeek_id db_id
    zeek_id="$(docker image inspect --format '{{.Id}}' "$(image_field zeek image)" 2>/dev/null || true)"
    db_id="$(image_field db_plugin image_id)"
    if [ -z "$zeek_id" ] || [ "$zeek_id" != "$db_id" ]; then
        fail "db_plugin inventory id does not match the Zeek runtime image id"
    else
        IMAGES_LOADED=1
    fi
}

render_configs() {
    local connector_config="$CONFIG_ROOT/connector-gateway/config.json"
    local capture_config="$CONFIG_ROOT/capture-gateway/config.json"
    if [ -z "$KAFKA_BROKERS" ]; then
        fail "KAFKA_BROKERS is not configured; set it in $CONFIG_FILE or via the Web console (item 296); services are not enabled"
        return
    fi
    if [ ! -f "$connector_config" ] || [ "$PROBE_RECONFIGURE" = "1" ]; then
        if ! python3 /usr/local/sbin/xbits-probe-render-config \
            --template "$INSTALL_ROOT/connector-gateway/config.example.json" \
            --kind connector \
            --probe-id "$PROBE_ID" \
            --iface "$CAPTURE_IFACE" \
            --capture-point-id "$CAPTURE_POINT_ID" \
            --kafka-brokers "$KAFKA_BROKERS" \
            --output "$connector_config" >>"$LOG" 2>&1; then
            fail "rendering the connector config failed"
        fi
    fi
    if [ ! -f "$capture_config" ] || [ "$PROBE_RECONFIGURE" = "1" ]; then
        if ! python3 /usr/local/sbin/xbits-probe-render-config \
            --template "$INSTALL_ROOT/capture-gateway/config.example.json" \
            --kind capture \
            --probe-id "$PROBE_ID" \
            --iface "$CAPTURE_IFACE" \
            --capture-point-id "$CAPTURE_POINT_ID" \
            --kafka-brokers "$KAFKA_BROKERS" \
            --output "$capture_config" >>"$LOG" 2>&1; then
            fail "rendering the capture config failed"
        fi
    fi
    chown root:xbits-sideband "$connector_config" "$capture_config" 2>/dev/null || true
    chmod 0640 "$connector_config" "$capture_config" 2>/dev/null || true
}

write_environment_files() {
    local capture_env="$CONFIG_ROOT/capture-gateway/capture-gateway.env"
    local connector_env="$CONFIG_ROOT/connector-gateway/connector-gateway.env"
    if [ ! -f "$capture_env" ]; then
        local token
        token="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
        cat >"$capture_env" <<EOF
# Managed by xbits-probe-firstboot.  The management API token is generated
# locally on first boot; replace it with the deployment secret if required.
CAPTURE_GATEWAY_AUTH_TOKEN=$token
EOF
        chmod 0600 "$capture_env"
        chown root:root "$capture_env"
    fi
    if [ ! -f "$connector_env" ]; then
        cat >"$connector_env" <<'EOF'
# Managed by xbits-probe-firstboot.  Kafka SASL secrets are deployment inputs;
# fill them from the secret store, never from the ISO media.
#XBITS_KAFKA_SASL_USERNAME=
#XBITS_KAFKA_SASL_PASSWORD=
EOF
        chmod 0600 "$connector_env"
        chown root:root "$connector_env"
    fi

    local xbits_gid sideband_gid suricata_gid zeek_gid ndpi_gid
    xbits_gid="$(getent group xbits | cut -d: -f3)"
    sideband_gid="$(getent group xbits-sideband | cut -d: -f3)"
    suricata_gid="$(getent group xbits-io-suricata | cut -d: -f3)"
    zeek_gid="$(getent group xbits-io-zeek | cut -d: -f3)"
    ndpi_gid="$(getent group xbits-io-ndpi | cut -d: -f3)"
    if [ -z "$xbits_gid$sideband_gid$suricata_gid$zeek_gid$ndpi_gid" ]; then
        fail "cannot read the probe group ids"
        return
    fi

    local ndpi_hashes lib_hash exporter_hash
    ndpi_hashes="$(docker run --rm --network=none \
        --entrypoint /bin/sh "$(image_field ndpi image)" -c \
        'sha256sum /opt/xbits/ndpi/lib/libndpi.so.6.0.0 /opt/xbits/ndpi/bin/xbits-ndpi-exporter' \
        2>>"$LOG" || true)"
    lib_hash="$(printf '%s\n' "$ndpi_hashes" | awk '$2 ~ /libndpi/ {print $1; exit}')"
    exporter_hash="$(printf '%s\n' "$ndpi_hashes" | awk '$2 ~ /xbits-ndpi-exporter/ {print $1; exit}')"
    XBITS_NDPI_BINARY_SHA256="${XBITS_NDPI_BINARY_SHA256:-$lib_hash}"
    XBITS_EXPORTER_BINARY_SHA256="${XBITS_EXPORTER_BINARY_SHA256:-$exporter_hash}"
    XBITS_NDPI_CONFIG_SHA256="${XBITS_NDPI_CONFIG_SHA256:-$DEFAULT_NDPI_CONFIG_SHA256}"
    XBITS_EXPORTER_CONFIG_SHA256="${XBITS_EXPORTER_CONFIG_SHA256:-$DEFAULT_EXPORTER_CONFIG_SHA256}"
    XBITS_LICENSE_SHA256="${XBITS_LICENSE_SHA256:-$DEFAULT_LICENSE_SHA256}"

    cat >"$CONFIG_ROOT/capture-gateway/engines.env" <<EOF
SURICATA_IMAGE=$(image_field suricata image)
ZEEK_IMAGE=$(image_field zeek image)
NDPI_IMAGE=$(image_field ndpi image)
DB_PLUGIN_IMAGE=$(image_field zeek image)
XBITS_XBITS_GID=$xbits_gid
XBITS_IO_SURICATA_GID=$suricata_gid
XBITS_IO_ZEEK_GID=$zeek_gid
XBITS_IO_NDPI_GID=$ndpi_gid
XBITS_NDPI_BINARY_SHA256=$XBITS_NDPI_BINARY_SHA256
XBITS_NDPI_CONFIG_SHA256=$XBITS_NDPI_CONFIG_SHA256
XBITS_EXPORTER_BINARY_SHA256=$XBITS_EXPORTER_BINARY_SHA256
XBITS_EXPORTER_CONFIG_SHA256=$XBITS_EXPORTER_CONFIG_SHA256
XBITS_LICENSE_SHA256=$XBITS_LICENSE_SHA256
XBITS_PROBE_ID=$PROBE_ID
XBITS_CAPTURE_POINT_ID=$CAPTURE_POINT_ID
CAPTURE_IFACE=$CAPTURE_IFACE
EOF
    chmod 0600 "$CONFIG_ROOT/capture-gateway/engines.env"
    chown root:root "$CONFIG_ROOT/capture-gateway/engines.env"
    for name in XBITS_NDPI_BINARY_SHA256 XBITS_EXPORTER_BINARY_SHA256; do
        eval "value=\${$name}"
        [ -n "$value" ] || fail "$name could not be derived from the nDPI image"
    done
}

prepare_state() {
    if [ -z "$GATEWAY_USER" ]; then
        fail "cannot initialise connector state without the UID 1000 account"
        return
    fi
    install -d -o 1000 -g xbits-sideband -m 0700 \
        /var/lib/xbits-ntm/connector-gateway-state \
        /var/lib/xbits-ntm/connector-gateway-epoch >>"$LOG" 2>&1 || fail "creating connector state directories failed"
    install -d -o root -g root -m 0755 /run/xbits /run/xbits/config-root >>"$LOG" 2>&1 || fail "creating /run/xbits failed"
    if [ ! -f /var/lib/xbits-ntm/connector-gateway-state/registration.json ]; then
        if ! runuser -u "$GATEWAY_USER" -- env HOME="$(getent passwd "$GATEWAY_USER" | cut -d: -f6)" \
            "$INSTALL_ROOT/connector-gateway/bin/xbits-kafka-connector-gateway" \
            --config "$CONFIG_ROOT/connector-gateway/config.json" \
            --init-local-state >>"$LOG" 2>&1; then
            fail "connector --init-local-state failed"
        else
            STATE_INITIALISED=1
        fi
    else
        STATE_INITIALISED=1
    fi
}

run_preflight() {
    local rc=0
    PREFLIGHT_OUTPUT="$(env -i PATH="$EXPECTED_PREFLIGHT_PATH" LC_ALL=C \
        "$INSTALL_ROOT/bin/xbits-deploy-preflight.sh" --all 2>&1)" || rc=$?
    printf '%s\n' "$PREFLIGHT_OUTPUT" >>"$LOG"
    if [ "$rc" -ne 0 ]; then
        fail "deployment preflight failed (see FAIL lines below)"
        printf '%s\n' "$PREFLIGHT_OUTPUT" | sed 's/^/  /' >&2
    else
        log "deployment preflight passed"
    fi
}

enable_services() {
    if ! systemctl enable capture-gateway.service xbits-kafka-connector-gateway.service \
        xbits-engines.service >>"$LOG" 2>&1; then
        fail "enabling the probe units failed"
        return
    fi
    # xbits-preflight.service is a oneshot validation gate pulled in with
    # Requires= by the three main units; the shipped unit intentionally has no
    # [Install] section.  Start it explicitly so the operator sees a clean
    # preflight result before the data plane is started.
    systemctl enable xbits-preflight.service >>"$LOG" 2>&1 \
        || log "xbits-preflight.service has no [Install] section; it runs via Requires"
    if ! systemctl start xbits-preflight.service >>"$LOG" 2>&1; then
        fail "starting xbits-preflight.service failed after a passing manual run"
        return
    fi
    enabled=1
    if ! systemctl start capture-gateway.service xbits-kafka-connector-gateway.service \
        xbits-engines.service >>"$LOG" 2>&1; then
        fail "starting the probe units failed; they remain enabled for the next boot"
        return
    fi
    services_started=1
}

main() {
    : >"$LOG"
    chmod 0600 "$LOG"
    log "xbits probe first boot starting"
    require_root
    load_config
    read_manifest
    log "release version $VERSION commit $COMMIT"
    check_identity
    issue_console_credential
    issue_web_admin_bootstrap_token
    configure_hostname
    detect_interfaces
    configure_network
    install_ubuntu_dependencies
    install_docker
    if [ "$DOCKER_READY" -eq 1 ]; then
        load_images
    else
        fail "skipping image load because Docker is not ready"
    fi
    if [ "$IMAGES_LOADED" -eq 1 ]; then
        render_configs
        write_environment_files
        prepare_state
        run_preflight
    else
        fail "skipping preflight because the engine images are not loaded"
    fi
    if [ "$failures" -eq 0 ]; then
        enable_services
    else
        log "not enabling probe units because $failures check(s) failed"
    fi
    if [ "$failures" -eq 0 ] && [ "$enabled" -eq 1 ] && [ "$services_started" -eq 1 ]; then
        rm -f "$MARKER"
        systemctl disable xbits-probe-firstboot.service >>"$LOG" 2>&1 || true
        log "first boot complete; probe services are enabled"
    else
        log "first boot incomplete; fix $CONFIG_FILE and re-run:"
        log "  systemctl restart xbits-probe-firstboot.service"
    fi
}

main "$@"
