#!/usr/bin/env bash
# WP0 spike: install-time management/listening interface and management IP UI.
#
# This is a console UI prototype, not yet wired into subiquity.  It collects
# the owner-minimal inputs (the two interface roles and the management IPv4
# configuration), validates them, and writes a 0600 answers file that a
# late-command can carry into the target and first boot can apply.
set -euo pipefail
umask 077

OUTPUT="${XBITS_SPIKE_ANSWERS:-/run/xbits-answers.env}"
MIN_NICS="${XBITS_MIN_NICS:-2}"

if [ -n "${XBITS_SPIKE_NICS:-}" ]; then
    IFS=', ' read -r -a nics <<<"$XBITS_SPIKE_NICS"
else
    nics=()
    for candidate in /sys/class/net/*; do
        name="$(basename "$candidate")"
        case "$name" in
            lo|docker*|veth*|br-*|virbr*|tun*|tap*|bonding_masters) continue ;;
        esac
        [ "$(cat "$candidate/type" 2>/dev/null || echo 0)" = "1" ] || continue
        nics+=("$name")
    done
fi
if [ "${#nics[@]}" -lt "$MIN_NICS" ]; then
    echo "at least $MIN_NICS physical NICs are required; found ${#nics[@]}" >&2
    exit 1
fi

have_whiptail=0
command -v whiptail >/dev/null 2>&1 && have_whiptail=1
have_dialog=0
command -v dialog >/dev/null 2>&1 && have_dialog=1

prompt() {
    # prompt <title> <default>
    local title="$1" default="${2:-}" answer=""
    if [ "$have_whiptail" -eq 1 ]; then
        answer="$(whiptail --title 'xbits probe install' --inputbox "$title" 10 70 "$default" 3>&1 1>&2 2>&3)" || exit 1
    elif [ "$have_dialog" -eq 1 ]; then
        answer="$(dialog --title 'xbits probe install' --inputbox "$title" 10 70 "$default" 3>&1 1>&2 2>&3)" || exit 1
    else
        printf '%s [%s]: ' "$title" "$default" >&2
        IFS= read -r answer
        answer="${answer:-$default}"
    fi
    printf '%s' "$answer"
}

choose_nic() {
    # choose_nic <title> <forbidden>
    local title="$1" forbidden="${2:-}" choice=""
    local -a args=()
    local nic
    for nic in "${nics[@]}"; do
        [ "$nic" = "$forbidden" ] && continue
        args+=("$nic" "")
    done
    if [ "${#args[@]}" -eq 0 ]; then
        echo "no selectable NIC for $title" >&2
        exit 1
    fi
    if [ "$have_whiptail" -eq 1 ]; then
        choice="$(whiptail --title 'xbits probe install' --menu "$title" 15 70 6 "${args[@]}" 3>&1 1>&2 2>&3)" || exit 1
    elif [ "$have_dialog" -eq 1 ]; then
        choice="$(dialog --title 'xbits probe install' --menu "$title" 15 70 6 "${args[@]}" 3>&1 1>&2 2>&3)" || exit 1
    else
        printf '%s\n' "$title" >&2
        local index=1
        for nic in "${nics[@]}"; do
            [ "$nic" = "$forbidden" ] && continue
            printf '  %d) %s\n' "$index" "$nic" >&2
            index=$((index + 1))
        done
        printf 'select: ' >&2
        IFS= read -r choice
        if printf '%s' "$choice" | grep -Eq '^[0-9]+$'; then
            choice="${nics[$((choice - 1))]}"
        fi
    fi
    printf '%s' "$choice"
}

MGMT_IFACE="$(choose_nic 'Select the management interface (DHCP or static IPv4)')"
LISTEN_IFACE="$(choose_nic 'Select the listening/capture interface (no address)' "$MGMT_IFACE")"
if [ "$MGMT_IFACE" = "$LISTEN_IFACE" ]; then
    echo "management and listening interfaces must differ" >&2
    exit 1
fi

MGMT_MODE="$(prompt 'Management IP mode: dhcp or static' 'dhcp')"
case "$MGMT_MODE" in
    dhcp) ;;
    static)
        MGMT_ADDRESS="$(prompt 'Management IPv4 address (for example 192.0.2.10)' '')"
        MGMT_PREFIX="$(prompt 'Management prefix length (for example 24)' '24')"
        MGMT_GATEWAY="$(prompt 'Management gateway IPv4' '')"
        MGMT_DNS="$(prompt 'Management DNS servers (comma separated)' '')"
        ;;
    *)
        echo "management mode must be dhcp or static" >&2
        exit 1
        ;;
esac

python3 - "$MGMT_MODE" "${MGMT_ADDRESS:-}" "${MGMT_PREFIX:-}" \
    "${MGMT_GATEWAY:-}" "${MGMT_DNS:-}" <<'PY'
import ipaddress
import sys

mode, address, prefix, gateway, dns = sys.argv[1:6]
errors = []
if mode == "static":
    try:
        interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
    except ValueError as exc:
        errors.append(f"address/prefix: {exc}")
        interface = None
    if interface is not None:
        try:
            gw = ipaddress.IPv4Address(gateway)
            if gw not in interface.network:
                errors.append("gateway is outside the management subnet")
        except ValueError as exc:
            errors.append(f"gateway: {exc}")
    for item in [part.strip() for part in dns.split(",") if part.strip()]:
        try:
            ipaddress.IPv4Address(item)
        except ValueError as exc:
            errors.append(f"dns {item!r}: {exc}")
if errors:
    raise SystemExit("invalid management IP input: " + "; ".join(errors))
PY

mkdir -p "$(dirname "$OUTPUT")"
{
    printf 'MGMT_IFACE=%s\n' "$MGMT_IFACE"
    printf 'LISTEN_IFACE=%s\n' "$LISTEN_IFACE"
    printf 'MGMT_MODE=%s\n' "$MGMT_MODE"
    if [ "$MGMT_MODE" = "static" ]; then
        printf 'MGMT_ADDRESS=%s\n' "$MGMT_ADDRESS"
        printf 'MGMT_PREFIX=%s\n' "$MGMT_PREFIX"
        printf 'MGMT_GATEWAY=%s\n' "$MGMT_GATEWAY"
        printf 'MGMT_DNS=%s\n' "$MGMT_DNS"
    fi
} >"$OUTPUT"
chmod 0600 "$OUTPUT"
printf 'wrote install answers to %s\n' "$OUTPUT"
