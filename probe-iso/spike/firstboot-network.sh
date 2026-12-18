#!/usr/bin/env bash
# WP0/P2 spike: apply install-time role/IP answers at first boot.
#
# The installer UI (or the late-command capture script) writes
# /etc/xbits-ntm/probe-install.env.  First boot must NOT auto-detect and
# overwrite those answers.  This script renders the listening/management
# netplan from the answers and refuses to silently replace an installer-written
# netplan that disagrees.
set -euo pipefail
umask 077

ROOT=""
if [ "${1:-}" = "--root" ]; then
    ROOT="${2:?--root needs a directory}"
    shift 2
fi
ANSWERS="${XBITS_SPIKE_ANSWERS:-$ROOT/etc/xbits-ntm/probe-install.env}"
NETPLAN_DIR="$ROOT/etc/netplan"

if [ ! -f "$ANSWERS" ]; then
    echo "install answers missing: $ANSWERS" >&2
    echo "first boot refuses to auto-detect roles when the installer did not save them" >&2
    exit 1
fi
# shellcheck disable=SC1090
. "$ANSWERS"
: "${MGMT_IFACE:?}"
: "${LISTEN_IFACE:?}"
: "${MGMT_MODE:?}"
if [ "$MGMT_IFACE" = "$LISTEN_IFACE" ]; then
    echo "management and listening interfaces must differ" >&2
    exit 1
fi

mkdir -p "$NETPLAN_DIR"

# Does another netplan file already manage these interfaces?  The interactive
# installer normally owns the management interface; do not redefine it.
other_files=()
for candidate in "$NETPLAN_DIR"/*.yaml; do
    [ -e "$candidate" ] || continue
    case "$(basename "$candidate")" in
        90-xbits-probe.yaml|91-xbits-listen.yaml) continue ;;
    esac
    if grep -Eq "(^|[[:space:]])[\"']?(${MGMT_IFACE}|${LISTEN_IFACE})[\"']?[[:space:]]*:" "$candidate"; then
        other_files+=("$candidate")
    fi
done

if [ "${#other_files[@]}" -gt 0 ]; then
    # Preserve the installer's management configuration; only ensure the
    # listening interface exists with no address.
    if grep -Eq "(^|[[:space:]])[\"']?${LISTEN_IFACE}[\"']?[[:space:]]*:" "${other_files[@]}"; then
        echo "installer netplan already defines $LISTEN_IFACE; leaving it untouched" >&2
    else
        cat >"$NETPLAN_DIR/91-xbits-listen.yaml" <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    "$LISTEN_IFACE":
      dhcp4: false
      dhcp6: false
      optional: true
      addresses: []
EOF
        chmod 0600 "$NETPLAN_DIR/91-xbits-listen.yaml"
        echo "wrote listening-only netplan for $LISTEN_IFACE"
    fi
    if [ -z "$ROOT" ] && command -v netplan >/dev/null 2>&1; then
        netplan generate
        netplan apply
    fi
    echo "kept installer management netplan: ${other_files[*]}"
    exit 0
fi

python3 - "$NETPLAN_DIR/90-xbits-probe.yaml" "$MGMT_IFACE" "$LISTEN_IFACE" \
    "$MGMT_MODE" "${MGMT_ADDRESS:-}" "${MGMT_PREFIX:-}" \
    "${MGMT_GATEWAY:-}" "${MGMT_DNS:-}" <<'PY'
import ipaddress
import pathlib
import sys

output, mgmt, listen, mode, address, prefix, gateway, dns = sys.argv[1:9]
lines = ["network:", "  version: 2", "  renderer: networkd", "  ethernets:", f'    "{mgmt}":']
if mode == "dhcp":
    lines += ["      dhcp4: true", "      dhcp6: false", "      optional: true"]
elif mode == "static":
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
print(output)
PY
chmod 0600 "$NETPLAN_DIR/90-xbits-probe.yaml"

if [ -z "$ROOT" ] && command -v netplan >/dev/null 2>&1; then
    netplan generate
    netplan apply
fi
printf 'applied install answers: management %s (%s), listening %s\n' \
    "$MGMT_IFACE" "$MGMT_MODE" "$LISTEN_IFACE"
