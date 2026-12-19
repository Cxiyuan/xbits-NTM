#!/usr/bin/env bash
# WP0 spike: render netplan from the install answers.
set -euo pipefail
umask 077

ANSWERS="${1:-${XBITS_SPIKE_ANSWERS:-/run/xbits-answers.env}}"
OUTPUT="${2:-}"

# shellcheck disable=SC1090
. "$ANSWERS"
: "${MGMT_IFACE:?}"
: "${LISTEN_IFACE:?}"
: "${MGMT_MODE:?}"

python3 - "$MGMT_IFACE" "$LISTEN_IFACE" "$MGMT_MODE" \
    "${MGMT_ADDRESS:-}" "${MGMT_PREFIX:-}" "${MGMT_GATEWAY:-}" \
    "${MGMT_DNS:-}" <<'PY'
import ipaddress
import sys

mgmt, listen, mode, address, prefix, gateway, dns = sys.argv[1:8]
lines = [
    "network:",
    "  version: 2",
    "  renderer: networkd",
    "  ethernets:",
    f'    "{mgmt}":',
]
if mode == "dhcp":
    lines += [
        "      dhcp4: true",
        "      dhcp6: false",
        "      optional: true",
    ]
elif mode == "static":
    try:
        interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
        gw = ipaddress.IPv4Address(gateway)
    except ValueError as exc:
        raise SystemExit(f"invalid static management input: {exc}")
    if gw not in interface.network:
        raise SystemExit("gateway is outside the management subnet")
    dns_servers = [item.strip() for item in dns.split(",") if item.strip()]
    for item in dns_servers:
        try:
            ipaddress.IPv4Address(item)
        except ValueError as exc:
            raise SystemExit(f"invalid DNS {item!r}: {exc}")
    lines += [
        "      dhcp4: false",
        "      dhcp6: false",
        "      optional: true",
        f"      addresses: [\"{interface.with_prefixlen}\"]",
        "      routes:",
        "        - to: default",
        f"          via: \"{gw}\"",
    ]
    if dns_servers:
        lines += [
            "      nameservers:",
            "        addresses: [" + ", ".join(f'"{item}"' for item in dns_servers) + "]",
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
print("\n".join(lines))
PY

if [ -n "$OUTPUT" ]; then
    python3 - "$OUTPUT" "$MGMT_IFACE" "$LISTEN_IFACE" "$MGMT_MODE" \
        "${MGMT_ADDRESS:-}" "${MGMT_PREFIX:-}" "${MGMT_GATEWAY:-}" \
        "${MGMT_DNS:-}" <<'PY'
import ipaddress
import pathlib
import sys

output, mgmt, listen, mode, address, prefix, gateway, dns = sys.argv[1:9]
lines = ["network:", "  version: 2", "  renderer: networkd", "  ethernets:", f'    "{mgmt}":']
if mode == "dhcp":
    lines += ["      dhcp4: true", "      dhcp6: false", "      optional: true"]
else:
    interface = ipaddress.IPv4Interface(f"{address}/{prefix}")
    gw = ipaddress.IPv4Address(gateway)
    servers = [item.strip() for item in dns.split(",") if item.strip()]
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
    chmod 0600 "$OUTPUT"
    printf 'wrote netplan to %s\n' "$OUTPUT"
fi
