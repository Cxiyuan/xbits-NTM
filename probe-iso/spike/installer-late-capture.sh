#!/usr/bin/env bash
# WP0/P2 spike: derive management/listening roles and the management IP from
# the installer's netplan and save them for first boot.
#
# Runs as a late-command after the base install.  The interactive subiquity
# network screen has already written the management netplan into /target; this
# script infers which interface the operator configured, records the other
# physical NIC as the listening interface, and writes
# /target/etc/xbits-ntm/probe-install.env (0600 root).
set -euo pipefail
umask 077

TARGET="${1:-/target}"
NETPLAN_DIR="$TARGET/etc/netplan"
CONFIG_DIR="$TARGET/etc/xbits-ntm"
ANSWERS="$CONFIG_DIR/probe-install.env"

if [ ! -d "$TARGET" ]; then
    echo "target root not found: $TARGET" >&2
    exit 1
fi
install -d -o root -g root -m 0750 "$CONFIG_DIR"

python3 - "$NETPLAN_DIR" "$ANSWERS" <<'PY'
import json
import pathlib
import re
import sys

import yaml

netplan_dir = pathlib.Path(sys.argv[1])
answers_path = pathlib.Path(sys.argv[2])

configured = {}
for path in sorted(netplan_dir.glob("*.yaml")):
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        continue
    network = document.get("network") or {}
    ethernets = network.get("ethernets") or {}
    if isinstance(ethernets, dict):
        for name, config in ethernets.items():
            if isinstance(config, dict):
                configured.setdefault(name, {}).update(config)

# Physical NIC names from sysfs (installer environment sees the hardware).
physical = []
for candidate in pathlib.Path("/sys/class/net").iterdir():
    name = candidate.name
    if re.match(r"^(lo|docker|veth|br-|virbr|tun|tap|bonding_masters)", name):
        continue
    try:
        if (candidate / "type").read_text().strip() == "1":
            physical.append(name)
    except OSError:
        pass

candidates = [name for name in physical if name in configured]
if not candidates:
    raise SystemExit("no configured physical interface found in the installer netplan")

def has_default_route(config):
    routes = config.get("routes") or []
    if isinstance(routes, list):
        for route in routes:
            if isinstance(route, dict) and route.get("to") in ("default", "0.0.0.0/0"):
                return True
    return False

mgmt = next((name for name in candidates if has_default_route(configured[name])), None)
if mgmt is None:
    mgmt = next((name for name in candidates if configured[name].get("addresses")), None)
if mgmt is None:
    mgmt = candidates[0]

others = [name for name in physical if name != mgmt]
if not others:
    raise SystemExit("a second physical NIC is required for the listening interface")
listen = others[0]

config = configured[mgmt]
addresses = config.get("addresses") or []
if addresses:
    mode = "static"
    address = str(addresses[0])
    address_part, _, prefix = address.partition("/")
    if not prefix:
        prefix = "24"
    routes = config.get("routes") or []
    gateway = ""
    for route in routes:
        if isinstance(route, dict) and route.get("to") in ("default", "0.0.0.0/0"):
            gateway = str(route.get("via", ""))
            break
    nameservers = (config.get("nameservers") or {}).get("addresses") or []
    dns = ",".join(str(item) for item in nameservers)
else:
    mode = "dhcp"
    address = prefix = gateway = dns = ""

lines = [
    f"MGMT_IFACE={mgmt}",
    f"LISTEN_IFACE={listen}",
    f"MGMT_MODE={mode}",
]
if mode == "static":
    lines += [
        f"MGMT_ADDRESS={address_part}",
        f"MGMT_PREFIX={prefix}",
        f"MGMT_GATEWAY={gateway}",
        f"MGMT_DNS={dns}",
    ]
answers_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
answers_path.chmod(0o600)
print(json.dumps({"management": mgmt, "listening": listen, "mode": mode, "extra_nics": others[1:]}))
PY

chown root:root "$ANSWERS"
printf 'wrote install answers to %s\n' "$ANSWERS"
