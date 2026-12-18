#!/usr/bin/env bash
# WP0/P1/P2 spike self-test (no root, no real ISO).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export XBITS_SPIKE_CPUS=16 XBITS_SPIKE_MEM_GIB=32 \
    XBITS_SPIKE_DISK_GIB=200 XBITS_SPIKE_NICS='eno1,eno2'
"$here/hardware-check.sh" >/dev/null
if XBITS_SPIKE_CPUS=15 XBITS_SPIKE_MEM_GIB=31 XBITS_SPIKE_DISK_GIB=199 \
    XBITS_SPIKE_NICS='eno1' "$here/hardware-check.sh" >/dev/null 2>&1; then
    echo "hardware gate unexpectedly passed the below-minimum case" >&2
    exit 1
fi
"$here/hardware-check.sh" --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["status"]=="pass"'

answers="$work/answers.env"
cat >"$answers" <<'EOF'
MGMT_IFACE=eno1
LISTEN_IFACE=eno2
MGMT_MODE=static
MGMT_ADDRESS=192.0.2.10
MGMT_PREFIX=24
MGMT_GATEWAY=192.0.2.1
MGMT_DNS=192.0.2.53,192.0.2.54
EOF
"$here/netplan-render.sh" "$answers" "$work/netplan.yaml" >/dev/null
grep -q '192.0.2.10/24' "$work/netplan.yaml"
grep -q 'addresses: \[\]' "$work/netplan.yaml"

root_one="$work/root-one"
mkdir -p "$root_one/etc/xbits-ntm" "$root_one/etc/netplan"
cp "$answers" "$root_one/etc/xbits-ntm/probe-install.env"
"$here/firstboot-network.sh" --root "$root_one" >/dev/null
test -f "$root_one/etc/netplan/90-xbits-probe.yaml"
grep -q '192.0.2.10/24' "$root_one/etc/netplan/90-xbits-probe.yaml"

root_two="$work/root-two"
mkdir -p "$root_two/etc/xbits-ntm" "$root_two/etc/netplan"
cp "$answers" "$root_two/etc/xbits-ntm/probe-install.env"
cat >"$root_two/etc/netplan/00-installer.yaml" <<'EOF'
network:
  version: 2
  ethernets:
    eno1:
      dhcp4: true
EOF
"$here/firstboot-network.sh" --root "$root_two" >/dev/null
test -f "$root_two/etc/netplan/91-xbits-listen.yaml"
test ! -f "$root_two/etc/netplan/90-xbits-probe.yaml"
grep -q '"eno2"' "$root_two/etc/netplan/91-xbits-listen.yaml"

cat >"$work/base-autoinstall.yaml" <<'EOF'
autoinstall:
  version: 1
  identity:
    hostname: xbits-probe
    username: probe
    password: "!"
  late-commands:
    - curtin in-target -- true
EOF
python3 "$here/autoinstall-integrate.py" \
    --input "$work/base-autoinstall.yaml" --output "$work/integrated.yaml" >/dev/null
grep -q 'interactive-sections' "$work/integrated.yaml"
grep -q 'installer-early-command.sh' "$work/integrated.yaml"
grep -q 'installer-late-capture.sh' "$work/integrated.yaml"
grep -q 'curtin in-target -- true' "$work/integrated.yaml"

python3 -c 'import json; json.load(open("'"$here"'/custom-content.schema.json"))'
echo "spike selftest passed"
