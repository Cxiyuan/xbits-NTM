#!/usr/bin/env bash
# Create an isolated two-namespace veth lab for traffic-arrival checks.
#
# This script never touches ens160/ens192 or any host interface.  It creates
# named netns/veth objects with a fixed poc- prefix and deletes only those.
set -euo pipefail

TX_NS="${POC_TX_NS:-poc-tx}"
RX_NS="${POC_RX_NS:-poc-rx}"
TX_IF="${POC_TX_IF:-poc-tx0}"
RX_IF="${POC_RX_IF:-poc-rx0}"
MTU="${POC_VETH_MTU:-9000}"

usage() {
  cat <<EOF
usage: $0 {up|down|status|exec-tx|exec-rx}

Environment overrides:
  POC_TX_NS=$TX_NS
  POC_RX_NS=$RX_NS
  POC_TX_IF=$TX_IF
  POC_RX_IF=$RX_IF
  POC_VETH_MTU=$MTU

up      create TX_NS/TX_IF <-> RX_NS/RX_IF veth pair, both ends up, MTU $MTU
down    delete the two namespaces (and any leftover veth)
status  show links and counters in both namespaces
exec-tx run the remaining arguments inside TX_NS (e.g. exec-tx tcpreplay ...)
exec-rx run the remaining arguments inside RX_NS
EOF
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: root is required for netns/veth (use sudo)" >&2
    exit 1
  fi
}

ns_exists() {
  ip netns list | awk '{print $1}' | grep -Fxq "$1"
}

link_exists() {
  ip link show "$1" >/dev/null 2>&1
}

cmd_up() {
  require_root
  if ns_exists "$TX_NS" || ns_exists "$RX_NS"; then
    echo "error: namespace $TX_NS or $RX_NS already exists; run '$0 down' first" >&2
    exit 1
  fi
  if link_exists "$TX_IF" || link_exists "$RX_IF"; then
    echo "error: link $TX_IF or $RX_IF already exists on the host; refusing to touch it" >&2
    exit 1
  fi
  ip netns add "$TX_NS"
  ip netns add "$RX_NS"
  ip link add "$TX_IF" type veth peer name "$RX_IF"
  ip link set "$TX_IF" netns "$TX_NS"
  ip link set "$RX_IF" netns "$RX_NS"
  ip netns exec "$TX_NS" ip link set lo up
  ip netns exec "$RX_NS" ip link set lo up
  ip netns exec "$TX_NS" ip link set "$TX_IF" mtu "$MTU" up
  ip netns exec "$RX_NS" ip link set "$RX_IF" mtu "$MTU" up
  # Keep background IPv6 noise out of the arrival counters.
  ip netns exec "$TX_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
  ip netns exec "$RX_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
  echo "lab up: $TX_NS/$TX_IF <-> $RX_NS/$RX_IF (mtu $MTU)"
  echo "next:"
  echo "  python3 tools/traffic/arrival_check.py \\"
  echo "    --tx-namespace $TX_NS --tx-iface $TX_IF \\"
  echo "    --rx-namespace $RX_NS --iface $RX_IF \\"
  echo "    --pcap poc-artifacts/pcaps/imix-wire.pcap --bps 1000000000 \\"
  echo "    --duration 10 --warmup 2 --out poc-artifacts/arrival/imix-1g"
}

cmd_down() {
  require_root
  if ns_exists "$TX_NS"; then ip netns del "$TX_NS"; fi
  if ns_exists "$RX_NS"; then ip netns del "$RX_NS"; fi
  # A veth whose peer namespace was deleted should be gone, but clean up a
  # standalone leftover only if it is one of our names.
  if link_exists "$TX_IF"; then ip link del "$TX_IF"; fi
  if link_exists "$RX_IF"; then ip link del "$RX_IF"; fi
  echo "lab down: $TX_NS/$TX_IF <-> $RX_NS/$RX_IF"
}

cmd_status() {
  for ns in "$TX_NS" "$RX_NS"; do
    if ! ns_exists "$ns"; then
      echo "$ns: missing"
      continue
    fi
    echo "== $ns =="
    ip netns exec "$ns" ip -br link
    ip netns exec "$ns" ip -j -s -s link show dev "$TX_IF" 2>/dev/null || \
      ip netns exec "$ns" ip -j -s -s link show dev "$RX_IF" 2>/dev/null || true
    echo
  done
}

cmd_exec() {
  local ns="$1"; shift
  if ! ns_exists "$ns"; then
    echo "error: namespace $ns does not exist; run '$0 up'" >&2
    exit 1
  fi
  ip netns exec "$ns" "$@"
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  exec-tx) shift; cmd_exec "$TX_NS" "$@" ;;
  exec-rx) shift; cmd_exec "$RX_NS" "$@" ;;
  -h|--help|help) usage ;;
  *) usage >&2; exit 2 ;;
esac
