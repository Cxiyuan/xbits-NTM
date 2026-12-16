#!/usr/bin/env bash
# P0 functional check for the unified capture gateway.
#
# Runs the whole P0 matrix against one artifact binary on an isolated veth pair:
#   1. start / stop and management API
#   2. data-plane filter: match-nothing forwards 0 frames, match-some forwards
#      only the frames matching its rule
#   3. triggered recording: artifact timestamps sit inside the trigger window and
#      the pcapng is readable by tcpdump
#   4. /v1/logs carries the stop log line, GET /v1/filters/{id} is 200/404
#
# It never touches ens160/ens192 or any product interface: everything happens on
# a private veth pair that the script creates and deletes.
#
# usage: p0-functional-check.sh <capture-gateway-binary> <pcap-to-replay> [workdir]

# Management port helpers. These functions are also sourced by the unit tests,
# so keep this block side-effect free.
p0_management_port_ceiling() {
  local ephemeral_low="${1:-}"
  local low
  if [[ ! "$ephemeral_low" =~ ^[0-9]+$ ]]; then
    return 1
  fi
  low=$((10#$ephemeral_low))
  # Keep a non-empty unprivileged range at 10000..ceiling-1 and never climb
  # into the kernel's ephemeral range (or above 32768 on wider configurations).
  if (( low <= 10000 )); then
    return 1
  fi
  if (( low < 32768 )); then
    printf '%s\n' "$low"
  else
    printf '%s\n' 32768
  fi
}

port_is_free() {
  python3 - "$1" <<'PYPORT'
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    sock.close()
PYPORT
}

next_free_port() {
  local candidate="$1"
  local ceiling="$2"
  local excluded="${3:-}"
  local candidate_num=10000
  local ceiling_num
  local start
  if [[ ! "$ceiling" =~ ^[0-9]+$ ]]; then
    return 1
  fi
  ceiling_num=$((10#$ceiling))
  if (( ceiling_num <= 10000 )); then
    return 1
  fi
  if [[ "$candidate" =~ ^[0-9]+$ ]]; then
    candidate_num=$((10#$candidate))
  fi
  if (( candidate_num < 10000 || candidate_num >= ceiling_num )); then
    candidate_num=10000
  fi
  start=$candidate_num
  while true; do
    if [[ ":${excluded}:" != *":${candidate_num}:"* ]] && port_is_free "$candidate_num"; then
      printf '%s\n' "$candidate_num"
      return 0
    fi
    candidate_num=$((candidate_num + 1))
    if (( candidate_num >= ceiling_num )); then
      candidate_num=10000
    fi
    if (( candidate_num == start )); then
      return 1
    fi
  done
}

fail() { echo "FAIL: $*" >&2; exit 1; }

print_gateway_log_tail() {
  local log="${1:-}"
  local marker
  if [[ -z "$log" || ! -f "$log" ]]; then
    return 0
  fi
  marker=":${log}:"
  if [[ ":${PRINTED_GATEWAY_LOGS:-}:" == *"$marker"* ]]; then
    return 0
  fi
  echo "--- gateway log tail: $log ---" >&2
  tail -n 80 "$log" >&2 || true
  PRINTED_GATEWAY_LOGS="${PRINTED_GATEWAY_LOGS:-}${marker}"
}

stop_gateway() {
  local pid="${1:-}"
  local attempt
  if [[ -z "$pid" ]]; then
    return 0
  fi
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for attempt in $(seq 1 20); do
      if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" 2>/dev/null || true
        return 0
      fi
      sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
  return 0
}

wait_for_gateway() {
  local port="$1" pid="$2" log="$3"
  local attempt
  for attempt in $(seq 1 40); do
    if ! kill -0 "$pid" 2>/dev/null; then
      print_gateway_log_tail "$log"
      fail "gateway exited during startup on port $port"
    fi
    if curl -fsS --connect-timeout 1 --max-time 2 "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; then
      if kill -0 "$pid" 2>/dev/null; then
        return 0
      fi
      print_gateway_log_tail "$log"
      fail "gateway exited during startup on port $port"
    fi
    sleep 0.25
  done
  print_gateway_log_tail "$log"
  ss -Htan "sport = :$port" >&2 2>/dev/null || true
  fail "gateway never became healthy on port $port"
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

set -euo pipefail

PRINTED_GATEWAY_LOGS=""
BINARY="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# With no pcap argument the script replays the sample that ships beside it, so a
# tester never has to guess or craft traffic.
PCAP="${2:-}"
if [[ -z "$PCAP" ]]; then
  for candidate in "$SCRIPT_DIR/sample-64b.pcap" "$SCRIPT_DIR/../../testdata/fixed-64b.pcap"; do
    if [[ -f "$candidate" ]]; then PCAP="$candidate"; break; fi
  done
fi
PCAP="${PCAP:-$SCRIPT_DIR/sample-64b.pcap}"
WORKDIR="${3:-/var/tmp/p0-functional-check}"

if [[ "$BINARY" == "--help" || "$BINARY" == "-h" ]]; then
  cat <<USAGE
usage: $0 <capture-gateway-binary> [pcap-to-replay] [workdir]

Runs the P0 functional matrix on a private veth pair (created and deleted here).
With no pcap argument it replays the sample that ships beside this script.
Accepts classic pcap (little or big endian, microsecond or nanosecond magic) and
pcapng input; the format and endianness are detected from the magic, never
assumed.

environment:
  P0_CHECK_PORT   management API port (default: selected below the kernel
                  ephemeral-port range and bind-probed)

modes:
  --count-only    only detect the capture magic/endianness and count frames,
                  then exit 0 and report total packets, UDP packets, UDP:9000
                  matches, and the expected matrix values (works without root)
USAGE
  exit 0
fi
if [[ -z "$BINARY" ]]; then
  echo "usage: $0 <capture-gateway-binary> [pcap-to-replay] [workdir]" >&2
  exit 2
fi
COUNT_ONLY=0
if [[ "$BINARY" == "--count-only" ]]; then
  COUNT_ONLY=1
fi
if [[ "$COUNT_ONLY" -eq 0 ]]; then
  [[ -x "$BINARY" ]] || { echo "binary is not executable: $BINARY" >&2; exit 2; }
fi
[[ -f "$PCAP" ]] || { echo "pcap does not exist: $PCAP" >&2; exit 2; }
if [[ "$COUNT_ONLY" -eq 0 ]]; then
  command -v tcpreplay >/dev/null || { echo "tcpreplay is required to inject traffic" >&2; exit 2; }
  [[ "$(id -u)" -eq 0 ]] || { echo "root is required (AF_PACKET sockets and veth creation)" >&2; exit 2; }
fi

TX_IF="p0tx$$"
RX_IF="p0rx$$"
PCAP_COUNTS=$(python3 - "$PCAP" <<'PY'
"""Count frames in a classic pcap (either endianness) or a pcapng file.

The magic decides the record layout; nothing assumes the host byte order. The
same pass extracts Ethernet/VLAN IPv4 and IPv6 UDP tuples so the match-some and
recording assertions use the corpus's actual matches instead of its frame count.
"""
import struct
import sys

path = sys.argv[1]
data = open(path, "rb").read()
if len(data) < 4:
    sys.exit("pcap is empty")
magic = data[:4]

CLASSIC = {
    b"\xd4\xc3\xb2\xa1": ("<", "microsecond", "little-endian"),
    b"\xa1\xb2\xc3\xd4": (">", "microsecond", "big-endian"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanosecond", "little-endian"),
    b"\xa1\xb2\x3c\x4d": (">", "nanosecond", "big-endian"),
}

if magic == b"\x0a\x0d\x0d\x0a":
    # pcapng: section header carries the byte-order magic at offset 8.
    if len(data) < 32:
        sys.exit("pcapng is truncated")
    packets = []
    linktypes = []
    endian = None
    offset = 0
    while offset + 12 <= len(data):
        if data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a":
            if offset + 12 > len(data):
                sys.exit("pcapng section header is truncated")
            bom = data[offset + 8:offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                sys.exit("pcapng byte-order magic is invalid: %r" % bom)
            linktypes = []
        block_type, block_len = struct.unpack(endian + "II", data[offset:offset + 8])
        if block_len < 12 or offset + block_len > len(data):
            sys.exit("pcapng block at %d has an invalid length %d" % (offset, block_len))
        if block_type == 1:  # Interface Description Block
            if block_len < 20:
                sys.exit("pcapng interface block at %d is truncated" % offset)
            linktypes.append(struct.unpack(endian + "H", data[offset + 8:offset + 10])[0])
        elif block_type == 6:  # Enhanced Packet Block
            if block_len < 32:
                sys.exit("pcapng enhanced packet block at %d is truncated" % offset)
            interface_id = struct.unpack(endian + "I", data[offset + 8:offset + 12])[0]
            captured_len = struct.unpack(endian + "I", data[offset + 20:offset + 24])[0]
            if interface_id >= len(linktypes):
                sys.exit("pcapng packet at %d names unknown interface %d" % (offset, interface_id))
            if 28 + captured_len > block_len:
                sys.exit("pcapng packet at %d exceeds its block" % offset)
            packets.append((linktypes[interface_id], data[offset + 28:offset + 28 + captured_len]))
        elif block_type == 3:  # Simple Packet Block
            if not linktypes:
                sys.exit("pcapng simple packet appears before an interface description")
            if block_len < 16:
                sys.exit("pcapng simple packet block at %d is truncated" % offset)
            original_len = struct.unpack(endian + "I", data[offset + 8:offset + 12])[0]
            captured_len = min(original_len, block_len - 16)
            packets.append((linktypes[0], data[offset + 12:offset + 12 + captured_len]))
        offset += block_len
    if offset != len(data):
        sys.exit("pcapng block records do not line up: %d trailing bytes" % (len(data) - offset))
    description = "format=pcapng magic=0x0A0D0D0A endianness=%s" % (
        "little-endian" if endian == "<" else "big-endian"
    )
else:
    if magic not in CLASSIC:
        sys.exit("unsupported capture magic: %s" % magic.hex())
    if len(data) < 24:
        sys.exit("pcap global header is truncated")
    endian, resolution, endian_name = CLASSIC[magic]
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    packets = []
    offset = 24
    while offset + 16 <= len(data):
        _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
        end = offset + 16 + incl_len
        if end > len(data):
            sys.exit("pcap frame at %d is truncated" % offset)
        packets.append((linktype, data[offset + 16:end]))
        offset = end
    if offset != len(data):
        sys.exit("pcap frame records do not line up: %d trailing bytes" % (len(data) - offset))
    description = "format=pcap magic=0x%s endianness=%s resolution=%s" % (
        magic.hex().upper(), endian_name, resolution
    )


def network_header(linktype, packet):
    """Return (IP version, IP offset) or None for a packet with no IP header."""
    if linktype == 1:  # DLT_EN10MB
        if len(packet) < 14:
            return None
        offset = 12
        ethertype = struct.unpack("!H", packet[offset:offset + 2])[0]
        offset += 2
        while ethertype in (0x8100, 0x88A8, 0x9100):
            if len(packet) < offset + 4:
                return None
            ethertype = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            return 4, offset
        if ethertype == 0x86DD:
            return 6, offset
        return None
    if linktype == 113:  # DLT_LINUX_SLL
        if len(packet) < 16:
            return None
        protocol = struct.unpack("!H", packet[14:16])[0]
        if protocol == 0x0800:
            return 4, 16
        if protocol == 0x86DD:
            return 6, 16
        return None
    if linktype == 276:  # DLT_LINUX_SLL2
        if len(packet) < 20:
            return None
        protocol = struct.unpack("!H", packet[0:2])[0]
        if protocol == 0x0800:
            return 4, 20
        if protocol == 0x86DD:
            return 6, 20
        return None
    if linktype in (101, 228, 229):  # DLT_RAW, DLT_IPV4, DLT_IPV6
        if not packet:
            return None
        version = packet[0] >> 4
        if version in (4, 6):
            return version, 0
    return None


def udp_observation(linktype, packet):
    """Return (is_udp, has_udp_destination_port_9000)."""
    header = network_header(linktype, packet)
    if header is None:
        return False, False
    version, offset = header
    if version == 4:
        if len(packet) < offset + 20:
            return False, False
        ihl = (packet[offset] & 0x0F) * 4
        if ihl < 20 or len(packet) < offset + ihl:
            return False, False
        is_udp = packet[offset + 9] == 17
        fragment = struct.unpack("!H", packet[offset + 6:offset + 8])[0]
        l4 = offset + ihl
    else:
        if len(packet) < offset + 40:
            return False, False
        next_header = packet[offset + 6]
        l4 = offset + 40
        fragment_offset = 0
        while next_header in (0, 43, 44, 51, 60):
            if next_header == 44:
                if len(packet) < l4 + 8:
                    return False, False
                fragment_offset = struct.unpack("!H", packet[l4 + 2:l4 + 4])[0] & 0xFFF8
                step = 8
            elif next_header == 51:
                if len(packet) < l4 + 2:
                    return False, False
                step = (packet[l4 + 1] + 2) * 4
            else:
                if len(packet) < l4 + 2:
                    return False, False
                step = (packet[l4 + 1] + 1) * 8
            if step <= 0 or len(packet) < l4 + step:
                return False, False
            next_header = packet[l4]
            l4 += step
        is_udp = next_header == 17
    if not is_udp:
        return False, False
    if len(packet) < l4 + 4:
        return True, False
    if version == 4 and (fragment & 0x1FFF):
        return True, False
    if version == 6 and fragment_offset:
        return True, False
    destination_port = struct.unpack("!H", packet[l4 + 2:l4 + 4])[0]
    return True, destination_port == 9000


udp_count = 0
matched_count = 0
for linktype, packet in packets:
    is_udp, matched = udp_observation(linktype, packet)
    udp_count += int(is_udp)
    matched_count += int(matched)

print(description)
print("packets=%d" % len(packets))
print("udp=%d" % udp_count)
print("udp_dst_9000=%d" % matched_count)
print("match_some_delivered=%d" % (3 * matched_count))
print("filtered_out=%d" % (3 * (len(packets) - matched_count)))
print("recording_packets=%d" % len(packets))
PY
)

PCAP_DESCRIPTION="$(printf '%s\n' "$PCAP_COUNTS" | head -1)"
EXPECTED="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^packets=//p')"
UDP_PACKETS="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^udp=//p')"
UDP_DST_9000_MATCHED="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^udp_dst_9000=//p')"
MATCH_SOME_DELIVERED="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^match_some_delivered=//p')"
EXPECTED_FILTERED_OUT="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^filtered_out=//p')"
RECORDING_COPIES="$(printf '%s\n' "$PCAP_COUNTS" | sed -n 's/^recording_packets=//p')"
for value in "$EXPECTED" "$UDP_PACKETS" "$UDP_DST_9000_MATCHED" \
  "$MATCH_SOME_DELIVERED" "$EXPECTED_FILTERED_OUT" "$RECORDING_COPIES"; do
  [[ "$value" =~ ^[0-9]+$ ]] || { echo "could not derive pcap counts from: $PCAP" >&2; exit 2; }
done
RECORDING_COPIES=$((3 * RECORDING_COPIES))

cleanup() {
  local status=$?
  local log
  set +e
  if [[ -n "${GATEWAY_PID:-}" ]]; then
    stop_gateway "$GATEWAY_PID"
  fi
  if (( status != 0 )); then
    for log in "$WORKDIR"/gateway*.log; do
      [[ -f "$log" ]] || continue
      print_gateway_log_tail "$log"
    done
  fi
  ip link del "$TX_IF" 2>/dev/null || true
  ip link del "$RX_IF" 2>/dev/null || true
  return "$status"
}
trap cleanup EXIT

# Print the resolved expectations up front: the tester must be able to compare the
# tool output with the numbers stated here without reading the script.
echo "acceptance: match-nothing -> every engine feed delta=0; match-some(udp:9000) -> frames=$UDP_DST_9000_MATCHED delivered=$MATCH_SOME_DELIVERED filtered_out=$EXPECTED_FILTERED_OUT; recording(all) packets=$((RECORDING_COPIES / 3))"

if [[ "$COUNT_ONLY" -eq 1 ]]; then
  echo "pcap=$PCAP"
  echo "$PCAP_DESCRIPTION"
  printf '%s\n' "$PCAP_COUNTS" | tail -n +2
  exit 0
fi

# Port and fanout ids are derived from this shell's PID and probed, so two runs
# never collide; P0_CHECK_PORT stays as an explicit override for the first
# instance. Keep selected ports below the kernel ephemeral range so an outbound
# connection cannot occupy a port that a listener-only socket check would miss.
EPHEMERAL_LOW="$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null | awk '{print $1}' || true)"
PORT_CEILING="$(p0_management_port_ceiling "$EPHEMERAL_LOW")" || {
  echo "cannot determine a safe management-port ceiling from net.ipv4.ip_local_port_range=${EPHEMERAL_LOW:-<unavailable>}; expected the ephemeral range to start above 10000" >&2
  exit 2
}
if [[ -n "${P0_CHECK_PORT:-}" ]]; then
  PORT="$P0_CHECK_PORT"
else
  candidate=$(( 10000 + ($$ % (PORT_CEILING - 10000)) ))
  PORT="$(next_free_port "$candidate" "$PORT_CEILING")" || {
    echo "could not find a free management port in 10000..$((PORT_CEILING - 1))" >&2
    exit 2
  }
fi

echo "binary=$BINARY"
echo "pcap=$PCAP ($PCAP_DESCRIPTION, packets=$EXPECTED udp=$UDP_PACKETS udp:9000=$UDP_DST_9000_MATCHED)"
echo "capture interface=<private veth, created and removed by this script>"
echo "recordings=$WORKDIR/recordings  management=http://127.0.0.1:$PORT"

# Fanout ids are per network namespace, not per interface: a group id already
# used by another process on any interface makes PACKET_FANOUT fail with EINVAL.
# Pick four ids that are free right now instead of hardcoding 99/23/24/25.
read -r ID1 ID2 ID3 ID4 <<<"$(python3 - <<'PYFANOUT'
import socket, struct, sys
SOL_PACKET = 263
PACKET_FANOUT = 18
PACKET_VERSION = 10
TPACKET_V3 = 2

def free(fanout_id):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    try:
        sock.setsockopt(SOL_PACKET, PACKET_VERSION, struct.pack("i", TPACKET_V3))
        sock.bind(("lo", 3))
        sock.setsockopt(SOL_PACKET, PACKET_FANOUT, struct.pack("i", fanout_id))
        return True
    except OSError:
        return False
    finally:
        sock.close()

chosen = []
import os
candidate = 30000 + (os.getppid() % 20000)
while len(chosen) < 4:
    if free(candidate):
        chosen.append(candidate)
    candidate += 1
    if candidate > 60000:
        sys.exit("no free fanout ids")
print(*chosen)
PYFANOUT
)"
[[ -n "${ID4:-}" ]] || { echo "could not allocate free fanout ids" >&2; exit 2; }

mkdir -p "$WORKDIR/state" "$WORKDIR/recordings"
ip link add "$TX_IF" type veth peer name "$RX_IF"
# A new veth otherwise emits IPv6 duplicate-address and router-discovery frames.
# Suppress them before bringing the link up so the allow-all recording step sees
# only corpus frames and exact counts do not depend on auto-configuration timing.
sysctl -q -w "net.ipv6.conf.$TX_IF.disable_ipv6=1"
sysctl -q -w "net.ipv6.conf.$RX_IF.disable_ipv6=1"
ip link set "$TX_IF" up
ip link set "$RX_IF" up
ip link set "$RX_IF" promisc on

cat > "$WORKDIR/config.json" <<JSON
{
  "schema_version": 1,
  "revision": 1,
  "capture": {"profile": "real", "backend": "af_packet", "interface": "$RX_IF"},
  "feeds": [
    {"id": "suricata", "engine": "suricata", "queue_capacity": 4096},
    {"id": "zeek", "engine": "zeek", "queue_capacity": 4096},
    {"id": "ndpi", "engine": "ndpi", "queue_capacity": 4096},
    {"id": "recorder", "engine": "recorder", "queue_capacity": 8192}
  ],
  "fanout_profiles": {
    "real": {"suricata": $ID1, "zeek": $ID2, "ndpi": $ID3, "recorder": $ID4},
    "mock": {"suricata": $ID1, "zeek": $ID2, "ndpi": $ID3, "recorder": $ID4}
  },
  "deployment": {"requested_profile": "16p"},
  "recording": {"directory": "$WORKDIR/recordings", "default_ttl": "1h", "max_ttl": "24h",
                "max_concurrent": 2, "max_artifact_bytes": 1073741824, "default_snaplen": 262144},
  "limits": {"max_feeds": 32, "max_feed_queue": 65536, "ring_mib": 128, "warn_percent": 80,
             "degrade_percent": 90, "max_filters": 64, "max_recordings": 8, "max_concurrent_consumers": 16},
  "management": {"listen": "127.0.0.1:$PORT", "auth_token_env": "CAPTURE_GATEWAY_AUTH_TOKEN"},
  "capture_attestation": {"enabled": false}
}
JSON

API="http://127.0.0.1:$PORT"
# Never attach to a stranger: if the port already answers, the whole matrix would
# measure somebody else's process.
if curl -fsS "$API/healthz" >/dev/null 2>&1; then
  echo "port $PORT is already served by another process; set P0_CHECK_PORT to a free port" >&2
  exit 2
fi
"$BINARY" --config "$WORKDIR/config.json" --state-dir "$WORKDIR/state" > "$WORKDIR/gateway.log" 2>&1 &
GATEWAY_PID=$!
wait_for_gateway "$PORT" "$GATEWAY_PID" "$WORKDIR/gateway.log"

feeds() { curl -fsS "$API/v1/feeds"; }
metric() { curl -fsS "$API/v1/metrics"; }
put_filter() { curl -fsS -X PUT "$API/v1/filters/$1" -H "Idempotency-Key: $2" -H 'Content-Type: application/json' -d "$3" >/dev/null; }
gw_received() { curl -fsS "$API/v1/metrics" | python3 -c 'import json,sys; print(json.load(sys.stdin)["capture"]["n_received"])'; }
gw_matched() { curl -fsS "$API/v1/feeds" | python3 -c 'import json,sys; print(sum(f.get("delivered_by_filter") or 0 for f in json.load(sys.stdin)["items"] if f["feed_id"] != "recorder"))'; }
gw_continuity() { curl -fsS "$API/v1/metrics" | python3 -c 'import json,sys; print(json.load(sys.stdin)["capture_continuity"])'; }
rx_packets() { cat "/sys/class/net/$RX_IF/statistics/rx_packets"; }

# replay <step> <expected-delivered-copies>
# Measures rx and gateway counters before and after one replay and prints the
# per-step delta. Ambient frames on the veth (neighbour discovery) are bounded;
# anything outside the bound is a hard failure, not a number to interpret.
AMBIENT_ALLOWANCE=30
replay() {
  local step="$1" copies="$2"
  local rx_before gw_before rx_after gw_after rx_delta gw_delta m_before m_after m_delta
  rx_before=$(rx_packets); gw_before=$(gw_received); m_before=$(gw_matched)
  tcpreplay -i "$TX_IF" --loop=1 "$PCAP" >/dev/null 2>&1 || fail "tcpreplay failed"
  sleep 1
  rx_after=$(rx_packets); gw_after=$(gw_received); m_after=$(gw_matched)
  rx_delta=$((rx_after-rx_before)); gw_delta=$((gw_after-gw_before)); m_delta=$((m_after-m_before))
  local env_frames=$((rx_delta-EXPECTED)) excluded_noncorpus=$((gw_delta-m_delta))
  echo "step=$step tcpreplay=$EXPECTED corpus_delivered=$m_delta excluded_noncorpus=$excluded_noncorpus rx_delta=$rx_delta env_frames=$env_frames env_frame_allowance=$AMBIENT_ALLOWANCE"
  (( rx_delta >= EXPECTED )) || fail "step=$step rx_delta=$rx_delta < tcpreplay=$EXPECTED"
  # Exact equality over frames that matched an active filter. Environment traffic
  # is reported separately (excluded_noncorpus) and never enters the comparison.
  (( m_delta == copies )) || fail "step=$step corpus_delivered=$m_delta, expected exactly $copies"
  (( env_frames <= AMBIENT_ALLOWANCE )) || fail "step=$step env_frames=$env_frames exceeds env_frame_allowance=$AMBIENT_ALLOWANCE"
}

echo "== 1. start / stop =="
curl -fsS "$API/v1/capture" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["capture"]["state"]=="RUNNING", d; print("capture state RUNNING")'
for role in suricata zeek ndpi; do
  feeds > "$WORKDIR/feeds.json"
  python3 - "$WORKDIR/feeds.json" "$role" <<'PY'
import json, sys
items = {i["feed_id"]: i for i in json.load(open(sys.argv[1]))["items"]}
role = sys.argv[2]
assert items[role]["state"] == "READY", items[role]
PY
  echo "feed $role READY"
done

echo "== 2. filter match-nothing forwards 0 frames =="
# A rule that no frame on any link can satisfy (TEST-NET-3 source, TEST-NET-2
# destination, port 1), so "match-nothing" is true by construction.
put_filter deny-all qa-deny '{"rules":[{"src_cidrs":["203.0.113.0/24"],"dst_cidrs":["198.51.100.9/32"],"dst_ports":["1"]}]}'
metric > "$WORKDIR/metrics-deny-before.json"
replay deny 0
metric > "$WORKDIR/metrics-deny-after.json"
python3 - "$WORKDIR/metrics-deny-before.json" "$WORKDIR/metrics-deny-after.json" "$EXPECTED" <<'PY'
import json, sys
before = json.load(open(sys.argv[1]))
after = json.load(open(sys.argv[2]))
expected = int(sys.argv[3])
def feeds(view):
    return {f["feed_id"]: f["n_received"] for f in view["feeds"] if f["feed_id"] != "recorder"}
def counter(view, name):
    value = view["capture"][name]
    return 0 if value is None else value
for feed_id, value in feeds(after).items():
    delta = value - feeds(before).get(feed_id, 0)
    assert delta == 0, (feed_id, delta, "match-nothing filter forwarded frames")
filtered_delta = counter(after, "filtered_out") - counter(before, "filtered_out")
assert filtered_delta >= 3 * expected, (filtered_delta, expected)
ingested_delta = counter(after, "n_ingested") - counter(before, "n_ingested")
assert ingested_delta == 0, ingested_delta
print(f"filtered_out delta={filtered_delta} every engine feed delta=0")
PY

echo "== 3. filter match-some forwards exactly the matching frames =="
put_filter deny-all qa-allow '{"rules":[{"protocols":["udp"],"dst_ports":["9000"]}]}'
metric > "$WORKDIR/metrics-allow-before.json"
replay allow "$MATCH_SOME_DELIVERED"
metric > "$WORKDIR/metrics-allow-after.json"
python3 - "$WORKDIR/metrics-allow-before.json" "$WORKDIR/metrics-allow-after.json" "$UDP_DST_9000_MATCHED" "$EXPECTED_FILTERED_OUT" <<'PY'
import json, sys
before = json.load(open(sys.argv[1]))
after = json.load(open(sys.argv[2]))
expected = int(sys.argv[3])
expected_filtered = int(sys.argv[4])
def feeds(view):
    return {f["feed_id"]: f["n_received"] for f in view["feeds"] if f["feed_id"] != "recorder"}
def counter(view, name):
    value = view["capture"][name]
    return 0 if value is None else value
for feed_id, value in feeds(after).items():
    delta = value - feeds(before).get(feed_id, 0)
    assert delta == expected, (feed_id, delta, expected)
filtered_delta = counter(after, "filtered_out") - counter(before, "filtered_out")
ingested_delta = counter(after, "n_ingested") - counter(before, "n_ingested")
assert filtered_delta == expected_filtered, (filtered_delta, expected_filtered)
assert ingested_delta == 3 * expected, (ingested_delta, 3 * expected)
print(f"every engine feed delta={expected}; filtered_out_delta={filtered_delta}; n_ingested_delta={ingested_delta}")
PY
CONTROL_CONTINUITY=$(gw_continuity)
CUR=$(curl -fsS "$API/v1/metrics")
MISSING=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["capture"]["missing_seq"] or 0)' "$CUR")
GAPS=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(sum(f["gap_count"] for f in d["feeds"] if f["feed_id"] != "recorder"))' "$CUR")
[[ "$CONTROL_CONTINUITY" == "CONTINUOUS" ]] || fail "control group continuity=$CONTROL_CONTINUITY, want CONTINUOUS"
[[ "$MISSING" == "0" ]] || fail "control group missing_seq=$MISSING, want 0"
[[ "$GAPS" == "0" ]] || fail "control group gap_count=$GAPS, want 0"
echo "control-group: continuity=$CONTROL_CONTINUITY missing_seq=$MISSING gap_count=$GAPS (filtering creates no gaps)"

echo "== 4. GET /v1/filters/{id} is 200/404, never 405 =="
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/v1/filters/deny-all"); [[ "$code" == "200" ]] || fail "GET filter = $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/v1/filters/nope"); [[ "$code" == "404" ]] || fail "GET missing filter = $code"
echo "GET filter 200 / 404"

echo "== 5. triggered recording: timestamps inside the trigger window =="
# The match-some forwarding filter from step 3 is still active and gates frames
# before the recorder tap. Reset both filters to allow-all so step 5 tests the
# recorder independently of step 3 and works for mixed and zero-match corpora.
put_filter qa-record-allow qa-record-allow '{"rules":[{}]}'
START=$(date -u +%s%3N)
curl -fsS -X POST "$API/v1/recordings" -H 'Idempotency-Key: qa-rec' -H 'Content-Type: application/json' \
  -d '{"filter":{"rules":[{}]},"limits":{"mode":"triggered","trigger":"qa","duration_seconds":60,"ttl_seconds":300}}' \
  > "$WORKDIR/rec.json"
RECORDING_ID=$(python3 -c 'import json,sys; print(json.load(open("'$WORKDIR'/rec.json"))["id"])')
replay recording "$RECORDING_COPIES"
STOP=$(date -u +%s%3N)
curl -fsS -X POST "$API/v1/recordings/$RECORDING_ID/stop" -H 'Idempotency-Key: qa-rec-stop' > "$WORKDIR/rec-stop.json"
python3 - "$WORKDIR/rec-stop.json" "$EXPECTED" "$START" "$STOP" <<'PY'
import datetime as dt, json, sys
path, expected, start_ms, stop_ms = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
status = json.load(open(path))
assert status["state"] == "COMPLETED", status
manifest = status["manifest"]
assert manifest["packets"] == expected, (manifest["packets"], expected)
def ms(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000
first, last = ms(manifest["first_packet"]), ms(manifest["last_packet"])
assert start_ms <= first <= stop_ms, ("first_packet outside trigger window", first, start_ms, stop_ms)
assert start_ms <= last <= stop_ms, ("last_packet outside trigger window", last, start_ms, stop_ms)
print(f"recording packets={manifest['packets']} first/last inside trigger window")
PY
ARTIFACT="$WORKDIR/recordings/$(python3 -c 'import json; print(json.load(open("'$WORKDIR'/rec-stop.json"))["manifest"]["artifact"])')"
PARSED=$(tcpdump -nr "$ARTIFACT" 2>/dev/null | wc -l)
[[ "$PARSED" == "$EXPECTED" ]] || fail "tcpdump parsed $PARSED packets, expected $EXPECTED"
EXPECTED_SHA=$(python3 -c 'import json; print(json.load(open("'$WORKDIR'/rec-stop.json"))["manifest"]["checksum"]["value"])')
ACTUAL_SHA=$(sha256sum "$ARTIFACT" | awk '{print $1}')
[[ "$EXPECTED_SHA" == "$ACTUAL_SHA" ]] || fail "artifact sha256 mismatch"
echo "tcpdump parses $PARSED packets; sha256 matches manifest"

echo "== 6. /v1/logs carries the stop log line =="
curl -fsS "$API/v1/logs?limit=50" > "$WORKDIR/logs.json"
python3 - "$WORKDIR/logs.json" <<'PY'
import json, sys
page = json.load(open(sys.argv[1]))
codes = [item["code"] for item in page["items"]]
for required in ("FILTER_APPLIED", "RECORDING_STARTED", "RECORDING_STOPPED"):
    assert required in codes, (required, codes)
print("log codes:", ", ".join(codes))
PY

echo "reconciliation: every step above is a begin/end delta; gw_delta == 3x frames because each of the three engine feeds receives one copy. drops=0 only proves ring -> userspace had no drops, not that the link had none."

echo "== 8. queue-full drops: the only mechanism that can create a real gap =="
# Consumers stop reading while the source keeps delivering. The feed queue then
# fills and frames are dropped, which must be visible as feed_queue_drops, must
# never be counted as filtered, and must not be described as continuous.
stop_gateway "$GATEWAY_PID"
GATEWAY_PID=""
PORT2="$(next_free_port "$((PORT+1))" "$PORT_CEILING" "$PORT")" || fail "could not find distinct free queue-drop management port below $PORT_CEILING"
# A deliberately small feed queue makes the overflow deterministic: the point is
# the drop accounting, not how long it takes to fill 4096 slots.
python3 - "$WORKDIR/config.json" "$WORKDIR/config-queuedrop.json" "$PORT2" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
config["management"]["listen"] = f"127.0.0.1:{sys.argv[3]}"
for feed in config["feeds"]:
    if feed["engine"] != "recorder":
        feed["queue_capacity"] = 8
json.dump(config, open(sys.argv[2], "w"), indent=2)
PY
mkdir -p "$WORKDIR/state-queuedrop"
GATEWAY_PID=""
"$BINARY" --config "$WORKDIR/config-queuedrop.json" --state-dir "$WORKDIR/state-queuedrop" --consumer-stop \
  > "$WORKDIR/gateway-queuedrop.log" 2>&1 &
GATEWAY_PID=$!
wait_for_gateway "$PORT2" "$GATEWAY_PID" "$WORKDIR/gateway-queuedrop.log"
curl -fsS "http://127.0.0.1:$PORT2/v1/metrics" > "$WORKDIR/metrics-qd-before.json"
tcpreplay -i "$TX_IF" --loop=1 "$PCAP" >/dev/null 2>&1 || fail "tcpreplay failed in the queue-drop step"
sleep 1
curl -fsS "http://127.0.0.1:$PORT2/v1/metrics" > "$WORKDIR/metrics-qd-after.json"
python3 - "$WORKDIR/metrics-qd-before.json" "$WORKDIR/metrics-qd-after.json" "$EXPECTED" <<'PY'
import json, sys
before = json.load(open(sys.argv[1])); after = json.load(open(sys.argv[2]))
expected = int(sys.argv[3])
def value(view, name):
    raw = view["capture"][name]
    return 0 if raw is None else raw
drops = value(after, "feed_queue_drops") - value(before, "feed_queue_drops")
filtered = value(after, "filtered_out") - value(before, "filtered_out")
holes = value(after, "missing_seq") - value(before, "missing_seq")
missing_frames = value(after, "missing_frames") - value(before, "missing_frames")
peak = max((f["queue_depth"] for f in after["feeds"] if f["feed_id"] != "recorder"), default=0)
print(f"experimental-group: feed_queue_drops_delta={drops} missing_seq_delta={holes} missing_frames_delta={missing_frames} filtered_out_delta={filtered} continuity={after['capture_continuity']} queue_depth_peak={peak} injected={expected}")
assert drops > 0, "stopped consumers did not fill the feed queue"
assert filtered == 0, f"queue drops leaked into filtered_out: {filtered}"
assert after["capture_continuity"] != "CONTINUOUS", "queue drops were reported as continuous"
assert missing_frames >= drops, f"missing_frames={missing_frames} < feed_queue_drops={drops}"
assert missing_frames >= holes, f"missing_frames={missing_frames} < missing_seq={holes}"
if holes == 0:
    assert missing_frames == drops, f"with no holes, missing_frames={missing_frames} must equal feed_queue_drops={drops}"
assert peak > 0, "queue depth never rose above zero"
PY
stop_gateway "$GATEWAY_PID"
GATEWAY_PID=""
# Restart with reading consumers and prove the drop counters start clean again.
mkdir -p "$WORKDIR/state-resume"
s2="$(next_free_port "$((PORT2+1))" "$PORT_CEILING" "$PORT:$PORT2")" || fail "could not find distinct free resume management port below $PORT_CEILING"
sed "s/127.0.0.1:$PORT/127.0.0.1:$s2/" "$WORKDIR/config.json" > "$WORKDIR/config-resume.json"
"$BINARY" --config "$WORKDIR/config-resume.json" --state-dir "$WORKDIR/state-resume" > "$WORKDIR/gateway-resume.log" 2>&1 &
GATEWAY_PID=$!
wait_for_gateway "$s2" "$GATEWAY_PID" "$WORKDIR/gateway-resume.log"
curl -fsS "http://127.0.0.1:$s2/v1/metrics" > "$WORKDIR/metrics-resume.json"
python3 - "$WORKDIR/metrics-resume.json" <<'PY'
import json, sys
view = json.load(open(sys.argv[1]))
drops = view["capture"]["feed_queue_drops"]
drops = 0 if drops is None else drops
continuity = view["capture_continuity"]
print(f"resume-group: feed_queue_drops={drops} continuity={continuity}")
assert drops == 0, f"drop counter did not reset after resume: {drops}"
PY

echo "PASS: P0 functional matrix"
