#!/usr/bin/env bash
# P0 functional check for the unified capture gateway.
#
# Runs the whole P0 matrix against one artifact binary on an isolated veth pair:
#   1. start / stop and management API
#   2. data-plane filter: match-nothing forwards 0 frames, match-some forwards 100%
#   3. triggered recording: artifact timestamps sit inside the trigger window and
#      the pcapng is readable by tcpdump
#   4. /v1/logs carries the stop log line, GET /v1/filters/{id} is 200/404
#
# It never touches ens160/ens192 or any product interface: everything happens on
# a private veth pair that the script creates and deletes.
#
# usage: p0-functional-check.sh <capture-gateway-binary> <pcap-to-replay> [workdir]
set -euo pipefail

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
# Port and fanout ids are derived from this shell's PID and probed, so two runs
# never collide; P0_CHECK_PORT stays as an explicit override.
if [[ -n "${P0_CHECK_PORT:-}" ]]; then
  PORT="$P0_CHECK_PORT"
else
  PORT=$(( 20000 + ($$ % 20000) ))
  while ss -lnt 2>/dev/null | grep -q ":$PORT "; do PORT=$((PORT+1)); done
fi

if [[ "$BINARY" == "--help" || "$BINARY" == "-h" ]]; then
  cat <<USAGE
usage: $0 <capture-gateway-binary> [pcap-to-replay] [workdir]

Runs the P0 functional matrix on a private veth pair (created and deleted here).
With no pcap argument it replays the sample that ships beside this script.
Accepts classic pcap (little or big endian, microsecond or nanosecond magic) and
pcapng input; the format and endianness are detected from the magic, never
assumed.

environment:
  P0_CHECK_PORT   management API port (default 18081)

modes:
  --count-only    only detect the capture magic/endianness and count frames,
                  then exit 0 (works without root; used to check big-endian corpora)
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
EXPECTED=$(python3 - "$PCAP" <<'PY'
"""Count frames in a classic pcap (either endianness) or a pcapng file.

The magic decides the layout; nothing assumes the host byte order, so a
big-endian corpus counts exactly like a little-endian one.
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
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        sys.exit("pcapng byte-order magic is invalid: %r" % bom)
    count = 0
    offset = 0
    while offset + 12 <= len(data):
        block_type, block_len = struct.unpack(endian + "II", data[offset:offset + 8])
        if block_len < 12 or offset + block_len > len(data):
            sys.exit("pcapng block at %d has an invalid length %d" % (offset, block_len))
        if block_type in (3, 6):  # Simple Packet Block, Enhanced Packet Block
            count += 1
        offset += block_len
    print("format=pcapng magic=0x0A0D0D0A endianness=%s packets=%d"
          % ("little-endian" if endian == "<" else "big-endian", count))
    print(count)
    sys.exit(0)

if magic not in CLASSIC:
    sys.exit("unsupported capture magic: %s" % magic.hex())
endian, resolution, endian_name = CLASSIC[magic]
count = 0
offset = 24
while offset + 16 <= len(data):
    ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
    offset += 16 + incl_len
    count += 1
if offset != len(data):
    sys.exit("pcap frame records do not line up: %d trailing bytes" % (len(data) - offset))
print("format=pcap magic=0x%s endianness=%s resolution=%s packets=%d"
      % (magic.hex().upper(), endian_name, resolution, count))
print(count)
PY
)

PCAP_DESCRIPTION="$(printf '%s\n' "$EXPECTED" | head -1)"
EXPECTED="$(printf '%s\n' "$EXPECTED" | tail -1)"

cleanup() {
  set +e
  if [[ -n "${GATEWAY_PID:-}" ]]; then kill -TERM "$GATEWAY_PID" 2>/dev/null; wait "$GATEWAY_PID" 2>/dev/null; fi
  ip link del "$TX_IF" 2>/dev/null
  ip link del "$RX_IF" 2>/dev/null
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
# Print the resolved expections up front: the tester must be able to compare the
# tool output with the numbers stated here without reading the script.
echo "acceptance: match-nothing -> every engine feed delta=0; match-some -> delta=$EXPECTED; recording packets=$EXPECTED"

if [[ "$COUNT_ONLY" -eq 1 ]]; then
  echo "pcap=$PCAP"
  echo "$PCAP_DESCRIPTION"
  exit 0
fi

echo "binary=$BINARY"
echo "pcap=$PCAP ($PCAP_DESCRIPTION, expected packets=$EXPECTED)"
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
  "management": {"listen": "127.0.0.1:$PORT", "auth_token_env": "CAPTURE_GATEWAY_AUTH_TOKEN"}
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
for _ in $(seq 1 40); do
  if curl -fsS "$API/healthz" >/dev/null 2>&1; then break; fi
  kill -0 "$GATEWAY_PID" 2>/dev/null || { cat "$WORKDIR/gateway.log"; fail "gateway exited during startup"; }
  sleep 0.25
done
curl -fsS "$API/healthz" >/dev/null || fail "gateway never became healthy"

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
replay allow $((3*EXPECTED))
metric > "$WORKDIR/metrics-allow-after.json"
python3 - "$WORKDIR/metrics-allow-before.json" "$WORKDIR/metrics-allow-after.json" "$EXPECTED" <<'PY'
import json, sys
before = json.load(open(sys.argv[1]))
after = json.load(open(sys.argv[2]))
expected = int(sys.argv[3])
def feeds(view):
    return {f["feed_id"]: f["n_received"] for f in view["feeds"] if f["feed_id"] != "recorder"}
for feed_id, value in feeds(after).items():
    delta = value - feeds(before).get(feed_id, 0)
    assert delta == expected, (feed_id, delta, expected)
print(f"every engine feed delta={expected} (100% of the injected flow)")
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
START=$(date -u +%s%3N)
curl -fsS -X POST "$API/v1/recordings" -H 'Idempotency-Key: qa-rec' -H 'Content-Type: application/json' \
  -d '{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"triggered","trigger":"qa","duration_seconds":60,"ttl_seconds":300}}' \
  > "$WORKDIR/rec.json"
RECORDING_ID=$(python3 -c 'import json,sys; print(json.load(open("'$WORKDIR'/rec.json"))["id"])')
replay recording $((3*EXPECTED))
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
ARTIFACT=$(python3 -c 'import json; print(json.load(open("'$WORKDIR'/rec-stop.json"))["artifact"]["path"])')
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
kill -TERM "$GATEWAY_PID" 2>/dev/null; wait "$GATEWAY_PID" 2>/dev/null
PORT2=$((PORT+1)); while ss -lnt 2>/dev/null | grep -q ":$PORT2 "; do PORT2=$((PORT2+1)); done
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
for _ in $(seq 1 40); do curl -fsS "http://127.0.0.1:$PORT2/healthz" >/dev/null 2>&1 && break; sleep 0.25; done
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
kill -TERM "$GATEWAY_PID" 2>/dev/null; wait "$GATEWAY_PID" 2>/dev/null; GATEWAY_PID=""
# Restart with reading consumers and prove the drop counters start clean again.
mkdir -p "$WORKDIR/state-resume"
s2=$((PORT2+1)); while ss -lnt 2>/dev/null | grep -q ":$s2 "; do s2=$((s2+1)); done
sed "s/127.0.0.1:$PORT/127.0.0.1:$s2/" "$WORKDIR/config.json" > "$WORKDIR/config-resume.json"
"$BINARY" --config "$WORKDIR/config-resume.json" --state-dir "$WORKDIR/state-resume" > "$WORKDIR/gateway-resume.log" 2>&1 &
GATEWAY_PID=$!
for _ in $(seq 1 40); do curl -fsS "http://127.0.0.1:$s2/healthz" >/dev/null 2>&1 && break; sleep 0.25; done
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
