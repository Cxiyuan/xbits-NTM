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
PORT="${P0_CHECK_PORT:-18081}"

if [[ -z "$BINARY" ]]; then
  echo "usage: $0 <capture-gateway-binary> [pcap-to-replay] [workdir]" >&2
  exit 2
fi
[[ -x "$BINARY" ]] || { echo "binary is not executable: $BINARY" >&2; exit 2; }
[[ -f "$PCAP" ]] || { echo "pcap does not exist: $PCAP" >&2; exit 2; }
command -v tcpreplay >/dev/null || { echo "tcpreplay is required to inject traffic" >&2; exit 2; }
[[ "$(id -u)" -eq 0 ]] || { echo "root is required (AF_PACKET sockets and veth creation)" >&2; exit 2; }

TX_IF="p0tx$$"
RX_IF="p0rx$$"
EXPECTED=$(python3 - "$PCAP" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
magic = struct.unpack("<I", data[:4])[0]
assert magic in (0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1), "not a classic pcap"
count = 0
offset = 24
while offset + 16 <= len(data):
    _, _, incl, _ = struct.unpack("<IIII", data[offset:offset + 16])
    offset += 16 + incl
    count += 1
print(count)
PY
)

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

echo "binary=$BINARY"
echo "pcap=$PCAP (expected packets=$EXPECTED)"
echo "capture interface=<private veth, created and removed by this script>"
echo "recordings=$WORKDIR/recordings  management=http://127.0.0.1:$PORT"

mkdir -p "$WORKDIR/state" "$WORKDIR/recordings"
ip link add "$TX_IF" type veth peer name "$RX_IF"
ip link set "$TX_IF" up
ip link set "$RX_IF" up
ip link set "$RX_IF" promisc on

cat > "$WORKDIR/config.json" <<JSON
{
  "schema_version": 1,
  "revision": 1,
  "capture": {"profile": "mock", "backend": "af_packet", "interface": "$RX_IF"},
  "feeds": [
    {"id": "suricata", "engine": "suricata", "queue_capacity": 4096},
    {"id": "zeek", "engine": "zeek", "queue_capacity": 4096},
    {"id": "ndpi", "engine": "ndpi", "queue_capacity": 4096},
    {"id": "recorder", "engine": "recorder", "queue_capacity": 8192}
  ],
  "fanout_profiles": {
    "real": {"suricata": 99, "zeek": 23, "ndpi": 24, "recorder": 25},
    "mock": {"suricata": 199, "zeek": 123, "ndpi": 124, "recorder": 125}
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
replay() { tcpreplay -i "$TX_IF" --loop=1 "$PCAP" >/dev/null 2>&1 || fail "tcpreplay failed"; sleep 1; }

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
# Baseline after the filter is applied: the veth pair emits a few ambient frames
# (IPv6 neighbour discovery) before this point, and only deltas attribute traffic
# to the replay.
metric > "$WORKDIR/metrics-deny-before.json"
replay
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
replay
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
replay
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

echo "PASS: P0 functional matrix"
