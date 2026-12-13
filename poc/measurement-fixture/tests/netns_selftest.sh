#!/usr/bin/env bash
#
# Local self-test for the PoC measurement fixture.
#
# This builds a private netns with one veth pair, runs the fixture inside the
# netns on one end, and sends 60 B frames into the other end from the host. No
# real interface is touched and nothing is sent outward. The rate is 100 kpps,
# far below the 1.488 Mpps target, so the expected verdict is INCONCLUSIVE on
# arrival rather than PASS; the point is to prove receive, accounting, JSONL,
# fanout independence, and run-to-run stability.
#
# The fixture is pinned with taskset -c 0-7 to emulate the documented 8-CPU
# budget. A full run uses systemd-run with AllowedCPUs=0-7, MemoryMax=16G and
# CPUQuota=800%; those limits are reported, never relaxed by the fixture.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/build/measurement-fixture"
LOADGEN="$ROOT/build/loadgen"
PPS="${FIXTURE_SELFTEST_PPS:-100000}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/fixture-selftest.XXXXXX")"
NS="fxself$$"
HOST_IF="fxh$$"
NS_IF="fxn$$"
FIXTURE_PID=""

cleanup() {
    if [[ -n "$FIXTURE_PID" ]] && kill -0 "$FIXTURE_PID" 2>/dev/null; then
        kill "$FIXTURE_PID" 2>/dev/null || true
        wait "$FIXTURE_PID" 2>/dev/null || true
    fi
    ip link del "$HOST_IF" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
    echo "netns self-test needs root (CAP_NET_ADMIN): rerun as root" >&2
    exit 1
fi
for tool in ip taskset python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "netns self-test needs '$tool'" >&2
        exit 1
    fi
done
if [[ ! -x "$BIN" || ! -x "$LOADGEN" ]]; then
    echo "build first: make -C '$ROOT' all" >&2
    exit 1
fi

help_first_line="$("$BIN" --help | head -n 1)"
if [[ "$help_first_line" != "PoC measurement fixture, not the entry" ]]; then
    echo "--help first line is not the fixture banner: '$help_first_line'" >&2
    exit 1
fi

echo "self-test workdir: $WORK"
echo "fixture: $BIN"
echo "sender:  $LOADGEN at $PPS pps, 60 B captured frames"
echo "netns:   $NS (veth $HOST_IF <-> $NS_IF)"

ip netns add "$NS"
ip link add "$HOST_IF" type veth peer name "$NS_IF"
ip link set "$NS_IF" netns "$NS"
ip link set "$HOST_IF" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link set "$NS_IF" up

start_fixture() {
    local name="$1"
    local instances="$2"
    local duration="$3"
    local mode="$4"
    mkdir -p "$WORK/$name"
    echo "run $name: mode=$mode instances=$instances duration=${duration}s stats=$WORK/$name/fixture-stats.jsonl"
    ip netns exec "$NS" taskset -c 0-7 "$BIN" \
        --iface "$NS_IF" \
        --mode "$mode" \
        --instances "$instances" \
        --frame-size 2048 \
        --block-size 1048576 \
        --block-nr 32 \
        --block-timeout-ms 20 \
        --snaplen 96 \
        --pcap-frame-len 60 \
        --interval-ms 1000 \
        --duration "$duration" \
        --run-id "$name" \
        --stats-path "$WORK/$name/fixture-stats.jsonl" \
        >"$WORK/$name/stdout.log" 2>&1 &
    FIXTURE_PID=$!
    sleep 0.7
    if ! kill -0 "$FIXTURE_PID" 2>/dev/null; then
        echo "fixture failed to start:" >&2
        cat "$WORK/$name/stdout.log" >&2
        exit 1
    fi
}

finish_fixture() {
    local name="$1"
    if ! wait "$FIXTURE_PID"; then
        echo "fixture exited non-zero; log follows:" >&2
        cat "$WORK/$name/stdout.log" >&2
        exit 1
    fi
    FIXTURE_PID=""
}

run_case() {
    local name="$1"
    local instances="$2"
    local duration="$3"
    local send_seconds="$4"
    local mode="$5"
    start_fixture "$name" "$instances" "$duration" "$mode"
    "$LOADGEN" --iface "$HOST_IF" --pps "$PPS" --seconds "$send_seconds" \
        --frame-len 60 | tee "$WORK/$name/loadgen.log"
    finish_fixture "$name"
}

run_case run-one 1 7 4 rate-limited
run_case run-two 1 7 4 rate-limited
python3 "$ROOT/tests/validate_selftest.py" "$WORK/run-one" \
    --instances 1 --expected-pps "$PPS" --mode rate-limited \
    --compare "$WORK/run-two"
run_case run-four 4 6 3 rate-limited
python3 "$ROOT/tests/validate_selftest.py" "$WORK/run-four" \
    --instances 4 --expected-pps "$PPS" --mode rate-limited
run_case run-topspeed 1 4 3 topspeed
python3 "$ROOT/tests/validate_selftest.py" "$WORK/run-topspeed" \
    --instances 1 --expected-pps "$PPS" --mode topspeed

echo
echo "self-test evidence kept in $WORK"
echo "summary excerpts:"
sed -n '/Scenario (a)/,/Frame length and wire-rate accounting/p' \
    "$WORK/run-one/stdout.log"
