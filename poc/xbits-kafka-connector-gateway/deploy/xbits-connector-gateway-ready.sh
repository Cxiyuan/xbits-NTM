#!/bin/sh
# Bounded health probe for the Kafka connector gateway.
#
# The gateway has no HTTP endpoint; its real readiness contract is the
# xbits.socket_ready.v1 file written after socket()->bind()->listen() (see
# poc/xbits-kafka-connector-gateway/internal/ready). This probe applies the
# same three checks the in-process Healthcheck() applies, without inventing a
# field and without connecting to the data sockets:
#   - ready file is xbits.socket_ready.v1;
#   - gateway_pid is alive;
#   - socket_path is a unix socket whose inode equals socket_inode.
# A stale ready file left by SIGKILL fails the pid and inode checks.
#
# Usage (systemd ExecStartPost or by hand):
#   xbits-connector-gateway-ready.sh [--timeout SECONDS] [--allow-empty]
# Exit 0 when every ready file validates, 1 otherwise.
set -eu

ready_root="${XBITS_READY_ROOT:-/run/xbits}"
timeout=30
allow_empty=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --timeout) timeout="$2"; shift 2 ;;
        --allow-empty) allow_empty=1; shift ;;
        *) echo "usage: $0 [--timeout SECONDS] [--allow-empty]" >&2; exit 2 ;;
    esac
done

deadline=$(( $(date +%s) + timeout ))
while :; do
    if python3 - "$ready_root" "$allow_empty" <<'PY'
import glob
import json
import os
import stat
import sys

ready_root, allow_empty = sys.argv[1], sys.argv[2] == "1"
paths = sorted(glob.glob(os.path.join(ready_root, "ready", "*.ready")))
if not paths:
    sys.exit(0 if allow_empty else 1)

for path in paths:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            ready = json.load(handle)
    except (OSError, ValueError):
        sys.exit(1)
    if ready.get("v") != "xbits.socket_ready.v1":
        sys.exit(1)
    pid = ready.get("gateway_pid")
    inode = ready.get("socket_inode")
    sock = ready.get("socket_path")
    if not isinstance(pid, int) or pid < 1 or not isinstance(inode, int) or inode < 1:
        sys.exit(1)
    if not isinstance(sock, str) or not sock:
        sys.exit(1)
    try:
        os.kill(pid, 0)
    except OSError:
        sys.exit(1)
    try:
        info = os.lstat(sock)
    except OSError:
        sys.exit(1)
    if not stat.S_ISSOCK(info.st_mode) or info.st_ino != inode:
        sys.exit(1)

sys.exit(0)
PY
    then
        exit 0
    fi
    [ "$(date +%s)" -lt "$deadline" ] || break
    sleep 1
done

echo "kafka connector gateway ready files under ${ready_root}/ready did not validate within ${timeout}s" >&2
exit 1
