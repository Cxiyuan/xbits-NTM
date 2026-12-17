#!/bin/sh
# Runtime healthcheck for the nDPI exporter and the Zeek engine containers.
#
# It answers exactly one question with facts the running process already
# exposes: "is this engine still capturing AND still serving its source-status
# socket?" A plain `test -S` is not enough - after a SIGKILL the status socket
# file survives until the next start unlinks it (measured on this deployment).
# So the check requires:
#   1. PID 1 of the container owns at least one AF_PACKET socket (the live
#      pcap/zeek capture handle, matched through /proc/1/fd -> /proc/net/packet);
#   2. PID 1 owns a *listening* AF_UNIX socket whose path is one of the
#      engine status sockets (matched through /proc/net/unix and /proc/1/fd).
#
# Nothing is invented here: no new status field, no new socket, no write into
# the engine data path, no flows_seen counter. An idle link is healthy.
#
# Env overrides (defaults match the deployment contract):
#   XBITS_HC_PID          default 1
#   XBITS_HC_STATUS_GLOB  default /run/xbits/status/*.sock
set -eu

pid="${XBITS_HC_PID:-1}"
status_glob="${XBITS_HC_STATUS_GLOB:-/run/xbits/status/*.sock}"

fd_dir="/proc/${pid}/fd"
if [ ! -d "$fd_dir" ]; then
    echo "healthcheck: no ${fd_dir}" >&2
    exit 1
fi

# 1. AF_PACKET handle owned by the engine PID.
af_packet=0
for fd in "$fd_dir"/*; do
    [ -L "$fd" ] || continue
    link=$(readlink "$fd" 2>/dev/null) || continue
    case "$link" in
        'socket:['*) ;;
        *) continue ;;
    esac
    inode=${link#socket:[}
    inode=${inode%]}
    if awk -v inode="$inode" 'NR > 1 && $NF == inode { found = 1 } END { exit !found }' /proc/net/packet; then
        af_packet=1
        break
    fi
done
if [ "$af_packet" -ne 1 ]; then
    echo "healthcheck: pid ${pid} no longer owns an AF_PACKET capture socket" >&2
    exit 1
fi

# 2. Status socket: live listener owned by the engine PID (not a stale file).
status_ok=0
for sock in $status_glob; do
    [ -S "$sock" ] || continue
    inode=$(awk -v path="$sock" '$8 == path && $4 == "00010000" { print $7; exit }' /proc/net/unix)
    [ -n "$inode" ] || continue
    for fd in "$fd_dir"/*; do
        link=$(readlink "$fd" 2>/dev/null) || continue
        if [ "$link" = "socket:[$inode]" ]; then
            status_ok=1
            break
        fi
    done
    [ "$status_ok" -eq 1 ] && break
done
if [ "$status_ok" -ne 1 ]; then
    echo "healthcheck: no live status listener matching ${status_glob} in pid ${pid}" >&2
    exit 1
fi

exit 0
