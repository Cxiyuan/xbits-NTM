#!/bin/sh
# Runtime healthcheck for the Suricata engine container.
#
# deploy/suricata.yaml has no unix-command section (K4 single-evidence-source
# static gate), so suricatasc cannot be used and nothing here enables it. The
# check uses only facts Suricata already exposes:
#   1. PID 1 still owns an AF_PACKET socket (capture handle still open);
#   2. both dual-EVE unix_stream outputs (/run/xbits/sockets/suricata-*-eve.sock
#      and *-alert.sock) are live listeners owned by PID 1 - a leftover socket
#      file after SIGKILL is not listening and is rejected;
#   3. EVE output freshness: at least one accepted (connected, St=03) AF_UNIX
#      stream socket belongs to PID 1, i.e. the gateway reader is attached and
#      EVE records are being delivered. If Suricata keeps running but nobody
#      consumes EVE, this reports unhealthy on purpose.
#
# No new EVE field, no unix-command socket, no write into the EVE stream.
#
# Env overrides (defaults match docker-compose.engines.yml):
#   XBITS_HC_PID          default 1
#   XBITS_HC_EVE_GLOBS    default "/run/xbits/sockets/suricata-*-eve.sock /run/xbits/sockets/suricata-*-alert.sock"
set -eu

pid="${XBITS_HC_PID:-1}"
eve_globs="${XBITS_HC_EVE_GLOBS:-/run/xbits/sockets/suricata-*-eve.sock /run/xbits/sockets/suricata-*-alert.sock}"

fd_dir="/proc/${pid}/fd"
if [ ! -d "$fd_dir" ]; then
    echo "healthcheck: no ${fd_dir}" >&2
    exit 1
fi

# 1. AF_PACKET capture handle owned by PID 1.
af_packet=0
for fd in "$fd_dir"/*; do
    [ -e "$fd" ] || continue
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

# 2. Both EVE unix_stream outputs are live listeners owned by PID 1.
owner_of_listener() {
    sock=$1
    inode=$(awk -v path="$sock" '$8 == path && $4 == "00010000" { print $7; exit }' /proc/net/unix)
    [ -n "$inode" ] || return 1
    for fd in "$fd_dir"/*; do
        link=$(readlink "$fd" 2>/dev/null) || continue
        if [ "$link" = "socket:[$inode]" ]; then
            return 0
        fi
    done
    return 1
}

for glob in $eve_globs; do
    match=0
    for sock in $glob; do
        [ -S "$sock" ] || continue
        if owner_of_listener "$sock"; then
            match=1
            break
        fi
    done
    if [ "$match" -ne 1 ]; then
        echo "healthcheck: no live EVE listener matching ${glob} in pid ${pid}" >&2
        exit 1
    fi
done

# 3. EVE freshness: the EVE consumer (gateway) is attached. An accepted
#    AF_UNIX stream socket keeps the listener path in /proc/net/unix with
#    St=03 (SS_CONNECTED) and Session=0001; its inode must be owned by PID 1.
#    If Suricata keeps running but nobody consumes EVE, this reports unhealthy
#    on purpose. Listing sockets that merely exist is not evidence of delivery.
reader_attached() {
    sock=$1
    inode=$(awk -v path="$sock" '$8 == path && $5 == "0001" && $6 == "03" { print $7; exit }' /proc/net/unix)
    [ -n "$inode" ] || return 1
    for fd in "$fd_dir"/*; do
        link=$(readlink "$fd" 2>/dev/null) || continue
        if [ "$link" = "socket:[$inode]" ]; then
            return 0
        fi
    done
    return 1
}

connected=0
for glob in $eve_globs; do
    for sock in $glob; do
        [ -S "$sock" ] || continue
        if reader_attached "$sock"; then
            connected=1
            break
        fi
    done
    [ "$connected" -eq 1 ] && break
done
if [ "$connected" -ne 1 ]; then
    echo "healthcheck: no connected EVE consumer on pid ${pid}" >&2
    exit 1
fi

exit 0
