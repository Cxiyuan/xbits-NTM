#!/bin/sh
# Runtime healthcheck for the Suricata engine container.
#
# The dual-EVE unix_stream paths are created and listened on by the connector
# gateway ingress (it owns the xbits.socket_ready.v1 files); Suricata connects
# to them as a client. Suricata therefore never owns a listening EVE socket, so
# looking for one in /proc/1/fd is a guaranteed false negative. This script uses
# facts that actually exist in the deployment:
#   1. PID 1 still owns an AF_PACKET socket (the capture handle is open);
#   2. for both EVE paths the connector ingress is alive: the path has a
#      listening AF_UNIX entry in /proc/net/unix and its ready file
#      /run/xbits/ready/suricata-<instance>-<stream>.ready is a
#      xbits.socket_ready.v1 record whose socket_path/socket_inode match the
#      current file;
#   3. a writer is attached to each EVE channel: the accepted side of the
#      listener carries the EVE path with St=03, and PID 1 itself owns at least
#      one connected AF_UNIX stream socket per EVE path (the connecting side has
#      no path in /proc/net/unix, so it is counted through /proc/1/fd instead of
#      guessed from the path rows).
# No new EVE field, no unix-command socket, no write into the EVE stream.
#
# Env overrides (defaults match docker-compose.engines.yml; the test suite
# points the proc tables and fixtures at temporary directories):
#   XBITS_HC_PID            default 1
#   XBITS_HC_FD_DIR         default /proc/1/fd
#   XBITS_HC_EVE_GLOBS      default "/run/xbits/sockets/suricata-*-eve.sock /run/xbits/sockets/suricata-*-alert.sock"
#   XBITS_HC_READY_DIR      default /run/xbits/ready
#   XBITS_HC_UNIX_TABLE     default /proc/net/unix
#   XBITS_HC_PACKET_TABLE   default /proc/net/packet
set -eu

pid="${XBITS_HC_PID:-1}"
fd_dir="${XBITS_HC_FD_DIR:-/proc/${pid}/fd}"
eve_globs="${XBITS_HC_EVE_GLOBS:-/run/xbits/sockets/suricata-*-eve.sock /run/xbits/sockets/suricata-*-alert.sock}"
ready_dir="${XBITS_HC_READY_DIR:-/run/xbits/ready}"
unix_table="${XBITS_HC_UNIX_TABLE:-/proc/net/unix}"
packet_table="${XBITS_HC_PACKET_TABLE:-/proc/net/packet}"

if [ ! -d "$fd_dir" ]; then
    echo "healthcheck: no $fd_dir" >&2
    exit 1
fi
if [ ! -r "$unix_table" ] || [ ! -r "$packet_table" ]; then
    echo "healthcheck: cannot read $unix_table or $packet_table" >&2
    exit 1
fi

# 1. AF_PACKET capture handle owned by PID 1.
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
    if awk -v inode="$inode" 'NR > 1 && $NF == inode { found = 1 } END { exit !found }' "$packet_table"; then
        af_packet=1
        break
    fi
done
if [ "$af_packet" -ne 1 ]; then
    echo "healthcheck: pid ${pid} no longer owns an AF_PACKET capture socket" >&2
    exit 1
fi


# 2 + 3. Connector ingress alive and a writer attached, per EVE path.
expected_connections=0
for glob in $eve_globs; do
    checked=0
    for sock in $glob; do
        [ -S "$sock" ] || continue
        checked=1

        # 2a. The gateway listener exists in the shared network namespace.
        listener=$(awk -v path="$sock" '$8 == path && $4 == "00010000" { print $7; exit }' "$unix_table")
        if [ -z "$listener" ]; then
            echo "healthcheck: no listening connector ingress for $sock" >&2
            exit 1
        fi

        # 2b. Its ready record matches the socket file currently in place.
        name=$(basename "$sock" .sock)
        ready="$ready_dir/$name.ready"
        if [ ! -r "$ready" ]; then
            echo "healthcheck: connector ready record $ready is missing" >&2
            exit 1
        fi
        ready_v=$(sed -n 's/.*"v": *"\([^"]*\)".*/\1/p' "$ready" | head -n 1)
        ready_path=$(sed -n 's/.*"socket_path": *"\([^"]*\)".*/\1/p' "$ready" | head -n 1)
        ready_inode=$(sed -n 's/.*"socket_inode": *\([0-9][0-9]*\).*/\1/p' "$ready" | head -n 1)
        actual_inode=$(stat -c '%i' "$sock")
        if [ "$ready_v" != "xbits.socket_ready.v1" ] || [ "$ready_path" != "$sock" ] || [ "$ready_inode" != "$actual_inode" ]; then
            echo "healthcheck: connector ready record $ready does not match $sock" >&2
            exit 1
        fi

        # 3. A writer is attached to that ingress channel. The accepted (server
        # side) socket keeps the EVE path in /proc/net/unix with St=03; it
        # belongs to the connector gateway process, not to this container, but
        # the table is shared through network_mode: host.
        accepted=$(awk -v path="$sock" '$8 == path && $5 == "0001" && $6 == "03" { print $7; exit }' "$unix_table")
        if [ -z "$accepted" ]; then
            echo "healthcheck: no writer attached to EVE ingress $sock" >&2
            exit 1
        fi
        expected_connections=$((expected_connections + 1))
    done
    if [ "$checked" -ne 1 ]; then
        echo "healthcheck: no EVE socket matching ${glob}" >&2
        exit 1
    fi
done

# 3b. The connecting side of a unix socket has no path in /proc/net/unix, so the
#     per-path rows above cannot prove that Suricata itself is the writer. Count
#     the connected stream sockets actually owned by PID 1 (one per EVE output)
#     and require at least as many as there are EVE paths.
connected_owned=0
for fd in "$fd_dir"/*; do
    [ -L "$fd" ] || continue
    link=$(readlink "$fd" 2>/dev/null) || continue
    case "$link" in
        'socket:['*) ;;
        *) continue ;;
    esac
    inode=${link#socket:[}
    inode=${inode%]}
    if awk -v inode="$inode" '$7 == inode && $5 == "0001" && $6 == "03" { found = 1 } END { exit !found }' "$unix_table"; then
        connected_owned=$((connected_owned + 1))
    fi
done
if [ "$connected_owned" -lt "$expected_connections" ]; then
    echo "healthcheck: pid ${pid} owns ${connected_owned} connected unix sockets, expected at least ${expected_connections} EVE writers" >&2
    exit 1
fi

exit 0
