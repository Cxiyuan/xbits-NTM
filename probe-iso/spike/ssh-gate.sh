#!/usr/bin/env bash
# WP0 spike: root SSH password-login gate with a 24 h auto-disable.
#
# This is the root-side primitive a future privileged helper (or the private
# install path) will call.  It deliberately does not set or derive passwords;
# the helper design is documented separately and must supply the root
# credential through stdin, never argv/logs.
set -euo pipefail
umask 077

DROPIN=/etc/ssh/sshd_config.d/99-xbits-root-login.conf
UNIT=xbits-root-ssh-disable
HOURS="${XBITS_ROOT_SSH_HOURS:-24}"

usage() {
    echo "usage: $0 --enable [--hours N] | --disable | --status" >&2
    exit 2
}

require_root() {
    [ "$(id -u)" -eq 0 ] || {
        echo "must run as root" >&2
        exit 1
    }
}

disable_gate() {
    rm -f "$DROPIN"
    if command -v sshd >/dev/null 2>&1; then
        sshd -t
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    fi
    systemctl stop "$UNIT.timer" 2>/dev/null || true
    systemctl reset-failed "$UNIT.timer" "$UNIT.service" 2>/dev/null || true
    # Fail safe: the gate is the only supported root-login enabler.
    passwd -l root >/dev/null 2>&1 || true
    logger -t xbits-ssh-gate "root SSH password login disabled"
}

case "${1:-}" in
    --enable)
        shift
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --hours) HOURS="${2:?}"; shift 2 ;;
                *) usage ;;
            esac
        done
        require_root
        if ! printf '%s' "$HOURS" | grep -Eq '^[0-9]+$' || [ "$HOURS" -lt 1 ] || [ "$HOURS" -gt 24 ]; then
            echo "hours must be 1..24" >&2
            exit 2
        fi
        if passwd -S root 2>/dev/null | awk '{print $2}' | grep -Eq '^(L|NP)$'; then
            echo "root has no usable password; the privileged helper must set the derived password first" >&2
            exit 1
        fi
        mkdir -p /etc/ssh/sshd_config.d
        cat >"$DROPIN" <<'EOF'
# Managed by xbits-ssh-gate; removed when the 24 h window ends.
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
EOF
        chmod 0644 "$DROPIN"
        sshd -t
        systemctl reload ssh 2>/dev/null || systemctl reload sshd
        systemctl stop "$UNIT.timer" 2>/dev/null || true
        systemd-run --unit="$UNIT" --on-active="${HOURS}h" --collect \
            --description="Disable xbits root SSH password login" \
            "$0" --disable >/dev/null
        logger -t xbits-ssh-gate "root SSH password login enabled for ${HOURS}h"
        echo "root SSH password login enabled for ${HOURS}h"
        ;;
    --disable)
        require_root
        disable_gate
        echo "root SSH password login disabled"
        ;;
    --status)
        if [ -f "$DROPIN" ]; then
            echo "enabled: $DROPIN"
        else
            echo "disabled: $DROPIN absent"
        fi
        systemctl status "$UNIT.timer" --no-pager 2>/dev/null | sed -n '1,5p' || true
        ;;
    *)
        usage
        ;;
esac
