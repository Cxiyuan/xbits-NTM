#!/bin/bash
# Install the xbits probe files into an already-installed Ubuntu 24.04 system.
#
# Runs inside the target (subiquity late-command or a manual chroot) from
# /opt/xbits-ntm-installer.  It verifies the payload checksums, creates the
# probe groups, installs binaries/units/templates, and enables only the
# one-shot first-boot unit.  The three data-plane units are deliberately NOT
# enabled here: xbits-probe-firstboot enables them only after preflight passes.
set -euo pipefail
export LC_ALL=C

STAGE="${XBITS_INSTALL_STAGE:-/opt/xbits-ntm-installer}"
ROOT=/opt/xbits-ntm
CONFIG_ROOT=/etc/xbits-ntm
STATE_ROOT=/var/lib/xbits-ntm
PAYLOAD_STATE="$STATE_ROOT/installer"
FIRSTBOOT_USER_UNIT=/etc/systemd/system/xbits-probe-firstboot.service

fail() {
    echo "xbits-probe-install: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ -d "$STAGE" ] || fail "payload stage $STAGE is missing"

echo "xbits-probe-install: verifying payload checksums"
if ! (cd "$STAGE" && sha256sum -c SHA256SUMS); then
    fail "payload checksum verification failed; the ISO media is corrupt"
fi

echo "xbits-probe-install: creating probe groups and adding the UID-1000 account"
for group in xbits xbits-sideband xbits-io-suricata xbits-io-zeek xbits-io-ndpi xbits-admin; do
    if ! getent group "$group" >/dev/null 2>&1; then
        groupadd --system "$group"
    fi
done
gateway_user="$(getent passwd 1000 | cut -d: -f1 || true)"
[ -n "$gateway_user" ] || fail "no UID 1000 account exists (the probe gateway identity is fixed at UID 1000)"
usermod -aG xbits,xbits-sideband,xbits-io-suricata,xbits-io-zeek,xbits-io-ndpi,xbits-admin "$gateway_user"

echo "xbits-probe-install: creating directories"
install -d -o root -g root -m 0755 "$ROOT" "$ROOT/bin"
install -d -o root -g root -m 0755 "$ROOT/capture-gateway" "$ROOT/capture-gateway/bin"
install -d -o root -g root -m 0755 "$ROOT/connector-gateway" "$ROOT/connector-gateway/bin"
install -d -o root -g root -m 0755 /etc/suricata
install -d -o root -g root -m 0755 /etc/ssh/sshd_config.d
install -d -o root -g root -m 0755 /etc/tmpfiles.d
install -d -o root -g root -m 0755 /etc/systemd/system/ssh.service.d
install -d -o root -g xbits-sideband -m 0750 "$CONFIG_ROOT"
install -d -o root -g xbits-sideband -m 0750 "$CONFIG_ROOT/capture-gateway"
install -d -o root -g xbits-sideband -m 0750 "$CONFIG_ROOT/connector-gateway"
install -d -o root -g root -m 0755 "$STATE_ROOT"
install -d -o root -g root -m 0700 "$STATE_ROOT/control"
install -d -o root -g root -m 0700 "$PAYLOAD_STATE"

echo "xbits-probe-install: installing capture gateway"
install -o root -g root -m 0755 "$STAGE/payload/capture-gateway/capture-gateway" \
    "$ROOT/capture-gateway/bin/capture-gateway"
for name in config.example.json docker-compose.engines.yml suricata.yaml \
    release-inventory.json DEPLOYMENT.txt known-deviations.txt \
    engines.env.example capture-gateway.env.example engine-images.json; do
    install -o root -g root -m 0644 "$STAGE/payload/capture-gateway/$name" \
        "$ROOT/capture-gateway/$name"
done
install -o root -g root -m 0755 "$STAGE/payload/capture-gateway/render-zeek-config.py" \
    "$ROOT/capture-gateway/render-zeek-config.py"
install -o root -g root -m 0755 \
    "$STAGE/payload/capture-gateway/xbits-capture-gateway-ready.sh" \
    "$ROOT/capture-gateway/bin/xbits-capture-gateway-ready.sh"
for name in xbits-healthcheck-status-socket.sh xbits-healthcheck-suricata.sh; do
    install -o root -g root -m 0755 "$STAGE/payload/capture-gateway/$name" \
        "$ROOT/capture-gateway/$name"
done
install -o root -g root -m 0755 "$STAGE/payload/bin/xbits-deploy-preflight.sh" \
    "$ROOT/bin/xbits-deploy-preflight.sh"
install -o root -g root -m 0644 "$STAGE/payload/capture-gateway/suricata.yaml" \
    /etc/suricata/suricata.yaml
if [ -d "$STAGE/payload/capture-gateway/evidence" ]; then
    install -d -o root -g root -m 0755 "$ROOT/capture-gateway/evidence"
    cp -a "$STAGE/payload/capture-gateway/evidence/." "$ROOT/capture-gateway/evidence/"
    find "$ROOT/capture-gateway/evidence" -type f -exec chmod 0644 {} +
fi

echo "xbits-probe-install: installing connector gateway"
install -o root -g root -m 0755 \
    "$STAGE/payload/connector-gateway/xbits-kafka-connector-gateway" \
    "$ROOT/connector-gateway/bin/xbits-kafka-connector-gateway"
for name in config.example.json LOCAL-STATE.txt connector-gateway.env.example; do
    install -o root -g root -m 0644 "$STAGE/payload/connector-gateway/$name" \
        "$ROOT/connector-gateway/$name"
done
install -o root -g root -m 0755 \
    "$STAGE/payload/connector-gateway/xbits-connector-gateway-ready.sh" \
    "$ROOT/connector-gateway/bin/xbits-connector-gateway-ready.sh"

echo "xbits-probe-install: installing systemd units"
for unit in "$STAGE"/payload/systemd/*.service "$STAGE"/payload/systemd/*.socket "$STAGE"/payload/systemd/*.timer; do
    [ -e "$unit" ] || continue
    install -o root -g root -m 0644 "$unit" "/etc/systemd/system/$(basename "$unit")"
done
install -o root -g root -m 0644 "$STAGE/installer/xbits-probe-firstboot.service" \
    "$FIRSTBOOT_USER_UNIT"
if [ -f "$STAGE/payload/ssh.service.d/10-xbits-console-guard.conf" ]; then
    install -o root -g root -m 0644 "$STAGE/payload/ssh.service.d/10-xbits-console-guard.conf" \
        /etc/systemd/system/ssh.service.d/10-xbits-console-guard.conf
fi
if [ -f "$STAGE/payload/tmpfiles.d/xbits-console.conf" ]; then
    install -o root -g root -m 0644 "$STAGE/payload/tmpfiles.d/xbits-console.conf" \
        /etc/tmpfiles.d/xbits-console.conf
fi
if [ -f "$STAGE/installer/tmpfiles.d/xbits-enrollment.conf" ]; then
    install -o root -g root -m 0644 "$STAGE/installer/tmpfiles.d/xbits-enrollment.conf" \
        /etc/tmpfiles.d/xbits-enrollment.conf
fi

echo "xbits-probe-install: installing operator scripts and notes"
install -o root -g root -m 0755 "$STAGE/installer/xbits-probe-firstboot.sh" \
    /usr/local/sbin/xbits-probe-firstboot
install -o root -g root -m 0755 "$STAGE/installer/xbits-probe-enroll" \
    /usr/local/sbin/xbits-probe-enroll
install -o root -g root -m 0755 "$STAGE/installer/xbits-probe-verify.sh" \
    /usr/local/sbin/xbits-probe-verify
install -o root -g root -m 0755 "$STAGE/installer/xbits-probe-uninstall.sh" \
    /usr/local/sbin/xbits-probe-uninstall
install -o root -g root -m 0755 "$STAGE/installer/xbits-probe-render-config.py" \
    /usr/local/sbin/xbits-probe-render-config
install -o root -g root -m 0644 "$STAGE/DEPLOYMENT.txt" "$ROOT/DEPLOYMENT.txt"
install -o root -g root -m 0644 "$STAGE/payload/LOCAL-STATE.txt" \
    "$ROOT/LOCAL-STATE.txt"

echo "xbits-probe-install: copying the offline payload for first boot"
# Replace any previous staged copy so verify-payload cannot see stale files
# that are absent from this release's SHA256SUMS.
rm -rf "$PAYLOAD_STATE"
install -d -o root -g root -m 0700 "$PAYLOAD_STATE"
cp -a "$STAGE/." "$PAYLOAD_STATE/"
chmod 0700 "$PAYLOAD_STATE"

if [ ! -f "$CONFIG_ROOT/probe-install.env" ]; then
    install -o root -g root -m 0600 "$STAGE/installer/probe-install.env" \
        "$CONFIG_ROOT/probe-install.env"
fi

echo "xbits-probe-install: disabling automatic updates and the snap daemon"
install -d -o root -g root -m 0755 /etc/apt/apt.conf.d
cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades
systemctl disable apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
systemctl disable snapd.service snapd.socket 2>/dev/null || true
systemctl set-default multi-user.target >/dev/null 2>&1 || true

# The three main units stay disabled until first boot proves they can start.
systemctl disable capture-gateway.service xbits-kafka-connector-gateway.service \
    xbits-engines.service 2>/dev/null || true
# C6a: Ubuntu 24.04 may socket-activate ssh@; use ssh.service only so the
# installed ssh.service.d guard applies to every sshd start.
systemctl disable ssh.socket 2>/dev/null || true
systemctl enable ssh.service 2>/dev/null || true
# This runs inside a curtin chroot, where systemd is not PID 1.  `enable` only
# creates symlinks but `daemon-reload` needs the running manager, so tolerate
# it and fall back to writing the same multi-user.target.wants link by hand.
if ! systemctl enable xbits-probe-firstboot.service 2>/dev/null; then
    install -d -o root -g root -m 0755 \
        /etc/systemd/system/multi-user.target.wants
    ln -sfn /etc/systemd/system/xbits-probe-firstboot.service \
        /etc/systemd/system/multi-user.target.wants/xbits-probe-firstboot.service
fi
systemctl daemon-reload 2>/dev/null || true

printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >"$PAYLOAD_STATE/firstboot.pending"
{
    echo "xbits probe install report"
    echo "state: installed, first boot pending"
    echo "installed_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "configuration: $CONFIG_ROOT/probe-install.env"
    echo "operator notes: $ROOT/DEPLOYMENT.txt"
} >"$CONFIG_ROOT/install-report.txt"
chmod 0600 "$CONFIG_ROOT/install-report.txt"

echo "xbits-probe-install: done; the system will reboot and run first boot"
echo "xbits-probe-install: first-boot configuration: $CONFIG_ROOT/probe-install.env"
echo "xbits-probe-install: operator notes: $ROOT/DEPLOYMENT.txt"
