#!/bin/bash
# Uninstall the offline xbits probe components.
#
# Default: stop and disable the units, remove binaries/units and the staged
# installer payload.  Persistent state, configuration, engine images and the
# Docker packages are preserved.  Destructive steps are opt-in:
#   --purge-state      remove /var/lib/xbits-ntm (recordings, connector state)
#   --purge-config     remove /etc/xbits-ntm (configs, env files, report)
#   --remove-images    remove the three engine images by their inventory tags
#   --purge-identity   remove the probe groups (the UID 1000 account is kept)
#   --purge-docker     purge the pinned Docker packages
#   --purge-all        all of the above
# --yes is required for any non-interactive run.
set -u
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

INSTALL_ROOT=/opt/xbits-ntm
STATE_ROOT=/var/lib/xbits-ntm
STATE_PAYLOAD="$STATE_ROOT/installer"
CONFIG_ROOT=/etc/xbits-ntm
UNITS=(capture-gateway.service xbits-kafka-connector-gateway.service
    xbits-engines.service xbits-preflight.service xbits-probe-firstboot.service)
GROUPS=(xbits-io-suricata xbits-io-zeek xbits-io-ndpi xbits-sideband xbits)
DOCKER_PACKAGES=(docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin)

assume_yes=0
purge_state=0
purge_config=0
remove_images=0
purge_identity=0
purge_docker=0

usage() {
    sed -n '2,20p' "$0" >&2
    exit 2
}

for argument in "$@"; do
    case "$argument" in
        --yes) assume_yes=1 ;;
        --purge-state) purge_state=1 ;;
        --purge-config) purge_config=1 ;;
        --remove-images) remove_images=1 ;;
        --purge-identity) purge_identity=1 ;;
        --purge-docker) purge_docker=1 ;;
        --purge-all)
            purge_state=1
            purge_config=1
            remove_images=1
            purge_identity=1
            purge_docker=1
            ;;
        --help|-h) usage ;;
        *) echo "unknown argument: $argument" >&2; usage ;;
    esac
done

[ "$(id -u)" -eq 0 ] || {
    echo "xbits-probe-uninstall: must run as root" >&2
    exit 1
}
if [ "$assume_yes" -ne 1 ]; then
    echo "xbits-probe-uninstall: refusing to run without --yes" >&2
    echo "  state=$([ "$purge_state" -eq 1 ] && echo purge || echo keep)" >&2
    echo "  config=$([ "$purge_config" -eq 1 ] && echo purge || echo keep)" >&2
    echo "  images=$([ "$remove_images" -eq 1 ] && echo remove || echo keep)" >&2
    echo "  docker=$([ "$purge_docker" -eq 1 ] && echo purge || echo keep)" >&2
    exit 2
fi

echo "xbits-probe-uninstall: stopping units"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    if [ -f "$INSTALL_ROOT/capture-gateway/docker-compose.engines.yml" ] \
        && [ -f "$CONFIG_ROOT/capture-gateway/engines.env" ]; then
        docker compose --env-file "$CONFIG_ROOT/capture-gateway/engines.env" \
            -f "$INSTALL_ROOT/capture-gateway/docker-compose.engines.yml" down \
            >/dev/null 2>&1 || true
    fi
fi
systemctl disable --now "${UNITS[@]}" >/dev/null 2>&1 || true
systemctl stop "${UNITS[@]}" >/dev/null 2>&1 || true

if [ "$remove_images" -eq 1 ]; then
    inventory="$INSTALL_ROOT/capture-gateway/engine-images.json"
    if [ -f "$inventory" ] && command -v docker >/dev/null 2>&1; then
        echo "xbits-probe-uninstall: removing engine images"
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            docker image rm "$tag" >/dev/null 2>&1 || true
        done < <(python3 - "$inventory" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    document = json.load(handle)
seen = set()
for entry in document.get("images", []):
    tag = entry.get("image")
    if tag and tag not in seen:
        seen.add(tag)
        print(tag)
PY
)
    fi
fi

echo "xbits-probe-uninstall: removing units and component files"
for unit in "${UNITS[@]}"; do
    rm -f "/etc/systemd/system/$unit"
done
systemctl daemon-reload >/dev/null 2>&1 || true
rm -rf "$INSTALL_ROOT"
rm -f /usr/local/sbin/xbits-probe-firstboot \
    /usr/local/sbin/xbits-probe-enroll \
    /usr/local/sbin/xbits-probe-verify \
    /usr/local/sbin/xbits-probe-uninstall \
    /usr/local/sbin/xbits-probe-render-config
rm -f /etc/tmpfiles.d/xbits-enrollment.conf
rm -rf "$STATE_PAYLOAD"

if [ "$purge_config" -eq 1 ]; then
    echo "xbits-probe-uninstall: purging configuration"
    rm -rf "$CONFIG_ROOT"
fi
if [ "$purge_state" -eq 1 ]; then
    echo "xbits-probe-uninstall: purging state"
    rm -rf "$STATE_ROOT"
fi
if [ "$purge_identity" -eq 1 ]; then
    echo "xbits-probe-uninstall: removing probe groups"
    for group in "${GROUPS[@]}"; do
        groupdel "$group" >/dev/null 2>&1 || true
    done
fi
if [ "$purge_docker" -eq 1 ]; then
    echo "xbits-probe-uninstall: purging Docker packages"
    systemctl disable --now docker.service containerd.service >/dev/null 2>&1 || true
    dpkg --purge "${DOCKER_PACKAGES[@]}" >/dev/null 2>&1 || true
fi

echo "xbits-probe-uninstall: done"
