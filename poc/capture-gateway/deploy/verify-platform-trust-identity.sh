#!/bin/bash
# Real-identity verification for the platform intent directory. Run as root
# (CI: sudo). It creates the real dedicated intent group, runs a writer process
# with the connector unit's exact group set (must fail at the directory layer),
# runs the same uid with the capture-gateway unit's group set (must succeed),
# and then executes the preflight three assertions for real.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "FAIL must run as root (CI: sudo $0)" >&2
    exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
DEPLOY_DIR=$SCRIPT_DIR
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd)
CAPTURE_UNIT=$DEPLOY_DIR/capture-gateway.service
CONNECTOR_UNIT=$REPO_ROOT/poc/xbits-kafka-connector-gateway/deploy/xbits-kafka-connector-gateway.service
INTENT_GROUP=xbits-platform-trust
CONNECTOR_UID=1000

WORK=$(mktemp -d /tmp/pr116-trust-identity.XXXXXX)
chmod 0755 "$WORK"
created_groups=()
cleanup() {
    for group in "${created_groups[@]}"; do
        groupdel "$group" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

group_exists() { getent group "$1" >/dev/null 2>&1; }
ensure_group() {
    if ! group_exists "$1"; then
        groupadd --system "$1"
        created_groups+=("$1")
    fi
}

unit_value() { # file key
    sed -n "s/^$2=//p" "$1" | head -1
}
unit_groups() { # file -> space separated supplementary groups
    unit_value "$1" SupplementaryGroups | tr ' ' '\n' | sed '/^$/d'
}

connector_primary=$(unit_value "$CONNECTOR_UNIT" Group)
capture_primary=$(unit_value "$CAPTURE_UNIT" Group)
connector_groups=$(unit_groups "$CONNECTOR_UNIT")
capture_groups=$(unit_groups "$CAPTURE_UNIT")
ensure_group "$connector_primary"
ensure_group "$capture_primary"
ensure_group "$INTENT_GROUP"
while read -r group; do [ -z "$group" ] || ensure_group "$group"; done <<< "$connector_groups"
while read -r group; do [ -z "$group" ] || ensure_group "$group"; done <<< "$capture_groups"

if printf '%s\n' "$connector_groups" | grep -qx "$INTENT_GROUP"; then
    echo "FAIL connector unit exposes $INTENT_GROUP" >&2
    exit 1
fi
if ! printf '%s\n' "$capture_groups" | grep -qx "$INTENT_GROUP"; then
    echo "FAIL capture-gateway unit does not expose $INTENT_GROUP" >&2
    exit 1
fi
if [ -n "$(getent group "$INTENT_GROUP" | cut -d: -f4)" ]; then
    echo "FAIL $INTENT_GROUP has /etc/group members; only SupplementaryGroups may grant it" >&2
    exit 1
fi

gid_of() { getent group "$1" | cut -d: -f3; }
groups_csv() { # convert newline group names to comma GIDs
    local out=""
    while read -r group; do
        [ -z "$group" ] && continue
        local gid
        gid=$(gid_of "$group")
        out="${out:+$out,}$gid"
    done
    printf '%s' "$out"
}
intent_gid=$(gid_of "$INTENT_GROUP")
connector_gid=$(gid_of "$connector_primary")
capture_gid=$(gid_of "$capture_primary")
connector_group_csv=$(printf '%s\n' "$connector_groups" | groups_csv)
capture_group_csv=$(printf '%s\n' "$capture_groups" | groups_csv)

INTENT_DIR=$WORK/var/lib/xbits-ntm/platform-trust
TRUST_DIR=$WORK/etc/xbits-ntm/platform-trust
mkdir -p "$INTENT_DIR" "$TRUST_DIR" "$WORK/var/lib/xbits-ntm/platform-trust-settings" "$WORK/etc/systemd/system"
chmod 0750 "$WORK/var/lib/xbits-ntm/platform-trust-settings"
chmod 0755 "$WORK/var" "$WORK/var/lib" "$WORK/var/lib/xbits-ntm" "$WORK/etc" "$WORK/etc/systemd" "$WORK/etc/systemd/system"
chown root:"$INTENT_GROUP" "$INTENT_DIR"
chmod 0750 "$TRUST_DIR"
chown root:root "$TRUST_DIR"
chmod 2770 "$INTENT_DIR"
printf '{"schema_version":"xbits.platform_trust_intent.v1"}\n' > "$INTENT_DIR/apply.json"
chown root:"$INTENT_GROUP" "$INTENT_DIR/apply.json"
chmod 0660 "$INTENT_DIR/apply.json"
cp "$CAPTURE_UNIT" "$WORK/etc/systemd/system/capture-gateway.service"
cp "$CONNECTOR_UNIT" "$WORK/etc/systemd/system/xbits-kafka-connector-gateway.service"

run_identity() { # uid primary_gid supplementary_csv shell-command
    setpriv --reuid "$1" --regid "$2" --groups "$3" /bin/sh -c "$4"
}

echo "== connector identity (uid=$CONNECTOR_UID gid=$connector_gid groups=$connector_group_csv)"
run_identity "$CONNECTOR_UID" "$connector_gid" "$connector_group_csv" "id; echo marker > '$INTENT_DIR/apply.json'" >"$WORK/connector.out" 2>&1 && connector_write=ok || connector_write=denied
cat "$WORK/connector.out"
if [ "$connector_write" != denied ]; then
    echo "FAIL connector identity wrote apply.json" >&2
    exit 1
fi
if ! grep -q "Permission denied" "$WORK/connector.out"; then
    echo "FAIL connector identity did not fail at the directory layer" >&2
    exit 1
fi
echo "PASS connector identity write denied at directory layer"

echo "== capture identity (uid=$CONNECTOR_UID gid=$capture_gid groups=$capture_group_csv)"
run_identity "$CONNECTOR_UID" "$capture_gid" "$capture_group_csv" "id; echo marker > '$INTENT_DIR/apply.json'" >"$WORK/capture.out" 2>&1 && capture_write=ok || capture_write=denied
cat "$WORK/capture.out"
if [ "$capture_write" != ok ]; then
    echo "FAIL capture-gateway identity could not write apply.json" >&2
    exit 1
fi
echo "PASS capture-gateway identity write allowed"

echo "== preflight --trust-only"
set +e
env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    bash "$DEPLOY_DIR/xbits-deploy-preflight.sh" --trust-only --test-root "$WORK" >"$WORK/preflight.out" 2>&1
preflight_status=$?
set -e
cat "$WORK/preflight.out"
echo "preflight exit=$preflight_status"
if [ "$preflight_status" -ne 0 ]; then
    echo "FAIL preflight --trust-only exited $preflight_status" >&2
    exit 1
fi
for needle in \
    "intent group $INTENT_GROUP has no /etc/group members" \
    "capture-gateway unit is granted the intent group" \
    "connector unit is not granted the intent group"; do
    if ! grep -q "PASS .*$needle" "$WORK/preflight.out"; then
        echo "FAIL preflight did not assert: $needle" >&2
        exit 1
    fi
done
echo "PASS preflight three assertions executed for real"
echo "uid=$(id -u) gid=$(id -g) connector_uid=$CONNECTOR_UID connector_gid=$connector_gid capture_gid=$capture_gid intent_gid=$intent_gid"
