#!/usr/bin/env bash
# Build the offline xbits probe ISO from pinned, already-built artifacts.
#
# This script runs only in .github/workflows/probe-iso.yml.  It downloads the
# official Ubuntu 24.04 live-server ISO, the Engine Images aggregate artifact
# and the gateway artifacts for one commit, verifies every digest and image ID,
# stages the payload, assembles the ISO with xorriso, and smoke-checks the
# result.  It never builds an image, pushes to a registry, or reads a secret.
set -euo pipefail
export LC_ALL=C

VERSION="${VERSION:?VERSION is required (probe release version)}"
BUILD_SHA="${BUILD_SHA:?BUILD_SHA is required (40-character commit)}"
ENGINE_IMAGES_RUN_ID="${ENGINE_IMAGES_RUN_ID:?ENGINE_IMAGES_RUN_ID is required}"
CAPTURE_GATEWAY_RUN_ID="${CAPTURE_GATEWAY_RUN_ID:-}"
CONNECTOR_GATEWAY_RUN_ID="${CONNECTOR_GATEWAY_RUN_ID:-}"
REPOSITORY="${GITHUB_REPOSITORY:-Cxiyuan/xbits-NTM}"
# Coordinates of the run that is building this media.  These must not be
# confused with the Engine Images run whose OCI artifacts are embedded.
BUILDER_RUN_ID="${PROBE_BUILD_RUN_ID:-${GITHUB_RUN_ID:-}}"
BUILDER_RUN_ATTEMPT="${PROBE_BUILD_RUN_ATTEMPT:-${GITHUB_RUN_ATTEMPT:-}}"
BUILDER_RUN_URL="${PROBE_BUILD_RUN_URL:-}"

if ! printf '%s' "$BUILD_SHA" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "BUILD_SHA must be a full lowercase 40-character commit SHA" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TOOL="$SCRIPT_DIR/probe_iso.py"
WORK_DIR="${WORK_DIR:-$(mktemp -d)}"
RELEASE_DIR="${RELEASE_DIR:-$REPO_ROOT/release}"
PAYLOAD="$WORK_DIR/payload"
STAGE="$WORK_DIR/stage"
mkdir -p "$WORK_DIR" "$RELEASE_DIR" "$PAYLOAD" "$STAGE"

BASE_ISO_NAME="ubuntu-24.04.5-live-server-amd64.iso"
BASE_ISO_URL="https://releases.ubuntu.com/24.04/$BASE_ISO_NAME"
BASE_ISO_SHA256="97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8"
BASE_ISO="$WORK_DIR/$BASE_ISO_NAME"

DOCKER_POOL="https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/amd64"
UBUNTU_POOL="http://archive.ubuntu.com/ubuntu"

ISO_NAME="xbits-probe-${VERSION}-amd64.iso"
ISO_PATH="$RELEASE_DIR/$ISO_NAME"

# Docker Engine + compose plugin, pinned to one coherent noble release.  The
# sha256 values come from download.docker.com/linux/ubuntu/dists/noble/stable/
# binary-amd64/Packages at the time this pin was made.
DOCKER_DEBS=(
  "docker-ce_29.6.2-1~ubuntu.24.04~noble_amd64.deb|4d32ac53660446a16f3ab39b29ca3c9253568a68aefbdd0d8b6f449b3a953a0a"
  "docker-ce-cli_29.6.2-1~ubuntu.24.04~noble_amd64.deb|fcc3014d7a8c5c16abda30ce643a498f8b34aa213ad7a14ff8fb30ad07670d7d"
  "containerd.io_2.4.2-4~ubuntu.24.04~noble_amd64.deb|15cc3d6c64422ed278f60cb3c9a5df760a3de38055affc335c6ee40c12411b75"
  "docker-buildx-plugin_0.39.1-1~ubuntu.24.04~noble_amd64.deb|a9ecd4ab59dbd52f395d07712a840bc7d145c5f8bec4880d5531e0443aeceba5"
  "docker-compose-plugin_5.8.1-1~ubuntu.24.04~noble_amd64.deb|9929835b00e60dadf2e8e7b843c2cd3fc3920cc3ea7148db4d1f15c9287eae10"
)

# Ubuntu base packages omitted by a minimal server install but required by the
# Docker packages: bundled only for packages that are genuinely absent, so a
# normal 24.04 server keeps its own (possibly newer) copies.
UBUNTU_DEBS=(
  "pool/main/i/iptables/iptables_1.8.10-3ubuntu2_amd64.deb|d341e8ffc42ca035f5aa0fd9a798c8d2b2edb019225dc11f4dac16edf9c57840"
  "pool/main/i/iptables/libip4tc2_1.8.10-3ubuntu2_amd64.deb|eb381f8ff0469534df3f1b146c3eb8baa6e36f8cfcdf2e3e039398322930d0a4"
  "pool/main/i/iptables/libip6tc2_1.8.10-3ubuntu2_amd64.deb|b98b88eb6aa14a902ea1aebc3b12ddd140572545ae1fc6428cb0868c31671d05"
  "pool/main/i/iptables/libxtables12_1.8.10-3ubuntu2_amd64.deb|c94063499d1b0b336f39607107efb7de95d52a5d4e7e6a9368a5f7308f05b714"
  "pool/main/libm/libmnl/libmnl0_1.0.5-2build1_amd64.deb|5170658bf0eaf54a8c7d53061ca6b47a6cf33a83543a75fa521de7046cb7197a"
  "pool/main/libn/libnetfilter-conntrack/libnetfilter-conntrack3_1.0.9-6build1_amd64.deb|6d32a4c4618eb7d6c0d989591d28637a9acdfa86dfe22e42e9ac9cc25d882a97"
  "pool/main/libn/libnfnetlink/libnfnetlink0_1.0.2-2build1_amd64.deb|f557a287af2ca00df5dbf632c6b77d77479139ffb51c83e3de9766eb609b5d63"
  "pool/main/n/nftables/libnftables1_1.0.9-1ubuntu0.2_amd64.deb|36a9a86d6d6960f83ac4044168ffc0680ac9a1d268b5824131727263a82fd1e4"
  "pool/main/libn/libnftnl/libnftnl11_1.2.6-2build1_amd64.deb|e5bde5c9cbb95082700011f0b7ef2c0a41900b0a9fd7434f6e90448e2a7b4e50"
  "pool/main/n/nftables/nftables_1.0.9-1ubuntu0.2_amd64.deb|f96a115276765bc0bce5348e5ed1727b250e1d3c9a6f1274bc9edb114969c6b7"
  "pool/main/libs/libseccomp/libseccomp2_2.5.5-1ubuntu3.1_amd64.deb|33fc96f1e008d27c042a3db9bcd16f7f4d49e866f7a3141b758a799328dbdc3f"
  "pool/main/libz/libzstd/zstd_1.5.5+dfsg2-2ubuntu0.1_amd64.deb|b4b2eb8543555897d07fa90c7804fc697d905d6535ffdedfb622266186ab9b84"
)

log() { printf '==> %s\n' "$*"; }

require_tool() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "required tool is missing: $1" >&2
    exit 1
  }
}

fetch_deb() {
  local url="$1" expected="$2" destination="$3"
  if [ ! -f "$destination" ]; then
    log "downloading $(basename "$destination")"
    curl --fail --location --retry 5 --retry-all-errors \
      --output "$destination" "$url"
  fi
  local actual
  actual="$(sha256sum "$destination" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "sha256 mismatch for $(basename "$destination"): $actual != $expected" >&2
    exit 1
  fi
}

download_base_iso() {
  if [ ! -f "$BASE_ISO" ]; then
    log "downloading $BASE_ISO_NAME"
    curl --fail --location --retry 5 --retry-all-errors \
      --output "$BASE_ISO" "$BASE_ISO_URL"
  fi
  local actual
  actual="$(sha256sum "$BASE_ISO" | awk '{print $1}')"
  if [ "$actual" != "$BASE_ISO_SHA256" ]; then
    echo "base ISO sha256 mismatch: $actual != $BASE_ISO_SHA256" >&2
    exit 1
  fi
}

fetch_run_artifact() {
  local workflow="$1" run_id="$2" artifact="$3" destination="$4"
  python3 "$TOOL" fetch-artifact \
    --repository "$REPOSITORY" \
    --workflow "$workflow" \
    --head-sha "$BUILD_SHA" \
    --run-id "$run_id" \
    --artifact-name "$artifact" \
    --output-dir "$destination"
}

main() {
  for tool in xorriso genisoimage isoinfo zstd curl python3 dpkg-deb sha256sum gh; do
    require_tool "$tool"
  done
  if [ -z "${GH_TOKEN:-}" ]; then
    echo "GH_TOKEN must be set for the Actions artifact API" >&2
    exit 1
  fi
  if ! printf '%s' "$BUILDER_RUN_ID" | grep -Eq '^[0-9]+$'; then
    echo "PROBE_BUILD_RUN_ID/GITHUB_RUN_ID must identify the Probe ISO run" >&2
    exit 1
  fi
  if ! printf '%s' "$BUILDER_RUN_ATTEMPT" | grep -Eq '^[0-9]+$'; then
    echo "PROBE_BUILD_RUN_ATTEMPT/GITHUB_RUN_ATTEMPT must be numeric" >&2
    exit 1
  fi
  if [ -z "$BUILDER_RUN_URL" ]; then
    echo "PROBE_BUILD_RUN_URL must be set for the Probe ISO run" >&2
    exit 1
  fi

  log "resolving inputs for commit $BUILD_SHA"
  download_base_iso

  fetch_run_artifact ".github/workflows/engine-images.yml" \
    "$ENGINE_IMAGES_RUN_ID" \
    "engine-images-linux-amd64-${BUILD_SHA}" \
    "$WORK_DIR/engine-images"

  mkdir -p "$PAYLOAD/payload/capture-gateway" \
    "$PAYLOAD/payload/connector-gateway" \
    "$PAYLOAD/payload/engines" \
    "$PAYLOAD/payload/debs/docker" \
    "$PAYLOAD/payload/debs/ubuntu" \
    "$PAYLOAD/payload/systemd" \
    "$PAYLOAD/payload/bin" \
    "$PAYLOAD/installer"

  for engine in suricata zeek ndpi; do
    fetch_run_artifact ".github/workflows/engine-images.yml" \
      "$ENGINE_IMAGES_RUN_ID" \
      "engine-image-${engine}-linux-amd64-${BUILD_SHA}" \
      "$WORK_DIR/engine-artifacts/$engine"
  done
  fetch_run_artifact ".github/workflows/ci.yml" \
    "$CAPTURE_GATEWAY_RUN_ID" \
    "capture-gateway-linux-amd64-${BUILD_SHA}" \
    "$WORK_DIR/capture-gateway"
  fetch_run_artifact ".github/workflows/gateway-artifact.yml" \
    "$CONNECTOR_GATEWAY_RUN_ID" \
    "xbits-kafka-connector-gateway-linux-amd64-${BUILD_SHA}" \
    "$WORK_DIR/connector-gateway"

  log "verifying engine OCI archives against the aggregate evidence"
  python3 "$TOOL" verify-engines \
    --aggregate-images "$WORK_DIR/engine-images/images.json" \
    --aggregate-engine-images "$WORK_DIR/engine-images/engine-images.json" \
    --artifact-root "$WORK_DIR/engine-artifacts" \
    --expected-commit "$BUILD_SHA" \
    --version "$VERSION" \
    --output-dir "$PAYLOAD/payload/engines" \
    --inventory-output "$PAYLOAD/payload/capture-gateway/engine-images.json" \
    --report-output "$WORK_DIR/engine-report.json"
  # The engine artifacts carry both the plain and zstd OCI tar.  The ISO uses
  # only the zstd one; drop the large redundant copies before assembling.
  find "$WORK_DIR/engine-artifacts" -type f -name '*.oci.tar' -delete

  log "staging capture and connector components"
  python3 "$TOOL" stage-components \
    --capture-dir "$WORK_DIR/capture-gateway" \
    --connector-dir "$WORK_DIR/connector-gateway" \
    --payload-root "$PAYLOAD/payload" \
    --expected-commit "$BUILD_SHA" \
    --report-output "$WORK_DIR/components-report.json"

  log "downloading pinned Docker and Ubuntu dependency packages"
  local entry name expected
  for entry in "${DOCKER_DEBS[@]}"; do
    name="${entry%%|*}"
    expected="${entry##*|}"
    fetch_deb "$DOCKER_POOL/$name" "$expected" \
      "$PAYLOAD/payload/debs/docker/$name"
  done
  for entry in "${UBUNTU_DEBS[@]}"; do
    name="$(basename "${entry%%|*}")"
    expected="${entry##*|}"
    fetch_deb "$UBUNTU_POOL/${entry%%|*}" "$expected" \
      "$PAYLOAD/payload/debs/ubuntu/$name"
  done

  python3 "$TOOL" record-debs \
    --deb-dir "$PAYLOAD/payload/debs/docker" \
    --deb-dir "$PAYLOAD/payload/debs/ubuntu" \
    --output "$WORK_DIR/debs-report.json"

  log "staging installer scripts and operator notes"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-install.sh" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-firstboot.sh" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-firstboot.service" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-enroll" "$PAYLOAD/installer/"
  install -d "$PAYLOAD/installer/tmpfiles.d"
  cp "$REPO_ROOT/probe-iso/installer/tmpfiles.d/xbits-enrollment.conf" \
    "$PAYLOAD/installer/tmpfiles.d/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-render-config.py" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-verify.sh" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/xbits-probe-uninstall.sh" "$PAYLOAD/installer/"
  cp "$REPO_ROOT/probe-iso/installer/probe-install.env.example" \
    "$PAYLOAD/installer/probe-install.env"
  chmod 0755 "$PAYLOAD/installer/xbits-probe-install.sh" \
    "$PAYLOAD/installer/xbits-probe-firstboot.sh" \
    "$PAYLOAD/installer/xbits-probe-enroll" \
    "$PAYLOAD/installer/xbits-probe-render-config.py" \
    "$PAYLOAD/installer/xbits-probe-verify.sh" \
    "$PAYLOAD/installer/xbits-probe-uninstall.sh"
  chmod 0644 "$PAYLOAD/installer/xbits-probe-firstboot.service" \
    "$PAYLOAD/installer/probe-install.env"
  cp "$REPO_ROOT/probe-iso/iso/DEPLOYMENT.txt" "$PAYLOAD/DEPLOYMENT.txt"
  # Console helper/SSH units come from the capture-gateway deploy source (the
  # same tree #109 adds); they are intentionally not required to be in the
  # capture artifact.  Do not stage sshd_config.d/00-xbits-maintenance.conf:
  # the root helper writes it when a maintenance window is opened.
  console_deploy="$REPO_ROOT/poc/capture-gateway/deploy"
  install -d "$PAYLOAD/payload/systemd" "$PAYLOAD/payload/ssh.service.d" "$PAYLOAD/payload/tmpfiles.d"
  for rel in \
    systemd/xbits-console-helper.socket \
    systemd/xbits-console-helper@.service \
    systemd/xbits-console-ssh-expiry.service \
    systemd/xbits-console-ssh-expiry.timer \
    systemd/xbits-console-ssh-boot-guard.service; do
    [ -f "$console_deploy/$rel" ] || {
      echo "missing $rel; merge #109 (console helper/auth-seed) before building this branch" >&2
      exit 1
    }
    cp "$console_deploy/$rel" "$PAYLOAD/payload/systemd/$(basename "$rel")"
  done
  for rel in \
    systemd/ssh.service.d/10-xbits-console-guard.conf \
    tmpfiles.d/xbits-console.conf; do
    [ -f "$console_deploy/$rel" ] || {
      echo "missing $rel; merge #109 before building this branch" >&2
      exit 1
    }
    case "$rel" in
      systemd/ssh.service.d/*) cp "$console_deploy/$rel" "$PAYLOAD/payload/ssh.service.d/" ;;
      tmpfiles.d/*) cp "$console_deploy/$rel" "$PAYLOAD/payload/tmpfiles.d/" ;;
    esac
  done
  # Optional install-time integration hooks (hardware gate + network role/IP
  # capture).  They are inert unless PROBE_INSTALL_UI=1 generates an
  # integrated autoinstall; the files themselves are just scripts on /xbits.
  mkdir -p "$PAYLOAD/spike"
  chmod 0755 "$PAYLOAD/spike"
  for name in hardware-check.sh installer-early-command.sh installer-late-capture.sh; do
    cp "$REPO_ROOT/probe-iso/spike/$name" "$PAYLOAD/spike/$name"
    chmod 0755 "$PAYLOAD/spike/$name"
  done
  # stage-components places the connector notes under payload/ for the
  # installed tree; the media layout also exposes them at /xbits/LOCAL-STATE.txt.
  cp "$PAYLOAD/payload/LOCAL-STATE.txt" "$PAYLOAD/LOCAL-STATE.txt"

  # Keep the raw Actions evidence inside the ISO for audit.  The runtime
  # preflight consumes the generated local inventory above; these files remain
  # hash-verifiable in the payload manifest.
  mkdir -p "$PAYLOAD/payload/capture-gateway/evidence"
  cp "$WORK_DIR/engine-images/images.json" \
    "$PAYLOAD/payload/capture-gateway/evidence/images.json"
  cp "$WORK_DIR/engine-images/engine-images.json" \
    "$PAYLOAD/payload/capture-gateway/evidence/engine-images-aggregate.json"
  cp "$WORK_DIR/engine-images/SHA256SUMS" \
    "$PAYLOAD/payload/capture-gateway/evidence/engine-images-SHA256SUMS"
  cp "$WORK_DIR/engine-images/artifact.json" \
    "$PAYLOAD/payload/capture-gateway/evidence/aggregate-artifact.json"
  cp "$WORK_DIR/engine-images/run.json" \
    "$PAYLOAD/payload/capture-gateway/evidence/aggregate-run.json"
  cp "$WORK_DIR/engine-images/artifact.zip" \
    "$PAYLOAD/payload/capture-gateway/evidence/engine-images-artifact.zip"
  for engine in suricata zeek ndpi; do
    cp "$(find "$WORK_DIR/engine-artifacts/$engine" -name image-release.json -type f -print -quit)" \
      "$PAYLOAD/payload/capture-gateway/evidence/${engine}-image-release.json"
  done

  local autoinstall_sha256
  mkdir -p "$STAGE/autoinstall"
  if [ "${PROBE_INSTALL_UI:-1}" = "1" ]; then
    python3 "$REPO_ROOT/probe-iso/spike/autoinstall-integrate.py" \
      --input "$REPO_ROOT/probe-iso/autoinstall/autoinstall.yaml" \
      --output "$STAGE/autoinstall.yaml"
    log "using the integrated autoinstall (interactive network + hardware gate)"
  else
    cp "$REPO_ROOT/probe-iso/autoinstall/autoinstall.yaml" \
      "$STAGE/autoinstall.yaml"
  fi
  cp "$STAGE/autoinstall.yaml" "$STAGE/autoinstall/autoinstall.yaml"
  autoinstall_sha256="$(sha256sum "$STAGE/autoinstall.yaml" | awk '{print $1}')"

  log "writing payload manifest and checksums"
  python3 "$TOOL" write-manifest \
    --payload-root "$PAYLOAD" \
    --version "$VERSION" \
    --commit "$BUILD_SHA" \
    --repository "$REPOSITORY" \
    --engine-report "$WORK_DIR/engine-report.json" \
    --components-report "$WORK_DIR/components-report.json" \
    --deb-report "$WORK_DIR/debs-report.json" \
    --workflow-run-meta "$WORK_DIR/engine-images/run.json" \
    --workflow-artifact-meta "$WORK_DIR/engine-images/artifact.json" \
    --builder-run-id "$BUILDER_RUN_ID" \
    --builder-run-attempt "$BUILDER_RUN_ATTEMPT" \
    --builder-run-url "$BUILDER_RUN_URL" \
    --base-iso-name "$BASE_ISO_NAME" \
    --base-iso-url "$BASE_ISO_URL" \
    --base-iso-sha256 "$BASE_ISO_SHA256" \
    --autoinstall-sha256 "$autoinstall_sha256" \
    --output "$PAYLOAD/probe-release-manifest.json" \
    --sums-output "$PAYLOAD/SHA256SUMS"

  python3 "$TOOL" verify-payload --payload-root "$PAYLOAD"

  log "assembling the ISO"
  rm -f "$ISO_PATH"
  xorriso -indev "$BASE_ISO" -outdev "$ISO_PATH" \
    -boot_image any replay \
    -map "$STAGE/autoinstall.yaml" /autoinstall.yaml \
    -map "$STAGE/autoinstall" /autoinstall \
    -map "$PAYLOAD" /xbits \
    -commit

  smoke_iso
  finalize_release
  show_summary
}

smoke_iso() {
  log "smoke-checking ISO structure and embedded payload"
  isoinfo -d -i "$ISO_PATH" >/dev/null

  local root_listing xbits_listing installer_listing engine_listing
  root_listing="$(xorriso -indev "$ISO_PATH" -ls / 2>/dev/null | awk '{print $NF}' | tr -d "'")"
  grep -Fxq 'autoinstall.yaml' <<<"$root_listing" || {
    echo "ISO root is missing autoinstall.yaml" >&2
    exit 1
  }
  xbits_listing="$(xorriso -indev "$ISO_PATH" -ls /xbits 2>/dev/null | awk '{print $NF}' | tr -d "'")"
  for name in DEPLOYMENT.txt LOCAL-STATE.txt probe-release-manifest.json SHA256SUMS installer payload; do
    grep -Fxq "$name" <<<"$xbits_listing" || {
      echo "ISO /xbits is missing $name" >&2
      exit 1
    }
  done
  installer_listing="$(xorriso -indev "$ISO_PATH" -ls /xbits/installer 2>/dev/null | awk '{print $NF}' | tr -d "'")"
  for name in xbits-probe-install.sh xbits-probe-firstboot.sh xbits-probe-enroll xbits-probe-verify.sh xbits-probe-uninstall.sh; do
    grep -Fxq "$name" <<<"$installer_listing" || {
      echo "ISO installer directory is missing $name" >&2
      exit 1
    }
  done
  engine_listing="$(xorriso -indev "$ISO_PATH" -ls /xbits/payload/engines 2>/dev/null | awk '{print $NF}' | tr -d "'")"
  grep -q '^suricata' <<<"$engine_listing" || {
    echo "ISO engine payload is incomplete" >&2
    exit 1
  }

  # The embedded checksum file must be byte-identical to the staged payload,
  # and a sample file extracted from the ISO must match its recorded hash.
  local smoke="$WORK_DIR/smoke"
  rm -rf "$smoke"
  mkdir -p "$smoke"
  xorriso -osirrox on -indev "$ISO_PATH" \
    -extract /xbits/SHA256SUMS "$smoke/SHA256SUMS" \
    -extract /xbits/installer/xbits-probe-firstboot.sh "$smoke/xbits-probe-firstboot.sh" \
    -extract /xbits/probe-release-manifest.json "$smoke/probe-release-manifest.json" \
    -extract /autoinstall.yaml "$smoke/autoinstall.yaml" \
    -extract /autoinstall/autoinstall.yaml "$smoke/autoinstall-nocloud.yaml" \
    >/dev/null
  cmp "$smoke/SHA256SUMS" "$PAYLOAD/SHA256SUMS"
  # The manifest names the autoinstall hash; it must match the bytes actually
  # embedded at the ISO root (and the nocloud copy), not just the build input.
  local manifest_autoinstall iso_autoinstall nocloud_autoinstall
  manifest_autoinstall="$(python3 - "$smoke/probe-release-manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    print(json.load(handle)["autoinstall"]["sha256"])
PY
)"
  iso_autoinstall="$(sha256sum "$smoke/autoinstall.yaml" | awk '{print $1}')"
  nocloud_autoinstall="$(sha256sum "$smoke/autoinstall-nocloud.yaml" | awk '{print $1}')"
  if [ "$iso_autoinstall" != "$manifest_autoinstall" ] || \
     [ "$nocloud_autoinstall" != "$manifest_autoinstall" ]; then
    echo "autoinstall hash mismatch: manifest=$manifest_autoinstall root=$iso_autoinstall nocloud=$nocloud_autoinstall" >&2
    exit 1
  fi
  if [ "$iso_autoinstall" != "$autoinstall_sha256" ]; then
    echo "autoinstall hash differs from the build input: $iso_autoinstall != $autoinstall_sha256" >&2
    exit 1
  fi

  if [ "${PROBE_INSTALL_UI:-1}" = "1" ]; then
    python3 - "$smoke/autoinstall.yaml" <<'PY'
import pathlib
import sys
import yaml

document = yaml.safe_load(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
autoinstall = document.get("autoinstall") or {}
sections = autoinstall.get("interactive-sections") or []
if "network" not in sections:
    raise SystemExit("integrated autoinstall is missing the interactive network section")
early = " ".join(autoinstall.get("early-commands") or [])
late = " ".join(autoinstall.get("late-commands") or [])
if "installer-early-command.sh" not in early:
    raise SystemExit("integrated autoinstall is missing the hardware early-command")
if "installer-late-capture.sh" not in late:
    raise SystemExit("integrated autoinstall is missing the network capture late-command")
PY
    spike_listing="$(xorriso -indev "$ISO_PATH" -ls /xbits/spike 2>/dev/null | awk '{print $NF}' | tr -d "'")"
    for name in hardware-check.sh installer-early-command.sh installer-late-capture.sh; do
      grep -Fxq "$name" <<<"$spike_listing" || {
        echo "integrated ISO is missing /xbits/spike/$name" >&2
        exit 1
      }
    done
    log "integrated install UI checks passed (hardware gate, network section, role capture hooks)"
  fi
  local expected
  expected="$(awk '$2 == "installer/xbits-probe-firstboot.sh" {print $1}' \
    "$PAYLOAD/SHA256SUMS")"
  [ -n "$expected" ] || {
    echo "payload SHA256SUMS has no firstboot entry" >&2
    exit 1
  }
  printf '%s  %s\n' "$expected" "$smoke/xbits-probe-firstboot.sh" \
    | sha256sum -c - >/dev/null

  local boot
  boot="$(xorriso -indev "$ISO_PATH" -report_el_torito plain 2>/dev/null)"
  grep -q 'El Torito' <<<"$boot" || {
    echo "ISO has no El Torito boot record" >&2
    exit 1
  }
  log "ISO smoke checks passed"
}

finalize_release() {
  log "writing release manifest and checksums"
  python3 "$TOOL" finalize \
    --iso "$ISO_PATH" \
    --manifest "$PAYLOAD/probe-release-manifest.json" \
    --iso-name "$ISO_NAME" \
    --iso-sha-output "$RELEASE_DIR/$ISO_NAME.sha256" \
    --output-manifest "$RELEASE_DIR/probe-release-manifest.json" \
    --output-sums "$RELEASE_DIR/SHA256SUMS"
}

show_summary() {
  local iso_sha iso_size
  iso_sha="$(sha256sum "$ISO_PATH" | awk '{print $1}')"
  iso_size="$(stat -c '%s' "$ISO_PATH")"
  {
    echo "## xbits probe ISO"
    echo
    echo "- release: \`$VERSION\`"
    echo "- commit: \`$BUILD_SHA\`"
    echo "- ISO: \`$ISO_NAME\`"
    echo "- ISO sha256: \`$iso_sha\`"
    echo "- ISO bytes: \`$iso_size\`"
    echo "- engine images run: \`$ENGINE_IMAGES_RUN_ID\`"
    echo "- payload files: \`$(find "$PAYLOAD" -type f | wc -l)\`"
    echo "- install_ui: \`${PROBE_INSTALL_UI:-1}\`"
  } >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  log "built $ISO_NAME ($iso_size bytes, sha256 $iso_sha)"
}

main "$@"
