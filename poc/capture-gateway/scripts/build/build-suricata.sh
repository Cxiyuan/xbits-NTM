#!/usr/bin/env bash
# Build a release install tree for xbits-suricata 8.0.8.
#
# Source: https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz
#         sha256 bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f
#         size   44606480 bytes, top-level directory suricata-8.0.8/
#         Digest obtained 2026-12-13 by downloading the official release; every
#         build re-verifies sha256 and size and fails closed on mismatch.
# Result: <prefix>/{bin,lib,share,etc,include} + etc/suricata (config + rules)
#         + BUILD-INFO + SHA256SUMS
#         default prefix: /root/xbits-NTM/probe-engine/xbits-suricata
# Build: release (-O2 -g0), make install, then strip --strip-unneeded on ELF only
#         (never --strip-all: Suricata keeps symbols plugins may need).
# Rust is mandatory for Suricata 8; a missing rustc/cargo fails in preflight.
#
# usage: build-suricata.sh [--prefix <tree>] [--src-dir <dir>] [--verify-source]
set -euo pipefail

SURICATA_VERSION="8.0.8"
SURICATA_TARBALL="${SURICATA_TARBALL:-https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz}"
SURICATA_SHA256="${SURICATA_SHA256:-bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f}"
SURICATA_SIZE="44606480"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-release.sh
. "$SCRIPT_DIR/lib-release.sh"

PREFIX_OVERRIDE=""
SRC_DIR="/var/tmp/xbits-build"
LOG_DIR="/var/log/xbits/suricata"
VERIFY_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX_OVERRIDE="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    --verify-source) VERIFY_ONLY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
PREFIX="$(release_prefix suricata "$PREFIX_OVERRIDE")"
BIN="$PREFIX/bin/xbits-suricata"
CONF_DIR="$PREFIX/etc/suricata"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-suricata] $*"; }

if [[ "$VERIFY_ONLY" -eq 0 ]]; then
  log "preflight"
  [[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
  missing=()
  for tool in gcc make pkg-config bison flex rustc cargo curl tar file strip; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  for lib in libpcap-dev libyaml-dev zlib1g-dev liblz4-dev libjansson-dev libmagic-dev; do
    dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "missing build dependencies:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    echo "apt-get install -y gcc make pkg-config bison flex libpcap-dev libyaml-dev zlib1g-dev liblz4-dev libjansson-dev libmagic-dev file binutils" >&2
    echo "Rust: curl https://sh.rustup.rs -sSf | sh -s -- -y  (rustc and cargo are required)" >&2
    fail "preflight dependencies are incomplete"
  fi
  mkdir -p "$SRC_DIR"
  available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  [[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR"
  free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  [[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory"
  log "preflight ok: gcc=$(gcc -dumpversion) rustc=$(rustc --version | awk '{print $2}') cargo=$(cargo --version | awk '{print $2}')"
else
  log "verify-source mode: checking the pinned digest only"
fi

mkdir -p "$SRC_DIR" "$LOG_DIR"
tarball="$SRC_DIR/suricata-${SURICATA_VERSION}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  if [[ -f "$SURICATA_TARBALL" ]]; then
    log "use local tarball $SURICATA_TARBALL"
    cp "$SURICATA_TARBALL" "$tarball"
  else
    log "download $SURICATA_TARBALL"
    curl -fsSL --retry 3 -o "$tarball" "$SURICATA_TARBALL" || fail "download failed"
  fi
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
actual_size=$(stat -c%s "$tarball")
[[ "$actual_sha" == "$SURICATA_SHA256" ]] || fail "sha256 mismatch: expected $SURICATA_SHA256 got $actual_sha"
[[ "$actual_size" == "$SURICATA_SIZE" ]] || fail "size mismatch: expected $SURICATA_SIZE got $actual_size"
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  log "source verified: sha256 and size match"
  exit 0
fi

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/suricata-${SURICATA_VERSION}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"
cd "$source_dir"

export CFLAGS="-O2 -g0"
CONFIGURE_ARGS=(
  "--prefix=$PREFIX"
  "--sysconfdir=$PREFIX/etc"
  "--localstatedir=$PREFIX/var"
  "--disable-gccmarch-native"
  "--enable-nfqueue"
)
log "configure ${CONFIGURE_ARGS[*]} (CFLAGS=-O2 -g0)"
./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed (see $LOG_DIR/configure.log)"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed (see $LOG_DIR/build.log)"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed"

tree_prepare "$PREFIX"
mkdir -p "$CONF_DIR"
[[ -f "$PREFIX/etc/suricata.yaml" ]] && cp -a "$PREFIX/etc/suricata.yaml" "$CONF_DIR/suricata.yaml"
for candidate in "$source_dir/etc" "$source_dir/rules" "$source_dir/classification.config" "$source_dir/reference.config"; do
  [[ -e "$candidate" ]] || continue
  cp -a "$candidate" "$CONF_DIR/$(basename "$candidate")"
done
copy_release_extra "$PREFIX" "$source_dir" "share"

stripped=$(strip_tree "$PREFIX" "$LOG_DIR/strip.log")
log "stripped $stripped ELF files (--strip-unneeded)"

version_output=$("$BIN" -V 2>&1 || true)
echo "$version_output"
grep -q "This is Suricata version ${SURICATA_VERSION}" <<<"$version_output" \
  || fail "xbits-suricata -V did not report ${SURICATA_VERSION} after strip: $version_output"
smoke_status="passed"
if ! "$BIN" -T -c "$CONF_DIR/suricata.yaml" > "$LOG_DIR/smoke.log" 2>&1; then
  smoke_status="failed (see $LOG_DIR/smoke.log)"
  log "WARNING: config test failed: $smoke_status"
fi

rules_present="no"
[[ -d "$CONF_DIR/rules" ]] && rules_present="yes"
smoke_line=$(printf '%s' "$version_output" | head -1 | tr '"' "'")
extra=$(printf '  "smoke": {"suricata -V": "%s", "suricata -T": "%s"},\n  "rules_bundled": "%s",\n  "rules_note": "when the source tarball ships no rules/, fetch them with suricata-update",' \
  "$smoke_line" "$smoke_status" "$rules_present")
write_build_info "$PREFIX" "suricata" "$SURICATA_VERSION" "$SURICATA_TARBALL" "$SURICATA_SHA256" \
  "$extra" "--strip-unneeded"
write_sha256sums "$PREFIX"
verify_sha256sums "$PREFIX" >/dev/null || fail "SHA256SUMS verification failed"
read -r files bytes <<<"$(tree_counts "$PREFIX")"
log "installed $BIN (tree: $files files, $bytes bytes)"
mkdir -p /var/lib/xbits/build-records
cp "$PREFIX/BUILD-INFO" "/var/lib/xbits/build-records/suricata-${SURICATA_VERSION}.json"
log "BUILD-INFO: $PREFIX/BUILD-INFO  SHA256SUMS: $PREFIX/SHA256SUMS"
