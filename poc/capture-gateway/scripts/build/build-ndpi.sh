#!/usr/bin/env bash
# Build a release install tree for xbits-ndpiReader (nDPI 6.0.0).
#
# Source: https://github.com/ntop/nDPI/archive/refs/tags/6.0.tar.gz
#         sha256 21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9
#         size   48649618 bytes, tag commit 1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf
#         Both are verified before compiling; the upstream tag is "6.0" while
#         configure.ac declares 6.0.0, so `xbits-ndpiReader --version` prints 6.0.0.
# Result: <prefix>/{bin,lib,share,etc,include} + BUILD-INFO + SHA256SUMS
#         default prefix: /root/xbits-NTM/probe-engine/xbits-ndpi
# Build: release (-O2 -g0), make install, then strip --strip-unneeded on ELF only.
#
# Reproducibility boundary: version + source sha256 + this script + toolchain
# versions reproduce; installed binary hashes are specific to this host/build.
#
# usage: build-ndpi.sh [--prefix <tree>] [--src-dir <dir>] [--verify-source]
set -euo pipefail

NDPI_VERSION="6.0.0"
NDPI_TAG="6.0"
NDPI_COMMIT="1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf"
NDPI_TARBALL="${NDPI_TARBALL:-https://github.com/ntop/nDPI/archive/refs/tags/${NDPI_TAG}.tar.gz}"
NDPI_SHA256="${NDPI_SHA256:-21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-release.sh
. "$SCRIPT_DIR/lib-release.sh"

PREFIX_OVERRIDE=""
SRC_DIR="/var/tmp/xbits-build"
LOG_DIR="/var/log/xbits/ndpi"
VERIFY_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX_OVERRIDE="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    --verify-source) VERIFY_ONLY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
PREFIX="$(release_prefix ndpi "$PREFIX_OVERRIDE")"
BIN="$PREFIX/bin/xbits-ndpiReader"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-ndpi] $*"; }

if [[ "$VERIFY_ONLY" -eq 0 ]]; then
  log "preflight"
  [[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
  missing=()
  for tool in gcc g++ make autoconf automake libtoolize pkg-config curl tar git file strip; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  for lib in libpcap-dev libjson-c-dev libnuma-dev; do
    dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "missing build dependencies:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    echo "apt-get install -y gcc g++ make autoconf automake libtool pkg-config libpcap-dev libjson-c-dev libnuma-dev file binutils" >&2
    fail "preflight dependencies are incomplete"
  fi
  [[ -d "$(dirname "$PREFIX")" && -w "$(dirname "$PREFIX")" || -w "$PREFIX" ]] || fail "$PREFIX is not writable"
  mkdir -p "$SRC_DIR"
  available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  [[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR"
  free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  [[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory"
  log "preflight ok: gcc=$(gcc -dumpversion) autoconf=$(autoconf --version | head -1)"
else
  log "verify-source mode: checking the pinned digest only"
fi

mkdir -p "$SRC_DIR" "$LOG_DIR"
tarball="$SRC_DIR/ndpi-${NDPI_TAG}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  if [[ -f "$NDPI_TARBALL" ]]; then
    log "use local tarball $NDPI_TARBALL"
    cp "$NDPI_TARBALL" "$tarball"
  else
    log "download $NDPI_TARBALL"
    curl -fsSL --retry 3 -o "$tarball" "$NDPI_TARBALL" || fail "download failed"
  fi
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
actual_size=$(stat -c%s "$tarball")
[[ "$actual_sha" == "$NDPI_SHA256" ]] || fail "sha256 mismatch: expected $NDPI_SHA256 got $actual_sha"
[[ "$actual_size" == "48649618" ]] || fail "size mismatch: expected 48649618 got $actual_size"
remote_commit=$(git ls-remote "https://github.com/ntop/nDPI.git" "refs/tags/${NDPI_TAG}^{}" | awk '{print $1}' | head -1)
[[ -n "$remote_commit" ]] || remote_commit=$(git ls-remote "https://github.com/ntop/nDPI.git" "refs/tags/${NDPI_TAG}" | awk '{print $1}' | head -1)
[[ "$remote_commit" == "$NDPI_COMMIT" ]] || fail "tag ${NDPI_TAG} points at ${remote_commit:-unknown}, expected ${NDPI_COMMIT}"
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  log "source verified: sha256 and tag commit match"
  exit 0
fi

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/nDPI-${NDPI_TAG}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"
cd "$source_dir"

export CFLAGS="-O2 -g0"
export CXXFLAGS="-O2 -g0"
./autogen.sh > "$LOG_DIR/autogen.log" 2>&1 || fail "autogen failed (see $LOG_DIR/autogen.log)"
CONFIGURE_ARGS=("--prefix=$PREFIX" "--enable-json-c")
log "configure ${CONFIGURE_ARGS[*]} (CFLAGS=-O2 -g0)"
LDFLAGS="-Wl,-rpath,$PREFIX/lib" ./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed"

tree_prepare "$PREFIX"
reader=$(find . -type f -name ndpiReader -perm -u+x | head -1)
[[ -n "$reader" ]] || fail "ndpiReader was not produced by the build"
install -m 0755 "$reader" "$BIN"
copy_release_extra "$PREFIX" "$source_dir" "share"

stripped=$(strip_tree "$PREFIX" "$LOG_DIR/strip.log")
log "stripped $stripped ELF files (--strip-unneeded)"

version_output=$("$BIN" --version 2>&1 || true)
echo "$version_output"
grep -q "${NDPI_VERSION}" <<<"$version_output" || fail "xbits-ndpiReader --version did not report ${NDPI_VERSION} after strip: $version_output"

write_build_info "$PREFIX" "ndpi" "$NDPI_VERSION" "$NDPI_TARBALL" "$NDPI_SHA256" \
  "  \"source_tag\": \"$NDPI_TAG\",
  \"source_commit\": \"$NDPI_COMMIT\",
  \"smoke\": {\"ndpiReader --version\": \"$(printf '%s' "$version_output" | head -1 | tr '"' "'")\"}," \
  "--strip-unneeded"
write_sha256sums "$PREFIX"
verify_sha256sums "$PREFIX" >/dev/null || fail "SHA256SUMS verification failed"
read -r files bytes <<<"$(tree_counts "$PREFIX")"
log "installed $BIN (tree: $files files, $bytes bytes)"
log "BUILD-INFO: $PREFIX/BUILD-INFO  SHA256SUMS: $PREFIX/SHA256SUMS"
mkdir -p /var/lib/xbits/build-records
cp "$PREFIX/BUILD-INFO" "/var/lib/xbits/build-records/ndpi-${NDPI_VERSION}.json"
log "record: /var/lib/xbits/build-records/ndpi-${NDPI_VERSION}.json"
