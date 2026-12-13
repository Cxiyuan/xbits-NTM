#!/usr/bin/env bash
# Build a release install tree for xbits-zeek 9.0.1.
#
# Source: https://github.com/zeek/zeek/releases/download/v9.0.1/zeek-9.0.1.tar.gz
#         sha256 fbee2eb5ee6ebd64ef0db830fbb9fa1d702d58807643c719e8338a59329197f2
#         size   101149818 bytes, top-level directory zeek-9.0.1/, and the tarball
#         ships a VERSION file that must read 9.0.1 (second assertion).
#         Digest obtained 2026-12-13 by downloading the official release.
# Result: <prefix>/{bin,lib,share,etc,include} + share/zeek (script tree) +
#         BUILD-INFO + SHA256SUMS
#         default prefix: /root/xbits-NTM/probe-engine/xbits-zeek
# Build: release (-O2 -g0), make install, then strip --strip-unneeded on ELF only
#         (never --strip-all: Zeek keeps symbols that its plugins and scripts need).
#
# usage: build-zeek.sh [--prefix <tree>] [--src-dir <dir>] [--verify-source]
set -euo pipefail

ZEEK_VERSION="9.0.1"
ZEEK_TARBALL="${ZEEK_TARBALL:-https://github.com/zeek/zeek/releases/download/v${ZEEK_VERSION}/zeek-${ZEEK_VERSION}.tar.gz}"
ZEEK_SHA256="${ZEEK_SHA256:-fbee2eb5ee6ebd64ef0db830fbb9fa1d702d58807643c719e8338a59329197f2}"
ZEEK_SIZE="101149818"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib-release.sh
. "$SCRIPT_DIR/lib-release.sh"

PREFIX_OVERRIDE=""
SRC_DIR="/var/tmp/xbits-build"
LOG_DIR="/var/log/xbits/zeek"
VERIFY_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX_OVERRIDE="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    --verify-source) VERIFY_ONLY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
PREFIX="$(release_prefix zeek "$PREFIX_OVERRIDE")"
BIN="$PREFIX/bin/xbits-zeek"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-zeek] $*"; }

if [[ "$VERIFY_ONLY" -eq 0 ]]; then
  log "preflight"
  [[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
  missing=()
  for tool in gcc g++ make cmake bison flex swig python3 curl tar file strip; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  for lib in libpcap-dev libssl-dev zlib1g-dev; do
    dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "missing build dependencies:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    echo "apt-get install -y gcc g++ make cmake bison flex swig python3 libpcap-dev libssl-dev zlib1g-dev file binutils" >&2
    fail "preflight dependencies are incomplete"
  fi
  mkdir -p "$SRC_DIR"
  available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  [[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR"
  free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  [[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory"
  log "preflight ok: gcc=$(gcc -dumpversion) cmake=$(cmake --version | head -1)"
else
  log "verify-source mode: checking the pinned digest only"
fi

mkdir -p "$SRC_DIR" "$LOG_DIR"
tarball="$SRC_DIR/zeek-${ZEEK_VERSION}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  if [[ -f "$ZEEK_TARBALL" ]]; then
    log "use local tarball $ZEEK_TARBALL"
    cp "$ZEEK_TARBALL" "$tarball"
  else
    log "download $ZEEK_TARBALL"
    curl -fsSL --retry 3 -o "$tarball" "$ZEEK_TARBALL" || fail "download failed"
  fi
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
actual_size=$(stat -c%s "$tarball")
[[ "$actual_sha" == "$ZEEK_SHA256" ]] || fail "sha256 mismatch: expected $ZEEK_SHA256 got $actual_sha"
[[ "$actual_size" == "$ZEEK_SIZE" ]] || fail "size mismatch: expected $ZEEK_SIZE got $actual_size"
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  log "source verified: sha256 and size match"
  exit 0
fi

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/zeek-${ZEEK_VERSION}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"
[[ -f "$source_dir/VERSION" ]] || fail "$source_dir/VERSION is missing; cannot confirm the source version"
source_version=$(tr -d '[:space:]' < "$source_dir/VERSION")
[[ "$source_version" == "$ZEEK_VERSION" ]] || fail "VERSION file says ${source_version}, expected ${ZEEK_VERSION}"
cd "$source_dir"

export CFLAGS="-O2 -g0"
export CXXFLAGS="-O2 -g0"
CONFIGURE_ARGS=(
  "--prefix=$PREFIX"
  "--disable-broker-tests"
  "--disable-python"
  "--disable-btest"
)
log "configure ${CONFIGURE_ARGS[*]} (CFLAGS=-O2 -g0)"
./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed (see $LOG_DIR/configure.log)"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed (see $LOG_DIR/build.log)"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed"

tree_prepare "$PREFIX"
ln -sfn "$PREFIX/bin/zeek" "$BIN"

stripped=$(strip_tree "$PREFIX" "$LOG_DIR/strip.log")
log "stripped $stripped ELF files (--strip-unneeded)"

version_output=$("$BIN" -v 2>&1 || true)
echo "$version_output"
grep -q "version ${ZEEK_VERSION}" <<<"$version_output" \
  || fail "xbits-zeek -v did not report ${ZEEK_VERSION} after strip: $version_output"

script_count=0
if [[ -d "$PREFIX/share/zeek" ]]; then
  script_count=$(find "$PREFIX/share/zeek" -type f | wc -l | tr -d ' ')
fi
smoke_status="passed"
if ! ZEEKPATH="$PREFIX/share/zeek" "$BIN" -e 'print "zeek-smoke-ok";' > "$LOG_DIR/smoke.log" 2>&1; then
  smoke_status="failed (see $LOG_DIR/smoke.log)"
  log "WARNING: zeek script smoke failed: $smoke_status"
fi
script_note="owner baseline is 719 files under share/zeek; a different count is reported here verbatim together with the tarball version"
extra=$(printf '  "smoke": {"zeek -v": "%s", "zeek -e print": "%s"},\\n  "share_zeek_files": %s,\\n  "share_zeek_note": "%s",' \
  "$(printf '%s' "$version_output" | head -1 | tr '"' "'")" "$smoke_status" "$script_count" "$script_note")
write_build_info "$PREFIX" "zeek" "$ZEEK_VERSION" "$ZEEK_TARBALL" "$ZEEK_SHA256" "$extra" "--strip-unneeded"
write_sha256sums "$PREFIX"
verify_sha256sums "$PREFIX" >/dev/null || fail "SHA256SUMS verification failed"
read -r files bytes <<<"$(tree_counts "$PREFIX")"
log "installed $BIN (tree: $files files, $bytes bytes, share/zeek files: $script_count)"
mkdir -p /var/lib/xbits/build-records
cp "$PREFIX/BUILD-INFO" "/var/lib/xbits/build-records/zeek-${ZEEK_VERSION}.json"
log "BUILD-INFO: $PREFIX/BUILD-INFO  SHA256SUMS: $PREFIX/SHA256SUMS"
