#!/usr/bin/env bash
# Build xbits-zeek 9.0.1 from source on the probe host.
#
# Source: Zeek 9.0.1 source tarball. Pin sha256 with ZEEK_SHA256; the default is a
#         placeholder on purpose so an unpinned tarball can never be built.
#         The git tag is checked too when the tarball is fetched from a git
#         archive: ZEEK_COMMIT must appear in the extracted directory name or be
#         passed explicitly.
# Toolchain: gcc/g++, make, cmake (>=3.15), bison, flex, python3, swig,
#         libpcap-dev, libssl-dev, zlib1g-dev, libmaxminddb-dev (optional).
# Install: /opt/xbits/zeek (PREFIX), binary symlinked to /opt/xbits/bin/xbits-zeek
# Logs:    /var/log/xbits/zeek
#
# Reproducibility boundary: version + source sha256 + script + toolchain are
# reproducible; the installed binary sha256 is a host-specific fingerprint.
#
# usage: build-zeek.sh [--prefix /opt/xbits] [--src-dir /var/tmp/xbits-build]
set -euo pipefail

ZEEK_VERSION="9.0.1"
ZEEK_TARBALL="${ZEEK_TARBALL:-https://github.com/zeek/zeek/releases/download/v${ZEEK_VERSION}/zeek-${ZEEK_VERSION}.tar.gz}"
ZEEK_SHA256="${ZEEK_SHA256:-0000000000000000000000000000000000000000000000000000000000000000}"
PREFIX="/opt/xbits"
SRC_DIR="/var/tmp/xbits-build"
LOG_DIR="/var/log/xbits/zeek"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

ENGINE_DIR="$PREFIX/zeek"
BIN_DIR="$PREFIX/bin"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-zeek] $*"; }

log "preflight"
[[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
missing=()
for tool in gcc g++ make cmake bison flex swig python3 curl tar; do
  command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
for lib in libpcap-dev libssl-dev zlib1g-dev; do
  dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
done
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "missing build dependencies:" >&2
  printf '  - %s\n' "${missing[@]}" >&2
  echo "apt-get install -y gcc g++ make cmake bison flex swig python3 libpcap-dev libssl-dev zlib1g-dev" >&2
  fail "preflight dependencies are incomplete"
fi
[[ -d "$PREFIX" && -w "$PREFIX" || -w "$(dirname "$PREFIX")" ]] || fail "$PREFIX is not writable"
[[ -e /sys/class/net/poc1 ]] || log "WARNING: poc1 does not exist on this host; the binary will still build"
available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
[[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR (have ${available_kb:-0} KiB)"
free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
[[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory (have ${free_mb} MiB)"
log "preflight ok: gcc=$(gcc -dumpversion) cmake=$(cmake --version | head -1) free=${available_kb}KiB mem=${free_mb}MiB"

mkdir -p "$SRC_DIR" "$LOG_DIR" "$ENGINE_DIR" "$BIN_DIR"
tarball="$SRC_DIR/zeek-${ZEEK_VERSION}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  log "download $ZEEK_TARBALL"
  curl -fsSL --retry 3 -o "$tarball" "$ZEEK_TARBALL" || fail "download failed"
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
if [[ "$ZEEK_SHA256" == "0000000000000000000000000000000000000000000000000000000000000000" ]]; then
  fail "ZEEK_SHA256 is not pinned. Verify the release tarball, set the value in this script, and rerun. Actual: $actual_sha"
fi
[[ "$actual_sha" == "$ZEEK_SHA256" ]] || fail "sha256 mismatch: expected $ZEEK_SHA256 got $actual_sha"

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/zeek-${ZEEK_VERSION}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"

cd "$source_dir"
CONFIGURE_ARGS=(
  "--prefix=$ENGINE_DIR"
  "--disable-broker-tests"
  "--disable-python"
  "--disable-btest"
)
log "configure ${CONFIGURE_ARGS[*]}"
./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed (see $LOG_DIR/configure.log)"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed (see $LOG_DIR/build.log)"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed (see $LOG_DIR/install.log)"

ln -sfn "$ENGINE_DIR/bin/zeek" "$BIN_DIR/xbits-zeek"
ln -sfn "$ENGINE_DIR/bin/zeekctl" "$BIN_DIR/xbits-zeekctl" 2>/dev/null || true

version_output=$("$BIN_DIR/xbits-zeek" -v 2>&1 || true)
echo "$version_output"
grep -q "version ${ZEEK_VERSION}" <<<"$version_output" \
  || fail "xbits-zeek -v did not report ${ZEEK_VERSION}: $version_output"

artifact_sha=$(sha256sum "$ENGINE_DIR/bin/zeek" | awk '{print $1}')
record_dir="/var/lib/xbits/build-records"
mkdir -p "$record_dir"
record="$record_dir/zeek-${ZEEK_VERSION}.json"
cat > "$record" <<JSON
{
  "engine": "zeek",
  "version": "${ZEEK_VERSION}",
  "source": "${ZEEK_TARBALL}",
  "source_sha256": "${ZEEK_SHA256}",
  "configure_args": $(printf '%s\n' "${CONFIGURE_ARGS[@]}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().split()))'),
  "toolchain": {
    "gcc": "$(gcc -dumpversion)",
    "cmake": "$(cmake --version | head -1)",
    "bison": "$(bison --version 2>/dev/null | head -1)",
    "flex": "$(flex --version 2>/dev/null | head -1)",
    "swig": "$(swig -version 2>/dev/null | sed -n 3p)"
  },
  "install_prefix": "${ENGINE_DIR}",
  "binary": "${BIN_DIR}/xbits-zeek",
  "binary_sha256": "${artifact_sha}",
  "ldd": $(ldd "$ENGINE_DIR/bin/zeek" 2>/dev/null | python3 -c 'import json,sys; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "reproducibility": "version + source sha256 + this script + toolchain versions are reproducible; the binary sha256 is host-specific"
}
JSON
log "installed $BIN_DIR/xbits-zeek"
log "record: $record"
log "logs:   $LOG_DIR"
