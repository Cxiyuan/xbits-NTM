#!/usr/bin/env bash
# Build xbits-ndpiReader (nDPI 6.0.0) from source on the probe host.
#
# Source: https://github.com/ntop/nDPI/archive/refs/tags/6.0.tar.gz
#         sha256 = 21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9
#         size   = 48649618 bytes
#         tag commit = 1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf
#         Both checks run before compiling: GitHub's auto-generated archives are
#         not guaranteed to stay byte-identical, so a sha256 mismatch is reported
#         instead of silently building something else. The upstream tag is "6.0"
#         but configure.ac declares AC_INIT([libndpi],[6.0.0]), so the built
#         ndpiReader prints 6.0.0; that version string is the acceptance check.
# Toolchain: gcc, make, autoconf, automake, libtool, pkg-config, libpcap-dev,
#         libjson-c-dev, libnuma-dev.
# Install: /opt/xbits/ndpi (PREFIX), binary symlinked to /opt/xbits/bin/xbits-ndpiReader
# Logs:    /var/log/xbits/ndpi
#
# Reproducibility boundary: version + source sha256 + tag commit + script +
# toolchain are reproducible; the binary sha256 is a host-specific fingerprint.
#
# usage: build-ndpi.sh [--prefix /opt/xbits] [--src-dir /var/tmp/xbits-build]
set -euo pipefail

NDPI_VERSION="6.0.0"
NDPI_TAG="6.0"
NDPI_COMMIT="1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf"
NDPI_TARBALL="${NDPI_TARBALL:-https://github.com/ntop/nDPI/archive/refs/tags/${NDPI_TAG}.tar.gz}"
NDPI_SHA256="${NDPI_SHA256:-21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9}"
PREFIX="/opt/xbits"
SRC_DIR="/var/tmp/xbits-build"
LOG_DIR="/var/log/xbits/ndpi"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

ENGINE_DIR="$PREFIX/ndpi"
BIN_DIR="$PREFIX/bin"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-ndpi] $*"; }

log "preflight"
[[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
missing=()
for tool in gcc g++ make autoconf automake libtool pkg-config curl tar git; do
  command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
for lib in libpcap-dev libjson-c-dev libnuma-dev; do
  dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
done
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "missing build dependencies:" >&2
  printf '  - %s\n' "${missing[@]}" >&2
  echo "apt-get install -y gcc g++ make autoconf automake libtool pkg-config libpcap-dev libjson-c-dev libnuma-dev" >&2
  fail "preflight dependencies are incomplete"
fi
[[ -d "$PREFIX" && -w "$PREFIX" || -w "$(dirname "$PREFIX")" ]] || fail "$PREFIX is not writable"
[[ -e /sys/class/net/poc1 ]] || log "WARNING: poc1 does not exist on this host; the binary will still build"
available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
[[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR (have ${available_kb:-0} KiB)"
free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
[[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory (have ${free_mb} MiB)"
log "preflight ok: gcc=$(gcc -dumpversion) autoconf=$(autoconf --version | head -1) free=${available_kb}KiB mem=${free_mb}MiB"

mkdir -p "$SRC_DIR" "$LOG_DIR" "$ENGINE_DIR" "$BIN_DIR"
tarball="$SRC_DIR/ndpi-${NDPI_TAG}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  log "download $NDPI_TARBALL"
  curl -fsSL --retry 3 -o "$tarball" "$NDPI_TARBALL" || fail "download failed"
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
[[ "$actual_sha" == "$NDPI_SHA256" ]] || fail "sha256 mismatch: expected $NDPI_SHA256 got $actual_sha"

# Tag commit check: ask the remote what the tag points at. A moved tag is a hard
# failure, not a warning.
remote_commit=$(git ls-remote "https://github.com/ntop/nDPI.git" "refs/tags/${NDPI_TAG}^{}" | awk '{print $1}' | head -1)
if [[ -z "$remote_commit" ]]; then
  remote_commit=$(git ls-remote "https://github.com/ntop/nDPI.git" "refs/tags/${NDPI_TAG}" | awk '{print $1}' | head -1)
fi
[[ "$remote_commit" == "$NDPI_COMMIT" ]] || fail "tag ${NDPI_TAG} points at ${remote_commit:-unknown}, expected ${NDPI_COMMIT}"

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/nDPI-${NDPI_TAG}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"

cd "$source_dir"
log "autogen"
./autogen.sh > "$LOG_DIR/autogen.log" 2>&1 || fail "autogen failed (see $LOG_DIR/autogen.log)"
CONFIGURE_ARGS=("--prefix=$ENGINE_DIR" "--enable-json-c")
log "configure ${CONFIGURE_ARGS[*]}"
./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed (see $LOG_DIR/configure.log)"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed (see $LOG_DIR/build.log)"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed (see $LOG_DIR/install.log)"

reader=$(find . -type f -name ndpiReader -perm -u+x | head -1)
[[ -n "$reader" ]] || fail "ndpiReader was not produced by the build"
install -m 0755 "$reader" "$ENGINE_DIR/bin/ndpiReader"
ln -sfn "$ENGINE_DIR/bin/ndpiReader" "$BIN_DIR/xbits-ndpiReader"

version_output=$("$BIN_DIR/xbits-ndpiReader" --version 2>&1 || true)
echo "$version_output"
grep -q "${NDPI_VERSION}" <<<"$version_output" \
  || fail "xbits-ndpiReader --version did not report ${NDPI_VERSION}: $version_output"

artifact_sha=$(sha256sum "$ENGINE_DIR/bin/ndpiReader" | awk '{print $1}')
record_dir="/var/lib/xbits/build-records"
mkdir -p "$record_dir"
record="$record_dir/ndpi-${NDPI_VERSION}.json"
cat > "$record" <<JSON
{
  "engine": "ndpi",
  "version": "${NDPI_VERSION}",
  "source": "${NDPI_TARBALL}",
  "source_sha256": "${NDPI_SHA256}",
  "source_tag": "${NDPI_TAG}",
  "source_commit": "${NDPI_COMMIT}",
  "configure_args": $(printf '%s\n' "${CONFIGURE_ARGS[@]}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().split()))'),
  "toolchain": {
    "gcc": "$(gcc -dumpversion)",
    "autoconf": "$(autoconf --version | head -1)",
    "automake": "$(automake --version | head -1)",
    "libtool": "$(libtool --version | head -1)"
  },
  "install_prefix": "${ENGINE_DIR}",
  "binary": "${BIN_DIR}/xbits-ndpiReader",
  "binary_sha256": "${artifact_sha}",
  "ldd": $(ldd "$ENGINE_DIR/bin/ndpiReader" 2>/dev/null | python3 -c 'import json,sys; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "reproducibility": "version + source sha256 + tag commit + this script + toolchain versions are reproducible; the binary sha256 is host-specific"
}
JSON
log "installed $BIN_DIR/xbits-ndpiReader"
log "record: $record"
log "logs:   $LOG_DIR"
