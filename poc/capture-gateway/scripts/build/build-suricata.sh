#!/usr/bin/env bash
# Build xbits-suricata 8.0.8 from source on the probe host.
#
# Source: release tarball for 8.0.8 published by the Open Information Security
#         Foundation: https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz
#         sha256 = bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f
#         size   = 44606480 bytes, top-level directory suricata-8.0.8/
#         The digest was obtained by downloading the official release on
#         2026-12-13 and hashing it (recorded here so it can be re-checked
#         later); every build re-verifies it before any compiler runs and fails
#         closed on mismatch.
#         SURICATA_SHA256 / SURICATA_TARBALL may be overridden only together with
#         a deliberate pin update in this file.
# Toolchain: gcc, make, pkg-config, bison, flex, libpcap-dev, libyaml-dev,
#         zlib1g-dev, liblz4-dev, libjansson-dev, libmagic-dev, libnetfilter-queue-dev,
#         libnfnetlink-dev, libnss3-dev, libgeoip-dev (optional) and RUST:
#         rustc + cargo are mandatory for modern Suricata. Rust is the dependency
#         that is missing most often; the preflight prints it explicitly.
# Install: /opt/xbits/suricata (PREFIX), binary symlinked to /opt/xbits/bin/xbits-suricata
# Logs:    /var/log/xbits/suricata (created by the script)
#
# Reproducibility boundary: this build is not byte-for-byte reproducible across
# hosts. What is reproducible is the version, the source sha256, this script and
# the recorded toolchain versions. The artifact sha256 is a fingerprint of the
# copy built on this machine only.
#
# usage: build-suricata.sh [--prefix /opt/xbits] [--src-dir /var/tmp/xbits-build]
set -euo pipefail

SURICATA_VERSION="8.0.8"
SURICATA_TARBALL="${SURICATA_TARBALL:-https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz}"
SURICATA_SHA256="${SURICATA_SHA256:-bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f}"
SURICATA_SIZE="44606480"
PREFIX="/opt/xbits"
SRC_DIR="/var/tmp/xbits-build"
VERIFY_ONLY=0
LOG_DIR="/var/log/xbits/suricata"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --src-dir) SRC_DIR="$2"; shift 2 ;;
    --verify-source) VERIFY_ONLY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

ENGINE_DIR="$PREFIX/suricata"
BIN_DIR="$PREFIX/bin"

fail() { echo "BUILD FAILED: $*" >&2; exit 1; }
log() { echo "[build-suricata] $*"; }

# ---------------------------------------------------------------- preflight
if [[ "$VERIFY_ONLY" -eq 0 ]]; then
log "preflight"
[[ "$(id -u)" -eq 0 ]] || fail "root is required to install into $PREFIX"
missing=()
for tool in gcc make pkg-config bison flex rustc cargo curl tar; do
  command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
for lib in libpcap-dev libyaml-dev zlib1g-dev liblz4-dev libjansson-dev libmagic-dev; do
  dpkg -s "$lib" >/dev/null 2>&1 || missing+=("$lib")
done
if [[ ${#missing[@]} -gt 0 ]]; then
  echo "missing build dependencies:" >&2
  printf '  - %s\n' "${missing[@]}" >&2
  echo "install them first, for example:" >&2
  echo "  apt-get install -y gcc make pkg-config bison flex libpcap-dev libyaml-dev zlib1g-dev liblz4-dev libjansson-dev libmagic-dev" >&2
  echo "  curl https://sh.rustup.rs -sSf | sh -s -- -y && . \"\$HOME/.cargo/env\"   # rustc + cargo" >&2
  fail "preflight dependencies are incomplete"
fi
[[ -d "$PREFIX" && -w "$PREFIX" || -w "$(dirname "$PREFIX")" ]] || fail "$PREFIX is not writable"
[[ -e /sys/class/net/poc1 ]] || log "WARNING: poc1 does not exist on this host; the binary will still build"
available_kb=$(df -Pk "$SRC_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
[[ -n "${available_kb:-}" && "$available_kb" -ge 4194304 ]] || fail "need at least 4 GiB free under $SRC_DIR (have ${available_kb:-0} KiB)"
free_mb=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
[[ "$free_mb" -ge 1024 ]] || fail "need at least 1 GiB available memory (have ${free_mb} MiB)"
log "preflight ok: gcc=$(gcc -dumpversion) rustc=$(rustc --version 2>/dev/null | awk '{print $2}') cargo=$(cargo --version 2>/dev/null | awk '{print $2}') free=${available_kb}KiB mem=${free_mb}MiB"
else
  log "verify-source mode: checking the pinned digest only"
  command -v curl >/dev/null || fail "curl is required"
  command -v sha256sum >/dev/null || fail "sha256sum is required"
fi

# ---------------------------------------------------------------- source
mkdir -p "$SRC_DIR" "$LOG_DIR" "$ENGINE_DIR" "$BIN_DIR"
tarball="$SRC_DIR/suricata-${SURICATA_VERSION}.tar.gz"
if [[ ! -f "$tarball" ]]; then
  if [[ -f "$SURICATA_TARBALL" ]]; then
    # A pre-placed local tarball is supported for offline hosts; it goes
    # through exactly the same sha256 and size checks as a download.
    log "use local tarball $SURICATA_TARBALL"
    cp "$SURICATA_TARBALL" "$tarball"
  else
    log "download $SURICATA_TARBALL"
    curl -fsSL --retry 3 -o "$tarball" "$SURICATA_TARBALL" || fail "download failed"
  fi
fi
actual_sha=$(sha256sum "$tarball" | awk '{print $1}')
actual_size=$(stat -c%s "$tarball")
# Fallback guard: an unpinned value (all zeros) must never build, even if
# the caller clears the digest on purpose.
if [[ "$SURICATA_SHA256" == "0000000000000000000000000000000000000000000000000000000000000000" ]]; then
  fail "SURICATA_SHA256 is not pinned. Verify the release tarball, pin its sha256 in this script, and rerun. Actual: $actual_sha"
fi
[[ "$actual_sha" == "$SURICATA_SHA256" ]] || fail "sha256 mismatch: expected $SURICATA_SHA256 got $actual_sha"
[[ "$actual_size" == "$SURICATA_SIZE" ]] || fail "size mismatch: expected $SURICATA_SIZE bytes got $actual_size"
if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  log "source verified: ${SURICATA_SHA256} (sha256 and size match the pinned values)"
  exit 0
fi

tar -xzf "$tarball" -C "$SRC_DIR"
source_dir="$SRC_DIR/suricata-${SURICATA_VERSION}"
[[ -d "$source_dir" ]] || fail "unexpected tarball layout: $source_dir is missing"

# ---------------------------------------------------------------- build
cd "$source_dir"
CONFIGURE_ARGS=(
  "--prefix=$ENGINE_DIR"
  "--sysconfdir=$ENGINE_DIR/etc"
  "--localstatedir=$ENGINE_DIR/var"
  "--disable-gccmarch-native"
  "--enable-nfqueue"
)
log "configure ${CONFIGURE_ARGS[*]}"
./configure "${CONFIGURE_ARGS[@]}" > "$LOG_DIR/configure.log" 2>&1 || fail "configure failed (see $LOG_DIR/configure.log)"
log "make"
make -j"$(nproc)" > "$LOG_DIR/build.log" 2>&1 || fail "make failed (see $LOG_DIR/build.log)"
make install > "$LOG_DIR/install.log" 2>&1 || fail "make install failed (see $LOG_DIR/install.log)"

# ---------------------------------------------------------------- install
ln -sfn "$ENGINE_DIR/bin/suricata" "$BIN_DIR/xbits-suricata"
mkdir -p "$ENGINE_DIR/etc" "$LOG_DIR"
[[ -f "$ENGINE_DIR/etc/suricata.yaml" ]] || cp suricata.yaml "$ENGINE_DIR/etc/suricata.yaml"

# ---------------------------------------------------------------- assert
version_output=$("$BIN_DIR/xbits-suricata" -V 2>&1 || true)
echo "$version_output"
grep -q "This is Suricata version ${SURICATA_VERSION}" <<<"$version_output" \
  || fail "xbits-suricata -V did not report ${SURICATA_VERSION}: $version_output"

artifact_sha=$(sha256sum "$ENGINE_DIR/bin/suricata" | awk '{print $1}')
record_dir="/var/lib/xbits/build-records"
mkdir -p "$record_dir"
record="$record_dir/suricata-${SURICATA_VERSION}.json"
cat > "$record" <<JSON
{
  "engine": "suricata",
  "version": "${SURICATA_VERSION}",
  "source": "${SURICATA_TARBALL}",
  "source_sha256": "${SURICATA_SHA256}",
  "configure_args": $(printf '%s\n' "${CONFIGURE_ARGS[@]}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().split()))'),
  "toolchain": {
    "gcc": "$(gcc -dumpversion)",
    "rustc": "$(rustc --version 2>/dev/null | awk '{print $2}')",
    "cargo": "$(cargo --version 2>/dev/null | awk '{print $2}')",
    "bison": "$(bison --version 2>/dev/null | head -1)",
    "flex": "$(flex --version 2>/dev/null | head -1)",
    "pkg_config": "$(pkg-config --version)"
  },
  "install_prefix": "${ENGINE_DIR}",
  "binary": "${BIN_DIR}/xbits-suricata",
  "binary_sha256": "${artifact_sha}",
  "ldd": $(ldd "$ENGINE_DIR/bin/suricata" 2>/dev/null | python3 -c 'import json,sys; print(json.dumps([l.strip() for l in sys.stdin if l.strip()]))'),
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "reproducibility": "version + source sha256 + this script + toolchain versions are reproducible; the binary sha256 is host-specific"
}
JSON
log "installed $BIN_DIR/xbits-suricata"
log "record: $record"
log "logs:   $LOG_DIR"
