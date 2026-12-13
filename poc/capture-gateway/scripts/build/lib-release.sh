#!/usr/bin/env bash
# Shared helpers for the release install trees produced by build-*.sh.
#
# Each engine installs into its own prefix:
#   /root/xbits-NTM/probe-engine/xbits-<engine>/{bin,lib,share,etc,include}
# plus BUILD-INFO and SHA256SUMS. Nothing here writes inside the git tree
# except that prefix, which .gitignore excludes.
set -euo pipefail

RELEASE_ROOT_DEFAULT="/root/xbits-NTM/probe-engine"

# release_prefix <engine> [override]
release_prefix() {
  local engine="$1" override="${2:-}"
  if [[ -n "$override" ]]; then
    printf '%s\n' "$override"
    return
  fi
  printf '%s\n' "$RELEASE_ROOT_DEFAULT/xbits-$engine"
}

# tree_prepare <prefix>
tree_prepare() {
  local prefix="$1"
  mkdir -p "$prefix"/{bin,lib,share,etc,include}
}

# strip_tree <prefix> <logfile>
# Strips only ELF files under bin/ and lib/. Never --strip-all: Suricata and Zeek
# keep symbols that plugins and scripts rely on. Scripts are left untouched.
strip_tree() {
  local prefix="$1" log="$2"
  local count=0
  while IFS= read -r -d '' candidate; do
    if file -b "$candidate" 2>/dev/null | grep -q '^ELF'; then
      strip --strip-unneeded "$candidate" 2>>"$log" || true
      count=$((count+1))
    fi
  done < <(find "$prefix/bin" "$prefix/lib" -type f -print0 2>/dev/null)
  printf '%s\n' "$count"
}

# tree_counts <prefix> -> "files bytes"
tree_counts() {
  local prefix="$1"
  local files bytes
  files=$(find "$prefix" -type f | wc -l | tr -d ' ')
  bytes=$(du -sb "$prefix" | awk '{print $1}')
  printf '%s %s\n' "$files" "$bytes"
}

# write_sha256sums <prefix>
write_sha256sums() {
  local prefix="$1"
  (
    cd "$prefix"
    find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | while IFS= read -r path; do
      sha256sum "$path"
    done > SHA256SUMS
  )
}

# verify_sha256sums <prefix> -> prints "OK" or the failing lines
verify_sha256sums() {
  local prefix="$1"
  (cd "$prefix" && sha256sum -c SHA256SUMS --quiet)
}

# write_build_info <prefix> <engine> <version> <source> <source_sha256> \
#   <extra_json_fields>
# extra_json_fields is a raw JSON fragment (already quoted) appended verbatim.
write_build_info() {
  local prefix="$1" engine="$2" version="$3" source="$4" source_sha="$5"
  local extra="${6:-}" strip_mode="${7:---strip-unneeded}"
  local files bytes
  read -r files bytes <<<"$(tree_counts "$prefix")"
  {
    printf '{\n'
    printf '  "engine": "%s",\n' "$engine"
    printf '  "version": "%s",\n' "$version"
    printf '  "source": "%s",\n' "$source"
    printf '  "source_sha256": "%s",\n' "$source_sha"
    [[ -n "$extra" ]] && printf '%s\n' "$extra"
    printf '  "configure_args": %s,\n' "$(printf '%s\n' "${CONFIGURE_ARGS[@]:-}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().split()))')"
    printf '  "toolchain": {\n'
    printf '    "gcc": "%s",\n' "$(gcc -dumpversion 2>/dev/null || echo unknown)"
    printf '    "rustc": "%s",\n' "$(rustc --version 2>/dev/null | awk '{print $2}' || echo not-installed)"
    printf '    "cargo": "%s",\n' "$(cargo --version 2>/dev/null | awk '{print $2}' || echo not-installed)"
    printf '    "cmake": "%s",\n' "$(cmake --version 2>/dev/null | head -1 | awk '{print $3}' || echo not-installed)"
    printf '    "bison": "%s",\n' "$(bison --version 2>/dev/null | head -1 || echo not-installed)"
    printf '    "flex": "%s"\n' "$(flex --version 2>/dev/null | head -1 || echo not-installed)"
    printf '  },\n'
    printf '  "build_flags": "-O2 -g0",\n'
    printf '  "strip": "%s",\n' "$strip_mode"
    printf '  "prefix": "%s",\n' "$prefix"
    printf '  "installed_files": %s,\n' "$files"
    printf '  "installed_bytes": %s,\n' "$bytes"
    printf '  "built_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "reproducibility": "version + source sha256 + script + toolchain versions are reproducible; installed binary hashes are specific to this host and build"\n'
    printf '}\n'
  } > "$prefix/BUILD-INFO"
  python3 -m json.tool "$prefix/BUILD-INFO" >/dev/null
}

# copy_release_extra <prefix> <source_dir> <relative-path>...
copy_release_extra() {
  local prefix="$1" source_dir="$2"
  shift 2
  local relative target
  for relative in "$@"; do
    [[ -e "$source_dir/$relative" ]] || continue
    target="$prefix/${relative%%/*}"
    mkdir -p "$target"
    cp -a "$source_dir/$relative" "$prefix/$relative"
  done
}
