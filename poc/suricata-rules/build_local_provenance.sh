#!/usr/bin/env bash

# Resolve the source identity recorded by build_local.sh. This file is sourced
# so the exact provenance rules can be exercised without requiring Docker or
# rule archives.
resolve_local_build_provenance() {
  local head_commit="${1:-}"
  local requested_source_commit="${2:-}"
  local allow_dirty="${3:-}"
  local dirty_status="${4:-}"
  local source_commit
  local source_tree_dirty="false"

  if [[ ! "$head_commit" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'error: HEAD commit must be a lowercase 40-hex SHA: %s\n' "$head_commit" >&2
    return 2
  fi
  if [[ "$allow_dirty" != "0" && "$allow_dirty" != "1" ]]; then
    printf 'error: allow-dirty must be 0 or 1: %s\n' "$allow_dirty" >&2
    return 2
  fi

  source_commit="$requested_source_commit"
  if [[ -z "$source_commit" ]]; then
    source_commit="$head_commit"
  fi
  if [[ ! "$source_commit" =~ ^[0-9a-f]{40}$ ]]; then
    printf 'error: source commit must be a lowercase 40-hex SHA: %s\n' "$source_commit" >&2
    return 2
  fi
  if [[ "$source_commit" != "$head_commit" && "$allow_dirty" != "1" ]]; then
    printf 'error: --source-commit differs from HEAD; pass --allow-dirty to record an explicit override\n' >&2
    return 2
  fi
  if [[ -n "$dirty_status" && "$allow_dirty" != "1" ]]; then
    printf 'error: working tree is dirty; commit changes or pass --allow-dirty (the manifest will record a dirty tree)\n' >&2
    return 2
  fi

  if [[ -n "$dirty_status" || "$source_commit" != "$head_commit" ]]; then
    source_tree_dirty="true"
  fi

  printf '%s\t%s\n' "$source_commit" "$source_tree_dirty"
}
