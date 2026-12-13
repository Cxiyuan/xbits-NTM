#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <pid> <output.jsonl> <duration-seconds> <interval-seconds>" >&2
  exit 2
fi

pid="$1"
output="$2"
duration="$3"
interval="$4"

if ! [[ "$pid" =~ ^[0-9]+$ && "$duration" =~ ^[0-9]+$ && "$interval" =~ ^[0-9]+$ ]]; then
  echo "pid, duration, and interval must be non-negative integers" >&2
  exit 2
fi
if (( duration < 1 || interval < 1 )); then
  echo "duration and interval must be at least 1 second" >&2
  exit 2
fi
if [[ ! -r "/proc/$pid/status" ]]; then
  echo "process not found or /proc/$pid/status is unreadable: $pid" >&2
  exit 2
fi

: > "$output"
end=$((SECONDS + duration))
while (( SECONDS < end )); do
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  read -r cpu rss_kib < <(ps -p "$pid" -o %cpu= -o rss= | awk '{print $1, $2}')
  read -r open_fds < <(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
  read_bytes="$(awk '/^read_bytes:/ {print $2}' "/proc/$pid/io" 2>/dev/null || echo 0)"
  write_bytes="$(awk '/^write_bytes:/ {print $2}' "/proc/$pid/io" 2>/dev/null || echo 0)"
  rss_bytes="$(awk -v kib="${rss_kib:-0}" 'BEGIN {printf "%.0f", kib * 1024}')"
  printf '{"timestamp":"%s","cpu_percent":%s,"rss_bytes":%s,"open_fds":%s,"read_bytes":%s,"write_bytes":%s}\n' \
    "$timestamp" "${cpu:-0}" "$rss_bytes" "${open_fds:-0}" "${read_bytes:-0}" "${write_bytes:-0}" >> "$output"
  sleep "$interval"
done
