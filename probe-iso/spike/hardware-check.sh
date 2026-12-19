#!/usr/bin/env bash
# WP0 spike: pre-install hardware gate.
#
# Intended to run before subiquity partitions anything.  The owner minimum is
# >=16 logical CPUs, >=32 GiB RAM, >=200 GiB largest whole disk and >=2 usable
# physical NICs.  XBITS_SPIKE_* overrides exist only so the checks can be
# exercised in CI/development without the target hardware.
set -euo pipefail

MIN_CPUS="${XBITS_MIN_CPUS:-16}"
MIN_MEM_GIB="${XBITS_MIN_MEM_GIB:-32}"
MIN_DISK_GIB="${XBITS_MIN_DISK_GIB:-200}"
MIN_NICS="${XBITS_MIN_NICS:-2}"
JSON=0
if [ "${1:-}" = "--json" ]; then
    JSON=1
fi

failures=()
notes=()

arch="$(uname -m)"
if [ "$arch" != "x86_64" ] && [ "$arch" != "amd64" ]; then
    failures+=("architecture is $arch, expected x86_64")
fi

cpus="${XBITS_SPIKE_CPUS:-$(nproc)}"
if ! printf '%s' "$cpus" | grep -Eq '^[0-9]+$' || [ "$cpus" -lt "$MIN_CPUS" ]; then
    failures+=("CPU cores $cpus < required $MIN_CPUS")
fi

if [ -n "${XBITS_SPIKE_MEM_GIB:-}" ]; then
    mem_gib="$XBITS_SPIKE_MEM_GIB"
else
    mem_kib="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    mem_gib=$((mem_kib / 1024 / 1024))
fi
if ! printf '%s' "$mem_gib" | grep -Eq '^[0-9]+$' || [ "$mem_gib" -lt "$MIN_MEM_GIB" ]; then
    failures+=("RAM ${mem_gib} GiB < required ${MIN_MEM_GIB} GiB")
fi

if [ -n "${XBITS_SPIKE_DISK_GIB:-}" ]; then
    disk_gib="$XBITS_SPIKE_DISK_GIB"
    disk_name="${XBITS_SPIKE_DISK_NAME:-spike}"
else
    disk_name="none"
    disk_gib=0
    while read -r found_name found_gib; do
        disk_name="$found_name"
        disk_gib="$found_gib"
    done < <(
        lsblk -bdno NAME,SIZE,TYPE 2>/dev/null |
            awk '$3 == "disk" { if ($2 > max) { max = $2; name = $1 } }
                 END { if (name != "") printf "%s %d\n", name, int(max / 1024 / 1024 / 1024) }'
    )
fi
if [ "$disk_gib" -lt "$MIN_DISK_GIB" ]; then
    failures+=("largest disk ${disk_name} ${disk_gib} GiB < required ${MIN_DISK_GIB} GiB")
fi

nics=()
if [ -n "${XBITS_SPIKE_NICS:-}" ]; then
    # Comma or space separated fake names for tests.
    IFS=', ' read -r -a nics <<<"$XBITS_SPIKE_NICS"
else
    for candidate in /sys/class/net/*; do
        name="$(basename "$candidate")"
        case "$name" in
            lo|docker*|veth*|br-*|virbr*|tun*|tap*|bonding_masters) continue ;;
        esac
        [ "$(cat "$candidate/type" 2>/dev/null || echo 0)" = "1" ] || continue
        nics+=("$name")
    done
fi
nic_count="${#nics[@]}"
if [ "$nic_count" -lt "$MIN_NICS" ]; then
    failures+=("physical NIC count $nic_count < required $MIN_NICS")
fi
if [ "$nic_count" -gt 2 ]; then
    notes+=("more than two NICs present; the installer must ask which two to use")
fi

if [ "$JSON" -eq 1 ]; then
    python3 - "$arch" "$cpus" "$mem_gib" "$disk_name" "$disk_gib" \
        "$nic_count" "${nics[*]:-}" "${failures[*]:-}" "${notes[*]:-}" <<'PY'
import json
import sys

arch, cpus, mem, disk_name, disk_gib, nic_count, nics, failures, notes = sys.argv[1:10]
print(
    json.dumps(
        {
            "status": "pass" if not failures else "fail",
            "architecture": arch,
            "cpu_cores": int(cpus),
            "memory_gib": int(mem),
            "largest_disk": {"name": disk_name, "size_gib": int(disk_gib)},
            "physical_nics": nics.split() if nics else [],
            "nic_count": int(nic_count),
            "failures": failures.split("; ") if failures else [],
            "notes": notes.split("; ") if notes else [],
        },
        indent=2,
        sort_keys=True,
    )
)
PY
else
    printf 'xbits hardware gate\n'
    printf '  architecture: %s\n' "$arch"
    printf '  CPU cores:    %s (min %s)\n' "$cpus" "$MIN_CPUS"
    printf '  RAM:          %s GiB (min %s)\n' "$mem_gib" "$MIN_MEM_GIB"
    printf '  largest disk: %s %s GiB (min %s)\n' "$disk_name" "$disk_gib" "$MIN_DISK_GIB"
    printf '  NICs:         %s (min %s): %s\n' "$nic_count" "$MIN_NICS" "${nics[*]:-none}"
    for note in "${notes[@]:-}"; do
        [ -n "$note" ] && printf '  note: %s\n' "$note"
    done
    if [ "${#failures[@]}" -ne 0 ]; then
        for failure in "${failures[@]}"; do
            printf 'FAIL %s\n' "$failure" >&2
        done
        printf 'hardware gate failed; no disk changes were made\n' >&2
        exit 1
    fi
    printf 'hardware gate passed\n'
fi
