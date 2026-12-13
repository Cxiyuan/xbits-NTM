#!/usr/bin/env python3
"""Validate PCAP upload acceptance evidence without running an uploader."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

GIB = 1 << 30
MIB = 1 << 20
MAX_BACKLOG = 50 * GIB
MAX_SEGMENT = 2 * GIB


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--schema", type=Path)
    args = parser.parse_args()
    result: dict[str, Any] = json.loads(args.result.read_text(encoding="utf-8"))
    errors: list[str] = []

    if args.schema and not args.schema.is_file():
        errors.append("schema file is missing")
    if result.get("schema_version") != 1 or result.get("task") != "item-31":
        errors.append("schema_version/task mismatch")
    if result.get("scenario") != "pcap-upload-candidate":
        errors.append("scenario mismatch")
    scope = result.get("acceptance_scope")
    if scope not in {"external_network", "loopback_poc"}:
        errors.append("acceptance_scope must be external_network or loopback_poc")

    recording = result.get("recording", {})
    if recording.get("mode") != "triggered":
        errors.append("recording mode must be triggered")
    duration = recording.get("duration_seconds")
    if not isinstance(duration, int) or not 1 <= duration <= 600:
        errors.append("recording duration must be 1..600 seconds")
    byte_cap = recording.get("effective_byte_cap")
    if not isinstance(byte_cap, int) or not 1 <= byte_cap <= MAX_SEGMENT:
        errors.append("effective byte cap must be <= 2GiB")
    concurrency = recording.get("concurrency")
    if not isinstance(concurrency, int) or not 1 <= concurrency <= 2:
        errors.append("recording/upload concurrency must be <= 2")

    rates = result.get("rates", {})
    production = rates.get("production_mib_per_second")
    upload = rates.get("stable_upload_mib_per_second")
    if not isinstance(production, (int, float)) or production < 0:
        errors.append("production rate is missing")
    if not isinstance(upload, (int, float)) or upload < 0:
        errors.append("upload rate is missing")
    if isinstance(production, (int, float)) and isinstance(upload, (int, float)) and upload < production:
        errors.append(f"stable upload throughput {upload} MiB/s is below production rate {production} MiB/s")
    if not isinstance(rates.get("review_window_seconds"), int) or rates.get("review_window_seconds", 0) < 1:
        errors.append("review window is missing")

    backlog = result.get("backlog", {})
    slope = backlog.get("slope_bytes_per_second")
    if not isinstance(slope, (int, float)) or slope > 0:
        errors.append("backlog slope must be <= 0 over the review window")
    projected = backlog.get("projected_peak_bytes")
    if not isinstance(projected, int) or projected >= MAX_BACKLOG or projected >= int(MAX_BACKLOG * 0.90):
        errors.append("projected backlog must stay below 50GiB and the 90% watermark")

    evidence = result.get("evidence", {})
    if not isinstance(evidence.get("result"), str) or not evidence["result"]:
        errors.append("result evidence path is missing")
    if not isinstance(evidence.get("resources"), str) or not evidence["resources"]:
        errors.append("resource evidence path is missing")
    if scope == "external_network" and not evidence.get("external_egress_capacity"):
        errors.append("external network acceptance requires independent egress-capacity evidence")
    if scope == "loopback_poc" and not evidence.get("loopback_sink"):
        errors.append("loopback PoC acceptance requires loopback-sink evidence")

    cleanup = result.get("cleanup", {})
    for field in ("upload_confirmed", "writer_closed", "manifest_persisted"):
        if cleanup.get(field) is not True:
            errors.append(f"cleanup precondition {field} is not true")
    if cleanup.get("active_deleted") is not False:
        errors.append("active PCAP deletion is forbidden")
    if cleanup.get("unuploaded_deleted") is not False:
        errors.append("unuploaded PCAP deletion is forbidden")

    checks = result.get("checks")
    if not isinstance(checks, list) or len(checks) < 3 or any(check.get("status") != "PASS" for check in checks if isinstance(check, dict)):
        errors.append("acceptance checks are incomplete or not PASS")
    expected_status = "PASS" if scope == "external_network" else "PASS_POC"
    if result.get("status") != expected_status:
        errors.append(f"status must be {expected_status} for {scope}")
    serialized = json.dumps(result, sort_keys=True).lower()
    if "ens192" in serialized:
        errors.append("result references ens192")

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(
        f"PASS: {scope} U={upload} MiB/s >= R={production} MiB/s, "
        f"slope={slope} B/s, projected={projected / GIB:.1f} GiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
