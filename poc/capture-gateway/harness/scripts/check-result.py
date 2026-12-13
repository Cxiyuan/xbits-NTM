#!/usr/bin/env python3
"""Validate a capture-gateway harness result without third-party packages."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any


ALLOWED_FANOUT: dict[str, dict[str, int]] = {
    "real": {"suricata": 99, "zeek": 23, "ndpi": 24, "recorder": 25},
    "mock": {"suricata": 199, "zeek": 123, "ndpi": 124, "recorder": 125},
}


def fail(errors: list[str], message: str) -> None:
    errors.append(message)


def parse_timestamp(value: Any, field: str, errors: list[str]) -> None:
    if not isinstance(value, str):
        fail(errors, f"{field} must be an RFC3339 timestamp")
        return
    try:
        dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        fail(errors, f"{field} is not a valid RFC3339 timestamp")


def check_sequence(stream: dict[str, Any], name: str, errors: list[str]) -> dict[str, int]:
    sequence = stream.get("sequence")
    if not isinstance(sequence, dict):
        fail(errors, f"{name}.sequence is missing")
        return {}
    required = ("first", "last", "received", "missing", "duplicate", "truncated")
    values: dict[str, int] = {}
    for field in required:
        value = sequence.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            fail(errors, f"{name}.sequence.{field} must be a non-negative integer")
            continue
        values[field] = value
    if len(values) != len(required):
        return {}
    if values["last"] < values["first"]:
        fail(errors, f"{name}.sequence last is before first")
        return values
    expected = values["last"] - values["first"] + 1
    observed = expected - values["missing"] - values["duplicate"]
    if observed < 0:
        fail(errors, f"{name}.sequence missing+duplicate exceeds expected range")
    elif values["received"] != observed:
        fail(
            errors,
            f"{name}.sequence received={values['received']} but expected {observed}",
        )
    if values["missing"] != 0:
        fail(errors, f"{name}.sequence has {values['missing']} missing frames")
    if values["duplicate"] != 0:
        fail(errors, f"{name}.sequence has {values['duplicate']} duplicate frames")
    if values["truncated"] != 0:
        fail(errors, f"{name}.sequence has {values['truncated']} truncated frames")
    digest = sequence.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        fail(errors, f"{name}.sequence.sha256 must be 64 lowercase hex characters")
    return values


def validate(result: dict[str, Any], manifest: dict[str, Any] | None) -> list[str]:
    errors: list[str] = []
    if result.get("schema_version") != 1:
        fail(errors, "schema_version must be 1")
    if result.get("task") != "item-31":
        fail(errors, "task must be item-31")
    commit = result.get("commit")
    if not isinstance(commit, str) or len(commit) != 40:
        fail(errors, "commit must be a full 40-character SHA")
    parse_timestamp(result.get("started_at"), "started_at", errors)
    parse_timestamp(result.get("ended_at"), "ended_at", errors)

    network = result.get("network_policy")
    if not isinstance(network, dict):
        fail(errors, "network_policy is missing")
    else:
        if network.get("mode") != "isolated_veth":
            fail(errors, "network_policy.mode must be isolated_veth")
        if network.get("requires_ens192") is not False:
            fail(errors, "network_policy.requires_ens192 must be false")
        if network.get("live_host_interface") is not False:
            fail(errors, "network_policy.live_host_interface must be false")

    producer = result.get("producer")
    ingress = result.get("ingress")
    if not isinstance(producer, dict) or not isinstance(ingress, dict):
        fail(errors, "producer/ingress streams are missing")
        producer_values: dict[str, int] = {}
        ingress_values: dict[str, int] = {}
    else:
        producer_values = check_sequence(producer, "producer", errors)
        ingress_values = check_sequence(ingress, "ingress", errors)

    receivers = result.get("receivers")
    fanout_profile = result.get("fanout_profile")
    allowed: dict[str, int] = {}
    if fanout_profile not in ALLOWED_FANOUT:
        fail(errors, "fanout_profile must be either real or mock")
    else:
        allowed = ALLOWED_FANOUT[fanout_profile]
    if not isinstance(receivers, list) or len(receivers) < 3:
        fail(errors, "receivers must contain at least three independent feeds")
        receivers = []
    seen_feeds: set[str] = set()
    seen_fanouts: set[int] = set()
    receiver_values: list[dict[str, int]] = []
    for index, receiver in enumerate(receivers):
        if not isinstance(receiver, dict):
            fail(errors, f"receivers[{index}] must be an object")
            continue
        feed_id = receiver.get("feed_id")
        fanout_id = receiver.get("fanout_id")
        if not isinstance(feed_id, str) or not feed_id:
            fail(errors, f"receivers[{index}].feed_id is missing")
        elif feed_id in seen_feeds:
            fail(errors, f"duplicate receiver feed_id {feed_id}")
        else:
            seen_feeds.add(feed_id)
        if not isinstance(fanout_id, int) or isinstance(fanout_id, bool) or not 1 <= fanout_id <= 65535:
            fail(errors, f"receivers[{index}].fanout_id is invalid")
        elif fanout_id in seen_fanouts:
            fail(errors, f"duplicate receiver fanout_id {fanout_id}")
        else:
            seen_fanouts.add(fanout_id)
        if isinstance(feed_id, str) and fanout_profile in ALLOWED_FANOUT:
            expected = allowed.get(feed_id)
            if expected is None:
                fail(errors, f"receivers[{index}].feed_id {feed_id} is not in fanout profile {fanout_profile}")
            elif fanout_id != expected:
                fail(
                    errors,
                    f"receivers[{index}] {feed_id} fanout_id={fanout_id} but profile {fanout_profile} requires {expected}",
                )
        values = check_sequence(receiver, f"receivers[{index}]", errors)
        if values:
            receiver_values.append(values)

    if producer_values and ingress_values:
        for field in ("first", "last", "received"):
            if producer_values[field] != ingress_values[field]:
                fail(errors, f"producer and ingress {field} differ")
    if ingress_values:
        for index, values in enumerate(receiver_values):
            for field in ("first", "last", "received"):
                if values[field] != ingress_values[field]:
                    fail(errors, f"receivers[{index}] {field} does not match ingress")

    resources = result.get("resources")
    samples = resources.get("samples") if isinstance(resources, dict) else None
    if not isinstance(samples, list) or not samples:
        fail(errors, "resources.samples must contain at least one sample")
    else:
        for index, sample in enumerate(samples):
            if not isinstance(sample, dict):
                fail(errors, f"resources.samples[{index}] is not an object")
                continue
            for field in ("cpu_percent", "rss_bytes", "open_fds", "read_bytes", "write_bytes"):
                if not isinstance(sample.get(field), (int, float)) or isinstance(sample.get(field), bool):
                    fail(errors, f"resources.samples[{index}].{field} is missing")
            parse_timestamp(sample.get("timestamp"), f"resources.samples[{index}].timestamp", errors)

    evidence = result.get("evidence")
    if not isinstance(evidence, dict):
        fail(errors, "evidence is missing")
    else:
        for field in ("producer_capture", "result", "resources", "gateway_log"):
            if not isinstance(evidence.get(field), str) or not evidence[field]:
                fail(errors, f"evidence.{field} is missing")

    checks = result.get("checks")
    if not isinstance(checks, list) or len(checks) < 4:
        fail(errors, "checks must contain the independent acceptance checks")
    else:
        for index, check in enumerate(checks):
            if not isinstance(check, dict) or check.get("status") not in {"PASS", "FAIL", "UNKNOWN"}:
                fail(errors, f"checks[{index}] is invalid")
            elif check.get("status") != "PASS":
                fail(errors, f"checks[{index}] status is {check.get('status')}")

    if result.get("status") != "PASS":
        fail(errors, "overall status is not PASS")

    if manifest is not None:
        if result.get("fanout_profile") != manifest.get("fanout_profile"):
            fail(errors, "result fanout_profile does not match manifest")
        scenario = result.get("scenario")
        if not isinstance(scenario, dict):
            fail(errors, "scenario is missing")
        else:
            if scenario.get("name") != manifest.get("scenario"):
                fail(errors, "result scenario does not match manifest")
            producer_manifest = manifest.get("producer", {})
            if scenario.get("target_pps") != producer_manifest.get("target_pps"):
                fail(errors, "result target_pps does not match manifest")
            if scenario.get("duration_seconds") != producer_manifest.get("duration_seconds"):
                fail(errors, "result duration_seconds does not match manifest")

    evidence_text = json.dumps(evidence, sort_keys=True).lower() if isinstance(evidence, dict) else ""
    if "ens192" in evidence_text:
        fail(errors, "result evidence references ens192")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--schema", type=Path)
    args = parser.parse_args()

    result = json.loads(args.result.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8")) if args.manifest else None
    if args.schema and not args.schema.is_file():
        print(f"schema does not exist: {args.schema}", file=sys.stderr)
        return 1
    errors = validate(result, manifest)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    total = result["producer"]["sequence"]["received"]
    print(
        f"PASS: {result['scenario']['name']} {result['run_id']} "
        f"({total} independent frames, {len(result['receivers'])} receivers)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
