#!/usr/bin/env python3
"""Validate one local self-test run of the PoC measurement fixture.

This is test tooling, not part of the fixture. It checks that the fixture
received the frames a local veth sender produced, that the JSONL header and
samples carry the documented fields, that pps arithmetic matches the packets,
and that the low-rate run is reported as INCONCLUSIVE rather than as a pass or
a receive-path failure.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys


def fail(message: str) -> None:
    print(f"SELFTEST FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_jsonl(path: pathlib.Path) -> tuple[dict, list[dict]]:
    if not path.is_file():
        fail(f"stats file is missing: {path}")
    header: dict | None = None
    samples: list[dict] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            fail(f"{path}:{number}: invalid JSON: {exc}")
        if record.get("type") == "header":
            if header is not None:
                fail(f"{path}:{number}: duplicate header")
            header = record
        elif record.get("type") == "sample":
            samples.append(record)
        elif record.get("type") == "error":
            fail(f"{path}:{number}: fixture reported error: {record}")
    if header is None:
        fail(f"{path}: no JSONL header line")
    if not samples:
        fail(f"{path}: no samples")
    return header, samples


def validate_run(run_dir: pathlib.Path, instances: int, expected_pps: float) -> dict:
    header, samples = load_jsonl(run_dir / "fixture-stats.jsonl")
    problems: list[str] = []

    if header.get("banner") != "PoC measurement fixture, not the entry":
        problems.append("header banner is not the fixture banner")
    if header.get("instances") != instances:
        problems.append(f"header instances={header.get('instances')} != {instances}")
    expected_ids = list(range(1, instances + 1))
    if header.get("fanout_ids") != expected_ids:
        problems.append(
            f"header fanout_ids={header.get('fanout_ids')} != {expected_ids}"
        )
    if header.get("fanout_type") != "PACKET_FANOUT_HASH":
        problems.append("header fanout_type is not PACKET_FANOUT_HASH")
    if header.get("frame_size") != 2048:
        problems.append("header frame_size is not 2048")
    if header.get("block_size") != 1048576:
        problems.append("header block_size is not 1048576")
    if header.get("block_nr") != 32:
        problems.append("header block_nr is not 32")
    if header.get("snaplen") != 96:
        problems.append("header snaplen is not 96")
    if header.get("pcap_frame_len") != 60 or header.get("wire_frame_len") != 64:
        problems.append("header frame-length accounting is wrong")
    if header.get("cpuset") != "0-7":
        problems.append(f"header cpuset={header.get('cpuset')} != 0-7")
    if not header.get("commit") or not header.get("version"):
        problems.append("header is missing commit/version")
    if not header.get("memory_limit") or not header.get("cpu_quota"):
        problems.append("header is missing cgroup resource accounting")

    per_instance: dict[int, list[dict]] = {index: [] for index in expected_ids}
    for sample in samples:
        instance = sample.get("instance")
        if instance not in per_instance:
            problems.append(f"sample has unexpected instance {instance}")
            continue
        for field in (
            "rx_packets",
            "bytes",
            "tp_drops",
            "tp_freeze_q_cnt",
            "pps",
            "totals",
        ):
            if field not in sample:
                problems.append(f"sample instance {instance} is missing {field}")
        per_instance[instance].append(sample)

    steady_values: list[float] = []
    for instance, records in per_instance.items():
        steady = [
            record
            for record in records
            if expected_pps * 0.85 <= record.get("pps", 0) <= expected_pps * 1.15
        ]
        if len(steady) < 2:
            problems.append(
                f"instance {instance}: only {len(steady)} steady sample(s) near "
                f"{expected_pps:.0f} pps"
            )
            continue
        for record in steady:
            pps = record["pps"]
            if abs(pps - expected_pps) / expected_pps > 0.05:
                problems.append(
                    f"instance {instance}: steady pps {pps} is more than 5% "
                    f"away from {expected_pps:.0f}"
                )
        steady_average = sum(record["pps"] for record in steady) / len(steady)
        steady_values.append(steady_average)

        final_totals = records[-1]["totals"]
        expected_bytes = final_totals["rx_packets"] * header["pcap_frame_len"]
        if expected_bytes > 0:
            delta = abs(final_totals["bytes"] - expected_bytes) / expected_bytes
            if delta > 0.01:
                problems.append(
                    f"instance {instance}: cumulative bytes "
                    f"{final_totals['bytes']} != {expected_bytes} "
                    f"(captured length x packets)"
                )
        if final_totals["tp_drops"] != 0:
            problems.append(
                f"instance {instance}: {final_totals['tp_drops']} kernel drops at "
                "100 kpps"
            )
        if final_totals["tp_freeze_q_cnt"] != 0:
            problems.append(
                f"instance {instance}: {final_totals['tp_freeze_q_cnt']} frozen "
                "queues at 100 kpps"
            )

    stdout_log = (run_dir / "stdout.log").read_text(encoding="utf-8")
    first_line = stdout_log.splitlines()[0] if stdout_log else ""
    if first_line != "PoC measurement fixture, not the entry":
        problems.append("startup log first line is not the fixture banner")
    if "Scenario (a)" not in stdout_log or "Scenario (b)" not in stdout_log:
        problems.append("summary does not keep scenarios (a) and (b) separate")
    if "CPU budget matches documented 8 cores: yes" not in stdout_log:
        problems.append("summary does not confirm the 8-CPU budget")
    if instances == 1:
        if "NOT RUN: this run used --instances 1" not in stdout_log:
            problems.append("scenario (b) is not marked NOT RUN for a 1-instance run")
    if instances == 4:
        if "NOT RUN: this run used --instances 4" not in stdout_log:
            problems.append("scenario (a) is not marked NOT RUN for a 4-instance run")
    if "INCONCLUSIVE (arrival below target" not in stdout_log:
        problems.append(
            "a 100 kpps self-test must be INCONCLUSIVE on arrival, not a "
            "pass or a drop verdict"
        )
    if "verdict: PASS" in stdout_log or "verdict: FAIL" in stdout_log:
        problems.append("a 100 kpps self-test claimed a conclusion")

    if problems:
        for problem in problems:
            print(f"SELFTEST PROBLEM: {problem}", file=sys.stderr)
        fail(f"{len(problems)} validation problem(s) in {run_dir}")

    average = sum(steady_values) / len(steady_values) if steady_values else 0.0
    result = {
        "run_dir": str(run_dir),
        "instances": instances,
        "steady_pps_per_instance": round(average, 1),
        "samples": len(samples),
        "rx_packets": sum(
            records[-1]["totals"]["rx_packets"]
            for records in per_instance.values()
            if records
        ),
        "drops": sum(
            records[-1]["totals"]["tp_drops"]
            for records in per_instance.values()
            if records
        ),
    }
    print(json.dumps(result, sort_keys=True))
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=pathlib.Path)
    parser.add_argument("--instances", type=int, required=True)
    parser.add_argument("--expected-pps", type=float, required=True)
    parser.add_argument("--compare", type=pathlib.Path)
    args = parser.parse_args()

    first = validate_run(args.run_dir, args.instances, args.expected_pps)
    if args.compare is not None:
        second = validate_run(args.compare, args.instances, args.expected_pps)
        a = first["steady_pps_per_instance"]
        b = second["steady_pps_per_instance"]
        average = (a + b) / 2.0
        if average <= 0 or abs(a - b) / average > 0.02:
            fail(f"two-run steady pps differ by more than 2%: {a} vs {b}")
        print(
            f"SELFTEST OK: two runs agree: {a:.0f} pps vs {b:.0f} pps "
            f"({abs(a - b) / average * 100:.2f}% delta)"
        )
    else:
        print(f"SELFTEST OK: {args.run_dir} (instances={args.instances})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
