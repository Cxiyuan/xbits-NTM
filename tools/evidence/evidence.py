#!/usr/bin/env python3
"""Create, seal and verify a self-contained PoC evidence bundle.

Subcommands
-----------
init    create the fixed directory layout and a manifest skeleton
seal    inventory every file, write SHA256SUMS and VERDICT.md, optionally tar
verify  check the manifest, required files, JSONL samples, pcap samples and
        every SHA-256; optionally require a specific overall verdict

The bundle is intentionally plain files.  A tester can inspect it without any
tool from this repository, and the SHA256SUMS file is the root of trust.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.pcap import pcap_info, sha256_file  # noqa: E402

SCHEMA_VERSION = 1
REQUIRED_DIRS = (
    "commands",
    "stats",
    "resources",
    "pcaps",
    "environment",
    "artifacts",
)
REQUIRED_FILES = (
    "manifest.json",
    "SHA256SUMS",
    "VERDICT.md",
    "environment/environment.json",
    "stats/stats.jsonl",
    "resources/resources.jsonl",
    "commands/commands.jsonl",
)
REQUIRED_CHECKS = (
    "traffic-imix-arrival",
    "traffic-64b-arrival",
    "capture-imix-zero-loss",
    "capture-64b-drop",
    "isolation-consumer-exit",
    "isolation-consumer-hang",
    "isolation-consumer-slow",
    "resource-limits",
)
TRAFFIC_CHECKS = ("traffic-imix-arrival", "traffic-64b-arrival")

CHECK_DESCRIPTIONS = {
    "traffic-imix-arrival": "IMIX target is actually offered at the requested pps/bps (arrival check table).",
    "traffic-64b-arrival": "64-byte target is actually offered at 1,488,095 pps (arrival check table).",
    "capture-imix-zero-loss": "IMIX 1 Gbps run has zero target-layer loss for the whole window.",
    "capture-64b-drop": "64-byte run has target-layer loss <= 0.1% for the whole window.",
    "isolation-consumer-exit": "Fault A: one consumer exits; the other two stay continuous with no drops.",
    "isolation-consumer-hang": "Fault B: one consumer is SIGSTOPped; the other two stay continuous and memory is stable.",
    "isolation-consumer-slow": "Fault C: one consumer is CPU-throttled; backpressure stays local to that consumer.",
    "resource-limits": "The run stays inside 8 CPU / 16 GiB memory / 200 GiB loop disk and records the used limits.",
}
SHA256_LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")

KNOWN_BUNDLE_FILES = {
    "manifest.json",
    "README.md",
    "CHECKLIST.md",
    "VERDICT.md",
    "SHA256SUMS",
}
KNOWN_BUNDLE_DIRS = {
    "environment": {"environment.json"},
    "commands": {"commands.jsonl", "commands.schema.md"},
    "stats": {"stats.jsonl", "stats.schema.md"},
    "resources": {"resources.jsonl", "resources.schema.md"},
    "pcaps": {"README.md"},
    "artifacts": set(),
}


def is_known_bundle_entry(relative: str) -> bool:
    parts = Path(relative).parts
    if len(parts) == 1:
        return parts[0] in KNOWN_BUNDLE_FILES or parts[0] in KNOWN_BUNDLE_DIRS
    if len(parts) == 2 and parts[0] in KNOWN_BUNDLE_DIRS:
        if parts[1] in KNOWN_BUNDLE_DIRS[parts[0]]:
            return True
        if parts[0] == "stats" and parts[1].startswith("arrival-") and parts[1].endswith(".json"):
            return True
        return False
    return False


def unknown_bundle_entries(directory: Path) -> list[str]:
    if not directory.exists():
        return []
    return sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.name not in {"", "."} and not is_known_bundle_entry(
            path.relative_to(directory).as_posix()
        )
    )

STATS_SCHEMA_MD = """# stats/stats.jsonl 字段

每行一个 JSON 对象，必须含 `ts`（UTC ISO-8601）。建议字段：

```json
{
  "ts": "<ISO-8601>",
  "monotonic_s": 0.0,
  "stage": "sample",
  "iface": "<interface>",
  "proc_net_dev": {
    "rx_packets": 0,
    "rx_bytes": 0,
    "rx_drop": 0,
    "tx_packets": 0,
    "tx_bytes": 0
  },
  "softnet": {
    "processed": 0,
    "dropped": 0,
    "time_squeeze": 0
  },
  "ss_drop_sum": 0,
  "packet_sockets": 0,
  "consumer": {
    "A": {"tp_packets": 0, "tp_drops": 0},
    "B": {"tp_packets": 0, "tp_drops": 0},
    "C": {"tp_packets": 0, "tp_drops": 0}
  }
}
```

约定：`tp_packets`/`tp_drops` 来自 consumer 的 `PACKET_STATISTICS`；没有插桩时用 `ss` 的 `skmem d`
和 `/proc/net/packet` 兜底，并在 evidence 字段说明来源。
"""

RESOURCES_SCHEMA_MD = """# resources/resources.jsonl 字段

`tools/evidence/sampler.py` 直接生成。每行一个 JSON 对象，必须含 `ts`（UTC ISO-8601）。

```json
{
  "ts": "<ISO-8601>",
  "monotonic_s": 0.0,
  "label": "<run label>",
  "interfaces": {
    "<iface>": {
      "rx_packets": 0,
      "rx_bytes": 0,
      "rx_drop": 0,
      "tx_packets": 0,
      "tx_bytes": 0
    }
  },
  "softnet": {"processed": 0, "dropped": 0, "time_squeeze": 0},
  "packet_sockets": [],
  "ss": {"available": true, "drop_sum": 0, "entries": []},
  "tc": {},
  "processes": {
    "<pid>": {
      "state": "S",
      "utime_ticks": 0,
      "stime_ticks": 0,
      "rss_pages": 0,
      "VmRSS": "0 kB",
      "Threads": "1"
    }
  },
  "cgroups": {
    "<cgroup path>": {
      "cpu_usage_usec": 0,
      "cpu_nr_throttled": 0,
      "cpu_throttled_usec": 0,
      "memory_current": 0,
      "memory_max": 0
    }
  }
}
```
"""

COMMANDS_SCHEMA_MD = """# commands/commands.jsonl 字段

每行一个 JSON 对象，必须含 `ts`（UTC ISO-8601）、`exit_code`，以及 `argv` 或 `command` 至少一个。

```json
{
  "ts": "<ISO-8601>",
  "kind": "arrival-check | warmup | fault-injection | sampler | other",
  "argv": ["python3", "tools/traffic/arrival_check.py", "..."],
  "command": "<optional shell command>",
  "exit_code": 0,
  "timed_out": false,
  "log": "tcpreplay.log",
  "note": "<optional>"
}
```

日志文件必须真实存在，并被 `SHA256SUMS` 覆盖。
"""

PCAPS_README_MD = """# 抓包样本要求

- 至少一个真实 `pcap` 或 `pcapng`，不是伪造/空文件。
- 建议保留头尾片段和一个完整短窗口；单文件 <= 2 GiB。
- 文件名包含方向/位置，例如 `capture-head.pcapng`、`capture-tail.pcapng`。
- `seal` 会重新解析并记录 `format`、`packets`、`min_len`、`max_len`、`avg_len`、`sha256`。
- 公开仓库不提交抓包样本；证据目录只在本机/受控存储保存。贴 PR 时只贴聚合结果。
"""


def generate_checklist_md() -> str:
    lines = [
        "# 证据清单",
        "",
        "每个检查必须填写 `target`、`measured`、`verdict`、`evidence`。"
        "`verdict` 只能是 `pass`、`fail`、`not_run`。",
        "总体 verdict 规则：任一 fail -> fail；否则任一 not_run/缺失 -> incomplete；全部 pass -> pass。",
        "",
        "| id | 目标 | 实测 | verdict | evidence |",
        "|---|---|---|---|---|",
    ]
    for check_id in REQUIRED_CHECKS:
        lines.append(
            f"| {check_id} | {CHECK_DESCRIPTIONS[check_id]} |  | not_run |  |"
        )
    lines.extend(
        [
            "",
            "补充：`known_gaps` 写未验证项；`contract_pending` 写必须等接口 v0.2 才能定的项。",
            "",
        ]
    )
    return "\n".join(lines)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def is_sha256(value: str | None) -> bool:
    return bool(value and re.fullmatch(r"[0-9a-f]{64}", value))


def is_commit(value: str | None) -> bool:
    return bool(value and re.fullmatch(r"[0-9a-f]{40}", value))


def run_capture(argv: list[str], timeout: float = 10.0) -> str:
    try:
        result = subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (result.stdout or "").strip()


def read_text(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def cgroup_facts() -> dict[str, Any]:
    cgroup_path = "/sys/fs/cgroup"
    try:
        for line in read_text("/proc/self/cgroup").splitlines():
            if line.startswith("0::"):
                relative = line[3:].strip("/")
                if relative:
                    cgroup_path = str(Path("/sys/fs/cgroup") / relative)
                break
    except OSError:
        pass

    def value(name: str) -> str | None:
        text = read_text(Path(cgroup_path) / name)
        return text or None

    return {
        "path": cgroup_path,
        "cpu_max": value("cpu.max"),
        "memory_max": value("memory.max"),
        "memory_current": value("memory.current"),
        "pids_max": value("pids.max"),
    }


def environment_facts(
    *,
    machine: str | None = None,
    cpu_limit: str = "8",
    mem_limit: str = "16G",
    disk: str = "200G loop",
    interfaces: str | None = None,
    filter_text: str = "unset (contract v0.2 pending)",
    namespace: str | None = None,
) -> dict[str, Any]:
    os_release: dict[str, str] = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            os_release[key] = value.strip().strip('"')
    meminfo = read_text("/proc/meminfo")
    memory_total_kib = None
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            try:
                memory_total_kib = int(line.split()[1])
            except (IndexError, ValueError):
                pass
            break
    return {
        "machine": machine or platform.node(),
        "os": os_release.get("PRETTY_NAME", ""),
        "os_id": os_release.get("ID", ""),
        "os_version": os_release.get("VERSION_ID", ""),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "memory_total_kib": memory_total_kib,
        "cgroup": cgroup_facts(),
        "poc_limits": {"cpu": cpu_limit, "memory": mem_limit, "disk": disk},
        "interfaces": (interfaces if interfaces is not None else run_capture(["ip", "-br", "link"])),
        "namespace": namespace,
        "filter": filter_text,
    }


def default_checks() -> list[dict[str, str]]:
    return [
        {
            "id": check_id,
            "description": CHECK_DESCRIPTIONS[check_id],
            "target": "",
            "measured": "",
            "verdict": "not_run",
            "evidence": "",
        }
        for check_id in REQUIRED_CHECKS
    ]


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
    ):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise ValueError(f"{path}:{line_number}: JSONL record is not an object")
        records.append(value)
    return records


def compute_verdict(checks: list[dict[str, Any]]) -> str:
    if not checks:
        return "incomplete"
    verdicts = [str(check.get("verdict", "not_run")) for check in checks]
    if any(verdict == "fail" for verdict in verdicts):
        return "fail"
    if any(verdict != "pass" for verdict in verdicts):
        return "incomplete"
    return "pass"


def normalize_check(check: dict[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(check, dict):
        raise ValueError(f"checks[{index}] is not an object")
    check_id = str(check.get("id", "")).strip()
    if not check_id:
        raise ValueError(f"checks[{index}] has no id")
    verdict = str(check.get("verdict", "not_run")).strip()
    if verdict not in {"pass", "fail", "not_run"}:
        raise ValueError(f"checks[{index}] has invalid verdict {verdict!r}")
    normalized = {
        "id": check_id,
        "description": str(check.get("description", "")),
        "target": str(check.get("target", "")),
        "measured": str(check.get("measured", "")),
        "verdict": verdict,
        "evidence": str(check.get("evidence", "")),
    }
    for key in ("notes", "owner"):
        if key in check:
            normalized[key] = str(check[key])
    return normalized


def generate_verdict_md(manifest: dict[str, Any]) -> str:
    env = manifest.get("environment", {})
    artifact = manifest.get("artifact", {})
    window = manifest.get("window", {})
    lines = [
        f"# PoC evidence: {manifest.get('run_id', '')}",
        "",
        f"**Verdict: `{manifest.get('verdict', 'incomplete')}`**",
        "",
        "## Run",
        "",
        "| field | value |",
        "|---|---|",
        f"| run-id | `{manifest.get('run_id', '')}` |",
        f"| repository | `{manifest.get('repo', '')}` |",
        f"| commit | `{manifest.get('commit', '')}` |",
        f"| operator | `{manifest.get('operator', '')}` |",
        f"| purpose | {manifest.get('purpose', '')} |",
        f"| artifact | `{artifact.get('name', '')}` digest `{artifact.get('digest', '')}` |",
        f"| window | {window.get('started_at', '')} .. {window.get('ended_at', '')} |",
        f"| sealed at | {manifest.get('sealed_at', '')} |",
        "",
        "## Environment",
        "",
        "| field | value |",
        "|---|---|",
        f"| machine | `{env.get('machine', '')}` |",
        f"| OS | {env.get('os', '')} |",
        f"| kernel | `{env.get('kernel', '')}` |",
        f"| arch / cpus | `{env.get('arch', '')}` / `{env.get('cpu_count', '')}` |",
        f"| cgroup | `{env.get('cgroup', {}).get('path', '')}` |",
        f"| cpu.max | `{env.get('cgroup', {}).get('cpu_max', '')}` |",
        f"| memory.max | `{env.get('cgroup', {}).get('memory_max', '')}` |",
        f"| PoC limits | {json.dumps(env.get('poc_limits', {}), sort_keys=True)} |",
        f"| interfaces | `{env.get('interfaces', '')}` |",
        f"| namespace | `{env.get('namespace', '')}` |",
        f"| filter | {env.get('filter', '')} |",
        "",
        "## Required checks",
        "",
        "| check | verdict | target | measured | evidence |",
        "|---|---|---|---|---|",
    ]
    for check in manifest.get("checks", []):
        lines.append(
            "| {id} | {verdict} | {target} | {measured} | {evidence} |".format(
                id=check.get("id", ""),
                verdict=check.get("verdict", ""),
                target=str(check.get("target", "")).replace("|", "\\|"),
                measured=str(check.get("measured", "")).replace("|", "\\|"),
                evidence=str(check.get("evidence", "")).replace("|", "\\|"),
            )
        )
    lines.extend(["", "## Known gaps", ""])
    gaps = manifest.get("known_gaps", [])
    lines.extend([f"- {gap}" for gap in gaps] or ["- none recorded"])
    lines.extend(["", "## Contract pending", ""])
    pending = manifest.get("contract_pending", [])
    lines.extend([f"- {item}" for item in pending] or ["- none recorded"])
    lines.extend(
        [
            "",
            "## How to re-check",
            "",
            "```sh",
            f"python3 tools/evidence/evidence.py verify --dir {shlex.quote(str(manifest.get('run_id', '')))} --require-verdict {manifest.get('verdict', 'incomplete')}",
            "sha256sum -c SHA256SUMS",
            "```",
            "",
            "The `SHA256SUMS` file covers every file in this bundle except itself.",
            "",
        ]
    )
    return "\n".join(lines)


def cmd_init(args: argparse.Namespace) -> int:
    directory = Path(args.dir)
    if directory.exists() and any(directory.iterdir()):
        if args.clear:
            if not (directory / "manifest.json").is_file():
                raise SystemExit(
                    "--clear refuses a directory without manifest.json; "
                    "refusing to delete an arbitrary path"
                )
            shutil.rmtree(directory)
        elif args.force:
            unknown = unknown_bundle_entries(directory)
            if unknown:
                raise SystemExit(
                    "init --force refuses unknown entries (use --clear to remove them): "
                    + ", ".join(unknown)
                )
        else:
            raise SystemExit(
                f"evidence directory is not empty: {directory} "
                "(use --force for a known bundle or --clear to remove it)"
            )
    for name in REQUIRED_DIRS:
        (directory / name).mkdir(parents=True, exist_ok=True)

    if not is_commit(args.commit):
        raise SystemExit("--commit must be a full 40-character lowercase git SHA")
    now = args.started_at or utc_now()
    if parse_iso(now) is None:
        raise SystemExit("--started-at must be an ISO-8601 timestamp")

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "run_id": args.run_id or directory.name,
        "created_at": utc_now(),
        "sealed_at": None,
        "operator": args.operator,
        "purpose": args.purpose,
        "repo": args.repo,
        "commit": args.commit,
        "artifact": {
            "name": args.artifact_name,
            "digest": args.artifact_digest,
            "sha256": args.artifact_sha256,
            "note": args.artifact_note,
        },
        "environment": environment_facts(
            machine=args.machine,
            cpu_limit=args.cpu_limit,
            mem_limit=args.mem_limit,
            disk=args.disk,
            interfaces=args.interfaces,
            filter_text=args.filter,
            namespace=args.namespace,
        ),
        "window": {
            "started_at": now,
            "ended_at": args.ended_at,
            "seconds": None,
            "ended_at_source": "operator" if args.ended_at else "unset",
        },
        "stats": {"file": "stats/stats.jsonl", "samples": 0, "interval_s": args.sample_interval},
        "resources": {"file": "resources/resources.jsonl", "samples": 0, "interval_s": args.sample_interval},
        "commands": {"file": "commands/commands.jsonl"},
        "pcaps": [],
        "checks": default_checks(),
        "known_gaps": args.known_gap or [],
        "contract_pending": args.contract_pending or [],
        "files": [],
        "file_count": 0,
        "total_bytes": 0,
        "inventory_sha256": None,
        "verdict": "incomplete",
    }
    write_json(directory / "manifest.json", manifest)
    write_json(directory / "environment" / "environment.json", manifest["environment"])
    write_jsonl(
        directory / "stats" / "stats.jsonl",
        [],
    )
    write_jsonl(directory / "resources" / "resources.jsonl", [])
    write_jsonl(
        directory / "commands" / "commands.jsonl",
        [
            {
                "ts": utc_now(),
                "kind": "init",
                "argv": sys.argv,
                "command": shlex.join([sys.executable, *sys.argv]),
                "exit_code": 0,
                "note": "created evidence bundle skeleton",
            }
        ],
    )
    (directory / "pcaps" / "README.md").write_text(PCAPS_README_MD, encoding="utf-8")
    (directory / "stats" / "stats.schema.md").write_text(
        STATS_SCHEMA_MD, encoding="utf-8"
    )
    (directory / "resources" / "resources.schema.md").write_text(
        RESOURCES_SCHEMA_MD, encoding="utf-8"
    )
    (directory / "commands" / "commands.schema.md").write_text(
        COMMANDS_SCHEMA_MD, encoding="utf-8"
    )
    (directory / "CHECKLIST.md").write_text(generate_checklist_md(), encoding="utf-8")
    (directory / "VERDICT.md").write_text(
        "# Not sealed\n\nRun `python3 tools/evidence/evidence.py seal --dir "
        f"{shlex.quote(str(directory))}` after filling the checks and samples.\n",
        encoding="utf-8",
    )
    (directory / "README.md").write_text(
        f"# Evidence bundle {manifest['run_id']}\n\n"
        "Layout (fixed):\n\n"
        "- `manifest.json` - run metadata, required checks and verdict\n"
        "- `CHECKLIST.md` - required checks and verdict rules\n"
        "- `environment/` - machine, kernel, cgroup, interface and filter facts\n"
        "- `commands/` - exact commands and exit codes actually executed\n"
        "- `stats/` - timestamped JSONL samples and field schema\n"
        "- `resources/` - timestamped CPU/memory/per-socket samples and field schema\n"
        "- `pcaps/` - at least one real pcap/pcapng sample\n"
        "- `artifacts/` - build artifact used by the run, if any\n"
        "- `SHA256SUMS` and `VERDICT.md` - created by `seal`\n\n"
        "Fill every required check in `manifest.json` (`pass`, `fail` or "
        "`not_run`), keep evidence paths relative to this directory, then run "
        "`seal`.\n",
        encoding="utf-8",
    )
    print(f"initialized evidence bundle: {directory}")
    print("next: fill stats/resources/commands/pcaps and manifest checks, then seal")
    return 0


def inventory(directory: Path, *, exclude_manifest: bool = False) -> list[dict[str, Any]]:
    """Return hashes of files in the bundle.

    SHA256SUMS is always excluded because it cannot hash itself.  The manifest
    excludes itself when recording ``manifest.files``; SHA256SUMS still covers
    manifest.json, so the file list inside the manifest is not self-referential.
    """
    files: list[dict[str, Any]] = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(directory).as_posix()
        if relative in {"SHA256SUMS", "manifest.json"} and (
            relative == "SHA256SUMS" or exclude_manifest
        ):
            continue
        if path.is_symlink():
            raise SystemExit(f"symlinks are not allowed in an evidence bundle: {relative}")
        files.append(
            {
                "path": relative,
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return files


def write_sha256sums(directory: Path, files: list[dict[str, Any]]) -> str:
    lines = [f"{item['sha256']}  {item['path']}" for item in files]
    text = "\n".join(lines) + ("\n" if lines else "")
    (directory / "SHA256SUMS").write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_arrival_evidence(directory: Path) -> tuple[dict[str, tuple[str, dict[str, Any]]], list[str]]:
    arrivals: dict[str, tuple[str, dict[str, Any]]] = {}
    errors: list[str] = []
    for path in sorted((directory / "stats").glob("arrival-*.json")):
        relative = path.relative_to(directory).as_posix()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{relative}: cannot parse arrival evidence: {exc}")
            continue
        if not isinstance(data, dict) or data.get("kind") != "arrival-check":
            errors.append(f"{relative}: not an arrival-check document")
            continue
        check_id = data.get("check_id")
        if not isinstance(check_id, str) or not check_id:
            errors.append(f"{relative}: missing check_id")
            continue
        if check_id in arrivals:
            errors.append(f"{relative}: duplicate arrival evidence for {check_id}")
            continue
        arrivals[check_id] = (relative, data)
    return arrivals, errors


ALLOW_FLAGS = {
    "allow_missing_socket_drops": "allow-missing-socket-drops",
    "allow_missing_interface_drops": "allow-missing-interface-drops",
    "allow_missing_softnet": "allow-missing-softnet",
    "allow_missing_tc": "allow-missing-tc",
    "allow_missing_ethtool": "allow-missing-ethtool",
}


def command_flag_present(commands: list[dict[str, Any]], flag: str) -> bool:
    normalized = flag.replace("_", "-").lstrip("-")
    for record in commands:
        argv = record.get("argv")
        if isinstance(argv, list):
            tokens = [str(token) for token in argv]
        else:
            command = record.get("command")
            tokens = shlex.split(command) if isinstance(command, str) else []
        for token in tokens:
            token = token.replace("_", "-").lstrip("-")
            if token == normalized or token.startswith(normalized + "="):
                return True
    return False


def validate_arrival_evidence(check_id: str, data: dict[str, Any], commands: list[dict[str, Any]] | None = None) -> list[str]:
    from tools.traffic.arrival_check import evaluate

    errors: list[str] = []
    if data.get("kind") != "arrival-check":
        errors.append("kind must be arrival-check")
    if data.get("check_id") != check_id:
        errors.append(f"check_id must be {check_id}")
    verdict = data.get("verdict")
    if verdict not in {"pass", "fail", "incomplete"}:
        errors.append(f"invalid verdict {verdict!r}")
    measured = data.get("measured")
    target = data.get("target")
    delta = data.get("delta")
    parsed = data.get("parsed")
    if not isinstance(measured, dict):
        errors.append("measured must be an object")
        measured = {}
    if not isinstance(target, dict):
        errors.append("target must be an object")
        target = {}
    if not isinstance(delta, dict):
        errors.append("delta must be an object")
        delta = {}
    if not isinstance(parsed, dict):
        errors.append("parsed must be an object")
        parsed = {}
    def strict_number(value: Any, field: str, *, positive: bool = False) -> None:
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
            errors.append(f"{field} must be a finite number")
            return
        if positive and value <= 0:
            errors.append(f"{field} must be positive")
        elif value < 0:
            errors.append(f"{field} must be non-negative")

    for key in ("rx_pps", "target_pps", "rx_pcap_bps", "target_pcap_bps", "observed_drops", "window_s"):
        strict_number(measured.get(key), f"measured.{key}")
    for key in (
        "allow_missing_socket_drops", "allow_missing_interface_drops",
        "allow_missing_softnet", "allow_missing_tc", "allow_missing_ethtool",
        "ignore_softnet",
    ):
        if not isinstance(target.get(key), bool):
            errors.append(f"target.{key} must be a real boolean")
    if commands is not None:
        for key, flag in ALLOW_FLAGS.items():
            if target.get(key) is not True and target.get(key) is not False:
                continue
            present = command_flag_present(commands, flag)
            if target.get(key) is True and not present:
                errors.append(f"target.{key}=true but commands.jsonl has no --{flag}")
            if target.get(key) is False and present:
                errors.append(f"target.{key}=false but commands.jsonl contains --{flag}")
    if target.get("criterion") not in {"zero_loss", "loss_0.1pct"}:
        errors.append(f"target.criterion must be zero_loss or loss_0.1pct, got {target.get('criterion')!r}")
    for key in ("pps", "pcap_bps"):
        strict_number(target.get(key), f"target.{key}", positive=True)
    for key in ("tolerance_pct", "byte_tolerance_pct", "allow_drop_pct"):
        strict_number(target.get(key), f"target.{key}")
    if not isinstance(target.get("allow_sender_failures"), int) or isinstance(target.get("allow_sender_failures"), bool) or target["allow_sender_failures"] < 0:
        errors.append("target.allow_sender_failures must be a non-negative integer")
    if not isinstance(data.get("exit_code"), int) or isinstance(data.get("exit_code"), bool):
        errors.append("exit_code must be a real integer")
    if not isinstance(data.get("timed_out"), bool):
        errors.append("timed_out must be a real boolean")
    if not isinstance(data.get("window"), dict):
        errors.append("window must be an object")
    else:
        strict_number(data["window"].get("seconds"), "window.seconds")
    delta_dev = delta.get("proc_net_dev")
    if not isinstance(delta_dev, dict):
        errors.append("delta.proc_net_dev must be an object")
    else:
        strict_number(delta_dev.get("rx_pps"), "delta.proc_net_dev.rx_pps")
        strict_number(delta_dev.get("rx_pcap_bps"), "delta.proc_net_dev.rx_pcap_bps")
    if not isinstance(data.get("measured_text"), str) or not data["measured_text"]:
        errors.append("measured_text must be a non-empty string")
    checks = data.get("checks")
    if not isinstance(checks, dict):
        errors.append("checks must be an object")
        checks = {}
    required = ("sender_ok", "pps_ok", "bytes_ok", "drops_ok", "exit_ok", "socket_drops_ok")
    for key in required:
        if not isinstance(checks.get(key), bool):
            errors.append(f"checks.{key} must be a boolean")
    if errors:
        return errors

    try:
        computed = evaluate(
            parsed,
            delta,
            pps=float(target["pps"]),
            pcap_bps=float(target["pcap_bps"]),
            tolerance_pct=float(target["tolerance_pct"]),
            byte_tolerance_pct=float(target["byte_tolerance_pct"]),
            allow_drop_pct=float(target["allow_drop_pct"]),
            ignore_softnet=target["ignore_softnet"],
            allow_missing_socket_drops=target["allow_missing_socket_drops"],
            allow_missing_interface_drops=target["allow_missing_interface_drops"],
            allow_missing_softnet=target["allow_missing_softnet"],
            allow_missing_tc=target["allow_missing_tc"],
            allow_missing_ethtool=target["allow_missing_ethtool"],
            criterion=target["criterion"],
            allow_sender_failures=target["allow_sender_failures"],
            exit_code=data["exit_code"],
            timed_out=data["timed_out"],
        )
    except (TypeError, ValueError, KeyError) as exc:
        errors.append(f"cannot recompute arrival verdict: {exc}")
        return errors

    if computed.overall != verdict:
        errors.append(f"recomputed verdict {computed.overall!r} != recorded {verdict!r}")
    expected_checks = {
        "sender_ok": computed.sender_ok,
        "pps_ok": computed.pps_ok,
        "bytes_ok": computed.bytes_ok,
        "drops_ok": computed.drops_ok,
        "exit_ok": computed.exit_ok,
        "socket_drops_ok": computed.socket_drops_ok,
    }
    for key, expected in expected_checks.items():
        if checks.get(key) != expected:
            errors.append(f"checks.{key} does not match recomputation")
    expected_measured = {
        "rx_pps": float(delta.get("proc_net_dev", {}).get("rx_pps", 0)),
        "target_pps": float(target["pps"]),
        "rx_pcap_bps": float(delta.get("proc_net_dev", {}).get("rx_pcap_bps", 0)),
        "target_pcap_bps": float(target["pcap_bps"]),
        "observed_drops": computed.observed_drops,
        "window_s": computed.window,
        "verdict": computed.overall,
    }
    for key, expected in expected_measured.items():
        recorded = measured.get(key)
        if isinstance(expected, (int, float)) and not isinstance(expected, bool):
            if not isinstance(recorded, (int, float)) or isinstance(recorded, bool) or abs(float(recorded) - float(expected)) > 1e-6:
                errors.append(f"measured.{key} does not match recomputation")
        elif recorded != expected:
            errors.append(f"measured.{key} does not match recomputation")
    expected_text = (
        f"rx_pps={float(delta.get('proc_net_dev', {}).get('rx_pps', 0)):.3f};"
        f"target_pps={float(target['pps']):.3f};"
        f"rx_pcap_bps={float(delta.get('proc_net_dev', {}).get('rx_pcap_bps', 0)):.3f};"
        f"target_pcap_bps={float(target['pcap_bps']):.3f};"
        f"observed_drops={computed.observed_drops};window_s={computed.window:.3f};"
        f"verdict={computed.overall}"
    )
    if data["measured_text"] != expected_text:
        errors.append("measured_text does not match recomputed values")
    if isinstance(data.get("window"), dict) and isinstance(data["window"].get("seconds"), (int, float)) and not isinstance(data["window"].get("seconds"), bool):
        if abs(float(data["window"]["seconds"]) - computed.window) > 1e-6:
            errors.append("window.seconds does not match recomputed window")
    expected_exit = {"pass": 0, "fail": 1, "incomplete": 2}.get(computed.overall)
    if expected_exit is not None and data["exit_code"] != expected_exit:
        errors.append(f"exit_code {data['exit_code']} conflicts with verdict {computed.overall}")
    return errors


def apply_arrival_checks(directory: Path, manifest: dict[str, Any]) -> list[str]:
    arrivals, errors = load_arrival_evidence(directory)
    checks = {
        str(check.get("id")): check
        for check in manifest.get("checks", [])
        if isinstance(check, dict)
    }
    for check_id in TRAFFIC_CHECKS:
        check = checks.get(check_id)
        if check is None:
            continue
        if check_id not in arrivals:
            check["verdict"] = "not_run"
            check["measured"] = "arrival evidence missing"
            check["evidence"] = ""
            continue
        relative, data = arrivals[check_id]
        try:
            command_records = read_jsonl(directory / "commands" / "commands.jsonl")
        except ValueError as exc:
            errors.append(f"{check_id}: cannot read commands.jsonl: {exc}")
            command_records = []
        problems = validate_arrival_evidence(check_id, data, command_records)
        if problems:
            check["verdict"] = "fail"
            check["measured"] = "invalid arrival evidence: " + "; ".join(problems)
            check["evidence"] = relative
            errors.extend(f"{check_id}: {problem}" for problem in problems)
            continue
        measured = data["measured"]
        check["verdict"] = data["verdict"]
        check["measured"] = data["measured_text"]
        check["target"] = (
            f"target_pps={measured['target_pps']};"
            f"target_pcap_bps={measured['target_pcap_bps']}"
        )
        check["evidence"] = relative
    return errors


def verify_arrival_checks(directory: Path, manifest: dict[str, Any]) -> list[str]:
    arrivals, errors = load_arrival_evidence(directory)
    checks = {
        str(check.get("id")): check
        for check in manifest.get("checks", [])
        if isinstance(check, dict)
    }
    for check_id in TRAFFIC_CHECKS:
        check = checks.get(check_id)
        if check is None:
            continue
        if check_id not in arrivals:
            if check.get("verdict") == "pass" or check.get("evidence"):
                errors.append(f"{check_id}: pass/evidence without arrival file")
            continue
        relative, data = arrivals[check_id]
        try:
            command_records = read_jsonl(directory / "commands" / "commands.jsonl")
        except ValueError as exc:
            errors.append(f"{check_id}: cannot read commands.jsonl: {exc}")
            command_records = []
        problems = validate_arrival_evidence(check_id, data, command_records)
        if problems:
            errors.extend(f"{check_id}: {problem}" for problem in problems)
            continue
        measured = data["measured"]
        expected_target = (
            f"target_pps={measured['target_pps']};"
            f"target_pcap_bps={measured['target_pcap_bps']}"
        )
        if check.get("verdict") != data["verdict"]:
            errors.append(f"{check_id}: manifest verdict does not match arrival evidence")
        if check.get("measured") != data["measured_text"]:
            errors.append(f"{check_id}: manifest measured does not match arrival evidence")
        if check.get("evidence") != relative:
            errors.append(f"{check_id}: manifest evidence path does not match {relative}")
        if check.get("target") != expected_target:
            errors.append(f"{check_id}: manifest target does not match arrival evidence")
    return errors


def verdict_markdown_errors(directory: Path, manifest: dict[str, Any]) -> list[str]:
    path = directory / "VERDICT.md"
    if not path.is_file():
        return ["VERDICT.md is missing"]
    text = path.read_text(encoding="utf-8", errors="replace")
    errors: list[str] = []
    expected = f"**Verdict: `{manifest.get('verdict', '')}`**"
    if expected not in text:
        errors.append(f"VERDICT.md does not state the manifest verdict {expected!r}")
    for check in manifest.get("checks", []):
        if not isinstance(check, dict):
            continue
        check_id = str(check.get("id", ""))
        verdict = str(check.get("verdict", ""))
        if check_id and f"| {check_id} | {verdict} |" not in text:
            errors.append(
                f"VERDICT.md check row for {check_id} does not match {verdict!r}"
            )
    return errors


def verify_inventory(directory: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        actual = inventory(directory, exclude_manifest=True)
    except SystemExit as exc:
        return [str(exc)]
    declared = manifest.get("files")
    if not isinstance(declared, list):
        return ["manifest.files is missing or not a list"]
    if declared != actual:
        errors.append("manifest.files does not match the current file inventory")
    if manifest.get("file_count") != len(actual):
        errors.append(
            f"manifest.file_count {manifest.get('file_count')!r} != {len(actual)}"
        )
    expected_bytes = sum(item["size"] for item in actual)
    if manifest.get("total_bytes") != expected_bytes:
        errors.append(
            f"manifest.total_bytes {manifest.get('total_bytes')!r} != {expected_bytes}"
        )
    expected_hash = hashlib.sha256(
        json.dumps(actual, sort_keys=True).encode("utf-8")
    ).hexdigest()
    if manifest.get("inventory_sha256") != expected_hash:
        errors.append("manifest.inventory_sha256 does not match the current inventory")
    return errors


def cmd_seal(args: argparse.Namespace) -> int:
    directory = Path(args.dir)
    manifest_path = directory / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["checks"] = [
        normalize_check(check, index) for index, check in enumerate(manifest.get("checks", []))
    ]
    if errors := apply_arrival_checks(directory, manifest):
        manifest["arrival_evidence_errors"] = errors
    manifest["verdict"] = compute_verdict(manifest["checks"])
    if manifest["verdict"] == "pass":
        present = {
            str(check.get("id")): check for check in manifest["checks"]
        }
        missing_or_not_pass = [
            check_id
            for check_id in REQUIRED_CHECKS
            if present.get(check_id, {}).get("verdict") != "pass"
        ]
        if missing_or_not_pass:
            manifest["verdict"] = "incomplete"
            manifest["missing_required_checks"] = missing_or_not_pass
    manifest["sealed_at"] = utc_now()
    window = manifest.setdefault("window", {})
    if not window.get("started_at"):
        raise SystemExit("manifest.window.started_at is required")
    if not window.get("ended_at"):
        window["ended_at"] = manifest["sealed_at"]
        window["ended_at_source"] = "seal-time (not necessarily the run end)"
    started = parse_iso(window.get("started_at"))
    ended = parse_iso(window.get("ended_at"))
    if started is None or ended is None:
        raise SystemExit("manifest.window timestamps must be ISO-8601")
    if ended < started:
        raise SystemExit("manifest.window.ended_at is before started_at")
    window["seconds"] = (ended - started).total_seconds()

    stats_path = directory / str(manifest.get("stats", {}).get("file", "stats/stats.jsonl"))
    resource_path = directory / str(
        manifest.get("resources", {}).get("file", "resources/resources.jsonl")
    )
    try:
        stats_records = read_jsonl(stats_path)
        resource_records = read_jsonl(resource_path)
    except ValueError as exc:
        raise SystemExit(f"cannot seal invalid JSONL: {exc}") from exc
    manifest["stats"]["samples"] = len(stats_records)
    manifest["resources"]["samples"] = len(resource_records)

    # Rebuild the pcap manifest from real files, never trust a hand-written hash.
    pcap_entries: list[dict[str, Any]] = []
    for path in sorted((directory / "pcaps").glob("*")):
        if not path.is_file() or path.suffix.lower() not in {".pcap", ".pcapng"}:
            continue
        try:
            info = pcap_info(path).to_dict()
        except Exception as exc:  # noqa: BLE001 - report every unreadable sample
            raise SystemExit(f"cannot parse pcap {path}: {exc}") from exc
        info["path"] = path.relative_to(directory).as_posix()
        pcap_entries.append(info)
    manifest["pcaps"] = pcap_entries

    # Regenerate VERDICT.md before inventory so it is covered by SHA256SUMS.
    (directory / "VERDICT.md").write_text(
        generate_verdict_md(manifest), encoding="utf-8"
    )
    if errors := verdict_markdown_errors(directory, manifest):
        raise SystemExit("seal cross-check failed: " + "; ".join(errors))
    files = inventory(directory, exclude_manifest=True)
    manifest["files"] = files
    manifest["file_count"] = len(files)
    manifest["total_bytes"] = sum(item["size"] for item in files)
    manifest["inventory_sha256"] = hashlib.sha256(
        json.dumps(files, sort_keys=True).encode("utf-8")
    ).hexdigest()
    manifest["self_excluded"] = ["manifest.json", "SHA256SUMS"]
    write_json(manifest_path, manifest)

    # SHA256SUMS covers every file present now, including manifest.json and
    # VERDICT.md.  It cannot cover itself.
    write_sha256sums(directory, inventory(directory))

    if args.tar:
        archive = directory.parent / f"{directory.name}.tar.gz"
        if archive.exists() and not args.force:
            raise SystemExit(f"archive exists: {archive} (use --force)")
        with tarfile.open(archive, "w:gz") as tar:
            for path in sorted(directory.rglob("*")):
                if path.is_file():
                    tar.add(path, arcname=f"{directory.name}/{path.relative_to(directory).as_posix()}")
        archive_sha = sha256_file(archive)
        (archive.parent / f"{archive.name}.sha256").write_text(
            f"{archive_sha}  {archive.name}\n", encoding="utf-8"
        )
        print(f"archive: {archive}")
        print(f"archive sha256: {archive_sha}")

    print(f"sealed: {directory}")
    print(f"verdict: {manifest['verdict']}")
    print(f"files: {manifest['file_count']} ({manifest['total_bytes']} bytes)")
    print(f"inventory sha256: {manifest['inventory_sha256']}")
    return 0


def verify_structure(directory: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported manifest schema_version")
    for key in (
        "run_id",
        "commit",
        "artifact",
        "environment",
        "window",
        "checks",
        "verdict",
        "files",
        "file_count",
        "total_bytes",
        "inventory_sha256",
        "pcaps",
    ):
        if key not in manifest:
            errors.append(f"manifest missing key: {key}")
    if manifest.get("run_id") and manifest["run_id"] != directory.name:
        errors.append(
            f"manifest run_id ({manifest['run_id']!r}) does not match directory ({directory.name!r})"
        )
    if not is_commit(str(manifest.get("commit", ""))):
        errors.append("manifest.commit is not a 40-character lowercase git SHA")
    artifact = manifest.get("artifact")
    if not isinstance(artifact, dict):
        errors.append("manifest.artifact is not an object")
    else:
        for key in ("name", "digest"):
            if not artifact.get(key):
                errors.append(f"manifest.artifact.{key} is missing")
        if artifact.get("name") == "none" and not artifact.get("note"):
            errors.append("manifest.artifact.note is required when name is 'none'")
    env = manifest.get("environment")
    if not isinstance(env, dict):
        errors.append("manifest.environment is not an object")
    else:
        for key in ("machine", "os", "kernel", "arch", "cgroup", "poc_limits", "interfaces", "filter"):
            if key not in env:
                errors.append(f"manifest.environment.{key} is missing")
    window = manifest.get("window")
    if isinstance(window, dict):
        started = parse_iso(window.get("started_at"))
        ended = parse_iso(window.get("ended_at"))
        if started is None:
            errors.append("manifest.window.started_at is not ISO-8601")
        if ended is None:
            errors.append("manifest.window.ended_at is not ISO-8601")
        if started and ended and ended < started:
            errors.append("manifest.window.ended_at is before started_at")
    else:
        errors.append("manifest.window is not an object")
    if not isinstance(manifest.get("checks"), list) or not manifest["checks"]:
        errors.append("manifest.checks is empty")
    return errors


def verify_checks(manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    checks = manifest.get("checks", [])
    ids: list[str] = []
    for index, check in enumerate(checks):
        if not isinstance(check, dict):
            errors.append(f"checks[{index}] is not an object")
            continue
        check_id = str(check.get("id", "")).strip()
        if not check_id:
            errors.append(f"checks[{index}] has no id")
            continue
        if check_id in ids:
            errors.append(f"duplicate check id: {check_id}")
        ids.append(check_id)
        verdict = check.get("verdict")
        if verdict not in {"pass", "fail", "not_run"}:
            errors.append(f"check {check_id}: invalid verdict {verdict!r}")
        if verdict == "pass" and not check.get("evidence"):
            errors.append(f"check {check_id}: pass without evidence")
    computed = compute_verdict(checks)
    if manifest.get("verdict") != computed:
        errors.append(
            f"manifest verdict {manifest.get('verdict')!r} != computed {computed!r}"
        )
    return errors


def verify_files(directory: Path, manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    sums_path = directory / "SHA256SUMS"
    if not sums_path.is_file():
        return ["SHA256SUMS is missing"]
    listed: dict[str, str] = {}
    for line_number, line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = SHA256_LINE.match(line)
        if not match:
            errors.append(f"SHA256SUMS:{line_number}: malformed line")
            continue
        digest, relative = match.group(1), match.group(2)
        if relative in listed:
            errors.append(f"SHA256SUMS:{line_number}: duplicate path {relative}")
        listed[relative] = digest
    on_disk = {
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS" and not path.is_symlink()
    }
    for relative, digest in sorted(listed.items()):
        path = directory / relative
        if not path.is_file():
            errors.append(f"listed file is missing: {relative}")
            continue
        actual = sha256_file(path)
        if actual != digest:
            errors.append(f"sha256 mismatch: {relative}")
    for relative in sorted(on_disk - set(listed)):
        errors.append(f"file is not covered by SHA256SUMS: {relative}")
    for relative in sorted(set(listed) - on_disk):
        if not (directory / relative).is_file():
            errors.append(f"stale SHA256SUMS entry: {relative}")
    return errors


def verify_samples(directory: Path, manifest: dict[str, Any], verdict: str) -> list[str]:
    errors: list[str] = []
    stats_path = directory / str(manifest.get("stats", {}).get("file", "stats/stats.jsonl"))
    resources_path = directory / str(
        manifest.get("resources", {}).get("file", "resources/resources.jsonl")
    )
    commands_path = directory / str(
        manifest.get("commands", {}).get("file", "commands/commands.jsonl")
    )
    try:
        stats = read_jsonl(stats_path)
    except ValueError as exc:
        errors.append(str(exc))
        stats = []
    try:
        resources = read_jsonl(resources_path)
    except ValueError as exc:
        errors.append(str(exc))
        resources = []
    try:
        commands = read_jsonl(commands_path)
    except ValueError as exc:
        errors.append(str(exc))
        commands = []

    for name, records in (("stats", stats), ("resources", resources)):
        for index, record in enumerate(records):
            if not record.get("ts"):
                errors.append(f"{name}[{index}] has no ts")
    for index, record in enumerate(commands):
        if not record.get("ts"):
            errors.append(f"commands[{index}] has no ts")
        if "argv" not in record and "command" not in record:
            errors.append(f"commands[{index}] has no argv/command")
        if "exit_code" not in record:
            errors.append(f"commands[{index}] has no exit_code")
    if verdict == "pass":
        if not stats:
            errors.append("stats/stats.jsonl is empty but verdict is pass")
        if not resources:
            errors.append("resources/resources.jsonl is empty but verdict is pass")
        if not commands:
            errors.append("commands/commands.jsonl is empty but verdict is pass")
    return errors


def verify_pcaps(directory: Path, manifest: dict[str, Any], verdict: str) -> list[str]:
    errors: list[str] = []
    pcap_files = [
        path
        for path in sorted((directory / "pcaps").glob("*"))
        if path.is_file() and path.suffix.lower() in {".pcap", ".pcapng"}
    ]
    if verdict == "pass" and not pcap_files:
        errors.append("pcaps/ has no pcap/pcapng sample but verdict is pass")
    entries = {entry.get("path"): entry for entry in manifest.get("pcaps", [])}
    for relative, entry in entries.items():
        if not relative or not (directory / relative).is_file():
            errors.append(f"manifest.pcaps entry is missing: {relative}")
        if not isinstance(entry, dict) or not isinstance(entry.get("packets"), int) or isinstance(entry.get("packets"), bool) or entry.get("packets", 0) < 0:
            errors.append(f"manifest.pcaps entry {relative} must include a non-negative integer packets field")
    for path in pcap_files:
        relative = path.relative_to(directory).as_posix()
        try:
            info = pcap_info(path)
        except Exception as exc:  # noqa: BLE001 - every parse error is a finding
            errors.append(f"{relative}: cannot parse pcap: {exc}")
            continue
        if info.packets <= 0:
            errors.append(f"{relative}: pcap has no packets")
        entry = entries.get(relative)
        if not entry:
            errors.append(f"{relative}: not listed in manifest.pcaps")
        else:
            if entry.get("sha256") != info.sha256:
                errors.append(f"{relative}: manifest sha256 does not match file")
            if entry.get("packets") != info.packets:
                errors.append(f"{relative}: manifest packet count does not match file")
    return errors


def verify_required_checks(manifest: dict[str, Any], require_verdict: str | None) -> list[str]:
    errors: list[str] = []
    checks = {
        str(check.get("id")): check
        for check in manifest.get("checks", [])
        if isinstance(check, dict)
    }
    if manifest.get("verdict") == "pass" or require_verdict == "pass":
        for check_id in REQUIRED_CHECKS:
            check = checks.get(check_id)
            if not check:
                errors.append(f"required check missing: {check_id}")
            elif check.get("verdict") != "pass":
                errors.append(
                    f"required check {check_id} is {check.get('verdict')!r}, not 'pass'"
                )
    return errors


def cmd_verify(args: argparse.Namespace) -> int:
    directory = Path(args.dir)
    manifest_path = directory / "manifest.json"
    if not manifest_path.is_file():
        raise SystemExit(f"manifest not found: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"manifest.json is invalid JSON: {exc}") from exc

    results: list[tuple[str, list[str]]] = []

    def check(name: str, errors: list[str]) -> None:
        results.append((name, errors))

    check("structure", verify_structure(directory, manifest))
    check("required-files", [
        f"missing required file: {name}"
        for name in REQUIRED_FILES
        if not (directory / name).is_file()
    ] + [
        f"missing required directory: {name}"
        for name in REQUIRED_DIRS
        if not (directory / name).is_dir()
    ])
    check("checks", verify_checks(manifest))
    check("required-checks", verify_required_checks(manifest, args.require_verdict))
    check("sha256", verify_files(directory, manifest))
    check("inventory", verify_inventory(directory, manifest))
    check("verdict-markdown", verdict_markdown_errors(directory, manifest))
    check("arrival-evidence", verify_arrival_checks(directory, manifest))
    check("samples", verify_samples(directory, manifest, str(manifest.get("verdict", ""))))
    check("pcaps", verify_pcaps(directory, manifest, str(manifest.get("verdict", ""))))

    if args.require_verdict:
        if manifest.get("verdict") != args.require_verdict:
            results.append(
                (
                    "requested-verdict",
                    [
                        f"manifest verdict is {manifest.get('verdict')!r}, "
                        f"required {args.require_verdict!r}"
                    ],
                )
            )
        else:
            results.append(("requested-verdict", []))

    failed = False
    for name, errors in results:
        if errors:
            failed = True
            print(f"[fail] {name}")
            for error in errors:
                print(f"       - {error}")
        else:
            print(f"[pass] {name}")
    print()
    print(f"verdict: {manifest.get('verdict', 'unknown')}")
    print(f"files: {manifest.get('file_count', 0)}")
    if failed:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create an evidence bundle skeleton")
    init.add_argument("--dir", required=True)
    init.add_argument("--run-id", help="default: directory name")
    init.add_argument("--commit", required=True, help="full 40-character git commit")
    init.add_argument("--operator", default=os.environ.get("USER", "unknown"))
    init.add_argument("--purpose", default="unified capture entry PoC")
    init.add_argument("--repo", default="Cxiyuan/xbits-NTM")
    init.add_argument("--machine", help="default: platform.node()")
    init.add_argument("--cpu-limit", default="8")
    init.add_argument("--mem-limit", default="16G")
    init.add_argument("--disk", default="200G loop")
    init.add_argument("--interfaces", help="default: ip -br link output")
    init.add_argument("--filter", default="unset (contract v0.2 pending)")
    init.add_argument("--namespace")
    init.add_argument("--started-at", help="ISO-8601; default now")
    init.add_argument("--ended-at", help="ISO-8601; default unset")
    init.add_argument("--sample-interval", type=float, default=1.0)
    init.add_argument("--artifact-name", default="none")
    init.add_argument("--artifact-digest", default="none")
    init.add_argument("--artifact-sha256", default="")
    init.add_argument("--artifact-note", default="P1 prep: no build artifact in this round")
    init.add_argument("--known-gap", action="append", default=[])
    init.add_argument("--contract-pending", action="append", default=[])
    init.add_argument(
        "--force",
        action="store_true",
        help="reuse a directory only when it contains known bundle files; unknown files are rejected",
    )
    init.add_argument(
        "--clear",
        action="store_true",
        help="remove the target directory before creating a fresh bundle",
    )
    init.set_defaults(func=cmd_init)

    seal = sub.add_parser("seal", help="inventory files, write SHA256SUMS/VERDICT.md")
    seal.add_argument("--dir", required=True)
    seal.add_argument("--tar", action="store_true", help="also write <dir>.tar.gz and .sha256")
    seal.add_argument("--force", action="store_true")
    seal.set_defaults(func=cmd_seal)

    verify = sub.add_parser("verify", help="verify hashes, structure and verdict")
    verify.add_argument("--dir", required=True)
    verify.add_argument(
        "--require-verdict",
        choices=("pass", "fail", "incomplete"),
        help="fail unless the manifest verdict equals this value",
    )
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
