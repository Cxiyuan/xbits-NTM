from __future__ import annotations

import copy
import gzip
import io
import json
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


REPO_ROOT = Path(__file__).resolve().parents[2]
RULE_TOOLS_DIR = REPO_ROOT / "poc" / "suricata-rules"
if str(RULE_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(RULE_TOOLS_DIR))

from ruleset_builder import (  # noqa: E402
    MANIFEST_PATH,
    SHA256SUMS_PATH,
    XBITS_RULES_PATH,
    build_ruleset,
)
from ruleset_common import (  # noqa: E402
    FROZEN_EXCLUSIONS,
    FROZEN_EXCLUSION_CRITERIA,
    sha256_bytes,
    sha256_file,
)


BUILD_CLI = RULE_TOOLS_DIR / "build_ruleset.py"
VERIFY_CLI = RULE_TOOLS_DIR / "verify_ruleset.py"

BSD_LICENSE = (
    b"# BSD License (synthetic test fixture)\n"
    b"# Redistribution and use are permitted.\n"
)
ROOT_LICENSE = b"Synthetic ET Open LICENSE fixture\n"
CLASSIFICATION_CONFIG = (
    b"# synthetic classification fixture\n"
    b"config classification: misc-attack, Miscellaneous Attack, 2\n"
    b"config classification: trojan-activity, Trojan Activity, 1\n"
    b"config classification: policy-violation, Policy Violation, 3\n"
)


def json_bytes(document: Any) -> bytes:
    return (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def write_json(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json_bytes(document))


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def base_rule_files() -> dict[str, bytes]:
    return {
        "rules/emerging-malware.rules": (
            r'''alert tcp any any -> any any (msg:"ET MALWARE Raw Quote"; pcre:"/^["']?post/Ri"; flow:established; classtype:trojan-activity; sid:2000010; rev:1;)'''
            "\n"
            r'''drop tcp any any <> any any (msg:"ET MALWARE Escaped\;Semicolon"; content:"foo\;bar"; flowbits:noalert; classtype:trojan-activity; sid:2000011; rev:2;)'''
            "\n"
            r'''alert udp any any -> any any (msg:"ET MALWARE Standalone Noalert"; noalert; classtype:misc-attack; sid:2000012; rev:0;)'''
            "\n"
            r'''alert udp any any -> any any (msg:"ET MALWARE Flowbit Named Noalert"; flowbits:set,noalert; classtype:misc-attack; sid:2000013; rev:1;)'''
            "\n"
        ).encode("utf-8"),
        "rules/emerging-info.rules": (
            r'''alert tcp any any -> any any (msg:"ET INFO File Match"; classtype:misc-attack; sid:2000014; rev:1;)'''
            "\n"
            r'''alert tcp any any -> any any (msg:"ET HUNTING Overlap"; classtype:misc-attack; sid:2000015; rev:1;)'''
            "\n"
        ).encode("utf-8"),
        "rules/emerging-hunting.rules": (
            r'''alert tcp any any -> any any (msg:"ET HUNTING Message Match"; classtype:misc-attack; sid:2000016; rev:1;)'''
            "\n"
        ).encode("utf-8"),
        "rules/emerging-chat.rules": (
            r'''# alert tcp any any -> any any (msg:"ET CHAT Commented"; sid:2000999; rev:1;)'''
            "\n"
            r'''alert tcp any any -> any any (msg:"ET CHAT File Match"; classtype:misc-attack; sid:2000017; rev:1;)'''
            "\n"
        ).encode("utf-8"),
    }


def base_policy_doc() -> dict[str, Any]:
    return {
        "policy_id": "et-open-threat-pool-exclusions-v1",
        "policy_version": 1,
        "snapshot_official_release_time_utc": "2026-12-11T21:30:17Z",
        "input_scope": "Synthetic active rules only.",
        "required_exclusions": list(FROZEN_EXCLUSIONS),
        "criteria": [
            {"category": category, "match": FROZEN_EXCLUSION_CRITERIA[category]}
            for category in FROZEN_EXCLUSIONS
        ],
        "composition": "any-match union; category counts are per-category memberships",
        "license_boundary": "BSD SID range only",
        "change_control": "A policy change creates a new version and SHA-256.",
    }


def base_mapping_doc() -> dict[str, Any]:
    return {
        "schema": "xbits.suricata-event-types.zh/v1",
        "mapping_version": 1,
        "directory_layout": "rules-by-event-type/<name_zh>/<classtype>.rules",
        "event_types": [
            {"classtype": "misc-attack", "name_zh": "其他攻击"},
            {"classtype": "trojan-activity", "name_zh": "木马活动"},
        ],
    }


def make_tar_gz(
    files: dict[str, bytes],
    *,
    include_root_dir: bool = True,
    symlinks: dict[str, str] | None = None,
    extra_paths: list[tuple[str, bytes]] | None = None,
) -> bytes:
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            if include_root_dir:
                root_dir = tarfile.TarInfo("rules")
                root_dir.type = tarfile.DIRTYPE
                root_dir.mode = 0o755
                root_dir.mtime = 0
                archive.addfile(root_dir)
            for name in sorted(files):
                data = files[name]
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                archive.addfile(info, io.BytesIO(data))
            for name, target in sorted((symlinks or {}).items()):
                info = tarfile.TarInfo(name)
                info.type = tarfile.SYMTYPE
                info.linkname = target
                info.mode = 0o777
                info.mtime = 0
                archive.addfile(info)
            for name, data in extra_paths or []:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o644
                info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
    return raw.getvalue()


@dataclass(frozen=True)
class SyntheticFixture:
    root: Path
    tarball_path: Path
    baseline_path: Path
    policy_path: Path
    mapping_path: Path

    def build(self, name: str = "package") -> Path:
        output_dir = self.root / name
        build_ruleset(
            self.tarball_path,
            output_dir,
            baseline_path=self.baseline_path,
            policy_path=self.policy_path,
            mapping_path=self.mapping_path,
        )
        return output_dir


def make_synthetic(
    root: Path,
    *,
    rule_files: dict[str, bytes] | None = None,
    classification: bytes = CLASSIFICATION_CONFIG,
    bsd_license: bytes = BSD_LICENSE,
    root_license: bytes = ROOT_LICENSE,
    include_license: bool = True,
    include_classification: bool = True,
    tar_symlinks: dict[str, str] | None = None,
    tar_extra_paths: list[tuple[str, bytes]] | None = None,
    policy_mutator: Callable[[dict[str, Any]], None] | None = None,
    mapping_mutator: Callable[[dict[str, Any]], None] | None = None,
    baseline_mutator: Callable[[dict[str, Any]], None] | None = None,
) -> SyntheticFixture:
    root.mkdir(parents=True, exist_ok=True)
    rules = copy.deepcopy(rule_files) if rule_files is not None else base_rule_files()

    tar_files = dict(rules)
    if include_license:
        tar_files["rules/LICENSE"] = root_license
        tar_files["rules/BSD-License.txt"] = bsd_license
    if include_classification:
        tar_files["rules/classification.config"] = classification
    tar_bytes = make_tar_gz(
        tar_files,
        symlinks=tar_symlinks,
        extra_paths=tar_extra_paths,
    )

    policy = base_policy_doc()
    if policy_mutator is not None:
        policy_mutator(policy)
    policy_bytes = json_bytes(policy)

    mapping = base_mapping_doc()
    if mapping_mutator is not None:
        mapping_mutator(mapping)
    mapping_bytes = json_bytes(mapping)

    baseline: dict[str, Any] = {
        "schema": "xbits.suricata-rules-source-baseline/v1",
        "ruleset_version": "et-open-synthetic-v1",
        "source": {
            "provider": "Emerging Threats Open (synthetic)",
            "release_date": "2026-12-11",
            "official_release_time_utc": "2026-12-11T21:30:17Z",
            "source_url": "https://example.invalid/emerging.rules.tar.gz",
            "tarball_sha256": sha256_bytes(tar_bytes),
            "tarball_bytes": len(tar_bytes),
        },
        "policy": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "file": "policy.json",
            "sha256": sha256_bytes(policy_bytes),
        },
        "license": {
            "scope": "Synthetic BSD SID range 2,000,000-2,799,999 only",
            "license_gate": "closed_by_owner_decision",
            "license_gate_decision_date": "2026-12-14",
            "min_sid": 2_000_000,
            "max_sid": 2_799_999,
            "files": [
                {
                    "source_member": "rules/LICENSE",
                    "output_path": "license/LICENSE",
                    "sha256": sha256_bytes(root_license),
                    "bytes": len(root_license),
                },
                {
                    "source_member": "rules/BSD-License.txt",
                    "output_path": "license/BSD-License.txt",
                    "sha256": sha256_bytes(bsd_license),
                    "bytes": len(bsd_license),
                },
            ],
        },
        "classification_config": {
            "source_member": "rules/classification.config",
            "output_path": "config/classification.config",
            "sha256": sha256_bytes(classification),
            "bytes": len(classification),
        },
        "expected": {
            "rule_files": len(rules),
            "active_rules": 8,
            "unique_sids": 8,
            "excluded_rules": 4,
            "included_rules": 4,
            "event_types": 2,
            "exclusion_counts": {
                "ET INFO": 2,
                "ET HUNTING": 2,
                "chat": 1,
                "games": 0,
                "current events": 0,
            },
            "five_percent_cap": {
                "denominator_fixed": 8,
                "absolute_cap": 0,
                "separate_denominator": 4,
            },
        },
    }
    if baseline_mutator is not None:
        baseline_mutator(baseline)

    tarball_path = root / "source.tar.gz"
    baseline_path = root / "baseline.json"
    policy_path = root / "policy.json"
    mapping_path = root / "mapping.json"
    tarball_path.write_bytes(tar_bytes)
    policy_path.write_bytes(policy_bytes)
    mapping_path.write_bytes(mapping_bytes)
    write_json(baseline_path, baseline)
    return SyntheticFixture(
        root=root,
        tarball_path=tarball_path,
        baseline_path=baseline_path,
        policy_path=policy_path,
        mapping_path=mapping_path,
    )


def rewrite_checksums(package_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(package_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(package_dir).as_posix()
        if relative == SHA256SUMS_PATH:
            continue
        lines.append(f"{sha256_file(path)}  {relative}\n")
    lines.sort(key=lambda line: line.split("  ", 1)[1])
    (package_dir / SHA256SUMS_PATH).write_text("".join(lines), encoding="utf-8")


def resign_package(
    package_dir: Path,
    *,
    update_ruleset_sha: bool = False,
    sync_summary_xbits_sha: bool = False,
) -> None:
    manifest_path = package_dir / MANIFEST_PATH
    manifest = read_json(manifest_path)
    if update_ruleset_sha:
        manifest["ruleset_sha256"] = sha256_file(package_dir / XBITS_RULES_PATH)
    if sync_summary_xbits_sha:
        summary_path = package_dir / "ledger" / "summary.json"
        summary = read_json(summary_path)
        summary["ruleset_sha256"] = sha256_file(package_dir / XBITS_RULES_PATH)
        write_json(summary_path, summary)

    entries: list[dict[str, Any]] = []
    for path in sorted(package_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(package_dir).as_posix()
        if relative in (MANIFEST_PATH, SHA256SUMS_PATH):
            continue
        entries.append(
            {
                "path": relative,
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    entries.sort(key=lambda entry: entry["path"])
    manifest["files"] = entries
    write_json(manifest_path, manifest)
    rewrite_checksums(package_dir)


def copy_package(package_dir: Path, destination: Path) -> Path:
    import shutil

    shutil.copytree(package_dir, destination)
    return destination
