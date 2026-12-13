#!/usr/bin/env python3
"""Repository health checks for the xbits-NTM CI baseline.

The repository currently has no application entry point, dependency manifest,
test suite, build, package, or release artifact. These checks therefore cover
repository invariants, the security properties of the CI baseline, and the
machine-checkable parts of the dual-ISO delivery contract. They intentionally
do not invent business builds, ISO packaging, or releases.
"""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
WORKFLOW_DIR = CI_WORKFLOW.parent
REPORT_PATH = ROOT / "ci-artifacts" / "repo-health.json"
DELIVERY_DOC = ROOT / "docs" / "delivery-baseline.md"
CI_DOC = ROOT / "docs" / "ci-cd.md"

REQUIRED_FILES = (
    "README.md",
    "docs/ci-cd.md",
    "docs/delivery-baseline.md",
    ".github/workflows/ci.yml",
    "ci/requirements.txt",
    "scripts/ci/repo_health.py",
)
EXPECTED_RUNNER = "ubuntu-24.04"
EXPECTED_PERMISSIONS = {"contents": "read"}
ARTIFACT_NAME = "repo-health-x64-${{ github.sha }}"
POLICY_JOB = "pr-author-policy"
HEALTH_JOB = "repository-health"
GATE_JOB = "ci-gate"
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

RELEASE_TAG = "vX.Y.Z"
PLATFORM_RESOURCES = "32 vCPU / 64 GiB RAM / 1 TiB disk"
PLATFORM_RETENTION_NOTE = (
    "Platform 数据保留由用户通过平台 UI 配置，不硬编码到 ISO 中；"
    "应用保留设置前必须根据可用磁盘容量校验"
)
PROBE_RESOURCES = "16 vCPU / 32 GiB RAM / 200 GiB disk"
PROBE_PRODUCTION_NOTE = "Probe 不保留长期数据，并上传 pcap 输出"
STALE_PLATFORM_PROFILES = (
    "24 " + "vCPU / 48 GiB",
    "32 " + "vCPU / 65 GiB",
)
STALE_PROBE_PROFILE = "8 " + "vCPU / 16 GiB"
PROFILE_RESOURCE_MAPPINGS = (
    "Platform ISO | " + PLATFORM_RESOURCES,
    "Probe ISO | " + PROBE_RESOURCES,
)
ISO_BASE_ARTIFACTS = (
    "xbits-ntm-platform-<version>-x64.iso",
    "xbits-ntm-probe-<version>-x64.iso",
)
ISO_ARTIFACTS = ISO_BASE_ARTIFACTS + (
    "xbits-ntm-platform-<version>-x64.iso.sha256",
    "xbits-ntm-probe-<version>-x64.iso.sha256",
)
CONTAINER_ARTIFACTS = (
    "xbits-ntm-image-<version>-x64.oci.tar",
    "xbits-ntm-image-<version>-x64.oci.tar.sha256",
)
RELEASE_ARTIFACTS = ISO_ARTIFACTS + CONTAINER_ARTIFACTS + (
    "xbits-ntm-<version>-x64.tar.zst",
    "xbits-ntm-<version>-x64.tar.zst.sha256",
    "sbom-platform-<version>-x64.json",
    "sbom-probe-<version>-x64.json",
    "provenance-platform-<version>-x64.json",
    "provenance-probe-<version>-x64.json",
    "release-evidence-<version>-x64.json",
)
CONTRACT_PHRASES = (
    "同一个 GitHub Release",
    "物理机和虚拟机",
    PLATFORM_RESOURCES,
    PROBE_RESOURCES,
    RELEASE_TAG,
    "GitHub Actions",
    "GitHub Releases",
    "本地主机",
    "部署验证服务器",
    "不得构建或打包",
    "SHA-256",
    "SBOM",
    "provenance",
    "Actions run",
    "run id",
    "run URL",
    "head SHA",
    "GitHub Release asset",
    "不向 GHCR 或其他容器 registry 推送",
    PLATFORM_RETENTION_NOTE,
    PROBE_PRODUCTION_NOTE,
)
PLACEHOLDER_SUFFIXES = (
    ".iso",
    ".iso.sha256",
    ".img",
    ".vmdk",
    ".qcow2",
    ".tar.zst",
)
BASELINE_JOBS = frozenset({POLICY_JOB, HEALTH_JOB, GATE_JOB})
FORBIDDEN_WORKFLOW_TOKENS = (
    "xorriso",
    "mkisofs",
    "genisoimage",
    "live-build",
    "lb build",
    "debootstrap",
    "docker build",
    "podman build",
    "buildah",
    "docker push",
    "podman push",
    "gh release",
    "ghcr.io",
)
FORBIDDEN_RELEASE_ACTIONS = (
    "softprops/action-gh-release",
    "actions/create-release",
    "actions/upload-release-asset",
    "docker/build-push-action",
    "docker/login-action",
    "redhat-actions/buildah-build",
    "redhat-actions/push-to-registry",
)
ISO_MARKERS = ("xbits-ntm-platform-", "xbits-ntm-probe-", ".iso")


def _git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise AssertionError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout.strip()


def _iter_steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for job in workflow.get("jobs", {}).values():
        if isinstance(job, dict):
            for step in job.get("steps", []) or []:
                if isinstance(step, dict):
                    steps.append(step)
    return steps


def _action_steps(workflow: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    return [
        step
        for step in _iter_steps(workflow)
        if str(step.get("uses", "")).startswith(prefix)
    ]


def check_required_files() -> str:
    for relative_path in REQUIRED_FILES:
        path = ROOT / relative_path
        if not path.is_file():
            raise AssertionError(f"required file is missing: {relative_path}")
        if relative_path in {"README.md", "docs/ci-cd.md", "docs/delivery-baseline.md"}:
            if not path.read_text(encoding="utf-8").strip():
                raise AssertionError(f"required file is empty: {relative_path}")
    return f"{len(REQUIRED_FILES)} required repository files are present"


def check_platform_baseline() -> str:
    machine = platform.machine().lower()
    if machine not in {"x86_64", "amd64"}:
        raise AssertionError(f"CI must run on x86_64, got {machine}")

    os_release_path = Path("/etc/os-release")
    if not os_release_path.is_file():
        raise AssertionError("/etc/os-release is missing")
    os_release: dict[str, str] = {}
    for line in os_release_path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            os_release[key] = value.strip().strip('"')

    if os_release.get("ID") != "ubuntu":
        raise AssertionError(f"CI must use Ubuntu, got {os_release.get('ID')!r}")
    version = os_release.get("VERSION_ID", "")
    if not version.startswith("24.04"):
        raise AssertionError(f"CI must use the Ubuntu 24.04 line, got {version!r}")
    return f"x86_64 Ubuntu {version} runner line"


def _normalized_text(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


def check_dual_iso_contract() -> str:
    delivery_text = _normalized_text(DELIVERY_DOC)
    ci_text = _normalized_text(CI_DOC)

    missing: list[str] = []
    for token in RELEASE_ARTIFACTS:
        if token not in delivery_text:
            missing.append(f"delivery-baseline.md:{token}")
    for token in CONTRACT_PHRASES:
        if token not in delivery_text:
            missing.append(f"delivery-baseline.md:{token}")
    for token in PROFILE_RESOURCE_MAPPINGS:
        if token not in delivery_text:
            missing.append(f"delivery-baseline.md:{token}")
    for token in ISO_BASE_ARTIFACTS + (
        RELEASE_TAG,
        "GitHub Actions",
        "GitHub Releases",
        "不得构建或打包",
        "GitHub Release asset",
        PLATFORM_RETENTION_NOTE,
        PROBE_PRODUCTION_NOTE,
    ):
        if token not in ci_text:
            missing.append(f"ci-cd.md:{token}")

    for name, text in (
        ("delivery-baseline.md", delivery_text),
        ("ci-cd.md", ci_text),
    ):
        if "ghcr.io/" in text.lower():
            raise AssertionError(
                f"{name} must not publish container images to a registry; "
                "use GitHub Release assets only"
            )

    if missing:
        raise AssertionError(
            "dual-ISO contract is incomplete: " + ", ".join(sorted(missing))
        )
    return (
        f"dual-ISO contract names {len(RELEASE_ARTIFACTS)} artifacts and both "
        "resource profiles"
    )


def check_no_placeholder_artifacts() -> str:
    tracked = _git("ls-files").splitlines()
    offenders = sorted(path for path in tracked if path.endswith(PLACEHOLDER_SUFFIXES))
    if offenders:
        raise AssertionError(
            "tracked placeholder artifacts are not allowed: " + ", ".join(offenders)
        )
    return "no tracked ISO, disk image, or binary archive placeholders"


def _stale_profile_offenders(needle: str) -> list[str]:
    scanned_suffixes = {".md", ".py", ".yml", ".yaml", ".json", ".txt"}
    offenders: list[str] = []
    for relative in _git("ls-files").splitlines():
        path = ROOT / relative
        if path.suffix.lower() not in scanned_suffixes:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        if needle in re.sub(r"\s+", " ", text):
            offenders.append(relative)
    return offenders


def _check_no_stale_profile(label: str, needle: str) -> str:
    offenders = _stale_profile_offenders(needle)
    if offenders:
        raise AssertionError(
            f"stale {label} resource profile {needle!r} found in: "
            + ", ".join(sorted(offenders))
        )
    return f"no stale {needle} {label} profile references"


def check_no_stale_platform_profile() -> str:
    offenders: list[str] = []
    for needle in STALE_PLATFORM_PROFILES:
        offenders.extend(_stale_profile_offenders(needle))
    if offenders:
        raise AssertionError(
            "stale platform resource profiles found in: "
            + ", ".join(sorted(set(offenders)))
        )
    return (
        "no stale "
        + " or ".join(STALE_PLATFORM_PROFILES)
        + " platform profile references"
    )


def check_no_stale_probe_profile() -> str:
    return _check_no_stale_profile("probe", STALE_PROBE_PROFILE)


def load_workflows() -> dict[Path, dict[str, Any]]:
    workflow_files = sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(
        WORKFLOW_DIR.glob("*.yaml")
    )
    if not workflow_files:
        raise AssertionError("no workflow files found")

    parsed: dict[Path, dict[str, Any]] = {}
    for path in workflow_files:
        text = path.read_text(encoding="utf-8")
        if "\t" in text:
            raise AssertionError(f"{path.relative_to(ROOT)} contains tab characters")
        data = yaml.load(text, Loader=yaml.BaseLoader)
        if not isinstance(data, dict):
            raise AssertionError(f"{path.relative_to(ROOT)} is not a YAML mapping")
        parsed[path] = data

    return parsed


def check_no_fake_build_release(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    for path, workflow in workflows.items():
        relative = path.relative_to(ROOT)
        triggers = workflow.get("on")
        if isinstance(triggers, dict):
            if "release" in triggers:
                raise AssertionError(
                    f"{relative} must not define a release trigger before real "
                    "ISO tooling exists"
                )
            push = triggers.get("push")
            if isinstance(push, dict) and "tags" in push:
                raise AssertionError(
                    f"{relative} must not trigger on tag pushes before real ISO "
                    "tooling exists"
                )

        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            raise AssertionError(f"{relative} jobs must be a mapping")
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            serialized = json.dumps(job, sort_keys=True).lower()
            for token in FORBIDDEN_WORKFLOW_TOKENS:
                if token in serialized:
                    raise AssertionError(
                        f"{relative}:{job_name} contains forbidden build/release "
                        f"token {token!r}"
                    )
            for action in FORBIDDEN_RELEASE_ACTIONS:
                if action in serialized:
                    raise AssertionError(
                        f"{relative}:{job_name} uses forbidden release action "
                        f"{action!r}"
                    )
            for marker in ISO_MARKERS:
                if marker in serialized:
                    raise AssertionError(
                        f"{relative}:{job_name} references ISO artifact marker "
                        f"{marker!r}"
                    )

    ci_jobs = workflows[CI_WORKFLOW].get("jobs", {})
    if not isinstance(ci_jobs, dict) or set(ci_jobs) != BASELINE_JOBS:
        raise AssertionError(
            "ci.yml must contain only the baseline jobs before real ISO tooling "
            f"exists; found {sorted(ci_jobs) if isinstance(ci_jobs, dict) else ci_jobs}"
        )
    return "no fake ISO build/release jobs, tag triggers, or ISO artifacts in workflows"


def check_triggers(workflow: dict[str, Any]) -> str:
    triggers = workflow.get("on")
    if not isinstance(triggers, dict):
        raise AssertionError("workflow must declare an 'on' mapping")
    if "pull_request_target" in triggers:
        raise AssertionError("pull_request_target is not allowed")
    for event_name in ("pull_request", "push"):
        event = triggers.get(event_name)
        if not isinstance(event, dict) or event.get("branches") != ["main"]:
            raise AssertionError(f"'{event_name}' must target branches: [main]")
    return "pull_request and push are limited to main"


def check_permissions(workflow: dict[str, Any]) -> str:
    if workflow.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            f"workflow permissions must be exactly {EXPECTED_PERMISSIONS}"
        )
    jobs = workflow.get("jobs", {})
    policy = jobs.get(POLICY_JOB, {})
    if not isinstance(policy, dict) or policy.get("permissions") != {}:
        raise AssertionError("pr-author-policy must have permissions: {}")
    gate = jobs.get(GATE_JOB, {})
    if not isinstance(gate, dict):
        raise AssertionError("missing ci-gate job")
    if gate.get("permissions") not in ({}, {"actions": "read"}):
        raise AssertionError("ci-gate permissions must be {} or {actions: read}")
    return "workflow is contents:read; policy and gate jobs are least privilege"


def check_concurrency(workflow: dict[str, Any]) -> str:
    concurrency = workflow.get("concurrency")
    if not isinstance(concurrency, dict):
        raise AssertionError("missing concurrency block")
    if concurrency.get("cancel-in-progress") != "true":
        raise AssertionError("concurrency.cancel-in-progress must be true")
    group = str(concurrency.get("group", ""))
    for token in ("github.workflow", "github.ref"):
        if token not in group:
            raise AssertionError(f"concurrency.group must include {token}")
    return "stale runs on the same workflow/ref are cancelled"


def check_pinned_runners(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise AssertionError("workflow must define at least one job")
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            raise AssertionError(f"job {job_name} is not a mapping")
        if job.get("runs-on") != EXPECTED_RUNNER:
            raise AssertionError(
                f"job {job_name} must use runs-on: {EXPECTED_RUNNER}"
            )
    return f"all jobs use the pinned runner {EXPECTED_RUNNER}"


def check_pinned_actions(workflow: dict[str, Any]) -> str:
    references = [
        str(step["uses"]) for step in _iter_steps(workflow) if "uses" in step
    ]
    if not references:
        raise AssertionError("no action references found")
    for reference in references:
        if not PINNED_ACTION.match(reference):
            raise AssertionError(
                f"action is not pinned to a full commit SHA: {reference}"
            )
    return f"{len(references)} action reference(s) are pinned to commit SHAs"


def check_x64_only(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict):
        raise AssertionError("workflow jobs must be a mapping")
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            raise AssertionError(f"job {job_name} is not a mapping")
        runner = str(job.get("runs-on", "")).lower()
        if "arm" in runner or "aarch64" in runner:
            raise AssertionError(f"job {job_name} uses an ARM runner: {runner}")
        matrix = job.get("strategy", {})
        if "arm" in json.dumps(matrix, sort_keys=True).lower() or "aarch64" in json.dumps(
            matrix, sort_keys=True
        ).lower():
            raise AssertionError(f"job {job_name} has an ARM matrix entry")
    return "no ARM runner or matrix entries; x64-only CI"


def check_author_policy(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    policy = jobs.get(POLICY_JOB)
    if not isinstance(policy, dict):
        raise AssertionError(f"missing job: {POLICY_JOB}")
    if policy.get("name") != "PR author policy":
        raise AssertionError("pr-author-policy must be named 'PR author policy'")
    if policy.get("if") != "github.event_name == 'pull_request'":
        raise AssertionError("pr-author-policy must run only on pull_request")
    if policy.get("permissions") != {}:
        raise AssertionError("pr-author-policy must have no permissions")

    steps = policy.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("pr-author-policy must have at least one step")
    if any("uses" in step for step in steps if isinstance(step, dict)):
        raise AssertionError("pr-author-policy must not invoke actions")

    serialized = json.dumps(policy, sort_keys=True)
    if "secrets." in serialized:
        raise AssertionError("pr-author-policy must not reference secrets")

    serialized_lower = serialized.lower()
    if "github.event.pull_request.user.login" not in serialized_lower:
        raise AssertionError(
            "pr-author-policy must read github.event.pull_request.user.login"
        )
    if "cxiyuan" not in serialized_lower:
        raise AssertionError("pr-author-policy must compare the author to Cxiyuan")
    return "author policy is pull_request-only, no-checkout, no-secret, fail-closed"


def check_no_secrets(workflow: dict[str, Any]) -> str:
    serialized = json.dumps(workflow, sort_keys=True)
    if "secrets." in serialized or "secrets[" in serialized:
        raise AssertionError("CI baseline must not reference repository secrets")
    return "no secret references in ci.yml"


def check_artifact_flow(workflow: dict[str, Any]) -> str:
    uploads = _action_steps(workflow, "actions/upload-artifact@")
    downloads = _action_steps(workflow, "actions/download-artifact@")
    if len(uploads) != 1:
        raise AssertionError("expected exactly one upload-artifact step")
    if len(downloads) != 1:
        raise AssertionError("expected exactly one download-artifact step")

    upload_with = uploads[0].get("with") or {}
    if upload_with.get("name") != ARTIFACT_NAME:
        raise AssertionError(f"upload artifact name must be {ARTIFACT_NAME}")
    if str(upload_with.get("retention-days")) != "14":
        raise AssertionError("artifact retention-days must be 14")
    if upload_with.get("if-no-files-found") != "error":
        raise AssertionError("upload-artifact must fail when the report is missing")

    download_with = downloads[0].get("with") or {}
    if download_with.get("name") != ARTIFACT_NAME:
        raise AssertionError("gate must download the same artifact name")
    return "health report is uploaded once and reused by the gate job"


def check_gate(workflow: dict[str, Any]) -> str:
    gate = workflow.get("jobs", {}).get(GATE_JOB)
    if not isinstance(gate, dict):
        raise AssertionError(f"missing job: {GATE_JOB}")
    if gate.get("name") != "CI gate":
        raise AssertionError("ci-gate must be named 'CI gate'")
    needs = gate.get("needs")
    if not isinstance(needs, list) or set(needs) != {POLICY_JOB, HEALTH_JOB}:
        raise AssertionError(
            "ci-gate must need pr-author-policy and repository-health"
        )
    if gate.get("if") != "always()":
        raise AssertionError("ci-gate must use if: always() to report failures")
    return "CI gate requires the policy and health jobs"


def check_diff_whitespace() -> str:
    base_sha = os.environ.get("BASE_SHA", "").strip()
    if not base_sha or set(base_sha) <= {"0"}:
        return "skipped: no base commit in this context"

    _git("cat-file", "-e", f"{base_sha}^{{commit}}")
    result = subprocess.run(
        ["git", "diff", "--check", base_sha, "HEAD"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip()
        raise AssertionError(
            f"git diff --check failed: {detail or 'unknown error'}"
        )
    return f"git diff --check {base_sha[:12]}..HEAD is clean"


def _fail_unparsed_workflow() -> str:
    raise AssertionError("ci.yml could not be parsed; policy checks did not run")


def main() -> int:
    results: list[dict[str, str]] = []

    def record(name: str, check: Callable[[], str]) -> None:
        try:
            results.append(
                {"name": name, "status": "pass", "detail": check()}
            )
        except Exception as exc:  # noqa: BLE001 - report every failed invariant
            results.append(
                {"name": name, "status": "fail", "detail": str(exc)}
            )

    record("required-files", check_required_files)
    record("platform-baseline", check_platform_baseline)
    record("dual-iso-contract", check_dual_iso_contract)
    record("no-placeholder-artifacts", check_no_placeholder_artifacts)
    record("no-stale-platform-profile", check_no_stale_platform_profile)
    record("no-stale-probe-profile", check_no_stale_probe_profile)

    workflow: dict[str, Any] | None = None
    workflows: dict[Path, dict[str, Any]] | None = None

    def parse_workflow() -> str:
        nonlocal workflow, workflows
        workflows = load_workflows()
        if CI_WORKFLOW not in workflows:
            raise AssertionError("ci.yml was not parsed")
        workflow = workflows[CI_WORKFLOW]
        return f"{len(workflows)} workflow file(s) parse as YAML"

    record("workflow-yaml", parse_workflow)

    workflow_checks: tuple[tuple[str, Callable[[dict[str, Any]], str]], ...] = (
        ("workflow-triggers", check_triggers),
        ("workflow-permissions", check_permissions),
        ("workflow-concurrency", check_concurrency),
        ("pinned-runners", check_pinned_runners),
        ("pinned-actions", check_pinned_actions),
        ("x64-only", check_x64_only),
        ("author-policy-job", check_author_policy),
        ("no-secrets", check_no_secrets),
        ("artifact-reuse", check_artifact_flow),
        ("ci-gate-job", check_gate),
    )
    if workflow is None:
        record("ci-workflow-policy", _fail_unparsed_workflow)
    else:
        for name, check in workflow_checks:
            record(name, partial(check, workflow))
    if workflows is None:
        record("no-fake-build-release", _fail_unparsed_workflow)
    else:
        record("no-fake-build-release", partial(check_no_fake_build_release, workflows))

    record("diff-whitespace", check_diff_whitespace)

    status = "pass" if all(item["status"] == "pass" for item in results) else "fail"
    base_sha = os.environ.get("BASE_SHA", "").strip()
    report = {
        "schema_version": 1,
        "status": status,
        "commit": _git("rev-parse", "HEAD"),
        "ref": os.environ.get("GITHUB_REF", ""),
        "event": os.environ.get("GITHUB_EVENT_NAME", "local"),
        "base_sha": base_sha or None,
        "generated_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "checks": results,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    for item in results:
        print(f"[{item['status']}] {item['name']}: {item['detail']}")
    print(f"repo health: {status} (report: {REPORT_PATH.relative_to(ROOT)})")
    return 0 if status == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
