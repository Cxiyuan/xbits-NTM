#!/usr/bin/env python3
"""Repository health checks for the xbits-NTM CI baseline.

The tracked repository is intentionally limited to workflows, code, tests,
dependencies, and CI scripts. Development documentation is kept local-only and
must not be tracked. These checks cover repository invariants and the security
properties of the CI baseline. They intentionally do not invent business builds,
ISO packaging, or releases.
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

REQUIRED_FILES = (
    ".gitignore",
    ".github/workflows/ci.yml",
    "ci/requirements.txt",
    "scripts/ci/repo_health.py",
    "poc/capture-gateway/go.mod",
    "poc/capture-gateway/.golangci.yml",
    "poc/capture-gateway/api/openapi.yaml",
    "poc/capture-gateway/harness/manifests/imix.json",
    "poc/capture-gateway/harness/manifests/64b.json",
    "poc/capture-gateway/harness/manifests/upload.json",
    "poc/capture-gateway/harness/schemas/result.v1.schema.json",
    "poc/capture-gateway/harness/schemas/upload-result.v1.schema.json",
    "poc/measurement-fixture/Makefile",
    "poc/measurement-fixture/src/fixture.h",
    "poc/measurement-fixture/src/main.c",
    "poc/measurement-fixture/tests/test_main.c",
    "poc/measurement-fixture/tests/netns_selftest.sh",
)
EXPECTED_RUNNER = "ubuntu-24.04"
EXPECTED_PERMISSIONS = {"contents": "read"}
ARTIFACT_NAME = "repo-health-x64-${{ github.sha }}"
CAPTURE_ARTIFACT_PREFIX = "capture-gateway-linux-amd64-"
FIXTURE_ARTIFACT_PREFIX = "capture-poc-fixture-linux-x64-"
POLICY_JOB = "pr-author-policy"
HEALTH_JOB = "repository-health"
GATE_JOB = "ci-gate"
CAPTURE_JOB = "capture-gateway-p0"
CAPTURE_LINT_JOB = "capture-gateway-lint"
FIXTURE_JOB = "measurement-fixture"
PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")

DEV_DOC_IGNORE_PATTERNS = (
    "/README.md",
    "/docs/",
    "/local-docs/",
    "/*.md",
)
PLACEHOLDER_SUFFIXES = (
    ".iso",
    ".iso.sha256",
    ".img",
    ".vmdk",
    ".qcow2",
    ".tar.zst",
)
BASELINE_JOBS = frozenset(
    {POLICY_JOB, HEALTH_JOB, GATE_JOB, CAPTURE_JOB, CAPTURE_LINT_JOB, FIXTURE_JOB}
)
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
    return f"{len(REQUIRED_FILES)} required repository files are present"


def _is_dev_doc_path(path: str) -> bool:
    if "/" not in path:
        return path.lower().endswith(".md")
    return path.startswith("docs/") or path.startswith("local-docs/")


def check_dev_docs_local_only() -> str:
    tracked = _git("ls-files").splitlines()
    offenders = sorted(path for path in tracked if _is_dev_doc_path(path))
    if offenders:
        raise AssertionError(
            "development documentation must stay local only; tracked: "
            + ", ".join(offenders)
        )

    ignore_path = ROOT / ".gitignore"
    if not ignore_path.is_file():
        raise AssertionError(".gitignore is missing")
    ignore_lines = {
        line.strip()
        for line in ignore_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    missing = [
        pattern
        for pattern in DEV_DOC_IGNORE_PATTERNS
        if pattern not in ignore_lines
    ]
    if missing:
        raise AssertionError(
            ".gitignore must keep development docs local; missing "
            + ", ".join(missing)
        )
    return "no tracked README/docs; .gitignore keeps development docs local"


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


def check_no_placeholder_artifacts() -> str:
    tracked = _git("ls-files").splitlines()
    offenders = sorted(path for path in tracked if path.endswith(PLACEHOLDER_SUFFIXES))
    if offenders:
        raise AssertionError(
            "tracked placeholder artifacts are not allowed: " + ", ".join(offenders)
        )
    return "no tracked ISO, disk image, or binary archive placeholders"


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


def check_measurement_fixture_job(workflow: dict[str, Any]) -> str:
    job = workflow.get("jobs", {}).get(FIXTURE_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {FIXTURE_JOB}")
    if job.get("name") != "Measurement fixture":
        raise AssertionError("measurement-fixture must be named 'Measurement fixture'")
    if job.get("permissions") != {"contents": "read"}:
        raise AssertionError(
            "measurement-fixture permissions must be exactly contents: read"
        )
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("measurement-fixture must have at least one step")
    runs = [
        str(step.get("run", ""))
        for step in steps
        if isinstance(step, dict) and "run" in step
    ]
    for required in (
        "make clean all",
        "make test",
        "SANITIZE=1",
        "BUILD_DIR=build-asan",
        "PoC measurement fixture, not the entry",
        "capture-poc-fixture-linux-x64-",
        "zstd",
        "SHA256SUMS",
        "manifest.json",
        "artifact_digest",
        "payload_sha256",
        "sha256sum -c",
    ):
        if not any(required in run for run in runs):
            raise AssertionError(
                f"measurement-fixture is missing required command token {required!r}"
            )
    if not any(
        "poc/measurement-fixture" in str(step.get("working-directory", ""))
        for step in steps
        if isinstance(step, dict)
    ):
        raise AssertionError(
            "measurement-fixture steps must run in poc/measurement-fixture"
        )
    serialized = json.dumps(job, sort_keys=True)
    if "secrets." in serialized or "secrets[" in serialized:
        raise AssertionError("measurement-fixture must not reference secrets")
    return "measurement-fixture builds, tests, sanitizes, and verifies the banner"


def check_no_secrets(workflow: dict[str, Any]) -> str:
    serialized = json.dumps(workflow, sort_keys=True)
    if "secrets." in serialized or "secrets[" in serialized:
        raise AssertionError("CI baseline must not reference repository secrets")
    return "no secret references in ci.yml"


def check_artifact_flow(workflow: dict[str, Any]) -> str:
    uploads = _action_steps(workflow, "actions/upload-artifact@")
    downloads = _action_steps(workflow, "actions/download-artifact@")
    if len(uploads) != 3:
        raise AssertionError(
            "expected health, capture, and fixture upload-artifact steps"
        )
    if len(downloads) != 1:
        raise AssertionError("expected exactly one download-artifact step")

    health_uploads = [
        step for step in uploads if (step.get("with") or {}).get("name") == ARTIFACT_NAME
    ]
    if len(health_uploads) != 1:
        raise AssertionError(
            f"expected exactly one health artifact upload named {ARTIFACT_NAME}"
        )
    upload_with = health_uploads[0].get("with") or {}
    if str(upload_with.get("retention-days")) != "14":
        raise AssertionError("artifact retention-days must be 14")
    if upload_with.get("if-no-files-found") != "error":
        raise AssertionError("upload-artifact must fail when the report is missing")

    capture_uploads = [
        step
        for step in uploads
        if str((step.get("with") or {}).get("name", "")).startswith(
            CAPTURE_ARTIFACT_PREFIX
        )
    ]
    if len(capture_uploads) != 1:
        raise AssertionError("expected one capture build artifact upload")
    capture_with = capture_uploads[0].get("with") or {}
    if "github.event.pull_request.head.sha || github.sha" not in str(
        capture_with.get("name", "")
    ):
        raise AssertionError("capture build artifact name must use the PR head SHA")
    if capture_with.get("if-no-files-found") != "error":
        raise AssertionError("capture build artifact must fail when files are missing")
    if str(capture_with.get("retention-days")) != "14":
        raise AssertionError("capture build artifact retention-days must be 14")
    capture_path = str(capture_with.get("path", ""))
    for required in (
        "poc/capture-gateway/dist/capture-gateway",
        "poc/capture-gateway/dist/capture-gateway.sha256",
        "poc/capture-gateway/dist/capture-gateway-linux-amd64.tar.gz",
        "poc/capture-gateway/dist/capture-gateway-linux-amd64.tar.gz.sha256",
        "poc/capture-gateway/dist/build-manifest.json",
    ):
        if required not in capture_path:
            raise AssertionError(f"capture build artifact is missing {required}")

    fixture_uploads = [
        step
        for step in uploads
        if str((step.get("with") or {}).get("name", "")).startswith(
            FIXTURE_ARTIFACT_PREFIX
        )
    ]
    if len(fixture_uploads) != 1:
        raise AssertionError("expected one measurement fixture artifact upload")
    fixture_with = fixture_uploads[0].get("with") or {}
    if "github.event.pull_request.head.sha || github.sha" not in str(
        fixture_with.get("name", "")
    ):
        raise AssertionError("fixture artifact name must use the PR head SHA")
    if fixture_with.get("if-no-files-found") != "error":
        raise AssertionError("fixture artifact must fail when files are missing")
    if str(fixture_with.get("retention-days")) != "30":
        raise AssertionError("fixture artifact retention-days must be 30")
    if "latest" in str(fixture_with.get("name", "")).lower():
        raise AssertionError("fixture artifact name must not contain latest")
    fixture_path = str(fixture_with.get("path", ""))
    if "poc/measurement-fixture/build/payload/" not in fixture_path:
        raise AssertionError("fixture artifact must upload build/payload/")

    download_with = downloads[0].get("with") or {}
    if download_with.get("name") != ARTIFACT_NAME:
        raise AssertionError("gate must download the same artifact name")
    return (
        "health report and commit-named capture and fixture artifacts are "
        "uploaded once and retained"
    )


def check_gate(workflow: dict[str, Any]) -> str:
    gate = workflow.get("jobs", {}).get(GATE_JOB)
    if not isinstance(gate, dict):
        raise AssertionError(f"missing job: {GATE_JOB}")
    if gate.get("name") != "CI gate":
        raise AssertionError("ci-gate must be named 'CI gate'")
    needs = gate.get("needs")
    if not isinstance(needs, list) or set(needs) != {
        POLICY_JOB,
        HEALTH_JOB,
        CAPTURE_JOB,
        CAPTURE_LINT_JOB,
        FIXTURE_JOB,
    }:
        raise AssertionError(
            "ci-gate must need policy, health, capture, capture-lint, and "
            "measurement-fixture jobs"
        )
    if gate.get("if") != "always()":
        raise AssertionError("ci-gate must use if: always() to report failures")
    return (
        "CI gate requires the policy, health, capture, capture-lint, and "
        "measurement-fixture jobs"
    )


def check_capture_contract() -> str:
    gateway_root = ROOT / "poc" / "capture-gateway"
    go_mod = (gateway_root / "go.mod").read_text(encoding="utf-8")
    if "module github.com/Cxiyuan/xbits-NTM/poc/capture-gateway" not in go_mod:
        raise AssertionError("capture gateway module path is not the repository convention")
    if not re.search(r"^go 1\.27\.5$", go_mod, re.MULTILINE):
        raise AssertionError("capture gateway go.mod must pin go 1.27.5")

    openapi = yaml.safe_load(
        (gateway_root / "api" / "openapi.yaml").read_text(encoding="utf-8")
    )
    if not isinstance(openapi, dict) or openapi.get("openapi") != "3.1.0":
        raise AssertionError("capture gateway OpenAPI must be 3.1.0")
    if openapi.get("info", {}).get("version") != "0.3.0":
        raise AssertionError("capture gateway OpenAPI must be 0.3.0")
    paths = openapi.get("paths", {})
    for required_path in (
        "/v1/capture",
        "/v1/capture/capabilities",
        "/v1/config/desired",
        "/v1/config/applied",
        "/v1/feeds",
        "/v1/filters/{filter_id}",
        "/v1/recordings",
        "/v1/recordings/{recording_id}/download-ticket",
        "/v1/recordings/{recording_id}/artifact",
        "/v1/metrics",
        "/v1/logs",
        "/v1/ui/session",
        "/v1/ui/session/renew",
        "/v1/ui/overview",
        "/healthz",
        "/readyz",
    ):
        if required_path not in paths:
            raise AssertionError(f"OpenAPI is missing {required_path}")
    filter_paths = paths["/v1/filters/{filter_id}"]
    if "get" not in filter_paths or "put" not in filter_paths:
        raise AssertionError("filter detail must support GET and PUT")
    filter_schema = (
        filter_paths["get"]["responses"]["200"]["content"]["application/json"][
            "schema"
        ]
    )
    if filter_schema.get("$ref") != "#/components/schemas/FilterDetail":
        raise AssertionError("GET filter must return the full FilterDetail contract")
    session_paths = paths["/v1/ui/session"]
    if "post" not in session_paths or "delete" not in session_paths:
        raise AssertionError("UI session must define login and logout")
    if "post" not in paths["/v1/ui/session/renew"]:
        raise AssertionError("UI session must define renewal")
    history_policy = openapi.get("x-metrics-history-policy", {})
    if history_policy.get("probe_server_time_series") != "none":
        raise AssertionError("capture gateway v0.3 must not advertise a server time series")
    if "/v1/metrics/series" in paths:
        raise AssertionError("capture gateway v0.3 must not expose a time-series endpoint")
    fixture_policy = openapi.get("x-ui-fixture-policy", {})
    if fixture_policy.get("consumer") != "tester-only":
        raise AssertionError("UI contract fixtures must be tester-owned outputs")
    if fixture_policy.get("frontend_authored_mocks") != "forbidden":
        raise AssertionError("frontend-authored contract mocks must be forbidden")
    if len(fixture_policy.get("fixture_cases", [])) != 12:
        raise AssertionError("UI contract fixture policy must declare all 12 cases")
    tls_policy = openapi.get("x-ui-tls-policy", {})
    if tls_policy.get("termination") != "capture-gateway":
        raise AssertionError("v0.3 UI TLS must terminate at capture-gateway")
    if tls_policy.get("non_loopback_plain_http") != "forbidden":
        raise AssertionError("non-loopback plaintext UI must be forbidden")

    for relative_path in (
        "harness/manifests/imix.json",
        "harness/manifests/64b.json",
        "harness/manifests/upload.json",
        "harness/schemas/result.v1.schema.json",
        "harness/schemas/upload-result.v1.schema.json",
    ):
        json.loads((gateway_root / relative_path).read_text(encoding="utf-8"))
    return "capture gateway module, OpenAPI, and harness JSON contracts are present"


def check_capture_jobs(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict):
        raise AssertionError("workflow jobs must be a mapping")
    for job_name, expected_name in (
        (CAPTURE_JOB, "Capture gateway P0"),
        (CAPTURE_LINT_JOB, "Capture gateway lint"),
    ):
        job = jobs.get(job_name)
        if not isinstance(job, dict):
            raise AssertionError(f"missing job: {job_name}")
        if job.get("name") != expected_name:
            raise AssertionError(f"{job_name} must be named {expected_name!r}")
        if job.get("runs-on") != EXPECTED_RUNNER:
            raise AssertionError(f"{job_name} must use {EXPECTED_RUNNER}")
        if job.get("permissions") != EXPECTED_PERMISSIONS:
            raise AssertionError(f"{job_name} must use contents: read")

    capture = json.dumps(jobs[CAPTURE_JOB], sort_keys=True)
    for required in (
        "go-version",
        "1.27.5",
        "go test -count=1 ./...",
        "go vet ./...",
        "-trimpath",
        "-buildvcs=true",
        "-ldflags",
        "main.version=${VERSION}",
        "main.commit=${BUILD_SHA}",
        "BUILD_SHA",
        "github.event.pull_request.head.sha || github.sha",
        "head_sha",
        "github_event_sha",
        "p0-${{ github.event.pull_request.head.sha || github.sha }}",
        "-o dist/capture-gateway ./cmd/capture-gateway",
        "sha256sum",
        "dist/build-manifest.json",
        "capture-gateway-linux-amd64-",
        "harness/scripts/check-result.py",
        "harness/scripts/check-upload-result.py",
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    ):
        if required not in capture:
            raise AssertionError(f"capture job is missing {required!r}")
    if "CGO_ENABLED" not in capture or '"GOARCH": "amd64"' not in capture:
        raise AssertionError("capture job must pin CGO_ENABLED=0 and linux/amd64")

    lint_text = json.dumps(jobs[CAPTURE_LINT_JOB], sort_keys=True)
    for required in (
        "golangci/golangci-lint-action@ba0d7d2ec06a0ea1cb5fa41b2e4a3ab91d21278a",
        "v2.16.0",
        "poc/capture-gateway",
    ):
        if required not in lint_text:
            raise AssertionError(f"capture lint job is missing {required!r}")

    gate_text = json.dumps(jobs.get(GATE_JOB, {}), sort_keys=True)
    for required in ("CAPTURE_RESULT", "LINT_RESULT", CAPTURE_JOB, CAPTURE_LINT_JOB):
        if required not in gate_text:
            raise AssertionError(f"ci-gate does not enforce {required}")
    return "capture test/vet/build and pinned lint jobs strengthen the CI gate"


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
    record("dev-docs-local-only", check_dev_docs_local_only)
    record("platform-baseline", check_platform_baseline)
    record("no-placeholder-artifacts", check_no_placeholder_artifacts)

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
        ("measurement-fixture-job", check_measurement_fixture_job),
        ("no-secrets", check_no_secrets),
        ("artifact-reuse", check_artifact_flow),
        ("ci-gate-job", check_gate),
        ("capture-jobs", check_capture_jobs),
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

    record("capture-contract", check_capture_contract)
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
