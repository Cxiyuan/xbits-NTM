#!/usr/bin/env python3
"""Repository health checks for the xbits-NTM CI baseline.

The tracked repository is intentionally limited to workflows, code, tests,
dependencies, and CI scripts. Development documentation is kept local-only and
must not be tracked. These checks cover repository invariants and the security
properties of the CI baseline. They intentionally do not invent business builds,
ISO packaging, or releases: the Probe ISO workflow is the one approved offline
media packager and it is held to the same no-secret/no-registry/no-push rules.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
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
UI_FIXTURES_WORKFLOW = WORKFLOW_DIR / "ui-fixtures.yml"
RULES_IMAGE_WORKFLOW = WORKFLOW_DIR / "rules-image.yml"
ENGINE_IMAGE_WORKFLOW = WORKFLOW_DIR / "engine-images.yml"
PROBE_ISO_WORKFLOW = WORKFLOW_DIR / "probe-iso.yml"
PROBE_ISO_RELEASE_WORKFLOW = WORKFLOW_DIR / "probe-iso-release.yml"
REPORT_PATH = ROOT / "ci-artifacts" / "repo-health.json"
CONTRACT_FIXTURE = "tests/fixtures/item63-contracts-v0.6.3.tar.gz"

REQUIRED_FILES = (
    ".gitignore",
    ".github/workflows/ci.yml",
    ".github/workflows/ui-fixtures.yml",
    ".github/workflows/engine-images.yml",
    ".github/workflows/probe-iso-release.yml",
    "ci/requirements.txt",
    "ci/requirements-poc.txt",
    "scripts/ci/repo_health.py",
    "scripts/ci/release_engine_image.py",
    "scripts/ci/publish_probe_iso_release.py",
    "scripts/ci/contract_archive.py",
    "scripts/ci/contract_limitations.py",
    "scripts/ci/create_contract_fixture.py",
    "scripts/ci/verify_contract_package.py",
    "scripts/ci/verify_db_v07_r4.py",
    "scripts/ci/verify_suricata_deploy.py",
    "scripts/ci/update_m1_evidence.py",
    "tools/tests/test_poc_tools.py",
    "poc/capture-gateway/go.mod",
    "poc/probe-control/go.mod",
    "poc/capture-gateway/.golangci.yml",
    "poc/capture-gateway/api/openapi.yaml",
    "poc/capture-gateway/harness/manifests/imix.json",
    "poc/capture-gateway/harness/manifests/64b.json",
    "poc/capture-gateway/harness/manifests/upload.json",
    "poc/capture-gateway/harness/schemas/result.v1.schema.json",
    "poc/capture-gateway/harness/schemas/upload-result.v1.schema.json",
    ".github/workflows/probe-iso.yml",
    "probe-iso/build/build-iso.sh",
    "probe-iso/build/probe_iso.py",
    "probe-iso/autoinstall/autoinstall.yaml",
    "probe-iso/installer/xbits-probe-install.sh",
    "probe-iso/installer/xbits-probe-firstboot.sh",
    "probe-iso/installer/xbits-probe-firstboot.service",
    "probe-iso/installer/xbits-probe-render-config.py",
    "probe-iso/installer/xbits-probe-verify.sh",
    "probe-iso/installer/xbits-probe-uninstall.sh",
    "probe-iso/installer/probe-install.env.example",
    "probe-iso/iso/DEPLOYMENT.txt",
    "tests/ci/test_probe_iso.py",
    "src/xbits_ntm/__init__.py",
    "src/xbits_ntm/contracts.py",
    "src/xbits_ntm/run_manifest.py",
    "src/xbits_ntm/contract-pin.json",
    "src/xbits_ntm/db/field_catalog_v0.7.json",
    "src/xbits_ntm/db/field_overlay_v0.7_r4.json",
    "src/xbits_ntm/db/db_observation_v1.schema.json",
    "src/xbits_ntm/db/db_algorithms_v1.json",
    "poc/zeek-plugin-xbits-db/CMakeLists.txt",
    "poc/engine-images/suricata/Dockerfile",
    "poc/engine-images/zeek/Dockerfile.zeek-902",
    "poc/engine-images/ndpi/Dockerfile.ndpi-exporter",
    "poc/zeek-site/field-coverage-db-v0.7-r4.json",
    "src/xbits_ntm/schemas/contract-bundle-manifest-v1.schema.json",
    "src/xbits_ntm/schemas/contract-pin-v1.schema.json",
    "src/xbits_ntm/schemas/run-manifest-v1.schema.json",
    "src/xbits_ntm/schemas/run-snapshot-v1.schema.json",
    "tests/fixtures/run-manifest-offline.json",
    "tests/fixtures/run-manifest-online.json",
    CONTRACT_FIXTURE,
    "tests/fixtures/item63-contract-attestation.json",
    "tests/test_contracts.py",
    "tests/test_run_manifest.py",
    "tests/ci/test_probe_iso_release.py",
)
EXPECTED_RUNNER = "ubuntu-24.04"
EXPECTED_PERMISSIONS = {"contents": "read"}
CAPTURE_RELEASE_PERMISSIONS = {"contents": "read", "actions": "read"}
PROBE_RELEASE_PREPARE_PERMISSIONS = {"contents": "read", "actions": "read"}
PROBE_RELEASE_PUBLISH_PERMISSIONS = {"contents": "write"}
ARTIFACT_NAME = "repo-health-x64-${{ github.sha }}"
CAPTURE_ARTIFACT_PREFIX = "capture-gateway-linux-amd64-"
FRONTEND_ARTIFACT_PREFIX = "xbits-ntm-ui-linux-x64-"
ENGINE_IMAGE_INVENTORY = ROOT / "poc" / "engine-images" / "images.json"
LEGACY_CAPTURE_IMAGES = (
    ROOT / "poc" / "capture-gateway" / "deploy" / "images.json"
)
LEGACY_BUILD_GUIDE = (
    ROOT / "poc" / "capture-gateway" / "scripts" / "build" / "接入说明.txt"
)
CAPTURE_DEPLOYMENT_GUIDE = (
    ROOT / "poc" / "capture-gateway" / "deploy" / "DEPLOYMENT.txt"
)
CAPTURE_ENGINE_COMPOSE = (
    ROOT
    / "poc"
    / "capture-gateway"
    / "deploy"
    / "docker-compose.engines.yml"
)
POLICY_JOB = "pr-author-policy"
HEALTH_JOB = "repository-health"
TOOL_JOB = "poc-tools"
DB_FIXTURES_JOB = "db-fixtures"
DB_RUNTIME_JOB = "db-runtime"
PROBE_CONTROL_JOB = "probe-control"
PROBE_CONTROL_GO_VERSION = "1.27.5"
PROBE_CONTROL_SETUP_GO = (
    "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"
)
GATE_JOB = "ci-gate"
CAPTURE_JOB = "capture-gateway-p0"
CAPTURE_LINT_JOB = "capture-gateway-lint"
FRONTEND_UI_JOB = "frontend-ui"
FRONTEND_NODE_VERSION = "22.24.0"
CSP_EVIDENCE_UPLOAD = "Upload CSP evidence"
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
    {
        POLICY_JOB,
        HEALTH_JOB,
        GATE_JOB,
        CAPTURE_JOB,
        CAPTURE_LINT_JOB,
        FRONTEND_UI_JOB,
        TOOL_JOB,
        DB_FIXTURES_JOB,
        DB_RUNTIME_JOB,
        PROBE_CONTROL_JOB,
    }
)
DB_RUNTIME_CTEST_NAMES = (
    "xbits_db_interface_test",
    "xbits_db_shared_runtime_test",
    "xbits_db_tls_state_machine_test",
    "xbits_db_emitter_test",
    "xbits_db_session_runtime_test",
    "xbits_db_tcp_header_test",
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
    "podman buildx",
    "buildah",
    "buildctl",
    "nerdctl",
    "docker push",
    "podman push",
    "gh release",
    "ghcr.io",
    "skopeo",
    "crane",
    "oras",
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
ENGINE_RELEASE_BUILD_ACTION = (
    "docker/build-push-action@10e90e3645eae34f1e60eeb005ba3a3d33f178e8"
)
ENGINE_RELEASE_BUILDX_ACTION = (
    "docker/setup-buildx-action@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f"
)
PROBE_RELEASE_CHECKOUT_ACTION = (
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
)
PROBE_RELEASE_SETUP_PYTHON_ACTION = (
    "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
)
PROBE_RELEASE_UPLOAD_ARTIFACT_ACTION = (
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
)
PROBE_RELEASE_DOWNLOAD_ARTIFACT_ACTION = (
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
)
ISO_MARKERS = ("xbits-ntm-platform-", "xbits-ntm-probe-", ".iso")
# The Probe ISO workflow is the one approved ISO packager.  It may use the
# offline media build tools, but it still may not build or push images and it
# still may not publish a GitHub release.
PROBE_ISO_ALLOWED_BUILD_TOKENS = frozenset(
    {
        "xorriso",
        "mkisofs",
        "genisoimage",
        "live-build",
        "lb build",
        "debootstrap",
    }
)
PROBE_ISO_FORBIDDEN_TOKENS = tuple(
    token
    for token in FORBIDDEN_WORKFLOW_TOKENS
    if token not in PROBE_ISO_ALLOWED_BUILD_TOKENS
)

PUBLIC_RULES_EXPOSURE_TOKENS = (
    "fetch_source.py",
    "build_ruleset.py",
    "package_release.py",
    "publish_image.py",
    "oci_metadata.py",
    "rules-image",
    "suricata-ruleset-build-",
    "rules-image-oci-",
    "rules-image-publish-manifest-",
    "xbits-ntm-suricata-rules",
    "xbits-suricata-rules-linux-amd64.tar",
    "emerging.rules",
    "poc/suricata-rules/ruleset",
    "rules-by-event-type",
)
TRACKED_RULES_PAYLOAD_NAMES = frozenset(
    {
        "emerging.rules.tar.gz",
        "xbits-suricata-ruleset.tar.gz",
        "xbits-suricata-rules-linux-amd64.tar",
    }
)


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


def check_contract_fixture_wiring() -> str:
    workflow = CI_WORKFLOW.read_text(encoding="utf-8")
    expected = f"scripts/ci/verify_contract_package.py {CONTRACT_FIXTURE}"
    if expected not in workflow:
        raise AssertionError(f"CI must verify the versioned contract fixture: {CONTRACT_FIXTURE}")
    if "item63-contracts-v0.1.tar.gz" in workflow:
        raise AssertionError("CI still references the superseded v0.1 fixture path")
    return f"CI verifies {CONTRACT_FIXTURE}"


def _is_dev_doc_path(path: str) -> bool:
    # Development documentation is local-only everywhere in the tracked tree,
    # not just at the repository root or under docs/.  This catches files such
    # as tools/notes/README.md and tools/docs/design.md.
    return path.lower().endswith(".md")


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


class UniqueKeyBaseLoader(yaml.BaseLoader):
    """BaseLoader that rejects duplicate mapping keys instead of overwriting them."""

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[str, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(
                None, None, "expected a mapping node", node.start_mark
            )
        mapping: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found a non-string key",
                    key_node.start_mark,
                )
            if key in mapping:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def parse_workflow_text(text: str, source: str) -> dict[str, Any]:
    try:
        data = yaml.load(text, Loader=UniqueKeyBaseLoader)
    except yaml.YAMLError as exc:
        raise AssertionError(f"{source} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise AssertionError(f"{source} is not a YAML mapping")
    return data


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
        parsed[path] = parse_workflow_text(text, str(path.relative_to(ROOT)))

    return parsed


def _permissions_request_package_write(permissions: Any) -> bool:
    if isinstance(permissions, str):
        return permissions.strip().lower() == "write-all"
    if not isinstance(permissions, dict):
        return False
    return str(permissions.get("packages", "")).strip().lower() in {"write", "admin"}


def _permissions_have_write(permissions: Any) -> bool:
    if isinstance(permissions, str):
        return permissions.strip().lower() in {"write-all", "write", "admin"}
    if not isinstance(permissions, dict):
        return False
    return any(
        str(value).strip().lower() in {"write", "write-all", "admin"}
        for value in permissions.values()
    )


def _is_tracked_rules_payload_path(relative_path: str) -> bool:
    normalized = relative_path.replace("\\", "/").lower()
    basename = normalized.rsplit("/", 1)[-1]
    if (
        normalized.startswith("poc/suricata-rules/")
        and normalized.endswith(".rules")
    ):
        return True
    if basename in TRACKED_RULES_PAYLOAD_NAMES:
        return True
    if "/rules-by-event-type/" in f"/{normalized}":
        return True
    if normalized.startswith("poc/suricata-rules/ruleset/"):
        return True
    return normalized == "poc/suricata-rules/fetch_source.py"


def check_no_fake_build_release(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    for path, workflow in workflows.items():
        relative = path.relative_to(ROOT)
        engine_release = path == ENGINE_IMAGE_WORKFLOW
        probe_iso = path == PROBE_ISO_WORKFLOW
        probe_release = path == PROBE_ISO_RELEASE_WORKFLOW
        triggers = workflow.get("on")
        if isinstance(triggers, dict):
            if "release" in triggers:
                raise AssertionError(
                    f"{relative} must not define a release trigger before real "
                    "ISO tooling exists"
                )
            push = triggers.get("push")
            if isinstance(push, dict) and "tags" in push and not (probe_iso or probe_release):
                raise AssertionError(
                    f"{relative} must not trigger on tag pushes before real ISO "
                    "tooling exists"
                )

        serialized_workflow = json.dumps(workflow, sort_keys=True).lower()
        if re.search(r"\bsecrets\s*[.\[]", serialized_workflow):
            raise AssertionError(
                f"{relative} must not reference repository secrets in the public repository"
            )

        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            raise AssertionError(f"{relative} jobs must be a mapping")
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if job.get("runs-on") != EXPECTED_RUNNER:
                raise AssertionError(
                    f"{relative}:{job_name} must use runs-on: {EXPECTED_RUNNER}"
                )
            serialized = json.dumps(job, sort_keys=True).lower()
            if probe_release:
                forbidden_tokens = ()
            elif probe_iso:
                forbidden_tokens = PROBE_ISO_FORBIDDEN_TOKENS
            else:
                forbidden_tokens = FORBIDDEN_WORKFLOW_TOKENS
            for token in forbidden_tokens:
                if token in serialized:
                    raise AssertionError(
                        f"{relative}:{job_name} contains forbidden build/release "
                        f"token {token!r}"
                    )
            forbidden_actions = FORBIDDEN_RELEASE_ACTIONS
            if engine_release:
                forbidden_actions = tuple(
                    action
                    for action in FORBIDDEN_RELEASE_ACTIONS
                    if not action.startswith("docker/build-push-action")
                )
            for action in forbidden_actions:
                if action in serialized:
                    raise AssertionError(
                        f"{relative}:{job_name} uses forbidden release action "
                        f"{action!r}"
                    )
            if not (probe_iso or probe_release):
                for marker in ISO_MARKERS:
                    if marker in serialized:
                        raise AssertionError(
                            f"{relative}:{job_name} references ISO artifact marker "
                            f"{marker!r}"
                        )
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                raise AssertionError(f"{relative}:{job_name} steps must be a list")
            for step in steps:
                if not isinstance(step, dict) or "uses" not in step:
                    continue
                reference = str(step["uses"])
                if PINNED_ACTION.fullmatch(reference) is None:
                    raise AssertionError(
                        f"{relative}:{job_name} action is not pinned to a full "
                        f"commit SHA: {reference}"
                    )

    ci_jobs = workflows[CI_WORKFLOW].get("jobs", {})
    if not isinstance(ci_jobs, dict) or set(ci_jobs) != BASELINE_JOBS:
        raise AssertionError(
            "ci.yml must contain only the baseline jobs before real ISO tooling "
            f"exists; found {sorted(ci_jobs) if isinstance(ci_jobs, dict) else ci_jobs}"
        )
    return (
        "no fake ISO build/release jobs outside the exact publisher whitelist, "
        "unapproved tag triggers, ISO artifacts, unpinned actions, non-x64 "
        "runners, or repository secret references"
    )


def check_global_workflow_permissions(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    write_jobs: list[str] = []
    for path, workflow in workflows.items():
        relative = path.relative_to(ROOT).as_posix()
        top_level = workflow.get("permissions")
        if top_level != EXPECTED_PERMISSIONS:
            raise AssertionError(
                f"{relative} workflow permissions must be exactly "
                f"{EXPECTED_PERMISSIONS}"
            )
        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            raise AssertionError(f"{relative} jobs must be a mapping")
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            effective = job.get("permissions", top_level)
            if not _permissions_have_write(effective):
                continue
            label = f"{relative}:{job_name}"
            write_jobs.append(label)
            if (
                path != PROBE_ISO_RELEASE_WORKFLOW
                or job_name != "publish"
                or effective != PROBE_RELEASE_PUBLISH_PERMISSIONS
            ):
                raise AssertionError(
                    f"{label} is the only job allowed any write permission and must "
                    f"be exactly {PROBE_RELEASE_PUBLISH_PERMISSIONS}"
                )
    expected = [
        f"{PROBE_ISO_RELEASE_WORKFLOW.relative_to(ROOT).as_posix()}:publish"
    ]
    if write_jobs != expected:
        raise AssertionError(
            f"repository must have exactly one write job {expected}, found {write_jobs}"
        )
    return "only probe-iso-release.yml:publish has write permission; every job is read-only"


def _normalized_workflow_run(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AssertionError(f"probe-iso-release.yml {field} must be a shell block")
    return " ".join(value.replace("\\\n", " ").split())


def check_probe_iso_release_workflow(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    """Verify the sole write-capable publisher remains tag-only and narrow."""
    workflow = workflows.get(PROBE_ISO_RELEASE_WORKFLOW)
    if workflow is None:
        raise AssertionError(".github/workflows/probe-iso-release.yml is missing")
    if set(workflow) != {"name", "on", "permissions", "concurrency", "jobs"}:
        raise AssertionError(
            "probe-iso-release.yml may define only name, on, permissions, "
            "concurrency, and jobs"
        )
    if workflow.get("name") != "Publish Probe ISO Release":
        raise AssertionError("probe-iso-release.yml name must be Publish Probe ISO Release")
    if workflow.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError("probe-iso-release.yml must be contents:read at workflow level")
    triggers = workflow.get("on")
    if not isinstance(triggers, dict) or set(triggers) != {"push"}:
        raise AssertionError("probe-iso-release.yml must have push as its only trigger")
    if triggers.get("push") != {"tags": ["probe-iso-v*"]}:
        raise AssertionError(
            "probe-iso-release.yml must push only on tags matching probe-iso-v*"
        )
    if workflow.get("concurrency") != {
        "group": "probe-iso-release-${{ github.ref }}",
        "cancel-in-progress": "false",
    }:
        raise AssertionError("probe-iso-release.yml must serialize releases without cancellation")

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != {"prepare", "publish"}:
        raise AssertionError("probe-iso-release.yml jobs must be exactly prepare and publish")
    prepare = jobs["prepare"]
    publish = jobs["publish"]
    if set(prepare) != {"name", "runs-on", "timeout-minutes", "permissions", "steps"}:
        raise AssertionError("probe-iso-release.yml:prepare has unexpected keys")
    if set(publish) != {
        "name",
        "needs",
        "runs-on",
        "timeout-minutes",
        "permissions",
        "steps",
    }:
        raise AssertionError("probe-iso-release.yml:publish has unexpected keys")
    for job_name in ("prepare", "publish"):
        if jobs[job_name].get("runs-on") != EXPECTED_RUNNER:
            raise AssertionError(
                f"probe-iso-release.yml:{job_name} must use runs-on: {EXPECTED_RUNNER}"
            )
    if prepare.get("permissions") != PROBE_RELEASE_PREPARE_PERMISSIONS:
        raise AssertionError(
            "probe-iso-release.yml:prepare permissions must be exactly "
            f"{PROBE_RELEASE_PREPARE_PERMISSIONS}"
        )
    if publish.get("permissions") != PROBE_RELEASE_PUBLISH_PERMISSIONS:
        raise AssertionError(
            "probe-iso-release.yml:publish permissions must be exactly contents:write"
        )
    if publish.get("needs") != "prepare":
        raise AssertionError("probe-iso-release.yml:publish must need prepare")
    expected_timeouts = {"prepare": "90", "publish": "60"}
    for job_name, timeout in expected_timeouts.items():
        if jobs[job_name].get("timeout-minutes") != timeout:
            raise AssertionError(
                f"probe-iso-release.yml:{job_name} timeout-minutes must be {timeout}"
            )

    prepare_steps = prepare.get("steps")
    publish_steps = publish.get("steps")
    if not isinstance(prepare_steps, list) or len(prepare_steps) != 4:
        raise AssertionError("probe-iso-release.yml:prepare must have exactly four steps")
    if not isinstance(publish_steps, list) or len(publish_steps) != 4:
        raise AssertionError("probe-iso-release.yml:publish must have exactly four steps")

    def checkout_step(step: dict[str, Any], label: str) -> None:
        if set(step) != {"name", "uses", "with"}:
            raise AssertionError(f"probe-iso-release.yml {label} checkout has unexpected keys")
        if step.get("uses") != PROBE_RELEASE_CHECKOUT_ACTION:
            raise AssertionError(f"probe-iso-release.yml {label} checkout must use the pinned action")
        if step.get("with") != {
            "ref": "${{ github.sha }}",
            "persist-credentials": "false",
        }:
            raise AssertionError(f"probe-iso-release.yml {label} checkout is not digest-bound")

    def setup_python_step(step: dict[str, Any], label: str) -> None:
        if set(step) != {"name", "uses", "with"}:
            raise AssertionError(f"probe-iso-release.yml {label} setup-python has unexpected keys")
        if step.get("uses") != PROBE_RELEASE_SETUP_PYTHON_ACTION:
            raise AssertionError(
                f"probe-iso-release.yml {label} setup-python must use the pinned action"
            )
        if step.get("with") != {"python-version": "3.12.8"}:
            raise AssertionError("probe-iso-release.yml Python version must be exactly 3.12.8")

    for job_name, steps in (("prepare", prepare_steps), ("publish", publish_steps)):
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                raise AssertionError(f"probe-iso-release.yml:{job_name}[{index}] must be a mapping")
            if set(step) & {"if", "continue-on-error", "working-directory", "timeout-minutes"}:
                raise AssertionError(
                    f"probe-iso-release.yml:{job_name}[{index}] cannot override execution"
                )
    checkout_step(prepare_steps[0], "prepare[0]")
    checkout_step(publish_steps[0], "publish[0]")
    setup_python_step(prepare_steps[1], "prepare[1]")
    setup_python_step(publish_steps[1], "publish[1]")

    prepare_command = prepare_steps[2]
    if set(prepare_command) != {"name", "shell", "env", "run"}:
        raise AssertionError("probe-iso-release.yml prepare command has unexpected keys")
    if prepare_command.get("shell") != "bash":
        raise AssertionError("probe-iso-release.yml prepare command must use bash")
    if prepare_command.get("env") != {
        "GH_TOKEN": "${{ github.token }}",
        "RELEASE_REPOSITORY": "${{ github.repository }}",
        "RELEASE_REF": "${{ github.ref }}",
        "RELEASE_HEAD_SHA": "${{ github.sha }}",
    }:
        raise AssertionError("probe-iso-release.yml prepare environment must be exact")
    prepare_run = _normalized_workflow_run(prepare_command.get("run"), "prepare run")
    expected_prepare_run = _normalized_workflow_run('''set -euo pipefail
sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc \\
  /opt/hostedtoolcache/CodeQL /usr/local/share/boost
sudo docker image prune --all --force >/dev/null 2>&1 || true
df -h /
python3 scripts/ci/publish_probe_iso_release.py prepare \\
  --repository "$RELEASE_REPOSITORY" \\
  --ref "$RELEASE_REF" \\
  --head-sha "$RELEASE_HEAD_SHA" \\
  --work-dir "$RUNNER_TEMP/probe-iso-release-work" \\
  --output-dir "$RUNNER_TEMP/probe-iso-release-assets"''', "expected prepare run")
    if prepare_run != expected_prepare_run:
        raise AssertionError("probe-iso-release.yml prepare command drifted from the fixed invocation")

    upload = prepare_steps[3]
    if set(upload) != {"name", "uses", "with"}:
        raise AssertionError("probe-iso-release.yml upload step has unexpected keys")
    if upload.get("uses") != PROBE_RELEASE_UPLOAD_ARTIFACT_ACTION:
        raise AssertionError("probe-iso-release.yml upload artifact action is not the allowed pin")
    if upload.get("with") != {
        "name": "probe-iso-release-${{ github.run_id }}-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/probe-iso-release-assets/",
        "if-no-files-found": "error",
        "retention-days": "1",
        "compression-level": "0",
    }:
        raise AssertionError("probe-iso-release.yml upload configuration is not the fixed same-run artifact")

    download = publish_steps[2]
    if set(download) != {"name", "uses", "with"}:
        raise AssertionError("probe-iso-release.yml download step has unexpected keys")
    if download.get("uses") != PROBE_RELEASE_DOWNLOAD_ARTIFACT_ACTION:
        raise AssertionError("probe-iso-release.yml download artifact action is not the allowed pin")
    if download.get("with") != {
        "name": "probe-iso-release-${{ github.run_id }}-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/probe-iso-release-assets",
    }:
        raise AssertionError(
            "probe-iso-release.yml publish must download only the named same-run artifact"
        )

    publish_command = publish_steps[3]
    if set(publish_command) != {"name", "shell", "env", "run"}:
        raise AssertionError("probe-iso-release.yml publish command has unexpected keys")
    if publish_command.get("shell") != "bash":
        raise AssertionError("probe-iso-release.yml publish command must use bash")
    if publish_command.get("env") != {
        "GITHUB_TOKEN": "${{ github.token }}",
        "RELEASE_REPOSITORY": "${{ github.repository }}",
        "RELEASE_REF": "${{ github.ref }}",
        "RELEASE_HEAD_SHA": "${{ github.sha }}",
    }:
        raise AssertionError("probe-iso-release.yml publish environment must be exact")
    publish_run = _normalized_workflow_run(publish_command.get("run"), "publish run")
    expected_publish_run = _normalized_workflow_run('''set -euo pipefail
python3 scripts/ci/publish_probe_iso_release.py publish \\
  --repository "$RELEASE_REPOSITORY" \\
  --ref "$RELEASE_REF" \
  --head-sha "$RELEASE_HEAD_SHA" \
  --assets-dir "$RUNNER_TEMP/probe-iso-release-assets"''', "expected publish run")
    if publish_run != expected_publish_run:
        raise AssertionError("probe-iso-release.yml publish command drifted from the fixed invocation")

    serialized = json.dumps(workflow, sort_keys=True).lower()
    if re.search(r"\bsecrets\s*[.\[]", serialized):
        raise AssertionError("probe-iso-release.yml must not reference repository secrets")
    if "github-token" in json.dumps(download, sort_keys=True):
        raise AssertionError("publish artifact download must not pass a cross-run github-token")
    for token in (
        "docker push",
        "podman push",
        "ghcr.io",
        "skopeo",
        "registry",
        "write-all",
        "pull_request",
        "workflow_run",
        "workflow_dispatch",
    ):
        if token in serialized:
            raise AssertionError(f"probe-iso-release.yml contains forbidden token {token!r}")
    for step in prepare_steps + publish_steps:
        if "uses" in step and PINNED_ACTION.fullmatch(str(step["uses"])) is None:
            raise AssertionError(
                f"probe-iso-release.yml action is not pinned to a full commit SHA: {step['uses']}"
            )
    return (
        "Probe ISO release is push-tag-only, prepare is read-only with actions:read, "
        "and publish is the sole contents:write job using only a same-run artifact"
    )


def check_engine_image_release_workflow(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    workflow = workflows.get(ENGINE_IMAGE_WORKFLOW)
    if workflow is None:
        raise AssertionError(".github/workflows/engine-images.yml is missing")
    if workflow.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            "engine-images.yml top-level permissions must be exactly contents: read; "
            f"got {workflow.get('permissions')!r}"
        )

    triggers = workflow.get("on")
    if not isinstance(triggers, dict):
        raise AssertionError("engine-images.yml must declare an on mapping")
    for required in ("pull_request", "push", "workflow_dispatch"):
        if required not in triggers:
            raise AssertionError(f"engine-images.yml is missing the {required} trigger")
    pull = triggers.get("pull_request")
    push = triggers.get("push")
    if not isinstance(pull, dict):
        raise AssertionError("engine-images.yml pull_request trigger must be a mapping")
    if not isinstance(push, dict) or push.get("branches") != ["main"]:
        raise AssertionError("engine-images.yml push trigger must target main")
    for trigger_name, trigger in (("pull_request", pull), ("push", push)):
        paths = trigger.get("paths")
        if not isinstance(paths, list) or not any(
            str(item).startswith("poc/engine-images/") for item in paths
        ):
            raise AssertionError(
                f"engine-images.yml {trigger_name} trigger must watch engine-image inputs"
            )
        if not {
            "poc/zeek-plugin-xbits-db/**",
            "poc/zeek-plugin-xbits-logwriter/**",
        }.issubset(set(paths)):
            raise AssertionError(
                f"engine-images.yml {trigger_name} trigger must watch both Zeek plugin inputs"
            )

    jobs = workflow.get("jobs")
    expected_jobs = {"validate", "engine-image", "engine-images-manifest"}
    if not isinstance(jobs, dict) or set(jobs) != expected_jobs:
        raise AssertionError(
            "engine-images.yml jobs must be exactly validate, engine-image, and "
            "engine-images-manifest"
        )
    for job_name, job in jobs.items():
        if not isinstance(job, dict) or job.get("runs-on") != EXPECTED_RUNNER:
            raise AssertionError(
                f"engine-images.yml:{job_name} must use runs-on: {EXPECTED_RUNNER}"
            )
        if job.get("permissions") != EXPECTED_PERMISSIONS:
            raise AssertionError(
                f"engine-images.yml:{job_name} permissions must be exactly "
                f"contents: read; got {job.get('permissions')!r}"
            )
    validate_condition = str(jobs["validate"].get("if", "")).lower()
    if (
        "github.event_name != 'pull_request'" not in validate_condition
        or "github.event.pull_request.user.login == 'cxiyuan'" not in validate_condition
    ):
        raise AssertionError(
            "engine release jobs must run only for non-PR events or pull requests by Cxiyuan"
        )

    matrix_job = jobs["engine-image"]
    matrix = ((matrix_job.get("strategy") or {}).get("matrix") or {}).get("include")
    if not isinstance(matrix, list):
        raise AssertionError("engine-image matrix include list is missing")
    expected_engines = {"suricata": "8.0.8", "zeek": "9.0.2", "ndpi": "6.0.0"}
    actual_engines = {
        str(entry.get("engine")): str(entry.get("version"))
        for entry in matrix
        if isinstance(entry, dict)
    }
    if actual_engines != expected_engines:
        raise AssertionError(
            "engine-image matrix must pin suricata 8.0.8, zeek 9.0.2, and ndpi 6.0.0"
        )
    for entry in matrix:
        for field in ("source_revision", "source_tree"):
            if re.fullmatch(r"[0-9a-f]{40}", str(entry.get(field, ""))) is None:
                raise AssertionError(f"engine matrix {field} must be a full git SHA")
        if re.fullmatch(r"[0-9a-f]{64}", str(entry.get("source_sha256", ""))) is None:
            raise AssertionError("engine matrix source_sha256 must be a full SHA-256")
        if not str(entry.get("source_url", "")).startswith("https://"):
            raise AssertionError("engine matrix source_url must use HTTPS")
        if not str(entry.get("dockerfile", "")).startswith("poc/engine-images/"):
            raise AssertionError("engine matrix dockerfile must live under poc/engine-images")

    steps = matrix_job.get("steps")
    if not isinstance(steps, list):
        raise AssertionError("engine-image steps must be a list")
    all_steps = _iter_steps(workflow)
    buildx_steps = [
        step
        for step in all_steps
        if str(step.get("uses", "")).startswith("docker/setup-buildx-action")
    ]
    if len(buildx_steps) != 1:
        raise AssertionError(
            "engine-images.yml must contain exactly one docker/setup-buildx-action step"
        )
    if buildx_steps[0].get("uses") != ENGINE_RELEASE_BUILDX_ACTION:
        raise AssertionError("engine-image must use the pinned setup-buildx action")

    build_steps = [
        step
        for step in all_steps
        if str(step.get("uses", "")).startswith("docker/build-push-action")
    ]
    if len(build_steps) != 1:
        raise AssertionError(
            "engine-images.yml must contain exactly one docker/build-push-action step"
        )
    if build_steps[0].get("uses") != ENGINE_RELEASE_BUILD_ACTION:
        raise AssertionError("engine-image must use the approved pinned build-push action")

    by_name = {
        str(step.get("name")): step
        for step in steps
        if isinstance(step, dict) and step.get("name")
    }
    buildx = by_name.get("Configure Buildx") or {}
    if buildx.get("uses") != ENGINE_RELEASE_BUILDX_ACTION:
        raise AssertionError("engine-image must use the pinned setup-buildx action")
    build = by_name.get("Build and load pinned OCI image") or {}
    if build.get("uses") != ENGINE_RELEASE_BUILD_ACTION:
        raise AssertionError("engine-image must use the approved pinned build-push action")
    build_with = build.get("with") or {}
    if not isinstance(build_with, dict):
        raise AssertionError("engine-image build inputs must be a mapping")
    expected_build_keys = {
        "context",
        "file",
        "platforms",
        "tags",
        "build-args",
        "cache-from",
        "cache-to",
        "load",
        "outputs",
        "provenance",
        "sbom",
    }
    unexpected_build_keys = sorted(set(build_with) - expected_build_keys)
    if unexpected_build_keys:
        raise AssertionError(
            "engine-image build has unapproved inputs: "
            + ", ".join(map(str, unexpected_build_keys))
        )
    if "push" in json.dumps(build_with, sort_keys=True).lower():
        raise AssertionError(
            "engine-image build must not contain any push input or push intent"
        )
    expected_inputs = {
        "platforms": "linux/amd64",
        "load": "true",
        "provenance": "false",
        "sbom": "false",
    }
    for key, expected in expected_inputs.items():
        if str(build_with.get(key)) != expected:
            raise AssertionError(f"engine-image build input {key} must be {expected}")
    if "type=oci,dest=" not in str(build_with.get("outputs", "")):
        raise AssertionError("engine-image build must export an OCI layout archive")
    build_args = str(build_with.get("build-args", ""))
    for field in ("VERSION=", "REVISION=", "SOURCE_URL=", "SOURCE_SHA256=", "BUILT_AT="):
        if field not in build_args:
            raise AssertionError(f"engine-image build-args is missing {field}")

    uploads = [
        step
        for step in steps
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    if len(uploads) != 1:
        raise AssertionError("engine-image must upload exactly one release artifact")
    upload_with = uploads[0].get("with") or {}
    if upload_with.get("if-no-files-found") != "error":
        raise AssertionError("engine-image artifact upload must fail when evidence is missing")
    if str(upload_with.get("retention-days")) != "30":
        raise AssertionError("engine-image artifact retention-days must be 30")

    aggregate = jobs["engine-images-manifest"]
    aggregate_steps = aggregate.get("steps")
    if not isinstance(aggregate_steps, list):
        raise AssertionError("engine-images-manifest steps must be a list")
    downloads = [
        step
        for step in aggregate_steps
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/download-artifact@")
    ]
    if len(downloads) != 1:
        raise AssertionError("engine-images-manifest must download the matrix artifacts once")
    download_with = downloads[0].get("with") or {}
    if download_with.get("merge-multiple") != "false":
        raise AssertionError("engine-image artifacts must retain their matrix directory names")
    aggregate_runs = "\n".join(
        str(step.get("run", ""))
        for step in aggregate_steps
        if isinstance(step, dict)
    )
    if "release_engine_image.py aggregate" not in aggregate_runs:
        raise AssertionError("engine-images-manifest must invoke the aggregate evidence command")
    return (
        "three pinned linux/amd64 engines build real OCI artifacts, smoke-test, "
        "inventory runtime/package contents, and aggregate images.json provenance"
    )


def check_no_public_rules_exposure(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    if os.path.lexists(RULES_IMAGE_WORKFLOW):
        raise AssertionError(
            ".github/workflows/rules-image.yml must not exist in the public repository; "
            "rules build and publication belong in the private repository"
        )

    for path, workflow in workflows.items():
        relative = path.relative_to(ROOT)
        relative_text = str(relative).replace("\\", "/").lower()
        if path == RULES_IMAGE_WORKFLOW or path.name == "rules-image.yml":
            raise AssertionError(
                f"{relative} is not allowed in the public repository; use the private rules repository"
            )
        serialized = json.dumps(workflow, sort_keys=True).lower()
        for token in PUBLIC_RULES_EXPOSURE_TOKENS:
            if token in serialized or token in relative_text:
                raise AssertionError(
                    f"{relative} contains forbidden public rules exposure token {token!r}"
                )
        if _permissions_request_package_write(workflow.get("permissions")):
            raise AssertionError(
                f"{relative} must not request packages:write in the public repository"
            )
        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            raise AssertionError(f"{relative} jobs must be a mapping")
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            if _permissions_request_package_write(job.get("permissions")):
                raise AssertionError(
                    f"{relative}:{job_name} must not request packages:write in the public repository"
                )

    return (
        "no public rules download, build, artifact upload, registry publish, or "
        "packages:write workflow exists"
    )


def check_no_tracked_rules_payload() -> str:
    tracked = _git("ls-files").splitlines()
    offenders = sorted(
        path for path in tracked if _is_tracked_rules_payload_path(path)
    )
    if offenders:
        raise AssertionError(
            "public repository must not track rule payloads or source download helpers: "
            + ", ".join(offenders)
        )
    return "no tracked rule payload, ruleset directory, or public source download helper"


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
    evidence_uploads = [
        step for step in uploads if step.get("name") == CSP_EVIDENCE_UPLOAD
    ]
    payload_uploads = [step for step in uploads if step not in evidence_uploads]
    if len(evidence_uploads) != 1:
        raise AssertionError("expected one always() CSP evidence upload-artifact step")
    if len(payload_uploads) != 3:
        raise AssertionError(
            "expected health, capture build, and frontend build upload-artifact steps"
        )
    if len(downloads) != 1:
        raise AssertionError("expected exactly one download-artifact step")

    health_uploads = [
        step
        for step in payload_uploads
        if (step.get("with") or {}).get("name") == ARTIFACT_NAME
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
        for step in payload_uploads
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

    frontend_uploads = [
        step
        for step in payload_uploads
        if str((step.get("with") or {}).get("name", "")).startswith(
            FRONTEND_ARTIFACT_PREFIX
        )
    ]
    if len(frontend_uploads) != 1:
        raise AssertionError("expected one frontend build artifact upload")
    frontend_with = frontend_uploads[0].get("with") or {}
    if "github.event.pull_request.head.sha || github.sha" not in str(
        frontend_with.get("name", "")
    ):
        raise AssertionError("frontend build artifact name must use the PR head SHA")
    if frontend_with.get("if-no-files-found") != "error":
        raise AssertionError("frontend build artifact must fail when files are missing")
    if str(frontend_with.get("retention-days")) != "30":
        raise AssertionError("frontend build artifact retention-days must be 30")
    frontend_path = str(frontend_with.get("path", ""))
    for required in (
        ".tar.zst",
        "SHA256SUMS",
        "manifest.json",
        "ui-sbom.cdx.json",
        "ui-size-report.json",
        "ui-fixture-report.json",
    ):
        if required not in frontend_path:
            raise AssertionError(f"frontend build artifact is missing {required}")

    download_with = downloads[0].get("with") or {}
    if download_with.get("name") != ARTIFACT_NAME:
        raise AssertionError("gate must download the same artifact name")
    return (
        "health report and commit-named capture/frontend build artifacts are "
        "uploaded once and retained, plus always() CSP evidence"
    )


def check_capture_artifact_coordinates(
    workflow: dict[str, Any],
    *,
    inventory_path: Path = ENGINE_IMAGE_INVENTORY,
    legacy_images: Path = LEGACY_CAPTURE_IMAGES,
    legacy_build_guide: Path = LEGACY_BUILD_GUIDE,
    deployment_guide: Path = CAPTURE_DEPLOYMENT_GUIDE,
    engine_compose: Path = CAPTURE_ENGINE_COMPOSE,
) -> str:
    if os.path.lexists(legacy_images):
        raise AssertionError(
            "retired poc/capture-gateway/deploy/images.json must not exist"
        )
    if os.path.lexists(legacy_build_guide):
        raise AssertionError(
            "retired poc/capture-gateway/scripts/build/接入说明.txt must not exist"
        )
    if not inventory_path.is_file():
        raise AssertionError("poc/engine-images/images.json is missing")
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    if not isinstance(inventory, dict) or inventory.get("local_only") is not True:
        raise AssertionError(
            "poc/engine-images/images.json must declare local_only=true"
        )
    schema_version = inventory.get("schema_version")
    if not isinstance(schema_version, int) or schema_version < 4:
        raise AssertionError(
            "poc/engine-images/images.json must use schema_version >= 4"
        )
    entries = inventory.get("images")
    if not isinstance(entries, list):
        raise AssertionError("poc/engine-images/images.json images must be a list")
    engines = {
        entry.get("engine")
        for entry in entries
        if isinstance(entry, dict)
    }
    missing_engines = {"suricata", "zeek", "ndpi"} - engines
    if missing_engines:
        raise AssertionError(
            "poc/engine-images/images.json is missing engines: "
            + ", ".join(sorted(missing_engines))
        )

    capture_job = workflow.get("jobs", {}).get(CAPTURE_JOB, {})
    steps = capture_job.get("steps", []) if isinstance(capture_job, dict) else []
    triggers = workflow.get("on", {})
    dispatch = triggers.get("workflow_dispatch") if isinstance(triggers, dict) else None
    run_input = (
        ((dispatch or {}).get("inputs") or {}).get("engine_images_run_id")
        if isinstance(dispatch, dict)
        else None
    )
    if (
        not isinstance(run_input, dict)
        or str(run_input.get("required", "")).lower() != "true"
        or run_input.get("type") != "string"
    ):
        raise AssertionError(
            "ci.yml workflow_dispatch must require string input engine_images_run_id"
        )
    release_downloads = [
        step
        for step in steps
        if isinstance(step, dict)
        and step.get("name") == "Download and validate completed Engine Images run"
    ]
    if len(release_downloads) != 1:
        raise AssertionError(
            "capture release must download one completed Engine Images run"
        )
    release_download_run = str(release_downloads[0].get("run", ""))
    for required in (
        "actions/artifacts/$artifact_id/zip",
        "> dist/engine-images-release/engine-images-artifact.zip",
        'artifact_name = f"engine-images-linux-amd64-{expected_commit}"',
        "actions/runs/{run_id}",
        "zipfile.ZipFile",
    ):
        if required not in release_download_run:
            raise AssertionError(
                f"capture release download is missing {required!r}"
            )
    if (
        "head_sha" not in release_download_run
        or "artifact digest" not in release_download_run
        or ".github/workflows/engine-images.yml" not in release_download_run
    ):
        raise AssertionError(
            "capture release download must validate workflow path, head SHA, and artifact digest"
        )
    packaging = [
        step
        for step in steps
        if isinstance(step, dict)
        and step.get("name") == "Package capture gateway build artifact"
    ]
    if len(packaging) != 1:
        raise AssertionError(
            "capture gateway packaging step must exist exactly once"
        )
    package_run = str(packaging[0].get("run", ""))
    required_copy = (
        "cp ../engine-images/images.json dist/artifact/engine-images-base.json"
    )
    if required_copy not in package_run:
        raise AssertionError(
            "capture gateway artifact must package engine-images-base.json from "
            "poc/engine-images/images.json"
        )
    for required in (
        "release_engine_image.py preflight",
        "--aggregate-images dist/engine-images-release/images.json",
        "--run-metadata dist/engine-images-release/run.json",
        "--artifact-metadata dist/engine-images-release/artifact.json",
        "--base-inventory dist/artifact/engine-images-base.json",
        "--aggregate-engine-images dist/engine-images-release/engine-images.json",
        "cp dist/engine-images-release/engine-images-artifact.zip",
    ):
        if required not in package_run:
            raise AssertionError(
                f"capture gateway release assembly is missing {required!r}"
            )
    if re.search(r"(?m)^\s*cp\s+deploy/images\.json\b", package_run):
        raise AssertionError(
            "capture gateway packaging still copies retired deploy/images.json"
        )

    archive_checks = [
        step
        for step in steps
        if isinstance(step, dict)
        and step.get("name") == "Verify capture gateway archive coordinates"
    ]
    if len(archive_checks) != 1:
        raise AssertionError(
            "capture gateway archive verification step must exist exactly once"
        )
    archive_run = str(archive_checks[0].get("run", ""))
    for token in (
        "tarfile.open",
        "engine-images.json",
        "engine-images-source.json",
        "engine-images-base.json",
        "engine-images-artifact.zip",
        "import hashlib",
        "DEPLOYMENT.txt",
        'retired = {"images.json", "接入说明.txt"}',
        'inventory.get("local_only") is not False',
        'inventory.get("evidence_source") != "github_actions"',
        'inventory.get("aggregate_artifact")',
        'inventory.get("workflow_run")',
        'inventory.get("base_inventory")',
        'hashlib.sha256(source_bytes)',
        'hashlib.sha256(base_bytes)',
        "release_archive_bytes",
        "actual_aggregate_digest",
        'inventory.get("derived_from_aggregate")',
        '"capture-preflight-enrichment-v2"',
        'installed {engine} entry differs from aggregate images.json',
        'DB plugin image is not the immutable Zeek deployment image',
        'DB plugin build provenance is incomplete or bound to another run',
        '{"suricata", "zeek", "ndpi"}',
    ):
        if token not in archive_run:
            raise AssertionError(
                f"capture gateway archive verification is missing {token!r}"
            )

    capture_uploads = [
        step
        for step in _action_steps(workflow, "actions/upload-artifact@")
        if str((step.get("with") or {}).get("name", "")).startswith(
            CAPTURE_ARTIFACT_PREFIX
        )
    ]
    if len(capture_uploads) != 1:
        raise AssertionError("capture gateway upload artifact must exist once")
    upload_path = str((capture_uploads[0].get("with") or {}).get("path", ""))
    upload_lines = {line.strip() for line in upload_path.splitlines() if line.strip()}
    current_upload = (
        "poc/capture-gateway/dist/artifact/engine-images.json"
    )
    source_upload = (
        "poc/capture-gateway/dist/artifact/engine-images-source.json"
    )
    base_upload = "poc/capture-gateway/dist/artifact/engine-images-base.json"
    aggregate_upload = (
        "poc/capture-gateway/dist/artifact/engine-images-artifact.zip"
    )
    retired_upload = "poc/capture-gateway/dist/artifact/images.json"
    if current_upload not in upload_lines:
        raise AssertionError(
            "capture gateway upload is missing dist/artifact/engine-images.json"
        )
    if source_upload not in upload_lines:
        raise AssertionError(
            "capture gateway upload is missing dist/artifact/engine-images-source.json"
        )
    if base_upload not in upload_lines:
        raise AssertionError(
            "capture gateway upload is missing dist/artifact/engine-images-base.json"
        )
    if aggregate_upload not in upload_lines:
        raise AssertionError(
            "capture gateway upload is missing dist/artifact/engine-images-artifact.zip"
        )
    if retired_upload in upload_lines:
        raise AssertionError(
            "capture gateway upload still includes retired dist/artifact/images.json"
        )

    deployment_text = deployment_guide.read_text(encoding="utf-8")
    for required in (
        "poc/engine-images/images.json",
        "docker-compose.engines.yml",
        "LOCAL-STATE.txt",
    ):
        if required not in deployment_text:
            raise AssertionError(
                f"capture gateway DEPLOYMENT.txt is missing {required!r}"
            )
    compose_text = engine_compose.read_text(encoding="utf-8")
    if "poc/capture-gateway/deploy/images.json" in deployment_text:
        raise AssertionError(
            "capture gateway DEPLOYMENT.txt still references retired deploy/images.json"
        )
    if "poc/capture-gateway/deploy/images.json" in compose_text:
        raise AssertionError(
            "capture gateway compose still references retired deploy/images.json"
        )
    return (
        "capture gateway packages a local inventory for PR CI and can rebuild it "
        "from a completed Engine Images aggregate artifact for release; retired "
        "inventory and build guide are absent"
    )


def check_ui_csp_evidence_attempt(workflow: dict[str, Any]) -> str:
    uploads = [
        step
        for step in _action_steps(workflow, "actions/upload-artifact@")
        if step.get("name") == CSP_EVIDENCE_UPLOAD
    ]
    if len(uploads) != 1:
        raise AssertionError("expected one CSP evidence upload-artifact step")
    upload_with = uploads[0].get("with") or {}
    expected_name = (
        "ui-csp-evidence-${{ github.event.pull_request.head.sha || github.sha }}"
        "-attempt-${{ github.run_attempt }}"
    )
    if upload_with.get("name") != expected_name:
        raise AssertionError(
            "CSP evidence artifact must include github.run_attempt to preserve "
            "evidence from retried runs"
        )
    if upload_with.get("if-no-files-found") != "warn":
        raise AssertionError("CSP evidence artifact must use if-no-files-found: warn")
    downloads = _action_steps(workflow, "actions/download-artifact@")
    if any("ui-csp-evidence" in json.dumps(step, sort_keys=True) for step in downloads):
        raise AssertionError(
            "CSP evidence artifact has an unexpected downstream download dependency"
        )
    return (
        "CSP evidence artifact names include github.run_attempt and have no "
        "downstream download dependency"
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
        FRONTEND_UI_JOB,
        TOOL_JOB,
        DB_FIXTURES_JOB,
        DB_RUNTIME_JOB,
        PROBE_CONTROL_JOB,
    }:
        raise AssertionError(
            "ci-gate must need policy, health, capture, capture-lint, frontend, "
            "poc-tools, db-fixtures, db-runtime jobs and probe-control jobs"
        )
    if gate.get("if") != "always()":
        raise AssertionError("ci-gate must use if: always() to report failures")
    gate_serialized = json.dumps(gate, sort_keys=True)
    for required in (
        DB_FIXTURES_JOB,
        "DB_FIXTURES_RESULT",
        "needs.db-fixtures.result",
        "db-fixtures must succeed",
        "db-fixtures-job",
        "needs.db-runtime.result",
        "db-runtime must succeed",
        "db-runtime-job",
        "PROBE_CONTROL_RESULT",
        "needs.probe-control.result",
        "probe-control must succeed",
        "probe-control-job",
    ):
        if required not in gate_serialized:
            raise AssertionError(f"ci-gate does not enforce {required}")
    return (
        "CI gate requires the policy, health, capture, capture-lint, frontend, "
        "poc-tools, db-fixtures, db-runtime jobs and probe-control jobs"
    )


PROBE_CONTROL_WORKDIR = "poc/probe-control"
PROBE_CONTROL_JOB_KEYS = frozenset(
    {"name", "runs-on", "timeout-minutes", "permissions", "defaults", "steps"}
)
PROBE_CONTROL_GOFMT_STEP = "Verify gofmt reports no files"
PROBE_CONTROL_GOFMT_SCRIPT = (
    "set -euo pipefail\n"
    'unformatted="$(gofmt -l .)"\n'
    'if [[ -n "$unformatted" ]]; then\n'
    '  echo "::error::gofmt found unformatted files:"\n'
    '  echo "$unformatted"\n'
    "  exit 1\n"
    "fi\n"
)
PROBE_CONTROL_COMMANDS = (
    ("Build probe control contract package", "go build ./..."),
    ("Vet probe control contract package", "go vet ./..."),
    ("Run probe control contract tests", "go test -count=1 ./..."),
    ("Run probe control contract race tests", "go test -count=1 -race ./..."),
)
PROBE_CONTROL_STEP_NAMES = (
    "Check out repository",
    "Set up Go",
    PROBE_CONTROL_GOFMT_STEP,
) + tuple(name for name, _ in PROBE_CONTROL_COMMANDS)
PROBE_CONTROL_FORBIDDEN_RUN_FRAGMENTS = (
    "||",
    "set +e",
    "set +o errexit",
    "exit 0",
    "exec ",
    ">",
    "<",
    "GOFLAGS",
    "-run=",
    "bash -c",
    "sh -c",
)


def _probe_control_reject_keys(
    value: dict[str, Any], forbidden: frozenset[str], context: str
) -> None:
    for key in sorted(forbidden):
        if key in value:
            raise AssertionError(
                f"{context} must not define {key}; the probe-control job is a "
                "fixed script whitelist"
            )


def _probe_control_check_step(
    step: Any, index: int, expected_name: str, expected_kind: str
) -> None:
    if not isinstance(step, dict):
        raise AssertionError(f"probe-control step {index} is not a mapping")
    context = f"probe-control step {expected_name!r}"
    _probe_control_reject_keys(
        step, frozenset({"if", "continue-on-error"}), context
    )
    _probe_control_reject_keys(step, frozenset({"env"}), context)
    if step.get("name") != expected_name:
        raise AssertionError(
            f"probe-control step {index} must be named {expected_name!r}"
        )

    if expected_kind == "checkout":
        if set(step) != {"name", "uses", "with"}:
            raise AssertionError(
                f"{context} must define exactly name/uses/with"
            )
        if not str(step.get("uses", "")).startswith("actions/checkout@"):
            raise AssertionError(f"{context} must use actions/checkout")
        checkout_with = step.get("with")
        if not isinstance(checkout_with, dict):
            raise AssertionError(f"{context} must define a with mapping")
        if "github.event.pull_request.head.sha || github.sha" not in str(
            checkout_with.get("ref", "")
        ):
            raise AssertionError(f"{context} must use the PR head SHA")
        if checkout_with.get("persist-credentials") != "false":
            raise AssertionError(
                f"{context} must disable persisted credentials"
            )
        if str(checkout_with.get("fetch-depth")) != "1":
            raise AssertionError(f"{context} must use fetch-depth: 1")
        if set(checkout_with) != {
            "ref",
            "persist-credentials",
            "fetch-depth",
        }:
            raise AssertionError(
                f"{context} must define exactly ref/persist-credentials/"
                "fetch-depth"
            )
        return

    if expected_kind == "setup-go":
        if set(step) != {"name", "uses", "with"}:
            raise AssertionError(
                f"{context} must define exactly name/uses/with"
            )
        if step.get("uses") != PROBE_CONTROL_SETUP_GO:
            raise AssertionError(f"{context} must use pinned setup-go v7.1.0")
        go_with = step.get("with")
        if not isinstance(go_with, dict) or set(go_with) != {
            "go-version",
            "check-latest",
            "cache",
        }:
            raise AssertionError(
                f"{context} must define exactly go-version/check-latest/cache"
            )
        if str(go_with.get("go-version")) != PROBE_CONTROL_GO_VERSION:
            raise AssertionError(
                f"{context} must pin Go {PROBE_CONTROL_GO_VERSION}"
            )
        if go_with.get("check-latest") != "false":
            raise AssertionError(
                f"{context} must set check-latest: false"
            )
        if go_with.get("cache") != "false":
            raise AssertionError(f"{context} must set cache: false")
        return

    if expected_kind == "gofmt":
        if set(step) != {"name", "shell", "run"}:
            raise AssertionError(
                f"{context} must define exactly name/shell/run"
            )
        if step.get("shell") != "bash":
            raise AssertionError(f"{context} must run with shell: bash")
        run_text = step.get("run")
        if not isinstance(run_text, str):
            raise AssertionError(f"{context} must define a literal run script")
        if run_text != PROBE_CONTROL_GOFMT_SCRIPT:
            raise AssertionError(
                f"{context} run script must match the frozen gofmt whitelist"
            )
        return

    if expected_kind == "command":
        if set(step) != {"name", "run"}:
            raise AssertionError(f"{context} must define exactly name/run")
        run_text = step.get("run")
        if not isinstance(run_text, str):
            raise AssertionError(f"{context} must define a literal run script")
        for fragment in PROBE_CONTROL_FORBIDDEN_RUN_FRAGMENTS:
            if fragment in run_text:
                raise AssertionError(
                    f"{context} must not contain {fragment!r}"
                )
        expected_run = dict(PROBE_CONTROL_COMMANDS)[expected_name]
        if run_text != expected_run:
            raise AssertionError(
                f"{context} run must exactly match {expected_run!r}"
            )
        return

    raise AssertionError(f"{context} has unknown kind {expected_kind!r}")


def check_probe_control_job(workflow: dict[str, Any]) -> str:
    if not isinstance(workflow, dict):
        raise AssertionError("ci.yml must be a mapping")
    # GitHub inherits workflow-level env/defaults into every job, so a fixed
    # step script is only a guarantee when the workflow root defines neither.
    # The repository has no workflow-level env/defaults; keep it that way
    # unless a future allowlist proves probe-control is unaffected.
    _probe_control_reject_keys(
        workflow,
        frozenset({"env", "defaults"}),
        "ci.yml workflow",
    )
    jobs = workflow.get("jobs", {})
    job = jobs.get(PROBE_CONTROL_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {PROBE_CONTROL_JOB}")
    _probe_control_reject_keys(
        job,
        frozenset({"if", "continue-on-error", "env"}),
        "probe-control job",
    )
    unknown_job_keys = set(job) - PROBE_CONTROL_JOB_KEYS
    if unknown_job_keys:
        raise AssertionError(
            "probe-control job has unexpected keys: "
            + ", ".join(sorted(unknown_job_keys))
        )
    if job.get("name") != "Probe control contract":
        raise AssertionError(
            "probe-control must be named 'Probe control contract'"
        )
    if job.get("runs-on") != EXPECTED_RUNNER:
        raise AssertionError(f"probe-control must use runs-on: {EXPECTED_RUNNER}")
    if str(job.get("timeout-minutes")) != "15":
        raise AssertionError("probe-control must have timeout-minutes: 15")
    if job.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            "probe-control permissions must be exactly contents: read"
        )

    defaults = job.get("defaults")
    if not isinstance(defaults, dict) or set(defaults) != {"run"}:
        raise AssertionError(
            "probe-control must set only defaults.run.working-directory"
        )
    run_defaults = defaults.get("run")
    if not isinstance(run_defaults, dict) or set(run_defaults) != {
        "working-directory"
    }:
        raise AssertionError(
            "probe-control must set only defaults.run.working-directory"
        )
    if str(run_defaults.get("working-directory", "")).strip("/") != (
        PROBE_CONTROL_WORKDIR
    ):
        raise AssertionError(
            "probe-control defaults.run.working-directory must be "
            f"{PROBE_CONTROL_WORKDIR}"
        )

    triggers = workflow.get("on")
    if not isinstance(triggers, dict):
        raise AssertionError("ci.yml must define pull_request and push triggers")
    for trigger in ("pull_request", "push"):
        section = triggers.get(trigger)
        if not isinstance(section, dict):
            raise AssertionError(f"ci.yml must define a {trigger} trigger")
        if "paths-ignore" in section:
            raise AssertionError(
                f"ci.yml {trigger} paths-ignore cannot guarantee "
                "poc/probe-control/** runs"
            )
        paths = section.get("paths")
        if isinstance(paths, list) and "poc/probe-control/**" not in paths:
            raise AssertionError(
                f"ci.yml {trigger} paths filter must include poc/probe-control/**"
            )

    steps = job.get("steps")
    if not isinstance(steps, list):
        raise AssertionError("probe-control must define a step list")
    if len(steps) != len(PROBE_CONTROL_STEP_NAMES):
        raise AssertionError(
            "probe-control must define exactly "
            f"{len(PROBE_CONTROL_STEP_NAMES)} fixed steps"
        )
    expected_kinds = ("checkout", "setup-go", "gofmt") + (
        "command",
    ) * len(PROBE_CONTROL_COMMANDS)
    for index, (name, kind) in enumerate(
        zip(PROBE_CONTROL_STEP_NAMES, expected_kinds)
    ):
        _probe_control_check_step(steps[index], index, name, kind)

    serialized = json.dumps(job, sort_keys=True)
    if "secrets." in serialized or "secrets[" in serialized:
        raise AssertionError("probe-control must not reference repository secrets")
    return (
        "probe-control runs the frozen Go "
        f"{PROBE_CONTROL_GO_VERSION} gofmt/build/vet/test/race scripts with "
        "exact-match steps and is wired into the CI gate"
    )


def check_db_runtime_job(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    job = jobs.get(DB_RUNTIME_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {DB_RUNTIME_JOB}")
    if job.get("name") != "DB runtime C++":
        raise AssertionError("db-runtime must be named 'DB runtime C++'")
    if job.get("runs-on") != EXPECTED_RUNNER:
        raise AssertionError(f"db-runtime must use runs-on: {EXPECTED_RUNNER}")
    if str(job.get("timeout-minutes")) != "10":
        raise AssertionError("db-runtime must have timeout-minutes: 10")
    if job.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            "db-runtime permissions must be exactly contents: read"
        )

    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("db-runtime must define build and test steps")
    for step in steps:
        if not isinstance(step, dict):
            raise AssertionError("db-runtime steps must be mappings")
        if step.get("if") or step.get("continue-on-error"):
            raise AssertionError(
                "db-runtime build and test steps must run unconditionally"
            )

    checkouts = [
        step
        for step in steps
        if str(step.get("uses", "")).startswith("actions/checkout@")
    ]
    if len(checkouts) != 1:
        raise AssertionError("db-runtime must check out the repository exactly once")
    checkout_ref = str(checkouts[0].get("uses", ""))
    if PINNED_ACTION.fullmatch(checkout_ref) is None:
        raise AssertionError("db-runtime checkout action must be SHA-pinned")
    checkout_with = checkouts[0].get("with") or {}
    if str(checkout_with.get("persist-credentials", "")).lower() != "false":
        raise AssertionError("db-runtime checkout must disable credential persistence")

    run_steps = [str(step.get("run", "")) for step in steps if step.get("run")]
    configure_runs = [
        run for run in run_steps if "cmake -S poc/zeek-plugin-xbits-db" in run
    ]
    if len(configure_runs) != 1:
        raise AssertionError(
            "db-runtime must configure poc/zeek-plugin-xbits-db exactly once"
        )
    configure = configure_runs[0]
    for required in (
        "-DXBITS_DB_STANDALONE=ON",
        "-DBUILD_TESTING=ON",
        "-DCMAKE_BUILD_TYPE=Release",
        "set -euo pipefail",
    ):
        if required not in configure:
            raise AssertionError(
                f"db-runtime CMake configure is missing {required!r}"
            )

    if not any(
        "cmake --build" in run and "--parallel" in run for run in run_steps
    ):
        raise AssertionError("db-runtime must build the shared C++ targets")

    registration_runs = [
        run
        for run in run_steps
        if "ctest --test-dir" in run and " -N" in run
    ]
    if len(registration_runs) != 1:
        raise AssertionError(
            "db-runtime must inspect registered CTests with ctest -N"
        )
    registration = registration_runs[0]
    for required in ("registered=", "grep -Eq", "set -euo pipefail"):
        if required not in registration:
            raise AssertionError(
                f"db-runtime CTest registration check is missing {required!r}"
            )
    for test_name in DB_RUNTIME_CTEST_NAMES:
        if test_name not in registration:
            raise AssertionError(
                f"db-runtime CTest registration check omits {test_name}"
            )

    if not any(
        "ctest --test-dir" in run
        and "--output-on-failure" in run
        and "--no-tests=error" in run
        for run in run_steps
    ):
        raise AssertionError(
            "db-runtime must run CTests fail-closed with --no-tests=error"
        )

    cmake_path = ROOT / "poc" / "zeek-plugin-xbits-db" / "CMakeLists.txt"
    if not cmake_path.is_file():
        raise AssertionError("poc/zeek-plugin-xbits-db/CMakeLists.txt is missing")
    cmake_text = cmake_path.read_text(encoding="utf-8")
    for required in ("option(XBITS_DB_STANDALONE", "include(CTest)"):
        if required not in cmake_text:
            raise AssertionError(
                f"shared C++ CMake entrypoint is missing {required!r}"
            )
    for test_name in DB_RUNTIME_CTEST_NAMES:
        registration = f"add_test(NAME {test_name} COMMAND {test_name})"
        if registration not in cmake_text:
            raise AssertionError(
                f"shared C++ CMake entrypoint omits {test_name}"
            )

    serialized = json.dumps(job, sort_keys=True)
    if "secrets." in serialized or "secrets[" in serialized:
        raise AssertionError("db-runtime must not reference repository secrets")
    return (
        "db-runtime builds standalone shared C++ runtime and runs all six "
        "registered CTests fail-closed"
    )


def check_poc_tools_job(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    job = jobs.get(TOOL_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {TOOL_JOB}")
    if job.get("name") != "PoC tools":
        raise AssertionError("poc-tools must be named 'PoC tools'")
    if job.get("permissions") != {"contents": "read"}:
        raise AssertionError("poc-tools permissions must be exactly contents: read")
    serialized = json.dumps(job, sort_keys=True)
    if "python -m unittest discover -s tools/tests" not in serialized:
        raise AssertionError("poc-tools must run the PyTools unit tests")
    if "ci/requirements-poc.txt" not in serialized:
        raise AssertionError("poc-tools must install ci/requirements-poc.txt")
    if "secrets." in serialized:
        raise AssertionError("poc-tools must not reference secrets")
    return "poc-tools runs the pinned unit tests with no secrets"


def _normalized_run_text(value: object) -> str:
    text = str(value or "").replace("\r\n", "\n")
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def _expected_protocol_run(protocol: str) -> str:
    var = {
        "postgresql": "pg_dir",
        "mysql": "mysql_dir",
        "redis": "redis_dir",
    }[protocol]
    label = {
        "postgresql": "PostgreSQL",
        "mysql": "MySQL",
        "redis": "Redis",
    }[protocol]
    return (
        "set -euo pipefail\n"
        f'{var}="poc/zeek-plugin-xbits-db/tests/{protocol}"\n'
        f'if [[ -d "${var}" ]]; then\n'
        f'  test -f "${var}/run_tests.sh"\n'
        f'  bash "${var}/run_tests.sh"\n'
        "else\n"
        f'  echo "{label} decoder tests not present in this commit; skipped."\n'
        "fi"
    )


def _expected_db_fixture_runs() -> dict[str, str]:
    return {
        "Run DB fixture and advisory tests": (
            "python3 -B -m unittest discover -s "
            "poc/zeek-plugin-xbits-db/tests -p 'test_*.py' -v"
        ),
        "Run TDS decoder tests when present": (
            "set -euo pipefail\n"
            'tds_dir="poc/zeek-plugin-xbits-db/tests/tds"\n'
            'if [[ -d "$tds_dir" ]]; then\n'
            '  test -f "$tds_dir/run_tests.sh"\n'
            '  bash "$tds_dir/run_tests.sh"\n'
            "else\n"
            '  echo "TDS decoder tests not present in this commit; skipped."\n'
            "fi"
        ),
        "Run TNS decoder tests when present": (
            "set -euo pipefail\n"
            'tns_dir="poc/zeek-plugin-xbits-db/tests/tns"\n'
            'if [[ -d "$tns_dir" ]]; then\n'
            '  test -f "$tns_dir/CMakeLists.txt"\n'
            '  build_dir="${RUNNER_TEMP:-/tmp}/xbits-tns-test-build"\n'
            '  cmake -S "$tns_dir" -B "$build_dir"\n'
            '  cmake --build "$build_dir" --parallel\n'
            '  ctest --test-dir "$build_dir" --output-on-failure\n'
            "else\n"
            '  echo "TNS decoder tests not present in this commit; skipped."\n'
            "fi"
        ),
        "Run PostgreSQL decoder tests when present": _expected_protocol_run(
            "postgresql"
        ),
        "Run MySQL decoder tests when present": _expected_protocol_run("mysql"),
        "Run Redis decoder tests when present": _expected_protocol_run("redis"),
    }


def check_db_fixtures_job(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    job = jobs.get(DB_FIXTURES_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {DB_FIXTURES_JOB}")
    if job.get("name") != "DB fixtures":
        raise AssertionError("db-fixtures must be named 'DB fixtures'")
    if job.get("runs-on") != EXPECTED_RUNNER:
        raise AssertionError(f"db-fixtures must use {EXPECTED_RUNNER}")
    if job.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError("db-fixtures must use contents: read")
    if str(job.get("timeout-minutes")) != "10":
        raise AssertionError("db-fixtures must have a 10 minute timeout")
    if "if" in job:
        raise AssertionError("db-fixtures job must not use an if condition")
    if "continue-on-error" in job:
        raise AssertionError(
            "db-fixtures job must not use continue-on-error"
        )

    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("db-fixtures must define build and test steps")

    # Every db-fixtures step, including unittest/CMake/CTest and the three
    # protocol steps, must be unconditional and must not swallow failures.
    forbidden_run_tokens = (
        "|| true",
        "set +e",
        "set +o errexit",
        "exit 0",
    )
    for step in steps:
        if not isinstance(step, dict):
            raise AssertionError("db-fixtures steps must be mappings")
        if "if" in step:
            raise AssertionError(
                "db-fixtures steps must not use an if condition"
            )
        if "continue-on-error" in step:
            raise AssertionError(
                "db-fixtures steps must not use continue-on-error"
            )
        run = _normalized_run_text(step.get("run", ""))
        for token in forbidden_run_tokens:
            if token in run:
                raise AssertionError(
                    f"db-fixtures step must not swallow failures with {token!r}"
                )

    expected_runs = _expected_db_fixture_runs()
    run_steps = [
        step for step in steps if isinstance(step, dict) and "run" in step
    ]
    run_step_names = [step.get("name") for step in run_steps]
    if (
        len(run_step_names) != len(expected_runs)
        or set(run_step_names) != set(expected_runs)
    ):
        raise AssertionError(
            "db-fixtures must define exactly the six expected run steps"
        )
    for step in run_steps:
        step_name = step.get("name")
        actual = _normalized_run_text(step.get("run"))
        expected = _normalized_run_text(expected_runs[step_name])
        if actual != expected:
            raise AssertionError(
                f"db-fixtures {step_name!r} must match the exact fail-closed "
                "run block"
            )

    serialized = json.dumps(job, sort_keys=True)
    for required in (
        "python3 -B -m unittest discover -s poc/zeek-plugin-xbits-db/tests",
        "poc/zeek-plugin-xbits-db/tests/tds",
        "run_tests.sh",
        "poc/zeek-plugin-xbits-db/tests/tns",
        "poc/zeek-plugin-xbits-db/tests/postgresql",
        "poc/zeek-plugin-xbits-db/tests/mysql",
        "poc/zeek-plugin-xbits-db/tests/redis",
        "PostgreSQL decoder tests not present in this commit; skipped.",
        "MySQL decoder tests not present in this commit; skipped.",
        "Redis decoder tests not present in this commit; skipped.",
        "CMakeLists.txt",
        "cmake -S",
        "ctest --test-dir",
        "PYTHONDONTWRITEBYTECODE",
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    ):
        if required not in serialized:
            raise AssertionError(f"db-fixtures is missing {required!r}")

    if "secrets." in serialized:
        raise AssertionError("db-fixtures must not reference secrets")
    return (
        "DB fixtures job runs DB fixture and advisory tests plus optional "
        "TDS/TNS and PostgreSQL/MySQL/Redis protocol suites when present, "
        "offline, unconditionally, and with no secrets"
    )


def _check_settings_contract(openapi: dict[str, Any]) -> None:
    """Fail closed on ambiguity or secrecy regressions in the v0.4 settings API."""

    paths = openapi.get("paths", {})
    schemas = openapi.get("components", {}).get("schemas", {})
    policy = openapi.get("x-settings-policy", {})

    def schema(name: str) -> dict[str, Any]:
        value = schemas.get(name)
        if not isinstance(value, dict):
            raise AssertionError(f"settings contract schema missing: {name}")
        return value

    def ref_name(node: Any) -> str | None:
        if not isinstance(node, dict):
            return None
        ref = node.get("$ref")
        prefix = "#/components/schemas/"
        if isinstance(ref, str) and ref.startswith(prefix):
            return ref[len(prefix) :]
        return None

    def assert_ref(node: Any, expected: str, where: str) -> None:
        if ref_name(node) != expected:
            raise AssertionError(f"{where} must reference {expected}")

    def response_schema(operation: dict[str, Any], status: str, where: str) -> Any:
        try:
            return operation["responses"][status]["content"]["application/json"]["schema"]
        except KeyError as exc:
            raise AssertionError(f"{where} is missing JSON response {status}") from exc

    def parameter_refs(*nodes: dict[str, Any]) -> set[str]:
        refs: set[str] = set()
        for node in nodes:
            for parameter in node.get("parameters", []):
                if not isinstance(parameter, dict):
                    continue
                ref = parameter.get("$ref")
                prefix = "#/components/parameters/"
                if isinstance(ref, str) and ref.startswith(prefix):
                    refs.add(ref[len(prefix) :])
        return refs

    def require_write_security(operation: dict[str, Any], where: str) -> None:
        security = operation.get("security", [])
        has_bearer = any(
            isinstance(item, dict) and set(item) == {"bearerAuth"}
            for item in security
        )
        has_cookie_csrf = any(
            isinstance(item, dict)
            and "cookieAuth" in item
            and "csrfHeader" in item
            for item in security
        )
        if not (has_bearer and has_cookie_csrf):
            raise AssertionError(
                f"{where} must allow bearer auth or cookie auth plus CSRF"
            )

    expected_operations = {
        "/v1/settings": {"get"},
        "/v1/settings/summary": {"get"},
        "/v1/settings/platform": {"put"},
        "/v1/settings/platform/connectivity-test": {"post"},
        "/v1/settings/probe-config/{category}": {"put"},
        "/v1/settings/operations/{operation_id}": {"get"},
    }
    for path, expected_methods in expected_operations.items():
        item = paths.get(path)
        if not isinstance(item, dict):
            raise AssertionError(f"settings OpenAPI path missing: {path}")
        actual_methods = {
            method
            for method in item
            if method in {"get", "post", "put", "delete", "patch"}
        }
        if actual_methods != expected_methods:
            raise AssertionError(
                f"{path} methods={sorted(actual_methods)}, want {sorted(expected_methods)}"
            )
    for path in ("/v1/config/applied", "/v1/config/desired"):
        methods = {
            method
            for method in paths[path]
            if method in {"get", "post", "put", "delete", "patch"}
        }
        if methods != {"get"}:
            raise AssertionError(
                f"{path} must remain a read-only runtime snapshot"
            )

    operation_ids: list[str] = []
    for item in paths.values():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            if method in {"get", "post", "put", "delete", "patch"}:
                operation_id = operation.get("operationId")
                if not isinstance(operation_id, str) or not operation_id:
                    raise AssertionError(f"{method} path has no operationId")
                operation_ids.append(operation_id)
    if len(operation_ids) != len(set(operation_ids)):
        raise AssertionError("OpenAPI operationIds must be unique")

    get_settings = paths["/v1/settings"]["get"]
    assert_ref(
        response_schema(get_settings, "200", "GET /v1/settings"),
        "SettingsSnapshot",
        "GET /v1/settings 200",
    )
    for status in ("200", "401", "403", "503"):
        if status not in get_settings.get("responses", {}):
            raise AssertionError(f"GET /v1/settings must declare {status}")
    if "409" in get_settings.get("responses", {}):
        raise AssertionError("UNINITIALIZED GET /v1/settings must stay 200, not 409")

    get_summary = paths["/v1/settings/summary"]["get"]
    assert_ref(
        response_schema(get_summary, "200", "GET /v1/settings/summary"),
        "SettingsSummary",
        "GET /v1/settings/summary 200",
    )

    put_platform = paths["/v1/settings/platform"]["put"]
    require_write_security(put_platform, "PUT /v1/settings/platform")
    if not {"IdempotencyKey", "IfMatch"}.issubset(parameter_refs(put_platform)):
        raise AssertionError("platform PUT requires IdempotencyKey and IfMatch")
    platform_body = put_platform["requestBody"]["content"]["application/json"]["schema"]
    assert_ref(platform_body, "PlatformSettingsInput", "platform PUT body")
    platform_created = put_platform["responses"].get("202", {})
    if "Location" not in platform_created.get("headers", {}):
        raise AssertionError("platform PUT 202 must carry Location")
    assert_ref(
        response_schema(put_platform, "202", "platform PUT"),
        "SettingsApplyOperation",
        "platform PUT 202",
    )
    for status in ("400", "401", "403", "409", "412", "422", "503"):
        if status not in put_platform.get("responses", {}):
            raise AssertionError(f"platform PUT must declare {status}")

    connectivity = paths["/v1/settings/platform/connectivity-test"]["post"]
    require_write_security(connectivity, "platform connectivity test")
    if {"IdempotencyKey", "IfMatch"} & parameter_refs(connectivity):
        raise AssertionError(
            "connectivity test must not require Idempotency-Key or If-Match"
        )
    connectivity_body = connectivity["requestBody"]["content"]["application/json"]["schema"]
    assert_ref(connectivity_body, "PlatformSettingsInput", "connectivity test body")
    assert_ref(
        response_schema(connectivity, "200", "connectivity test"),
        "PlatformConnectivityTestResult",
        "connectivity test 200",
    )
    connectivity_403 = json.dumps(connectivity["responses"].get("403", {}))
    for code in ("CSRF_INVALID", "settings_write_forbidden"):
        if code not in connectivity_403:
            raise AssertionError(f"connectivity test 403 must name {code}")
    if "409" in connectivity.get("responses", {}):
        raise AssertionError("connectivity test must not require an initialized store")

    put_probe = paths["/v1/settings/probe-config/{category}"]["put"]
    require_write_security(put_probe, "probe config PUT")
    if not {"IdempotencyKey", "IfMatch", "ProbeConfigCategory"}.issubset(
        parameter_refs(paths["/v1/settings/probe-config/{category}"], put_probe)
    ):
        raise AssertionError(
            "probe config PUT requires category, IdempotencyKey, and IfMatch"
        )
    probe_schema = put_probe["requestBody"]["content"]["application/json"]["schema"]
    probe_refs = {ref_name(item) for item in probe_schema.get("oneOf", [])}
    if probe_refs != {
        "CaptureSettings",
        "RecordingSettings",
        "FilterSettings",
        "SuppressionSettings",
        "NormalizationSettings",
    }:
        raise AssertionError("probe config PUT must accept exactly the five category bodies")
    if "Location" not in put_probe["responses"].get("202", {}).get("headers", {}):
        raise AssertionError("probe config PUT 202 must carry Location")
    assert_ref(
        response_schema(put_probe, "202", "probe config PUT"),
        "SettingsApplyOperation",
        "probe config PUT 202",
    )

    operation_get = paths["/v1/settings/operations/{operation_id}"]["get"]
    assert_ref(
        response_schema(operation_get, "200", "settings operation GET"),
        "SettingsApplyOperation",
        "settings operation GET 200",
    )
    for status in ("200", "401", "403", "404", "503"):
        if status not in operation_get.get("responses", {}):
            raise AssertionError(f"settings operation GET must declare {status}")
    operation_description = operation_get.get("description", "")
    for phrase in ("30 seconds", "SUPERSEDED", "/v1/settings"):
        if phrase not in operation_description:
            raise AssertionError(
                f"settings operation polling semantics are missing {phrase!r}"
            )

    expected_enums = {
        "SettingsCategory": [
            "platform",
            "capture",
            "recording",
            "filters",
            "suppression",
            "normalization",
        ],
        "ProbeConfigCategory": [
            "capture",
            "recording",
            "filters",
            "suppression",
            "normalization",
        ],
        "SettingsSource": ["mysql", "bootstrap_file", "environment", "default"],
        "ApplyMode": ["HOT", "RESTART", "NEXT_RECORDING"],
        "SettingsApplyState": ["UNKNOWN", "PENDING", "APPLYING", "APPLIED", "FAILED"],
        "SettingsOperationState": [
            "PENDING",
            "APPLYING",
            "APPLIED",
            "FAILED",
            "AWAITING_RESTART",
            "SUPERSEDED",
        ],
        "SettingsStoreState": ["READY", "UNINITIALIZED"],
        "SettingsStoreConnectionState": [
            "CONNECTED",
            "DEGRADED",
            "UNAVAILABLE",
            "UNKNOWN",
        ],
        "PlatformHealthState": ["UNKNOWN", "CONNECTED", "DEGRADED", "DISCONNECTED"],
        "ConnectivityState": ["REACHABLE", "UNREACHABLE"],
        "BootstrapSource": ["file", "environment", "default", "mixed"],
        "Ja4rAvailability": ["AVAILABLE", "UNSUPPORTED"],
        "PrincipalRole": ["operator", "admin"],
        "SettingsPermission": ["settings:read", "settings:write"],
    }
    for name, expected in expected_enums.items():
        if schema(name).get("enum") != expected:
            raise AssertionError(f"{name} enum drifted: {schema(name).get('enum')!r}")

    if policy.get("contract_version") != "0.4.0":
        raise AssertionError("x-settings-policy contract_version must be 0.4.0")
    secrets_policy = policy.get("secrets", {})
    if secrets_policy.get("exposure_in_settings_responses_and_errors") != "forbidden":
        raise AssertionError(
            "settings responses and errors must forbid secret material exposure"
        )
    if set(secrets_policy.get("redacted_material", [])) != {
        "database-dsn-and-credentials",
        "passwords-and-tokens",
        "private-key-material",
        "certificate-and-key-paths",
    }:
        raise AssertionError("settings secret-redaction scope drifted")
    platform_policy = policy.get("platform", {})
    if platform_policy.get("default_kafka_port") != 9092:
        raise AssertionError("platform default Kafka port must be 9092")
    if platform_policy.get("bare_address_default_port") != 9092:
        raise AssertionError("bare platform addresses must default to port 9092")
    if platform_policy.get("max_brokers") != 16:
        raise AssertionError("platform broker cap must be 16")
    accepted_inputs = set(platform_policy.get("accepted_inputs", []))
    if not {"ipv4", "ipv6", "hostname"}.issubset(accepted_inputs):
        raise AssertionError("platform contract must accept IP and hostname input")
    if platform_policy.get("normalized_hostname_case") != "lowercase":
        raise AssertionError("platform hostnames must normalize to lowercase")
    if platform_policy.get("normalized_ipv6") != "bracketed-lowercase-compressed":
        raise AssertionError("platform IPv6 must normalize to bracketed compressed form")
    if platform_policy.get("port_range") != [1, 65535]:
        raise AssertionError("platform port range must be 1..65535")
    for key, expected in {
        "connectivity_test_permission": "settings:write",
        "connectivity_test_cookie_auth_requires_csrf": True,
        "connectivity_test_idempotency_key": "not-required",
        "connectivity_test_if_match": "not-required",
    }.items():
        if platform_policy.get(key) != expected:
            raise AssertionError(f"platform.{key} must be {expected!r}")
    expected_modes = {
        "platform": {"kafka_brokers": "HOT"},
        "capture": {
            "ring_mib": "RESTART",
            "warn_percent": "HOT",
            "degrade_percent": "HOT",
        },
        "recording": {
            "default_ttl_seconds": "NEXT_RECORDING",
            "max_ttl_seconds": "NEXT_RECORDING",
            "default_snaplen": "NEXT_RECORDING",
            "max_artifact_bytes": "NEXT_RECORDING",
        },
        "filters": {"max_active_sets": "RESTART"},
        "suppression": {
            "max_entries": "RESTART",
            "clock_skew_seconds": "HOT",
            "command_rate_per_second": "HOT",
            "command_rate_burst": "HOT",
        },
        "normalization": {
            "ndpi.ja3s_fingerprint_enabled": "RESTART",
            "ndpi.ja4c_fingerprint_enabled": "RESTART",
            "ndpi.tls_max_blocks": "RESTART",
        },
    }
    actual_modes = {
        category: {
            field: spec.get("apply_mode")
            for field, spec in fields.items()
        }
        for category, fields in policy.get("parameters", {}).items()
    }
    if actual_modes != expected_modes:
        raise AssertionError("x-settings-policy parameter apply modes drifted")
    apply_semantics = policy.get("apply_semantics", {})
    if apply_semantics.get("apply_mode_representation") != (
        "per-parameter-in-category-field_states"
    ):
        raise AssertionError("apply modes must be represented per field in field_states")
    if apply_semantics.get("section_apply_mode") != "omitted":
        raise AssertionError("settings categories must not claim one section-level apply_mode")
    if apply_semantics.get("next_recording_field_state") != "APPLIED":
        raise AssertionError("NEXT_RECORDING settings must become APPLIED on acceptance")
    if apply_semantics.get("awaiting_restart_operation_transition") != (
        "terminal-no-later-transition"
    ):
        raise AssertionError("AWAITING_RESTART must remain a terminal operation outcome")
    if policy.get("operation", {}).get("poll_schedule_seconds") != [1, 2, 5]:
        raise AssertionError("settings poll schedule must be 1/2/5 seconds")
    if policy.get("operation", {}).get("poll_timeout_seconds") != 30:
        raise AssertionError("settings poll timeout must be 30 seconds")
    if policy.get("operation", {}).get("initial_202_if_terminal") != "do-not-poll":
        raise AssertionError("terminal initial 202 responses must not be polled")
    if policy.get("permissions", {}).get("read") != "settings:read":
        raise AssertionError("settings read permission must be settings:read")
    if policy.get("permissions", {}).get("write") != "settings:write":
        raise AssertionError("settings write permission must be settings:write")
    if policy.get("permissions", {}).get("role_map") != {
        "operator": ["settings:read"],
        "admin": ["settings:read", "settings:write"],
    }:
        raise AssertionError("settings role map must keep operator read-only")
    if policy.get("permissions", {}).get("cookie_auth_requires_csrf") is not True:
        raise AssertionError("cookie-authenticated settings mutations must require CSRF")
    if policy.get("uninitialized", {}).get("get_status") != 200:
        raise AssertionError("UNINITIALIZED GET /v1/settings must return 200")
    if policy.get("uninitialized", {}).get("writes") != "409-settings_store_uninitialized":
        raise AssertionError("UNINITIALIZED writes must return 409 settings_store_uninitialized")
    for key, expected in {
        "summary_apply_state": "UNKNOWN",
        "store_schema_version": None,
        "store_migration_version": None,
        "platform_health_state": "UNKNOWN",
        "normalization_derived_fields": None,
        "default_port": 9092,
        "bootstrap_values_location": "system_info.bootstrap.effective_settings",
    }.items():
        if policy.get("uninitialized", {}).get(key, object()) != expected:
            raise AssertionError(
                f"x-settings-policy.uninitialized.{key} must be {expected!r}"
            )
    summary_badge = policy.get("summary_badge", {})
    for key, expected in {
        "settings_source": "GET-/v1/settings/summary",
        "runtime_source": "/v1/ui/overview-desired_config_revision-vs-applied_config_revision",
        "additive_to_runtime_badge": True,
        "settings_click_target": "/ui/settings",
        "runtime_click_target": "/ui/capture",
    }.items():
        if summary_badge.get(key) != expected:
            raise AssertionError(f"x-settings-policy.summary_badge.{key} drifted")
    error_codes = policy.get("error_codes", {})
    for code, status in {
        "CSRF_INVALID": 403,
        "settings_read_forbidden": 403,
        "settings_write_forbidden": 403,
        "settings_store_uninitialized": 409,
        "settings_store_unavailable": 503,
        "idempotency_conflict": 409,
        "precondition_failed": 412,
        "invalid_settings": 422,
        "settings_operation_not_found": 404,
    }.items():
        if error_codes.get(code) != status:
            raise AssertionError(f"settings error code {code} must map to {status}")

    snapshot = schema("SettingsSnapshot")
    expected_snapshot_fields = {
        "schema_version",
        "generated_at",
        "store",
        "summary",
        "system_info",
        "platform",
        "capture",
        "recording",
        "filters",
        "suppression",
        "normalization",
    }
    if set(snapshot.get("required", [])) != expected_snapshot_fields:
        raise AssertionError("SettingsSnapshot required fields drifted")
    if snapshot.get("additionalProperties") is not False:
        raise AssertionError("SettingsSnapshot must reject undeclared properties")
    snapshot_refs = {
        name: ref_name(snapshot.get("properties", {}).get(name))
        for name in (
            "store",
            "summary",
            "system_info",
            "platform",
            "capture",
            "recording",
            "filters",
            "suppression",
            "normalization",
        )
    }
    expected_snapshot_refs = {
        "store": "SettingsStore",
        "summary": "SettingsSummary",
        "system_info": "SystemInfo",
        "platform": "PlatformSettingsState",
        "capture": "CaptureSettingsState",
        "recording": "RecordingSettingsState",
        "filters": "FilterSettingsState",
        "suppression": "SuppressionSettingsState",
        "normalization": "NormalizationSettingsState",
    }
    if snapshot_refs != expected_snapshot_refs:
        raise AssertionError("SettingsSnapshot category references drifted")

    summary_schema = schema("SettingsSummary")
    if set(summary_schema.get("required", [])) != {
        "schema_version",
        "generated_at",
        "store_state",
        "apply_state",
        "pending_sections",
        "pending_restart_sections",
        "failed_sections",
    }:
        raise AssertionError("SettingsSummary fields drifted")
    if summary_schema.get("additionalProperties") is not False:
        raise AssertionError("SettingsSummary must reject undeclared properties")
    assert_ref(
        summary_schema["properties"].get("store_state"),
        "SettingsStoreState",
        "SettingsSummary.store_state",
    )
    assert_ref(
        summary_schema["properties"].get("apply_state"),
        "SettingsApplyState",
        "SettingsSummary.apply_state",
    )
    for list_field in ("pending_sections", "pending_restart_sections", "failed_sections"):
        items = summary_schema["properties"][list_field].get("items")
        assert_ref(items, "SettingsCategory", f"SettingsSummary.{list_field}.items")

    store_schema = schema("SettingsStore")
    if set(store_schema.get("required", [])) != {
        "connection_state",
        "state",
        "schema_version",
        "migration_version",
        "last_error",
    }:
        raise AssertionError("SettingsStore fields drifted")
    if store_schema.get("additionalProperties") is not False:
        raise AssertionError("SettingsStore must reject undeclared properties")
    assert_ref(
        store_schema["properties"].get("connection_state"),
        "SettingsStoreConnectionState",
        "SettingsStore.connection_state",
    )
    assert_ref(
        store_schema["properties"].get("state"),
        "SettingsStoreState",
        "SettingsStore.state",
    )

    field_state = schema("SettingsFieldState")
    if set(field_state.get("required", [])) != {
        "field",
        "apply_mode",
        "apply_state",
        "last_error",
    }:
        raise AssertionError("SettingsFieldState fields drifted")
    if field_state.get("additionalProperties") is not False:
        raise AssertionError("SettingsFieldState must reject undeclared properties")
    assert_ref(
        field_state["properties"].get("apply_mode"),
        "ApplyMode",
        "SettingsFieldState.apply_mode",
    )
    assert_ref(
        field_state["properties"].get("apply_state"),
        "SettingsApplyState",
        "SettingsFieldState.apply_state",
    )

    operation_schema = schema("SettingsApplyOperation")
    if set(operation_schema.get("required", [])) != {
        "schema_version",
        "operation_id",
        "category",
        "state",
        "requires_restart",
        "desired_revision",
        "changed_fields",
        "created_at",
        "updated_at",
        "last_error",
    }:
        raise AssertionError("SettingsApplyOperation fields drifted")
    if operation_schema.get("additionalProperties") is not False:
        raise AssertionError("SettingsApplyOperation must reject undeclared properties")
    assert_ref(
        operation_schema["properties"].get("category"),
        "SettingsCategory",
        "SettingsApplyOperation.category",
    )
    assert_ref(
        operation_schema["properties"].get("state"),
        "SettingsOperationState",
        "SettingsApplyOperation.state",
    )

    connectivity_schema = schema("PlatformConnectivityTestResult")
    if set(connectivity_schema.get("required", [])) != {
        "schema_version",
        "state",
        "checked_at",
        "latency_ms",
        "last_error",
        "results",
    }:
        raise AssertionError("PlatformConnectivityTestResult fields drifted")
    if connectivity_schema.get("additionalProperties") is not False:
        raise AssertionError("PlatformConnectivityTestResult must reject undeclared properties")
    result_item = connectivity_schema["properties"]["results"]["items"]
    if set(result_item.get("required", [])) != {
        "endpoint",
        "state",
        "latency_ms",
        "last_error",
    }:
        raise AssertionError("connectivity per-endpoint result fields drifted")
    assert_ref(
        result_item["properties"].get("endpoint"),
        "KafkaBrokerEndpoint",
        "connectivity result endpoint",
    )

    principal = schema("UiSession")["properties"]["principal"]
    if not {"role", "permissions"}.issubset(principal.get("required", [])):
        raise AssertionError("UiSession.principal must require role and permissions")
    assert_ref(principal["properties"].get("role"), "PrincipalRole", "UiSession role")
    permissions_items = principal["properties"]["permissions"].get("items")
    assert_ref(permissions_items, "SettingsPermission", "UiSession permissions items")

    numeric_bounds = {
        ("CaptureSettings", "ring_mib"): (128, 512, 128),
        ("CaptureSettings", "warn_percent"): (1, 99, 80),
        ("CaptureSettings", "degrade_percent"): (2, 100, 90),
        ("RecordingSettings", "default_ttl_seconds"): (1, 604800, 3600),
        ("RecordingSettings", "max_ttl_seconds"): (1, 604800, 86400),
        ("RecordingSettings", "default_snaplen"): (64, 262144, 262144),
        ("RecordingSettings", "max_artifact_bytes"): (1, 2147483648, 2147483648),
        ("FilterSettings", "max_active_sets"): (1, 256, 64),
        ("SuppressionSettings", "max_entries"): (1, 4096, 4096),
        ("SuppressionSettings", "clock_skew_seconds"): (0, 5, 5),
        ("SuppressionSettings", "command_rate_per_second"): (1, 10000, 20),
        ("SuppressionSettings", "command_rate_burst"): (1, 100000, 100),
        ("NdpiSettings", "tls_max_blocks"): (0, 256, 0),
    }
    for (schema_name, property_name), expected in numeric_bounds.items():
        prop = schema(schema_name)["properties"][property_name]
        actual = (prop.get("minimum"), prop.get("maximum"), prop.get("default"))
        if actual != expected:
            raise AssertionError(
                f"{schema_name}.{property_name} bounds/default={actual}, want {expected}"
            )
    ndpi = schema("NdpiSettings")
    if set(ndpi.get("required", [])) != {
        "ja3s_fingerprint_enabled",
        "ja4c_fingerprint_enabled",
        "tls_max_blocks",
    }:
        raise AssertionError("NdpiSettings editable fields drifted")
    for flag in ("ja3s_fingerprint_enabled", "ja4c_fingerprint_enabled"):
        if ndpi["properties"][flag].get("default") is not True:
            raise AssertionError(f"{flag} must default to true")

    platform_input = schema("PlatformSettingsInput")
    platform_output = schema("PlatformSettings")
    if platform_input.get("additionalProperties") is not False or platform_output.get("additionalProperties") is not False:
        raise AssertionError("platform settings bodies must reject undeclared properties")
    for name, target in (("PlatformSettingsInput", "KafkaBrokerInput"), ("PlatformSettings", "KafkaBrokerEndpoint")):
        brokers = schema(name)["properties"]["kafka_brokers"]
        if (brokers.get("minItems"), brokers.get("maxItems")) != (1, 16):
            raise AssertionError(f"{name} broker bounds must be 1..16")
        assert_ref(brokers.get("items"), target, f"{name}.kafka_brokers.items")
    if schema("PlatformSettingsState")["properties"]["default_port"].get("const") != 9092:
        raise AssertionError("PlatformSettingsState must expose default_port=9092")
    endpoint_pattern = schema("KafkaBrokerEndpoint").get("pattern")
    if not isinstance(endpoint_pattern, str):
        raise AssertionError("KafkaBrokerEndpoint must constrain normalized output")
    endpoint_rx = re.compile(endpoint_pattern)
    for endpoint in (
        "kafka1:1",
        "kafka.example:9092",
        "kafka1:65535",
        "[2001:db8::1]:9092",
    ):
        if not endpoint_rx.fullmatch(endpoint):
            raise AssertionError(f"KafkaBrokerEndpoint rejects normalized value {endpoint}")
    for endpoint in (
        "kafka1:0",
        "kafka1:0001",
        "kafka1:65536",
        "kafka://kafka1:9092",
        "kafka1/path:9092",
        "user@kafka1:9092",
        "[fe80::1%eth0]:9092",
    ):
        if endpoint_rx.fullmatch(endpoint):
            raise AssertionError(f"KafkaBrokerEndpoint accepts forbidden value {endpoint}")

    normalization = schema("NormalizationSettings")
    if normalization.get("required") != ["ndpi"] or normalization.get("additionalProperties") is not False:
        raise AssertionError("PUT normalization body must contain only ndpi and reject extras")
    assert_ref(normalization["properties"].get("ndpi"), "NdpiSettings", "NormalizationSettings.ndpi")
    derived = schema("NormalizationDerived")
    if derived.get("required") != ["ndpi"] or derived.get("additionalProperties") is not False:
        raise AssertionError("normalization derived object drifted")
    assert_ref(derived["properties"].get("ndpi"), "NdpiDerivedInfo", "NormalizationDerived.ndpi")
    derived_info = schema("NdpiDerivedInfo")
    if set(derived_info.get("required", [])) != {
        "ja4r",
        "risk_bitmap_version",
        "model_version",
        "config_sha256",
        "exporter_config_sha256",
    }:
        raise AssertionError("NdpiDerivedInfo fields drifted")
    normalization_state = schema("NormalizationSettingsState")
    if not {"desired", "applied", "field_states", "derived"}.issubset(
        normalization_state.get("required", [])
    ):
        raise AssertionError("normalization state must expose desired/applied/derived")
    assert_ref(
        normalization_state["properties"].get("derived"),
        "NormalizationDerived",
        "NormalizationSettingsState.derived",
    )

    system_info = schema("SystemInfo")
    if set(system_info.get("required", [])) != {
        "bootstrap",
        "capture",
        "engines",
        "rules_image",
        "kafka_transport",
        "switches",
        "retention",
    }:
        raise AssertionError("SystemInfo blocks drifted")
    system_schemas = {
        "SystemInfo": ("bootstrap", "capture", "engines", "rules_image", "kafka_transport", "switches", "retention"),
        "BootstrapInfo": ("source", "loaded_at", "effective_settings"),
        "BootstrapEffectiveSettings": (
            "platform",
            "capture",
            "recording",
            "filters",
            "suppression",
            "normalization",
        ),
        "CaptureSystemSummary": ("interface", "probe_id", "gateway_id", "fanout_profile", "feeds"),
        "CaptureFeedSystemSummary": ("feed_id", "engine", "interface", "fanout_id"),
        "EngineSystemSummary": (
            "suricata_version",
            "zeek_version",
            "ndpi_version",
            "ndpi_risk_bitmap_version",
            "ndpi_model_version",
        ),
        "RulesImageSystemSummary": (
            "image",
            "version",
            "digest",
            "source_commit",
            "ruleset_version",
            "ruleset_sha256",
        ),
        "KafkaTransportSystemSummary": ("tls_configured", "sasl_configured"),
        "SwitchSystemSummary": (
            "suppression_enabled",
            "audit_enabled",
            "capture_attestation_enabled",
        ),
        "RetentionSystemSummary": (
            "recording_default_ttl_seconds",
            "recording_max_ttl_seconds",
            "pcap_staging_max_bytes",
            "log_max_retention_seconds",
        ),
    }
    secret_words = (
        "dsn",
        "password",
        "secret",
        "token",
        "credential",
        "private_key",
        "private-key",
        "username",
        "certificate_path",
        "key_path",
    )
    for name, required_fields in system_schemas.items():
        body = schema(name)
        if body.get("additionalProperties") is not False:
            raise AssertionError(f"{name} must reject undeclared properties")
        if set(body.get("required", [])) != set(required_fields):
            raise AssertionError(f"{name} required fields drifted")
        for property_name in body.get("properties", {}):
            if any(word in property_name.lower() for word in secret_words):
                raise AssertionError(
                    f"{name}.{property_name} exposes a sensitive bootstrap field"
                )
    bootstrap_info = schema("BootstrapInfo")
    assert_ref(
        bootstrap_info["properties"].get("effective_settings"),
        "BootstrapEffectiveSettings",
        "BootstrapInfo.effective_settings",
    )
    bootstrap_settings = schema("BootstrapEffectiveSettings")
    expected_bootstrap_refs = {
        "platform": "PlatformSettings",
        "capture": "CaptureSettings",
        "recording": "RecordingSettings",
        "filters": "FilterSettings",
        "suppression": "SuppressionSettings",
        "normalization": "NormalizationSettings",
    }
    for name, expected_ref in expected_bootstrap_refs.items():
        variants = bootstrap_settings["properties"].get(name, {}).get("oneOf", [])
        refs = {ref_name(item) for item in variants}
        if refs != {expected_ref, None}:
            raise AssertionError(
                f"BootstrapEffectiveSettings.{name} must allow {expected_ref} or null"
            )

    details = schema("ErrorEnvelope")["properties"]["error"]["properties"]["details"]
    if "discriminator" in details:
        raise AssertionError("ErrorEnvelope details must not add a discriminator")
    variants = details.get("oneOf", [])
    required_sets = {frozenset(item.get("required", [])) for item in variants}
    if required_sets != {
        frozenset({"rule_index", "field"}),
        frozenset({"category", "field"}),
        frozenset({"field"}),
        frozenset({"state_may_have_changed", "reconcile"}),
    }:
        raise AssertionError("ErrorEnvelope details oneOf shapes drifted")
    if any(item.get("additionalProperties") is not False for item in variants):
        raise AssertionError("ErrorEnvelope details variants must reject extra keys")
    indeterminate = next(
        item for item in variants if "reconcile" in item.get("required", [])
    )
    changed = indeterminate.get("properties", {}).get("state_may_have_changed", {})
    if changed.get("const") is not True or changed.get("type") != "boolean":
        raise AssertionError(
            "audit_indeterminate details.state_may_have_changed must be const true"
        )
    settings_variant = next(
        item for item in variants if "category" in item.get("required", [])
    )
    assert_ref(
        settings_variant["properties"].get("category"),
        "SettingsCategory",
        "settings validation details.category",
    )

def _check_pending_contract_operations(pending_text: str, api_source: str) -> None:
    """Fail closed unless settings exemptions are empty and routes match 1:1."""

    marker = "<!-- pending-contract-operations"
    if marker not in pending_text:
        raise AssertionError("known-deviations.txt is missing pending-contract-operations")
    remainder = pending_text.split(marker, 1)[1]
    if "-->" not in remainder:
        raise AssertionError("pending-contract-operations block is not terminated")
    pending_block = remainder.split("-->", 1)[0]
    non_empty = [line.strip() for line in pending_block.splitlines() if line.strip()]
    if non_empty:
        raise AssertionError(
            "pending-contract-operations must be empty once /v1/settings is implemented"
        )

    implemented: set[str] = set()
    route_pattern = re.compile(
        r'HandleFunc\("((?:GET|POST|PUT|DELETE|PATCH))\s+(/v1/settings(?:/[^"]*)?)"'
    )
    for raw_line in api_source.splitlines():
        line = raw_line.split("//", 1)[0]
        match = route_pattern.search(line)
        if match is None:
            continue
        method, path = match.group(1), match.group(2)
        normalized_path = re.sub(r"\{[^}]+\}", "{}", path)
        implemented.add(f"{method} {normalized_path}")

    expected = {
        "GET /v1/settings",
        "GET /v1/settings/summary",
        "PUT /v1/settings/platform",
        "POST /v1/settings/platform/connectivity-test",
        "PUT /v1/settings/probe-config/{}",
        "GET /v1/settings/operations/{}",
    }
    if implemented != expected:
        missing = sorted(expected - implemented)
        extra = sorted(implemented - expected)
        raise AssertionError(
            f"/v1/settings route set drifted: missing={missing}, extra={extra}"
        )


def _check_system_route_set(api_source: str) -> None:
    """Fail closed unless the /v1/system namespace is exactly the SSH window."""
    route_pattern = re.compile(
        r'HandleFunc\("((?:GET|POST|PUT|DELETE|PATCH))\s+(/v1/system(?:/[^"]*)?)"'
    )
    implemented: set[str] = set()
    for raw_line in api_source.splitlines():
        line = raw_line.split("//", 1)[0]
        match = route_pattern.search(line)
        if match is None:
            continue
        method, path = match.group(1), match.group(2)
        implemented.add(f"{method} {re.sub(r'{[^}]+}', '{}', path)}")
    expected = {
        "GET /v1/system/ssh-maintenance",
        "PUT /v1/system/ssh-maintenance",
    }
    if implemented != expected:
        missing = sorted(expected - implemented)
        extra = sorted(implemented - expected)
        raise AssertionError(
            f"/v1/system route set drifted: missing={missing}, extra={extra}"
        )


def _check_console_auth_error_codes(openapi: dict[str, Any], gateway_root: Path) -> None:
    """Fail closed unless the console auth error codes stay distinguishable.

    The Web UI only ends the session on 401 ``invalid_credentials``. A failed
    password change (401 ``invalid_current_password``) and a failed SSH
    re-authentication (401 ``invalid_admin_password``) must therefore be
    contractually distinct, and the password change must stay replayable through
    the mandatory Idempotency-Key (400 ``idempotency_key_required``,
    409 ``idempotency_key_conflict``).
    """
    paths = openapi.get("paths", {})
    password = paths.get("/v1/ui/password", {}).get("post", {})
    header_names = {
        parameter.get("name")
        for parameter in password.get("parameters", [])
        if parameter.get("in") == "header"
    }
    if "Idempotency-Key" not in header_names:
        raise AssertionError(
            "/v1/ui/password must require the Idempotency-Key header"
        )
    password_responses = password.get("responses", {})
    required_codes = {
        "400": ("idempotency_key_required", "idempotency_key_invalid"),
        "401": ("invalid_current_password",),
        "409": ("idempotency_key_conflict",),
    }
    for status, codes in required_codes.items():
        description = str(password_responses.get(status, {}).get("description", ""))
        for code in codes:
            if code not in description:
                raise AssertionError(
                    f"/v1/ui/password {status} must document {code} (got {description!r})"
                )
    # Only a committed 2xx may be replayed: a cached 5xx would pin a transient
    # root_password_rotation_failed to the key and make every retry fail.
    for status in ("200", "503"):
        description = str(password_responses.get(status, {}).get("description", ""))
        if "record" not in description.lower():
            raise AssertionError(
                f"/v1/ui/password {status} must state whether the response is recorded"
            )
    if "never" not in str(password_responses.get("503", {}).get("description", "")).lower():
        raise AssertionError(
            "/v1/ui/password 503 must state that a 5xx is never recorded (retry re-executes)"
        )
    ssh_responses = (
        paths.get("/v1/system/ssh-maintenance", {}).get("put", {}).get("responses", {})
    )
    ssh_401 = str(ssh_responses.get("401", {}).get("description", ""))
    if "invalid_admin_password" not in ssh_401:
        raise AssertionError(
            "PUT /v1/system/ssh-maintenance 401 must document invalid_admin_password"
        )
    if "401" not in ssh_401 or "session" not in ssh_401:
        raise AssertionError(
            "invalid_admin_password must be documented as a 401 that keeps the session"
        )
    policy = (gateway_root / "internal" / "consoleauth" / "policy.go").read_text(
        encoding="utf-8"
    )
    for code in ("invalid_current_password", "invalid_admin_password"):
        if code not in policy:
            raise AssertionError(f"console auth error code {code} is missing from policy.go")
    api_sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((gateway_root / "internal" / "api").glob("*.go"))
        if not path.name.endswith("_test.go")
    )
    for code in ("idempotency_key_conflict", "idempotency_key_required"):
        if code not in api_sources:
            raise AssertionError(f"{code} is missing from the management API")
    # The handler must refuse to record a non-2xx against the key.
    if "status < http.StatusOK || status > 299" not in api_sources:
        raise AssertionError(
            "the password handler must record only a 2xx idempotent result"
        )


def _check_console_audit_and_ssh_contract(openapi: dict[str, Any], gateway_root: Path) -> None:
    """Fail closed unless the console audit and ssh window contract matches code.

    Blocker 1: the gateway writes an intent record before the privileged action
    and answers audit_indeterminate (state_may_have_changed) when only the
    result record fails, so the contract must never claim an unconditional
    "state unchanged" for those 503s. Blocker 5: hours is 1..24 in the contract,
    validated by the handler and refused (never silently replaced) by the
    helper; SshMaintenanceState requires revision/disable_pending.
    """
    paths = openapi.get("paths", {})
    password = paths.get("/v1/ui/password", {}).get("post", {})
    password_503 = str(password.get("responses", {}).get("503", {}).get("description", ""))
    # root_password_rotation_failed is only legal after a *verified* rollback;
    # an unproven rollback must be documented as the independent
    # root_rotation_indeterminate answer instead.
    for token in (
        "audit_unavailable",
        "audit_indeterminate",
        "state_may_have_changed",
        "root_password_rotation_failed",
        "root_rotation_indeterminate",
    ):
        if token not in password_503:
            raise AssertionError(
                f"/v1/ui/password 503 must document {token!r} (got {password_503!r})"
            )
    password_description = str(password.get("description", ""))
    if "expires_at is left unchanged" not in password_description:
        raise AssertionError(
            "/v1/ui/password must state that an active window keeps expires_at unchanged"
        )
    for stale in ("window is closed", "root is locked\n"):
        if stale in password_description:
            raise AssertionError(
                f"/v1/ui/password description still claims {stale!r}"
            )

    ssh_put = paths.get("/v1/system/ssh-maintenance", {}).get("put", {})
    ssh_503 = str(ssh_put.get("responses", {}).get("503", {}).get("description", ""))
    if "; state unchanged" in ssh_503:
        raise AssertionError(
            "PUT /v1/system/ssh-maintenance must not claim an unconditional state"
        )
    for token in ("ssh_control_unavailable", "audit_unavailable", "audit_indeterminate"):
        if token not in ssh_503:
            raise AssertionError(
                f"PUT /v1/system/ssh-maintenance 503 must document {token!r}"
            )
    ssh_400 = str(ssh_put.get("responses", {}).get("400", {}).get("description", ""))
    if "invalid_hours" not in ssh_400:
        raise AssertionError("PUT /v1/system/ssh-maintenance 400 must document invalid_hours")

    ssh_input = openapi.get("components", {}).get("schemas", {}).get("SshMaintenanceInput", {})
    hours = ssh_input.get("properties", {}).get("hours", {})
    if hours.get("minimum") != 1 or hours.get("maximum") != 24:
        raise AssertionError("SshMaintenanceInput.hours must stay bounded to 1..24")
    ssh_state = openapi.get("components", {}).get("schemas", {}).get("SshMaintenanceState", {})
    required = set(ssh_state.get("required", []))
    for field in ("revision", "disable_pending"):
        if field not in required:
            raise AssertionError(f"SshMaintenanceState.required is missing {field}")

    service_source = (gateway_root / "internal" / "consoleauth" / "service.go").read_text(
        encoding="utf-8"
    )
    intent_position = service_source.find('if intentErr := s.recordAudit(')
    for call in ("s.backend.ChangePassword(", "s.backend.SetSSH("):
        call_position = service_source.find(call)
        if call_position < 0:
            raise AssertionError(f"{call} is missing from service.go")
        if intent_position < 0 or intent_position > call_position:
            raise AssertionError(
                f"{call} must be preceded by a durable gateway intent record"
            )
    if "ErrAuditIndeterminate(" not in service_source:
        raise AssertionError(
            "service.go must answer audit_indeterminate when only the result record fails"
        )
    if "NewNopLedger()" in service_source:
        raise AssertionError("the console service must not fall back to a Nop ledger")

    wiring = gateway_root / "cmd" / "capture-gateway" / "console_wiring.go"
    if "NewNopLedger" in wiring.read_text(encoding="utf-8"):
        raise AssertionError("production console wiring must never use the Nop ledger")

    api_sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((gateway_root / "internal" / "api").glob("*.go"))
        if not path.name.endswith("_test.go")
    )
    for token in ("invalid_hours", "state_may_have_changed"):
        if token not in api_sources:
            raise AssertionError(f"{token} is missing from the management API")
    policy_source = (
        gateway_root / "internal" / "consoleauth" / "policy.go"
    ).read_text(encoding="utf-8")
    for token in ("audit_indeterminate", "audit_unavailable", "state_may_have_changed", "root_rotation_indeterminate"):
        if token not in policy_source:
            raise AssertionError(f"{token} is missing from consoleauth/policy.go")

    helper_source = (gateway_root / "internal" / "consoleauth" / "helper_server.go").read_text(
        encoding="utf-8"
    )
    if "CodeInvalidHours" not in helper_source:
        raise AssertionError("the helper must refuse an out-of-range hours value")
    if re.search(r"if hours < 1 \|\| hours > 24 \{\s*hours = 24", helper_source):
        raise AssertionError("the helper must not silently coerce hours to 24")


def _assert_regular_file(path: Path, label: str) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise AssertionError(f"{label} cannot be inspected: {path}: {exc}") from exc
    if not stat.S_ISREG(mode):
        raise AssertionError(f"{label} must be a regular file: {path}")


def _assert_ui_contract_copy(server: Path, frozen: Path) -> None:
    """The frozen 0.4.1 UI contract must be the exact server contract bytes."""
    _assert_regular_file(server, "server OpenAPI contract")
    _assert_regular_file(frozen, "frozen UI contract copy")
    if frozen.read_bytes() != server.read_bytes():
        raise AssertionError(
            "the frozen 0.4.1 UI contract must be byte-identical to "
            "poc/capture-gateway/api/openapi.yaml"
        )


def check_ui_contract_copy() -> str:
    gateway_root = ROOT / "poc" / "capture-gateway"
    server = gateway_root / "api" / "openapi.yaml"
    frozen = gateway_root / "harness" / "ui" / "contracts" / "openapi-v0.4.1.yaml"
    _assert_ui_contract_copy(server, frozen)
    return "the frozen 0.4.1 UI contract is byte-identical to the server OpenAPI"


def _ui_fixture_input_defaults(workflow: dict[str, Any]) -> dict[str, str]:
    trigger = workflow.get("on")
    dispatch = trigger.get("workflow_dispatch") if isinstance(trigger, dict) else None
    inputs = dispatch.get("inputs") if isinstance(dispatch, dict) else None
    if not isinstance(inputs, dict):
        raise AssertionError("ui-fixtures.yml must declare workflow_dispatch inputs")
    defaults: dict[str, str] = {}
    for name in ("contract_version", "openapi_sha256", "openapi_path"):
        item = inputs.get(name)
        value = item.get("default") if isinstance(item, dict) else None
        if not isinstance(value, str) or not value:
            raise AssertionError(f"ui-fixtures.yml input {name} must declare a default")
        defaults[name] = value
    return defaults


def _assert_ui_fixtures_workflow_defaults(
    workflow: dict[str, Any],
    *,
    root: Path = ROOT,
) -> str:
    """Bind UI workflow defaults to the live contract without self-reference."""
    defaults = _ui_fixture_input_defaults(workflow)
    server = root / "poc" / "capture-gateway" / "api" / "openapi.yaml"
    _assert_regular_file(server, "live OpenAPI contract")
    server_bytes = server.read_bytes()
    openapi = yaml.safe_load(server_bytes.decode("utf-8"))
    if not isinstance(openapi, dict):
        raise AssertionError("live OpenAPI contract must be a mapping")
    info = openapi.get("info")
    if not isinstance(info, dict):
        raise AssertionError("live OpenAPI contract must declare info")
    live_version = str(info.get("version", ""))
    if not live_version:
        raise AssertionError("live OpenAPI contract must declare info.version")
    if defaults["contract_version"] != live_version:
        raise AssertionError(
            "ui-fixtures.yml default contract_version must match live OpenAPI: "
            f"default={defaults['contract_version']!r}, live={live_version!r}"
        )

    expected_relative = (
        Path("poc")
        / "capture-gateway"
        / "harness"
        / "ui"
        / "contracts"
        / f"openapi-v{live_version}.yaml"
    )
    configured_relative = Path(defaults["openapi_path"])
    if configured_relative != expected_relative:
        raise AssertionError(
            "ui-fixtures.yml default openapi_path must select the frozen copy for "
            f"live contract {live_version}: expected {expected_relative}, "
            f"got {configured_relative}"
        )
    frozen = root / configured_relative
    _assert_regular_file(frozen, "UI workflow frozen OpenAPI contract")
    frozen_bytes = frozen.read_bytes()
    if frozen_bytes != server_bytes:
        raise AssertionError(
            "ui-fixtures.yml default openapi_path must be byte-identical to the live OpenAPI"
        )
    live_sha256 = hashlib.sha256(server_bytes).hexdigest()
    if defaults["openapi_sha256"] != live_sha256:
        raise AssertionError(
            "ui-fixtures.yml default openapi_sha256 must equal the live OpenAPI hash: "
            f"default={defaults['openapi_sha256']}, live={live_sha256}"
        )

    jobs = workflow.get("jobs")
    job = jobs.get("ui-fixtures") if isinstance(jobs, dict) else None
    environment = job.get("env") if isinstance(job, dict) else None
    if not isinstance(environment, dict):
        raise AssertionError("ui-fixtures.yml ui-fixtures job must declare env")
    env_names = {
        "contract_version": "CONTRACT_VERSION",
        "openapi_sha256": "OPENAPI_SHA256",
        "openapi_path": "OPENAPI_PATH",
    }
    for input_name, env_name in env_names.items():
        expected_fallback = (
            "${{ github.event.inputs."
            + input_name
            + " || '"
            + defaults[input_name]
            + "' }}"
        )
        if environment.get(env_name) != expected_fallback:
            raise AssertionError(
                f"ui-fixtures.yml {env_name} fallback must match input default: "
                f"expected {expected_fallback!r}, got {environment.get(env_name)!r}"
            )
    return (
        "ui-fixtures.yml defaults bind contract_version, openapi_path and "
        "openapi_sha256 to the live OpenAPI"
    )


def check_ui_fixtures_workflow_defaults() -> str:
    workflow = load_workflows().get(UI_FIXTURES_WORKFLOW)
    if workflow is None:
        raise AssertionError("ui-fixtures.yml is missing")
    return _assert_ui_fixtures_workflow_defaults(workflow)


def _assert_ui_artifact_contract_pin(
    version: str, openapi_sha256: str, known: dict[str, str]
) -> None:
    """The packaged UI artifact's contract version must carry its own hash."""
    if version not in known:
        raise AssertionError(f"UI artifact contract version {version!r} has no pinned hash")
    if openapi_sha256 != known[version]:
        raise AssertionError(
            f"UI artifact contract {version} must pin {known[version]}, got {openapi_sha256}"
        )


def check_ui_artifact_contract_pin() -> str:
    """The packaged 0.4.1 artifact must carry the frozen 0.4.1 contract hash."""
    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    version_match = re.search(r'^\s*contract_version="([^"]+)"', workflow_text, re.MULTILINE)
    digest_match = re.search(
        r'^\s*contract_sha256="([0-9a-f]{64})"', workflow_text, re.MULTILINE
    )
    manifest_match = re.search(
        r'"version": "([^"]+)",\s*\n\s*"openapi_sha256": "([0-9a-f]{64})"',
        workflow_text,
    )
    if version_match is None or digest_match is None or manifest_match is None:
        raise AssertionError(
            "the UI artifact package step must pin contract_version/contract_sha256 "
            "and repeat them in the manifest"
        )
    frozen_040 = (
        ROOT
        / "poc"
        / "capture-gateway"
        / "harness"
        / "ui"
        / "contracts"
        / "openapi-v0.4.0.yaml"
    )
    frozen_041 = (
        ROOT
        / "poc"
        / "capture-gateway"
        / "harness"
        / "ui"
        / "contracts"
        / "openapi-v0.4.1.yaml"
    )
    known = {
        "0.4.0": hashlib.sha256(frozen_040.read_bytes()).hexdigest(),
        "0.4.1": hashlib.sha256(frozen_041.read_bytes()).hexdigest(),
    }
    version, digest = version_match.group(1), digest_match.group(1)
    manifest_version, manifest_digest = manifest_match.group(1), manifest_match.group(2)
    _assert_ui_artifact_contract_pin(version, digest, known)
    if (manifest_version, manifest_digest) != (version, digest):
        raise AssertionError(
            "the UI artifact manifest contract block disagrees with the package step pins"
        )
    expected_check = (
        'openapi_sha256="$(sha256sum ../harness/ui/contracts/openapi-v0.4.1.yaml'
    )
    if expected_check not in workflow_text:
        raise AssertionError(
            "the UI artifact contract check must hash the frozen 0.4.1 file"
        )
    return "UI artifact contract pin binds 0.4.1 to the frozen 0.4.1 OpenAPI hash"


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
    if openapi.get("info", {}).get("version") != "0.4.1":
        raise AssertionError("capture gateway OpenAPI must be 0.4.1")
    _check_settings_contract(openapi)
    _check_pending_contract_operations(
        (gateway_root / "deploy" / "known-deviations.txt").read_text(encoding="utf-8"),
        (gateway_root / "internal" / "api" / "server.go").read_text(encoding="utf-8"),
    )
    _check_system_route_set(
        (gateway_root / "internal" / "api" / "server.go").read_text(encoding="utf-8")
    )
    _check_console_auth_error_codes(openapi, gateway_root)
    _check_console_audit_and_ssh_contract(openapi, gateway_root)
    paths = openapi.get("paths", {})
    for required_path in (
        "/v1/capture",
        "/v1/capture/capabilities",
        "/v1/config/desired",
        "/v1/config/applied",
        "/v1/settings",
        "/v1/settings/summary",
        "/v1/settings/platform",
        "/v1/settings/platform/connectivity-test",
        "/v1/settings/probe-config/{category}",
        "/v1/settings/operations/{operation_id}",
        "/v1/feeds",
        "/v1/filters/{filter_id}",
        "/v1/recordings",
        "/v1/recordings/{recording_id}/download-ticket",
        "/v1/recordings/{recording_id}/artifact",
        "/v1/metrics",
        "/v1/logs",
        "/v1/ui/session",
        "/v1/ui/session/renew",
        "/v1/ui/password",
        "/v1/system/ssh-maintenance",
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
        raise AssertionError("capture gateway v0.4.0 must not advertise a server time series")
    if "/v1/metrics/series" in paths:
        raise AssertionError("capture gateway v0.4.0 must not expose a time-series endpoint")
    counter_policy = openapi.get("x-counter-reconciliation-policy", {})
    expected_counter_policy = {
        "unknown_representation": "null",
        "unknown_meaning": "not-observed-or-not-measurable",
        "known_zero_representation": 0,
        "companion_unknown_status_fields": "prohibited",
        "equality_rule": "forbidden-to-substitute-n_received-for-n_sent",
        "difference_attribution": (
            "no-automatic-attribution-to-ring_drops-or-any-other-single-loss-bucket"
        ),
        "unexplained_difference": "reconciliation-mismatch-requires-investigation",
        "product_verdict_fields": "prohibited",
        "product_unknown_evaluation": "incomplete-computed-by-p1-harness-only",
    }
    for key, expected in expected_counter_policy.items():
        if counter_policy.get(key) != expected:
            raise AssertionError(f"counter reconciliation policy has invalid {key}")
    nullable_count = openapi.get("components", {}).get("schemas", {}).get(
        "NullableCount", {}
    )
    if nullable_count.get("type") != ["integer", "null"]:
        raise AssertionError("NullableCount must allow integer or null")
    if nullable_count.get("minimum") != 0:
        raise AssertionError("NullableCount minimum must be zero")
    source_policy = counter_policy.get("source_offered_provenance", {})
    if source_policy.get("pcap_replay") != "pcap_file":
        raise AssertionError("pcap offered-source provenance must be pcap_file")
    if source_policy.get("mock") != "mock":
        raise AssertionError("mock offered-source provenance must be mock")
    if source_policy.get("af_packet_live") != "unavailable":
        raise AssertionError("AF_PACKET live offered count must remain unavailable")
    if source_policy.get("af_packet_tp_packets_as_offered") != "prohibited":
        raise AssertionError("tp_packets must not be substituted for offered")
    if source_policy.get("af_packet_live_harness_offer_override") != "--offered":
        raise AssertionError("AF_PACKET acceptance must use the --offered harness input")
    if (
        counter_policy.get("observations", {})
        .get("n_sent", {})
        .get("pcap_multi_feed_value")
        != "one-file-population-never-summed-per-feed"
    ):
        raise AssertionError("pcap offered count must be one file population")
    feed_policy = counter_policy.get("per_feed", {})
    if set(feed_policy.get("required_independent_counts", [])) != {
        "n_received",
        "n_ingested",
        "ring_drops",
        "feed_queue_drops",
    }:
        raise AssertionError("per-feed reconciliation counts are incomplete")
    if feed_policy.get("offered_denominator") != "capture.n_sent":
        raise AssertionError("per-feed reconciliation must use capture.n_sent")
    if "capture.n_sent-minus-feed.n_ingested" not in feed_policy.get(
        "unexplained_formula", ""
    ):
        raise AssertionError("per-feed unexplained formula is missing")
    if feed_policy.get("negative_residual") != (
        "bounded-surplus-ok-above-one-ms-mismatch-with-sampling-evidence"
    ):
        raise AssertionError("negative residuals must use the surplus policy")
    if set(feed_policy.get("sample_evidence_fields", [])) != {
        "sent_sampled_at",
        "ingested_sampled_at",
        "sample_interval_ms",
        "tick_send_rate_fps",
    }:
        raise AssertionError("sampling evidence fields are incomplete")
    rollup = counter_policy.get("capture_rollup", {})
    if rollup.get("eligible_feed") != "role-capture":
        raise AssertionError("capture rollup must include role=capture only")
    if rollup.get("nonrunning_capture_feed_state") != "unknown":
        raise AssertionError("non-running capture feeds must aggregate unknown")
    if rollup.get("running_feed_states") != ["READY", "DEGRADED"]:
        raise AssertionError("capture running-state mapping is incomplete")
    if rollup.get("zero_running_capture_feeds_state") != "unknown":
        raise AssertionError("zero running capture feeds must aggregate unknown")
    if rollup.get("excluded_reconciliation_state") != "not_applicable":
        raise AssertionError("non-capture feeds must be not_applicable")
    harness = counter_policy.get("p1_harness_window", {})
    if harness.get("alignment") != "run_marker-and-counter-epoch":
        raise AssertionError("harness window must align run marker and epochs")
    if harness.get("authoritative_clock") != "monotonic_ns":
        raise AssertionError("harness must use monotonic_ns for window ordering")
    if harness.get("profile_specific_boundary_policy") != "x-acceptance-verdict-policy":
        raise AssertionError("harness must use the acceptance profile boundary policy")
    if set(harness.get("incomplete_when", [])) != {
        "profile-boundary-budget-exceeded",
        "restart",
        "counter_reset",
        "run_state-not-complete-for-acceptance",
        "required-count-null",
        "rx-greater-than-tx",
    }:
        raise AssertionError("harness incomplete conditions are incomplete")

    acceptance = openapi.get("x-acceptance-verdict-policy", {})
    if acceptance.get("authority") != "p1-harness-only":
        raise AssertionError("acceptance verdicts must be computed by the P1 harness")
    deployment_profiles = openapi.get("x-deployment-profiles", {})
    eight_p = deployment_profiles.get("8p", {})
    if eight_p.get("status") != (
        "legacy-code-only-unselectable-not-acceptance-required"
    ):
        raise AssertionError("8P must remain unselectable legacy code")
    if eight_p.get("supported") is not False:
        raise AssertionError("8P must not be listed as supported")
    if eight_p.get("ui_selectable") is not False:
        raise AssertionError("8P must not be UI-selectable")
    if eight_p.get("production_deployment_baseline") is not False:
        raise AssertionError("8P must not be a production deployment baseline")
    if eight_p.get("acceptance_required") is not False:
        raise AssertionError("8P must not require acceptance")
    sixteen_p = deployment_profiles.get("16p", {})
    if sixteen_p.get("status") != "production-and-acceptance-baseline":
        raise AssertionError("16P must be the production and acceptance baseline")
    if sixteen_p.get("production_deployment_baseline") is not True:
        raise AssertionError("16P must be the production deployment baseline")
    if sixteen_p.get("supported") is not True:
        raise AssertionError("16P must be supported")
    if sixteen_p.get("ui_selectable") is not True:
        raise AssertionError("16P must be UI-selectable")
    if sixteen_p.get("minimum") is not True:
        raise AssertionError("16P must be the minimum profile")
    if sixteen_p.get("acceptance_required") is not True:
        raise AssertionError("16P acceptance must be required")
    required_hardware = acceptance.get("deployment_profile", {})
    if required_hardware.get("required") != "16p":
        raise AssertionError("acceptance must require the 16P deployment profile")
    if required_hardware.get("minimum_profile") != "16p":
        raise AssertionError("16P must be the minimum deployment profile")
    if [
        required_hardware.get("cpu_vcpu"),
        required_hardware.get("memory_gib"),
        required_hardware.get("disk_gib"),
    ] != [16, 32, 200]:
        raise AssertionError("acceptance hardware must be 16C/32GiB/200GiB")
    if required_hardware.get("excluded") != ["8p"]:
        raise AssertionError("8P must be excluded from acceptance")
    if required_hardware.get("excluded_result") != "incomplete-ineligible-profile":
        raise AssertionError("ineligible deployment profiles must not produce verdicts")
    if required_hardware.get("requested_profile_mutation_allowlist") != ["16p"]:
        raise AssertionError("requested_profile writes must accept only 16p")
    if required_hardware.get("legacy_read_values") != ["8p"]:
        raise AssertionError("legacy read compatibility must be limited to 8p")
    if required_hardware.get("unsupported_mutation_result") != (
        "http-422-unsupported_profile"
    ):
        raise AssertionError("unsupported profile writes must return 422")
    if required_hardware.get("unsupported_mutation_values") != ["8p", "auto"]:
        raise AssertionError("8p and auto must be rejected as profile writes")
    if required_hardware.get("ui_optional_profiles") != ["16p"]:
        raise AssertionError("16P must be the only UI-selectable profile")
    if acceptance.get("product_metrics_verdict_fields") != "prohibited":
        raise AssertionError("product metrics must not expose acceptance verdict fields")
    if acceptance.get("participating_feed_role") != "capture":
        raise AssertionError("acceptance must evaluate capture-role feeds")
    if acceptance.get("participating_feed_states") != ["READY", "DEGRADED"]:
        raise AssertionError("acceptance capture feed states are incomplete")
    loss_definition = acceptance.get("loss_definition", {})
    if loss_definition.get("deficit_numerator") != (
        "per-feed-max-zero-capture.n_sent-minus-feed.n_ingested"
    ):
        raise AssertionError("acceptance deficit numerator is invalid")
    if loss_definition.get("known_drop_treatment") != (
        "diagnostic-only-never-subtracted-from-acceptance-loss"
    ):
        raise AssertionError("known drops must not discount acceptance loss")
    if loss_definition.get("negative_delivery_difference") != (
        "surplus-policy-handles-without-automatic-failure"
    ):
        raise AssertionError("negative delivery difference must use surplus policy")
    if loss_definition.get("aggregation") != "every-participating-feed-must-pass":
        raise AssertionError("capture acceptance must not hide a failing feed")
    surplus_policy = acceptance.get("surplus_policy", {})
    if surplus_policy.get("positive_deficit") != "retain-original-mismatch-rule":
        raise AssertionError("positive reconciliation deficits must retain mismatch")
    if surplus_policy.get("surplus_magnitude") != "max-zero-minus-residual":
        raise AssertionError("negative residual must be recorded as surplus magnitude")
    if surplus_policy.get("surplus_window_ms") != 1:
        raise AssertionError("surplus allowance must be one millisecond")
    if surplus_policy.get("surplus_allowance_formula") != (
        "floor-tick_send_rate_fps-times-0.001"
    ):
        raise AssertionError("surplus allowance formula is incorrect")
    if surplus_policy.get("expected_allowance_at_1_488_mpps_frames") != 1488:
        raise AssertionError("1.488 Mpps surplus allowance must be 1,488 frames")
    if surplus_policy.get("within_allowance") != (
        "record-surplus-and-product-state-ok"
    ):
        raise AssertionError("bounded surplus must be recorded without mismatch")
    if surplus_policy.get("above_allowance") != "product-state-mismatch":
        raise AssertionError("above-allowance surplus must be mismatch")
    if surplus_policy.get("tick_send_rate_null") != "unknown":
        raise AssertionError("missing send rate must leave surplus accounting unknown")
    boundary_evidence = acceptance.get("boundary_counter_evidence", {})
    if boundary_evidence.get("required_signed_differences") != [
        "rx_minus_offered",
        "tx_minus_offered",
        "rx_minus_tx",
    ]:
        raise AssertionError("all three signed boundary differences are required")
    if boundary_evidence.get("signed_values_must_be_in_evidence") is not True:
        raise AssertionError("signed boundary differences must be retained as evidence")
    if boundary_evidence.get("required_evidence_fields") != [
        "rx_minus_offered",
        "tx_minus_offered",
        "rx_minus_tx",
        "feed_residuals",
        "feed_surplus",
        "feed_surplus_allowance",
        "boundary_anomaly",
    ]:
        raise AssertionError("acceptance boundary evidence fields are incomplete")
    if boundary_evidence.get("evidence_schema") != (
        "#/components/schemas/AcceptanceBoundaryEvidence"
    ):
        raise AssertionError("acceptance boundary evidence schema reference is invalid")
    if boundary_evidence.get("null_difference_result") != "incomplete":
        raise AssertionError("missing signed boundary evidence must be incomplete")
    if boundary_evidence.get("rx_gt_tx", {}).get("record") != "boundary_anomaly":
        raise AssertionError("RX greater than TX must record boundary_anomaly")
    if boundary_evidence.get("rx_gt_tx", {}).get("result") != "incomplete":
        raise AssertionError("RX greater than TX must be incomplete")
    profiles = acceptance.get("profiles", {})
    bounded_loss = profiles.get("loss_0.1pct", {})
    if bounded_loss.get("window_duration_min_ms") != 60000:
        raise AssertionError("loss_0.1pct requires a window of at least 60 seconds")
    if bounded_loss.get("pair_alignment_error_budget_ms") != 10:
        raise AssertionError("loss_0.1pct must use a 10 ms alignment budget")
    if bounded_loss.get("max_delivery_deficit_ratio") != 0.001:
        raise AssertionError("loss_0.1pct threshold must be 0.001")
    if bounded_loss.get("max_delivery_deficit_percent") != 0.1:
        raise AssertionError("loss_0.1pct percent threshold must be 0.1")
    zero_loss = profiles.get("zero_loss", {})
    if zero_loss.get("boundary") != "drain-complete":
        raise AssertionError("zero_loss must use a drain-complete boundary")
    if zero_loss.get("pair_alignment_error_budget_ms") != 0:
        raise AssertionError("zero_loss must use a zero alignment budget")
    if zero_loss.get("max_delivery_deficit_frames") != 0:
        raise AssertionError("zero_loss must allow no delivery deficit")
    if zero_loss.get("bounded_surplus") != "record-and-remain-eligible":
        raise AssertionError("zero_loss must record bounded surplus without failing")
    if set(zero_loss.get("drain_conditions", [])) != {
        "source-quiescent",
        "every-participating-feed-queue-depth-zero",
        "final-packet-statistics-read",
        "no-restart-or-counter-reset",
    }:
        raise AssertionError("zero_loss drain conditions are incomplete")
    control_pairing = acceptance.get("control_plane_pairing", {})
    if control_pairing.get("pair_alignment_error_budget_ms") != 100:
        raise AssertionError("control-plane pairing must retain the 100 ms bound")
    if control_pairing.get("acceptance_eligible") is not False:
        raise AssertionError("100 ms control-plane pairing must not be acceptance-eligible")
    if any(
        profile.get("pair_alignment_error_budget_ms") == 100
        for profile in profiles.values()
    ):
        raise AssertionError("acceptance profiles must not use the 100 ms control bound")
    schemas = openapi.get("components", {}).get("schemas", {})
    metrics = schemas.get("Metrics", {})
    if metrics.get("properties", {}).get("schema_version", {}).get("const") != 2:
        raise AssertionError("metrics schema_version must be 2")
    boundary_schema = schemas.get("AcceptanceBoundaryEvidence", {})
    if set(boundary_schema.get("required", [])) != {
        "rx_minus_offered",
        "tx_minus_offered",
        "rx_minus_tx",
        "feed_residuals",
        "feed_surplus",
        "feed_surplus_allowance",
        "boundary_anomaly",
    }:
        raise AssertionError("AcceptanceBoundaryEvidence fields are incomplete")
    metrics_required = set(metrics.get("required", []))
    for field in ("monotonic_ns", "snapshot_seq"):
        if field not in metrics_required:
            raise AssertionError(f"metrics schema is missing {field}")
    capture_required = set(
        metrics.get("properties", {}).get("capture", {}).get("required", [])
    )
    for field in (
        "run_marker",
        "offered_source",
        "counter_epoch",
        "window_started_at",
        "source_total_frames",
        "n_sent",
        "n_received",
        "n_ingested",
        "ring_drops",
        "feed_queue_drops",
        "truncated_by_snaplen",
        "malformed_decode",
        "reconciliation",
    ):
        if field not in capture_required:
            raise AssertionError(f"metrics capture is missing {field}")
    feed_schema = (
        metrics.get("properties", {})
        .get("feeds", {})
        .get("items", {})
    )
    feed_required = set(feed_schema.get("required", []))
    for field in (
        "role",
        "state",
        "counter_epoch",
        "n_received",
        "n_ingested",
        "ring_drops",
        "feed_queue_drops",
        "reconciliation",
    ):
        if field not in feed_required:
            raise AssertionError(f"metrics feed is missing {field}")
    if schemas.get("OfferedSource", {}).get("enum") != [
        "pcap_file",
        "mock",
        "unavailable",
    ]:
        raise AssertionError("offered_source enum is incomplete")
    if schemas.get("CounterRunState", {}).get("enum") != [
        "complete",
        "partial",
        "failed",
    ]:
        raise AssertionError("run_state enum is incomplete")
    feed_reconciliation = schemas.get("FeedReconciliation", {})
    if set(feed_reconciliation.get("required", [])) != {
        "state",
        "unexplained",
        "counter_reset",
        "sent_sampled_at",
        "ingested_sampled_at",
        "sample_interval_ms",
        "tick_send_rate_fps",
    }:
        raise AssertionError("feed reconciliation evidence fields are incomplete")
    capture_reconciliation = schemas.get("CaptureReconciliation", {})
    if set(capture_reconciliation.get("required", [])) != {
        "state",
        "unexplained",
        "run_state",
        "counter_reset",
    }:
        raise AssertionError("capture reconciliation fields are incomplete")
    for schema_name in ("CaptureStatus", "AppliedConfig"):
        profile_properties = schemas.get(schema_name, {}).get("properties", {})
        requested = profile_properties.get("requested_profile", {})
        effective = profile_properties.get("effective_profile", {})
        if requested.get("enum") != ["16p", "8p"]:
            raise AssertionError(f"{schema_name} requested_profile enum is invalid")
        if effective.get("enum") != ["16p", "8p", "disabled"]:
            raise AssertionError(f"{schema_name} effective_profile enum is invalid")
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
    ui_runtime = openapi.get("x-ui-runtime-policy", {})
    csp = ui_runtime.get("content_security_policy", "")
    for directive in (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "style-src-attr 'none'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
    ):
        if directive not in csp:
            raise AssertionError(f"UI CSP is missing {directive}")
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        raise AssertionError("UI CSP must not allow unsafe-inline or unsafe-eval")
    if ui_runtime.get("unsafe_inline_styles") != "forbidden":
        raise AssertionError("inline UI styles must be forbidden")

    harness_manifests: dict[str, dict[str, Any]] = {}
    for relative_path in (
        "harness/manifests/imix.json",
        "harness/manifests/64b.json",
        "harness/manifests/upload.json",
        "harness/schemas/result.v1.schema.json",
        "harness/schemas/upload-result.v1.schema.json",
    ):
        parsed = json.loads((gateway_root / relative_path).read_text(encoding="utf-8"))
        if "/manifests/" in relative_path:
            harness_manifests[relative_path] = parsed
    for name, manifest in harness_manifests.items():
        selection = manifest.get("deployment_profile_selection", {})
        if selection.get("minimum") != "16p":
            raise AssertionError(f"{name} minimum profile must be 16p")
        if selection.get("production") != "16p":
            raise AssertionError(f"{name} production profile must be 16p")
        if selection.get("acceptance") != "16p":
            raise AssertionError(f"{name} acceptance profile must be 16p")
        if selection.get("ui_selectable") != ["16p"]:
            raise AssertionError(f"{name} UI profile selection is invalid")
        if selection.get("legacy_code_only") != ["8p"]:
            raise AssertionError(f"{name} legacy profile marking is invalid")
    upload_manifest = harness_manifests["harness/manifests/upload.json"]
    upload_profiles = upload_manifest.get("deployment_profiles", {})
    if "8p" in upload_profiles:
        raise AssertionError("upload acceptance manifest must not expose 8p")
    upload_16p = upload_profiles.get("16p", {})
    if upload_16p.get("status") != "production-and-acceptance-baseline":
        raise AssertionError("upload 16P status is invalid")
    if upload_16p.get("ui_selectable") is not True or upload_16p.get("minimum") is not True:
        raise AssertionError("upload 16P must be minimum and UI-selectable")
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
        if job_name == CAPTURE_JOB:
            if job.get("permissions") != CAPTURE_RELEASE_PERMISSIONS:
                raise AssertionError(
                    f"{job_name} must use contents: read and actions: read"
                )
        elif job.get("permissions") != EXPECTED_PERMISSIONS:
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
    for required in ("CAPTURE_RESULT", "LINT_RESULT", "TOOLS_RESULT", CAPTURE_JOB, CAPTURE_LINT_JOB, TOOL_JOB):
        if required not in gate_text:
            raise AssertionError(f"ci-gate does not enforce {required}")
    return "capture test/vet/build and pinned lint jobs strengthen the CI gate"


def check_frontend_ui_job(workflow: dict[str, Any]) -> str:
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict):
        raise AssertionError("workflow jobs must be a mapping")
    job = jobs.get(FRONTEND_UI_JOB)
    if not isinstance(job, dict):
        raise AssertionError(f"missing job: {FRONTEND_UI_JOB}")
    if job.get("name") != "Frontend UI":
        raise AssertionError("frontend-ui must be named 'Frontend UI'")
    if job.get("runs-on") != EXPECTED_RUNNER:
        raise AssertionError(f"frontend-ui must use {EXPECTED_RUNNER}")
    if job.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError("frontend-ui must use contents: read")
    if str(job.get("timeout-minutes")) != "25":
        raise AssertionError("frontend-ui timeout-minutes must be 25")

    env = job.get("env") or {}
    if "github.event.pull_request.head.sha || github.sha" not in str(
        env.get("BUILD_SHA", "")
    ):
        raise AssertionError("frontend-ui BUILD_SHA must use the PR head SHA")
    expected_version = "p0-${{ github.event.pull_request.head.sha || github.sha }}"
    if str(env.get("VERSION", "")) != expected_version:
        raise AssertionError(f"frontend-ui VERSION must be {expected_version!r}")
    if str(env.get("PUPPETEER_SKIP_DOWNLOAD", "")) != "1":
        raise AssertionError("frontend-ui must set PUPPETEER_SKIP_DOWNLOAD=1")

    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("frontend-ui must define steps")
    if steps[0].get("name") != "Assert runner Chrome availability":
        raise AssertionError("frontend-ui must assert runner Chrome before checkout")
    chrome_text = json.dumps(steps[0], sort_keys=True)
    for required in (
        "command -v google-chrome",
        "google-chrome --version",
        "uname -a",
        "lsb_release -a",
    ):
        if required not in chrome_text:
            raise AssertionError(f"Chrome availability step is missing {required!r}")

    checkouts = [
        step
        for step in steps
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/checkout@")
    ]
    if len(checkouts) != 1:
        raise AssertionError("frontend-ui must check out the repository once")
    checkout_with = checkouts[0].get("with") or {}
    if "github.event.pull_request.head.sha || github.sha" not in str(
        checkout_with.get("ref", "")
    ):
        raise AssertionError("frontend-ui checkout must use the PR head SHA")
    if checkout_with.get("persist-credentials") != "false":
        raise AssertionError("frontend-ui checkout must disable persisted credentials")
    if str(checkout_with.get("fetch-depth")) != "0":
        raise AssertionError("frontend-ui checkout must use fetch-depth: 0")

    node_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/setup-node@")
    ]
    if len(node_steps) != 1:
        raise AssertionError("frontend-ui must use actions/setup-node once")
    node_with = node_steps[0].get("with") or {}
    if str(node_with.get("node-version")) != FRONTEND_NODE_VERSION:
        raise AssertionError(
            f"frontend-ui setup-node must pin node-version {FRONTEND_NODE_VERSION}"
        )
    if node_with.get("check-latest") != "false":
        raise AssertionError("frontend-ui setup-node must set check-latest: false")
    if node_with.get("cache") != "npm":
        raise AssertionError("frontend-ui setup-node must cache npm")
    if "package-lock.json" not in str(node_with.get("cache-dependency-path", "")):
        raise AssertionError("frontend-ui npm cache key must be package-lock.json")

    serialized = json.dumps(job, sort_keys=True)
    for required in (
        "npm ci",
        "npm audit --omit=dev --audit-level=high",
        "npm run lint",
        "npm run typecheck",
        "npm run test",
        "npm run gen:api",
        "git diff --exit-code",
        "npm run build",
        "npm run test:fixture",
        "npm run test:csp",
        "npm run check:size",
        "npm run check:scan",
        "npm run check:csp-strings",
        "npm run sbom",
        "npm run check:licenses",
        "tar --zstd",
        "SHA256SUMS",
        "manifest.json",
        "ui-size-report.json",
        "ui-fixture-report.json",
        "ui-sbom.cdx.json",
        "artifact_digest_payload",
        "artifact-digest",
        "run_attempt",
        "lockfile_sha256",
        "npm_version",
        "compressed_stream_bytes",
        FRONTEND_ARTIFACT_PREFIX,
    ):
        if required not in serialized:
            raise AssertionError(f"frontend job is missing {required!r}")

    drift_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and "npm run gen:api" in str(step.get("run", ""))
        and "git diff --exit-code" in str(step.get("run", ""))
    ]
    if len(drift_steps) != 1:
        raise AssertionError(
            "frontend-ui must regenerate the API types and fail on a git diff"
        )

    # The UI types are generated from the FROZEN 0.4.1 UI contract copy
    # (npm run gen:api:frozen), which is byte-identical to the server contract,
    # so the frontend job must carry that frozen file's hash in the packaged
    # artifact pins.
    frozen_openapi_sha256 = hashlib.sha256(
        (
            ROOT
            / "poc"
            / "capture-gateway"
            / "harness"
            / "ui"
            / "contracts"
            / "openapi-v0.4.1.yaml"
        ).read_bytes()
    ).hexdigest()
    if frozen_openapi_sha256 not in serialized:
        raise AssertionError(
            "frontend-ui job must pin the frozen 0.4.1 OpenAPI sha256 "
            f"{frozen_openapi_sha256}"
        )

    ui_root = ROOT / "poc" / "capture-gateway" / "ui"
    for relative_path in (
        "package.json",
        "package-lock.json",
        ".node-version",
        "tsconfig.json",
        "vite.config.ts",
        "index.html",
        "src/api/openapi.d.ts",
        "scripts/check-size.mjs",
        "scripts/check-scan.mjs",
        "scripts/check-csp-strings.mjs",
        "scripts/check-licenses.mjs",
        "scripts/test-csp.mjs",
        "scripts/fixture-contract.mjs",
        "scripts/test-fixture.mjs",
        "tests/fixture-contract.test.mjs",
        "tests/fixtures/contract/manifest.json",
        "tests/fixtures/contract/SHA256SUMS",
        "src/csp-probe/index.html",
        "src/csp-probe/main.tsx",
        "src/csp-probe/probe.css",
        "vite.csp-probe.config.ts",
    ):
        if not (ui_root / relative_path).is_file():
            raise AssertionError(f"frontend UI file is missing: {relative_path}")

    node_version_file = (ui_root / ".node-version").read_text(encoding="utf-8").strip()
    if node_version_file != FRONTEND_NODE_VERSION:
        raise AssertionError(
            f"ui/.node-version must be {FRONTEND_NODE_VERSION}, got {node_version_file!r}"
        )
    package_json = json.loads((ui_root / "package.json").read_text(encoding="utf-8"))
    engines_node = str(package_json.get("engines", {}).get("node", ""))
    if engines_node != FRONTEND_NODE_VERSION:
        raise AssertionError(
            f"ui/package.json engines.node must be {FRONTEND_NODE_VERSION}, "
            f"got {engines_node!r}"
        )

    scripts = package_json.get("scripts", {})
    for script_name in (
        "lint",
        "typecheck",
        "test",
        "build",
        "gen:api",
        "check:size",
        "check:scan",
        "check:licenses",
        "sbom",
        "test:csp",
        "test:fixture",
    ):
        if not isinstance(scripts.get(script_name), str):
            raise AssertionError(f"ui/package.json is missing script {script_name!r}")
    if "tsc --noEmit" not in str(scripts.get("typecheck")):
        raise AssertionError("typecheck must run tsc --noEmit")
    if "vitest run" not in str(scripts.get("test")):
        raise AssertionError("test must run vitest run")
    if "vite build" not in str(scripts.get("build")):
        raise AssertionError("build must run vite build")
    gen_api = str(scripts.get("gen:api"))
    if "openapi-typescript" not in gen_api or "../api/openapi.yaml" not in gen_api:
        raise AssertionError("gen:api must generate from ../api/openapi.yaml")
    sbom_script = str(scripts.get("sbom"))
    if "--omit=dev" not in sbom_script or "--sbom-format cyclonedx" not in sbom_script:
        raise AssertionError("sbom must omit dev dependencies and emit CycloneDX")
    lock_file = json.loads((ui_root / "package-lock.json").read_text(encoding="utf-8"))
    if lock_file.get("lockfileVersion") is None:
        raise AssertionError("ui/package-lock.json is not a usable npm lockfile")

    size_script = (ui_root / "scripts" / "check-size.mjs").read_text(encoding="utf-8")
    for required in (
        "--sort=name",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
        "gzip",
        "compressed_stream_bytes",
        "stable tar",
    ):
        if required not in size_script:
            raise AssertionError(f"check-size.mjs is missing {required!r}")
    if "ARCHIVE_MTIME = '@0'" not in size_script:
        raise AssertionError("check-size.mjs must pack with --mtime=@0")
    if "['-9', '-c']" not in size_script:
        raise AssertionError("check-size.mjs must compress the tar stream with gzip -9")
    if "ui-csp-report.json" not in size_script:
        raise AssertionError("check-size.mjs must exclude the CSP evidence report")
    if "ui-fixture-report.json" not in size_script:
        raise AssertionError("check-size.mjs must exclude the fixture evidence report")

    test_csp_script = (ui_root / "scripts" / "test-csp.mjs").read_text(encoding="utf-8")
    for required in (
        "dist/ui-csp-report.json",
        "violatedDirective",
        "trigger_distance_px",
        "style_attr_probe",
        "style_count",
    ):
        if required not in test_csp_script:
            raise AssertionError(f"test-csp.mjs is missing {required!r}")

    scan_script = (ui_root / "scripts" / "check-scan.mjs").read_text(encoding="utf-8")
    for required in (
        "http://www.w3.org/",
        "http://localhost",
        ".cssText",
        'setAttribute',
        "https://react.dev/errors/",
        "https://reactrouter.com/en/main/",
        "https://github.com/ungap/url-search-params",
        "Minified React error",
        "Please change the parent <Route path=",
        "importScripts",
        "sourceMappingURL",
        "LOADING_WINDOW",
        "absolute address in a static asset",
        "outside that dependency's chunk",
        "classifyFile",
        "allowlisted",
    ):
        if required not in scan_script:
            raise AssertionError(f"check-scan.mjs is missing {required!r}")
    if "ALLOWED_DIAGNOSTIC_URLS" not in scan_script:
        raise AssertionError("check-scan.mjs must keep the diagnostics allowlist")

    scan_test = ui_root / "tests" / "check-scan.test.mjs"
    fixtures = ui_root / "tests" / "scan-fixtures"
    if not scan_test.is_file():
        raise AssertionError("ui/tests/check-scan.test.mjs is missing")
    fixture_names = sorted(entry.name for entry in fixtures.iterdir())
    for required in (
        "negative-js-fetch.js",
        "negative-js-xhr-open.js",
        "negative-js-src-assign.js",
        "negative-html-link.html",
        "negative-css-url.css",
        "negative-css-import.css",
        "negative-js-sourcemap.js",
        "positive-js-diagnostics.js",
    ):
        if required not in fixture_names:
            raise AssertionError(f"scan fixtures are missing {required!r}")
    scan_test_text = scan_test.read_text(encoding="utf-8")
    for required in ("scanText", "scanInlineStyles", "must be rejected"):
        if required not in scan_test_text:
            raise AssertionError(f"check-scan.test.mjs is missing {required!r}")
    scan_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and "npm run test:scan" in str((step.get("run") or ""))
    ]
    if len(scan_steps) != 1:
        raise AssertionError("frontend-ui must run the scan classifier fixtures once")
    if scan_steps[0].get("continue-on-error") is True:
        raise AssertionError("scan classifier fixtures must fail the job")

    upload_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    main_uploads = [step for step in upload_steps if step.get("id") == "upload-ui"]
    if len(main_uploads) != 1:
        raise AssertionError("frontend-ui upload-artifact must have the upload-ui step id")
    evidence_uploads = [
        step for step in upload_steps if step.get("name") == "Upload CSP evidence"
    ]
    if len(evidence_uploads) != 1:
        raise AssertionError("frontend-ui must upload CSP evidence once")
    evidence_step = evidence_uploads[0]
    if evidence_step.get("if") != "always()":
        raise AssertionError("CSP evidence upload must run with if: always()")
    evidence_text = json.dumps(evidence_step, sort_keys=True)
    for required in (
        "ui-csp-report.json",
        "ui-size-report.json",
        "ui-fixture-report.json",
    ):
        if required not in evidence_text:
            raise AssertionError(f"CSP evidence upload is missing {required!r}")
    main_upload_text = json.dumps(main_uploads[0], sort_keys=True)
    for required in (
        "ui-acceptance-report.json",
        "ui-fixture-report.json",
        "ui-csp-report.json",
    ):
        if required not in main_upload_text:
            raise AssertionError(f"frontend artifact upload is missing {required!r}")
    upload_id = str(main_uploads[0]["id"])
    digest_steps = [
        step
        for step in steps
        if isinstance(step, dict)
        and f"steps.{upload_id}.outputs.artifact-digest" in json.dumps(step)
    ]
    if len(digest_steps) != 1:
        raise AssertionError(
            "frontend-ui must record the upload-artifact digest after upload"
        )
    if "artifact_digest_github" not in json.dumps(digest_steps[0]):
        raise AssertionError("frontend-ui step summary must use artifact_digest_github")

    gate_text = json.dumps(jobs.get(GATE_JOB, {}), sort_keys=True)
    for required in ("FRONTEND_RESULT", FRONTEND_UI_JOB):
        if required not in gate_text:
            raise AssertionError(f"ci-gate does not enforce {required}")
    return (
        "frontend UI job pins Node, runs lint/typecheck/test/drift/build/size/scan/"
        "SBOM/license gates, and feeds the CI gate"
    )


def check_suricata_static_gate() -> str:
    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    if "scripts/ci/verify_suricata_deploy.py" not in workflow_text:
        raise AssertionError(
            "CI must run scripts/ci/verify_suricata_deploy.py against actual deploy/suricata.yaml"
        )
    compose = yaml.safe_load(
        (ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml").read_text(
            encoding="utf-8"
        )
    )
    suricata = compose.get("services", {}).get("suricata", {})
    volumes = suricata.get("volumes", []) if isinstance(suricata, dict) else []
    if not any(
        "/etc/suricata/suricata.yaml" in str(volume) and "suricata.yaml" in str(volume)
        for volume in volumes
    ):
        raise AssertionError(
            "suricata service must mount the verified deploy/suricata.yaml read-only"
        )
    config = yaml.safe_load(
        (ROOT / "poc" / "capture-gateway" / "deploy" / "suricata.yaml").read_text(encoding="utf-8")
    )
    if not isinstance(config, dict):
        raise AssertionError("deploy/suricata.yaml must be a mapping")
    for key in ("unix-command", "payload", "packet", "logging", "stats"):
        if key in config:
            raise AssertionError(f"deploy/suricata.yaml must not contain top-level {key}")
    outputs = config.get("outputs")
    if not isinstance(outputs, list):
        raise AssertionError("deploy/suricata.yaml must have a top-level outputs list")
    names = {name for item in outputs if isinstance(item, dict) for name in item}
    if names != {"eve-log", "pcap-log"}:
        raise AssertionError(f"suricata outputs must be exactly eve-log+pcap-log, got {sorted(names)}")
    go_gate = (ROOT / "poc" / "capture-gateway" / "internal" / "config" / "suricata_gate.go").read_text(encoding="utf-8")
    py_gate = (ROOT / "src" / "xbits_ntm" / "suricata" / "config.py").read_text(encoding="utf-8")
    for token in ("may only contain eve-log and pcap-log", '"unix-command"', '"payload"', '"packet"', '"logging"', '"stats"', "allowedEveLogKeys", "community-id-seed"):
        if token not in go_gate:
            raise AssertionError(f"Go Suricata gate is missing whitelist token {token!r}")
    for token in ("unknown_outputs", '"unix-command"', '"payload"', '"packet"', '"logging"', '"stats"', "SURICATA_EVE_ALLOWED_KEYS", "community-id-seed"):
        if token not in py_gate:
            raise AssertionError(f"Python Suricata gate is missing whitelist token {token!r}")
    for item in outputs:
        if not isinstance(item, dict):
            continue
        for name, block in item.items():
            if name != "eve-log":
                continue
            if isinstance(block, dict):
                unknown = set(block) - {"enabled", "filetype", "filename", "community-id", "community-id-seed", "types"}
                if unknown:
                    raise AssertionError(f"deploy/suricata.yaml alert eve-log has unknown inner keys {sorted(unknown)}")
    return "CI, compose, deploy YAML and both static gates enforce the eve-log+pcap-log output whitelist"


def check_db_v07_r4_gate() -> str:
    workflow = yaml.safe_load(CI_WORKFLOW.read_text(encoding="utf-8"))
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    health = jobs.get(HEALTH_JOB) if isinstance(jobs, dict) else None
    steps = health.get("steps", []) if isinstance(health, dict) else []
    expected = "python3 -B scripts/ci/verify_db_v07_r4.py"
    matches = [
        step
        for step in steps
        if isinstance(step, dict) and expected in str(step.get("run", ""))
    ]
    if len(matches) != 1:
        raise AssertionError(
            "repository-health must run scripts/ci/verify_db_v07_r4.py exactly once"
        )
    return "repository-health runs the independent DB v0.7-r4 contract verifier"


def check_ui_contract_fixture_wiring() -> str:
    ui_root = ROOT / "poc" / "capture-gateway" / "ui"
    fixture_root = ui_root / "tests" / "fixtures" / "contract"
    manifest = json.loads(
        (fixture_root / "manifest.json").read_text(encoding="utf-8")
    )
    # The checked-in 0.4.1 UI fixture chain is bound to the frozen 0.4.1 UI
    # contract copy, which is byte-identical to the server contract. The
    # artifact was produced by the official generator; fixture bytes must never
    # be authored locally.
    openapi_path = (
        ROOT / "poc" / "capture-gateway" / "harness" / "ui" / "contracts" / "openapi-v0.4.1.yaml"
    )
    openapi_bytes = openapi_path.read_bytes()
    openapi_sha256 = hashlib.sha256(openapi_bytes).hexdigest()
    openapi = yaml.safe_load(openapi_bytes.decode("utf-8"))
    contract_version = str(openapi.get("info", {}).get("version", ""))
    if not contract_version:
        raise AssertionError("tracked OpenAPI is missing info.version")
    if manifest.get("contract_version") != contract_version:
        raise AssertionError(
            "UI contract fixture manifest version does not match tracked OpenAPI"
        )
    if manifest.get("openapi_sha256") != openapi_sha256:
        raise AssertionError(
            "UI contract fixture manifest openapi_sha256 does not match tracked OpenAPI"
        )
    head_sha = str(manifest.get("head_sha", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise AssertionError("UI contract fixture manifest head_sha is not 40 hex")
    expected_name = f"capture-gateway-ui-fixtures-{contract_version}-{head_sha}"
    if manifest.get("artifact_name") != expected_name:
        raise AssertionError("UI contract fixture artifact_name does not match binding template")
    fixture_index = fixture_root / str(manifest.get("fixture_index", ""))
    if not fixture_index.is_file():
        raise AssertionError("UI contract fixture index is missing")
    fixture_sha256 = hashlib.sha256(fixture_index.read_bytes()).hexdigest()
    if manifest.get("fixture_sha256") != fixture_sha256:
        raise AssertionError("UI contract fixture manifest fixture_sha256 mismatch")
    fixture_cases = manifest.get("fixture_cases", [])
    if len(fixture_cases) != 12 or not isinstance(fixture_cases, list):
        raise AssertionError("UI contract fixture manifest must declare 12 cases")
    sums_path = fixture_root / "SHA256SUMS"
    sums = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, relative = line.split(None, 1)
        sums[relative.lstrip("*")] = digest
    expected_files = {"manifest.json", str(manifest.get("fixture_index", ""))}
    for case in fixture_cases:
        expected_files.add(f"fixtures/{case}/fixture.json")
    if set(sums) != expected_files:
        raise AssertionError("UI contract fixture SHA256SUMS coverage is incomplete or has extra entries")
    for relative, digest in sums.items():
        target = fixture_root / relative
        if not target.is_file():
            raise AssertionError(f"UI contract fixture file is missing: {relative}")
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"UI contract fixture SHA256SUMS mismatch: {relative}")
    for relative in ("scripts/fixture-contract.mjs", "scripts/test-fixture.mjs", "tests/fixture-contract.test.mjs"):
        if not (ui_root / relative).is_file():
            raise AssertionError(f"frontend UI fixture file is missing: {relative}")
    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    for required in (
        "npm run test:fixture",
        "! -name ui-fixture-report.json",
        "poc/capture-gateway/ui/dist/ui-fixture-report.json",
    ):
        if required not in workflow_text:
            raise AssertionError(f"CI fixture wiring is missing {required!r}")
    return "UI contract fixture binding, SHA256SUMS coverage, scripts and CI evidence wiring are present"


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


PROBE_CRYPT_RE = re.compile(r"\$(?:1|2[abxy]?|5|6|y)\$[./A-Za-z0-9$]{8,}")
PROBE_KEY_MATERIAL_RE = re.compile(
    r"(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-ssh-ed25519(?:@openssh\.com)?)\s+AAAA[0-9A-Za-z+/]+"
)
PROBE_FIRSTBOOT = Path("installer") / "xbits-probe-firstboot.sh"
PROBE_ENROLL_WRAPPER = Path("installer") / "xbits-probe-enroll"
PROBE_ENROLL_TMPFILES = Path("installer") / "tmpfiles.d" / "xbits-enrollment.conf"
PROBE_INSTALL = Path("installer") / "xbits-probe-install.sh"


def _probe_credential_violations(root: Path) -> list[str]:
    """Return every fixed-credential defect found under one probe tree.

    The scan covers the whole tree so a new installer script, template or
    documentation file cannot reintroduce a plaintext password, a fixed crypt
    hash, shipped key material, or a literal form of chpasswd/usermod -p.  The
    only permitted password assignment is the first-boot CSPRNG value that is
    written exclusively to the local console.
    """
    violations: list[str] = []
    autoinstall = root / "autoinstall" / "autoinstall.yaml"
    if not autoinstall.is_file():
        return [f"{autoinstall} is missing"]
    try:
        document = yaml.safe_load(autoinstall.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{autoinstall} is not valid YAML: {exc}"]
    if not isinstance(document, dict) or not isinstance(
        document.get("autoinstall"), dict
    ):
        return [f"{autoinstall} has no autoinstall mapping"]
    identity = document["autoinstall"].get("identity") or {}
    password = identity.get("password")
    if password not in (None, "!", "*", "!*"):
        violations.append(
            f"{autoinstall.relative_to(root)} identity.password must be a "
            f"locked marker, got {password!r}"
        )
    ssh = document["autoinstall"].get("ssh") or {}
    if ssh.get("allow-pw") is not False:
        violations.append(
            f"{autoinstall.relative_to(root)} ssh.allow-pw must be false"
        )
    if ssh.get("authorized-keys") != []:
        violations.append(
            f"{autoinstall.relative_to(root)} ssh.authorized-keys must be empty"
        )

    firstboot_found = False
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            violations.append(f"{path.relative_to(root)} is unreadable: {exc}")
            continue
        relative = path.relative_to(root)
        if relative == PROBE_FIRSTBOOT:
            firstboot_found = True
        for number, line in enumerate(text.splitlines(), 1):
            where = f"{relative}:{number}"
            if PROBE_CRYPT_RE.search(line):
                violations.append(f"{where} contains a crypt password hash")
            if PROBE_KEY_MATERIAL_RE.search(line):
                violations.append(f"{where} contains authorized key material")
            if "chpasswd" in line:
                if re.search(r"chpasswd\s+-e\b", line) or not re.search(
                    r"\$[A-Za-z_{(]", line
                ):
                    violations.append(
                        f"{where} uses chpasswd with a literal/encrypted password"
                    )
            usermod_match = re.search(r"usermod\b[^\n]*?\s-p\s+(\S+)", line)
            if usermod_match is not None:
                value = usermod_match.group(1).strip("\"'")
                if not value.startswith("$"):
                    violations.append(
                        f"{where} uses usermod -p with a literal password"
                    )
            if "authorized_keys" in line and re.search(
                r"(?:echo|cat|tee|>>)\s*[^\n]*authorized_keys|"
                r"authorized_keys[^\n]*(?:>>|tee)",
                line,
            ):
                violations.append(
                    f"{where} writes an authorized_keys entry from the media"
                )
            if (
                ("log " in line or "fail " in line or "tee" in line)
                and re.search(r"\$[\{A-Za-z_]*(?:password|banner|token)", line)
            ):
                violations.append(f"{where} passes a password to logging")

    if not firstboot_found:
        violations.append(f"{root / PROBE_FIRSTBOOT} is missing")
    else:
        firstboot_text = (root / PROBE_FIRSTBOOT).read_text(encoding="utf-8")
        for forbidden in (
            "issue_web_admin_bootstrap_token",
            "token_hex(24)",
            "bootstrap-token.json",
        ):
            if forbidden in firstboot_text:
                violations.append(
                    f"{PROBE_FIRSTBOOT} must not generate a second Web token "
                    f"({forbidden}); use console-helper auth-seed"
                )
        # S1 enrollment is on demand and owned by the root console helper.  A
        # first boot must never create the key/token or duplicate the helper's
        # paths; it only creates the 0700 state directory.
        for forbidden in (
            "openssl genpkey",
            "probe-ed25519.key",
            "enrollment-token.json",
            "device-ed25519",
            "client.crt",
            "client.key",
            "client_cert",
            "HMAC",
        ):
            if forbidden in firstboot_text:
                violations.append(
                    f"{PROBE_FIRSTBOOT} must not generate S1 enrollment "
                    f"material ({forbidden}); the console helper owns it"
                )
        for required in (
            "secrets.choice",
            "/dev/console",
            "/dev/tty1",
            "chpasswd",
            "chage -d 0",
            "console-credential-issued",
            "console-credential.txt",
            "chmod 0600",
            "console-helper",
            "auth-seed",
            "iso-firstboot",
            "xbits-admin",
            "/var/lib/xbits-ntm/control",
            "xbits-enrollment.conf",
        ):
            if required not in firstboot_text:
                violations.append(
                    f"{PROBE_FIRSTBOOT} is missing the one-time console "
                    f"credential mechanism {required!r}"
                )

    wrapper = root / PROBE_ENROLL_WRAPPER
    if not wrapper.is_file():
        violations.append(f"{wrapper} is missing")
    else:
        wrapper_text = wrapper.read_text(encoding="utf-8")
        for required in ("console-helper", "--offline", "enrollment-token", "id -u"):
            if required not in wrapper_text:
                violations.append(
                    f"{PROBE_ENROLL_WRAPPER} is missing {required!r}"
                )
        for forbidden in ("openssl", "probe-ed25519", '"$@"', "$@"):
            if forbidden in wrapper_text:
                violations.append(
                    f"{PROBE_ENROLL_WRAPPER} must not accept secret material "
                    f"or generate keys ({forbidden})"
                )
    tmpfiles = root / PROBE_ENROLL_TMPFILES
    if not tmpfiles.is_file():
        violations.append(f"{tmpfiles} is missing")
    else:
        tmp_text = tmpfiles.read_text(encoding="utf-8")
        if "d /var/lib/xbits-ntm/control 0700 root root -" not in tmp_text:
            violations.append(
                f"{PROBE_ENROLL_TMPFILES} must create "
                "/var/lib/xbits-ntm/control 0700 root root"
            )
    install = root / PROBE_INSTALL
    if install.is_file():
        install_text = install.read_text(encoding="utf-8")
        for required in (
            "xbits-probe-enroll",
            "xbits-enrollment.conf",
            "$STATE_ROOT/control",
        ):
            if required not in install_text:
                violations.append(
                    f"{PROBE_INSTALL} is missing enrollment plumbing {required!r}"
                )
    deployment = root / "iso" / "DEPLOYMENT.txt"
    if deployment.is_file():
        deployment_text = deployment.read_text(encoding="utf-8")
        for required in (
            "console/KVM",
            "local administrator",
            "unauthenticated Web",
            "at most one",
            "900-second",
            "explicit reset",
        ):
            if required not in deployment_text:
                violations.append(
                    f"{deployment} is missing the enrollment display/one-shot "
                    f"policy {required!r}"
                )
    if wrapper.is_file():
        wrapper_text = wrapper.read_text(encoding="utf-8")
        for required in ("never prints the token", "unauthenticated Web"):
            if required not in wrapper_text:
                violations.append(
                    f"{PROBE_ENROLL_WRAPPER} is missing the token display "
                    f"boundary {required!r}"
                )
    return violations



def check_no_test_kafka_address() -> str:
    """Fail closed if the ISO sources bake a test/default Kafka address.

    The test broker 196.77:9092 must never ship; production brokers are an
    explicit deployment input until the Web console setting (item 296) lands.
    The probe ISO files must not contain the test address or a fixed loopback
    default.
    """
    root = ROOT / "probe-iso"
    offenders = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for needle in ("196.77", "172.16.196.77", "KAFKA_BROKERS=127.0.0.1:9092"):
            if needle in text:
                offenders.append(f"{path.relative_to(ROOT)} contains {needle!r}")
    if offenders:
        raise AssertionError("; ".join(offenders[:6]))
    return "no test or fixed-default Kafka address in the probe ISO sources"


def check_no_fixed_probe_password() -> str:
    """Fail closed on any fixed or usable bootstrap login credential."""
    violations = _probe_credential_violations(ROOT / "probe-iso")
    if violations:
        raise AssertionError(
            "probe credential policy failed: " + "; ".join(violations[:6])
        )
    return (
        "no fixed probe credential across probe-iso/: locked account, "
        "ssh.allow-pw=false, no authorized keys/key material, no crypt hash, "
        "no literal chpasswd/usermod -p, and a console-preferred CSPRNG "
        "one-time password with a 0600 root-only fallback and forced change"
    )



def check_probe_iso_workflow(
    workflows: dict[Path, dict[str, Any]],
) -> str:
    """Verify the one approved offline ISO packager stays offline and minimal."""
    workflow = workflows.get(PROBE_ISO_WORKFLOW)
    if workflow is None:
        raise AssertionError(".github/workflows/probe-iso.yml is missing")
    if workflow.get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            "probe-iso.yml top-level permissions must be exactly contents: read; "
            f"got {workflow.get('permissions')!r}"
        )

    triggers = workflow.get("on")
    if not isinstance(triggers, dict):
        raise AssertionError("probe-iso.yml must declare an on mapping")
    if "release" in triggers:
        raise AssertionError("probe-iso.yml must not define a release trigger")
    dispatch = triggers.get("workflow_dispatch")
    if not isinstance(dispatch, dict):
        raise AssertionError("probe-iso.yml must be workflow_dispatch triggered")
    inputs = dispatch.get("inputs", {})
    if not isinstance(inputs, dict):
        raise AssertionError("probe-iso.yml workflow_dispatch inputs must be a mapping")
    for required in ("release_version", "engine_images_run_id"):
        item = inputs.get(required)
        if not isinstance(item, dict) or str(item.get("required", "")).lower() != "true":
            raise AssertionError(
                f"probe-iso.yml dispatch input {required} must be required"
            )
    for trigger_name in ("pull_request", "push"):
        trigger = triggers.get(trigger_name)
        if not isinstance(trigger, dict):
            raise AssertionError(f"probe-iso.yml is missing the {trigger_name} trigger")
        paths = trigger.get("paths")
        if not isinstance(paths, list) or "probe-iso/**" not in paths:
            raise AssertionError(
                f"probe-iso.yml {trigger_name} trigger must watch probe-iso/**"
            )
    push = triggers.get("push")
    if isinstance(push, dict) and push.get("branches") != ["main"]:
        raise AssertionError("probe-iso.yml push trigger must target main")

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != {"validate", "build"}:
        raise AssertionError("probe-iso.yml jobs must be exactly validate and build")
    for job_name in ("validate", "build"):
        job = jobs[job_name]
        if not isinstance(job, dict) or job.get("runs-on") != EXPECTED_RUNNER:
            raise AssertionError(
                f"probe-iso.yml:{job_name} must use runs-on: {EXPECTED_RUNNER}"
            )
    if jobs["validate"].get("permissions") != EXPECTED_PERMISSIONS:
        raise AssertionError(
            "probe-iso.yml:validate permissions must be exactly contents: read"
        )
    if jobs["build"].get("permissions") != CAPTURE_RELEASE_PERMISSIONS:
        raise AssertionError(
            "probe-iso.yml:build permissions must be exactly contents: read and "
            "actions: read"
        )
    if "github.event_name == 'workflow_dispatch'" not in str(
        jobs["build"].get("if", "")
    ).lower():
        raise AssertionError("probe-iso.yml:build must run only on workflow_dispatch")
    if jobs["build"].get("needs") != "validate":
        raise AssertionError("probe-iso.yml:build must need validate")

    build_env = jobs["build"].get("env") or {}
    if not isinstance(build_env, dict):
        raise AssertionError("probe-iso.yml:build env must be a mapping")
    expected_builder_env = {
        "PROBE_BUILD_RUN_ID": "${{ github.run_id }}",
        "PROBE_BUILD_RUN_ATTEMPT": "${{ github.run_attempt }}",
    }
    for key, value in expected_builder_env.items():
        if str(build_env.get(key, "")) != value:
            raise AssertionError(
                f"probe-iso.yml:build env {key} must be {value}; the manifest "
                "builder coordinates must come from this Probe ISO run"
            )
    builder_url = str(build_env.get("PROBE_BUILD_RUN_URL", ""))
    if "github.run_id" not in builder_url or "/actions/runs/" not in builder_url:
        raise AssertionError(
            "probe-iso.yml:build env PROBE_BUILD_RUN_URL must be this run's URL"
        )

    serialized = json.dumps(workflow, sort_keys=True).lower()
    if re.search(r"\bsecrets\s*[.\[]", serialized):
        raise AssertionError("probe-iso.yml must not reference repository secrets")
    for token in PROBE_ISO_FORBIDDEN_TOKENS:
        if token in serialized:
            raise AssertionError(
                f"probe-iso.yml must not contain the build/release token {token!r}"
            )
    if re.search(r'"push"\s*:\s*"?(true|yes)', serialized):
        raise AssertionError("probe-iso.yml must not push any image")

    for step in _iter_steps(workflow):
        if not isinstance(step, dict) or "uses" not in step:
            continue
        reference = str(step["uses"])
        if PINNED_ACTION.fullmatch(reference) is None:
            raise AssertionError(
                f"probe-iso.yml action is not pinned to a full commit SHA: {reference}"
            )

    all_run_text = " ".join(
        str(step.get("run", ""))
        for step in _iter_steps(workflow)
        if isinstance(step, dict)
    )
    for required in (
        "probe-iso/build/build-iso.sh",
        "tests.ci.test_probe_iso",
        "shellcheck",
        "sha256sum -c SHA256SUMS",
    ):
        if required not in all_run_text:
            raise AssertionError(f"probe-iso.yml is missing the step {required!r}")

    upload_steps = [
        step
        for step in _iter_steps(workflow)
        if str(step.get("uses", "")).startswith("actions/upload-artifact")
    ]
    if len(upload_steps) != 1:
        raise AssertionError("probe-iso.yml must upload exactly one release artifact")
    upload_with = upload_steps[0].get("with") or {}
    if not isinstance(upload_with, dict):
        raise AssertionError("probe-iso.yml upload inputs must be a mapping")
    if upload_with.get("path") != "release/":
        raise AssertionError("probe-iso.yml must upload the release/ directory")
    if "xbits-probe-iso-" not in str(upload_with.get("name", "")):
        raise AssertionError("probe-iso.yml upload must use the xbits-probe-iso name")
    if str(upload_with.get("if-no-files-found")) != "error":
        raise AssertionError("probe-iso.yml upload must fail when files are missing")
    return (
        "probe-iso.yml packages one offline ISO with contents:read, actions:read, "
        "pinned actions, no secrets, no image build/push and one release artifact"
    )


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
    record("contract-fixture-wiring", check_contract_fixture_wiring)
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
        ("poc-tools-job", check_poc_tools_job),
        ("db-fixtures-job", check_db_fixtures_job),
        ("db-runtime-job", check_db_runtime_job),
        ("probe-control-job", check_probe_control_job),
        ("no-secrets", check_no_secrets),
        ("artifact-reuse", check_artifact_flow),
        ("capture-artifact-coordinates", check_capture_artifact_coordinates),
        ("ui-csp-evidence-attempt", check_ui_csp_evidence_attempt),
        ("ci-gate-job", check_gate),
        ("capture-jobs", check_capture_jobs),
        ("frontend-ui-job", check_frontend_ui_job),
    )
    if workflow is None:
        record("ci-workflow-policy", _fail_unparsed_workflow)
    else:
        for name, check in workflow_checks:
            record(name, partial(check, workflow))
    if workflows is None:
        record("no-fake-build-release", _fail_unparsed_workflow)
        record("global-workflow-permissions", _fail_unparsed_workflow)
        record("engine-image-release-workflow", _fail_unparsed_workflow)
        record("probe-iso-workflow", _fail_unparsed_workflow)
        record("probe-iso-release-workflow", _fail_unparsed_workflow)
        record("public-rules-exposure", _fail_unparsed_workflow)
    else:
        record("no-fake-build-release", partial(check_no_fake_build_release, workflows))
        record(
            "global-workflow-permissions",
            partial(check_global_workflow_permissions, workflows),
        )
        record(
            "engine-image-release-workflow",
            partial(check_engine_image_release_workflow, workflows),
        )
        record("probe-iso-workflow", partial(check_probe_iso_workflow, workflows))
        record(
            "probe-iso-release-workflow",
            partial(check_probe_iso_release_workflow, workflows),
        )
        record("public-rules-exposure", partial(check_no_public_rules_exposure, workflows))
    record("no-tracked-rules-payload", check_no_tracked_rules_payload)
    record("no-fixed-probe-password", check_no_fixed_probe_password)
    record("no-test-kafka-address", check_no_test_kafka_address)

    record("capture-contract", check_capture_contract)
    record("suricata-static-gate", check_suricata_static_gate)
    record("db-v07-r4-gate", check_db_v07_r4_gate)
    record("ui-contract-copy", check_ui_contract_copy)
    record("ui-contract-fixture-wiring", check_ui_contract_fixture_wiring)
    record("ui-fixtures-workflow-defaults", check_ui_fixtures_workflow_defaults)
    record("ui-artifact-contract-pin", check_ui_artifact_contract_pin)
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
