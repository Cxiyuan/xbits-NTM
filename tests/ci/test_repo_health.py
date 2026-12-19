from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def load_repo_health():
    path = ROOT / "scripts" / "ci" / "repo_health.py"
    spec = importlib.util.spec_from_file_location("repo_health_rules_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load repo_health.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_workflow(path: Path) -> dict:
    value = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    if not isinstance(value, dict):
        raise AssertionError(f"{path} is not a YAML mapping")
    return value


class PublicRulesPolicyRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.workflows = self.rh.load_workflows()
        self.ci = self.workflows[self.rh.CI_WORKFLOW]
        self.template = load_workflow(
            self.rh.WORKFLOW_DIR / "gateway-artifact.yml"
        )

    def other_workflows(self, token: str) -> dict[Path, dict]:
        workflow = copy.deepcopy(self.template)
        workflow["jobs"]["gateway-artifact"]["steps"].append(
            {"name": "Injected step", "run": token}
        )
        result = dict(self.workflows)
        result[self.rh.WORKFLOW_DIR / "other-build.yml"] = workflow
        return result

    def test_actual_repository_has_no_public_rules_exit(self) -> None:
        self.assertFalse(os.path.lexists(self.rh.RULES_IMAGE_WORKFLOW))
        self.assertIn(
            "no fake ISO build/release jobs",
            self.rh.check_no_fake_build_release(self.workflows),
        )
        self.assertIn(
            "no public rules download",
            self.rh.check_no_public_rules_exposure(self.workflows),
        )
        self.assertIn(
            "no tracked rule payload",
            self.rh.check_no_tracked_rules_payload(),
        )
        self.assertEqual(set(self.ci["jobs"]), set(self.rh.BASELINE_JOBS))

    def test_db_fixtures_job_is_wired_into_ci_gate(self) -> None:
        self.assertIn(self.rh.DB_FIXTURES_JOB, self.ci["jobs"])
        self.assertIn(
            self.rh.DB_FIXTURES_JOB,
            self.ci["jobs"][self.rh.GATE_JOB]["needs"],
        )
        result = self.rh.check_db_fixtures_job(self.ci)
        self.assertIn("DB fixtures", result)
        self.assertIn("TDS/TNS", result)
        self.assertIn("PostgreSQL/MySQL/Redis", result)

    def test_db_fixtures_protocol_steps_must_remain_fail_closed(self) -> None:
        for protocol in ("postgresql", "mysql", "redis"):
            with self.subTest(protocol=protocol):
                workflow = copy.deepcopy(self.ci)
                name = {
                    "postgresql": "Run PostgreSQL decoder tests when present",
                    "mysql": "Run MySQL decoder tests when present",
                    "redis": "Run Redis decoder tests when present",
                }[protocol]
                workflow["jobs"][self.rh.DB_FIXTURES_JOB]["steps"] = [
                    step
                    for step in workflow["jobs"][self.rh.DB_FIXTURES_JOB]["steps"]
                    if step.get("name") != name
                ]
                with self.assertRaises(AssertionError):
                    self.rh.check_db_fixtures_job(workflow)

                workflow = copy.deepcopy(self.ci)
                step = next(
                    step
                    for step in workflow["jobs"][self.rh.DB_FIXTURES_JOB]["steps"]
                    if step.get("name") == name
                )
                var = {
                    "postgresql": "pg_dir",
                    "mysql": "mysql_dir",
                    "redis": "redis_dir",
                }[protocol]
                step["run"] = step["run"].replace(
                    f'bash "${var}/run_tests.sh"', "true"
                )
                with self.assertRaisesRegex(AssertionError, "fail-closed"):
                    self.rh.check_db_fixtures_job(workflow)

    def _db_fixtures_step(self, name: str) -> dict:
        return next(
            step
            for step in self.ci["jobs"][self.rh.DB_FIXTURES_JOB]["steps"]
            if step.get("name") == name
        )

    def test_db_fixtures_every_step_is_unconditional(self) -> None:
        workflow = copy.deepcopy(self.ci)
        for step in workflow["jobs"][self.rh.DB_FIXTURES_JOB]["steps"]:
            if "run" not in step:
                continue
            with self.subTest(step=step.get("name")):
                step["if"] = "false"
                with self.assertRaises(AssertionError):
                    self.rh.check_db_fixtures_job(workflow)
                del step["if"]

                step["continue-on-error"] = "true"
                with self.assertRaises(AssertionError):
                    self.rh.check_db_fixtures_job(workflow)
                del step["continue-on-error"]

    def test_db_fixtures_rejects_error_swallowing_mutations(self) -> None:
        names = {
            "postgresql": "Run PostgreSQL decoder tests when present",
            "mysql": "Run MySQL decoder tests when present",
            "redis": "Run Redis decoder tests when present",
        }
        for protocol, name in names.items():
            for suffix in ("\n|| true", "\nexit 0"):
                with self.subTest(protocol=protocol, suffix=suffix):
                    workflow = copy.deepcopy(self.ci)
                    step = next(
                        item
                        for item in workflow["jobs"][
                            self.rh.DB_FIXTURES_JOB
                        ]["steps"]
                        if item.get("name") == name
                    )
                    step["run"] = step["run"] + suffix
                    with self.assertRaises(AssertionError):
                        self.rh.check_db_fixtures_job(workflow)

            with self.subTest(protocol=protocol, suffix="set +e"):
                workflow = copy.deepcopy(self.ci)
                step = next(
                    item
                    for item in workflow["jobs"][self.rh.DB_FIXTURES_JOB][
                        "steps"
                    ]
                    if item.get("name") == name
                )
                step["run"] = step["run"].replace(
                    "set -euo pipefail", "set +e"
                )
                with self.assertRaises(AssertionError):
                    self.rh.check_db_fixtures_job(workflow)

    def test_db_fixtures_unittest_and_tns_steps_are_hardened(self) -> None:
        for name in (
            "Run DB fixture and advisory tests",
            "Run TNS decoder tests when present",
        ):
            for mutation in ("|| true", "set +e", "exit 0"):
                with self.subTest(step=name, mutation=mutation):
                    workflow = copy.deepcopy(self.ci)
                    step = next(
                        item
                        for item in workflow["jobs"][
                            self.rh.DB_FIXTURES_JOB
                        ]["steps"]
                        if item.get("name") == name
                    )
                    if mutation == "set +e":
                        if "set -euo pipefail" in step["run"]:
                            step["run"] = step["run"].replace(
                                "set -euo pipefail", "set +e"
                            )
                        else:
                            step["run"] = "set +e\n" + step["run"]
                    else:
                        step["run"] = step["run"] + "\n" + mutation
                    with self.assertRaises(AssertionError):
                        self.rh.check_db_fixtures_job(workflow)

    def test_db_fixtures_run_blocks_reject_shell_bypass_variants(self) -> None:
        variants = {
            "or-colon": lambda run: run + "\n|| :",
            "newline-or-true": lambda run: run + "\n||true",
            "or-newline-true": lambda run: run + "\n||\ntrue",
            "or-tab-true": lambda run: run + "\n||\ttrue",
            "double-space-exit": lambda run: run + "\nexit  0",
            "bang-prefix": lambda run: "! " + run,
        }
        for name in self.rh._expected_db_fixture_runs():
            for label, mutate in variants.items():
                with self.subTest(step=name, variant=label):
                    workflow = copy.deepcopy(self.ci)
                    step = next(
                        item
                        for item in workflow["jobs"][
                            self.rh.DB_FIXTURES_JOB
                        ]["steps"]
                        if item.get("name") == name
                    )
                    step["run"] = mutate(step["run"])
                    with self.assertRaisesRegex(AssertionError, "fail-closed"):
                        self.rh.check_db_fixtures_job(workflow)

    def test_db_fixtures_rejects_job_level_bypasses(self) -> None:
        for key in ("if", "continue-on-error"):
            with self.subTest(key=key):
                workflow = copy.deepcopy(self.ci)
                workflow["jobs"][self.rh.DB_FIXTURES_JOB][key] = "false"
                with self.assertRaisesRegex(
                    AssertionError, "job must not use"
                ):
                    self.rh.check_db_fixtures_job(workflow)

    def test_rules_image_workflow_filename_is_rejected(self) -> None:
        workflow = copy.deepcopy(self.template)
        workflows = dict(self.workflows)
        workflows[self.rh.RULES_IMAGE_WORKFLOW] = workflow
        with self.assertRaisesRegex(
            AssertionError, "rules-image\\.yml|private rules repository"
        ):
            self.rh.check_no_public_rules_exposure(workflows)

    def test_other_workflows_cannot_use_build_registry_release_or_iso_tokens(
        self,
    ) -> None:
        for token in (
            "docker build .",
            "docker push image:tag",
            "podman build .",
            "buildctl build",
            "ghcr.io/example/image:tag",
            "skopeo copy a b",
            "gh release create v1",
            "xorriso -as mkisofs out.iso",
            "softprops/action-gh-release@v1",
            "xbits-ntm-platform-2026.iso",
            "xbits-ntm-probe-test.iso",
        ):
            with self.subTest(token=token):
                with self.assertRaises(AssertionError):
                    self.rh.check_no_fake_build_release(
                        self.other_workflows(token)
                    )

    def test_other_workflows_cannot_use_rules_download_build_or_artifact_tokens(
        self,
    ) -> None:
        for token in (
            "python3 -B poc/suricata-rules/fetch_source.py --output x",
            "python3 -B poc/suricata-rules/build_ruleset.py --source a --output-dir b",
            "python3 -B poc/suricata-rules/package_release.py --package-dir a --output-dir b",
            "python3 -B poc/suricata-rules/publish_image.py --build-manifest a",
            "python3 -B poc/suricata-rules/oci_metadata.py --oci-archive a",
            "tar -czf suricata-ruleset-build-abc.tar.gz .",
            "rules-image-oci-linux-amd64-abc",
            "rules-image-publish-manifest-abc",
            "ghcr.io/example/xbits-ntm-suricata-rules:tag",
            "xbits-suricata-rules-linux-amd64.tar",
            "emerging.rules.tar.gz",
            "poc/suricata-rules/ruleset/manifest.json",
            "rules-by-event-type/恶意/x.rules",
        ):
            with self.subTest(token=token):
                with self.assertRaises(AssertionError):
                    self.rh.check_no_public_rules_exposure(
                        self.other_workflows(token)
                    )

    def test_packages_write_is_forbidden_in_public_workflows(self) -> None:
        for placement in ("top", "job"):
            with self.subTest(placement=placement):
                workflow = copy.deepcopy(self.template)
                if placement == "top":
                    workflow["permissions"] = {
                        "contents": "read",
                        "packages": "write",
                    }
                else:
                    workflow["jobs"]["gateway-artifact"]["permissions"] = {
                        "contents": "read",
                        "packages": "write",
                    }
                workflows = dict(self.workflows)
                workflows[self.rh.WORKFLOW_DIR / "other-build.yml"] = workflow
                with self.assertRaisesRegex(AssertionError, "packages:write"):
                    self.rh.check_no_public_rules_exposure(workflows)

    def test_runner_action_trigger_and_secret_drift_is_rejected(self) -> None:
        mutations: list[tuple[str, dict]] = []

        workflow = copy.deepcopy(self.template)
        workflow["jobs"]["gateway-artifact"]["runs-on"] = "ubuntu-24.04-arm"
        mutations.append(("arm runner", workflow))

        workflow = copy.deepcopy(self.template)
        workflow["jobs"]["gateway-artifact"]["steps"].append(
            {"uses": "actions/checkout@main"}
        )
        mutations.append(("unpinned action", workflow))

        workflow = copy.deepcopy(self.template)
        workflow["on"]["release"] = {"types": ["published"]}
        mutations.append(("release trigger", workflow))

        workflow = copy.deepcopy(self.template)
        workflow["on"]["push"]["tags"] = ["v*"]
        mutations.append(("tag trigger", workflow))

        workflow = copy.deepcopy(self.template)
        workflow["jobs"]["gateway-artifact"]["steps"].append(
            {"run": "echo ${{ secrets.GITHUB_TOKEN }}"}
        )
        mutations.append(("repository secret", workflow))

        for name, mutated in mutations:
            with self.subTest(name=name):
                workflows = dict(self.workflows)
                workflows[self.rh.WORKFLOW_DIR / "other-build.yml"] = mutated
                with self.assertRaises(AssertionError):
                    self.rh.check_no_fake_build_release(workflows)

    def test_ci_baseline_jobs_remain_frozen(self) -> None:
        workflow = copy.deepcopy(self.ci)
        workflow["jobs"]["extra-job"] = {
            "runs-on": "ubuntu-24.04",
            "steps": [{"run": "echo no"}],
        }
        workflows = dict(self.workflows)
        workflows[self.rh.CI_WORKFLOW] = workflow
        with self.assertRaisesRegex(AssertionError, "baseline jobs"):
            self.rh.check_no_fake_build_release(workflows)

    def test_tracked_rules_payload_path_classifier(self) -> None:
        forbidden = (
            "poc/suricata-rules/output/xbits.rules",
            "poc/suricata-rules/emerging.rules.tar.gz",
            "poc/suricata-rules/xbits-suricata-ruleset.tar.gz",
            "poc/suricata-rules/xbits-suricata-rules-linux-amd64.tar",
            "poc/suricata-rules/rules-by-event-type/恶意/evil.rules",
            "poc/suricata-rules/ruleset/manifest.json",
            "poc/suricata-rules/fetch_source.py",
        )
        for path in forbidden:
            with self.subTest(forbidden=path):
                self.assertTrue(self.rh._is_tracked_rules_payload_path(path))

        allowed = (
            "poc/suricata-rules/rules_manager.py",
            "poc/suricata-rules/ruleset_builder.py",
            "poc/suricata-rules/event-types.zh.json",
            "poc/suricata-rules/deploy/suricata-rules.yaml",
            "tests/suricata_rules/test_ruleset_builder.py",
            "tests/suricata/fixtures/test.rules",
        )
        for path in allowed:
            with self.subTest(allowed=path):
                self.assertFalse(self.rh._is_tracked_rules_payload_path(path))


class CaptureDeploymentCleanupRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.ci = self.rh.load_workflows()[self.rh.CI_WORKFLOW]

    def capture_steps(self, workflow: dict) -> list[dict]:
        return workflow["jobs"][self.rh.CAPTURE_JOB]["steps"]

    def step(self, workflow: dict, name: str) -> dict:
        matches = [
            step
            for step in self.capture_steps(workflow)
            if step.get("name") == name
        ]
        self.assertEqual(1, len(matches), matches)
        return matches[0]

    def test_current_capture_coordinates_and_csp_name_pass(self) -> None:
        self.assertIn(
            "can rebuild it from a completed Engine Images aggregate artifact",
            self.rh.check_capture_artifact_coordinates(self.ci),
        )
        self.assertIn(
            "github.run_attempt",
            self.rh.check_ui_csp_evidence_attempt(self.ci),
        )

    def test_retired_capture_assets_are_rejected(self) -> None:
        existing = Path(__file__)
        with self.assertRaisesRegex(AssertionError, "retired"):
            self.rh.check_capture_artifact_coordinates(
                self.ci, legacy_images=existing
            )
        with self.assertRaisesRegex(AssertionError, "retired"):
            self.rh.check_capture_artifact_coordinates(
                self.ci, legacy_build_guide=existing
            )

    def test_capture_packaging_and_upload_use_engine_images_json(self) -> None:
        workflow = copy.deepcopy(self.ci)
        package = self.step(workflow, "Package capture gateway build artifact")
        package["run"] = package["run"].replace(
            "cp ../engine-images/images.json dist/artifact/engine-images-base.json",
            "cp deploy/images.json dist/artifact/engine-images-base.json",
        )
        with self.assertRaisesRegex(AssertionError, "engine-images|retired"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        package = self.step(workflow, "Package capture gateway build artifact")
        package["run"] = package["run"].replace(
            "--aggregate-engine-images dist/engine-images-release/engine-images.json",
            "",
        )
        with self.assertRaisesRegex(AssertionError, "aggregate-engine-images"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        uploads = [
            step
            for step in self.capture_steps(workflow)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            and str(step.get("with", {}).get("name", "")).startswith(
                self.rh.CAPTURE_ARTIFACT_PREFIX
            )
        ]
        self.assertEqual(1, len(uploads))
        path = uploads[0]["with"]["path"].splitlines()
        uploads[0]["with"]["path"] = "\n".join(
            line
            for line in path
            if line.strip()
            != "poc/capture-gateway/dist/artifact/engine-images.json"
        )
        with self.assertRaisesRegex(AssertionError, "engine-images.json"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        uploads = [
            step
            for step in self.capture_steps(workflow)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            and str(step.get("with", {}).get("name", "")).startswith(
                self.rh.CAPTURE_ARTIFACT_PREFIX
            )
        ]
        self.assertEqual(1, len(uploads))
        uploads[0]["with"]["path"] = "\n".join(
            line
            for line in uploads[0]["with"]["path"].splitlines()
            if line.strip()
            != "poc/capture-gateway/dist/artifact/engine-images-source.json"
        )
        with self.assertRaisesRegex(AssertionError, "engine-images-source.json"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        uploads = [
            step
            for step in self.capture_steps(workflow)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            and str(step.get("with", {}).get("name", "")).startswith(
                self.rh.CAPTURE_ARTIFACT_PREFIX
            )
        ]
        self.assertEqual(1, len(uploads))
        uploads[0]["with"]["path"] = "\n".join(
            line
            for line in uploads[0]["with"]["path"].splitlines()
            if line.strip()
            != "poc/capture-gateway/dist/artifact/engine-images-base.json"
        )
        with self.assertRaisesRegex(AssertionError, "engine-images-base.json"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        uploads = [
            step
            for step in self.capture_steps(workflow)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
            and str(step.get("with", {}).get("name", "")).startswith(
                self.rh.CAPTURE_ARTIFACT_PREFIX
            )
        ]
        self.assertEqual(1, len(uploads))
        uploads[0]["with"]["path"] = "\n".join(
            line
            for line in uploads[0]["with"]["path"].splitlines()
            if line.strip()
            != "poc/capture-gateway/dist/artifact/engine-images-artifact.zip"
        )
        with self.assertRaisesRegex(AssertionError, "engine-images-artifact.zip"):
            self.rh.check_capture_artifact_coordinates(workflow)

    def test_capture_archive_verification_is_required(self) -> None:
        workflow = copy.deepcopy(self.ci)
        verify = self.step(workflow, "Verify capture gateway archive coordinates")
        verify["run"] = verify["run"].replace(
            'retired = {"images.json", "接入说明.txt"}',
            "retired = set()",
        )
        with self.assertRaisesRegex(AssertionError, "retired ="):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        workflow["jobs"][self.rh.CAPTURE_JOB]["steps"] = [
            step
            for step in self.capture_steps(workflow)
            if step.get("name") != "Verify capture gateway archive coordinates"
        ]
        with self.assertRaisesRegex(AssertionError, "archive verification"):
            self.rh.check_capture_artifact_coordinates(workflow)

    def test_capture_release_assembly_is_wired_fail_closed(self) -> None:
        workflow = copy.deepcopy(self.ci)
        workflow["jobs"][self.rh.CAPTURE_JOB]["steps"] = [
            step
            for step in self.capture_steps(workflow)
            if step.get("name") != "Download and validate completed Engine Images run"
        ]
        with self.assertRaisesRegex(AssertionError, "Engine Images run"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        package = self.step(workflow, "Package capture gateway build artifact")
        package["run"] = package["run"].replace(
            "release_engine_image.py preflight",
            "release_engine_image.py noop",
        )
        with self.assertRaisesRegex(AssertionError, "release assembly"):
            self.rh.check_capture_artifact_coordinates(workflow)

        workflow = copy.deepcopy(self.ci)
        workflow["jobs"][self.rh.CAPTURE_JOB]["permissions"] = {
            "contents": "read"
        }
        with self.assertRaisesRegex(AssertionError, "contents: read and actions: read"):
            self.rh.check_capture_jobs(workflow)

    def test_csp_evidence_upload_requires_attempt_suffix(self) -> None:
        workflow = copy.deepcopy(self.ci)
        upload = next(
            step
            for step in workflow["jobs"][self.rh.FRONTEND_UI_JOB]["steps"]
            if step.get("name") == self.rh.CSP_EVIDENCE_UPLOAD
        )
        upload["with"]["name"] = (
            "ui-csp-evidence-${{ github.event.pull_request.head.sha || github.sha }}"
        )
        with self.assertRaisesRegex(AssertionError, "github.run_attempt"):
            self.rh.check_ui_csp_evidence_attempt(workflow)


class CaptureSettingsContractRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.pending_text = (
            ROOT / "poc" / "capture-gateway" / "deploy" / "known-deviations.txt"
        ).read_text(encoding="utf-8")
        self.api_source = (
            ROOT / "poc" / "capture-gateway" / "internal" / "api" / "server.go"
        ).read_text(encoding="utf-8")

    def test_actual_repository_settings_gate_has_no_exemptions(self) -> None:
        self.rh._check_pending_contract_operations(
            self.pending_text, self.api_source
        )

    def test_non_empty_pending_block_is_rejected(self) -> None:
        for content in (
            "GET /v1/settings",
            "# temporary exemption",
            "stale pending operation",
        ):
            with self.subTest(content=content):
                mutated = self.pending_text.replace(
                    "<!-- pending-contract-operations\n",
                    f"<!-- pending-contract-operations\n{content}\n",
                    1,
                )
                with self.assertRaisesRegex(AssertionError, "must be empty"):
                    self.rh._check_pending_contract_operations(mutated, self.api_source)

    def test_missing_or_unterminated_pending_block_is_rejected(self) -> None:
        missing = self.pending_text.replace("<!-- pending-contract-operations", "<!-- removed", 1)
        with self.assertRaisesRegex(AssertionError, "missing pending-contract-operations"):
            self.rh._check_pending_contract_operations(missing, self.api_source)

        unterminated = self.pending_text.replace("<!-- pending-contract-operations\n-->", "<!-- pending-contract-operations", 1)
        with self.assertRaisesRegex(AssertionError, "not terminated"):
            self.rh._check_pending_contract_operations(unterminated, self.api_source)

    def test_missing_settings_route_is_rejected(self) -> None:
        mutated = self.api_source.replace(
            's.mux.HandleFunc("PUT /v1/settings/platform", s.putPlatformSettings)',
            "",
            1,
        )
        self.assertNotEqual(mutated, self.api_source)
        with self.assertRaisesRegex(AssertionError, "missing=.*PUT /v1/settings/platform"):
            self.rh._check_pending_contract_operations(self.pending_text, mutated)

    def test_extra_or_commented_settings_route_is_rejected(self) -> None:
        extra = self.api_source.replace(
            's.mux.HandleFunc("GET /v1/settings", s.settingsSnapshot)',
            's.mux.HandleFunc("GET /v1/settings", s.settingsSnapshot)\n\t'
            's.mux.HandleFunc("DELETE /v1/settings/platform", s.putPlatformSettings)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "extra=.*DELETE /v1/settings/platform"):
            self.rh._check_pending_contract_operations(self.pending_text, extra)

        commented = self.api_source.replace(
            's.mux.HandleFunc("GET /v1/settings/summary", s.settingsSummary)',
            '// s.mux.HandleFunc("GET /v1/settings/summary", s.settingsSummary)',
            1,
        )
        with self.assertRaisesRegex(AssertionError, "missing=.*GET /v1/settings/summary"):
            self.rh._check_pending_contract_operations(self.pending_text, commented)


class DbRuntimeCiRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.ci = self.rh.load_workflows()[self.rh.CI_WORKFLOW]

    def test_actual_repository_wires_shared_cpp_runtime(self) -> None:
        self.assertIn(
            "six registered CTests",
            self.rh.check_db_runtime_job(self.ci),
        )
        self.assertIn(
            "db-runtime jobs",
            self.rh.check_gate(self.ci),
        )

    def test_missing_or_broken_cpp_runtime_wiring_is_rejected(self) -> None:
        missing_job = copy.deepcopy(self.ci)
        del missing_job["jobs"][self.rh.DB_RUNTIME_JOB]

        missing_standalone = copy.deepcopy(self.ci)
        for step in missing_standalone["jobs"][self.rh.DB_RUNTIME_JOB]["steps"]:
            if "run" in step:
                step["run"] = step["run"].replace(
                    "-DXBITS_DB_STANDALONE=ON", "-DXBITS_DB_STANDALONE=OFF"
                )

        missing_test_registration = copy.deepcopy(self.ci)
        for step in missing_test_registration["jobs"][self.rh.DB_RUNTIME_JOB]["steps"]:
            if "ctest --test-dir" in str(step.get("run", "")) and " -N" in str(
                step.get("run", "")
            ):
                step["run"] = step["run"].replace(
                    "xbits_db_tcp_header_test", "xbits_db_removed_test"
                )

        missing_fail_closed = copy.deepcopy(self.ci)
        for step in missing_fail_closed["jobs"][self.rh.DB_RUNTIME_JOB]["steps"]:
            if "--no-tests=error" in str(step.get("run", "")):
                step["run"] = step["run"].replace("--no-tests=error", "")

        missing_configure = copy.deepcopy(self.ci)
        job = missing_configure["jobs"][self.rh.DB_RUNTIME_JOB]
        job["steps"] = [
            step
            for step in job["steps"]
            if "cmake -S poc/zeek-plugin-xbits-db"
            not in str(step.get("run", ""))
        ]

        cases = (
            ("missing job", missing_job, "missing job"),
            ("missing standalone", missing_standalone, "XBITS_DB_STANDALONE=ON"),
            (
                "missing test registration",
                missing_test_registration,
                "omits xbits_db_tcp_header_test",
            ),
            ("missing fail-closed ctest", missing_fail_closed, "no-tests=error"),
            ("missing configure", missing_configure, "configure poc/zeek-plugin-xbits-db"),
        )
        for name, mutated, pattern in cases:
            with self.subTest(name=name):
                with self.assertRaisesRegex(AssertionError, pattern):
                    self.rh.check_db_runtime_job(mutated)

    def test_ci_gate_rejects_missing_cpp_runtime_dependency(self) -> None:
        missing_need = copy.deepcopy(self.ci)
        gate = missing_need["jobs"][self.rh.GATE_JOB]
        gate["needs"] = [
            item for item in gate["needs"] if item != self.rh.DB_RUNTIME_JOB
        ]
        with self.assertRaisesRegex(AssertionError, "db-runtime jobs"):
            self.rh.check_gate(missing_need)

        missing_result_check = copy.deepcopy(self.ci)
        gate = missing_result_check["jobs"][self.rh.GATE_JOB]
        for step in gate["steps"]:
            env = step.get("env")
            if isinstance(env, dict):
                env.pop("DB_RUNTIME_RESULT", None)
        with self.assertRaisesRegex(AssertionError, r"needs\.db-runtime\.result"):
            self.rh.check_gate(missing_result_check)


class DbOverlayV07R4GateRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()

    def test_repository_health_runs_db_contract_verifier(self) -> None:
        self.rh.check_db_v07_r4_gate()

    def test_missing_or_duplicate_db_contract_verifier_step_is_rejected(self) -> None:
        source = self.rh.CI_WORKFLOW.read_text(encoding="utf-8")
        command = "python3 -B scripts/ci/verify_db_v07_r4.py"
        missing_workflow = yaml.safe_load(source)
        step = next(
            item
            for item in missing_workflow["jobs"][self.rh.HEALTH_JOB]["steps"]
            if command in str(item.get("run", ""))
        )
        step["run"] = "python3 -B scripts/ci/noop.py"
        duplicate_workflow = yaml.safe_load(source)
        duplicate_workflow["jobs"][self.rh.HEALTH_JOB]["steps"].append(
            {"name": "Duplicate DB verifier", "run": command}
        )
        cases = {
            "missing": yaml.safe_dump(missing_workflow, sort_keys=False),
            "duplicate": yaml.safe_dump(duplicate_workflow, sort_keys=False),
        }
        for name, mutated in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "ci.yml"
                path.write_text(mutated, encoding="utf-8")
                original = self.rh.CI_WORKFLOW
                self.rh.CI_WORKFLOW = path
                try:
                    with self.assertRaisesRegex(AssertionError, r"verify_db_v07_r4\.py"):
                        self.rh.check_db_v07_r4_gate()
                finally:
                    self.rh.CI_WORKFLOW = original


class ProbeControlCiRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.ci = self.rh.load_workflows()[self.rh.CI_WORKFLOW]

    def test_actual_repository_runs_probe_control_contract(self) -> None:
        self.assertIn(self.rh.PROBE_CONTROL_JOB, self.rh.BASELINE_JOBS)
        self.assertIn(
            "Go 1.27.5",
            self.rh.check_probe_control_job(self.ci),
        )
        self.assertIn(
            "probe-control jobs",
            self.rh.check_gate(self.ci),
        )

    def test_probe_control_job_mutations_are_rejected(self) -> None:
        def mutate_job(fn) -> dict:
            workflow = copy.deepcopy(self.ci)
            fn(workflow["jobs"][self.rh.PROBE_CONTROL_JOB])
            return workflow

        def step_named(job, name: str):
            return next(step for step in job["steps"] if step.get("name") == name)

        def drop_step(name: str):
            def apply(job) -> None:
                job["steps"] = [
                    step for step in job["steps"] if step.get("name") != name
                ]

            return apply

        def append_run(name: str, suffix: str):
            def apply(job) -> None:
                step = step_named(job, name)
                step["run"] = str(step["run"]) + suffix

            return apply

        def replace_run(name: str, run_text: str):
            def apply(job) -> None:
                step_named(job, name)["run"] = run_text

            return apply

        def set_step_key(name: str, key: str, value) -> None:
            def apply(job) -> None:
                step_named(job, name)[key] = value

            return apply

        def wrong_go_version(job) -> None:
            go_step = next(
                step
                for step in job["steps"]
                if str(step.get("uses", "")).startswith("actions/setup-go@")
            )
            go_step["with"]["go-version"] = "1.22.0"

        def missing_pr_head_ref(job) -> None:
            checkout = next(
                step
                for step in job["steps"]
                if str(step.get("uses", "")).startswith("actions/checkout@")
            )
            checkout["with"].pop("ref", None)

        def missing_defaults(job) -> None:
            job.pop("defaults", None)

        def job_if(job) -> None:
            job["if"] = False

        def job_if_empty(job) -> None:
            job["if"] = ""

        def job_env(job) -> None:
            job["env"] = {"GOFLAGS": "-run=^$"}

        def job_continue_on_error(job) -> None:
            job["continue-on-error"] = False

        test_step = "Run probe control contract tests"
        race_step = "Run probe control contract race tests"
        gofmt_step = "Verify gofmt reports no files"

        missing_job = copy.deepcopy(self.ci)
        del missing_job["jobs"][self.rh.PROBE_CONTROL_JOB]

        cases = (
            ("missing job", missing_job, "missing job"),
            ("wrong go version", mutate_job(wrong_go_version), "Go 1.27.5"),
            (
                "missing gofmt",
                mutate_job(drop_step(gofmt_step)),
                "exactly 7 fixed steps",
            ),
            (
                "missing build",
                mutate_job(drop_step("Build probe control contract package")),
                "exactly 7 fixed steps",
            ),
            (
                "missing vet",
                mutate_job(drop_step("Vet probe control contract package")),
                "exactly 7 fixed steps",
            ),
            (
                "missing test",
                mutate_job(drop_step(test_step)),
                "exactly 7 fixed steps",
            ),
            (
                "missing race",
                mutate_job(drop_step(race_step)),
                "exactly 7 fixed steps",
            ),
            (
                "extra step",
                mutate_job(
                    lambda job: job["steps"].append({"name": "extra", "run": "true"})
                ),
                "exactly 7 fixed steps",
            ),
            (
                "gofmt rewritten",
                mutate_job(
                    set_step_key(
                        gofmt_step,
                        "run",
                        self.rh.PROBE_CONTROL_GOFMT_SCRIPT.replace(
                            "gofmt -l .", "gofmt -w ."
                        ),
                    )
                ),
                "frozen gofmt whitelist",
            ),
            (
                "gofmt exit 0",
                mutate_job(
                    set_step_key(
                        gofmt_step,
                        "run",
                        self.rh.PROBE_CONTROL_GOFMT_SCRIPT.replace(
                            "exit 1", "exit 0"
                        ),
                    )
                ),
                "frozen gofmt whitelist",
            ),
            (
                "gofmt shell sh",
                mutate_job(set_step_key(gofmt_step, "shell", "sh")),
                "shell: bash",
            ),
            (
                "test append or true",
                mutate_job(append_run(test_step, " || true")),
                r"must not contain '\|\|'",
            ),
            (
                "test prepend or true",
                mutate_job(replace_run(test_step, "true || go test -count=1 ./...")),
                r"must not contain '\|\|'",
            ),
            (
                "test append set +e",
                mutate_job(append_run(test_step, "\nset +e")),
                r"must not contain 'set \+e'",
            ),
            (
                "test append set +o errexit",
                mutate_job(append_run(test_step, "\nset +o errexit")),
                r"must not contain 'set \+o errexit'",
            ),
            (
                "test append exit 0",
                mutate_job(append_run(test_step, "\nexit 0")),
                r"must not contain 'exit 0'",
            ),
            (
                "test redirect output",
                mutate_job(append_run(test_step, " >/dev/null")),
                r"must not contain '>'",
            ),
            (
                "test GOFLAGS prefix",
                mutate_job(
                    replace_run(test_step, "GOFLAGS=-run=^$ go test -count=1 ./...")
                ),
                "GOFLAGS",
            ),
            (
                "race GOFLAGS prefix",
                mutate_job(
                    replace_run(
                        race_step,
                        "GOFLAGS=-run=^$ go test -count=1 -race ./...",
                    )
                ),
                "GOFLAGS",
            ),
            (
                "test run selector",
                mutate_job(replace_run(test_step, "go test -count=1 -run=^$ ./...")),
                "-run=",
            ),
            (
                "test wrapped in echo",
                mutate_job(
                    replace_run(test_step, 'echo "go test -count=1 ./..."')
                ),
                "run must exactly match",
            ),
            (
                "test wrapped in bash -c",
                mutate_job(
                    replace_run(
                        test_step, "bash -c 'go test -count=1 ./...'"
                    )
                ),
                "bash -c",
            ),
            (
                "test appended trailing command",
                mutate_job(append_run(test_step, "\ntrue")),
                "run must exactly match",
            ),
            (
                "job if false",
                mutate_job(job_if),
                "must not define if",
            ),
            (
                "job if empty",
                mutate_job(job_if_empty),
                "must not define if",
            ),
            (
                "job continue-on-error",
                mutate_job(job_continue_on_error),
                "must not define continue-on-error",
            ),
            (
                "job env",
                mutate_job(job_env),
                "must not define env",
            ),
            (
                "test step if false",
                mutate_job(set_step_key(test_step, "if", False)),
                "must not define if",
            ),
            (
                "race step if empty",
                mutate_job(set_step_key(race_step, "if", "")),
                "must not define if",
            ),
            (
                "test step continue-on-error false",
                mutate_job(set_step_key(test_step, "continue-on-error", False)),
                "must not define continue-on-error",
            ),
            (
                "race step continue-on-error true",
                mutate_job(set_step_key(race_step, "continue-on-error", True)),
                "must not define continue-on-error",
            ),
            (
                "test step env GOFLAGS",
                mutate_job(set_step_key(test_step, "env", {"GOFLAGS": "-run=^$"})),
                "must not define env",
            ),
            (
                "race step env test selector",
                mutate_job(
                    set_step_key(race_step, "env", {"GOFLAGS": "-run=TestNothing"})
                ),
                "must not define env",
            ),
            (
                "test step working-directory",
                mutate_job(set_step_key(test_step, "working-directory", ".")),
                "exactly name/run",
            ),
            (
                "test step shell",
                mutate_job(set_step_key(test_step, "shell", "bash")),
                "exactly name/run",
            ),
            (
                "missing PR head ref",
                mutate_job(missing_pr_head_ref),
                "PR head SHA",
            ),
            (
                "missing defaults",
                mutate_job(missing_defaults),
                "defaults.run.working-directory",
            ),
        )
        for name, mutated, pattern in cases:
            with self.subTest(name=name):
                with self.assertRaisesRegex(AssertionError, pattern):
                    self.rh.check_probe_control_job(mutated)

    def run_full_repo_health(self, mutate) -> tuple[int, str]:
        temp_root = Path(tempfile.mkdtemp(dir=self.rh.ROOT))
        workflow_dir = temp_root / "workflows"
        workflow_dir.mkdir()
        for source in self.rh.WORKFLOW_DIR.glob("*.yml"):
            shutil.copy(source, workflow_dir / source.name)
        workflow = copy.deepcopy(self.ci)
        mutate(workflow)
        ci_path = workflow_dir / "ci.yml"
        ci_path.write_text(
            yaml.safe_dump(workflow, sort_keys=False), encoding="utf-8"
        )

        saved = (
            self.rh.WORKFLOW_DIR,
            self.rh.CI_WORKFLOW,
            self.rh.ENGINE_IMAGE_WORKFLOW,
            self.rh.RULES_IMAGE_WORKFLOW,
            self.rh.REPORT_PATH,
        )
        self.rh.WORKFLOW_DIR = workflow_dir
        self.rh.CI_WORKFLOW = ci_path
        self.rh.ENGINE_IMAGE_WORKFLOW = workflow_dir / "engine-images.yml"
        self.rh.RULES_IMAGE_WORKFLOW = workflow_dir / "rules-image.yml"
        self.rh.REPORT_PATH = temp_root / "repo-health.json"
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                return_code = self.rh.main()
        finally:
            (
                self.rh.WORKFLOW_DIR,
                self.rh.CI_WORKFLOW,
                self.rh.ENGINE_IMAGE_WORKFLOW,
                self.rh.RULES_IMAGE_WORKFLOW,
                self.rh.REPORT_PATH,
            ) = saved
            shutil.rmtree(temp_root, ignore_errors=True)
        return return_code, output.getvalue()

    def test_workflow_root_env_and_defaults_are_rejected(self) -> None:
        def mutated(mutate) -> dict:
            workflow = copy.deepcopy(self.ci)
            mutate(workflow)
            return workflow

        cases = (
            (
                "workflow env GOFLAGS",
                lambda w: w.__setitem__("env", {"GOFLAGS": "-run=^$"}),
            ),
            (
                "workflow env BASH_ENV",
                lambda w: w.__setitem__("env", {"BASH_ENV": "/tmp/evil.sh"}),
            ),
            (
                "workflow env empty",
                lambda w: w.__setitem__("env", {}),
            ),
            (
                "workflow defaults custom shell",
                lambda w: w.__setitem__(
                    "defaults", {"run": {"shell": 'bash -c "true {0}"'}}
                ),
            ),
            (
                "workflow defaults working-directory drift",
                lambda w: w.__setitem__(
                    "defaults", {"run": {"working-directory": "poc/probe-control/.."}}
                ),
            ),
            (
                "workflow defaults empty",
                lambda w: w.__setitem__("defaults", {}),
            ),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                with self.assertRaisesRegex(
                    AssertionError, "ci.yml workflow must not define"
                ):
                    self.rh.check_probe_control_job(mutated(mutate))

    def test_full_repo_health_fails_for_workflow_root_overrides(self) -> None:
        cases = (
            (
                "workflow env GOFLAGS",
                lambda w: w.__setitem__("env", {"GOFLAGS": "-run=^$"}),
            ),
            (
                "workflow env BASH_ENV",
                lambda w: w.__setitem__("env", {"BASH_ENV": "/tmp/evil.sh"}),
            ),
            (
                "workflow defaults custom shell",
                lambda w: w.__setitem__(
                    "defaults", {"run": {"shell": 'bash -c "true {0}"'}}
                ),
            ),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                return_code, output = self.run_full_repo_health(mutate)
                self.assertNotEqual(return_code, 0)
                self.assertIn("[fail] probe-control-job", output)
                self.assertIn("ci.yml workflow must not define", output)

    def test_probe_control_path_filters_must_include_package(self) -> None:
        filtered = copy.deepcopy(self.ci)
        filtered["on"]["pull_request"]["paths"] = ["poc/capture-gateway/**"]
        with self.assertRaisesRegex(AssertionError, "paths filter"):
            self.rh.check_probe_control_job(filtered)

        ignored = copy.deepcopy(self.ci)
        ignored["on"]["push"]["paths-ignore"] = ["poc/probe-control/**"]
        with self.assertRaisesRegex(AssertionError, "paths-ignore"):
            self.rh.check_probe_control_job(ignored)

        included = copy.deepcopy(self.ci)
        included["on"]["pull_request"]["paths"] = [
            "poc/probe-control/**",
            "poc/capture-gateway/**",
        ]
        self.assertIn(
            "Go 1.27.5",
            self.rh.check_probe_control_job(included),
        )

    def test_ci_gate_rejects_missing_probe_control_dependency(self) -> None:
        missing_need = copy.deepcopy(self.ci)
        gate = missing_need["jobs"][self.rh.GATE_JOB]
        gate["needs"] = [
            item for item in gate["needs"] if item != self.rh.PROBE_CONTROL_JOB
        ]
        with self.assertRaisesRegex(AssertionError, "probe-control jobs"):
            self.rh.check_gate(missing_need)

        missing_result_check = copy.deepcopy(self.ci)
        gate = missing_result_check["jobs"][self.rh.GATE_JOB]
        for step in gate["steps"]:
            env = step.get("env")
            if isinstance(env, dict):
                env.pop("PROBE_CONTROL_RESULT", None)
        with self.assertRaisesRegex(AssertionError, r"needs\.probe-control\.result"):
            self.rh.check_gate(missing_result_check)


if __name__ == "__main__":
    unittest.main()


class ConsoleSystemRouteRepoTests(unittest.TestCase):
    """Positive/negative coverage for the /v1/system frozen route set."""

    def setUp(self) -> None:
        self.rh = load_repo_health()

    def test_declared_route_set_passes(self) -> None:
        source = (
            's.mux.HandleFunc("GET /v1/system/ssh-maintenance", s.getSSHMaintenance)\n'
            's.mux.HandleFunc("PUT /v1/system/ssh-maintenance", s.putSSHMaintenance)\n'
        )
        self.rh._check_system_route_set(source)

    def test_missing_route_is_rejected(self) -> None:
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_system_route_set(
                's.mux.HandleFunc("GET /v1/system/ssh-maintenance", s.getSSHMaintenance)\n'
            )
        self.assertIn("missing", str(raised.exception))

    def test_extra_route_is_rejected(self) -> None:
        source = (
            's.mux.HandleFunc("GET /v1/system/ssh-maintenance", s.getSSHMaintenance)\n'
            's.mux.HandleFunc("PUT /v1/system/ssh-maintenance", s.putSSHMaintenance)\n'
            's.mux.HandleFunc("POST /v1/system/reboot", s.reboot)\n'
        )
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_system_route_set(source)
        self.assertIn("extra", str(raised.exception))


class ConsoleAuthErrorCodeRepoTests(unittest.TestCase):
    """The console auth codes must stay distinguishable and replayable."""

    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.gateway_root = self.rh.ROOT / "poc" / "capture-gateway"
        openapi = yaml.safe_load(
            (self.gateway_root / "api" / "openapi.yaml").read_text(encoding="utf-8")
        )
        self.openapi = openapi

    def test_repository_contract_passes(self) -> None:
        self.rh._check_console_auth_error_codes(self.openapi, self.gateway_root)

    def test_missing_idempotency_header_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        post = openapi["paths"]["/v1/ui/password"]["post"]
        post["parameters"] = [
            parameter
            for parameter in post.get("parameters", [])
            if parameter.get("name") != "Idempotency-Key"
        ]
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_auth_error_codes(openapi, self.gateway_root)
        self.assertIn("Idempotency-Key", str(raised.exception))

    def test_missing_conflict_code_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/ui/password"]["post"]["responses"]["409"][
            "description"
        ] = "conflict"
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_auth_error_codes(openapi, self.gateway_root)
        self.assertIn("idempotency_key_conflict", str(raised.exception))

    def test_missing_invalid_key_code_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/ui/password"]["post"]["responses"]["400"][
            "description"
        ] = "invalid_request"
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_auth_error_codes(openapi, self.gateway_root)
        self.assertIn("idempotency_key_required", str(raised.exception))

    def test_cached_failure_description_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/ui/password"]["post"]["responses"]["503"] = {
            "description": "root_password_rotation_failed; state unchanged"
        }
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_auth_error_codes(openapi, self.gateway_root)
        self.assertIn("record", str(raised.exception))

    def test_missing_admin_password_code_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/system/ssh-maintenance"]["put"]["responses"]["401"] = {
            "description": "unauthorized"
        }
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_auth_error_codes(openapi, self.gateway_root)
        self.assertIn("invalid_admin_password", str(raised.exception))


class ConsoleAuditAndSshContractRepoTests(unittest.TestCase):
    """Blocker 1/5: audit determinacy and the ssh hours contract match code."""

    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.gateway_root = self.rh.ROOT / "poc" / "capture-gateway"
        self.openapi = yaml.safe_load(
            (self.gateway_root / "api" / "openapi.yaml").read_text(encoding="utf-8")
        )

    def test_repository_contract_passes(self) -> None:
        self.rh._check_console_audit_and_ssh_contract(
            self.openapi, self.gateway_root
        )

    def test_unconditional_ssh_state_claim_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/system/ssh-maintenance"]["put"]["responses"]["503"] = {
            "description": "ssh_control_unavailable; state unchanged"
        }
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("unconditional", str(raised.exception))

    def test_missing_indeterminate_answer_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/ui/password"]["post"]["responses"]["503"] = {
            "description": "audit_unavailable only; never recorded"
        }
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("audit_indeterminate", str(raised.exception))

    def test_missing_indeterminate_rollback_answer_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        post = openapi["paths"]["/v1/ui/password"]["post"]
        description = str(post["responses"]["503"]["description"])
        post["responses"]["503"]["description"] = description.replace(
            "root_rotation_indeterminate", "root_password_rotation_failed"
        )
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("root_rotation_indeterminate", str(raised.exception))

    def test_wrong_root_rotation_semantics_are_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        post = openapi["paths"]["/v1/ui/password"]["post"]
        post["description"] = (
            "Requires the browser session. An open SSH maintenance window is "
            "closed and root is locked."
        )
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("expires_at", str(raised.exception))

    def test_hours_range_is_enforced(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["components"]["schemas"]["SshMaintenanceInput"]["properties"]["hours"][
            "maximum"
        ] = 25
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("1..24", str(raised.exception))

    def test_missing_invalid_hours_code_is_rejected(self) -> None:
        openapi = copy.deepcopy(self.openapi)
        openapi["paths"]["/v1/system/ssh-maintenance"]["put"]["responses"]["400"][
            "description"
        ] = "invalid_request"
        with self.assertRaises(AssertionError) as raised:
            self.rh._check_console_audit_and_ssh_contract(openapi, self.gateway_root)
        self.assertIn("invalid_hours", str(raised.exception))

    def test_state_required_fields_are_enforced(self) -> None:
        for field in ("revision", "disable_pending"):
            with self.subTest(field=field):
                openapi = copy.deepcopy(self.openapi)
                state = openapi["components"]["schemas"]["SshMaintenanceState"]
                state["required"] = [
                    item for item in state["required"] if item != field
                ]
                with self.assertRaises(AssertionError) as raised:
                    self.rh._check_console_audit_and_ssh_contract(
                        openapi, self.gateway_root
                    )
                self.assertIn(field, str(raised.exception))


class UiArtifactContractPinRepoTests(unittest.TestCase):
    """The packaged 0.4.1 artifact must carry the frozen 0.4.1 contract hash."""

    def setUp(self) -> None:
        self.rh = load_repo_health()
        contracts = (
            self.rh.ROOT
            / "poc"
            / "capture-gateway"
            / "harness"
            / "ui"
            / "contracts"
        )
        server = self.rh.ROOT / "poc" / "capture-gateway" / "api" / "openapi.yaml"
        self.known = {
            "0.4.0": hashlib.sha256(
                (contracts / "openapi-v0.4.0.yaml").read_bytes()
            ).hexdigest(),
            "0.4.1": hashlib.sha256(
                (contracts / "openapi-v0.4.1.yaml").read_bytes()
            ).hexdigest(),
            "0.4.3": hashlib.sha256(server.read_bytes()).hexdigest(),
        }

    def test_repository_pin_passes(self) -> None:
        self.rh.check_ui_artifact_contract_pin()
        self.rh._assert_ui_artifact_contract_pin(
            "0.4.1", self.known["0.4.1"], self.known
        )

    def test_041_with_040_hash_is_rejected(self) -> None:
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_artifact_contract_pin(
                "0.4.1", self.known["0.4.0"], self.known
            )
        self.assertIn("0.4.1", str(raised.exception))

    def test_unknown_version_is_rejected(self) -> None:
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_artifact_contract_pin(
                "0.9.9", self.known["0.4.1"], self.known
            )
        self.assertIn("no pinned hash", str(raised.exception))


class UiContractFrozenCopyRepoTests(unittest.TestCase):
    """The 0.4.3 UI contract copy must preserve the server bytes exactly."""

    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.server = self.rh.ROOT / "poc" / "capture-gateway" / "api" / "openapi.yaml"
        self.frozen = (
            self.rh.ROOT
            / "poc"
            / "capture-gateway"
            / "harness"
            / "ui"
            / "contracts"
            / "openapi-v0.4.3.yaml"
        )

    def test_repository_copy_is_byte_identical(self) -> None:
        self.assertIn("byte-identical", self.rh.check_ui_contract_copy())

    def test_byte_mutation_is_rejected(self) -> None:
        mutated = bytearray(self.frozen.read_bytes())
        mutated[-1] ^= 1
        with tempfile.TemporaryDirectory() as tmp:
            mutated_path = Path(tmp) / "mutated-openapi.yaml"
            mutated_path.write_bytes(bytes(mutated))
            with self.assertRaises(AssertionError) as raised:
                self.rh._assert_ui_contract_copy(self.server, mutated_path)
            self.assertIn("byte-identical", str(raised.exception))

    def test_frozen_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            symlink = Path(tmp) / "openapi.yaml"
            symlink.symlink_to(self.server)
            with self.assertRaises(AssertionError) as raised:
                self.rh._assert_ui_contract_copy(self.server, symlink)
            self.assertIn("regular file", str(raised.exception))


class UiFixturesWorkflowDefaultsRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.workflow = load_workflow(self.rh.UI_FIXTURES_WORKFLOW)

    def test_repository_defaults_bind_live_contract(self) -> None:
        result = self.rh._assert_ui_fixtures_workflow_defaults(self.workflow)
        self.assertIn("bind contract_version", result)

    def test_contract_version_mutation_is_rejected(self) -> None:
        workflow = copy.deepcopy(self.workflow)
        workflow["on"]["workflow_dispatch"]["inputs"]["contract_version"][
            "default"
        ] = "0.4.0"
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_fixtures_workflow_defaults(workflow)
        self.assertIn("contract_version", str(raised.exception))

    def test_openapi_path_mutation_is_rejected(self) -> None:
        workflow = copy.deepcopy(self.workflow)
        workflow["on"]["workflow_dispatch"]["inputs"]["openapi_path"][
            "default"
        ] = "poc/capture-gateway/harness/ui/contracts/openapi-v0.4.0.yaml"
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_fixtures_workflow_defaults(workflow)
        self.assertIn("openapi_path", str(raised.exception))

    def test_self_referential_sha_mutation_is_rejected(self) -> None:
        workflow = copy.deepcopy(self.workflow)
        workflow["on"]["workflow_dispatch"]["inputs"]["openapi_sha256"][
            "default"
        ] = "0" * 64
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_fixtures_workflow_defaults(workflow)
        self.assertIn("live OpenAPI hash", str(raised.exception))

    def test_environment_fallback_mutation_is_rejected(self) -> None:
        workflow = copy.deepcopy(self.workflow)
        workflow["jobs"]["ui-fixtures"]["env"]["OPENAPI_PATH"] = "stale.yaml"
        with self.assertRaises(AssertionError) as raised:
            self.rh._assert_ui_fixtures_workflow_defaults(workflow)
        self.assertIn("OPENAPI_PATH fallback", str(raised.exception))


class FrontendUiFrozenContractPinRepoTests(unittest.TestCase):
    """The frontend job generates from the frozen 0.4.3 copy, so it pins it."""

    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.ci = self.rh.load_workflows()[self.rh.CI_WORKFLOW]

    def test_actual_repository_pins_frozen_contract(self) -> None:
        self.assertIn(
            "frontend UI job", self.rh.check_frontend_ui_job(self.ci)
        )

    def test_other_contract_hash_is_rejected(self) -> None:
        contracts = (
            self.rh.ROOT
            / "poc"
            / "capture-gateway"
            / "harness"
            / "ui"
            / "contracts"
        )
        frozen_040 = hashlib.sha256(
            (contracts / "openapi-v0.4.0.yaml").read_bytes()
        ).hexdigest()
        frozen_041 = hashlib.sha256(
            (contracts / "openapi-v0.4.3.yaml").read_bytes()
        ).hexdigest()
        workflow = copy.deepcopy(self.ci)
        job = workflow["jobs"][self.rh.FRONTEND_UI_JOB]
        for step in job.get("steps", []):
            for key, value in list(step.items()):
                if isinstance(value, str) and frozen_041 in value:
                    step[key] = value.replace(frozen_041, frozen_040)
            env = step.get("env")
            if isinstance(env, dict):
                for key, value in list(env.items()):
                    if isinstance(value, str) and frozen_041 in value:
                        env[key] = value.replace(frozen_041, frozen_040)
        with self.assertRaises(AssertionError) as raised:
            self.rh.check_frontend_ui_job(workflow)
        self.assertIn("frozen 0.4.3", str(raised.exception))
