from __future__ import annotations

import copy
import importlib.util
import os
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


if __name__ == "__main__":
    unittest.main()
