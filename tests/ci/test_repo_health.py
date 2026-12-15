from __future__ import annotations

import copy
import importlib.util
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


class RulesImageRepoHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.ci = load_workflow(self.rh.CI_WORKFLOW)
        self.rules = load_workflow(self.rh.RULES_IMAGE_WORKFLOW)
        self.workflows = {
            self.rh.CI_WORKFLOW: self.ci,
            self.rh.RULES_IMAGE_WORKFLOW: self.rules,
        }

    def assert_no_fake_fails(
        self, workflow: dict, *, path: Path | None = None
    ) -> None:
        workflows = dict(self.workflows)
        workflows[path or self.rh.RULES_IMAGE_WORKFLOW] = workflow
        with self.assertRaises(AssertionError):
            self.rh.check_no_fake_build_release(workflows)

    def assert_rules_structure_fails(self, workflow: dict) -> None:
        workflows = dict(self.workflows)
        workflows[self.rh.RULES_IMAGE_WORKFLOW] = workflow
        with self.assertRaises(AssertionError):
            self.rh.check_rules_image_workflow(workflows)

    def test_actual_repository_workflows_pass(self) -> None:
        self.assertIn("workflow", self.rh.check_no_fake_build_release(self.workflows))
        self.assertIn(
            "least-privilege",
            self.rh.check_rules_image_workflow(self.workflows),
        )
        self.assertEqual(
            set(self.ci["jobs"]), set(self.rh.BASELINE_JOBS)
        )

    def test_other_files_and_other_jobs_cannot_use_whitelisted_tokens(self) -> None:
        other_path = self.rh.WORKFLOW_DIR / "other-build.yml"
        for token in (
            "docker build .",
            "ghcr.io/example/image:tag",
            "skopeo copy a b",
            "xorriso -as mkisofs out.iso",
            "xbits-ntm-platform-2026.iso",
        ):
            with self.subTest(other_file_token=token):
                other = copy.deepcopy(self.rules)
                other["jobs"]["image-build"]["steps"].append({"run": token})
                self.assert_no_fake_fails(other, path=other_path)

        for job_name, token in (
            ("ruleset-verify", "docker build ."),
            ("ruleset-verify", "ghcr.io/example/image:tag"),
            ("ruleset-verify", "skopeo copy a b"),
            ("image-build", "ghcr.io/example/image:tag"),
            ("image-build", "skopeo copy a b"),
            ("image-publish", "docker build ."),
            ("image-publish", "xorriso -as mkisofs out.iso"),
            ("image-publish", "gh release create v1"),
            ("image-publish", "xbits-ntm-probe-test.iso"),
        ):
            with self.subTest(job=job_name, token=token):
                workflow = copy.deepcopy(self.rules)
                workflow["jobs"][job_name]["steps"].append({"run": token})
                self.assert_no_fake_fails(workflow)

    def test_trigger_permission_runner_and_job_drift_is_rejected(self) -> None:
        mutations = []

        workflow = copy.deepcopy(self.rules)
        workflow["on"]["release"] = {"types": ["published"]}
        mutations.append(("release trigger", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["on"]["push"]["tags"] = ["v*"]
        mutations.append(("tag trigger", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["on"]["pull_request_target"] = {"branches": ["main"]}
        mutations.append(("pull_request_target", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["on"]["push"]["branches"] = ["*"]
        mutations.append(("non-main push", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["permissions"] = {"contents": "write"}
        mutations.append(("top-level write", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["ruleset-verify"]["permissions"] = {
            "contents": "read",
            "packages": "write",
        }
        mutations.append(("verify packages write", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"]["permissions"] = {
            "contents": "read",
            "packages": "write",
        }
        mutations.append(("build packages write", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"]["permissions"] = {"contents": "read"}
        mutations.append(("publish without packages write", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"]["runs-on"] = "ubuntu-24.04-arm"
        mutations.append(("arm runner", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["extra-debug"] = {
            "runs-on": "ubuntu-24.04",
            "permissions": {"contents": "read"},
            "steps": [{"run": "echo debug"}],
        }
        mutations.append(("extra job", workflow))

        workflow = copy.deepcopy(self.rules)
        del workflow["jobs"]["image-build"]
        mutations.append(("missing build job", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"].pop("if")
        mutations.append(("unconditional publish", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"].pop("needs")
        mutations.append(("build without verify dependency", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"]["needs"] = ["image-build"]
        mutations.append(("publish without verify dependency", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"]["steps"].append(
            {
                "uses": "actions/setup-python@" + "a" * 40,
                "with": {"python-version": "3.12.8"},
            }
        )
        mutations.append(("action outside job allowlist", workflow))

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["ruleset-verify"]["steps"][0]["with"][
            "persist-credentials"
        ] = "true"
        mutations.append(("persisted checkout credentials", workflow))

        for name, mutated in mutations:
            with self.subTest(name=name):
                self.assert_rules_structure_fails(mutated)
                if name in {"release trigger", "tag trigger"}:
                    self.assert_no_fake_fails(mutated)

    def test_action_secret_and_latest_bypass_attempts_are_rejected(self) -> None:
        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["ruleset-verify"]["steps"][0]["uses"] = (
            "actions/checkout@main"
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"]["steps"].append(
            {"uses": "evil/action@" + "a" * 40}
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"]["steps"].append(
            {"run": "echo ${{ secrets.GITHUB_TOKEN }}"}
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"]["steps"].append(
            {"run": "docker tag image repo:latest"}
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-build"]["steps"].append(
            {"run": "echo ${{ github.token }}"}
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        workflow["jobs"]["image-publish"]["steps"].append(
            {"run": "skopeo copy docker://source docker://docker.io/example/x:1"}
        )
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        for step in workflow["jobs"]["image-publish"]["steps"]:
            if "run" in step and "--multi-arch all" in step["run"]:
                step["run"] = step["run"].replace("--multi-arch all", "--multi-arch system")
                break
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        for step in workflow["jobs"]["image-publish"]["steps"]:
            if "run" in step and "--preserve-digests" in step["run"]:
                step["run"] = step["run"].replace("--preserve-digests", "")
                break
        self.assert_rules_structure_fails(workflow)

        workflow = copy.deepcopy(self.rules)
        for step in workflow["jobs"]["image-publish"]["steps"]:
            if "run" in step and 'suffix = f"-{sha}"' in step["run"]:
                step["run"] = step["run"].replace(
                    'suffix = f"-{sha}"', 'suffix = f"-{sha[:12]}"'
                )
                break
        self.assert_rules_structure_fails(workflow)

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


if __name__ == "__main__":
    unittest.main()
