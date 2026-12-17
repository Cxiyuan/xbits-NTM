from __future__ import annotations

import copy
import importlib.util
import re
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def load_repo_health():
    path = ROOT / "scripts" / "ci" / "repo_health.py"
    spec = importlib.util.spec_from_file_location("repo_health_engine_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load repo_health.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EngineImageWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.workflows = self.rh.load_workflows()
        self.workflow = self.workflows[self.rh.ENGINE_IMAGE_WORKFLOW]

    def test_release_workflow_is_the_only_approved_build_push_exception(self) -> None:
        self.assertIn(
            "three pinned linux/amd64 engines",
            self.rh.check_engine_image_release_workflow(self.workflows),
        )
        self.assertIn(
            "no fake ISO build/release jobs",
            self.rh.check_no_fake_build_release(self.workflows),
        )

        unapproved = copy.deepcopy(self.rh.load_workflows())
        unapproved[self.rh.CI_WORKFLOW]["jobs"]["capture-gateway-p0"]["steps"].append(
            {
                "name": "Unapproved image build",
                "uses": self.rh.ENGINE_RELEASE_BUILD_ACTION,
            }
        )
        with self.assertRaisesRegex(
            AssertionError, "forbidden release action 'docker/build-push-action'"
        ):
            self.rh.check_no_fake_build_release(unapproved)

    def test_every_release_job_requires_exact_contents_read_permission(self) -> None:
        job_names = ("validate", "engine-image", "engine-images-manifest")
        for job_name in job_names:
            self.assertEqual(
                self.workflow["jobs"][job_name].get("permissions"),
                self.rh.EXPECTED_PERMISSIONS,
            )

        for job_name in job_names:
            for permission_name in ("contents", "actions", "id-token"):
                with self.subTest(job=job_name, permission=permission_name):
                    mutated = copy.deepcopy(self.workflows)
                    mutated[self.rh.ENGINE_IMAGE_WORKFLOW]["jobs"][job_name][
                        "permissions"
                    ] = {
                        **self.rh.EXPECTED_PERMISSIONS,
                        permission_name: "write",
                    }
                    with self.assertRaisesRegex(
                        AssertionError,
                        rf"engine-images\.yml:{re.escape(job_name)} permissions "
                        r"must be exactly contents: read",
                    ):
                        self.rh.check_engine_image_release_workflow(mutated)

        for job_name in job_names:
            with self.subTest(job=job_name, permission="missing"):
                mutated = copy.deepcopy(self.workflows)
                mutated[self.rh.ENGINE_IMAGE_WORKFLOW]["jobs"][job_name].pop(
                    "permissions"
                )
                with self.assertRaisesRegex(
                    AssertionError,
                    rf"engine-images\.yml:{re.escape(job_name)} permissions "
                    r"must be exactly contents: read",
                ):
                    self.rh.check_engine_image_release_workflow(mutated)

    def test_release_workflow_rejects_push_intent_and_duplicate_actions(self) -> None:
        matrix_steps = self.workflow["jobs"]["engine-image"]["steps"]
        build = next(
            step
            for step in matrix_steps
            if step.get("uses") == self.rh.ENGINE_RELEASE_BUILD_ACTION
        )

        pushed = copy.deepcopy(self.workflows)
        pushed_build = next(
            step
            for step in pushed[self.rh.ENGINE_IMAGE_WORKFLOW]["jobs"]["engine-image"][
                "steps"
            ]
            if step.get("uses") == self.rh.ENGINE_RELEASE_BUILD_ACTION
        )
        pushed_build["with"]["push"] = "true"
        with self.assertRaisesRegex(AssertionError, r"push"):
            self.rh.check_engine_image_release_workflow(pushed)

        duplicate_build = copy.deepcopy(self.workflows)
        duplicate_build[self.rh.ENGINE_IMAGE_WORKFLOW]["jobs"]["validate"][
            "steps"
        ].append(
            {
                "name": "Unexpected second build",
                "uses": self.rh.ENGINE_RELEASE_BUILD_ACTION,
            }
        )
        with self.assertRaisesRegex(
            AssertionError, r"exactly one docker/build-push-action step"
        ):
            self.rh.check_engine_image_release_workflow(duplicate_build)

        duplicate_buildx = copy.deepcopy(self.workflows)
        duplicate_buildx[self.rh.ENGINE_IMAGE_WORKFLOW]["jobs"]["validate"][
            "steps"
        ].append(
            {
                "name": "Unexpected second Buildx setup",
                "uses": self.rh.ENGINE_RELEASE_BUILDX_ACTION,
            }
        )
        with self.assertRaisesRegex(
            AssertionError, r"exactly one docker/setup-buildx-action step"
        ):
            self.rh.check_engine_image_release_workflow(duplicate_buildx)

        self.assertEqual(
            build.get("with", {}).get("load"),
            "true",
            "the approved local build must remain load-only",
        )

    def test_engine_matrix_pins_source_commit_tree_hash_and_versions(self) -> None:
        matrix = self.workflow["jobs"]["engine-image"]["strategy"]["matrix"]["include"]
        expected = {
            "suricata": (
                "8.0.8",
                "89d2ac5e371873c32c8acbd7a02170a99c39bb0c",
                "33e7a9e8d78cd3df8f75f090458c9c28ceca9c70",
                "bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f",
            ),
            "zeek": (
                "9.0.2",
                "98e0626d6dd9cc2169adce66628d49f88e523cc5",
                "c6aaa55f1859366522dddcfdce60d9807827ef03",
                "6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a",
            ),
            "ndpi": (
                "6.0.0",
                "1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf",
                "d37d5ede0d31b44c13fdc861f6f232a10f5821fe",
                "21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9",
            ),
        }
        actual = {
            item["engine"]: (
                item["version"],
                item["source_revision"],
                item["source_tree"],
                item["source_sha256"],
            )
            for item in matrix
        }
        self.assertEqual(actual, expected)

    def test_release_workflow_builds_oci_smokes_and_uploads_evidence(self) -> None:
        serialized = yaml.safe_dump(self.workflow, sort_keys=True)
        for required in (
            "type=oci,dest=",
            "platforms: linux/amd64",
            "load: 'true'",
            "zstd -dc",
            "cmp -",
            "Smoke-test Suricata runtime and rule load",
            "Smoke-test Zeek runtime and plugin",
            "Smoke-test nDPI exporter runtime",
            "release_engine_image.py aggregate",
            "retention-days: '30'",
            "engine-images-linux-amd64-${{ env.BUILD_SHA }}",
        ):
            with self.subTest(required=required):
                self.assertIn(required, serialized)

        aggregate = self.workflow["jobs"]["engine-images-manifest"]
        setup_python = next(
            step
            for step in aggregate["steps"]
            if str(step.get("uses", "")).startswith("actions/setup-python@")
        )
        self.assertNotIn(
            "cache",
            setup_python.get("with", {}),
            "setup-python rejects a literal cache: false value",
        )

    def test_capture_release_dispatch_consumes_completed_engine_artifact(self) -> None:
        ci = self.workflows[self.rh.CI_WORKFLOW]
        dispatch = ci["on"]["workflow_dispatch"]
        self.assertEqual(
            "string",
            dispatch["inputs"]["engine_images_run_id"]["type"],
        )
        self.assertTrue(dispatch["inputs"]["engine_images_run_id"]["required"])

        capture = ci["jobs"][self.rh.CAPTURE_JOB]
        self.assertEqual(
            {"contents": "read", "actions": "read"},
            capture["permissions"],
        )
        steps = capture["steps"]
        download = next(
            step
            for step in steps
            if step.get("name") == "Download and validate completed Engine Images run"
        )
        serialized_download = download["run"]
        self.assertEqual(
            "github.event_name == 'workflow_dispatch'", download.get("if")
        )
        for required in (
            "actions/artifacts/$artifact_id/zip",
            "--output dist/engine-images-release/engine-images-artifact.zip",
            'artifact_name = f"engine-images-linux-amd64-{expected_commit}"',
            "actions/runs/{run_id}",
            "head_sha",
            "artifact digest",
            "zipfile.ZipFile",
            "sha256sum -c SHA256SUMS",
        ):
            with self.subTest(required=required):
                self.assertIn(required, serialized_download)

        package = next(
            step
            for step in steps
            if step.get("name") == "Package capture gateway build artifact"
        )
        package_run = package["run"]
        for required in (
            "cp ../engine-images/images.json dist/artifact/engine-images-base.json",
            "release_engine_image.py preflight",
            "--aggregate-images dist/engine-images-release/images.json",
            "--run-metadata dist/engine-images-release/run.json",
            "--artifact-metadata dist/engine-images-release/artifact.json",
            "--base-inventory dist/artifact/engine-images-base.json",
            "--aggregate-engine-images dist/engine-images-release/engine-images.json",
            "engine-images-artifact.zip",
        ):
            with self.subTest(required=required):
                self.assertIn(required, package_run)

        verify = next(
            step
            for step in steps
            if step.get("name") == "Verify capture gateway archive coordinates"
        )
        for required in (
            "engine-images-source.json",
            "engine-images-base.json",
            "engine-images-artifact.zip",
            "hashlib.sha256(source_bytes)",
            "hashlib.sha256(base_bytes)",
            "release_archive_bytes",
            'inventory.get("base_inventory")',
            "evidence_source",
            "aggregate_artifact",
            "workflow_run",
            "derived_from_aggregate",
            "capture-preflight-enrichment-v1",
        ):
            with self.subTest(required=required):
                self.assertIn(required, verify["run"])
        self.assertIn("import os", verify["run"])

    def test_dockerfiles_are_self_contained_and_do_not_use_local_base_images(self) -> None:
        dockerfiles = {
            "suricata": ROOT / "poc/engine-images/suricata/Dockerfile",
            "zeek": ROOT / "poc/engine-images/zeek/Dockerfile.zeek-902",
            "ndpi": ROOT / "poc/engine-images/ndpi/Dockerfile.ndpi-exporter",
        }
        for engine, path in dockerfiles.items():
            with self.subTest(engine=engine):
                text = path.read_text(encoding="utf-8")
                self.assertIn(
                    "FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391",
                    text,
                )
                self.assertNotRegex(text, r"(?m)^FROM ubuntu:24\.04(?:\s|$)")
                self.assertNotRegex(text, r"(?m)^FROM xbits-")
                self.assertNotIn("COPY vendor/", text)
                self.assertIn("curl --fail --location", text)
                self.assertIn("SOURCE_SHA256", text)
                self.assertIn("sha256sum -c -", text)
                self.assertIn('org.xbits.image.delivery_eligible="true"', text)
                self.assertIsNone(
                    re.search(r"/root/(?:xbits-engines|orca)/", text),
                    "Dockerfile must not depend on host-only paths",
                )


if __name__ == "__main__":
    unittest.main()
