from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import jsonschema
import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci" / "release_db_plugin_image.py"
DOCKERFILE = ROOT / "poc" / "engine-images" / "db" / "Dockerfile"
WORKFLOW = ROOT / ".github" / "workflows" / "db-plugin-image.yml"


def load_release_module():
    spec = importlib.util.spec_from_file_location("release_db_plugin_image", SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load release_db_plugin_image.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DbPluginImageReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_release_module()

    def create_bundle(self, root: Path) -> dict:
        runtime_files = []
        for path in self.module.REQUIRED_IMAGE_PATHS:
            runtime_files.append(
                {
                    "path": path,
                    "type": "file",
                    "mode": "0755",
                    "size": 4,
                    "sha256": hashlib.sha256(path.encode()).hexdigest(),
                }
            )
        runtime = {
            "schema": self.module.RUNTIME_SCHEMA,
            "roots": list(self.module.RUNTIME_ROOTS),
            "file_count": len(runtime_files),
            "files": runtime_files,
        }
        runtime["tree_sha256"] = hashlib.sha256(
            self.module.canonical_json_bytes(runtime_files)
        ).hexdigest()
        runtime_path = root / "runtime-files.json"
        packages_path = root / "deb-packages.txt"
        archive = root / "xbits-zeek-db-test.docker.tar.zst"
        self.module.write_json(runtime_path, runtime)
        packages_path.write_text("libpcap0.8t64\t1.10.4\n", encoding="utf-8")
        archive.write_bytes(b"deterministic-image-archive")

        release = {
            "schema": self.module.SCHEMA,
            "source": {
                "repository": "Cxiyuan/xbits-NTM",
                "commit": "a" * 40,
                "tree": "b" * 40,
                "workflow_run_id": "100",
                "workflow_run_attempt": "1",
                "workflow_run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/100",
                "built_at": "2026-12-18T00:00:00Z",
            },
            "image": {
                "reference": "xbits-zeek-db:" + "a" * 40,
                "image_id": "sha256:" + "c" * 64,
                "content_digest": "sha256:" + "c" * 64,
                "created": "2026-12-18T00:00:00Z",
                "size_bytes": 1234,
                "platform": "linux/amd64",
                "rootfs_layer_digests": ["sha256:" + "d" * 64],
                "archive": archive.name,
                "archive_sha256": self.module.sha256_file(archive),
                "load_command": f"zstd -dc {archive.name} | docker load",
            },
            "zeek": {
                "version": "9.0.2",
                "source_url": "https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz",
                "source_sha256": "6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a",
            },
            "plugins": [
                {
                    "name": "Xbits::DB",
                    "path": "/opt/xbits/zeek/lib/zeek/plugins/xbits-db",
                    "protocols": ["postgresql", "mysql", "redis", "mssql", "oracle"],
                },
                {
                    "name": "Xbits::LogWriter",
                    "path": "/opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter",
                },
            ],
            "runtime": {
                "entrypoint": ["/usr/local/bin/xbits-entrypoint"],
                "working_dir": "/opt/zeek/logs",
                "user": "0:0",
                "environment": ["ZEEK_PLUGIN_PATH=/opt/xbits/zeek/lib/zeek/plugins"],
                "files_manifest": "runtime-files.json",
                "files_manifest_sha256": self.module.sha256_file(runtime_path),
                "file_count": runtime["file_count"],
                "tree_sha256": runtime["tree_sha256"],
                "packages_manifest": "deb-packages.txt",
                "packages_manifest_sha256": self.module.sha256_file(packages_path),
                "required_mounts": ["/run/xbits:/run/xbits"],
            },
            "verification": {
                "container_build_assertions": "pass",
                "plugin_registration": ["Xbits::DB", "Xbits::LogWriter"],
                "log_streams": [
                    "xbits_db_postgresql",
                    "xbits_db_mysql",
                    "xbits_db_redis",
                    "xbits_db_mssql",
                    "xbits_db_oracle",
                ],
                "notice_framework_loaded": False,
            },
        }
        self.module.write_json(root / "image-release.json", release)
        return release

    def test_complete_bundle_verifies_and_binds_every_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = self.create_bundle(root)
            verified = self.module.validate_release(Path(temporary))
            schema = json.loads(
                (
                    ROOT
                    / "src"
                    / "xbits_ntm"
                    / "schemas"
                    / "db-plugin-image-release-v1.schema.json"
                ).read_text(encoding="utf-8")
            )
            jsonschema.Draft202012Validator.check_schema(schema)
            jsonschema.validate(release, schema)
        self.assertEqual(verified["image"]["image_id"], release["image"]["image_id"])
        self.assertEqual(verified["runtime"]["file_count"], len(self.module.REQUIRED_IMAGE_PATHS))

    def test_archive_tampering_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = self.create_bundle(root)
            (root / release["image"]["archive"]).write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "archive digest mismatch"):
                self.module.validate_release(root)

    def test_missing_plugin_marker_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.create_bundle(root)
            runtime_path = root / "runtime-files.json"
            runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
            runtime["files"] = [
                item
                for item in runtime["files"]
                if not item["path"].endswith("xbits-db/__zeek_plugin__")
            ]
            runtime["file_count"] = len(runtime["files"])
            runtime["tree_sha256"] = hashlib.sha256(
                self.module.canonical_json_bytes(runtime["files"])
            ).hexdigest()
            self.module.write_json(runtime_path, runtime)
            release_path = root / "image-release.json"
            release = json.loads(release_path.read_text(encoding="utf-8"))
            release["runtime"]["file_count"] = runtime["file_count"]
            release["runtime"]["tree_sha256"] = runtime["tree_sha256"]
            release["runtime"]["files_manifest_sha256"] = self.module.sha256_file(runtime_path)
            self.module.write_json(release_path, release)
            with self.assertRaisesRegex(ValueError, "required runtime path is missing"):
                self.module.validate_release(root)

    def test_schema_and_cross_field_constraints_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = self.create_bundle(root)
            release["unexpected"] = "value"
            self.module.write_json(root / "image-release.json", release)
            with self.assertRaisesRegex(ValueError, "schema violation at <root>"):
                self.module.validate_release(root)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = self.create_bundle(root)
            release["image"]["load_command"] = "docker load --input image.tar"
            self.module.write_json(root / "image-release.json", release)
            with self.assertRaisesRegex(ValueError, "archive load command is invalid"):
                self.module.validate_release(root)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.create_bundle(root)
            runtime_path = root / "runtime-files.json"
            runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
            runtime["files"].append(
                {
                    "path": "/etc/passwd",
                    "type": "file",
                    "mode": "0644",
                    "size": 1,
                    "sha256": "e" * 64,
                }
            )
            runtime["file_count"] = len(runtime["files"])
            runtime["tree_sha256"] = hashlib.sha256(
                self.module.canonical_json_bytes(runtime["files"])
            ).hexdigest()
            self.module.write_json(runtime_path, runtime)
            release_path = root / "image-release.json"
            release = json.loads(release_path.read_text(encoding="utf-8"))
            release["runtime"]["file_count"] = runtime["file_count"]
            release["runtime"]["tree_sha256"] = runtime["tree_sha256"]
            release["runtime"]["files_manifest_sha256"] = self.module.sha256_file(runtime_path)
            self.module.write_json(release_path, release)
            with self.assertRaisesRegex(ValueError, "outside the declared roots"):
                self.module.validate_release(root)

    def test_image_definition_and_workflow_are_fail_closed(self) -> None:
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        self.assertIn("ubuntu:24.04@sha256:168a88cc", dockerfile)
        self.assertIn(
            "ADD --checksum=sha256:6436585307912d539ebc57b6bc78e579bc8c5bbed189b56c87ad8f24010a316a",
            dockerfile,
        )
        # Flex 2.6 no longer installs FlexLexer.h through the main package on
        # Ubuntu 24.04; Zeek's bundled Spicy configure step requires libfl-dev.
        self.assertIn(" file flex libfl-dev ", dockerfile)
        self.assertIn("xbits-db", dockerfile)
        self.assertIn("xbits-logwriter", dockerfile)
        self.assertIn("--network=none", dockerfile)
        # Log streams are created in zeek_init at priority 5. A top-level
        # assertion observes the pre-init state and fails before registration.
        self.assertIn("zeek -e 'event zeek_init() &priority=-20 {", dockerfile)
        self.assertIn(
            'print "xbits-db-container-contract: PASS"; }', dockerfile
        )
        self.assertIn('db_marker="$(find /tmp/xbits-db-install', dockerfile)
        self.assertIn('test -n "$db_marker"', dockerfile)
        self.assertIn('writer_marker="$(find /tmp/xbits-logwriter-install', dockerfile)
        self.assertIn('test -n "$writer_marker"', dockerfile)

        workflow = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        job = workflow["jobs"]["image"]
        build = next(step for step in job["steps"] if step.get("id") == "build")
        self.assertEqual(build["with"]["push"], "false")
        self.assertEqual(build["with"]["load"], "true")
        self.assertEqual(build["with"]["platforms"], "linux/amd64")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        smoke = next(
            step
            for step in job["steps"]
            if step.get("name") == "Exercise the loaded final image"
        )
        self.assertIn("event zeek_init() &priority=-20 {", smoke["run"])
        serialized = json.dumps(workflow, sort_keys=True).lower()
        self.assertNotIn("packages: write", serialized)
        self.assertNotIn("secrets.", serialized)


if __name__ == "__main__":
    unittest.main()
