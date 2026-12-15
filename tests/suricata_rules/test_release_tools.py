from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import socket
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from .support import (
    copy_package,
    make_synthetic,
    read_json,
    write_json,
)

from oci_metadata import (
    BUILD_MANIFEST_SCHEMA,
    OCI_CONFIG_TYPE,
    OCI_INDEX_TYPE,
    OCI_MANIFEST_TYPE,
    inspect_oci_archive,
)
from package_release import (
    ARCHIVE_NAME,
    RELEASE_MANIFEST_NAME,
    RELEASE_SCHEMA,
    SHA256SUMS_NAME,
    package_release,
)
from rules_manager import ReferenceMetadata, RulesManager, RulesManagerError
import rulesctl
from ruleset_common import DEFAULT_BASELINE_PATH, RulesetError, load_baseline, sha256_file


def fixture_bundle(root: Path, version: str = "et-open-synthetic-v1") -> tuple[Path, ReferenceMetadata, Path]:
    fixture = make_synthetic(
        root,
        baseline_mutator=lambda baseline: baseline.__setitem__(
            "ruleset_version", version
        ),
    )
    package = fixture.build("package")
    reference = ReferenceMetadata(
        fixture.baseline_path,
        fixture.policy_path,
        fixture.mapping_path,
    )
    return package, reference, fixture.tarball_path


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class PackageReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-package-test-")
        self.root = Path(self._temporary.name)
        self.package, self.reference, self.source_tarball = fixture_bundle(
            self.root / "fixture"
        )

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def build_release(self, name: str) -> Path:
        output = self.root / name
        package_release(
            self.package,
            output,
            baseline_path=self.reference.baseline_path,
            policy_path=self.reference.policy_path,
            mapping_path=self.reference.mapping_path,
            source_tarball=self.source_tarball,
        )
        return output

    def test_release_archive_is_byte_deterministic_and_installable(self) -> None:
        first = self.build_release("release-a")
        second = self.build_release("release-b")
        self.assertEqual(
            (first / ARCHIVE_NAME).read_bytes(),
            (second / ARCHIVE_NAME).read_bytes(),
        )
        self.assertEqual(
            (first / RELEASE_MANIFEST_NAME).read_bytes(),
            (second / RELEASE_MANIFEST_NAME).read_bytes(),
        )
        self.assertEqual(
            (first / SHA256SUMS_NAME).read_bytes(),
            (second / SHA256SUMS_NAME).read_bytes(),
        )

        manifest = read_json(first / RELEASE_MANIFEST_NAME)
        self.assertEqual(manifest["schema"], RELEASE_SCHEMA)
        self.assertEqual(manifest["rule_count"], 4)
        self.assertTrue(manifest["source_rebuild_verified"])
        self.assertEqual(manifest["archive"]["filename"], ARCHIVE_NAME)
        self.assertEqual(
            manifest["archive"]["sha256"], sha256_file(first / ARCHIVE_NAME)
        )
        self.assertEqual(
            manifest["archive"]["bytes"], (first / ARCHIVE_NAME).stat().st_size
        )

        sums = {}
        for line in (first / SHA256SUMS_NAME).read_text(encoding="utf-8").splitlines():
            checksum, relative = line.split("  ", 1)
            sums[relative] = checksum
            self.assertEqual(checksum, sha256_file(first / relative))
        self.assertEqual(
            set(sums), {ARCHIVE_NAME, RELEASE_MANIFEST_NAME}
        )

        with tarfile.open(first / ARCHIVE_NAME, mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            self.assertEqual(names, sorted(names))
            self.assertIn("xbits.rules", names)
            self.assertIn("manifest.json", names)
            self.assertFalse(any(name.startswith("ruleset/") for name in names))
            for member in members:
                self.assertTrue(member.isreg())
                self.assertEqual(member.mode, 0o444)
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)

        manager = RulesManager(self.root / "installed-rules", reference=self.reference)
        installed = manager.bootstrap(first / ARCHIVE_NAME)
        self.assertEqual(installed["status"], "seeded")
        self.assertEqual(installed["ruleset_sha256"], manifest["ruleset_sha256"])

    def test_package_rejects_tampering_existing_output_and_unsafe_paths(self) -> None:
        existing = self.root / "already-exists"
        existing.mkdir()
        with self.assertRaisesRegex(RulesetError, "already exists"):
            package_release(self.package, existing)
        with self.assertRaisesRegex(RulesetError, "outside the package"):
            package_release(self.package, self.package / "nested-output")

        tampered = copy_package(self.package, self.root / "tampered")
        with (tampered / "xbits.rules").open("ab") as handle:
            handle.write(b"\n# tampered\n")
        output = self.root / "tampered-output"
        with self.assertRaises(RulesetError):
            package_release(tampered, output)
        self.assertFalse(output.exists())

        linked = copy_package(self.package, self.root / "linked")
        os.symlink("/etc/passwd", linked / "extra-link")
        with self.assertRaisesRegex(RulesetError, "symlink|non-regular"):
            package_release(
                linked,
                self.root / "linked-output",
                baseline_path=self.reference.baseline_path,
                policy_path=self.reference.policy_path,
                mapping_path=self.reference.mapping_path,
            )

    def test_tampered_release_archive_is_rejected_by_manager(self) -> None:
        release = self.build_release("release")
        archive_path = release / ARCHIVE_NAME
        data = bytearray(archive_path.read_bytes())
        data[len(data) // 2] ^= 0xFF
        corrupt = self.root / "corrupt.tar.gz"
        corrupt.write_bytes(bytes(data))
        manager = RulesManager(self.root / "rules", reference=self.reference)
        with self.assertRaises(RulesManagerError):
            manager.verify_source(corrupt)


class RepositoryBaselineTests(unittest.TestCase):
    def test_repository_baseline_has_no_public_rule_artifact_url(self) -> None:
        baseline = load_baseline(DEFAULT_BASELINE_PATH)
        source = baseline["source"]
        self.assertNotIn("/releases/download/", source["source_url"])
        self.assertNotIn(
            "github.com/Cxiyuan/xbits-NTM/releases", source["source_url"]
        )
        self.assertEqual(
            source["tarball_sha256"],
            "85526cefc252b3d0739e7113522b7edcf57d52257dc884e2dba4a2eb6d4a6ef2",
        )
        self.assertEqual(source["tarball_bytes"], 5695594)
        self.assertEqual(
            baseline["ruleset_version"],
            "et-open-2026-12-11-threat-pool-v1",
        )


def build_oci_archive(
    root: Path,
    *,
    architecture: str = "amd64",
    version_label: str = "et-open-synthetic-v1",
    ruleset_sha256: str = "a" * 64,
    source_commit: str = "1" * 40,
    image_tag: str = "xbits-suricata-rules:et-open-synthetic-v1",
    descriptor_tag: str | None = None,
    image_version_label: str | None = None,
    image_revision_label: str | None = None,
    image_ruleset_sha_label: str | None = None,
    wrap_index: bool = False,
    omit_layer: bool = False,
    corrupt_layer: bool = False,
    corrupt_config: bool = False,
    extra_root: bool = False,
) -> tuple[Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    release = {
        "schema": RELEASE_SCHEMA,
        "ruleset_version": version_label,
        "ruleset_sha256": ruleset_sha256,
    }
    release_path = root / "release-manifest.json"
    write_json(release_path, release)

    layer_bytes = b"fake-layer-content"
    layer_digest = digest(layer_bytes)
    config = {
        "architecture": architecture,
        "os": "linux",
        "config": {
            "Labels": {
                "org.opencontainers.image.version": image_version_label or version_label,
                "org.opencontainers.image.revision": image_revision_label or source_commit,
                "io.xbits.ruleset.sha256": image_ruleset_sha_label or ruleset_sha256,
            },
            "Entrypoint": ["python3", "-B", "/opt/xbits/suricata-rules/rulesctl.py"],
        },
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    }
    config_bytes = json.dumps(config, sort_keys=True).encode("utf-8")
    config_digest = digest(config_bytes)
    manifest = {
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_TYPE,
            "digest": config_digest,
            "size": len(config_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": len(layer_bytes),
            }
        ],
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    manifest_digest = digest(manifest_bytes)

    blobs: dict[str, bytes] = {
        layer_digest: layer_bytes,
        config_digest: config_bytes,
        manifest_digest: manifest_bytes,
    }
    root_descriptor: dict[str, Any] = {
        "mediaType": OCI_MANIFEST_TYPE,
        "digest": manifest_digest,
        "size": len(manifest_bytes),
        "platform": {"architecture": "amd64", "os": "linux"},
    }
    if wrap_index:
        index_doc = {
            "schemaVersion": 2,
            "mediaType": OCI_INDEX_TYPE,
            "manifests": [root_descriptor],
        }
        index_bytes = json.dumps(index_doc, sort_keys=True).encode("utf-8")
        index_digest = digest(index_bytes)
        blobs[index_digest] = index_bytes
        root_descriptor = {
            "mediaType": OCI_INDEX_TYPE,
            "digest": index_digest,
            "size": len(index_bytes),
        }

    tag_name = descriptor_tag if descriptor_tag is not None else image_tag.rsplit(":", 1)[1]
    root_descriptor = {
        **root_descriptor,
        "annotations": {
            "org.opencontainers.image.ref.name": tag_name,
            "io.containerd.image.name": image_tag,
        },
    }
    index_json = {
        "schemaVersion": 2,
        "manifests": [root_descriptor],
    }
    if extra_root:
        index_json["manifests"].append(
            {
                "mediaType": OCI_MANIFEST_TYPE,
                "digest": manifest_digest,
                "size": len(manifest_bytes),
                "platform": {"architecture": "amd64", "os": "linux"},
            }
        )
    if omit_layer:
        blobs.pop(layer_digest)
    if corrupt_layer:
        blobs[layer_digest] = layer_bytes + b"x"
    if corrupt_config:
        blobs[config_digest] = config_bytes + b" "

    archive_path = root / "image.oci.tar"
    with tarfile.open(archive_path, mode="w:") as archive:
        for name, data in (
            ("oci-layout", json.dumps({"imageLayoutVersion": "1.0.0"}).encode()),
            ("index.json", json.dumps(index_json, sort_keys=True).encode()),
            *[(f"blobs/sha256/{key[7:]}", value) for key, value in sorted(blobs.items())],
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return archive_path, release_path


class OciMetadataTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-oci-test-")
        self.root = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_direct_and_index_wrapped_oci_archives_produce_build_manifest(self) -> None:
        for wrap_index in (False, True):
            with self.subTest(wrap_index=wrap_index):
                archive, release = build_oci_archive(
                    self.root / f"oci-{wrap_index}", wrap_index=wrap_index
                )
                manifest = inspect_oci_archive(
                    archive,
                    release,
                    source_commit="1" * 40,
                    image_tag="xbits-suricata-rules:et-open-synthetic-v1",
                )
                self.assertEqual(manifest["schema"], BUILD_MANIFEST_SCHEMA)
                self.assertEqual(manifest["source_commit"], "1" * 40)
                self.assertEqual(manifest["ruleset_version"], "et-open-synthetic-v1")
                self.assertEqual(manifest["ruleset_sha256"], "a" * 64)
                self.assertEqual(manifest["oci_archive"]["sha256"], sha256_file(archive))
                self.assertEqual(manifest["oci_archive"]["bytes"], archive.stat().st_size)
                self.assertEqual(manifest["image"]["platform"], "linux/amd64")
                self.assertEqual(
                    manifest["image"]["image_ref"],
                    "xbits-suricata-rules:et-open-synthetic-v1",
                )
                self.assertEqual(
                    manifest["image"]["local_tag"], "et-open-synthetic-v1"
                )
                self.assertEqual(manifest["image"]["layer_count"], 1)
                self.assertEqual(manifest["image"]["layer_bytes"], len(b"fake-layer-content"))
                self.assertEqual(
                    manifest["image"]["labels"],
                    {
                        "org.opencontainers.image.version": "et-open-synthetic-v1",
                        "org.opencontainers.image.revision": "1" * 40,
                        "io.xbits.ruleset.sha256": "a" * 64,
                    },
                )
                expected_root_type = OCI_INDEX_TYPE if wrap_index else OCI_MANIFEST_TYPE
                self.assertEqual(manifest["image"]["root_media_type"], expected_root_type)

    def test_oci_validation_rejects_platform_label_and_integrity_errors(self) -> None:
        cases = {
            "arm64": ({"architecture": "arm64"}, "linux/amd64"),
            "version-label": ({"image_version_label": "wrong-version"}, "version label"),
            "revision-label": ({"image_revision_label": "b" * 40}, "revision label"),
            "ruleset-label": (
                {"image_ruleset_sha_label": "b" * 64},
                "ruleset sha256 label",
            ),
            "missing-layer": ({"omit_layer": True}, "cannot safely|missing"),
            "corrupt-layer": ({"corrupt_layer": True}, "layer digest mismatch"),
            "corrupt-config": ({"corrupt_config": True}, "image config digest mismatch"),
            "extra-root": ({"extra_root": True}, "exactly one image descriptor"),
        }
        for name, (kwargs, pattern) in cases.items():
            with self.subTest(name=name):
                archive, release = build_oci_archive(self.root / name, **kwargs)
                with self.assertRaisesRegex(RulesetError, pattern):
                    inspect_oci_archive(
                        archive,
                        release,
                        source_commit="1" * 40,
                        image_tag="xbits-suricata-rules:et-open-synthetic-v1",
                    )

    def test_oci_release_manifest_requires_strict_version_and_sha(self) -> None:
        archive, release = build_oci_archive(
            self.root / "bad-release-version", version_label="bad version"
        )
        with self.assertRaisesRegex(RulesetError, "ruleset_version is invalid"):
            inspect_oci_archive(
                archive,
                release,
                source_commit="1" * 40,
                image_tag="xbits-suricata-rules:et-open-synthetic-v1",
            )

        archive, release = build_oci_archive(
            self.root / "bad-release-revision", ruleset_sha256="z" * 64
        )
        with self.assertRaisesRegex(
            RulesetError, "ruleset_sha256 must be lowercase 64-hex"
        ):
            inspect_oci_archive(
                archive,
                release,
                source_commit="1" * 40,
                image_tag="xbits-suricata-rules:et-open-synthetic-v1",
            )

    def test_oci_requires_source_commit_and_matching_image_tag(self) -> None:
        archive, release = build_oci_archive(self.root / "commit-shas")
        for source_commit in ("A" * 40, "1" * 39):
            with self.subTest(source_commit=source_commit):
                with self.assertRaisesRegex(
                    RulesetError,
                    "source_commit must be a lowercase 40-hex commit SHA",
                ):
                    inspect_oci_archive(
                        archive,
                        release,
                        source_commit=source_commit,
                        image_tag="xbits-suricata-rules:et-open-synthetic-v1",
                    )

        mismatch, mismatch_release = build_oci_archive(
            self.root / "tag-mismatch",
            descriptor_tag="different-tag",
        )
        with self.assertRaisesRegex(RulesetError, "tag annotation does not match"):
            inspect_oci_archive(
                mismatch,
                mismatch_release,
                source_commit="1" * 40,
                image_tag="xbits-suricata-rules:et-open-synthetic-v1",
            )

        for image_tag in (
            "xbits-suricata-rules",
            "Xbits-Suricata-Rules:bad",
            "xbits-suricata-rules:bad tag",
        ):
            with self.subTest(image_tag=image_tag):
                with self.assertRaisesRegex(RulesetError, "image_tag must be"):
                    inspect_oci_archive(
                        archive,
                        release,
                        source_commit="1" * 40,
                        image_tag=image_tag,
                    )

    def test_oci_cli_writes_manifest(self) -> None:
        archive, release = build_oci_archive(self.root / "cli")
        output = self.root / "build-manifest.json"
        with contextlib.redirect_stdout(io.StringIO()):
            code = __import__("oci_metadata").main(
                [
                    "--oci-archive",
                    str(archive),
                    "--release-manifest",
                    str(release),
                    "--source-commit",
                    "1" * 40,
                    "--image-tag",
                    "xbits-suricata-rules:et-open-synthetic-v1",
                    "--output",
                    str(output),
                ]
            )
        self.assertEqual(code, 0)
        written = read_json(output)
        self.assertEqual(written["ruleset_sha256"], "a" * 64)
        self.assertEqual(written["source_commit"], "1" * 40)
        self.assertEqual(
            written["image"]["image_ref"],
            "xbits-suricata-rules:et-open-synthetic-v1",
        )
        self.assertNotIn("github_event_sha", written)


class FakeSuricataSocket:
    def __init__(
        self,
        path: Path,
        *,
        reload_response: dict[str, Any] | None = None,
        stats_message: list[dict[str, int]] | None = None,
    ) -> None:
        self.path = path
        self.reload_response = reload_response or {"return": "OK", "message": "done"}
        self.stats_message = stats_message or [
            {"id": 0, "rules_loaded": 4, "rules_failed": 0, "rules_skipped": 0}
        ]
        self.received: list[dict[str, Any]] = []
        self.error: BaseException | None = None
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None

    def __enter__(self) -> "FakeSuricataSocket":
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(self.path))
        self.sock.listen(1)
        self.sock.settimeout(5)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def _serve(self) -> None:
        assert self.sock is not None
        try:
            connection, _ = self.sock.accept()
            with connection:
                reader = connection.makefile("rwb")
                while True:
                    line = reader.readline()
                    if not line:
                        break
                    message = json.loads(line.decode("utf-8"))
                    self.received.append(message)
                    if "version" in message:
                        response: dict[str, Any] = {"return": "OK"}
                    elif message.get("command") == "reload-rules":
                        response = self.reload_response
                    elif message.get("command") == "ruleset-stats":
                        response = {"return": "OK", "message": self.stats_message}
                    else:
                        response = {"return": "NOK", "message": "unknown command"}
                    reader.write(json.dumps(response).encode("utf-8") + b"\n")
                    reader.flush()
                    if response.get("return") != "OK":
                        break
        except BaseException as exc:  # pragma: no cover - asserted by tests
            self.error = exc

    def __exit__(self, *args: object) -> None:
        if self.sock is not None:
            self.sock.close()
        if self.thread is not None:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                raise AssertionError("fake Suricata socket server did not stop")
        if self.error is not None:
            raise AssertionError(f"fake Suricata socket server failed: {self.error}")


def run_rulesctl(args: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = rulesctl.main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class RulesCtlTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rulesctl-test-")
        self.root = Path(self._temporary.name)
        self.package, self.reference, _ = fixture_bundle(self.root / "fixture-a")
        self.manager_root = self.root / "managed-rules"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def base_args(self) -> list[str]:
        return [
            "--root",
            str(self.manager_root),
            "--baseline",
            str(self.reference.baseline_path),
            "--policy",
            str(self.reference.policy_path),
            "--mapping",
            str(self.reference.mapping_path),
        ]

    def test_cli_install_status_verify_bind_and_rollback(self) -> None:
        second_package, second_reference, _ = fixture_bundle(
            self.root / "fixture-b", "et-open-test-b"
        )
        socket_a = self.root / "suricata-a.sock"
        with FakeSuricataSocket(socket_a) as server:
            code, stdout, stderr = run_rulesctl(
                [
                    "install",
                    *self.base_args(),
                    "--source",
                    str(self.package),
                    "--socket",
                    str(socket_a),
                ]
            )
        self.assertEqual(code, 0, stderr)
        installed = json.loads(stdout)
        self.assertEqual(installed["status"], "active")
        self.assertEqual(
            server.received,
            [
                {"version": "0.2"},
                {"command": "reload-rules"},
                {"command": "ruleset-stats"},
            ],
        )

        code, stdout, stderr = run_rulesctl(["status", *self.base_args()])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["status"], "active")

        code, stdout, stderr = run_rulesctl(["verify", *self.base_args(), "--current"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["scope"], "current")

        output = self.root / "bound-snapshot.json"
        code, stdout, stderr = run_rulesctl(
            ["bind", *self.base_args(), "--output", str(output)]
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(read_json(output)["ruleset_sha256"], installed["ruleset_sha256"])

        socket_b = self.root / "suricata-b.sock"
        with FakeSuricataSocket(socket_b):
            code, stdout, stderr = run_rulesctl(
                [
                    "install",
                    "--root",
                    str(self.manager_root),
                    "--baseline",
                    str(second_reference.baseline_path),
                    "--policy",
                    str(second_reference.policy_path),
                    "--mapping",
                    str(second_reference.mapping_path),
                    "--source",
                    str(second_package),
                    "--socket",
                    str(socket_b),
                ]
            )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            json.loads(stdout)["previous_ruleset_sha256"], installed["ruleset_sha256"]
        )

        socket_c = self.root / "suricata-c.sock"
        with FakeSuricataSocket(socket_c):
            code, stdout, stderr = run_rulesctl(
                [
                    "rollback",
                    "--root",
                    str(self.manager_root),
                    "--baseline",
                    str(second_reference.baseline_path),
                    "--policy",
                    str(second_reference.policy_path),
                    "--mapping",
                    str(second_reference.mapping_path),
                    "--socket",
                    str(socket_c),
                ]
            )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["ruleset_sha256"], installed["ruleset_sha256"])

    def test_cli_reports_reload_and_stats_failures_without_activating(self) -> None:
        socket_path = self.root / "suricata-nok.sock"
        with FakeSuricataSocket(
            socket_path,
            reload_response={"return": "NOK", "message": "reload refused"},
        ):
            code, stdout, stderr = run_rulesctl(
                [
                    "install",
                    *self.base_args(),
                    "--source",
                    str(self.package),
                    "--socket",
                    str(socket_path),
                ]
            )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("reload-rules failed", stderr)
        self.assertFalse(os.path.lexists(self.manager_root / "current"))

        wrong_socket = self.root / "suricata-stats.sock"
        with FakeSuricataSocket(
            wrong_socket,
            stats_message=[
                {"id": 0, "rules_loaded": 2, "rules_failed": 0, "rules_skipped": 0}
            ],
        ):
            code, stdout, stderr = run_rulesctl(
                [
                    "install",
                    *self.base_args(),
                    "--source",
                    str(self.package),
                    "--socket",
                    str(wrong_socket),
                ]
            )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("rules_loaded=2", stderr)
        self.assertFalse(os.path.lexists(self.manager_root / "current"))

    def test_cli_can_use_suricatasc_wrapper(self) -> None:
        socket_path = self.root / "dummy.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        listener.listen(1)
        try:
            executable = self.root / "fake-suricatasc"
            executable.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "cmd = sys.argv[sys.argv.index('-c') + 1]\n"
                "if cmd == 'reload-rules':\n"
                "    print(json.dumps({'return': 'OK'}))\n"
                "else:\n"
                "    print(json.dumps({'return': 'OK', 'message': ["
                "{'id': 0, 'rules_loaded': 4, 'rules_failed': 0, 'rules_skipped': 0}]}))\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            code, stdout, stderr = run_rulesctl(
                [
                    "install",
                    *self.base_args(),
                    "--source",
                    str(self.package),
                    "--socket",
                    str(socket_path),
                    "--suricatasc",
                    str(executable),
                ]
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(json.loads(stdout)["status"], "active")
        finally:
            listener.close()


if __name__ == "__main__":
    unittest.main()
