from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

from .support import read_json, write_json
from .test_release_tools import build_oci_archive

import oci_metadata
from publish_image import (
    PUBLISH_MANIFEST_NAME,
    PUBLISH_MANIFEST_SCHEMA,
    SHA256SUMS_NAME,
    compute_trace_tag,
    is_explicit_missing_tag,
    publish_image,
)
from ruleset_common import RulesetError, sha256_file


SOURCE_COMMIT = "1" * 40
GITHUB_EVENT_SHA = "2" * 40
RULESET_SHA256 = "a" * 64
RULESET_VERSION = "et-open-synthetic-v1"
REPOSITORY = "ghcr.io/cxiyuan/xbits-ntm-suricata-rules"
ARCHIVE_FILENAME = "xbits-suricata-rules-linux-amd64.tar"
TOKEN = "test-secret-token-value"


def _hex_manifest(data: bytes) -> str:
    return data.hex()


def _different_manifest() -> bytes:
    return json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": oci_metadata.OCI_MANIFEST_TYPE,
            "config": {"digest": "sha256:" + "0" * 64, "size": 1},
            "layers": [],
        },
        sort_keys=True,
    ).encode("utf-8")


class PublishImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-publish-test-")
        self.root = Path(self._temporary.name)
        self.artifact_dir = self.root / "artifact"
        self.artifact_dir.mkdir()
        archive, release = build_oci_archive(
            self.artifact_dir,
            source_commit=SOURCE_COMMIT,
            github_event_sha=GITHUB_EVENT_SHA,
            ruleset_sha256=RULESET_SHA256,
            version_label=RULESET_VERSION,
        )
        self.archive_path = self.artifact_dir / ARCHIVE_FILENAME
        archive.rename(self.archive_path)
        self.release_path = release
        self.build_manifest_path = self.artifact_dir / "build-manifest.json"
        with contextlib.redirect_stdout(io.StringIO()):
            code = oci_metadata.main(
                [
                    "--oci-archive",
                    str(self.archive_path),
                    "--release-manifest",
                    str(self.release_path),
                    "--source-commit",
                    SOURCE_COMMIT,
                    "--github-event-sha",
                    GITHUB_EVENT_SHA,
                    "--output",
                    str(self.build_manifest_path),
                ]
            )
        if code != 0:
            raise AssertionError("failed to create build manifest fixture")
        self.build_manifest = read_json(self.build_manifest_path)
        self.expected_digest = self.build_manifest["image"]["root_descriptor_digest"]
        with tarfile.open(self.archive_path, mode="r:") as archive_handle:
            index = json.loads(archive_handle.extractfile("index.json").read())
            root_digest = index["manifests"][0]["digest"]
            root_blob = archive_handle.extractfile(
                f"blobs/sha256/{root_digest[7:]}"
            ).read()
        self.assertTrue(root_blob)
        self.assertEqual("sha256:" + hashlib.sha256(root_blob).hexdigest(), self.expected_digest)
        self.expected_manifest_hex = _hex_manifest(root_blob)
        self.different_manifest_hex = _hex_manifest(_different_manifest())
        self.publish_dir = self.root / "publish"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def trace_tag(self) -> str:
        return compute_trace_tag(RULESET_VERSION, SOURCE_COMMIT, "49558026721", "1")

    def write_fake_skopeo(self, state: dict[str, Any]) -> tuple[Path, Path, Path]:
        state_path = self.root / "skopeo-state.json"
        log_path = self.root / "skopeo-log.json"
        script_path = self.root / "fake-skopeo"
        if log_path.exists():
            log_path.unlink()
        write_json(state_path, state)
        script_path.write_text(
            "#!/usr/bin/env python3\n"
            "import json\n"
            "import os\n"
            "import sys\n"
            "from pathlib import Path\n"
            f"STATE = Path({str(state_path)!r})\n"
            f"LOG = Path({str(log_path)!r})\n"
            "state = json.loads(STATE.read_text(encoding='utf-8'))\n"
            "argv = sys.argv[1:]\n"
            "log = json.loads(LOG.read_text(encoding='utf-8')) if LOG.exists() else []\n"
            "entry = {'argv': argv, 'auth_file': os.environ.get('REGISTRY_AUTH_FILE')}\n"
            "if argv and argv[0] == 'login':\n"
            "    token = sys.stdin.read()\n"
            "    entry['stdin_len'] = len(token)\n"
            "log.append(entry)\n"
            "LOG.write_text(json.dumps(log), encoding='utf-8')\n"
            "if argv and argv[0] == 'login':\n"
            "    if state.get('login_error'):\n"
            "        print(state['login_error'], file=sys.stderr)\n"
            "        raise SystemExit(1)\n"
            "    raise SystemExit(0)\n"
            "if len(argv) >= 3 and argv[0] == 'inspect' and argv[1] == '--raw':\n"
            "    ref = argv[2].removeprefix('docker://')\n"
            "    tags = state.get('tags', {})\n"
            "    if ref in tags:\n"
            "        sys.stdout.buffer.write(bytes.fromhex(tags[ref]))\n"
            "        raise SystemExit(0)\n"
            "    print(state.get('inspect_error', 'reading manifest: manifest unknown'), file=sys.stderr)\n"
            "    raise SystemExit(1)\n"
            "if argv and argv[0] == 'copy':\n"
            "    if state.get('copy_error'):\n"
            "        print(state['copy_error'], file=sys.stderr)\n"
            "        raise SystemExit(1)\n"
            "    dest = argv[-1].removeprefix('docker://')\n"
            "    tags = state.setdefault('tags', {})\n"
            "    tags[dest] = state.get('post_copy_hex', state['manifest_hex'])\n"
            "    STATE.write_text(json.dumps(state), encoding='utf-8')\n"
            "    raise SystemExit(0)\n"
            "print('unexpected fake skopeo args: ' + repr(argv), file=sys.stderr)\n"
            "raise SystemExit(2)\n",
            encoding="utf-8",
        )
        script_path.chmod(0o755)
        return script_path, state_path, log_path

    def base_state(self, **overrides: Any) -> dict[str, Any]:
        state: dict[str, Any] = {
            "manifest_hex": self.expected_manifest_hex,
            "tags": {},
        }
        state.update(overrides)
        return state

    def invoke(
        self,
        skopeo: Path,
        *,
        source_commit: str = SOURCE_COMMIT,
        github_event_sha: str = GITHUB_EVENT_SHA,
        repository: str = REPOSITORY,
        token: str = TOKEN,
    ) -> dict[str, Any]:
        return publish_image(
            self.build_manifest_path,
            source_commit=source_commit,
            github_event_sha=github_event_sha,
            repository=repository,
            actor="Cxiyuan",
            run_id="49558026721",
            run_attempt="1",
            token=token,
            publish_dir=self.publish_dir,
            skopeo=str(skopeo),
        )

    def read_log(self, log_path: Path) -> list[dict[str, Any]]:
        return json.loads(log_path.read_text(encoding="utf-8"))

    def test_publish_missing_tag_copies_and_records_digest_identity(self) -> None:
        skopeo, _, log_path = self.write_fake_skopeo(self.base_state())
        result = self.invoke(skopeo)
        expected_tag = self.trace_tag()
        self.assertEqual(result["schema"], PUBLISH_MANIFEST_SCHEMA)
        self.assertEqual(result["identity"], "oci_digest")
        self.assertEqual(
            result["immutable_image_ref"], f"{REPOSITORY}@{self.expected_digest}"
        )
        self.assertEqual(result["tagged_image_ref"], f"{REPOSITORY}:{expected_tag}")
        self.assertEqual(result["expected_digest"], self.expected_digest)
        self.assertEqual(result["published_digest"], self.expected_digest)
        self.assertTrue(result["registry_digest_verified"])
        self.assertTrue(result["pushed"])
        self.assertEqual(result["source_commit"], SOURCE_COMMIT)
        self.assertEqual(result["github_event_sha"], GITHUB_EVENT_SHA)
        self.assertEqual(result["run_id"], "49558026721")
        self.assertEqual(result["run_attempt"], "1")
        self.assertEqual(result["oci_archive_sha256"], sha256_file(self.archive_path))
        self.assertEqual(
            result["build_manifest_sha256"], sha256_file(self.build_manifest_path)
        )

        manifest_path = self.publish_dir / PUBLISH_MANIFEST_NAME
        sums_path = self.publish_dir / SHA256SUMS_NAME
        self.assertEqual(read_json(manifest_path), result)
        self.assertEqual(
            sums_path.read_text(encoding="utf-8"),
            f"{sha256_file(manifest_path)}  {PUBLISH_MANIFEST_NAME}\n",
        )

        log = self.read_log(log_path)
        self.assertEqual([entry["argv"][0] for entry in log], ["login", "inspect", "copy", "inspect"])
        for entry in log:
            self.assertTrue(entry["auth_file"])
        self.assertGreater(log[0]["stdin_len"], 0)
        copy_argv = log[2]["argv"]
        self.assertEqual(copy_argv[:1], ["copy"])
        self.assertEqual(
            copy_argv[1:6],
            ["--format", "oci", "--multi-arch", "all", "--preserve-digests"],
        )
        self.assertTrue(copy_argv[-2].startswith("oci-archive:"))
        self.assertTrue(copy_argv[-2].endswith(f":local-{SOURCE_COMMIT}"))
        self.assertEqual(copy_argv[-1], f"docker://{result['tagged_image_ref']}")
        self.assertNotIn(TOKEN, log_path.read_text(encoding="utf-8"))
        self.assertNotIn(TOKEN, manifest_path.read_text(encoding="utf-8"))

    def test_publish_accepts_explicit_404_as_missing_tag(self) -> None:
        skopeo, _, log_path = self.write_fake_skopeo(
            self.base_state(inspect_error="HTTP 404: Not Found")
        )
        result = self.invoke(skopeo)
        self.assertTrue(result["pushed"])
        self.assertEqual(
            [entry["argv"][0] for entry in self.read_log(log_path)],
            ["login", "inspect", "copy", "inspect"],
        )

    def test_publish_aborts_on_ambiguous_inspect_errors_without_copy(self) -> None:
        cases = {
            "unauthorized": "unauthorized: authentication required",
            "denied": "denied: permission_denied",
            "network": "dial tcp 140.82.114.33:443: i/o timeout",
            "tls": "tls: failed to verify certificate: x509: certificate signed by unknown authority",
            "generic": "exit status 1",
        }
        for name, error_text in cases.items():
            with self.subTest(name=name):
                skopeo, _, log_path = self.write_fake_skopeo(
                    self.base_state(inspect_error=error_text)
                )
                with self.assertRaisesRegex(
                    RulesetError, "cannot determine registry tag state|refusing to publish"
                ):
                    self.invoke(skopeo)
                self.assertEqual(
                    [entry["argv"][0] for entry in self.read_log(log_path)],
                    ["login", "inspect"],
                )
                self.assertFalse((self.publish_dir / PUBLISH_MANIFEST_NAME).exists())

    def test_publish_existing_matching_tag_is_idempotent(self) -> None:
        tagged_ref = f"{REPOSITORY}:{self.trace_tag()}"
        skopeo, _, log_path = self.write_fake_skopeo(
            self.base_state(tags={tagged_ref: self.expected_manifest_hex})
        )
        result = self.invoke(skopeo)
        self.assertFalse(result["pushed"])
        self.assertEqual(result["published_digest"], self.expected_digest)
        self.assertEqual(
            [entry["argv"][0] for entry in self.read_log(log_path)],
            ["login", "inspect"],
        )

    def test_publish_existing_different_digest_refuses_overwrite(self) -> None:
        tagged_ref = f"{REPOSITORY}:{self.trace_tag()}"
        skopeo, _, log_path = self.write_fake_skopeo(
            self.base_state(tags={tagged_ref: self.different_manifest_hex})
        )
        with self.assertRaisesRegex(RulesetError, "refusing overwrite"):
            self.invoke(skopeo)
        self.assertEqual(
            [entry["argv"][0] for entry in self.read_log(log_path)],
            ["login", "inspect"],
        )
        self.assertFalse((self.publish_dir / PUBLISH_MANIFEST_NAME).exists())

    def test_publish_fails_when_registry_digest_differs_after_copy(self) -> None:
        skopeo, _, log_path = self.write_fake_skopeo(
            self.base_state(post_copy_hex=self.different_manifest_hex)
        )
        with self.assertRaisesRegex(RulesetError, "does not match expected"):
            self.invoke(skopeo)
        self.assertEqual(
            [entry["argv"][0] for entry in self.read_log(log_path)],
            ["login", "inspect", "copy", "inspect"],
        )
        self.assertFalse((self.publish_dir / PUBLISH_MANIFEST_NAME).exists())

    def test_publish_rejects_source_drift_repository_and_archive_tampering(self) -> None:
        skopeo, _, log_path = self.write_fake_skopeo(self.base_state())
        with self.assertRaisesRegex(RulesetError, "source_commit does not match"):
            self.invoke(skopeo, source_commit="3" * 40)
        with self.assertRaisesRegex(RulesetError, "github_event_sha does not match"):
            self.invoke(skopeo, github_event_sha="4" * 40)
        for repository in (
            "docker.io/cxiyuan/xbits-ntm-suricata-rules",
            "ghcr.io/Cxiyuan/xbits-ntm-suricata-rules",
            "ghcr.io/cxiyuan",
            "ghcr.io/cxiyuan/../escape",
        ):
            with self.subTest(repository=repository):
                with self.assertRaisesRegex(RulesetError, "ghcr.io"):
                    self.invoke(skopeo, repository=repository)
        self.assertFalse(log_path.exists())

        original = self.archive_path.read_bytes()
        tampered = bytearray(original)
        tampered[len(tampered) // 2] ^= 0xFF
        self.archive_path.write_bytes(bytes(tampered))
        with self.assertRaisesRegex(RulesetError, "sha256 mismatch"):
            self.invoke(skopeo)
        self.assertFalse(log_path.exists())

    def test_publish_rejects_missing_or_symlinked_archive(self) -> None:
        outside = self.root / "outside.tar"
        self.archive_path.rename(outside)
        os.symlink(outside, self.archive_path)
        skopeo, _, log_path = self.write_fake_skopeo(self.base_state())
        with self.assertRaisesRegex(RulesetError, "regular file"):
            self.invoke(skopeo)
        self.assertFalse(log_path.exists())

    def test_compute_trace_tag_binds_full_source_commit_and_run_attempt(self) -> None:
        tag = compute_trace_tag(RULESET_VERSION, SOURCE_COMMIT, "12345", "2")
        self.assertIn(SOURCE_COMMIT, tag)
        self.assertTrue(tag.endswith("-r12345-2"))
        self.assertLessEqual(len(tag), 128)

        long_version = "v" * 120
        long_tag = compute_trace_tag(long_version, SOURCE_COMMIT, "12345", "2")
        self.assertLessEqual(len(long_tag), 128)
        self.assertIn(SOURCE_COMMIT, long_tag)
        self.assertEqual(len(long_tag), 128)

        for kwargs in (
            {"ruleset_version": "bad version"},
            {"source_commit": "A" * 40},
            {"run_id": "0"},
            {"run_attempt": "x"},
        ):
            with self.subTest(kwargs=kwargs):
                args = {
                    "ruleset_version": RULESET_VERSION,
                    "source_commit": SOURCE_COMMIT,
                    "run_id": "12345",
                    "run_attempt": "1",
                }
                args.update(kwargs)
                with self.assertRaises(RulesetError):
                    compute_trace_tag(**args)

    def test_explicit_missing_tag_classifier(self) -> None:
        missing = (
            "reading manifest latest in owner/repo: manifest unknown",
            "MANIFEST_UNKNOWN: manifest not found",
            "HTTP 404: Not Found",
            "status code: 404",
            "response status=404",
            "404 Not Found",
        )
        ambiguous = (
            "",
            "unauthorized: authentication required",
            "denied: denied",
            "permission_denied",
            "dial tcp 1.2.3.4:443: connection refused",
            "i/o timeout",
            "tls: failed to verify certificate",
            "unexpected EOF",
            "HTTP 503 Service Unavailable",
            "exit status 1",
            "connection refused (HTTP 404 proxy)",
            "404",
        )
        for text in missing:
            with self.subTest(missing=text):
                self.assertTrue(is_explicit_missing_tag(text))
        for text in ambiguous:
            with self.subTest(ambiguous=text):
                self.assertFalse(is_explicit_missing_tag(text))


if __name__ == "__main__":
    unittest.main()
