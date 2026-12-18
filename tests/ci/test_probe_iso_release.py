from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0"
TAG = f"probe-iso-v{VERSION}"
REF = f"refs/tags/{TAG}"
HEAD = "a" * 40
RUN_ID = 50271977474
RUN_ATTEMPT = 2
ARTIFACT_ID = 17216942202


def load_module(name: str, relative: str):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load {relative}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sums_text(entries: dict[str, bytes]) -> str:
    return "".join(
        f"{sha256_bytes(value)}  {name}\n" for name, value in sorted(entries.items())
    )


def make_source_archive(module) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    iso_name = f"xbits-probe-{VERSION}-amd64.iso"
    iso = b"synthetic probe iso bytes"
    iso_sha = sha256_bytes(iso)
    manifest = {
        "schema_version": 1,
        "product": "xbits-probe",
        "release_version": VERSION,
        "commit": HEAD,
        "builder": {
            "workflow": module.EXPECTED_SOURCE_WORKFLOW,
            "repository": module.EXPECTED_REPOSITORY,
            "commit": HEAD,
            "run_id": str(RUN_ID),
            "run_attempt": RUN_ATTEMPT,
            "run_url": f"https://github.com/{module.EXPECTED_REPOSITORY}/actions/runs/{RUN_ID}",
        },
        "iso": {
            "name": iso_name,
            "size_bytes": len(iso),
            "sha256": iso_sha,
            "sha256_file": iso_name + ".sha256",
        },
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    iso_sha_bytes = f"{iso_sha}  {iso_name}\n".encode()
    base_sums = sums_text(
        {
            iso_name: iso,
            iso_name + ".sha256": iso_sha_bytes,
            "probe-release-manifest.json": manifest_bytes,
        }
    ).encode()
    files = {
        iso_name: iso,
        iso_name + ".sha256": iso_sha_bytes,
        "probe-release-manifest.json": manifest_bytes,
        "SHA256SUMS": base_sums,
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    archive_bytes = buffer.getvalue()
    digest = "sha256:" + sha256_bytes(archive_bytes)
    run = {
        "id": RUN_ID,
        "run_attempt": RUN_ATTEMPT,
        "path": module.EXPECTED_SOURCE_WORKFLOW,
        "event": module.EXPECTED_SOURCE_EVENT,
        "head_sha": HEAD,
        "status": "completed",
        "conclusion": "success",
        "html_url": f"https://github.com/{module.EXPECTED_REPOSITORY}/actions/runs/{RUN_ID}",
        "created_at": "2026-12-18T01:02:03Z",
    }
    artifact = {
        "id": ARTIFACT_ID,
        "name": f"xbits-probe-iso-{VERSION}-amd64-{HEAD}",
        "size_in_bytes": len(archive_bytes),
        "digest": digest,
        "expired": False,
        "workflow_run": {"id": RUN_ID, "head_sha": HEAD},
    }
    return archive_bytes, run, artifact


class FakePrepareClient:
    def __init__(self, run: dict[str, Any], artifact: dict[str, Any], archive: bytes):
        self.run = run
        self.artifact = artifact
        self.archive = archive

    def get_json(self, path: str, *, allow_not_found: bool = False):
        if "/actions/runs?" in path:
            return {"workflow_runs": [self.run]}
        if "/artifacts?" in path:
            return {"artifacts": [] if self.artifact is None else [self.artifact]}
        raise AssertionError(f"unexpected path {path}")

    def download(self, path: str, destination: Path) -> None:
        if not path.endswith("/zip"):
            raise AssertionError(f"unexpected download {path}")
        destination.write_bytes(self.archive)


class FakePublishClient:
    def __init__(
        self,
        tag_target: str = HEAD,
        *,
        compare_status: str = "ahead",
        compare_ahead_by: int = 3,
        compare_behind_by: int = 0,
        compare_merge_base: str = HEAD,
    ):
        self.tag_target = tag_target
        self.compare_status = compare_status
        self.compare_ahead_by = compare_ahead_by
        self.compare_behind_by = compare_behind_by
        self.compare_merge_base = compare_merge_base
        self.release: dict[str, Any] | None = None
        self.assets: dict[str, dict[str, Any]] = {}
        self.next_asset_id = 100
        self.mutations = 0

    def get_json(self, path: str, *, allow_not_found: bool = False):
        if path == f"/repos/Cxiyuan/xbits-NTM/compare/{HEAD}...main":
            return {
                "status": self.compare_status,
                "ahead_by": self.compare_ahead_by,
                "behind_by": self.compare_behind_by,
                "merge_base_commit": {"sha": self.compare_merge_base},
            }
        if "/git/ref/tags/" in path:
            return {"ref": REF, "object": {"type": "commit", "sha": self.tag_target}}
        if "/releases/tags/" in path:
            return None if self.release is None else copy.deepcopy(self.release)
        if "/releases/" in path and "/assets?" in path:
            release_id = int(path.split("/releases/", 1)[1].split("/", 1)[0])
            if self.release is None or self.release.get("id") != release_id:
                raise AssertionError("asset listing for unknown release")
            return {"assets": [copy.deepcopy(value) for value in self.assets.values()]}
        raise AssertionError(f"unexpected path {path}")

    def send_json(self, method: str, path: str, value: dict[str, Any]):
        self.mutations += 1
        if method == "POST" and path.endswith("/releases"):
            if self.release is not None:
                raise AssertionError("release already exists")
            self.release = {
                "id": 7,
                "tag_name": value["tag_name"],
                "target_commitish": value["target_commitish"],
                "draft": value["draft"],
                "prerelease": value["prerelease"],
                "name": value["name"],
                "body": value["body"],
            }
            return copy.deepcopy(self.release)
        if method == "PATCH" and "/releases/" in path:
            if self.release is None:
                raise AssertionError("release missing")
            self.release.update(value)
            return copy.deepcopy(self.release)
        raise AssertionError(f"unexpected mutation {method} {path}")

    def delete(self, path: str) -> None:
        self.mutations += 1
        asset_id = int(path.rsplit("/", 1)[-1])
        names = [name for name, asset in self.assets.items() if asset["id"] == asset_id]
        if len(names) != 1:
            raise AssertionError(f"unknown asset id {asset_id}")
        del self.assets[names[0]]

    def upload_asset(self, repository: str, release_id: int, path: Path):
        if repository != "Cxiyuan/xbits-NTM" or self.release is None:
            raise AssertionError("bad upload target")
        if path.name in self.assets:
            raise AssertionError("duplicate upload")
        self.mutations += 1
        value = path.read_bytes()
        asset = {
            "id": self.next_asset_id,
            "name": path.name,
            "size": len(value),
            "digest": "sha256:" + sha256_bytes(value),
            "state": "uploaded",
        }
        self.next_asset_id += 1
        self.assets[path.name] = asset
        return copy.deepcopy(asset)


class PrepareReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module(
            "publish_probe_iso_release_prepare_tests",
            "scripts/ci/publish_probe_iso_release.py",
        )
        archive, run, artifact = make_source_archive(self.module)
        self.client = FakePrepareClient(run, artifact, archive)

    def test_prepare_builds_digest_bound_release_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.module.prepare_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                work_dir=root / "work",
                output_dir=root / "assets",
                client=self.client,
                expected_artifact_digest=self.client.artifact["digest"],
            )
            self.assertEqual(document["source"]["run_id"], RUN_ID)
            self.assertEqual(document["source"]["artifact_id"], ARTIFACT_ID)
            self.assertEqual(document["max_part_bytes"], self.module.MAX_PART_BYTES)
            self.assertEqual(len(document["parts"]), 1)
            assets = root / "assets"
            parts, _ = self.module.validate_prepared_assets(
                assets, version=VERSION, head_sha=HEAD
            )
            self.assertEqual(parts["parts"][0]["sequence"], 1)
            self.assertEqual(parts["parts"][0]["offset"], 0)
            sums = self.module.parse_sha256sums(assets / "SHA256SUMS")
            self.assertNotIn("SHA256SUMS", sums)
            self.assertIn(parts["parts"][0]["name"], sums)

    def test_split_uses_contiguous_offsets_and_nonempty_final_part(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            iso = root / f"xbits-probe-{VERSION}-amd64.iso"
            iso.write_bytes(b"abcdefghi")
            output = root / "parts"
            output.mkdir()
            parts = self.module.split_iso(
                iso, output, version=VERSION, max_part_bytes=4
            )
            self.assertEqual([part["size_bytes"] for part in parts], [4, 4, 1])
            self.assertEqual([part["offset"] for part in parts], [0, 4, 8])
            self.assertEqual(
                [part["name"] for part in parts],
                [
                    f"xbits-probe-{VERSION}-amd64.iso.part001",
                    f"xbits-probe-{VERSION}-amd64.iso.part002",
                    f"xbits-probe-{VERSION}-amd64.iso.part003",
                ],
            )

    def test_prepare_rejects_artifact_digest_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(
                self.module.ReleasePublisherError, "artifact digest"
            ):
                self.module.prepare_release(
                    repository=self.module.EXPECTED_REPOSITORY,
                    ref=REF,
                    head_sha=HEAD,
                    work_dir=Path(temporary) / "work",
                    output_dir=Path(temporary) / "assets",
                    client=self.client,
                    expected_artifact_digest="sha256:" + "b" * 64,
                )

    def test_prepare_rejects_run_head_or_tag_drift(self) -> None:
        self.client.run["head_sha"] = "b" * 40
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(
                self.module.ReleasePublisherError, "no successful"
            ):
                self.module.prepare_release(
                    repository=self.module.EXPECTED_REPOSITORY,
                    ref=REF,
                    head_sha=HEAD,
                    work_dir=Path(temporary) / "work",
                    output_dir=Path(temporary) / "assets",
                    client=self.client,
                )
        with self.assertRaisesRegex(
            self.module.ReleasePublisherError, "tag version"
        ):
            self.module.parse_release_ref("refs/tags/probe-iso-v../escape")

    def test_source_archive_rejects_extra_or_unsafe_members(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            good = root / "good.zip"
            good.write_bytes(self.client.archive)
            with zipfile.ZipFile(good, "a") as archive:
                archive.writestr("../../escape", b"x")
            with self.assertRaisesRegex(
                self.module.ReleasePublisherError, "file set mismatch|unsafe"
            ):
                self.module._safe_extract_source_artifact(
                    good, root / "extract", VERSION
                )

    def test_source_archive_rejects_duplicate_and_symlink_members(self) -> None:
        iso_name = f"xbits-probe-{VERSION}-amd64.iso"
        with zipfile.ZipFile(io.BytesIO(self.client.archive), "r") as source:
            members = [(info, source.read(info)) for info in source.infolist()]

        duplicate = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(duplicate, "w", compression=zipfile.ZIP_STORED) as target:
                for info, value in members:
                    target.writestr(info, value)
                target.writestr(members[0][0], b"duplicate")

        symlinked = io.BytesIO()
        with zipfile.ZipFile(symlinked, "w", compression=zipfile.ZIP_STORED) as target:
            for info, value in members:
                if info.filename == iso_name + ".sha256":
                    link = zipfile.ZipInfo(info.filename)
                    link.create_system = 3
                    link.external_attr = (stat.S_IFLNK | 0o777) << 16
                    target.writestr(link, iso_name.encode())
                else:
                    target.writestr(info, value)

        for label, payload in (
            ("duplicate", duplicate.getvalue()),
            ("symlink", symlinked.getvalue()),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                archive = root / "source.zip"
                archive.write_bytes(payload)
                with self.assertRaises(self.module.ReleasePublisherError):
                    self.module._safe_extract_source_artifact(
                        archive, root / "extract", VERSION
                    )

    def test_missing_or_wrong_source_artifact_fails_closed(self) -> None:
        run = self.client.run
        self.client.artifact["name"] = "unexpected-name.zip"
        with self.assertRaisesRegex(self.module.ReleasePublisherError, "exactly one artifact"):
            self.module.select_source_artifact(self.client, run, VERSION, HEAD)
        self.client.artifact = None
        with self.assertRaisesRegex(self.module.ReleasePublisherError, "exactly one artifact"):
            self.module.select_source_artifact(self.client, run, VERSION, HEAD)

    def test_parts_document_rejects_sequence_offset_size_and_name_drift(self) -> None:
        archive, run, artifact = make_source_archive(self.module)
        client = FakePrepareClient(run, artifact, archive)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.module.prepare_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                work_dir=root / "work",
                output_dir=root / "assets",
                client=client,
            )
        mutations = []
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["sequence"] = 2
        mutations.append(("sequence", mutated))
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["offset"] = 1
        mutations.append(("offset", mutated))
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["size_bytes"] += 1
        mutations.append(("size", mutated))
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["name"] = f"xbits-probe-{VERSION}-amd64.iso.part002"
        mutations.append(("name", mutated))
        for label, mutated in mutations:
            with self.subTest(label=label):
                with self.assertRaises(self.module.ReleasePublisherError):
                    self.module.validate_parts_document(
                        mutated, version=VERSION, head_sha=HEAD
                    )

    def test_parts_document_rejects_limit_extremes_and_source_drift(self) -> None:
        archive, run, artifact = make_source_archive(self.module)
        client = FakePrepareClient(run, artifact, archive)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = self.module.prepare_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                work_dir=root / "work",
                output_dir=root / "assets",
                client=client,
            )

        mutations = []
        mutated = copy.deepcopy(document)
        mutated["max_part_bytes"] = self.module.MAX_PART_BYTES - 1
        mutations.append(("non-fixed-limit", mutated))
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["size_bytes"] = self.module.MAX_PART_BYTES + 1
        mutations.append(("oversized-part", mutated))
        mutated = copy.deepcopy(document)
        mutated["parts"][0]["size_bytes"] = 0
        mutations.append(("empty-part", mutated))
        mutated = copy.deepcopy(document)
        mutated["source"]["artifact_name"] = "wrong.zip"
        mutations.append(("artifact-name", mutated))
        mutated = copy.deepcopy(document)
        mutated["source"]["head_sha"] = "b" * 40
        mutations.append(("source-head", mutated))
        for label, mutated in mutations:
            with self.subTest(label=label):
                with self.assertRaises(self.module.ReleasePublisherError):
                    self.module.validate_parts_document(
                        mutated, version=VERSION, head_sha=HEAD
                    )

    def test_fixed_part_limit_is_exactly_one_point_five_gib(self) -> None:
        self.assertEqual(self.module.MAX_PART_BYTES, 1_610_612_736)
        self.assertLess(self.module.MAX_PART_BYTES, 2 * 1024 * 1024 * 1024)
        self.assertEqual(self.module.MAX_PARTS, 6)
        self.assertGreaterEqual(
            self.module.MAX_PARTS * self.module.MAX_PART_BYTES,
            self.module.MAX_ISO_BYTES,
        )


class PublishReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module(
            "publish_probe_iso_release_publish_tests",
            "scripts/ci/publish_probe_iso_release.py",
        )
        archive, run, artifact = make_source_archive(self.module)
        self.prepare_client = FakePrepareClient(run, artifact, archive)
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.module.prepare_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            work_dir=self.root / "work",
            output_dir=self.root / "assets",
            client=self.prepare_client,
        )
        self.assets = self.root / "assets"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_publish_creates_finalizes_and_allows_exact_noop(self) -> None:
        client = FakePublishClient()
        release = self.module.publish_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            assets_dir=self.assets,
            client=client,
        )
        self.assertFalse(release["draft"])
        self.assertEqual(client.release["tag_name"], TAG)
        self.assertEqual(
            set(client.assets),
            set(self.module.parse_sha256sums(self.assets / "SHA256SUMS"))
            | {"SHA256SUMS"},
        )
        self.assertIn("`sequence`, which starts at 1", client.release["body"])
        self.assertIn("Each `offset` is a zero-based byte position", client.release["body"])
        self.assertIn("redownload the complete part", client.release["body"])
        client.mutations = 0
        same = self.module.publish_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            assets_dir=self.assets,
            client=client,
        )
        self.assertFalse(same["draft"])
        self.assertEqual(client.mutations, 0)

    def test_draft_retry_repairs_only_managed_assets(self) -> None:
        client = FakePublishClient()
        client.release = {
            "id": 7,
            "tag_name": TAG,
            "target_commitish": HEAD,
            "draft": True,
            "prerelease": False,
            "name": TAG,
            "body": "stale draft",
        }
        first = sorted(self.module.parse_sha256sums(self.assets / "SHA256SUMS"))[0]
        client.assets[first] = {
            "id": 99,
            "name": first,
            "size": 1,
            "digest": "sha256:" + "0" * 64,
            "state": "uploaded",
        }
        release = self.module.publish_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            assets_dir=self.assets,
            client=client,
        )
        self.assertFalse(release["draft"])
        self.assertEqual(client.assets[first]["size"], (self.assets / first).stat().st_size)

    def test_published_release_mismatch_fails_without_mutation(self) -> None:
        client = FakePublishClient()
        self.module.publish_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            assets_dir=self.assets,
            client=client,
        )
        first = next(iter(client.assets))
        client.assets[first]["digest"] = "sha256:" + "0" * 64
        client.mutations = 0
        with self.assertRaisesRegex(
            self.module.ReleasePublisherError, "asset digest mismatch"
        ):
            self.module.publish_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                assets_dir=self.assets,
                client=client,
            )
        self.assertEqual(client.mutations, 0)

    def test_publish_requires_the_tag_commit_to_be_on_main(self) -> None:
        cases = {
            "behind": {
                "compare_status": "behind",
                "compare_ahead_by": 0,
                "compare_behind_by": 2,
            },
            "diverged": {
                "compare_status": "diverged",
                "compare_ahead_by": 1,
                "compare_behind_by": 1,
            },
            "bad-ahead-count": {
                "compare_status": "ahead",
                "compare_ahead_by": 0,
                "compare_behind_by": 0,
            },
            "bad-identical-count": {
                "compare_status": "identical",
                "compare_ahead_by": 1,
                "compare_behind_by": 0,
            },
            "bad-merge-base": {"compare_merge_base": "b" * 40},
        }
        for label, options in cases.items():
            with self.subTest(label=label):
                client = FakePublishClient(**options)
                with self.assertRaises(self.module.ReleasePublisherError):
                    self.module.publish_release(
                        repository=self.module.EXPECTED_REPOSITORY,
                        ref=REF,
                        head_sha=HEAD,
                        assets_dir=self.assets,
                        client=client,
                    )
                self.assertEqual(client.mutations, 0)
                self.assertIsNone(client.release)

        identical = FakePublishClient(
            compare_status="identical",
            compare_ahead_by=0,
            compare_behind_by=0,
        )
        release = self.module.publish_release(
            repository=self.module.EXPECTED_REPOSITORY,
            ref=REF,
            head_sha=HEAD,
            assets_dir=self.assets,
            client=identical,
        )
        self.assertFalse(release["draft"])

    def test_tag_move_and_unmanaged_draft_asset_fail_closed(self) -> None:
        moved = FakePublishClient(tag_target="b" * 40)
        with self.assertRaisesRegex(
            self.module.ReleasePublisherError, "tag target"
        ):
            self.module.publish_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                assets_dir=self.assets,
                client=moved,
            )
        extra = FakePublishClient()
        extra.release = {
            "id": 7,
            "tag_name": TAG,
            "target_commitish": HEAD,
            "draft": True,
            "prerelease": False,
            "name": TAG,
            "body": "draft",
        }
        extra.assets["foreign.txt"] = {
            "id": 55,
            "name": "foreign.txt",
            "size": 1,
            "digest": "sha256:" + "1" * 64,
            "state": "uploaded",
        }
        with self.assertRaisesRegex(
            self.module.ReleasePublisherError, "unmanaged assets"
        ):
            self.module.publish_release(
                repository=self.module.EXPECTED_REPOSITORY,
                ref=REF,
                head_sha=HEAD,
                assets_dir=self.assets,
                client=extra,
            )


class ProbeReleaseWorkflowPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_module(
            "repo_health_probe_release_tests", "scripts/ci/repo_health.py"
        )
        self.workflows = self.rh.load_workflows()
        self.workflow = self.workflows[self.rh.PROBE_ISO_RELEASE_WORKFLOW]

    def assert_rejected(self, workflows: dict[Path, dict]) -> None:
        caught = False
        for check in (
            self.rh.check_probe_iso_release_workflow,
            self.rh.check_global_workflow_permissions,
            self.rh.check_no_fake_build_release,
        ):
            try:
                check(workflows)
            except AssertionError:
                caught = True
        self.assertTrue(caught)

    def test_actual_publisher_is_accepted(self) -> None:
        self.assertIn(
            "push-tag-only",
            self.rh.check_probe_iso_release_workflow(self.workflows),
        )
        self.assertIn(
            "only probe-iso-release.yml:publish has write permission",
            self.rh.check_global_workflow_permissions(self.workflows),
        )
        self.assertIn(
            "no fake ISO build/release jobs",
            self.rh.check_no_fake_build_release(self.workflows),
        )

    def test_duplicate_workflow_keys_are_rejected(self) -> None:
        source = self.rh.PROBE_ISO_RELEASE_WORKFLOW.read_text(encoding="utf-8")
        source = source.replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: read\n  contents: write\n",
            1,
        )
        with self.assertRaisesRegex(AssertionError, "duplicate key 'contents'"):
            self.rh.parse_workflow_text(source, "probe-iso-release.yml")

    def test_trigger_permission_and_secret_mutations_are_rejected(self) -> None:
        mutations = []

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["on"]["pull_request"] = {}
        mutations.append(("pull-request", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["on"]["push"]["branches"] = ["main"]
        mutations.append(("branch-push", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["on"]["push"]["tags"] = ["probe-iso-*"]
        mutations.append(("tag-pattern", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["permissions"] = {"contents": "write"}
        mutations.append(("workflow-write", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow.pop("permissions")
        mutations.append(("missing-workflow-permissions", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["permissions"] = {"contents": "read", "actions": "read"}
        mutations.append(("workflow-extra-permissions", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["prepare"]["permissions"]["contents"] = "write"
        mutations.append(("prepare-write", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["permissions"] = {"contents": "read"}
        mutations.append(("publish-read", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["permissions"]["actions"] = "read"
        mutations.append(("publish-actions-read", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["permissions"]["packages"] = "write"
        mutations.append(("packages-write", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["permissions"]["id-token"] = "write"
        mutations.append(("id-token-write", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["steps"][3]["run"] += "\necho ${{ secrets.GITHUB_TOKEN }}"
        mutations.append(("secret", mutated))

        for label, workflows in mutations:
            with self.subTest(label=label):
                self.assert_rejected(workflows)

    def test_action_download_and_execution_bypasses_are_rejected(self) -> None:
        mutations = []

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["prepare"]["steps"][0]["uses"] = "actions/checkout@main"
        mutations.append(("unpinned", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["prepare"]["steps"][3]["uses"] = "softprops/action-gh-release@v2"
        mutations.append(("release-action", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["steps"][2]["with"]["github-token"] = "${{ github.token }}"
        mutations.append(("cross-run-token", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["steps"][2]["with"]["run-id"] = "123"
        mutations.append(("cross-run-id", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["if"] = "false"
        mutations.append(("job-if", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["continue-on-error"] = "true"
        mutations.append(("job-continue", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["steps"][3]["continue-on-error"] = "true"
        mutations.append(("step-continue", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["publish"]["steps"][3]["run"] += "\n|| true"
        mutations.append(("command-drift", mutated))

        for label, workflows in mutations:
            with self.subTest(label=label):
                self.assert_rejected(workflows)

    def test_second_write_job_and_extra_job_are_rejected(self) -> None:
        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["prepare"]["permissions"]["contents"] = "write"
        workflow["jobs"]["prepare"]["permissions"].pop("actions")
        self.assert_rejected(mutated)

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]
        workflow["jobs"]["extra"] = copy.deepcopy(workflow["jobs"]["publish"])
        self.assert_rejected(mutated)

    def test_write_all_and_disk_cleanup_drift_are_rejected(self) -> None:
        mutations = []

        mutated = copy.deepcopy(self.workflows)
        mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]["permissions"] = "write-all"
        mutations.append(("write-all", mutated))

        mutated = copy.deepcopy(self.workflows)
        ci_job = next(iter(mutated[self.rh.CI_WORKFLOW]["jobs"].values()))
        ci_job["permissions"] = {"contents": "write"}
        mutations.append(("other-workflow-write", mutated))

        mutated = copy.deepcopy(self.workflows)
        prepare_command = mutated[self.rh.PROBE_ISO_RELEASE_WORKFLOW]["jobs"]["prepare"]["steps"][2]
        prepare_command["run"] = prepare_command["run"].replace(
            "sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc \\\n"
            "  /opt/hostedtoolcache/CodeQL /usr/local/share/boost\n",
            "",
        )
        mutations.append(("missing-disk-cleanup", mutated))

        for label, workflows in mutations:
            with self.subTest(label=label):
                self.assert_rejected(workflows)


if __name__ == "__main__":
    unittest.main()
