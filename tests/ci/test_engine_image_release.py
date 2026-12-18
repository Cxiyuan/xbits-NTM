from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load_release_module():
    path = ROOT / "scripts" / "ci" / "release_engine_image.py"
    spec = importlib.util.spec_from_file_location("release_engine_image_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load release_engine_image.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def add_bytes(archive: tarfile.TarFile, name: str, value: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(value)
    archive.addfile(info, io.BytesIO(value))


def descriptor(value: bytes, media_type: str, extra: dict | None = None) -> dict:
    item = {
        "mediaType": media_type,
        "digest": "sha256:" + hashlib.sha256(value).hexdigest(),
        "size": len(value),
    }
    if extra:
        item.update(extra)
    return item


def make_oci_archive(path: Path) -> tuple[str, str, str]:
    layer = b"layer-content"
    config_value = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Labels": {
                "org.opencontainers.image.title": "xbits-suricata",
                "org.opencontainers.image.version": "8.0.8",
            }
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "1" * 64]},
    }
    config = json.dumps(config_value, sort_keys=True).encode()
    layer_descriptor = descriptor(
        layer, "application/vnd.oci.image.layer.v1.tar+gzip"
    )
    manifest_value = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": descriptor(config, "application/vnd.oci.image.config.v1+json"),
        "layers": [layer_descriptor],
    }
    manifest = json.dumps(manifest_value, sort_keys=True).encode()
    index_value = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            descriptor(
                manifest,
                "application/vnd.oci.image.manifest.v1+json",
                {"platform": {"os": "linux", "architecture": "amd64"}},
            )
        ],
    }
    index = json.dumps(index_value, sort_keys=True).encode()
    with tarfile.open(path, "w") as archive:
        add_bytes(archive, "index.json", index)
        add_bytes(
            archive,
            "blobs/sha256/" + hashlib.sha256(config).hexdigest(),
            config,
        )
        add_bytes(
            archive,
            "blobs/sha256/" + hashlib.sha256(layer).hexdigest(),
            layer,
        )
        add_bytes(
            archive,
            "blobs/sha256/" + hashlib.sha256(manifest).hexdigest(),
            manifest,
        )
    return (
        "sha256:" + hashlib.sha256(index).hexdigest(),
        "sha256:" + hashlib.sha256(manifest).hexdigest(),
        "sha256:" + hashlib.sha256(config).hexdigest(),
    )


def make_release_record(
    release_dir: Path,
    module,
    engine: str,
    version: str,
    commit: str,
) -> None:
    release_dir.mkdir(parents=True)
    artifact = release_dir / f"{engine}.oci.tar"
    artifact.write_bytes((engine + "-archive").encode())
    runtime = release_dir / f"{engine}-runtime.json"
    runtime.write_text("{}\n", encoding="utf-8")
    deb = release_dir / f"{engine}-deb.txt"
    deb.write_text("pkg\n" * 20, encoding="utf-8")
    artifacts = [
        {
            "name": path.name,
            "sha256": module.sha256_file(path),
            "size_bytes": path.stat().st_size,
        }
        for path in (artifact, runtime, deb)
    ]
    document = {
        "schema_version": module.SCHEMA_VERSION,
        "status": "pass",
        "artifact_name": f"xbits-engine-{engine}-{version}-linux-amd64-{commit}",
        "engine": engine,
        "version": version,
        "platform": {"os": "linux", "architecture": "amd64"},
        "source": {
            "repository": f"example/{engine}",
            "revision": "2" * 40,
            "tree": "3" * 40,
            "url": f"https://example.invalid/{engine}.tar.gz",
            "sha256": "4" * 64,
        },
        "build": {
            "source": "github_actions",
            "repository": "Cxiyuan/xbits-NTM",
            "workflow_ref": "Cxiyuan/xbits-NTM/.github/workflows/engine-images.yml@refs/pull/1/merge",
            "event_name": "pull_request",
            "ref": "refs/pull/1/merge",
            "head_sha": commit,
            "run_id": "123",
            "run_attempt": 2,
            "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
        },
        "image": {
            "tag": f"xbits-{engine}:{version}-{commit}",
            "image_id": "sha256:" + "5" * 64,
            "manifest_digest": "sha256:" + "6" * 64,
            "config_digest": "sha256:" + "5" * 64,
            "oci_index_digest": "sha256:" + "7" * 64,
            "rootfs_diff_ids": [],
            "layers": [],
        },
        "runtime_inventory": {
            "file": runtime.name,
            "sha256": module.sha256_file(runtime),
            "file_count": 1,
            "tree_digest": "sha256:" + "8" * 64,
        },
        "debian_packages": {
            "file": deb.name,
            "sha256": module.sha256_file(deb),
            "package_count": 20,
        },
        "artifacts": artifacts,
    }
    (release_dir / "image-release.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


class EngineImageReleaseEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_release_module()

    def test_oci_layout_digests_are_derived_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "image.oci.tar"
            expected = make_oci_archive(archive)
            result = self.module.inspect_oci_layout(archive)
            archive_sha256 = self.module.sha256_file(archive)
        self.assertEqual(result["oci_index_digest"], expected[0])
        self.assertEqual(result["manifest_digest"], expected[1])
        self.assertEqual(result["config_digest"], expected[2])
        self.assertEqual(result["archive_sha256"], archive_sha256)
        self.assertEqual(len(result["layers"]), 1)
        self.assertEqual(result["platform"], {"os": "linux", "architecture": "amd64"})

    def test_oci_layout_rejects_digest_or_size_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "image.oci.tar"
            make_oci_archive(archive)
            with tarfile.open(archive, "r") as source:
                entries = {
                    member.name: source.extractfile(member).read()
                    for member in source.getmembers()
                    if member.isfile()
                }
            index = json.loads(entries["index.json"])
            index["manifests"][0]["size"] += 1
            entries["index.json"] = json.dumps(index, sort_keys=True).encode()
            with tarfile.open(archive, "w") as target:
                for name, value in entries.items():
                    add_bytes(target, name, value)
            with self.assertRaisesRegex(self.module.ReleaseEvidenceError, "size mismatch"):
                self.module.inspect_oci_layout(archive)

    def test_runtime_member_name_rejects_traversal_and_absolute_paths(self) -> None:
        self.assertEqual(self.module._normalize_member_name("./usr/bin/tool"), "usr/bin/tool")
        for value in ("../escape", "/absolute", "usr/../../escape"):
            with self.subTest(value=value):
                with self.assertRaises(self.module.ReleaseEvidenceError):
                    self.module._normalize_member_name(value)

    def test_aggregate_requires_all_three_artifacts_and_verifies_hashes(self) -> None:
        commit = "a" * 40
        environments = {
            "GITHUB_SERVER_URL": "https://github.com",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            incoming = root / "incoming"
            for engine, version in self.module.ENGINES.items():
                make_release_record(incoming / engine, self.module, engine, version, commit)
            output = root / "output"
            with mock.patch.dict(os.environ, environments, clear=False):
                images_path = self.module.aggregate_release_dirs(incoming, output, commit)
            document = json.loads(images_path.read_text(encoding="utf-8"))
            self.assertFalse(document["local_only"])
            self.assertEqual(
                [item["engine"] for item in document["images"]],
                ["ndpi", "suricata", "zeek"],
            )
            self.assertEqual(
                images_path.read_bytes(),
                (output / "images-actions.json").read_bytes(),
            )
            preflight = json.loads(
                (output / "engine-images.json").read_text(encoding="utf-8")
            )
            self.assertFalse(preflight["local_only"])
            self.assertEqual("github_actions", preflight["evidence_source"])
            self.assertEqual(
                {"ndpi", "suricata", "zeek"},
                {item["engine"] for item in preflight["images"]},
            )
            self.assertEqual(
                sorted(
                    {
                        "images.json",
                        "images-actions.json",
                        "engine-images.json",
                    }
                ),
                sorted(
                    line.split()[-1]
                    for line in (output / "SHA256SUMS")
                    .read_text(encoding="utf-8")
                    .splitlines()
                ),
            )
            for item in preflight["images"]:
                tag = item["image"]
                self.assertEqual({tag: item["image_id"]}, item["tags"])

            changed = incoming / "zeek" / "zeek.oci.tar"
            changed.write_bytes(b"tampered")
            with self.assertRaisesRegex(self.module.ReleaseEvidenceError, "size changed|digest changed"):
                self.module.aggregate_release_dirs(incoming, root / "bad", commit)

    def test_aggregate_rejects_missing_engine_and_mixed_workflow_runs(self) -> None:
        commit = "b" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            incoming = root / "incoming"
            make_release_record(
                incoming / "suricata",
                self.module,
                "suricata",
                "8.0.8",
                commit,
            )
            with self.assertRaisesRegex(self.module.ReleaseEvidenceError, "missing engine"):
                self.module.aggregate_release_dirs(incoming, root / "missing", commit)

            for engine, version in (("zeek", "9.0.2"), ("ndpi", "6.0.0")):
                make_release_record(incoming / engine, self.module, engine, version, commit)
            record_path = incoming / "zeek" / "image-release.json"
            record = json.loads(record_path.read_text(encoding="utf-8"))
            record["build"]["run_id"] = "999"
            record_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(self.module.ReleaseEvidenceError, "multiple workflow runs"):
                self.module.aggregate_release_dirs(incoming, root / "mixed", commit)

    def test_preflight_manifest_binds_actions_run_artifact_and_inherited_db_entry(self) -> None:
        commit = "c" * 40
        db_commit = "b" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            incoming = root / "incoming"
            for engine, version in self.module.ENGINES.items():
                make_release_record(incoming / engine, self.module, engine, version, commit)
            output = root / "aggregate"
            images_path = self.module.aggregate_release_dirs(incoming, output, commit)
            aggregate = json.loads(images_path.read_text(encoding="utf-8"))
            source_manifest_sha256 = self.module.sha256_file(images_path)
            base_path = root / "base-images.json"
            base_path.write_text(
                json.dumps(
                    {
                        "local_only": True,
                        "images": [
                            {
                                "engine": "suricata",
                                "image": "xbits-suricata:old",
                                "image_id": "sha256:" + "9" * 64,
                                "tags": {"xbits-suricata:old": "sha256:" + "9" * 64},
                            },
                            {
                                "engine": "db_plugin",
                                "delivery_eligible": True,
                                "image": f"xbits-zeek-db:{db_commit}",
                                "image_id": "sha256:" + "5" * 64,
                                "tags": {
                                    f"xbits-zeek-db:{db_commit}": "sha256:" + "5" * 64
                                },
                                "source_commit": db_commit,
                                "source_tree": "e" * 40,
                                "build": {
                                    "source": "github_actions",
                                    "workflow": ".github/workflows/db-plugin-image.yml",
                                    "head_sha": db_commit,
                                    "run_id": "789",
                                    "artifact_id": "987",
                                    "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/789",
                                    "artifact_name": f"xbits-zeek-db-image-{db_commit}",
                                    "artifact_digest": "sha256:" + "f" * 64,
                                    "archive_name": f"xbits-zeek-db-{db_commit}.docker.tar.zst",
                                    "archive_sha256": "1" * 64,
                                    "image_release_sha256": "2" * 64,
                                    "runtime_manifest_sha256": "3" * 64,
                                    "packages_manifest_sha256": "4" * 64,
                                },
                            },
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            run = {
                "id": int(aggregate["run_id"]),
                "run_attempt": aggregate["run_attempt"],
                "head_sha": commit,
                "html_url": aggregate["run_url"],
                "path": ".github/workflows/engine-images.yml",
                "status": "completed",
                "conclusion": "success",
            }
            artifact = {
                "id": 456,
                "name": f"engine-images-linux-amd64-{commit}",
                "digest": "sha256:" + "d" * 64,
                "expired": False,
                "archive_download_url": "https://api.github.com/example/artifact.zip",
                "workflow_run": {"id": int(aggregate["run_id"]), "head_sha": commit},
            }
            aggregate_engine_sha256 = self.module.sha256_file(
                output / "engine-images.json"
            )
            preflight = self.module.build_preflight_manifest(
                aggregate,
                source_manifest_sha256=source_manifest_sha256,
                expected_commit=commit,
                run_metadata=run,
                artifact_metadata=artifact,
                base_inventory_path=base_path,
                aggregate_engine_images_path=output / "engine-images.json",
            )
            changed_base = json.loads(base_path.read_text(encoding="utf-8"))
            db_entry = next(
                item
                for item in changed_base["images"]
                if item["engine"] == "db_plugin"
            )
            db_entry["image_id"] = "sha256:" + "a" * 64
            db_entry["tags"][db_entry["image"]] = db_entry["image_id"]
            base_path.write_text(json.dumps(changed_base) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(
                self.module.ReleaseEvidenceError,
                "DB plugin image id differs from the Zeek deployment image id",
            ):
                self.module.build_preflight_manifest(
                    aggregate,
                    source_manifest_sha256=source_manifest_sha256,
                    expected_commit=commit,
                    run_metadata=run,
                    artifact_metadata=artifact,
                    base_inventory_path=base_path,
                    aggregate_engine_images_path=output / "engine-images.json",
                )
        self.assertEqual(456, preflight["aggregate_artifact"]["id"])
        self.assertEqual(int(aggregate["run_id"]), preflight["workflow_run"]["id"])
        self.assertEqual(
            "capture-preflight-enrichment-v2",
            preflight["derived_from_aggregate"]["transformation"],
        )
        self.assertEqual(
            aggregate_engine_sha256,
            preflight["derived_from_aggregate"]["engine_images"]["sha256"],
        )
        engines = [item["engine"] for item in preflight["images"]]
        self.assertEqual(1, engines.count("db_plugin"))
        self.assertEqual(1, engines.count("suricata"))
        db_plugin = next(item for item in preflight["images"] if item["engine"] == "db_plugin")
        self.assertEqual(db_commit, db_plugin["source_commit"])
        self.assertEqual(f"xbits-zeek-db:{db_commit}", db_plugin["image"])
        suricata = next(item for item in preflight["images"] if item["engine"] == "suricata")
        self.assertNotEqual("xbits-suricata:old", suricata["image"])

        artifact["digest"] = "not-a-digest"
        with self.assertRaisesRegex(self.module.ReleaseEvidenceError, "artifact digest"):
            self.module.build_preflight_manifest(
                aggregate,
                source_manifest_sha256=source_manifest_sha256,
                expected_commit=commit,
                run_metadata=run,
                artifact_metadata=artifact,
                base_inventory_path=base_path,
                aggregate_engine_images_path=output / "engine-images.json",
            )

    def test_preflight_manifest_can_include_pending_db_entry(self) -> None:
        commit = "c" * 40
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            incoming = root / "incoming"
            for engine, version in self.module.ENGINES.items():
                make_release_record(incoming / engine, self.module, engine, version, commit)
            output = root / "aggregate"
            images_path = self.module.aggregate_release_dirs(incoming, output, commit)
            aggregate = json.loads(images_path.read_text(encoding="utf-8"))
            source_manifest_sha256 = self.module.sha256_file(images_path)
            base_path = root / "base-images.json"
            base_path.write_text(
                json.dumps(
                    {
                        "local_only": True,
                        "images": [
                            {
                                "engine": "db_plugin",
                                "delivery_eligible": False,
                                "image": None,
                                "tags": {},
                                "image_id": None,
                                "pending_actions_build": True,
                            }
                        ],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            run = {
                "id": int(aggregate["run_id"]),
                "run_attempt": aggregate["run_attempt"],
                "head_sha": commit,
                "html_url": aggregate["run_url"],
                "path": ".github/workflows/engine-images.yml",
                "status": "completed",
                "conclusion": "success",
            }
            artifact = {
                "id": 456,
                "name": f"engine-images-linux-amd64-{commit}",
                "digest": "sha256:" + "d" * 64,
                "expired": False,
                "archive_download_url": "https://api.github.com/example/artifact.zip",
                "workflow_run": {"id": int(aggregate["run_id"]), "head_sha": commit},
            }

            preflight = self.module.build_preflight_manifest(
                aggregate,
                source_manifest_sha256=source_manifest_sha256,
                expected_commit=commit,
                run_metadata=run,
                artifact_metadata=artifact,
                base_inventory_path=base_path,
                aggregate_engine_images_path=output / "engine-images.json",
            )

        db_entries = [item for item in preflight["images"] if item["engine"] == "db_plugin"]
        self.assertEqual(1, len(db_entries))
        self.assertIs(True, db_entries[0]["pending_actions_build"])


if __name__ == "__main__":
    unittest.main()
