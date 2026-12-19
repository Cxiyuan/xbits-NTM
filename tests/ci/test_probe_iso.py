from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import re
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "c14e83835301bd90232f8849f5373935d13ea572"
ENGINES = {"suricata": "8.0.8", "zeek": "9.0.2", "ndpi": "6.0.0"}
BUILDER_ARGS = [
    "--builder-run-id",
    "123456",
    "--builder-run-attempt",
    "2",
    "--builder-run-url",
    "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123456",
]


def load_probe_iso():
    path = ROOT / "probe-iso" / "build" / "probe_iso.py"
    spec = importlib.util.spec_from_file_location("probe_iso_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load probe_iso.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_repo_health():
    path = ROOT / "scripts" / "ci" / "repo_health.py"
    spec = importlib.util.spec_from_file_location("repo_health_probe_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load repo_health.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def add_tar_file(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o644
    archive.addfile(info, io.BytesIO(data))


def make_oci(path: Path, tag: str) -> dict[str, str]:
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": []},
        },
        sort_keys=True,
    ).encode()
    layer = b"fake-layer-bytes"
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": digest(config),
            "size": len(config),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest(layer),
                "size": len(layer),
            }
        ],
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest(manifest_bytes),
                "size": len(manifest_bytes),
                "platform": {"os": "linux", "architecture": "amd64"},
            }
        ],
    }
    index_bytes = json.dumps(index, sort_keys=True).encode()
    with tarfile.open(path, "w") as archive:
        add_tar_file(archive, "oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add_tar_file(archive, "index.json", index_bytes)
        add_tar_file(
            archive, f"blobs/sha256/{digest(config).removeprefix('sha256:')}", config
        )
        add_tar_file(
            archive,
            f"blobs/sha256/{digest(manifest_bytes).removeprefix('sha256:')}",
            manifest_bytes,
        )
        add_tar_file(
            archive, f"blobs/sha256/{digest(layer).removeprefix('sha256:')}", layer
        )
    return {
        "tag": tag,
        "image_id": digest(config),
        "manifest_digest": digest(manifest_bytes),
        "config_digest": digest(config),
        "oci_index_digest": digest(index_bytes),
    }


def write_sums(directory: Path, names: list[str]) -> None:
    lines = []
    for name in sorted(names):
        lines.append(f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}")
    (directory / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


class OciArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_probe_iso()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_verify_oci_archive_binds_manifest_config_and_layers(self) -> None:
        path = self.root / "engine.oci.tar"
        coordinates = make_oci(path, "xbits-suricata:8.0.8-test")
        verified = self.module.verify_oci_archive(path, coordinates)
        self.assertEqual(verified["image_id"], coordinates["image_id"])
        self.assertEqual(verified["manifest_digest"], coordinates["manifest_digest"])
        self.assertEqual(verified["oci_index_digest"], coordinates["oci_index_digest"])

    def test_verify_oci_archive_rejects_changed_layer(self) -> None:
        path = self.root / "bad.oci.tar"
        coordinates = make_oci(path, "xbits-suricata:8.0.8-test")
        rewritten = self.root / "broken.oci.tar"
        with tarfile.open(path, "r:") as source, tarfile.open(rewritten, "w") as sink:
            for member in source.getmembers():
                data = source.extractfile(member).read()
                if member.name.startswith("blobs/sha256/") and b"fake-layer-bytes" in data:
                    data = b"changed-layer-bytes"
                add_tar_file(sink, member.name, data)
        with self.assertRaisesRegex(self.module.ProbeIsoError, "digest|size"):
            self.module.verify_oci_archive(rewritten, coordinates)

    def test_verify_oci_archive_rejects_image_id_mismatch(self) -> None:
        path = self.root / "engine.oci.tar"
        coordinates = make_oci(path, "xbits-zeek:9.0.2-test")
        coordinates = dict(coordinates)
        coordinates["image_id"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(self.module.ProbeIsoError, "image_id"):
            self.module.verify_oci_archive(path, coordinates)


class AggregateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_probe_iso()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def aggregate(self) -> dict:
        images = []
        for engine, version in ENGINES.items():
            image = make_oci(self.root / f"{engine}.oci.tar", f"xbits-{engine}:{version}")
            images.append(
                {
                    "engine": engine,
                    "version": version,
                    "image": image,
                    "build": {"head_sha": COMMIT},
                }
            )
        return {
            "schema_version": 1,
            "status": "pass",
            "local_only": False,
            "evidence_source": "github_actions",
            "head_sha": COMMIT,
            "run_id": "12345",
            "run_attempt": 1,
            "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/12345",
            "images": images,
        }

    def test_validate_aggregate_requires_exact_engines_and_commit(self) -> None:
        document = self.aggregate()
        by_engine = self.module.validate_aggregate(document, COMMIT)
        self.assertEqual(set(by_engine), set(ENGINES))

        with self.assertRaisesRegex(self.module.ProbeIsoError, "head"):
            self.module.validate_aggregate(document, "0" * 40)

        broken = copy.deepcopy(document)
        broken["images"] = broken["images"][:2]
        with self.assertRaisesRegex(self.module.ProbeIsoError, "missing"):
            self.module.validate_aggregate(broken, COMMIT)

    def test_installed_inventory_is_local_and_binds_db_plugin_to_zeek(self) -> None:
        records = []
        for engine, version in ENGINES.items():
            image = make_oci(
                self.root / f"{engine}.oci.tar", f"xbits-{engine}:{version}"
            )
            records.append(
                {
                    "engine": engine,
                    "version": version,
                    "tag": image["tag"],
                    "image_id": image["image_id"],
                    "manifest_digest": image["manifest_digest"],
                    "config_digest": image["config_digest"],
                    "oci_index_digest": image["oci_index_digest"],
                    "archive_name": f"{engine}.oci.tar",
                    "archive_sha256": hashlib.sha256(
                        (self.root / f"{engine}.oci.tar").read_bytes()
                    ).hexdigest(),
                }
            )
        inventory = self.module.build_installed_inventory(records, "0.1.0", COMMIT)
        self.assertTrue(inventory["local_only"])
        markers = {
            "head_sha",
            "run_id",
            "run_attempt",
            "run_url",
            "workflow_run",
            "source_manifest",
            "aggregate_artifact",
            "base_inventory",
            "derived_from_aggregate",
            "evidence_source",
        }
        self.assertFalse(markers & set(inventory))
        by_engine = {entry["engine"]: entry for entry in inventory["images"]}
        self.assertEqual(set(by_engine), set(ENGINES) | {"db_plugin"})
        self.assertEqual(
            by_engine["db_plugin"]["image_id"], by_engine["zeek"]["image_id"]
        )
        self.assertEqual(
            by_engine["db_plugin"]["tags"], by_engine["zeek"]["tags"]
        )

    def test_verify_engines_end_to_end(self) -> None:
        aggregate = self.aggregate()
        aggregate_path = self.root / "images.json"
        aggregate_path.write_text(json.dumps(aggregate), encoding="utf-8")
        engine_document = {
            key: aggregate[key]
            for key in (
                "schema_version",
                "status",
                "local_only",
                "evidence_source",
                "head_sha",
                "run_id",
                "run_attempt",
                "run_url",
            )
        }
        engine_document["images"] = [
            {
                "engine": item["engine"],
                "version": item["version"],
                "image": item["image"]["tag"],
                "image_id": item["image"]["image_id"],
                "manifest_digest": item["image"]["manifest_digest"],
                "config_digest": item["image"]["config_digest"],
                "oci_index_digest": item["image"]["oci_index_digest"],
            }
            for item in aggregate["images"]
        ]
        engine_path = self.root / "engine-images.json"
        engine_path.write_text(json.dumps(engine_document), encoding="utf-8")

        artifact_root = self.root / "artifacts"
        for item in aggregate["images"]:
            engine = item["engine"]
            directory = artifact_root / engine
            directory.mkdir(parents=True)
            archive = directory / f"{engine}.oci.tar"
            archive.write_bytes((self.root / f"{engine}.oci.tar").read_bytes())
            release = {
                "schema_version": 1,
                "status": "pass",
                "engine": engine,
                "version": item["version"],
                "build": {"head_sha": COMMIT},
                "image": dict(item["image"]),
                "artifacts": [
                    {
                        "name": archive.name,
                        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                        "size_bytes": archive.stat().st_size,
                    }
                ],
            }
            (directory / "image-release.json").write_text(
                json.dumps(release), encoding="utf-8"
            )
            write_sums(directory, ["image-release.json", archive.name])

        output = self.root / "payload"
        rc = self.module.main(
            [
                "verify-engines",
                "--aggregate-images",
                str(aggregate_path),
                "--aggregate-engine-images",
                str(engine_path),
                "--artifact-root",
                str(artifact_root),
                "--expected-commit",
                COMMIT,
                "--version",
                "0.1.0",
                "--output-dir",
                str(output),
                "--inventory-output",
                str(output / "engine-images.json"),
                "--report-output",
                str(self.root / "engine-report.json"),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(
            sorted(path.name for path in output.glob("*.oci.tar")),
            ["ndpi.oci.tar", "suricata.oci.tar", "zeek.oci.tar"],
        )
        inventory = json.loads((output / "engine-images.json").read_text())
        self.assertTrue(inventory["local_only"])


class PayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_probe_iso()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.payload = Path(self.temp.name) / "payload"
        (self.payload / "installer").mkdir(parents=True)
        (self.payload / "payload").mkdir()
        (self.payload / "installer" / "firstboot.sh").write_text("#!/bin/sh\n")
        (self.payload / "payload" / "binary").write_bytes(b"binary")
        self.root = Path(self.temp.name)

    def reports(self) -> tuple[Path, Path, Path, Path, Path]:
        run = self.root / "run.json"
        run.write_text(
            json.dumps(
                {
                    "id": 99,
                    "run_attempt": 1,
                    "html_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/99",
                }
            ),
            encoding="utf-8",
        )
        artifact = self.root / "artifact.json"
        artifact.write_text(
            json.dumps({"id": 5, "name": "engine-images-linux-amd64-" + COMMIT, "digest": "sha256:" + "a" * 64}),
            encoding="utf-8",
        )
        engine = self.root / "engine-report.json"
        engine.write_text(
            json.dumps(
                {
                    "aggregate": {
                        "run_id": "99",
                        "run_attempt": 1,
                        "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/99",
                    },
                    "images": [],
                }
            ),
            encoding="utf-8",
        )
        components = self.root / "components.json"
        components.write_text(
            json.dumps(
                {
                    "capture_gateway": {"binary_sha256": "a" * 64},
                    "connector_gateway": {"binary_sha256": "b" * 64},
                    "systemd_units": ["capture-gateway.service"],
                }
            ),
            encoding="utf-8",
        )
        debs = self.root / "debs.json"
        debs.write_text(
            json.dumps(
                {
                    "packages": [
                        {"source": "docker", "package": "docker-ce", "name": "x.deb", "sha256": "c" * 64, "size_bytes": 1, "version": "1", "architecture": "amd64"}
                    ]
                }
            ),
            encoding="utf-8",
        )
        return engine, components, debs, run, artifact

    def test_write_manifest_and_verify_payload(self) -> None:
        engine, components, debs, run, artifact = self.reports()
        sums = self.payload / "SHA256SUMS"
        manifest = self.payload / "probe-release-manifest.json"
        rc = self.module.main(
            [
                "write-manifest",
                "--payload-root",
                str(self.payload),
                "--version",
                "0.1.0",
                "--commit",
                COMMIT,
                "--repository",
                "Cxiyuan/xbits-NTM",
                "--engine-report",
                str(engine),
                "--components-report",
                str(components),
                "--deb-report",
                str(debs),
                "--workflow-run-meta",
                str(run),
                "--workflow-artifact-meta",
                str(artifact),
                *BUILDER_ARGS,
                "--base-iso-name",
                "base.iso",
                "--base-iso-url",
                "https://example.invalid/base.iso",
                "--base-iso-sha256",
                "d" * 64,
                "--autoinstall-sha256",
                "e" * 64,
                "--output",
                str(manifest),
                "--sums-output",
                str(sums),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertIn("installer/firstboot.sh", sums.read_text())
        document = json.loads(manifest.read_text())
        self.assertEqual(document["builder"]["run_id"], "123456")
        self.assertEqual(document["builder"]["run_attempt"], 2)
        self.assertEqual(
            document["components"]["engine_images"]["run_id"], "99"
        )
        self.assertNotEqual(
            document["builder"]["run_id"],
            document["components"]["engine_images"]["run_id"],
        )
        self.assertEqual(
            document["builder"]["engine_images_run"]["run_id"], "99"
        )
        rc = self.module.main(["verify-payload", "--payload-root", str(self.payload)])
        self.assertEqual(rc, 0)

        (self.payload / "payload" / "binary").write_bytes(b"tampered")
        rc = self.module.main(["verify-payload", "--payload-root", str(self.payload)])
        self.assertEqual(rc, 1)

    def test_builder_run_must_differ_from_engine_run(self) -> None:
        engine, components, debs, run, artifact = self.reports()
        manifest = self.payload / "probe-release-manifest.json"
        rc = self.module.main(
            [
                "write-manifest",
                "--payload-root",
                str(self.payload),
                "--version",
                "0.1.0",
                "--commit",
                COMMIT,
                "--repository",
                "Cxiyuan/xbits-NTM",
                "--engine-report",
                str(engine),
                "--components-report",
                str(components),
                "--deb-report",
                str(debs),
                "--workflow-run-meta",
                str(run),
                "--workflow-artifact-meta",
                str(artifact),
                "--builder-run-id",
                "99",
                "--builder-run-attempt",
                "1",
                "--builder-run-url",
                "https://github.com/Cxiyuan/xbits-NTM/actions/runs/99",
                "--base-iso-name",
                "base.iso",
                "--base-iso-url",
                "https://example.invalid/base.iso",
                "--base-iso-sha256",
                "d" * 64,
                "--autoinstall-sha256",
                "e" * 64,
                "--output",
                str(manifest),
                "--sums-output",
                str(self.payload / "SHA256SUMS"),
            ]
        )
        self.assertEqual(rc, 1)
        self.assertFalse(manifest.exists())

    def test_builder_url_must_be_the_exact_repository_run(self) -> None:
        engine, components, debs, run, artifact = self.reports()
        for url in (
            "https://example.com/Cxiyuan/xbits-NTM/actions/runs/123456",
            "https://github.com/other/repo/actions/runs/123456",
            "http://github.com/Cxiyuan/xbits-NTM/actions/runs/123456",
            "https://github.com/Cxiyuan/xbits-NTM/actions/runs/999",
        ):
            with self.subTest(url=url):
                rc = self.module.main(
                    [
                        "write-manifest",
                        "--payload-root",
                        str(self.payload),
                        "--version",
                        "0.1.0",
                        "--commit",
                        COMMIT,
                        "--repository",
                        "Cxiyuan/xbits-NTM",
                        "--engine-report",
                        str(engine),
                        "--components-report",
                        str(components),
                        "--deb-report",
                        str(debs),
                        "--workflow-run-meta",
                        str(run),
                        "--workflow-artifact-meta",
                        str(artifact),
                        "--builder-run-id",
                        "123456",
                        "--builder-run-attempt",
                        "2",
                        "--builder-run-url",
                        url,
                        "--base-iso-name",
                        "base.iso",
                        "--base-iso-url",
                        "https://example.invalid/base.iso",
                        "--base-iso-sha256",
                        "d" * 64,
                        "--autoinstall-sha256",
                        "e" * 64,
                        "--output",
                        str(self.payload / "probe-release-manifest.json"),
                        "--sums-output",
                        str(self.payload / "SHA256SUMS"),
                    ]
                )
                self.assertEqual(rc, 1)

    def test_finalize_records_iso_hash(self) -> None:
        engine, components, debs, run, artifact = self.reports()
        manifest = self.payload / "probe-release-manifest.json"
        self.assertEqual(
            self.module.main(
                [
                    "write-manifest",
                    "--payload-root",
                    str(self.payload),
                    "--version",
                    "0.1.0",
                    "--commit",
                    COMMIT,
                    "--repository",
                    "Cxiyuan/xbits-NTM",
                    "--engine-report",
                    str(engine),
                    "--components-report",
                    str(components),
                    "--deb-report",
                    str(debs),
                    "--workflow-run-meta",
                    str(run),
                    "--workflow-artifact-meta",
                    str(artifact),
                    *BUILDER_ARGS,
                    "--base-iso-name",
                    "base.iso",
                    "--base-iso-url",
                    "https://example.invalid/base.iso",
                    "--base-iso-sha256",
                    "d" * 64,
                    "--autoinstall-sha256",
                    "e" * 64,
                    "--output",
                    str(manifest),
                    "--sums-output",
                    str(self.payload / "SHA256SUMS"),
                ]
            ),
            0,
        )
        iso = self.root / "xbits-probe-0.1.0-amd64.iso"
        iso.write_bytes(b"iso-bytes")
        release = self.root / "release"
        release.mkdir()
        rc = self.module.main(
            [
                "finalize",
                "--iso",
                str(iso),
                "--manifest",
                str(manifest),
                "--iso-name",
                iso.name,
                "--iso-sha-output",
                str(release / (iso.name + ".sha256")),
                "--output-manifest",
                str(release / "probe-release-manifest.json"),
                "--output-sums",
                str(release / "SHA256SUMS"),
            ]
        )
        self.assertEqual(rc, 0)
        final = json.loads((release / "probe-release-manifest.json").read_text())
        self.assertEqual(final["iso"]["sha256"], hashlib.sha256(b"iso-bytes").hexdigest())
        self.assertIn(iso.name, (release / "SHA256SUMS").read_text())


class DebControlTests(unittest.TestCase):
    def test_fields_are_parsed_by_name_not_position(self) -> None:
        module = load_probe_iso()
        text = (
            "Architecture: amd64\n"
            "Version: 2.4.2-4~ubuntu.24.04~noble\n"
            "Package: containerd.io\n"
        )
        fields = module.parse_deb_control_fields(
            text, ("Package", "Version", "Architecture")
        )
        self.assertEqual(fields["Package"], "containerd.io")
        self.assertEqual(fields["Version"], "2.4.2-4~ubuntu.24.04~noble")
        self.assertEqual(fields["Architecture"], "amd64")

    def test_missing_field_is_rejected(self) -> None:
        module = load_probe_iso()
        with self.assertRaisesRegex(module.ProbeIsoError, "Architecture"):
            module.parse_deb_control_fields(
                "Package: x\nVersion: 1\n", ("Package", "Version", "Architecture")
            )


class AutoinstallTests(unittest.TestCase):
    def test_autoinstall_is_unattended_and_offline(self) -> None:
        document = yaml.safe_load(
            (ROOT / "probe-iso" / "autoinstall" / "autoinstall.yaml").read_text()
        )
        self.assertEqual(document["autoinstall"]["version"], 1)
        identity = document["autoinstall"]["identity"]
        self.assertEqual(identity["hostname"], "xbits-probe")
        self.assertEqual(identity["username"], "probe")
        # The media must not carry a usable or fixed credential.  An absent
        # password means useradd leaves the account locked.
        password = identity.get("password")
        self.assertIn(password, (None, "!", "*", "!*"))
        ssh = document["autoinstall"]["ssh"]
        self.assertIs(ssh["allow-pw"], False)
        self.assertEqual(ssh["authorized-keys"], [])
        self.assertEqual(
            document["autoinstall"]["storage"]["layout"]["name"], "lvm"
        )
        self.assertEqual(document["autoinstall"]["packages"], [])
        commands = " ".join(document["autoinstall"]["late-commands"])
        self.assertIn("xbits-probe-install.sh", commands)
        self.assertIn("/cdrom/xbits", commands)

    def test_media_contains_no_fixed_bootstrap_credential(self) -> None:
        crypt = re.compile(r"\$(?:1|2[abxy]?|5|6|y)\$[./A-Za-z0-9$]{8,}")
        key_material = re.compile(
            r"(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|"
            r"sk-ssh-ed25519(?:@openssh\.com)?)\s+AAAA"
        )
        firstboot = (
            ROOT / "probe-iso" / "installer" / "xbits-probe-firstboot.sh"
        ).read_text()
        # Option A: a CSPRNG one-time password is printed only on the local
        # console and expired at first login.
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
            self.assertIn(required, firstboot)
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
            self.assertNotIn(forbidden, firstboot)
        wrapper = (
            ROOT / "probe-iso" / "installer" / "xbits-probe-enroll"
        ).read_text()
        for required in (
            "console-helper",
            "--offline",
            "enrollment-token",
            "id -u",
            "no arguments",
        ):
            self.assertIn(required, wrapper)
        self.assertNotIn("$@", wrapper)
        tmpfiles = (
            ROOT / "probe-iso" / "installer" / "tmpfiles.d" / "xbits-enrollment.conf"
        ).read_text()
        self.assertIn("d /var/lib/xbits-ntm/control 0700 root root -", tmpfiles)
        deployment = (
            ROOT / "probe-iso" / "iso" / "DEPLOYMENT.txt"
        ).read_text()
        for required in (
            "console/KVM",
            "local administrator",
            "unauthenticated Web",
            "at most one",
            "900-second",
            "explicit reset",
        ):
            self.assertIn(required, deployment)
        for required in ("never prints the token", "unauthenticated Web"):
            self.assertIn(required, wrapper)
        installer = (
            ROOT / "probe-iso" / "installer" / "xbits-probe-install.sh"
        ).read_text()
        for required in ("xbits-probe-enroll", "xbits-enrollment.conf", "$STATE_ROOT/control"):
            self.assertIn(required, installer)
        for line in firstboot.splitlines():
            if ("log " in line or "fail " in line or "tee" in line) and (
                "$password" in line or "${password}" in line
                or "$token" in line or "${token}" in line
                or "$banner" in line or "${banner}" in line
            ):
                self.fail(f"one-time credential reaches logging: {line}")
        for path in sorted((ROOT / "probe-iso").rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(crypt.search(text), f"crypt hash in {path}")
            self.assertIsNone(key_material.search(text), f"key material in {path}")
        deployment = (ROOT / "probe-iso" / "iso" / "DEPLOYMENT.txt").read_text()
        for line in deployment.splitlines():
            lowered = line.lower()
            if "password" in lowered:
                self.assertNotIn("xbits-probe\"", lowered)
                self.assertNotIn("xbits-probe'", lowered)
                self.assertNotIn("xbits-probe ", lowered)

    def test_default_deployment_inputs_have_no_process_control_keys(self) -> None:
        text = (
            ROOT / "probe-iso" / "installer" / "probe-install.env.example"
        ).read_text()
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key = stripped.split("=", 1)[0].strip()
            self.assertNotIn(key, {"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH"})
            self.assertFalse(key.startswith("XBITS_PREFLIGHT_"))


class ProbeCredentialPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "autoinstall").mkdir()
        (self.root / "installer").mkdir()
        (self.root / "autoinstall" / "autoinstall.yaml").write_text(
            "autoinstall:\n"
            "  identity:\n"
            "    hostname: xbits-probe\n"
            "    username: probe\n"
            "    password: '!'\n"
            "  ssh:\n"
            "    allow-pw: false\n"
            "    authorized-keys: []\n",
            encoding="utf-8",
        )
        (self.root / "installer" / "xbits-probe-firstboot.sh").write_text(
            "secrets.choice\n/dev/console\n/dev/tty1\n"
            "printf '%s' \"$credential\" | chpasswd\n"
            "chage -d 0\nconsole-credential-issued\n"
            "console-credential.txt\nchmod 0600\n"
            "console-helper --offline auth-seed --source iso-firstboot\nxbits-admin\n"
            "/var/lib/xbits-ntm/control\nxbits-enrollment.conf\n",
            encoding="utf-8",
        )
        (self.root / "installer" / "tmpfiles.d").mkdir()
        (self.root / "installer" / "xbits-probe-enroll").write_text(
            "id -u\nconsole-helper --offline enrollment-token\n"
            "no arguments\nnever prints the token\nunauthenticated Web\n",
            encoding="utf-8",
        )
        (self.root / "installer" / "tmpfiles.d" / "xbits-enrollment.conf").write_text(
            "d /var/lib/xbits-ntm/control 0700 root root -\n",
            encoding="utf-8",
        )
        (self.root / "installer" / "xbits-probe-install.sh").write_text(
            "xbits-probe-enroll\nxbits-enrollment.conf\n$STATE_ROOT/control\n",
            encoding="utf-8",
        )

    def violations(self) -> list[str]:
        return self.rh._probe_credential_violations(self.root)

    def test_clean_tree_has_no_violations(self) -> None:
        self.assertEqual(self.violations(), [])

    def test_fixed_credential_forms_are_detected(self) -> None:
        cases = {
            "crypt": "$6$salt$" + "a" * 80,
            "chpasswd": "echo 'probe:secret' | chpasswd",
            "usermod": "usermod -p '$6$salt$hash' probe",
            "authorized_keys": "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest' >> /home/probe/.ssh/authorized_keys",
            "logged-password": 'log "one-time password is $password"',
        }
        for name, line in cases.items():
            with self.subTest(name=name):
                path = self.root / f"{name}.txt"
                path.write_text(line + "\n", encoding="utf-8")
                self.assertTrue(self.violations())
                path.unlink()

    def test_firstboot_s1_secret_generation_is_detected(self) -> None:
        firstboot = self.root / "installer" / "xbits-probe-firstboot.sh"
        original = firstboot.read_text(encoding="utf-8")
        for forbidden in (
            "openssl genpkey -algorithm ED25519",
            "probe-ed25519.key",
            "enrollment-token.json",
            "client.crt",
            "HMAC",
        ):
            with self.subTest(forbidden=forbidden):
                firstboot.write_text(
                    original + "\n" + forbidden + "\n", encoding="utf-8"
                )
                self.assertTrue(self.violations())
        firstboot.write_text(original, encoding="utf-8")

    def test_autoinstall_fixed_password_and_keys_are_detected(self) -> None:
        autoinstall = self.root / "autoinstall" / "autoinstall.yaml"
        autoinstall.write_text(
            "autoinstall:\n"
            "  identity:\n"
            "    hostname: xbits-probe\n"
            "    username: probe\n"
            "    password: 'hunter2'\n"
            "  ssh:\n"
            "    allow-pw: true\n"
            "    authorized-keys: ['ssh-ed25519 AAAA']\n",
            encoding="utf-8",
        )
        violations = self.violations()
        self.assertTrue(any("locked marker" in item for item in violations))
        self.assertTrue(any("allow-pw" in item for item in violations))
        self.assertTrue(any("authorized-keys" in item for item in violations))

    def test_real_probe_tree_is_clean(self) -> None:
        self.assertEqual(
            self.rh._probe_credential_violations(ROOT / "probe-iso"), []
        )


class ProbeWorkflowPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rh = load_repo_health()
        self.workflows = self.rh.load_workflows()

    def test_actual_probe_workflow_is_accepted(self) -> None:
        self.assertIn(
            "packages one offline ISO",
            self.rh.check_probe_iso_workflow(self.workflows),
        )
        self.assertIn(
            "no fake ISO build/release jobs",
            self.rh.check_no_fake_build_release(self.workflows),
        )

    def test_probe_workflow_mutations_are_rejected(self) -> None:
        mutations = []

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_WORKFLOW]
        workflow["jobs"]["build"]["permissions"]["packages"] = "write"
        mutations.append(("write permission", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_WORKFLOW]
        workflow["jobs"]["build"]["steps"].append(
            {"run": "echo ${{ secrets.GITHUB_TOKEN }}"}
        )
        mutations.append(("secret", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_WORKFLOW]
        workflow["jobs"]["build"]["steps"].append(
            {"uses": "actions/checkout@main"}
        )
        mutations.append(("unpinned", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_WORKFLOW]
        workflow["jobs"]["build"]["steps"].append({"run": "docker push example:tag"})
        mutations.append(("push", mutated))

        mutated = copy.deepcopy(self.workflows)
        workflow = mutated[self.rh.PROBE_ISO_WORKFLOW]
        workflow["jobs"]["build"]["runs-on"] = "ubuntu-24.04-arm"
        mutations.append(("arm", mutated))

        fake_build_catches = {"secret", "unpinned", "push", "arm"}
        for name, workflows in mutations:
            with self.subTest(name=name):
                with self.assertRaises(AssertionError):
                    self.rh.check_probe_iso_workflow(workflows)
                if name in fake_build_catches:
                    with self.assertRaises(AssertionError):
                        self.rh.check_no_fake_build_release(workflows)

    def test_workflow_passes_probe_builder_coordinates(self) -> None:
        env = self.workflows[self.rh.PROBE_ISO_WORKFLOW]["jobs"]["build"]["env"]
        self.assertEqual(env["PROBE_BUILD_RUN_ID"], "${{ github.run_id }}")
        self.assertEqual(
            env["PROBE_BUILD_RUN_ATTEMPT"], "${{ github.run_attempt }}"
        )
        self.assertIn("github.run_id", env["PROBE_BUILD_RUN_URL"])
        script = (ROOT / "probe-iso" / "build" / "build-iso.sh").read_text()
        self.assertIn('BUILDER_RUN_ID="${PROBE_BUILD_RUN_ID:-${GITHUB_RUN_ID:-}}"', script)
        self.assertIn('--builder-run-id "$BUILDER_RUN_ID"', script)
        self.assertIn('--workflow-run-meta "$WORK_DIR/engine-images/run.json"', script)

    def test_other_workflows_still_cannot_use_iso_tooling(self) -> None:
        workflow = copy.deepcopy(self.workflows[self.rh.CI_WORKFLOW])
        workflow["jobs"]["capture-gateway-p0"]["steps"].append(
            {"run": "xorriso -as mkisofs -o x.iso payload/"}
        )
        workflows = dict(self.workflows)
        workflows[self.rh.WORKFLOW_DIR / "other-build.yml"] = workflow
        with self.assertRaises(AssertionError):
            self.rh.check_no_fake_build_release(workflows)


if __name__ == "__main__":
    unittest.main()
