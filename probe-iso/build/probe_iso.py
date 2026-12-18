#!/usr/bin/env python3
"""Build and verify the offline xbits probe ISO payload.

This tool is intentionally limited to what the Probe ISO workflow needs:

* resolve and download one GitHub Actions artifact from a completed run
  (the run head, workflow path, artifact name, expiry and advertised digest
  are all checked before the bytes are unpacked);
* verify the three engine OCI archives against the aggregate Engine Images
  release evidence and emit the local, installation-facing image inventory;
* stage the capture-gateway and kafka-connector-gateway build artifacts that
  belong to the same commit;
* record deb package hashes;
* write the payload SHA256SUMS and the probe-release-manifest.json;
* verify an assembled payload or a built ISO's embedded checksums.

No registry access, no image build and no secrets are involved.  Everything
here runs in the public GitHub Actions workflow.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

SCHEMA_VERSION = 1
INSTALLED_INVENTORY_SCHEMA_VERSION = 4
ENGINES = {
    "suricata": "8.0.8",
    "zeek": "9.0.2",
    "ndpi": "6.0.0",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
OCI_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
CHUNK = 1024 * 1024


class ProbeIsoError(RuntimeError):
    """Raised when probe ISO input or output evidence is inconsistent."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProbeIsoError(f"cannot load {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ProbeIsoError(f"{path} must contain a JSON object")
    return value


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def require_digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
        raise ProbeIsoError(f"{field} must be a sha256 digest, got {value!r}")
    return value


def require_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ProbeIsoError(f"{field} must be a sha256 hex digest, got {value!r}")
    return value


def require_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProbeIsoError(f"{field} must be a non-empty string")
    return value


# ---------------------------------------------------------------------------
# GitHub Actions artifact download
# ---------------------------------------------------------------------------


def _gh_api_json(path: str) -> Any:
    try:
        raw = subprocess.check_output(
            ["gh", "api", f"repos/{path}"],
            text=True,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise ProbeIsoError("the gh CLI is required to read Actions artifacts") from exc
    except subprocess.CalledProcessError as exc:
        raise ProbeIsoError(
            f"gh api repos/{path} failed: {exc.stderr.strip() or exc.returncode}"
        ) from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProbeIsoError(f"gh api repos/{path} did not return JSON") from exc


def _gh_download(path: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as handle:
        try:
            subprocess.run(
                ["gh", "api", f"repos/{path}"],
                stdout=handle,
                stderr=subprocess.PIPE,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            raise ProbeIsoError(
                f"gh api repos/{path} download failed: "
                f"{exc.stderr.decode('utf-8', 'replace').strip() or exc.returncode}"
            ) from exc


def _select_run(repository: str, workflow: str, head_sha: str) -> dict[str, Any]:
    listing = _gh_api_json(
        f"{repository}/actions/runs?head_sha={head_sha}&per_page=100"
    )
    runs = listing.get("workflow_runs") if isinstance(listing, dict) else None
    if not isinstance(runs, list):
        raise ProbeIsoError("GitHub run listing has no workflow_runs list")
    candidates = [
        run
        for run in runs
        if isinstance(run, dict)
        and run.get("path") == workflow
        and run.get("head_sha") == head_sha
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
    ]
    if not candidates:
        raise ProbeIsoError(
            f"no completed successful {workflow} run for head {head_sha}; "
            "dispatch that workflow on the same commit first"
        )
    candidates.sort(key=lambda run: (str(run.get("created_at", "")), int(run.get("id", 0))))
    return candidates[-1]


def _validate_run(
    run: dict[str, Any], repository: str, workflow: str, head_sha: str
) -> None:
    if run.get("path") != workflow:
        raise ProbeIsoError(
            f"run {run.get('id')} is not from {workflow} (got {run.get('path')!r})"
        )
    if run.get("head_sha") != head_sha:
        raise ProbeIsoError(
            f"run {run.get('id')} head {run.get('head_sha')!r} differs from {head_sha}"
        )
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise ProbeIsoError(f"run {run.get('id')} is not completed successfully")
    expected_url = f"https://github.com/{repository}/actions/runs/{run.get('id')}"
    if run.get("html_url") != expected_url:
        raise ProbeIsoError(f"run {run.get('id')} URL is not in {repository}")


def _select_artifact(
    repository: str, run_id: int, name: str
) -> dict[str, Any]:
    listing = _gh_api_json(
        f"{repository}/actions/runs/{run_id}/artifacts?per_page=100"
    )
    artifacts = listing.get("artifacts") if isinstance(listing, dict) else None
    if not isinstance(artifacts, list):
        raise ProbeIsoError("GitHub artifact listing has no artifacts list")
    matches = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("name") == name
    ]
    if len(matches) != 1:
        raise ProbeIsoError(
            f"run {run_id} must expose exactly one artifact named {name}; "
            f"found {len(matches)}"
        )
    artifact = matches[0]
    if artifact.get("expired") is not False:
        raise ProbeIsoError(f"artifact {name} is expired")
    require_digest(artifact.get("digest"), f"artifact {name} digest")
    workflow_run = artifact.get("workflow_run")
    if not isinstance(workflow_run, dict) or str(workflow_run.get("id")) != str(run_id):
        raise ProbeIsoError(f"artifact {name} is not bound to run {run_id}")
    if str(artifact.get("id", "")).isdigit() is False:
        raise ProbeIsoError(f"artifact {name} id is invalid")
    return artifact


def _safe_extract(zip_path: Path, destination: Path) -> list[Path]:
    extracted: list[Path] = []
    try:
        archive = zipfile.ZipFile(zip_path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise ProbeIsoError(f"cannot open artifact archive {zip_path}: {exc}") from exc
    with archive:
        names = [info.filename for info in archive.infolist() if not info.is_dir()]
        if len(names) != len(set(names)):
            raise ProbeIsoError(f"artifact archive {zip_path} has duplicate members")
        for info in archive.infolist():
            if info.is_dir():
                continue
            relative = PurePosixPath(info.filename)
            if relative.is_absolute() or ".." in relative.parts:
                raise ProbeIsoError(
                    f"artifact archive {zip_path} has an unsafe member "
                    f"{info.filename!r}"
                )
            target = destination.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, target.open("wb") as sink:
                shutil.copyfileobj(source, sink, CHUNK)
            extracted.append(target)
    return extracted


def fetch_artifact(args: argparse.Namespace) -> int:
    repository = args.repository
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)

    if args.run_id:
        run_id_text = str(args.run_id)
        if not run_id_text.isdigit():
            raise ProbeIsoError("--run-id must be numeric")
        run = _gh_api_json(f"{repository}/actions/runs/{run_id_text}")
        if not isinstance(run, dict):
            raise ProbeIsoError(f"run {run_id_text} did not return an object")
    else:
        run = _select_run(repository, args.workflow, args.head_sha)
        run_id_text = str(run.get("id", ""))
    _validate_run(run, repository, args.workflow, args.head_sha)

    artifact = _select_artifact(repository, int(run_id_text), args.artifact_name)
    archive_path = output / "artifact.zip"
    _gh_download(
        f"{repository}/actions/artifacts/{artifact['id']}/zip", archive_path
    )
    actual_digest = "sha256:" + sha256_file(archive_path)
    if actual_digest != artifact.get("digest"):
        raise ProbeIsoError(
            f"artifact {args.artifact_name} digest mismatch: "
            f"advertised {artifact.get('digest')}, downloaded {actual_digest}"
        )

    extracted = _safe_extract(archive_path, output)
    if not extracted:
        raise ProbeIsoError(f"artifact {args.artifact_name} is empty")

    write_json(output / "run.json", run)
    write_json(output / "artifact.json", artifact)
    print(
        f"fetched {args.artifact_name} from run {run_id_text} "
        f"({len(extracted)} files, {artifact['digest']})"
    )
    return 0


# ---------------------------------------------------------------------------
# Engine evidence verification
# ---------------------------------------------------------------------------


def validate_aggregate(
    document: dict[str, Any], expected_commit: str
) -> dict[str, dict[str, Any]]:
    if COMMIT_RE.fullmatch(expected_commit) is None:
        raise ProbeIsoError("--expected-commit must be a full 40-character SHA")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ProbeIsoError("aggregate images.json has an unsupported schema")
    if document.get("status") != "pass" or document.get("local_only") is not False:
        raise ProbeIsoError("aggregate images.json is not successful Actions evidence")
    if document.get("evidence_source") != "github_actions":
        raise ProbeIsoError("aggregate images.json is not bound to GitHub Actions")
    if document.get("head_sha") != expected_commit:
        raise ProbeIsoError("aggregate images.json head differs from the requested commit")
    require_text(document.get("run_id"), "aggregate run_id")
    if not isinstance(document.get("run_attempt"), int) or document["run_attempt"] < 1:
        raise ProbeIsoError("aggregate run_attempt must be a positive integer")
    require_text(document.get("run_url"), "aggregate run_url")

    images = document.get("images")
    if not isinstance(images, list):
        raise ProbeIsoError("aggregate images.json images must be a list")
    by_engine: dict[str, dict[str, Any]] = {}
    for item in images:
        if not isinstance(item, dict):
            raise ProbeIsoError("aggregate image entry must be an object")
        engine = item.get("engine")
        if engine not in ENGINES or item.get("version") != ENGINES[engine]:
            raise ProbeIsoError(
                f"unexpected aggregate engine/version: {engine!r}/{item.get('version')!r}"
            )
        if engine in by_engine:
            raise ProbeIsoError(f"aggregate image entry is duplicated: {engine}")
        image = item.get("image")
        if not isinstance(image, dict):
            raise ProbeIsoError(f"aggregate {engine}.image must be an object")
        require_text(image.get("tag"), f"aggregate {engine} image tag")
        require_digest(image.get("image_id"), f"aggregate {engine} image_id")
        require_digest(
            image.get("manifest_digest"), f"aggregate {engine} manifest_digest"
        )
        require_digest(image.get("config_digest"), f"aggregate {engine} config_digest")
        require_digest(
            image.get("oci_index_digest"), f"aggregate {engine} oci_index_digest"
        )
        build = item.get("build")
        if not isinstance(build, dict) or build.get("head_sha") != expected_commit:
            raise ProbeIsoError(
                f"aggregate {engine} build is not bound to the requested commit"
            )
        by_engine[engine] = item
    missing = sorted(set(ENGINES) - set(by_engine))
    if missing:
        raise ProbeIsoError("aggregate images.json is missing: " + ", ".join(missing))
    return by_engine


def validate_aggregate_engine_images(
    document: dict[str, Any], images_document: dict[str, Any]
) -> None:
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ProbeIsoError("aggregate engine-images.json has an unsupported schema")
    if (
        document.get("status") != "pass"
        or document.get("local_only") is not False
        or document.get("evidence_source") != "github_actions"
    ):
        raise ProbeIsoError(
            "aggregate engine-images.json is not successful Actions evidence"
        )
    for field in ("head_sha", "run_id", "run_attempt", "run_url"):
        if document.get(field) != images_document.get(field):
            raise ProbeIsoError(
                f"aggregate engine-images.json {field} differs from images.json"
            )
    entries = document.get("images")
    if not isinstance(entries, list):
        raise ProbeIsoError("aggregate engine-images.json images must be a list")
    source = {
        item.get("engine"): item.get("image")
        for item in images_document.get("images", [])
        if isinstance(item, dict)
    }
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("engine") not in ENGINES:
            continue
        engine = entry["engine"]
        if engine in seen:
            raise ProbeIsoError(f"aggregate engine-images.json duplicates {engine}")
        seen.add(engine)
        image = source.get(engine)
        if not isinstance(image, dict):
            raise ProbeIsoError(f"images.json has no {engine} image record")
        if (
            entry.get("image") != image.get("tag")
            or entry.get("image_id") != image.get("image_id")
            or entry.get("manifest_digest") != image.get("manifest_digest")
            or entry.get("config_digest") != image.get("config_digest")
            or entry.get("oci_index_digest") != image.get("oci_index_digest")
        ):
            raise ProbeIsoError(
                f"aggregate engine-images.json {engine} coordinates differ from images.json"
            )
    if seen != set(ENGINES):
        raise ProbeIsoError("aggregate engine-images.json must contain all three engines")


def _open_tar(path: Path) -> tuple[tarfile.TarFile, str | None]:
    if path.suffix == ".zst":
        handle = tempfile.NamedTemporaryFile(prefix="probe-oci-", suffix=".tar", delete=False)
        handle.close()
        try:
            with Path(handle.name).open("wb") as sink:
                subprocess.run(
                    [os.environ.get("ZSTD", "zstd"), "-dc", str(path)],
                    stdout=sink,
                    check=True,
                    stderr=subprocess.PIPE,
                )
        except FileNotFoundError as exc:
            Path(handle.name).unlink(missing_ok=True)
            raise ProbeIsoError("zstd is required to verify zstd OCI archives") from exc
        except subprocess.CalledProcessError as exc:
            Path(handle.name).unlink(missing_ok=True)
            raise ProbeIsoError(f"zstd -dc {path} failed") from exc
        return tarfile.open(handle.name, "r:"), handle.name
    try:
        return tarfile.open(path, "r:*"), None
    except (OSError, tarfile.TarError) as exc:
        raise ProbeIsoError(f"cannot open OCI archive {path}: {exc}") from exc


def _read_member(archive: tarfile.TarFile, name: str) -> bytes:
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ProbeIsoError(f"OCI archive is missing {name}") from exc
    if not member.isfile():
        raise ProbeIsoError(f"OCI archive member {name} is not a regular file")
    handle = archive.extractfile(member)
    if handle is None:
        raise ProbeIsoError(f"cannot read OCI archive member {name}")
    return handle.read()


def _verify_blob(
    archive: tarfile.TarFile, name: str, expected_digest: str, expected_size: int
) -> None:
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ProbeIsoError(f"OCI archive is missing blob {name}") from exc
    if not member.isfile():
        raise ProbeIsoError(f"OCI archive blob {name} is not a regular file")
    if member.size != expected_size:
        raise ProbeIsoError(
            f"OCI blob {name} size {member.size} differs from descriptor {expected_size}"
        )
    handle = archive.extractfile(member)
    if handle is None:
        raise ProbeIsoError(f"cannot read OCI blob {name}")
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(CHUNK), b""):
        digest.update(chunk)
    actual = "sha256:" + digest.hexdigest()
    if actual != expected_digest:
        raise ProbeIsoError(
            f"OCI blob {name} digest {actual} differs from descriptor {expected_digest}"
        )


def verify_oci_archive(
    path: Path, expected: dict[str, Any]
) -> dict[str, Any]:
    """Verify one single-platform OCI archive and return its coordinates."""
    archive, temporary = _open_tar(path)
    try:
        index_bytes = _read_member(archive, "index.json")
        index_digest = "sha256:" + hashlib.sha256(index_bytes).hexdigest()
        try:
            index = json.loads(index_bytes)
        except json.JSONDecodeError as exc:
            raise ProbeIsoError("OCI index.json is invalid JSON") from exc
        if index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
            raise ProbeIsoError("OCI index.json has an unsupported schema")
        descriptors = [
            descriptor
            for descriptor in index["manifests"]
            if isinstance(descriptor, dict)
            and (
                not isinstance(descriptor.get("platform"), dict)
                or (
                    descriptor["platform"].get("os") == "linux"
                    and descriptor["platform"].get("architecture") == "amd64"
                )
            )
        ]
        if len(descriptors) != 1:
            raise ProbeIsoError(
                "OCI archive must contain exactly one linux/amd64 image manifest"
            )
        descriptor = descriptors[0]
        manifest_digest = require_digest(
            descriptor.get("digest"), "OCI manifest digest"
        )
        manifest_size = descriptor.get("size")
        if not isinstance(manifest_size, int) or manifest_size < 0:
            raise ProbeIsoError("OCI manifest descriptor size is invalid")
        _verify_blob(
            archive,
            f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}",
            manifest_digest,
            manifest_size,
        )
        manifest_bytes = _read_member(
            archive, f"blobs/sha256/{manifest_digest.removeprefix('sha256:')}"
        )
        try:
            manifest = json.loads(manifest_bytes)
        except json.JSONDecodeError as exc:
            raise ProbeIsoError("OCI image manifest is invalid JSON") from exc
        config_descriptor = manifest.get("config")
        if not isinstance(config_descriptor, dict):
            raise ProbeIsoError("OCI image manifest is missing config")
        config_digest = require_digest(
            config_descriptor.get("digest"), "OCI config digest"
        )
        config_size = config_descriptor.get("size")
        if not isinstance(config_size, int) or config_size < 0:
            raise ProbeIsoError("OCI config descriptor size is invalid")
        _verify_blob(
            archive,
            f"blobs/sha256/{config_digest.removeprefix('sha256:')}",
            config_digest,
            config_size,
        )
        config_bytes = _read_member(
            archive, f"blobs/sha256/{config_digest.removeprefix('sha256:')}"
        )
        try:
            config = json.loads(config_bytes)
        except json.JSONDecodeError as exc:
            raise ProbeIsoError("OCI image config is invalid JSON") from exc
        if config.get("os") != "linux" or config.get("architecture") != "amd64":
            raise ProbeIsoError("OCI image config is not linux/amd64")
        for position, layer in enumerate(manifest.get("layers", [])):
            if not isinstance(layer, dict):
                raise ProbeIsoError(f"OCI layer {position} is not an object")
            layer_digest = require_digest(
                layer.get("digest"), f"OCI layer {position} digest"
            )
            layer_size = layer.get("size")
            if not isinstance(layer_size, int) or layer_size < 0:
                raise ProbeIsoError(f"OCI layer {position} size is invalid")
            _verify_blob(
                archive,
                f"blobs/sha256/{layer_digest.removeprefix('sha256:')}",
                layer_digest,
                layer_size,
            )

        # Docker derives the local image ID from the image config digest.  Both
        # the aggregate evidence and the per-engine record must agree.
        image_id = config_digest
        checks = {
            "image_id": image_id,
            "manifest_digest": manifest_digest,
            "config_digest": config_digest,
            "oci_index_digest": index_digest,
        }
        for field, actual in checks.items():
            expected_value = require_digest(expected.get(field), field)
            if actual != expected_value:
                raise ProbeIsoError(
                    f"OCI archive {path.name} {field} {actual} differs from "
                    f"evidence {expected_value}"
                )
        return checks
    finally:
        archive.close()
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def parse_sha256sums(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ProbeIsoError(f"cannot read {path}: {exc}") from exc
    entries: dict[str, str] = {}
    for line in lines:
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ProbeIsoError(f"{path} has an invalid checksum line: {line!r}")
        digest, name = parts
        require_sha256(digest, f"{path} entry {name}")
        if name in entries:
            raise ProbeIsoError(f"{path} repeats {name}")
        entries[name] = digest
    return entries


def _find_one(root: Path, name: str) -> Path:
    matches = [path for path in root.rglob(name) if path.is_file()]
    if len(matches) != 1:
        raise ProbeIsoError(
            f"{root} must contain exactly one {name}; found {len(matches)}"
        )
    return matches[0]


def build_installed_inventory(
    records: Iterable[dict[str, Any]], version: str, commit: str
) -> dict[str, Any]:
    by_engine = {record["engine"]: record for record in records}
    if set(by_engine) != set(ENGINES):
        raise ProbeIsoError("installed inventory needs exactly the three engines")
    images: list[dict[str, Any]] = []
    for engine in sorted(ENGINES):
        record = by_engine[engine]
        images.append(
            {
                "engine": engine,
                "version": ENGINES[engine],
                "image": record["tag"],
                "image_id": record["image_id"],
                "tags": {record["tag"]: record["image_id"]},
                "manifest_digest": record["manifest_digest"],
                "config_digest": record["config_digest"],
                "oci_index_digest": record["oci_index_digest"],
                "oci_archive": record["archive_name"],
                "oci_archive_sha256": record["archive_sha256"],
                "origin": "github_actions_engine_images",
            }
        )
    zeek = by_engine["zeek"]
    images.append(
        {
            "engine": "db_plugin",
            "version": zeek["version"],
            "image": zeek["tag"],
            "image_id": zeek["image_id"],
            "tags": {zeek["tag"]: zeek["image_id"]},
            "origin": "zeek_runtime_image",
            "note": (
                "The Zeek runtime image carries the xbits-db plugin; the DB "
                "plugin tag must therefore resolve to the same immutable image "
                "ID as ZEEK_IMAGE.  Full Actions provenance is stored beside "
                "this file in evidence/probe-release-manifest.json."
            ),
        }
    )
    return {
        "schema_version": INSTALLED_INVENTORY_SCHEMA_VERSION,
        "local_only": True,
        "positioning": (
            "Installed engine inventory generated and verified by the offline "
            "probe ISO build; it binds the image tags below to the exact image "
            "IDs and digests from the Engine Images Actions aggregate."
        ),
        "probe_release_version": version,
        "probe_release_commit": commit,
        "generated_at": utc_now(),
        "images": images,
    }


def verify_engine_artifacts(args: argparse.Namespace) -> int:
    images_document = load_json_object(args.aggregate_images.resolve())
    by_engine = validate_aggregate(images_document, args.expected_commit)
    engine_document = load_json_object(args.aggregate_engine_images.resolve())
    validate_aggregate_engine_images(engine_document, images_document)

    artifact_root = args.artifact_root.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for engine in sorted(ENGINES):
        engine_dir = artifact_root / engine
        if not engine_dir.is_dir():
            raise ProbeIsoError(f"engine artifact directory is missing: {engine_dir}")
        release_path = _find_one(engine_dir, "image-release.json")
        release = load_json_object(release_path)
        if release.get("schema_version") != SCHEMA_VERSION or release.get("status") != "pass":
            raise ProbeIsoError(f"{release_path} is not successful release evidence")
        if release.get("engine") != engine or release.get("version") != ENGINES[engine]:
            raise ProbeIsoError(f"{release_path} has an unexpected engine/version")
        build = release.get("build")
        if not isinstance(build, dict) or build.get("head_sha") != args.expected_commit:
            raise ProbeIsoError(f"{release_path} build head differs from the commit")
        aggregate_image = by_engine[engine]["image"]
        release_image = release.get("image")
        if not isinstance(release_image, dict):
            raise ProbeIsoError(f"{release_path} has no image record")
        for field in (
            "image_id",
            "manifest_digest",
            "config_digest",
            "oci_index_digest",
        ):
            if release_image.get(field) != aggregate_image.get(field):
                raise ProbeIsoError(
                    f"{engine} image-release.json {field} differs from the aggregate"
                )
        tag = release_image.get("tag")
        if tag != aggregate_image.get("tag"):
            raise ProbeIsoError(
                f"{engine} image-release.json tag differs from the aggregate"
            )

        sums_path = release_path.parent / "SHA256SUMS"
        sums = parse_sha256sums(sums_path)
        for name, expected in sums.items():
            candidate = release_path.parent / name
            if not candidate.is_file() or candidate.is_symlink():
                raise ProbeIsoError(f"{release_path.parent} is missing checksummed {name}")
            if sha256_file(candidate) != expected:
                raise ProbeIsoError(f"{release_path.parent / name} checksum mismatch")

        archives = [
            entry
            for entry in release.get("artifacts", [])
            if isinstance(entry, dict)
            and isinstance(entry.get("name"), str)
            and entry["name"].endswith((".oci.tar.zst", ".oci.tar"))
        ]
        if not archives:
            raise ProbeIsoError(f"{release_path} lists no OCI archive artifact")
        archives.sort(key=lambda entry: (not entry["name"].endswith(".zst"), entry["name"]))
        chosen = archives[0]
        archive_path = release_path.parent / chosen["name"]
        if not archive_path.is_file():
            raise ProbeIsoError(f"OCI archive is missing: {archive_path}")
        expected_sha = require_sha256(
            chosen.get("sha256"), f"{engine} OCI archive sha256"
        )
        if sha256_file(archive_path) != expected_sha:
            raise ProbeIsoError(f"{archive_path} sha256 differs from image-release.json")
        if chosen.get("size_bytes") != archive_path.stat().st_size:
            raise ProbeIsoError(f"{archive_path} size differs from image-release.json")

        coordinates = verify_oci_archive(archive_path, aggregate_image)
        suffix = ".oci.tar.zst" if archive_path.name.endswith(".zst") else ".oci.tar"
        output_name = f"{engine}{suffix}"
        output_path = output_dir / output_name
        shutil.copyfile(archive_path, output_path)
        output_sha = sha256_file(output_path)
        if output_sha != expected_sha:
            raise ProbeIsoError(f"copied OCI archive {output_path} changed on disk")
        records.append(
            {
                "engine": engine,
                "version": ENGINES[engine],
                "tag": tag,
                "image_id": coordinates["image_id"],
                "manifest_digest": coordinates["manifest_digest"],
                "config_digest": coordinates["config_digest"],
                "oci_index_digest": coordinates["oci_index_digest"],
                "archive_name": output_name,
                "archive_sha256": output_sha,
                "archive_size_bytes": output_path.stat().st_size,
            }
        )

    inventory = build_installed_inventory(records, args.version, args.expected_commit)
    write_json(args.inventory_output.resolve(), inventory)
    write_json(
        args.report_output.resolve(),
        {
            "schema_version": SCHEMA_VERSION,
            "kind": "engine-images",
            "verified_at": utc_now(),
            "commit": args.expected_commit,
            "release_version": args.version,
            "aggregate": {
                "run_id": str(images_document.get("run_id")),
                "run_attempt": images_document.get("run_attempt"),
                "run_url": images_document.get("run_url"),
            },
            "images": records,
        },
    )
    print(f"verified {len(records)} engine OCI archives against {args.aggregate_images}")
    return 0


# ---------------------------------------------------------------------------
# Component staging
# ---------------------------------------------------------------------------

CAPTURE_ASSETS = (
    "config.example.json",
    "docker-compose.engines.yml",
    "render-zeek-config.py",
    "suricata.yaml",
    "release-inventory.json",
    "DEPLOYMENT.txt",
    "known-deviations.txt",
    "xbits-capture-gateway-ready.sh",
    "xbits-healthcheck-status-socket.sh",
    "xbits-healthcheck-suricata.sh",
    "engines.env.example",
    "capture-gateway.env.example",
)
CONNECTOR_ASSETS = (
    "config.example.json",
    "LOCAL-STATE.txt",
    "connector-gateway.env.example",
    "xbits-connector-gateway-ready.sh",
)
CAPTURE_UNITS = (
    "capture-gateway.service",
    "xbits-engines.service",
    "xbits-preflight.service",
)
CONNECTOR_UNITS = ("xbits-kafka-connector-gateway.service",)


def _find_named(root: Path, name: str) -> Path:
    matches = [
        path
        for path in root.rglob(name)
        if path.is_file() and not path.is_symlink()
    ]
    if not matches:
        raise ProbeIsoError(f"{root} does not contain {name}")
    # Prefer the artifact/ payload directory when a build tree contains both a
    # loose copy and the packaged copy.
    matches.sort(key=lambda path: ("artifact" not in path.parts, str(path)))
    return matches[0]


def _copy_file(source: Path, destination: Path, mode: int) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def stage_components(args: argparse.Namespace) -> int:
    capture = args.capture_dir.resolve()
    connector = args.connector_dir.resolve()
    payload = args.payload_root.resolve()
    capture_out = payload / "capture-gateway"
    connector_out = payload / "connector-gateway"
    bin_out = payload / "bin"
    systemd_out = payload / "systemd"
    for directory in (capture_out, connector_out, bin_out, systemd_out):
        directory.mkdir(parents=True, exist_ok=True)

    capture_binary = _find_named(capture, "capture-gateway")
    capture_manifest_path = _find_named(capture, "build-manifest.json")
    capture_manifest = load_json_object(capture_manifest_path)
    for field in ("commit", "head_sha"):
        if capture_manifest.get(field) != args.expected_commit:
            raise ProbeIsoError(
                f"capture build-manifest.json {field} differs from the commit"
            )
    capture_sha = sha256_file(capture_binary)
    if capture_manifest.get("binary_sha256") != capture_sha:
        raise ProbeIsoError("capture build-manifest.json binary_sha256 mismatch")
    _copy_file(capture_binary, capture_out / "capture-gateway", 0o755)
    for name in CAPTURE_ASSETS:
        _copy_file(_find_named(capture, name), capture_out / name, 0o644)
    for name in (
        "xbits-capture-gateway-ready.sh",
        "xbits-healthcheck-status-socket.sh",
        "xbits-healthcheck-suricata.sh",
        "render-zeek-config.py",
    ):
        (capture_out / name).chmod(0o755)
    preflight = _find_named(capture, "xbits-deploy-preflight.sh")
    _copy_file(preflight, bin_out / "xbits-deploy-preflight.sh", 0o755)
    for unit in CAPTURE_UNITS:
        _copy_file(_find_named(capture, unit), systemd_out / unit, 0o644)

    connector_binary = _find_named(connector, "xbits-kafka-connector-gateway")
    connector_manifest_path = _find_named(connector, "build-manifest.json")
    connector_manifest = load_json_object(connector_manifest_path)
    for field in ("commit", "head_sha"):
        if connector_manifest.get(field) != args.expected_commit:
            raise ProbeIsoError(
                f"connector build-manifest.json {field} differs from the commit"
            )
    connector_sha = sha256_file(connector_binary)
    if connector_manifest.get("binary_sha256") != connector_sha:
        raise ProbeIsoError("connector build-manifest.json binary_sha256 mismatch")
    _copy_file(
        connector_binary,
        connector_out / "xbits-kafka-connector-gateway",
        0o755,
    )
    for name in CONNECTOR_ASSETS:
        _copy_file(_find_named(connector, name), connector_out / name, 0o644)
    (connector_out / "xbits-connector-gateway-ready.sh").chmod(0o755)
    for unit in CONNECTOR_UNITS:
        _copy_file(_find_named(connector, unit), systemd_out / unit, 0o644)
    _copy_file(
        _find_named(connector, "LOCAL-STATE.txt"), payload / "LOCAL-STATE.txt", 0o644
    )

    # The preflight unit and script are shared by both artifacts; assert the
    # connector artifact carries the same copy so a stale bundle is caught.
    connector_preflight = _find_named(connector, "xbits-deploy-preflight.sh")
    if sha256_file(connector_preflight) != sha256_file(preflight):
        raise ProbeIsoError(
            "capture and connector artifacts carry different xbits-deploy-preflight.sh"
        )

    report = {
        "schema_version": SCHEMA_VERSION,
        "kind": "components",
        "verified_at": utc_now(),
        "commit": args.expected_commit,
        "capture_gateway": {
            "binary": "capture-gateway",
            "binary_sha256": capture_sha,
            "build_manifest_sha256": sha256_file(capture_manifest_path),
            "artifact_name": capture_manifest.get("artifact_name"),
            "version": capture_manifest.get("version"),
        },
        "connector_gateway": {
            "binary": "xbits-kafka-connector-gateway",
            "binary_sha256": connector_sha,
            "build_manifest_sha256": sha256_file(connector_manifest_path),
            "artifact_name": connector_manifest.get("artifact_name"),
            "version": connector_manifest.get("version"),
        },
        "systemd_units": sorted(CAPTURE_UNITS + CONNECTOR_UNITS),
    }
    write_json(args.report_output.resolve(), report)
    print("staged capture-gateway and connector-gateway components")
    return 0


# ---------------------------------------------------------------------------
# Deb packages
# ---------------------------------------------------------------------------


def parse_deb_control_fields(text: str, fields: Iterable[str]) -> dict[str, str]:
    """Parse `dpkg-deb -f` output by field name.

    dpkg-deb emits the requested fields in control-file order, not in argument
    order, so positional parsing is unsafe (containerd.io lists Architecture
    before Version).  Only single-line fields are requested here.
    """
    found: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key = key.strip()
        if key:
            found[key] = value.strip()
    missing = [field for field in fields if not found.get(field)]
    if missing:
        raise ProbeIsoError(
            "dpkg-deb output is missing: " + ", ".join(sorted(missing))
        )
    return found


def record_debs(args: argparse.Namespace) -> int:
    records: list[dict[str, Any]] = []
    for directory in args.deb_dir:
        root = directory.resolve()
        for deb in sorted(root.glob("*.deb")):
            if deb.is_symlink() or not deb.is_file():
                raise ProbeIsoError(f"refusing non-regular deb {deb}")
            try:
                text = subprocess.check_output(
                    [
                        "dpkg-deb",
                        "-f",
                        str(deb),
                        "Package",
                        "Version",
                        "Architecture",
                    ],
                    text=True,
                )
            except FileNotFoundError as exc:
                raise ProbeIsoError("dpkg-deb is required to record packages") from exc
            except subprocess.CalledProcessError as exc:
                raise ProbeIsoError(f"dpkg-deb cannot read {deb}") from exc
            fields = parse_deb_control_fields(
                text, ("Package", "Version", "Architecture")
            )
            package = fields["Package"]
            version = fields["Version"]
            architecture = fields["Architecture"]
            if architecture != "amd64":
                raise ProbeIsoError(f"{deb} is not an amd64 package")
            records.append(
                {
                    "source": root.name,
                    "package": package,
                    "version": version,
                    "architecture": architecture,
                    "name": deb.name,
                    "sha256": sha256_file(deb),
                    "size_bytes": deb.stat().st_size,
                }
            )
    if not records:
        raise ProbeIsoError("no deb packages were recorded")
    records.sort(key=lambda item: (item["source"], item["package"], item["name"]))
    write_json(
        args.output.resolve(),
        {
            "schema_version": SCHEMA_VERSION,
            "kind": "debs",
            "recorded_at": utc_now(),
            "packages": records,
        },
    )
    print(f"recorded {len(records)} deb packages")
    return 0


# ---------------------------------------------------------------------------
# Manifest and payload verification
# ---------------------------------------------------------------------------


def _payload_files(payload: Path, excluded: set[str]) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for path in sorted(payload.rglob("*")):
        if not path.is_file() and not path.is_symlink():
            continue
        relative = path.relative_to(payload).as_posix()
        if relative in excluded:
            continue
        if path.is_symlink():
            raise ProbeIsoError(f"payload must not contain symlinks: {relative}")
        entries[relative] = {
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }
    return entries


def _sha256sums_text(entries: dict[str, str]) -> str:
    return "".join(
        f"{entries[name]}  {name}\n" for name in sorted(entries)
    )


def write_manifest(args: argparse.Namespace) -> int:
    payload = args.payload_root.resolve()
    manifest_path = args.output.resolve()
    sums_path = args.sums_output.resolve()
    try:
        manifest_rel = manifest_path.relative_to(payload).as_posix()
    except ValueError as exc:
        raise ProbeIsoError("--output must live inside --payload-root") from exc
    payload_entries = _payload_files(payload, {"SHA256SUMS", manifest_rel})

    engine_report = load_json_object(args.engine_report.resolve())
    components_report = load_json_object(args.components_report.resolve())
    debs_report = load_json_object(args.deb_report.resolve())
    run_metadata = load_json_object(args.workflow_run_meta.resolve())
    artifact_metadata = load_json_object(args.workflow_artifact_meta.resolve())

    # The manifest lives inside the media and states which run built the media.
    # It must be this Probe ISO run, not the Engine Images run that produced the
    # embedded OCI archives.  Keep the two coordinate sets explicitly separate.
    builder_run_id = str(args.builder_run_id)
    if not builder_run_id.isdigit():
        raise ProbeIsoError("--builder-run-id must be numeric")
    builder_attempt = str(args.builder_run_attempt)
    if not builder_attempt.isdigit() or int(builder_attempt) < 1:
        raise ProbeIsoError("--builder-run-attempt must be a positive integer")
    builder_run_url = require_text(args.builder_run_url, "--builder-run-url")
    expected_builder_url = (
        f"https://github.com/{args.repository}/actions/runs/{builder_run_id}"
    )
    if builder_run_url != expected_builder_url:
        raise ProbeIsoError(
            "--builder-run-url must be exactly "
            f"{expected_builder_url}, got {builder_run_url}"
        )
    engine_run_id = str(run_metadata.get("id"))
    if not engine_run_id.isdigit():
        raise ProbeIsoError("Engine Images run metadata has an invalid id")
    if engine_run_id == builder_run_id:
        raise ProbeIsoError(
            "the Probe ISO builder run must differ from the Engine Images run"
        )
    engine_run_attempt = run_metadata.get("run_attempt")
    if not isinstance(engine_run_attempt, int) or engine_run_attempt < 1:
        raise ProbeIsoError("Engine Images run metadata has an invalid attempt")

    built_at = args.built_at or utc_now()
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "product": "xbits-probe",
        "release_version": args.version,
        "commit": args.commit,
        "built_at": built_at,
        "builder": {
            "workflow": ".github/workflows/probe-iso.yml",
            "repository": args.repository,
            "commit": args.commit,
            "run_id": builder_run_id,
            "run_attempt": int(builder_attempt),
            "run_url": builder_run_url,
            "engine_images_run": {
                "run_id": engine_run_id,
                "run_attempt": engine_run_attempt,
                "run_url": run_metadata.get("html_url"),
            },
        },
        "base_iso": {
            "name": args.base_iso_name,
            "url": args.base_iso_url,
            "sha256": require_sha256(args.base_iso_sha256, "base ISO sha256"),
        },
        "components": {
            "capture_gateway": components_report["capture_gateway"],
            "connector_gateway": components_report["connector_gateway"],
            "engine_images": {
                "run_id": engine_report["aggregate"]["run_id"],
                "run_attempt": engine_report["aggregate"]["run_attempt"],
                "run_url": engine_report["aggregate"]["run_url"],
                "aggregate_artifact": {
                    "id": str(artifact_metadata.get("id")),
                    "name": artifact_metadata.get("name"),
                    "digest": artifact_metadata.get("digest"),
                },
                "images": engine_report["images"],
            },
            "systemd_units": components_report["systemd_units"],
        },
        "packages": {
            "docker": [
                item
                for item in debs_report["packages"]
                if item.get("source") == "docker"
            ],
            "ubuntu_dependencies": [
                item
                for item in debs_report["packages"]
                if item.get("source") != "docker"
            ],
        },
        "autoinstall": {
            "name": "autoinstall.yaml",
            "sha256": require_sha256(args.autoinstall_sha256, "autoinstall sha256"),
        },
        "payload": payload_entries,
    }
    write_json(manifest_path, manifest)

    sums: dict[str, str] = {
        name: entry["sha256"] for name, entry in payload_entries.items()
    }
    sums[manifest_rel] = sha256_file(manifest_path)
    if "SHA256SUMS" in sums:
        raise ProbeIsoError("payload must not contain a pre-existing SHA256SUMS")
    sums_path.write_text(_sha256sums_text(sums), encoding="utf-8")
    print(f"wrote {manifest_path} and {sums_path} over {len(payload_entries)} files")
    return 0


def verify_payload(args: argparse.Namespace) -> int:
    payload = args.payload_root.resolve()
    sums_path = payload / "SHA256SUMS"
    sums = parse_sha256sums(sums_path)
    for name, expected in sums.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ProbeIsoError(f"SHA256SUMS has an unsafe path {name!r}")
        candidate = payload.joinpath(*relative.parts)
        if not candidate.is_file() or candidate.is_symlink():
            raise ProbeIsoError(f"payload is missing {name}")
        if sha256_file(candidate) != expected:
            raise ProbeIsoError(f"payload checksum mismatch for {name}")
    listed = set(sums)
    # SHA256SUMS cannot contain its own digest; every other payload file must
    # be listed exactly once.
    actual = {
        path.relative_to(payload).as_posix()
        for path in payload.rglob("*")
        if path.is_file() and not path.is_symlink()
    }
    actual.discard("SHA256SUMS")
    if listed != actual:
        missing = sorted(actual - listed)
        extra = sorted(listed - actual)
        raise ProbeIsoError(
            f"payload file set differs from SHA256SUMS (missing={missing}, extra={extra})"
        )
    print(f"payload verified: {len(sums)} files")
    return 0


def finalize_release(args: argparse.Namespace) -> int:
    iso = args.iso.resolve()
    if not iso.is_file() or iso.is_symlink():
        raise ProbeIsoError(f"ISO is missing: {iso}")
    manifest = load_json_object(args.manifest.resolve())
    iso_sha = sha256_file(iso)
    iso_name = args.iso_name or iso.name
    if iso.name != iso_name:
        raise ProbeIsoError(f"ISO name {iso.name} differs from --iso-name {iso_name}")
    sha_output = args.iso_sha_output.resolve()
    sha_output.write_text(f"{iso_sha}  {iso_name}\n", encoding="utf-8")
    manifest["iso"] = {
        "name": iso_name,
        "sha256": iso_sha,
        "size_bytes": iso.stat().st_size,
        "sha256_file": f"{iso_name}.sha256",
    }
    output_manifest = args.output_manifest.resolve()
    output_manifest.parent.mkdir(parents=True, exist_ok=True)
    write_json(output_manifest, manifest)
    entries = {
        iso_name: iso_sha,
        f"{iso_name}.sha256": sha256_file(sha_output),
        output_manifest.name: sha256_file(output_manifest),
    }
    args.output_sums.resolve().write_text(_sha256sums_text(entries), encoding="utf-8")
    print(f"finalized {iso_name} sha256 {iso_sha}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and verify the offline xbits probe ISO payload"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    fetch = subparsers.add_parser("fetch-artifact")
    fetch.add_argument("--repository", required=True)
    fetch.add_argument("--workflow", required=True)
    fetch.add_argument("--head-sha", required=True)
    fetch.add_argument("--run-id", default="")
    fetch.add_argument("--artifact-name", required=True)
    fetch.add_argument("--output-dir", type=Path, required=True)
    fetch.set_defaults(handler=fetch_artifact)

    verify = subparsers.add_parser("verify-engines")
    verify.add_argument("--aggregate-images", type=Path, required=True)
    verify.add_argument("--aggregate-engine-images", type=Path, required=True)
    verify.add_argument("--artifact-root", type=Path, required=True)
    verify.add_argument("--expected-commit", required=True)
    verify.add_argument("--version", required=True)
    verify.add_argument("--output-dir", type=Path, required=True)
    verify.add_argument("--inventory-output", type=Path, required=True)
    verify.add_argument("--report-output", type=Path, required=True)
    verify.set_defaults(handler=verify_engine_artifacts)

    stage = subparsers.add_parser("stage-components")
    stage.add_argument("--capture-dir", type=Path, required=True)
    stage.add_argument("--connector-dir", type=Path, required=True)
    stage.add_argument("--payload-root", type=Path, required=True)
    stage.add_argument("--expected-commit", required=True)
    stage.add_argument("--report-output", type=Path, required=True)
    stage.set_defaults(handler=stage_components)

    debs = subparsers.add_parser("record-debs")
    debs.add_argument("--deb-dir", type=Path, action="append", required=True)
    debs.add_argument("--output", type=Path, required=True)
    debs.set_defaults(handler=record_debs)

    manifest = subparsers.add_parser("write-manifest")
    manifest.add_argument("--payload-root", type=Path, required=True)
    manifest.add_argument("--version", required=True)
    manifest.add_argument("--commit", required=True)
    manifest.add_argument("--built-at", default="")
    manifest.add_argument("--repository", required=True)
    manifest.add_argument("--engine-report", type=Path, required=True)
    manifest.add_argument("--components-report", type=Path, required=True)
    manifest.add_argument("--deb-report", type=Path, required=True)
    manifest.add_argument("--workflow-run-meta", type=Path, required=True)
    manifest.add_argument("--workflow-artifact-meta", type=Path, required=True)
    manifest.add_argument("--builder-run-id", required=True)
    manifest.add_argument("--builder-run-attempt", required=True)
    manifest.add_argument("--builder-run-url", required=True)
    manifest.add_argument("--base-iso-name", required=True)
    manifest.add_argument("--base-iso-url", required=True)
    manifest.add_argument("--base-iso-sha256", required=True)
    manifest.add_argument("--autoinstall-sha256", required=True)
    manifest.add_argument("--output", type=Path, required=True)
    manifest.add_argument("--sums-output", type=Path, required=True)
    manifest.set_defaults(handler=write_manifest)

    payload = subparsers.add_parser("verify-payload")
    payload.add_argument("--payload-root", type=Path, required=True)
    payload.set_defaults(handler=verify_payload)

    finalize = subparsers.add_parser("finalize")
    finalize.add_argument("--iso", type=Path, required=True)
    finalize.add_argument("--manifest", type=Path, required=True)
    finalize.add_argument("--iso-name", default="")
    finalize.add_argument("--iso-sha-output", type=Path, required=True)
    finalize.add_argument("--output-manifest", type=Path, required=True)
    finalize.add_argument("--output-sums", type=Path, required=True)
    finalize.set_defaults(handler=finalize_release)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.handler(args))
    except ProbeIsoError as exc:
        print(f"probe-iso: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
