#!/usr/bin/env python3
"""Create and aggregate GitHub Actions engine-image release evidence.

The release workflow builds one image per matrix job and then calls ``inspect``.
The aggregate job downloads those artifacts and calls ``aggregate``. All evidence
is derived from the OCI layout, the loaded image, and the container filesystem;
none of the displayed digests are caller-supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable


SCHEMA_VERSION = 1
PREFLIGHT_SCHEMA_VERSION = 1
ENGINES = {
    "suricata": "8.0.8",
    "zeek": "9.0.2",
    "ndpi": "6.0.0",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
PLATFORM = {"os": "linux", "architecture": "amd64"}
DB_IMAGE_WORKFLOW = ".github/workflows/db-plugin-image.yml"
EPHEMERAL_RUNTIME_PATHS = frozenset(
    {
        "dev",
        "proc",
        "sys",
        "etc/hostname",
        "etc/hosts",
        "etc/resolv.conf",
    }
)


class ReleaseEvidenceError(RuntimeError):
    """Raised when image release evidence is incomplete or inconsistent."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _digest_hex(value: str, field: str) -> str:
    match = DIGEST_RE.fullmatch(value)
    if match is None:
        raise ReleaseEvidenceError(f"{field} must be a sha256 digest: {value!r}")
    return match.group(1)


def _verify_descriptor_bytes(data: bytes, descriptor: dict[str, Any], field: str) -> str:
    digest_value = descriptor.get("digest")
    if not isinstance(digest_value, str):
        raise ReleaseEvidenceError(f"{field}.digest is missing")
    expected = _digest_hex(digest_value, f"{field}.digest")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ReleaseEvidenceError(
            f"{field} digest mismatch: expected {expected}, got {actual}"
        )
    size = descriptor.get("size")
    if not isinstance(size, int) or size < 0 or size != len(data):
        raise ReleaseEvidenceError(
            f"{field} size mismatch: descriptor={size!r}, actual={len(data)}"
        )
    return digest_value


def _read_tar_file(archive: tarfile.TarFile, name: str) -> bytes:
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ReleaseEvidenceError(f"OCI archive is missing {name}") from exc
    if not member.isfile():
        raise ReleaseEvidenceError(f"OCI archive member {name} is not a regular file")
    handle = archive.extractfile(member)
    if handle is None:
        raise ReleaseEvidenceError(f"cannot read OCI archive member {name}")
    return handle.read()


def inspect_oci_layout(path: Path) -> dict[str, Any]:
    """Verify one platform image and return descriptor/config metadata."""
    result: dict[str, Any] = {"archive": path.name, "archive_sha256": sha256_file(path)}
    try:
        archive = tarfile.open(path, "r:*")
    except (OSError, tarfile.TarError) as exc:
        raise ReleaseEvidenceError(f"cannot open OCI archive {path}: {exc}") from exc

    with archive:
        index_bytes = _read_tar_file(archive, "index.json")
        try:
            index = json.loads(index_bytes)
        except json.JSONDecodeError as exc:
            raise ReleaseEvidenceError("OCI index.json is invalid JSON") from exc
        if index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
            raise ReleaseEvidenceError("OCI index.json has an unsupported schema")
        result["oci_index_digest"] = "sha256:" + hashlib.sha256(index_bytes).hexdigest()

        selected: dict[str, Any] | None = None
        candidates: list[dict[str, Any]] = []
        for descriptor in index["manifests"]:
            if not isinstance(descriptor, dict):
                continue
            platform = descriptor.get("platform")
            if isinstance(platform, dict) and (
                platform.get("os"),
                platform.get("architecture"),
            ) == (PLATFORM["os"], PLATFORM["architecture"]):
                candidates.append(descriptor)
        if len(candidates) == 1:
            selected = candidates[0]
        elif len(index["manifests"]) == 1 and isinstance(index["manifests"][0], dict):
            selected = index["manifests"][0]
        if selected is None:
            raise ReleaseEvidenceError(
                "OCI archive must contain exactly one linux/amd64 image manifest"
            )

        manifest_hex = _digest_hex(str(selected.get("digest", "")), "OCI image digest")
        manifest_bytes = _read_tar_file(archive, f"blobs/sha256/{manifest_hex}")
        manifest_digest = _verify_descriptor_bytes(manifest_bytes, selected, "OCI image")
        try:
            manifest = json.loads(manifest_bytes)
        except json.JSONDecodeError as exc:
            raise ReleaseEvidenceError("OCI image manifest is invalid JSON") from exc
        if manifest.get("schemaVersion") != 2:
            raise ReleaseEvidenceError("OCI image manifest has an unsupported schema")
        config_descriptor = manifest.get("config")
        if not isinstance(config_descriptor, dict):
            raise ReleaseEvidenceError("OCI image manifest is missing config")
        config_hex = _digest_hex(
            str(config_descriptor.get("digest", "")), "OCI config digest"
        )
        config_bytes = _read_tar_file(archive, f"blobs/sha256/{config_hex}")
        config_digest = _verify_descriptor_bytes(
            config_bytes, config_descriptor, "OCI config"
        )
        try:
            config = json.loads(config_bytes)
        except json.JSONDecodeError as exc:
            raise ReleaseEvidenceError("OCI config is invalid JSON") from exc

        layers: list[dict[str, Any]] = []
        for position, descriptor in enumerate(manifest.get("layers", [])):
            if not isinstance(descriptor, dict):
                raise ReleaseEvidenceError(f"OCI layer {position} is not an object")
            layer_hex = _digest_hex(
                str(descriptor.get("digest", "")), f"OCI layer {position} digest"
            )
            layer_bytes = _read_tar_file(archive, f"blobs/sha256/{layer_hex}")
            layer_digest = _verify_descriptor_bytes(
                layer_bytes, descriptor, f"OCI layer {position}"
            )
            layers.append(
                {
                    "position": position,
                    "digest": layer_digest,
                    "size": len(layer_bytes),
                    "media_type": descriptor.get("mediaType"),
                }
            )

    os_name = config.get("os")
    architecture = config.get("architecture")
    if os_name != PLATFORM["os"] or architecture != PLATFORM["architecture"]:
        raise ReleaseEvidenceError(
            f"OCI config platform is {os_name}/{architecture}, expected linux/amd64"
        )
    result.update(
        {
            "manifest_digest": manifest_digest,
            "config_digest": config_digest,
            "layers": layers,
            "rootfs_diff_ids": list((config.get("rootfs") or {}).get("diff_ids", [])),
            "labels": dict((config.get("config") or {}).get("Labels") or {}),
            "platform": dict(PLATFORM),
        }
    )
    return result


def _docker_json(*args: str) -> Any:
    process = subprocess.run(
        ["docker", *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if process.returncode != 0:
        detail = (process.stderr or process.stdout).strip()
        raise ReleaseEvidenceError(f"docker {' '.join(args)} failed: {detail}")
    try:
        return json.loads(process.stdout)
    except json.JSONDecodeError as exc:
        raise ReleaseEvidenceError(f"docker {' '.join(args)} returned invalid JSON") from exc


def inspect_loaded_image(image: str) -> dict[str, Any]:
    values = _docker_json("image", "inspect", image)
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        raise ReleaseEvidenceError(f"docker image inspect did not return one image for {image}")
    value = values[0]
    image_id = value.get("Id")
    if not isinstance(image_id, str) or DIGEST_RE.fullmatch(image_id) is None:
        raise ReleaseEvidenceError("docker image inspect did not return a sha256 image ID")
    config = value.get("Config") or {}
    rootfs = value.get("RootFS") or {}
    return {
        "tag": image,
        "image_id": image_id,
        "size_bytes": int(value.get("Size") or 0),
        "architecture": value.get("Architecture"),
        "os": value.get("Os"),
        "repo_digests": list(value.get("RepoDigests") or []),
        "labels": dict(config.get("Labels") or {}),
        "rootfs_diff_ids": list(rootfs.get("Layers") or []),
    }


def _normalize_member_name(name: str) -> str:
    normalized = name.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    path = PurePosixPath(normalized)
    if path.is_absolute() or ".." in path.parts:
        raise ReleaseEvidenceError(f"unsafe member path from docker export: {name!r}")
    return str(path)


def _excluded_runtime_path(name: str) -> bool:
    return any(name == item or name.startswith(item + "/") for item in EPHEMERAL_RUNTIME_PATHS)


def inspect_runtime_files(image: str) -> tuple[dict[str, Any], str]:
    create = subprocess.run(
        ["docker", "create", image],
        check=False,
        capture_output=True,
        text=True,
    )
    if create.returncode != 0:
        raise ReleaseEvidenceError(
            "docker create failed while inventorying runtime files: "
            + (create.stderr or create.stdout).strip()
        )
    container_id = create.stdout.strip()
    if not container_id:
        raise ReleaseEvidenceError("docker create returned an empty container ID")

    entries: list[dict[str, Any]] = []
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            ["docker", "export", container_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert process.stdout is not None
        with tarfile.open(fileobj=process.stdout, mode="r|") as export:
            for member in export:
                name = _normalize_member_name(member.name)
                if not name or _excluded_runtime_path(name):
                    continue
                entry: dict[str, Any] = {
                    "path": "/" + name,
                    "mode": format(stat.S_IMODE(member.mode), "04o"),
                    "uid": member.uid,
                    "gid": member.gid,
                }
                if member.isdir():
                    entry["kind"] = "directory"
                elif member.issym():
                    entry["kind"] = "symlink"
                    entry["link_target"] = member.linkname
                elif member.islnk():
                    entry["kind"] = "hardlink"
                    entry["link_target"] = "/" + _normalize_member_name(member.linkname)
                elif member.isfile():
                    handle = export.extractfile(member)
                    if handle is None:
                        raise ReleaseEvidenceError(f"cannot read exported file {name}")
                    digest = hashlib.sha256()
                    size = 0
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        size += len(chunk)
                        digest.update(chunk)
                    entry.update(
                        {
                            "kind": "file",
                            "size": size,
                            "sha256": digest.hexdigest(),
                        }
                    )
                else:
                    entry["kind"] = "special"
                entries.append(entry)
        stderr = process.stderr.read().decode("utf-8", "replace") if process.stderr else ""
        if process.wait() != 0:
            raise ReleaseEvidenceError(f"docker export failed: {stderr.strip()}")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        subprocess.run(
            ["docker", "rm", "-f", container_id],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    entries.sort(key=lambda item: item["path"])
    tree = hashlib.sha256()
    for entry in entries:
        tree.update(
            canonical_bytes(
                {
                    key: entry.get(key)
                    for key in (
                        "path",
                        "kind",
                        "mode",
                        "uid",
                        "gid",
                        "size",
                        "sha256",
                        "link_target",
                    )
                }
            )
        )
        tree.update(b"\n")
    tree_digest = "sha256:" + tree.hexdigest()
    return (
        {
            "scope": "merged container rootfs; dev/proc/sys and Docker-generated resolv/hosts files excluded",
            "file_count": len(entries),
            "tree_digest": tree_digest,
            "files": entries,
        },
        tree_digest,
    )


def inspect_debian_packages(image: str) -> bytes:
    command = (
        "LC_ALL=C dpkg-query -W -f='${binary:Package}\\t${Version}\\t${Architecture}\\n' "
        "| LC_ALL=C sort"
    )
    process = subprocess.run(
        ["docker", "run", "--rm", "--network=none", "--entrypoint", "/bin/sh", image, "-c", command],
        check=False,
        capture_output=True,
    )
    if process.returncode != 0:
        raise ReleaseEvidenceError(
            "dpkg-query failed in the runtime image: "
            + process.stderr.decode("utf-8", "replace").strip()
        )
    lines = [line for line in process.stdout.splitlines() if line.strip()]
    if len(lines) < 20:
        raise ReleaseEvidenceError(
            f"dpkg inventory returned only {len(lines)} packages; expected at least 20"
        )
    return b"\n".join(lines) + b"\n"


def _github_provenance(expected_commit: str) -> dict[str, Any]:
    required = (
        "GITHUB_REPOSITORY",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_SERVER_URL",
        "GITHUB_WORKFLOW_REF",
        "GITHUB_EVENT_NAME",
        "GITHUB_REF",
    )
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        raise ReleaseEvidenceError(
            "missing GitHub Actions provenance environment: " + ", ".join(missing)
        )
    repository = os.environ["GITHUB_REPOSITORY"]
    server = os.environ["GITHUB_SERVER_URL"].rstrip("/")
    run_id = os.environ["GITHUB_RUN_ID"]
    try:
        attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    except ValueError as exc:
        raise ReleaseEvidenceError("GITHUB_RUN_ATTEMPT must be an integer") from exc
    return {
        "source": "github_actions",
        "repository": repository,
        "workflow_ref": os.environ["GITHUB_WORKFLOW_REF"],
        "event_name": os.environ["GITHUB_EVENT_NAME"],
        "ref": os.environ["GITHUB_REF"],
        "head_sha": expected_commit,
        "run_id": run_id,
        "run_attempt": attempt,
        "run_url": f"{server}/{repository}/actions/runs/{run_id}",
    }


def _validate_source_inputs(args: argparse.Namespace) -> None:
    if args.engine not in ENGINES:
        raise ReleaseEvidenceError(f"unsupported engine: {args.engine}")
    if args.version != ENGINES[args.engine]:
        raise ReleaseEvidenceError(
            f"{args.engine} version must be {ENGINES[args.engine]}, got {args.version}"
        )
    if COMMIT_RE.fullmatch(args.commit) is None:
        raise ReleaseEvidenceError("--commit must be a full 40-character lowercase SHA")
    if COMMIT_RE.fullmatch(args.source_revision) is None:
        raise ReleaseEvidenceError(
            "--source-revision must be a full 40-character lowercase SHA"
        )
    if COMMIT_RE.fullmatch(args.source_tree) is None:
        raise ReleaseEvidenceError("--source-tree must be a full 40-character lowercase SHA")
    if SHA256_RE.fullmatch(args.source_sha256) is None:
        raise ReleaseEvidenceError("--source-sha256 must be 64 lowercase hex characters")


def _validate_labels(
    labels: dict[str, Any],
    engine: str,
    version: str,
    source_url: str,
    source_sha256: str,
    source_revision: str,
) -> None:
    required = {
        "org.opencontainers.image.version": version,
        "org.opencontainers.image.revision": source_revision,
        "org.opencontainers.image.source.url": source_url,
        "org.opencontainers.image.source.sha256": source_sha256,
        "org.xbits.image.role": "runtime-engine",
        "org.xbits.image.stage": "final",
        "org.xbits.image.delivery_eligible": "true",
    }
    mismatches = [
        f"{key}={labels.get(key)!r} expected {value!r}"
        for key, value in required.items()
        if labels.get(key) != value
    ]
    if labels.get("org.opencontainers.image.title") != f"xbits-{engine}":
        mismatches.append("org.opencontainers.image.title does not match the engine")
    if mismatches:
        raise ReleaseEvidenceError("image labels do not match release inputs: " + "; ".join(mismatches))


def create_release_evidence(args: argparse.Namespace) -> Path:
    _validate_source_inputs(args)
    output_dir = args.output_dir.resolve()
    oci_archive = args.oci_archive.resolve()
    if not oci_archive.is_file():
        raise ReleaseEvidenceError(f"OCI archive does not exist: {oci_archive}")
    output_dir.mkdir(parents=True, exist_ok=True)

    oci = inspect_oci_layout(oci_archive)
    loaded = inspect_loaded_image(args.image)
    _validate_labels(
        loaded["labels"],
        args.engine,
        args.version,
        args.source_url,
        args.source_sha256,
        args.source_revision,
    )
    if loaded["os"] != "linux" or loaded["architecture"] != "amd64":
        raise ReleaseEvidenceError("loaded image is not linux/amd64")
    if loaded["image_id"] != oci["config_digest"]:
        raise ReleaseEvidenceError(
            "loaded image ID differs from the OCI config digest: "
            f"{loaded['image_id']} != {oci['config_digest']}"
        )
    if loaded["rootfs_diff_ids"] != oci["rootfs_diff_ids"]:
        raise ReleaseEvidenceError("loaded rootfs diff IDs differ from the OCI config")
    if not oci["layers"] or len(oci["layers"]) != len(oci["rootfs_diff_ids"]):
        raise ReleaseEvidenceError("OCI layer count is zero or differs from rootfs diff IDs")

    runtime, _ = inspect_runtime_files(args.image)
    deb_packages = inspect_debian_packages(args.image)
    runtime_path = output_dir / f"xbits-{args.engine}-runtime-files.json"
    deb_path = output_dir / f"xbits-{args.engine}-deb-packages.txt"
    write_json(
        runtime_path,
        {
            "schema_version": SCHEMA_VERSION,
            "engine": args.engine,
            "version": args.version,
            "image_id": loaded["image_id"],
            **runtime,
        },
    )
    deb_path.write_bytes(deb_packages)

    artifact_name = (
        f"xbits-engine-{args.engine}-{args.version}-linux-amd64-{args.commit}"
    )
    source = {
        "repository": args.source_repository,
        "revision": args.source_revision,
        "tree": args.source_tree,
        "url": args.source_url,
        "sha256": args.source_sha256,
    }
    artifact_paths = (oci_archive, runtime_path, deb_path)
    artifacts = [
        {
            "name": path.name,
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }
        for path in artifact_paths
    ]
    for compressed in (oci_archive.with_suffix(oci_archive.suffix + ".zst"), Path(str(oci_archive) + ".zst")):
        if compressed.is_file():
            artifacts.append(
                {
                    "name": compressed.name,
                    "sha256": sha256_file(compressed),
                    "size_bytes": compressed.stat().st_size,
                    "compression": "zstd",
                }
            )
            break

    document = {
        "schema_version": SCHEMA_VERSION,
        "status": "pass",
        "created_at": utc_now(),
        "artifact_name": artifact_name,
        "engine": args.engine,
        "version": args.version,
        "platform": dict(PLATFORM),
        "source": source,
        "build": _github_provenance(args.commit),
        "image": {
            **loaded,
            "manifest_digest": oci["manifest_digest"],
            "config_digest": oci["config_digest"],
            "oci_index_digest": oci["oci_index_digest"],
            "rootfs_diff_ids": oci["rootfs_diff_ids"],
            "layers": oci["layers"],
        },
        "runtime_inventory": {
            "file": runtime_path.name,
            "sha256": sha256_file(runtime_path),
            "file_count": runtime["file_count"],
            "tree_digest": runtime["tree_digest"],
        },
        "debian_packages": {
            "file": deb_path.name,
            "sha256": sha256_file(deb_path),
            "package_count": len(deb_packages.splitlines()),
        },
        "artifacts": artifacts,
    }
    release_path = output_dir / "image-release.json"
    write_json(release_path, document)

    checksum_path = output_dir / "SHA256SUMS"
    checksum_lines = []
    for path in sorted((*artifact_paths, release_path), key=lambda item: item.name):
        checksum_lines.append(f"{sha256_file(path)}  {path.name}\n")
    checksum_path.write_text("".join(checksum_lines), encoding="utf-8")
    return release_path


def _load_json_object(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseEvidenceError(f"cannot load {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ReleaseEvidenceError(f"{path} must contain a JSON object")
    return value


def _verified_artifact_entries(release_dir: Path, document: dict[str, Any]) -> list[dict[str, Any]]:
    entries = document.get("artifacts")
    if not isinstance(entries, list) or not entries:
        raise ReleaseEvidenceError("image-release.json artifacts must be a non-empty list")
    verified: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ReleaseEvidenceError("image-release.json artifact entry must be an object")
        name = entry.get("name")
        expected = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        if not isinstance(name, str) or not name or PurePosixPath(name).name != name:
            raise ReleaseEvidenceError(f"unsafe artifact name: {name!r}")
        if not isinstance(expected, str) or SHA256_RE.fullmatch(expected) is None:
            raise ReleaseEvidenceError(f"invalid artifact SHA-256 for {name}")
        path = release_dir / name
        if not path.is_file():
            raise ReleaseEvidenceError(f"release artifact is missing: {path}")
        actual_size = path.stat().st_size
        if not isinstance(expected_size, int) or expected_size != actual_size:
            raise ReleaseEvidenceError(f"release artifact size changed: {name}")
        actual = sha256_file(path)
        if actual != expected:
            raise ReleaseEvidenceError(f"release artifact digest changed: {name}")
        verified.append({**entry, "verified": True})
    return verified


def aggregate_release_dirs(input_root: Path, output_dir: Path, expected_commit: str) -> Path:
    if COMMIT_RE.fullmatch(expected_commit) is None:
        raise ReleaseEvidenceError("--expected-commit must be a full 40-character SHA")
    release_paths = sorted(input_root.rglob("image-release.json"))
    if not release_paths:
        raise ReleaseEvidenceError("no image-release.json files were downloaded")

    images: list[dict[str, Any]] = []
    seen: set[str] = set()
    run_coordinates: set[tuple[str, int, str]] = set()
    for release_path in release_paths:
        release_dir = release_path.parent
        document = _load_json_object(release_path)
        if document.get("schema_version") != SCHEMA_VERSION or document.get("status") != "pass":
            raise ReleaseEvidenceError(f"unsupported or failing release record: {release_path}")
        engine = document.get("engine")
        version = document.get("version")
        if engine not in ENGINES or version != ENGINES[engine]:
            raise ReleaseEvidenceError(f"unexpected engine/version in {release_path}")
        if engine in seen:
            raise ReleaseEvidenceError(f"duplicate engine release record: {engine}")
        seen.add(engine)
        build = document.get("build") or {}
        if build.get("head_sha") != expected_commit:
            raise ReleaseEvidenceError(
                f"{engine} build head {build.get('head_sha')!r} differs from {expected_commit}"
            )
        run_coordinates.add(
            (
                str(build.get("run_id")),
                int(build.get("run_attempt")),
                str(build.get("repository")),
            )
        )
        verified_artifacts = _verified_artifact_entries(release_dir, document)
        images.append(
            {
                "engine": engine,
                "version": version,
                "artifact_name": document["artifact_name"],
                "platform": document["platform"],
                "source": document["source"],
                "build": build,
                "image": document["image"],
                "runtime_inventory": document["runtime_inventory"],
                "debian_packages": document["debian_packages"],
                "artifacts": verified_artifacts,
                "evidence_record": {
                    "path": str(release_path.relative_to(input_root)),
                    "sha256": sha256_file(release_path),
                },
            }
        )
    missing = sorted(set(ENGINES) - seen)
    if missing:
        raise ReleaseEvidenceError("missing engine release records: " + ", ".join(missing))
    if len(run_coordinates) != 1:
        raise ReleaseEvidenceError("engine release records span multiple workflow runs")

    output_dir.mkdir(parents=True, exist_ok=True)
    run_id, run_attempt, repository = next(iter(run_coordinates))
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    document = {
        "schema_version": SCHEMA_VERSION,
        "status": "pass",
        "generated_at": utc_now(),
        "local_only": False,
        "evidence_source": "github_actions",
        "head_sha": expected_commit,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "run_url": f"{server}/{repository}/actions/runs/{run_id}",
        "images": sorted(images, key=lambda item: item["engine"]),
    }
    images_path = output_dir / "images.json"
    alias_path = output_dir / "images-actions.json"
    write_json(images_path, document)
    shutil.copyfile(images_path, alias_path)
    preflight_path = output_dir / "engine-images.json"
    write_json(
        preflight_path,
        build_preflight_manifest(
            document,
            source_manifest_sha256=sha256_file(images_path),
            expected_commit=expected_commit,
        ),
    )
    checksum_path = output_dir / "SHA256SUMS"
    checksum_path.write_text(
        "".join(
            f"{sha256_file(path)}  {path.name}\n"
            for path in (images_path, alias_path, preflight_path)
        ),
        encoding="utf-8",
    )
    return images_path


def _validate_run_metadata(metadata: dict[str, Any], document: dict[str, Any]) -> None:
    if metadata.get("status") != "completed" or metadata.get("conclusion") != "success":
        raise ReleaseEvidenceError("engine image workflow run did not complete successfully")
    if metadata.get("path") != ".github/workflows/engine-images.yml":
        raise ReleaseEvidenceError("engine image artifact came from an unexpected workflow")
    if metadata.get("head_sha") != document.get("head_sha"):
        raise ReleaseEvidenceError("engine image workflow run head differs from images.json")
    if str(metadata.get("id")) != str(document.get("run_id")):
        raise ReleaseEvidenceError("engine image workflow run id differs from images.json")
    if metadata.get("run_attempt") != document.get("run_attempt"):
        raise ReleaseEvidenceError("engine image workflow attempt differs from images.json")
    if metadata.get("html_url") != document.get("run_url"):
        raise ReleaseEvidenceError("engine image workflow URL differs from images.json")


def _validate_artifact_metadata(
    metadata: dict[str, Any], document: dict[str, Any], expected_commit: str
) -> None:
    expected_name = f"engine-images-linux-amd64-{expected_commit}"
    if metadata.get("name") != expected_name:
        raise ReleaseEvidenceError(
            f"engine image aggregate artifact must be named {expected_name}"
        )
    if metadata.get("expired") is not False:
        raise ReleaseEvidenceError("engine image aggregate artifact is expired")
    digest = metadata.get("digest")
    if not isinstance(digest, str) or DIGEST_RE.fullmatch(digest) is None:
        raise ReleaseEvidenceError("engine image aggregate artifact digest is invalid")
    workflow_run = metadata.get("workflow_run")
    if not isinstance(workflow_run, dict):
        raise ReleaseEvidenceError("engine image aggregate artifact has no workflow run")
    if str(workflow_run.get("id")) != str(document.get("run_id")):
        raise ReleaseEvidenceError("engine image artifact run id differs from images.json")
    if workflow_run.get("head_sha") != expected_commit:
        raise ReleaseEvidenceError("engine image artifact head differs from the requested commit")


def _validate_db_plugin_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Validate the immutable final DB image registered from its Actions build."""
    if entry.get("engine") != "db_plugin":
        raise ReleaseEvidenceError("DB plugin entry has an unexpected engine")
    if entry.get("pending_actions_build") is True:
        raise ReleaseEvidenceError("DB plugin image Actions build is still pending")
    if entry.get("delivery_eligible") is not True:
        raise ReleaseEvidenceError("DB plugin image is not delivery eligible")
    source_commit = entry.get("source_commit")
    if not isinstance(source_commit, str) or COMMIT_RE.fullmatch(source_commit) is None:
        raise ReleaseEvidenceError("DB plugin image source commit is invalid")
    tag = entry.get("image")
    image_id = entry.get("image_id")
    expected_tag = f"xbits-zeek-db:{source_commit}"
    if tag != expected_tag:
        raise ReleaseEvidenceError("DB plugin image tag is not bound to its source commit")
    if not isinstance(image_id, str) or DIGEST_RE.fullmatch(image_id) is None:
        raise ReleaseEvidenceError("DB plugin image id is invalid")
    tags = entry.get("tags")
    if tags != {tag: image_id}:
        raise ReleaseEvidenceError("DB plugin image tags do not bind the immutable image id")
    source_tree = entry.get("source_tree")
    if not isinstance(source_tree, str) or COMMIT_RE.fullmatch(source_tree) is None:
        raise ReleaseEvidenceError("DB plugin image source tree is invalid")

    build = entry.get("build")
    if not isinstance(build, dict):
        raise ReleaseEvidenceError("DB plugin image build evidence is missing")
    if build.get("source") != "github_actions" or build.get("workflow") != DB_IMAGE_WORKFLOW:
        raise ReleaseEvidenceError("DB plugin image is not bound to its GitHub Actions workflow")
    if build.get("head_sha") != source_commit:
        raise ReleaseEvidenceError("DB plugin image Actions head differs from its source commit")
    run_id = build.get("run_id")
    if isinstance(run_id, bool) or not isinstance(run_id, (str, int)) or not str(run_id).isdigit():
        raise ReleaseEvidenceError("DB plugin image run id is invalid")
    repository = os.environ.get("GITHUB_REPOSITORY", "Cxiyuan/xbits-NTM")
    expected_run_url = f"https://github.com/{repository}/actions/runs/{run_id}"
    if build.get("run_url") != expected_run_url:
        raise ReleaseEvidenceError("DB plugin image run URL is not the current repository run")
    artifact_id = build.get("artifact_id")
    if (
        isinstance(artifact_id, bool)
        or not isinstance(artifact_id, (str, int))
        or not str(artifact_id).isdigit()
    ):
        raise ReleaseEvidenceError("DB plugin image artifact id is invalid")
    expected_artifact_name = f"xbits-zeek-db-image-{source_commit}"
    if build.get("artifact_name") != expected_artifact_name:
        raise ReleaseEvidenceError("DB plugin image artifact name is invalid")
    for field in (
        "artifact_digest",
        "archive_sha256",
        "image_release_sha256",
        "runtime_manifest_sha256",
        "packages_manifest_sha256",
    ):
        if field == "artifact_digest":
            if not isinstance(build.get(field), str) or DIGEST_RE.fullmatch(build[field]) is None:
                raise ReleaseEvidenceError(f"DB plugin image {field} is invalid")
        elif not isinstance(build.get(field), str) or SHA256_RE.fullmatch(build[field]) is None:
            raise ReleaseEvidenceError(f"DB plugin image {field} is invalid")
    expected_archive = f"xbits-zeek-db-{source_commit}.docker.tar.zst"
    if build.get("archive_name") != expected_archive:
        raise ReleaseEvidenceError("DB plugin image archive name is invalid")
    return entry


def build_preflight_manifest(
    document: dict[str, Any],
    *,
    source_manifest_sha256: str,
    expected_commit: str,
    run_metadata: dict[str, Any] | None = None,
    artifact_metadata: dict[str, Any] | None = None,
    base_inventory_path: Path | None = None,
    aggregate_engine_images_path: Path | None = None,
) -> dict[str, Any]:
    """Convert aggregate evidence into the capture preflight inventory shape."""
    if COMMIT_RE.fullmatch(expected_commit) is None:
        raise ReleaseEvidenceError("--expected-commit must be a full 40-character SHA")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ReleaseEvidenceError("aggregate images.json has an unsupported schema")
    if document.get("status") != "pass" or document.get("local_only") is not False:
        raise ReleaseEvidenceError("aggregate images.json is not successful Actions evidence")
    if document.get("evidence_source") != "github_actions":
        raise ReleaseEvidenceError("aggregate images.json is not bound to GitHub Actions")
    if document.get("head_sha") != expected_commit:
        raise ReleaseEvidenceError("aggregate images.json head differs from --expected-commit")
    if SHA256_RE.fullmatch(source_manifest_sha256) is None:
        raise ReleaseEvidenceError("aggregate images.json SHA-256 is invalid")
    release_inputs = (
        run_metadata,
        artifact_metadata,
        base_inventory_path,
        aggregate_engine_images_path,
    )
    supplied_release_inputs = sum(value is not None for value in release_inputs)
    if supplied_release_inputs not in (0, len(release_inputs)):
        raise ReleaseEvidenceError(
            "run metadata, artifact metadata, base inventory, and aggregate "
            "engine manifest must be supplied together"
        )
    if supplied_release_inputs:
        assert run_metadata is not None
        assert artifact_metadata is not None
        assert base_inventory_path is not None
        assert aggregate_engine_images_path is not None
        _validate_run_metadata(run_metadata, document)
        _validate_artifact_metadata(artifact_metadata, document, expected_commit)

    aggregate_images = document.get("images")
    if not isinstance(aggregate_images, list):
        raise ReleaseEvidenceError("aggregate images.json images must be a list")
    converted: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in aggregate_images:
        if not isinstance(item, dict):
            raise ReleaseEvidenceError("aggregate image entry must be an object")
        engine = item.get("engine")
        version = item.get("version")
        image = item.get("image")
        if engine not in ENGINES or version != ENGINES[engine]:
            raise ReleaseEvidenceError("aggregate image entry has an unexpected engine/version")
        if engine in seen:
            raise ReleaseEvidenceError(f"aggregate image entry is duplicated: {engine}")
        seen.add(engine)
        if not isinstance(image, dict):
            raise ReleaseEvidenceError(f"aggregate {engine}.image must be an object")
        tag = image.get("tag")
        image_id = image.get("image_id")
        if not isinstance(tag, str) or not tag or "\n" in tag or "\r" in tag:
            raise ReleaseEvidenceError(f"aggregate {engine}.image.tag is invalid")
        if not isinstance(image_id, str) or DIGEST_RE.fullmatch(image_id) is None:
            raise ReleaseEvidenceError(f"aggregate {engine}.image.image_id is invalid")
        for field in ("manifest_digest", "config_digest", "oci_index_digest"):
            value = image.get(field)
            if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
                raise ReleaseEvidenceError(f"aggregate {engine}.image.{field} is invalid")
        converted.append(
            {
                "engine": engine,
                "version": version,
                "image": tag,
                "image_id": image_id,
                "tags": {tag: image_id},
                "manifest_digest": image["manifest_digest"],
                "config_digest": image["config_digest"],
                "oci_index_digest": image["oci_index_digest"],
                "build": item.get("build"),
                "source": item.get("source"),
                "artifact_name": item.get("artifact_name"),
            }
        )
    missing = sorted(set(ENGINES) - seen)
    if missing:
        raise ReleaseEvidenceError("aggregate images.json is missing: " + ", ".join(missing))

    base_metadata: dict[str, str] | None = None
    if base_inventory_path is not None:
        base_document = _load_json_object(base_inventory_path)
        base_images = base_document.get("images")
        if not isinstance(base_images, list):
            raise ReleaseEvidenceError("base engine inventory images must be a list")
        db_entries = [
            item
            for item in base_images
            if isinstance(item, dict) and item.get("engine") == "db_plugin"
        ]
        if supplied_release_inputs:
            if len(db_entries) != 1:
                raise ReleaseEvidenceError(
                    "base inventory must contain exactly one DB plugin entry"
                )
            db_entry = db_entries[0]
            if db_entry.get("pending_actions_build") is not True:
                db_entry = _validate_db_plugin_entry(db_entry)
                zeek_entries = [item for item in converted if item.get("engine") == "zeek"]
                if len(zeek_entries) != 1:
                    raise ReleaseEvidenceError(
                        "preflight manifest must contain exactly one Zeek entry"
                    )
                if db_entry["image_id"] != zeek_entries[0]["image_id"]:
                    raise ReleaseEvidenceError(
                        "DB plugin image id differs from the Zeek deployment image id"
                    )
        for item in base_images:
            if not isinstance(item, dict) or item.get("engine") in ENGINES:
                continue
            converted.append({**item, "inherited_from": "base_inventory"})
        base_metadata = {
            "name": base_inventory_path.name,
            "packaged_name": "engine-images-base.json",
            "sha256": sha256_file(base_inventory_path),
            "engine_entries_replaced": sorted(ENGINES),
        }

    aggregate_engine_metadata: dict[str, str] | None = None
    if aggregate_engine_images_path is not None:
        aggregate_engine_document = _load_json_object(aggregate_engine_images_path)
        if aggregate_engine_document.get("schema_version") != PREFLIGHT_SCHEMA_VERSION:
            raise ReleaseEvidenceError(
                "aggregate engine-images.json has an unsupported schema"
            )
        if (
            aggregate_engine_document.get("status") != "pass"
            or aggregate_engine_document.get("local_only") is not False
            or aggregate_engine_document.get("evidence_source") != "github_actions"
        ):
            raise ReleaseEvidenceError(
                "aggregate engine-images.json is not successful Actions evidence"
            )
        for field in ("head_sha", "run_id", "run_attempt", "run_url"):
            if aggregate_engine_document.get(field) != document.get(field):
                raise ReleaseEvidenceError(
                    f"aggregate engine-images.json {field} differs from images.json"
                )
        aggregate_source = aggregate_engine_document.get("source_manifest")
        if not isinstance(aggregate_source, dict) or aggregate_source.get(
            "sha256"
        ) != source_manifest_sha256:
            raise ReleaseEvidenceError(
                "aggregate engine-images.json source digest differs from images.json"
            )
        aggregate_engine_images = aggregate_engine_document.get("images")
        if not isinstance(aggregate_engine_images, list):
            raise ReleaseEvidenceError(
                "aggregate engine-images.json images must be a list"
            )
        aggregate_by_engine: dict[str, dict[str, Any]] = {}
        source_by_engine: dict[str, dict[str, Any]] = {}
        for entry in aggregate_images:
            source_by_engine[entry["engine"]] = entry
        for entry in aggregate_engine_images:
            if not isinstance(entry, dict) or entry.get("engine") not in ENGINES:
                raise ReleaseEvidenceError(
                    "aggregate engine-images.json has an unexpected engine"
                )
            if entry["engine"] in aggregate_by_engine:
                raise ReleaseEvidenceError(
                    f"aggregate engine-images.json duplicates {entry['engine']}"
                )
            aggregate_by_engine[entry["engine"]] = entry
        if set(aggregate_by_engine) != set(ENGINES):
            raise ReleaseEvidenceError(
                "aggregate engine-images.json must contain exactly the three engines"
            )
        for engine in ENGINES:
            source_image = source_by_engine[engine].get("image")
            if not isinstance(source_image, dict):
                raise ReleaseEvidenceError(
                    f"aggregate {engine} image coordinates must be an object"
                )
            engine_image = aggregate_by_engine[engine]
            if (
                engine_image.get("image") != source_image.get("tag")
                or engine_image.get("image_id") != source_image.get("image_id")
            ):
                raise ReleaseEvidenceError(
                    f"aggregate {engine} image differs between manifests"
                )
        aggregate_engine_metadata = {
            "name": aggregate_engine_images_path.name,
            "sha256": sha256_file(aggregate_engine_images_path),
        }

    result: dict[str, Any] = {
        "schema_version": PREFLIGHT_SCHEMA_VERSION,
        "status": "pass",
        "generated_at": document.get("generated_at") or utc_now(),
        "local_only": False,
        "evidence_source": "github_actions",
        "head_sha": expected_commit,
        "run_id": document["run_id"],
        "run_attempt": document["run_attempt"],
        "run_url": document["run_url"],
        "source_manifest": {
            "name": "images.json",
            "packaged_name": "engine-images-source.json",
            "sha256": source_manifest_sha256,
        },
        "images": sorted(converted, key=lambda item: str(item.get("engine"))),
    }
    if run_metadata is not None and artifact_metadata is not None:
        result["workflow_run"] = {
            "id": run_metadata["id"],
            "attempt": run_metadata["run_attempt"],
            "head_sha": run_metadata["head_sha"],
            "url": run_metadata["html_url"],
            "path": run_metadata["path"],
        }
        result["aggregate_artifact"] = {
            "id": artifact_metadata["id"],
            "name": artifact_metadata["name"],
            "packaged_name": "engine-images-artifact.zip",
            "digest": artifact_metadata["digest"],
            "archive_download_url": artifact_metadata.get("archive_download_url"),
        }
    if base_metadata is not None:
        result["base_inventory"] = base_metadata
    if aggregate_engine_metadata is not None:
        result["derived_from_aggregate"] = {
            "transformation": "capture-preflight-enrichment-v2",
            "engine_images": {
                "name": "engine-images.json",
                "sha256": aggregate_engine_metadata["sha256"],
            },
        }
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser("inspect")
    inspect_parser.add_argument("--engine", choices=sorted(ENGINES), required=True)
    inspect_parser.add_argument("--version", required=True)
    inspect_parser.add_argument("--commit", required=True)
    inspect_parser.add_argument("--image", required=True)
    inspect_parser.add_argument("--oci-archive", type=Path, required=True)
    inspect_parser.add_argument("--output-dir", type=Path, required=True)
    inspect_parser.add_argument("--source-repository", required=True)
    inspect_parser.add_argument("--source-revision", required=True)
    inspect_parser.add_argument("--source-tree", required=True)
    inspect_parser.add_argument("--source-url", required=True)
    inspect_parser.add_argument("--source-sha256", required=True)

    aggregate_parser = subparsers.add_parser("aggregate")
    aggregate_parser.add_argument("--input-root", type=Path, required=True)
    aggregate_parser.add_argument("--output-dir", type=Path, required=True)
    aggregate_parser.add_argument("--expected-commit", required=True)

    preflight_parser = subparsers.add_parser("preflight")
    preflight_parser.add_argument("--aggregate-images", type=Path, required=True)
    preflight_parser.add_argument("--output", type=Path, required=True)
    preflight_parser.add_argument("--expected-commit", required=True)
    preflight_parser.add_argument("--run-metadata", type=Path)
    preflight_parser.add_argument("--artifact-metadata", type=Path)
    preflight_parser.add_argument("--base-inventory", type=Path)
    preflight_parser.add_argument("--aggregate-engine-images", type=Path)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "inspect":
            create_release_evidence(args)
        elif args.command == "aggregate":
            aggregate_release_dirs(
                args.input_root.resolve(),
                args.output_dir.resolve(),
                args.expected_commit,
            )
        else:
            aggregate_path = args.aggregate_images.resolve()
            run_metadata = (
                _load_json_object(args.run_metadata.resolve())
                if args.run_metadata is not None
                else None
            )
            artifact_metadata = (
                _load_json_object(args.artifact_metadata.resolve())
                if args.artifact_metadata is not None
                else None
            )
            document = build_preflight_manifest(
                _load_json_object(aggregate_path),
                source_manifest_sha256=sha256_file(aggregate_path),
                expected_commit=args.expected_commit,
                run_metadata=run_metadata,
                artifact_metadata=artifact_metadata,
                base_inventory_path=(
                    args.base_inventory.resolve()
                    if args.base_inventory is not None
                    else None
                ),
                aggregate_engine_images_path=(
                    args.aggregate_engine_images.resolve()
                    if args.aggregate_engine_images is not None
                    else None
                ),
            )
            write_json(args.output.resolve(), document)
    except ReleaseEvidenceError as exc:
        print(f"release evidence error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
