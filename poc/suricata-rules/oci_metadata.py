#!/usr/bin/env python3
"""Validate an OCI rules image archive and emit a verifiable build manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

from ruleset_common import (
    HEX64_RE,
    RULESET_VERSION_RE,
    RulesetError,
    load_json_object,
    sha256_file,
)


BUILD_MANIFEST_SCHEMA = "xbits.suricata-rules-image-build/v1"
OCI_INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
OCI_CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
OCI_VERSION_LABEL = "org.opencontainers.image.version"
OCI_REVISION_LABEL = "org.opencontainers.image.revision"
RULESET_SHA_LABEL = "io.xbits.ruleset.sha256"
OCI_REF_NAME_ANNOTATION = "org.opencontainers.image.ref.name"
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
IMAGE_TAG_RE = re.compile(
    r"^(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*:"
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"
)


def _require_git_sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or GIT_SHA_RE.fullmatch(value) is None:
        raise RulesetError(f"{label} must be a lowercase 40-hex commit SHA")
    return value


def _require_image_tag(value: Any) -> tuple[str, str]:
    if not isinstance(value, str) or IMAGE_TAG_RE.fullmatch(value) is None:
        raise RulesetError(
            "image_tag must be a lowercase repository plus a valid tag, "
            "for example xbits-suricata-rules:et-open-2026-12-11-v1"
        )
    return value, value.rsplit(":", 1)[1]


def _require_ref_annotation(
    root_descriptor: dict[str, Any],
    *,
    image_tag: str,
    tag_name: str,
) -> None:
    annotations = root_descriptor.get("annotations")
    if not isinstance(annotations, dict):
        raise RulesetError("OCI root descriptor is missing image tag annotations")
    ref_name = annotations.get(OCI_REF_NAME_ANNOTATION)
    if ref_name not in {tag_name, image_tag}:
        raise RulesetError(
            "OCI image tag annotation does not match the requested image_tag"
        )


def _load_member(archive: tarfile.TarFile, name: str) -> bytes:
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise RulesetError(f"OCI archive is missing {name}") from exc
    if not member.isreg():
        raise RulesetError(f"OCI archive member is not a regular file: {name}")
    extracted = archive.extractfile(member)
    if extracted is None:
        raise RulesetError(f"cannot read OCI archive member: {name}")
    return extracted.read()


def _blob_name(digest: str) -> str:
    if not digest.startswith("sha256:") or len(digest) != 71:
        raise RulesetError(f"unsupported OCI digest: {digest!r}")
    return f"blobs/sha256/{digest[7:]}"


def _verified_blob(
    archive: tarfile.TarFile,
    descriptor: dict[str, Any],
    label: str,
) -> tuple[bytes, dict[str, Any]]:
    digest = str(descriptor.get("digest", ""))
    blob = _load_member(archive, _blob_name(digest))
    actual = "sha256:" + hashlib.sha256(blob).hexdigest()
    if actual != digest:
        raise RulesetError(f"{label} digest mismatch: expected {digest}, got {actual}")
    size = descriptor.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size != len(blob):
        raise RulesetError(f"{label} size mismatch in OCI descriptor")
    return blob, descriptor


def _load_json_blob(
    archive: tarfile.TarFile,
    descriptor: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    blob, _ = _verified_blob(archive, descriptor, label)
    try:
        document = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RulesetError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise RulesetError(f"{label} must be a JSON object")
    return document


def _select_image_manifest(
    archive: tarfile.TarFile,
    root_descriptor: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    media_type = root_descriptor.get("mediaType")
    if media_type == OCI_MANIFEST_TYPE:
        descriptor = root_descriptor
        manifest = _load_json_blob(archive, descriptor, "image manifest")
    elif media_type == OCI_INDEX_TYPE:
        index = _load_json_blob(archive, root_descriptor, "image index")
        candidates = [
            item
            for item in index.get("manifests", [])
            if isinstance(item, dict)
            and item.get("platform", {}).get("os") == "linux"
            and item.get("platform", {}).get("architecture") == "amd64"
        ]
        if len(candidates) != 1:
            raise RulesetError(
                "OCI image index must contain exactly one linux/amd64 manifest"
            )
        descriptor = candidates[0]
        manifest = _load_json_blob(archive, descriptor, "linux/amd64 image manifest")
    else:
        raise RulesetError(f"unsupported OCI root media type: {media_type!r}")

    if manifest.get("schemaVersion") != 2:
        raise RulesetError("OCI image manifest schemaVersion must be 2")
    if manifest.get("mediaType") not in (None, OCI_MANIFEST_TYPE):
        raise RulesetError("OCI image manifest mediaType drifted")
    config_descriptor = manifest.get("config")
    if not isinstance(config_descriptor, dict):
        raise RulesetError("OCI image manifest is missing config descriptor")
    if config_descriptor.get("mediaType") != OCI_CONFIG_TYPE:
        raise RulesetError("OCI image config mediaType drifted")
    config = _load_json_blob(archive, config_descriptor, "image config")
    return descriptor, manifest, config


def inspect_oci_archive(
    oci_archive: Path,
    release_manifest_path: Path,
    *,
    source_commit: str,
    image_tag: str,
) -> dict[str, Any]:
    oci_archive = Path(oci_archive)
    release_manifest_path = Path(release_manifest_path)
    source_commit = _require_git_sha(source_commit, "source_commit")
    image_tag, tag_name = _require_image_tag(image_tag)
    release = load_json_object(release_manifest_path, "release manifest")
    if release.get("schema") != "xbits.suricata-rules-release/v1":
        raise RulesetError("release manifest schema drifted")
    ruleset_version = release.get("ruleset_version")
    ruleset_sha256 = release.get("ruleset_sha256")
    if (
        not isinstance(ruleset_version, str)
        or RULESET_VERSION_RE.fullmatch(ruleset_version) is None
    ):
        raise RulesetError("release manifest ruleset_version is invalid")
    if (
        not isinstance(ruleset_sha256, str)
        or HEX64_RE.fullmatch(ruleset_sha256) is None
    ):
        raise RulesetError(
            "release manifest ruleset_sha256 must be lowercase 64-hex"
        )

    try:
        with tarfile.open(oci_archive, mode="r:") as archive:
            layout_raw = _load_member(archive, "oci-layout")
            try:
                layout = json.loads(layout_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RulesetError(f"invalid oci-layout: {exc}") from exc
            if layout != {"imageLayoutVersion": "1.0.0"}:
                raise RulesetError("unsupported OCI image layout version")

            index_raw = _load_member(archive, "index.json")
            try:
                index = json.loads(index_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RulesetError(f"invalid OCI index.json: {exc}") from exc
            manifests = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(manifests, list) or len(manifests) != 1:
                raise RulesetError(
                    "OCI index.json must contain exactly one image descriptor"
                )
            root_descriptor = manifests[0]
            if not isinstance(root_descriptor, dict):
                raise RulesetError("OCI root descriptor must be an object")
            if root_descriptor.get("mediaType") not in {
                OCI_MANIFEST_TYPE,
                OCI_INDEX_TYPE,
            }:
                raise RulesetError(
                    f"unsupported OCI root media type: {root_descriptor.get('mediaType')!r}"
                )
            _require_ref_annotation(
                root_descriptor,
                image_tag=image_tag,
                tag_name=tag_name,
            )
            _verified_blob(archive, root_descriptor, "OCI root descriptor")

            image_descriptor, manifest, config = _select_image_manifest(
                archive, root_descriptor
            )
            architecture = config.get("architecture")
            os_name = config.get("os")
            if architecture != "amd64" or os_name != "linux":
                raise RulesetError(
                    f"rules image platform must be linux/amd64, got {os_name}/{architecture}"
                )
            inner_config = config.get("config")
            if not isinstance(inner_config, dict):
                raise RulesetError("image config config field must be an object")
            labels = inner_config.get("Labels") or {}
            if not isinstance(labels, dict):
                raise RulesetError("image config Labels must be an object")
            if labels.get(OCI_VERSION_LABEL) != ruleset_version:
                raise RulesetError(
                    "image version label does not match release manifest ruleset_version"
                )
            if labels.get(OCI_REVISION_LABEL) != source_commit:
                raise RulesetError(
                    "image revision label does not match source_commit"
                )
            if labels.get(RULESET_SHA_LABEL) != ruleset_sha256:
                raise RulesetError(
                    "image ruleset sha256 label does not match release manifest ruleset_sha256"
                )

            layers = manifest.get("layers")
            if not isinstance(layers, list) or not layers:
                raise RulesetError("OCI image manifest must include layers")
            layer_count = 0
            layer_bytes = 0
            for layer in layers:
                if not isinstance(layer, dict):
                    raise RulesetError("OCI layer descriptor must be an object")
                layer_blob, _ = _verified_blob(archive, layer, "OCI layer")
                layer_count += 1
                layer_bytes += len(layer_blob)
    except (OSError, tarfile.TarError) as exc:
        raise RulesetError(f"cannot inspect OCI archive {oci_archive}: {exc}") from exc

    return {
        "schema": BUILD_MANIFEST_SCHEMA,
        "source_commit": source_commit,
        "ruleset_version": ruleset_version,
        "ruleset_sha256": ruleset_sha256,
        "release_manifest_sha256": sha256_file(release_manifest_path),
        "oci_archive": {
            "filename": oci_archive.name,
            "sha256": sha256_file(oci_archive),
            "bytes": oci_archive.stat().st_size,
        },
        "image": {
            "platform": "linux/amd64",
            "image_ref": image_tag,
            "local_tag": tag_name,
            "root_media_type": root_descriptor["mediaType"],
            "root_descriptor_digest": root_descriptor["digest"],
            "manifest_digest": image_descriptor["digest"],
            "config_digest": manifest["config"]["digest"],
            "layer_count": layer_count,
            "layer_bytes": layer_bytes,
            "labels": {
                OCI_VERSION_LABEL: ruleset_version,
                OCI_REVISION_LABEL: source_commit,
                RULESET_SHA_LABEL: ruleset_sha256,
            },
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a rules image OCI archive and write its build manifest."
    )
    parser.add_argument("--oci-archive", required=True, type=Path)
    parser.add_argument("--release-manifest", required=True, type=Path)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--image-tag", required=True)
    parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        manifest = inspect_oci_archive(
            args.oci_archive,
            args.release_manifest,
            source_commit=args.source_commit,
            image_tag=args.image_tag,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
