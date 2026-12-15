#!/usr/bin/env python3
"""Publish a verified rules OCI archive to GHCR with digest identity."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from oci_metadata import BUILD_MANIFEST_SCHEMA, inspect_oci_archive
from ruleset_common import (
    HEX64_RE,
    RULESET_VERSION_RE,
    RulesetError,
    load_json_object,
    sha256_file,
)


PUBLISH_MANIFEST_SCHEMA = "xbits.suricata-rules-image-publish/v2"
PUBLISH_MANIFEST_NAME = "publish-manifest.json"
SHA256SUMS_NAME = "SHA256SUMS"
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
RUN_NUMBER_RE = re.compile(r"^[1-9][0-9]*$")
GHCR_REPOSITORY_RE = re.compile(
    r"^ghcr\.io/[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)+$"
)
DOCKER_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")

_HARD_REGISTRY_FAILURE_MARKERS = (
    "unauthorized",
    "authentication required",
    "permission_denied",
    "access denied",
    "forbidden",
    "dial tcp",
    "connection refused",
    "connection reset",
    "i/o timeout",
    "timed out",
    "timeout",
    "no such host",
    "network is unreachable",
    "no route to host",
    "tls handshake",
    "x509:",
    "certificate verify",
    "too many requests",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
    "internal server error",
    "unexpected eof",
)
_DENIED_RE = re.compile(r"(?:^|[\s:])(?:denied)(?:[\s:]|$)", re.IGNORECASE)
_FAILURE_STATUS_RE = re.compile(
    r"\b(?:http|status(?:\s+code)?|response(?:\s+status)?)\b[^\n]{0,24}"
    r"\b(?:401|403|429|5[0-9]{2})\b",
    re.IGNORECASE,
)
_MANIFEST_UNKNOWN_RE = re.compile(r"\bmanifest[\s_]+unknown\b", re.IGNORECASE)
_EXPLICIT_404_RE = re.compile(
    r"(?:\b404\s+not\s+found\b|"
    r"\b(?:http|status(?:\s+code)?|response(?:\s+status)?)\b[^\n]{0,24}\b404\b|"
    r"\b404\b[^\n]{0,24}\b(?:not\s+found|manifest\s+unknown)\b)",
    re.IGNORECASE,
)


def _require_git_sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or GIT_SHA_RE.fullmatch(value) is None:
        raise RulesetError(f"{label} must be a lowercase 40-hex commit SHA")
    return value


def _require_digest(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.startswith("sha256:")
        or HEX64_RE.fullmatch(value[7:]) is None
    ):
        raise RulesetError(f"{label} must be a sha256 digest")
    return value


def _require_run_number(value: Any, label: str) -> str:
    if not isinstance(value, str) or RUN_NUMBER_RE.fullmatch(value) is None:
        raise RulesetError(f"{label} must be a positive decimal run number")
    return value


def _validate_ghcr_repository(repository: str) -> str:
    if (
        not isinstance(repository, str)
        or GHCR_REPOSITORY_RE.fullmatch(repository) is None
        or ".." in repository
    ):
        raise RulesetError(
            "repository must be a lowercase ghcr.io/<owner>/<name> path"
        )
    return repository


def compute_trace_tag(
    ruleset_version: str,
    source_commit: str,
    run_id: str,
    run_attempt: str,
) -> str:
    """Return a traceable, attempt-unique tag; the OCI digest stays the identity."""

    if (
        not isinstance(ruleset_version, str)
        or RULESET_VERSION_RE.fullmatch(ruleset_version) is None
    ):
        raise RulesetError("ruleset_version is invalid")
    source_commit = _require_git_sha(source_commit, "source_commit")
    run_id = _require_run_number(run_id, "run_id")
    run_attempt = _require_run_number(run_attempt, "run_attempt")

    suffix = f"-{source_commit}-r{run_id}-{run_attempt}"
    available = 128 - len(suffix)
    if available < 1:
        raise RulesetError("trace tag suffix exceeds registry tag limit")
    safe_version = re.sub(r"[^A-Za-z0-9_.-]+", "-", ruleset_version).strip("._-")
    safe_version = safe_version[:available].rstrip("._-")
    if not safe_version:
        safe_version = "rules"
    tag = f"{safe_version}{suffix}"
    if DOCKER_TAG_RE.fullmatch(tag) is None:
        raise RulesetError(f"computed trace tag is invalid: {tag!r}")
    return tag


def is_explicit_missing_tag(error_text: str) -> bool:
    """Only classify explicit 404/manifest-unknown errors as an absent tag."""

    if not isinstance(error_text, str) or not error_text.strip():
        return False
    lowered = error_text.lower()
    if any(marker in lowered for marker in _HARD_REGISTRY_FAILURE_MARKERS):
        return False
    if _DENIED_RE.search(error_text) is not None:
        return False
    if _FAILURE_STATUS_RE.search(error_text) is not None:
        return False
    return (
        _MANIFEST_UNKNOWN_RE.search(error_text) is not None
        or _EXPLICIT_404_RE.search(error_text) is not None
    )


def _decode_output(data: bytes | None) -> str:
    if not data:
        return ""
    return data.decode("utf-8", errors="replace").strip()


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "***")
    return redacted


def _run_process(
    argv: list[str],
    *,
    env: dict[str, str],
    input_data: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            argv,
            input=input_data,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise RulesetError(f"cannot execute {argv[0]!r}: {exc}") from exc


def _skopeo_env(auth_file: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["REGISTRY_AUTH_FILE"] = str(auth_file)
    return env


def _skopeo_login(
    skopeo: str,
    actor: str,
    token: str,
    env: dict[str, str],
) -> None:
    if not actor.strip() or any(character in actor for character in "\r\n\x00"):
        raise RulesetError("actor must be a non-empty single-line value")
    if not token or any(character in token for character in "\r\n\x00"):
        raise RulesetError("registry token must be non-empty and single-line")
    argv = [
        skopeo,
        "login",
        "ghcr.io",
        "--username",
        actor,
        "--password-stdin",
    ]
    result = _run_process(argv, env=env, input_data=token.encode("utf-8"))
    if result.returncode != 0:
        detail = _redact(
            "\n".join(
                part
                for part in (
                    _decode_output(result.stderr),
                    _decode_output(result.stdout),
                )
                if part
            ),
            (token,),
        )
        raise RulesetError(f"skopeo login to ghcr.io failed: {detail or 'unknown error'}")


def _inspect_remote_digest(
    skopeo: str,
    image_ref: str,
    env: dict[str, str],
) -> str | None:
    argv = [skopeo, "inspect", "--raw", f"docker://{image_ref}"]
    result = _run_process(argv, env=env)
    if result.returncode == 0:
        raw = result.stdout
        if not raw:
            raise RulesetError("skopeo inspect returned an empty manifest")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RulesetError(
                f"skopeo inspect returned an invalid manifest for {image_ref}: {exc}"
            ) from exc
        if not isinstance(document, dict) or not document:
            raise RulesetError(
                f"skopeo inspect returned a non-object manifest for {image_ref}"
            )
        return "sha256:" + hashlib.sha256(raw).hexdigest()

    detail = "\n".join(
        part
        for part in (
            _decode_output(result.stderr),
            _decode_output(result.stdout),
        )
        if part
    )
    if is_explicit_missing_tag(detail):
        return None
    raise RulesetError(
        "cannot determine registry tag state for "
        f"{image_ref}; refusing to publish: {detail or 'unknown skopeo error'}"
    )


def _copy_to_registry(
    skopeo: str,
    source_ref: str,
    tagged_image_ref: str,
    env: dict[str, str],
) -> None:
    argv = [
        skopeo,
        "copy",
        "--format",
        "oci",
        "--multi-arch",
        "all",
        "--preserve-digests",
        source_ref,
        f"docker://{tagged_image_ref}",
    ]
    result = _run_process(argv, env=env)
    if result.returncode != 0:
        detail = "\n".join(
            part
            for part in (
                _decode_output(result.stderr),
                _decode_output(result.stdout),
            )
            if part
        )
        raise RulesetError(
            f"skopeo copy to {tagged_image_ref} failed: {detail or 'unknown error'}"
        )


def _verify_build_manifest(
    build_manifest_path: Path,
    *,
    source_commit: str,
    github_event_sha: str,
) -> tuple[dict[str, Any], dict[str, Any], Path]:
    build = load_json_object(build_manifest_path, "build manifest")
    if build.get("schema") != BUILD_MANIFEST_SCHEMA:
        raise RulesetError("build manifest schema drifted")
    if build.get("source_commit") != source_commit:
        raise RulesetError("build manifest source_commit does not match workflow source commit")
    if build.get("github_event_sha") != github_event_sha:
        raise RulesetError(
            "build manifest github_event_sha does not match workflow event commit"
        )

    oci_archive = build.get("oci_archive")
    image = build.get("image")
    if not isinstance(oci_archive, dict) or not isinstance(image, dict):
        raise RulesetError("build manifest is missing OCI metadata")
    filename = oci_archive.get("filename")
    if (
        not isinstance(filename, str)
        or not filename
        or Path(filename).name != filename
        or filename in {".", ".."}
    ):
        raise RulesetError("build manifest OCI archive filename is unsafe")
    expected_archive_sha = _require_digest(
        "sha256:" + str(oci_archive.get("sha256", "")), "oci_archive.sha256"
    )[7:]
    archive_path = build_manifest_path.parent / filename
    try:
        archive_stat = os.lstat(archive_path)
    except OSError as exc:
        raise RulesetError(f"cannot inspect OCI archive {archive_path}: {exc}") from exc
    if stat.S_ISLNK(archive_stat.st_mode) or not stat.S_ISREG(archive_stat.st_mode):
        raise RulesetError("build manifest OCI archive must be a regular file")
    if archive_stat.st_size != oci_archive.get("bytes"):
        raise RulesetError("build manifest OCI archive size mismatch")
    if sha256_file(archive_path) != expected_archive_sha:
        raise RulesetError("build manifest OCI archive sha256 mismatch")

    release_manifest_path = build_manifest_path.parent / "release-manifest.json"
    try:
        release_stat = os.lstat(release_manifest_path)
    except OSError as exc:
        raise RulesetError(
            f"cannot inspect release manifest {release_manifest_path}: {exc}"
        ) from exc
    if stat.S_ISLNK(release_stat.st_mode) or not stat.S_ISREG(release_stat.st_mode):
        raise RulesetError("release manifest must be a regular file")

    inspected = inspect_oci_archive(
        archive_path,
        release_manifest_path,
        source_commit=source_commit,
        github_event_sha=github_event_sha,
    )
    for field in (
        "source_commit",
        "github_event_sha",
        "ruleset_version",
        "ruleset_sha256",
    ):
        if build.get(field) != inspected.get(field):
            raise RulesetError(f"build manifest {field} does not match inspected OCI release")
    for field in ("root_descriptor_digest", "manifest_digest", "config_digest"):
        if image.get(field) != inspected["image"].get(field):
            raise RulesetError(
                f"build manifest image.{field} does not match inspected OCI archive"
            )
    if image.get("local_tag") != inspected["image"]["local_tag"]:
        raise RulesetError("build manifest image.local_tag does not match source commit")
    if image.get("labels") != inspected["image"]["labels"]:
        raise RulesetError("build manifest image labels do not match inspected OCI archive")
    if oci_archive.get("filename") != inspected["oci_archive"]["filename"]:
        raise RulesetError("build manifest OCI archive filename drifted")
    if oci_archive.get("bytes") != inspected["oci_archive"]["bytes"]:
        raise RulesetError("build manifest OCI archive bytes drifted")
    if oci_archive.get("sha256") != inspected["oci_archive"]["sha256"]:
        raise RulesetError("build manifest OCI archive sha256 drifted")
    return build, inspected, archive_path


def _prepare_publish_dir(publish_dir: Path) -> None:
    if os.path.lexists(publish_dir):
        info = os.lstat(publish_dir)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RulesetError(f"publish directory must be a real directory: {publish_dir}")
    else:
        publish_dir.mkdir(parents=True, exist_ok=True)


def publish_image(
    build_manifest_path: Path,
    *,
    source_commit: str,
    github_event_sha: str,
    repository: str,
    actor: str,
    run_id: str,
    run_attempt: str,
    token: str,
    publish_dir: Path,
    skopeo: str = "skopeo",
) -> dict[str, Any]:
    source_commit = _require_git_sha(source_commit, "source_commit")
    github_event_sha = _require_git_sha(github_event_sha, "github_event_sha")
    repository = _validate_ghcr_repository(repository)
    build_manifest_path = Path(build_manifest_path)
    publish_dir = Path(publish_dir)

    build, inspected, archive_path = _verify_build_manifest(
        build_manifest_path,
        source_commit=source_commit,
        github_event_sha=github_event_sha,
    )
    ruleset_version = build["ruleset_version"]
    ruleset_sha256 = build["ruleset_sha256"]
    expected_digest = _require_digest(
        inspected["image"]["root_descriptor_digest"],
        "image.root_descriptor_digest",
    )
    trace_tag = compute_trace_tag(
        ruleset_version,
        source_commit,
        run_id,
        run_attempt,
    )
    tagged_image_ref = f"{repository}:{trace_tag}"
    immutable_image_ref = f"{repository}@{expected_digest}"
    local_tag = inspected["image"]["local_tag"]
    source_ref = f"oci-archive:{archive_path}:{local_tag}"
    _prepare_publish_dir(publish_dir)

    with tempfile.TemporaryDirectory(prefix="xbits-skopeo-auth-") as auth_dir:
        auth_file = Path(auth_dir) / "auth.json"
        env = _skopeo_env(auth_file)
        _skopeo_login(skopeo, actor, token, env)
        existing_digest = _inspect_remote_digest(skopeo, tagged_image_ref, env)
        if existing_digest is None:
            _copy_to_registry(skopeo, source_ref, tagged_image_ref, env)
            published_digest = _inspect_remote_digest(skopeo, tagged_image_ref, env)
            if published_digest is None:
                raise RulesetError(
                    f"published tag {tagged_image_ref} is still absent after copy"
                )
            pushed = True
        else:
            if existing_digest != expected_digest:
                raise RulesetError(
                    f"trace tag {tagged_image_ref} already points to {existing_digest}; "
                    f"refusing overwrite (expected {expected_digest})"
                )
            published_digest = existing_digest
            pushed = False
        if published_digest != expected_digest:
            raise RulesetError(
                f"registry digest {published_digest} does not match expected {expected_digest}"
            )

    manifest = {
        "schema": PUBLISH_MANIFEST_SCHEMA,
        "identity": "oci_digest",
        "immutable_image_ref": immutable_image_ref,
        "tagged_image_ref": tagged_image_ref,
        "tag": trace_tag,
        "expected_digest": expected_digest,
        "published_digest": published_digest,
        "registry_digest_verified": True,
        "pushed": pushed,
        "source_commit": source_commit,
        "github_event_sha": github_event_sha,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "ruleset_version": ruleset_version,
        "ruleset_sha256": ruleset_sha256,
        "oci_archive_sha256": build["oci_archive"]["sha256"],
        "build_manifest_sha256": sha256_file(build_manifest_path),
    }
    manifest_path = publish_dir / PUBLISH_MANIFEST_NAME
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    os.chmod(manifest_path, 0o644)
    (publish_dir / SHA256SUMS_NAME).write_text(
        f"{hashlib.sha256(manifest_bytes).hexdigest()}  {PUBLISH_MANIFEST_NAME}\n",
        encoding="utf-8",
    )
    os.chmod(publish_dir / SHA256SUMS_NAME, 0o644)
    return manifest


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Publish a verified Suricata rules OCI archive to GHCR. "
            "The immutable identity is the OCI digest; the tag is traceable to "
            "the source commit and workflow run attempt."
        )
    )
    parser.add_argument("--build-manifest", required=True, type=Path)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--github-event-sha", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--actor", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--token-env", default="GHCR_TOKEN")
    parser.add_argument("--skopeo", default="skopeo")
    parser.add_argument("--publish-dir", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    token = os.environ.get(args.token_env, "")
    try:
        result = publish_image(
            args.build_manifest,
            source_commit=args.source_commit,
            github_event_sha=args.github_event_sha,
            repository=args.repository,
            actor=args.actor,
            run_id=args.run_id,
            run_attempt=args.run_attempt,
            token=token,
            publish_dir=args.publish_dir,
            skopeo=args.skopeo,
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
