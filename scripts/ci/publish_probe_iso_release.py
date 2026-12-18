#!/usr/bin/env python3
"""Publish a digest-bound probe ISO as immutable GitHub Release parts.

The tag-triggered workflow has two jobs. ``prepare`` resolves and authenticates
the prebuilt Probe ISO Actions artifact, verifies every provenance claim, then
splits it into Release-safe parts. ``publish`` has the repository's only write
permission, downloads only that workflow run's prepared artifact, and creates or
finalizes a draft Release. Published releases are immutable to this tool.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Iterable


SCHEMA_VERSION = 1
EXPECTED_REPOSITORY = "Cxiyuan/xbits-NTM"
EXPECTED_SOURCE_WORKFLOW = ".github/workflows/probe-iso.yml"
EXPECTED_SOURCE_EVENT = "workflow_dispatch"
EXPECTED_DEFAULT_BRANCH = "main"
TAG_PREFIX = "refs/tags/probe-iso-v"
MAX_PART_BYTES = 1_610_612_736
MAX_SOURCE_ARTIFACT_BYTES = 8 * 1024 * 1024 * 1024
MAX_ISO_BYTES = 8 * 1024 * 1024 * 1024
MAX_SUPPORT_FILE_BYTES = 16 * 1024 * 1024
MAX_SOURCE_MEMBERS = 16
MAX_PARTS = (MAX_ISO_BYTES + MAX_PART_BYTES - 1) // MAX_PART_BYTES
COPY_CHUNK = 1024 * 1024
API_VERSION = "2022-11-28"
USER_AGENT = "xbits-probe-release-publisher"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?"
    r"(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$"
)
PART_NAME_RE = re.compile(r"^xbits-probe-.+-amd64\.iso\.part([0-9]{3,})$")


class ReleasePublisherError(RuntimeError):
    """Raised when an input or GitHub response violates the release contract."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(COPY_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def write_json(path: Path, value: Any) -> None:
    path.write_bytes(canonical_json(value) + b"\n")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReleasePublisherError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_json_object(path: Path, field: str) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ReleasePublisherError(f"{field} must be a regular file")
    if path.stat().st_size > MAX_SUPPORT_FILE_BYTES:
        raise ReleasePublisherError(f"{field} exceeds the metadata size limit")
    try:
        value = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleasePublisherError(f"{field} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ReleasePublisherError(f"{field} must be a JSON object")
    return value


def require_digest(value: Any, field: str) -> str:
    if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
        raise ReleasePublisherError(f"{field} must be a sha256:<64 lowercase hex> digest")
    return value


def require_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ReleasePublisherError(f"{field} must be 64 lowercase hex characters")
    return value


def require_positive_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ReleasePublisherError(f"{field} must be a positive integer")
    return value


def parse_release_ref(ref: str) -> tuple[str, str]:
    if not isinstance(ref, str) or not ref.startswith(TAG_PREFIX):
        raise ReleasePublisherError(
            f"release ref must start with {TAG_PREFIX!r}, got {ref!r}"
        )
    version = ref[len(TAG_PREFIX) :]
    if VERSION_RE.fullmatch(version) is None:
        raise ReleasePublisherError(f"tag version is not a strict SemVer: {version!r}")
    tag = ref.removeprefix("refs/tags/")
    if len(tag) > 180:
        raise ReleasePublisherError("release tag is too long")
    return version, tag


def validate_tool_identity(repository: str, head_sha: str) -> None:
    if repository != EXPECTED_REPOSITORY:
        raise ReleasePublisherError(
            f"repository must be exactly {EXPECTED_REPOSITORY}, got {repository!r}"
        )
    if COMMIT_RE.fullmatch(head_sha) is None:
        raise ReleasePublisherError("head SHA must be a full lowercase 40-character SHA")


def ensure_head_is_on_default_branch(client: GitHubClient, head_sha: str) -> str:
    """Require the tag commit to be reachable from the protected default branch."""
    comparison = client.get_json(
        f"/repos/{EXPECTED_REPOSITORY}/compare/"
        f"{head_sha}...{EXPECTED_DEFAULT_BRANCH}"
    )
    if comparison is None:
        raise ReleasePublisherError("default-branch comparison returned no result")
    status = comparison.get("status")
    ahead_by = comparison.get("ahead_by")
    behind_by = comparison.get("behind_by")
    if (
        not isinstance(ahead_by, int)
        or isinstance(ahead_by, bool)
        or not isinstance(behind_by, int)
        or isinstance(behind_by, bool)
    ):
        raise ReleasePublisherError("default-branch comparison has invalid counts")
    if status == "ahead" and ahead_by >= 1 and behind_by == 0:
        pass
    elif status == "identical" and ahead_by == 0 and behind_by == 0:
        pass
    else:
        raise ReleasePublisherError(
            f"tag commit must be an ancestor of {EXPECTED_DEFAULT_BRANCH}, "
            f"got status={status!r} ahead_by={ahead_by} behind_by={behind_by}"
        )
    merge_base = comparison.get("merge_base_commit")
    if not isinstance(merge_base, dict) or merge_base.get("sha") != head_sha:
        raise ReleasePublisherError(
            "default-branch comparison merge base differs from the tag commit"
        )
    return status


class GitHubClient:
    """Minimal GitHub REST client used by prepare and publish."""

    def __init__(
        self,
        token: str,
        *,
        api_url: str = "https://api.github.com",
        uploads_url: str = "https://uploads.github.com",
    ) -> None:
        if not token:
            raise ReleasePublisherError("GITHUB_TOKEN or GH_TOKEN is required")
        self.token = token
        self.api_url = api_url.rstrip("/")
        self.uploads_url = uploads_url.rstrip("/")

    def _headers(self, *, accept: str = "application/vnd.github+json") -> dict[str, str]:
        return {
            "Accept": accept,
            "Authorization": f"Bearer {self.token}",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": API_VERSION,
        }

    def _open(
        self,
        method: str,
        url: str,
        *,
        data: Any = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        request = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={**self._headers(), **(headers or {})},
        )
        return urllib.request.urlopen(request, timeout=120)

    def get_json(self, path: str, *, allow_not_found: bool = False) -> dict[str, Any] | None:
        try:
            with self._open("GET", self.api_url + path) as response:
                raw = response.read(MAX_SUPPORT_FILE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if allow_not_found and exc.code == 404:
                return None
            detail = exc.read(512).decode("utf-8", "replace").strip()
            raise ReleasePublisherError(
                f"GitHub API GET {path} failed with HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise ReleasePublisherError(f"GitHub API GET {path} failed: {exc}") from exc
        if len(raw) > MAX_SUPPORT_FILE_BYTES:
            raise ReleasePublisherError(f"GitHub API GET {path} response is too large")
        try:
            value = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleasePublisherError(f"GitHub API GET {path} returned invalid JSON") from exc
        if not isinstance(value, dict):
            raise ReleasePublisherError(f"GitHub API GET {path} did not return an object")
        return value

    def send_json(
        self,
        method: str,
        path: str,
        value: dict[str, Any],
    ) -> dict[str, Any]:
        body = canonical_json(value)
        try:
            with self._open(
                method,
                self.api_url + path,
                data=body,
                headers={"Content-Type": "application/json"},
            ) as response:
                raw = response.read(MAX_SUPPORT_FILE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = exc.read(512).decode("utf-8", "replace").strip()
            raise ReleasePublisherError(
                f"GitHub API {method} {path} failed with HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise ReleasePublisherError(f"GitHub API {method} {path} failed: {exc}") from exc
        if len(raw) > MAX_SUPPORT_FILE_BYTES:
            raise ReleasePublisherError(f"GitHub API {method} {path} response is too large")
        try:
            result = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleasePublisherError(
                f"GitHub API {method} {path} returned invalid JSON"
            ) from exc
        if not isinstance(result, dict):
            raise ReleasePublisherError(
                f"GitHub API {method} {path} did not return an object"
            )
        return result

    def delete(self, path: str) -> None:
        try:
            with self._open("DELETE", self.api_url + path) as response:
                response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read(512).decode("utf-8", "replace").strip()
            raise ReleasePublisherError(
                f"GitHub API DELETE {path} failed with HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise ReleasePublisherError(f"GitHub API DELETE {path} failed: {exc}") from exc

    def download(self, path: str, destination: Path) -> None:
        temporary = destination.with_name(destination.name + ".tmp")
        temporary.unlink(missing_ok=True)
        try:
            with self._open(
                "GET",
                self.api_url + path,
                headers={"Accept": "application/vnd.github+json"},
            ) as response, temporary.open("wb") as sink:
                shutil.copyfileobj(response, sink, COPY_CHUNK)
                if temporary.stat().st_size > MAX_SOURCE_ARTIFACT_BYTES:
                    raise ReleasePublisherError(
                        f"source artifact exceeds {MAX_SOURCE_ARTIFACT_BYTES} bytes"
                    )
        except urllib.error.HTTPError as exc:
            temporary.unlink(missing_ok=True)
            detail = exc.read(512).decode("utf-8", "replace").strip()
            raise ReleasePublisherError(
                f"GitHub artifact download failed with HTTP {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            temporary.unlink(missing_ok=True)
            raise ReleasePublisherError(f"GitHub artifact download failed: {exc}") from exc
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        temporary.replace(destination)

    def upload_asset(
        self,
        repository: str,
        release_id: int,
        path: Path,
    ) -> dict[str, Any]:
        query = urllib.parse.urlencode({"name": path.name})
        url = (
            f"{self.uploads_url}/repos/{repository}/releases/{release_id}/assets"
            f"?{query}"
        )
        with path.open("rb") as source:
            try:
                response = self._open(
                    "POST",
                    url,
                    data=source,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(path.stat().st_size),
                    },
                )
                with response:
                    raw = response.read(MAX_SUPPORT_FILE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                detail = exc.read(512).decode("utf-8", "replace").strip()
                raise ReleasePublisherError(
                    f"release asset upload {path.name} failed with HTTP {exc.code}: {detail}"
                ) from exc
            except urllib.error.URLError as exc:
                raise ReleasePublisherError(
                    f"release asset upload {path.name} failed: {exc}"
                ) from exc
        if len(raw) > MAX_SUPPORT_FILE_BYTES:
            raise ReleasePublisherError(f"release asset upload {path.name} response is too large")
        try:
            value = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReleasePublisherError(
                f"release asset upload {path.name} returned invalid JSON"
            ) from exc
        if not isinstance(value, dict):
            raise ReleasePublisherError(
                f"release asset upload {path.name} did not return an object"
            )
        return value


def _release_dir_name(version: str) -> str:
    return f"xbits-probe-{version}-amd64.iso"


def source_file_set(version: str) -> set[str]:
    iso_name = _release_dir_name(version)
    return {iso_name, iso_name + ".sha256", "probe-release-manifest.json", "SHA256SUMS"}


def parse_sha256sums(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise ReleasePublisherError("SHA256SUMS must be a regular file")
    if path.stat().st_size > MAX_SUPPORT_FILE_BYTES:
        raise ReleasePublisherError("SHA256SUMS exceeds the metadata size limit")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise ReleasePublisherError(f"cannot read SHA256SUMS: {exc}") from exc
    if not lines:
        raise ReleasePublisherError("SHA256SUMS is empty")
    result: dict[str, str] = {}
    for line_number, line in enumerate(lines, 1):
        if not line or line != line.strip():
            raise ReleasePublisherError(f"SHA256SUMS line {line_number} is not canonical")
        if "  " not in line:
            raise ReleasePublisherError(
                f"SHA256SUMS line {line_number} must use two spaces"
            )
        digest, name = line.split("  ", 1)
        require_sha256(digest, f"SHA256SUMS line {line_number} digest")
        relative = PurePosixPath(name)
        if (
            not name
            or name.startswith("/")
            or "\\" in name
            or ".." in relative.parts
            or relative.as_posix() != name
        ):
            raise ReleasePublisherError(
                f"SHA256SUMS line {line_number} has an unsafe name: {name!r}"
            )
        if name in result:
            raise ReleasePublisherError(f"SHA256SUMS contains duplicate name {name!r}")
        result[name] = digest
    return result


def _safe_extract_source_artifact(
    archive_path: Path,
    destination: Path,
    version: str,
) -> None:
    expected = source_file_set(version)
    destination.mkdir(parents=True, exist_ok=False)
    try:
        archive = zipfile.ZipFile(archive_path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise ReleasePublisherError(f"source artifact is not a valid ZIP: {exc}") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_SOURCE_MEMBERS:
            raise ReleasePublisherError("source artifact has too many members")
        names = [info.filename for info in infos]
        if len(names) != len(set(names)):
            raise ReleasePublisherError("source artifact has duplicate member names")
        file_names = {info.filename for info in infos if not info.is_dir()}
        directory_names = {info.filename for info in infos if info.is_dir()}
        if file_names != expected:
            raise ReleasePublisherError(
                "source artifact file set mismatch: "
                f"expected {sorted(expected)}, got {sorted(file_names)}"
            )
        unexpected_directories = sorted(directory_names - {""})
        if unexpected_directories:
            raise ReleasePublisherError(
                f"source artifact has unexpected directory members: {unexpected_directories}"
            )
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            relative = PurePosixPath(name)
            if (
                name.startswith("/")
                or "\\" in name
                or ".." in relative.parts
                or relative.as_posix() != name
                or len(relative.parts) != 1
            ):
                raise ReleasePublisherError(
                    f"source artifact has an unsafe member: {name!r}"
                )
            mode = info.external_attr >> 16
            file_type = stat.S_IFMT(mode)
            if stat.S_ISLNK(mode) or (file_type and not stat.S_ISREG(mode)):
                raise ReleasePublisherError(
                    f"source artifact member {name!r} is not a regular file"
                )
            if info.flag_bits & 0x1:
                raise ReleasePublisherError(
                    f"source artifact member {name!r} is encrypted"
                )
            limit = (
                MAX_ISO_BYTES
                if name == _release_dir_name(version)
                else MAX_SUPPORT_FILE_BYTES
            )
            if info.file_size < 1 or info.file_size > limit:
                raise ReleasePublisherError(
                    f"source artifact member {name!r} size {info.file_size} is outside 1..{limit}"
                )
            target = destination / name
            with archive.open(info) as source, target.open("xb") as sink:
                shutil.copyfileobj(source, sink, COPY_CHUNK)
    actual = {
        path.name
        for path in destination.iterdir()
        if path.is_file() and not path.is_symlink()
    }
    if actual != expected:
        raise ReleasePublisherError(
            f"extracted source file set mismatch: expected {sorted(expected)}, got {sorted(actual)}"
        )


def select_source_run(client: GitHubClient, head_sha: str) -> dict[str, Any]:
    query = urllib.parse.urlencode({"head_sha": head_sha, "per_page": "100"})
    listing = client.get_json(f"/repos/{EXPECTED_REPOSITORY}/actions/runs?{query}")
    assert listing is not None
    runs = listing.get("workflow_runs")
    if not isinstance(runs, list):
        raise ReleasePublisherError("GitHub run listing has no workflow_runs list")
    candidates: list[dict[str, Any]] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        if (
            run.get("path") == EXPECTED_SOURCE_WORKFLOW
            and run.get("head_sha") == head_sha
            and run.get("event") == EXPECTED_SOURCE_EVENT
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
        ):
            candidates.append(run)
    if not candidates:
        raise ReleasePublisherError(
            f"no successful {EXPECTED_SOURCE_WORKFLOW} {EXPECTED_SOURCE_EVENT} run for {head_sha}"
        )
    candidates.sort(
        key=lambda run: (str(run.get("created_at", "")), int(run.get("id", 0)))
    )
    run = candidates[-1]
    run_id = require_positive_int(run.get("id"), "Probe ISO run id")
    require_positive_int(run.get("run_attempt"), "Probe ISO run_attempt")
    expected_url = f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{run_id}"
    if run.get("html_url") != expected_url:
        raise ReleasePublisherError(
            f"Probe ISO run URL must be exactly {expected_url}, got {run.get('html_url')!r}"
        )
    return run


def select_source_artifact(
    client: GitHubClient,
    run: dict[str, Any],
    version: str,
    head_sha: str,
) -> dict[str, Any]:
    run_id = require_positive_int(run.get("id"), "Probe ISO run id")
    name = f"xbits-probe-iso-{version}-amd64-{head_sha}"
    listing = client.get_json(
        f"/repos/{EXPECTED_REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100"
    )
    assert listing is not None
    artifacts = listing.get("artifacts")
    if not isinstance(artifacts, list):
        raise ReleasePublisherError("GitHub artifact listing has no artifacts list")
    matches = [
        item
        for item in artifacts
        if isinstance(item, dict) and item.get("name") == name
    ]
    if len(matches) != 1:
        raise ReleasePublisherError(
            f"run {run_id} must expose exactly one artifact named {name}, found {len(matches)}"
        )
    artifact = matches[0]
    if artifact.get("expired") is not False:
        raise ReleasePublisherError(f"artifact {name} is expired")
    require_positive_int(artifact.get("id"), "Probe ISO artifact id")
    require_positive_int(artifact.get("size_in_bytes"), "Probe ISO artifact size")
    require_digest(artifact.get("digest"), "Probe ISO artifact digest")
    workflow_run = artifact.get("workflow_run")
    if not isinstance(workflow_run, dict):
        raise ReleasePublisherError("Probe ISO artifact has no workflow_run binding")
    if str(workflow_run.get("id")) != str(run_id):
        raise ReleasePublisherError("Probe ISO artifact is bound to a different run")
    if workflow_run.get("head_sha") not in {None, head_sha}:
        raise ReleasePublisherError("Probe ISO artifact workflow_run head differs from the tag")
    return artifact


def validate_manifest(
    manifest: dict[str, Any],
    *,
    version: str,
    head_sha: str,
    run: dict[str, Any],
    iso_name: str,
    iso_size: int,
    iso_digest: str,
) -> None:
    run_id = require_positive_int(run.get("id"), "Probe ISO run id")
    attempt = require_positive_int(run.get("run_attempt"), "Probe ISO run_attempt")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ReleasePublisherError("probe manifest schema_version must be 1")
    if manifest.get("product") != "xbits-probe":
        raise ReleasePublisherError("probe manifest product must be xbits-probe")
    if manifest.get("release_version") != version:
        raise ReleasePublisherError("probe manifest release_version differs from the tag")
    if manifest.get("commit") != head_sha:
        raise ReleasePublisherError("probe manifest commit differs from the tag target")
    builder = manifest.get("builder")
    if not isinstance(builder, dict):
        raise ReleasePublisherError("probe manifest builder must be an object")
    expected_builder = {
        "workflow": EXPECTED_SOURCE_WORKFLOW,
        "repository": EXPECTED_REPOSITORY,
        "commit": head_sha,
        "run_id": str(run_id),
        "run_attempt": attempt,
        "run_url": f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{run_id}",
    }
    for key, expected in expected_builder.items():
        if builder.get(key) != expected:
            raise ReleasePublisherError(
                f"probe manifest builder.{key} must be {expected!r}, got {builder.get(key)!r}"
            )
    iso = manifest.get("iso")
    if not isinstance(iso, dict):
        raise ReleasePublisherError("probe manifest iso must be an object")
    expected_iso = {
        "name": iso_name,
        "size_bytes": iso_size,
        "sha256": iso_digest,
        "sha256_file": iso_name + ".sha256",
    }
    for key, expected in expected_iso.items():
        if iso.get(key) != expected:
            raise ReleasePublisherError(
                f"probe manifest iso.{key} must be {expected!r}, got {iso.get(key)!r}"
            )


def validate_source_release(
    source_dir: Path,
    *,
    version: str,
    head_sha: str,
    run: dict[str, Any],
) -> dict[str, Any]:
    expected = source_file_set(version)
    actual = {
        path.name
        for path in source_dir.iterdir()
        if path.is_file() and not path.is_symlink()
    }
    if actual != expected or any(path.is_dir() for path in source_dir.iterdir()):
        raise ReleasePublisherError(
            f"source release file set mismatch: expected {sorted(expected)}, got {sorted(actual)}"
        )
    iso_name = _release_dir_name(version)
    iso_path = source_dir / iso_name
    sums = parse_sha256sums(source_dir / "SHA256SUMS")
    if set(sums) != {iso_name, iso_name + ".sha256", "probe-release-manifest.json"}:
        raise ReleasePublisherError("source SHA256SUMS must cover exactly the three base release files")
    iso_size = iso_path.stat().st_size
    if iso_size < 1 or iso_size > MAX_ISO_BYTES:
        raise ReleasePublisherError(f"ISO size {iso_size} is outside 1..{MAX_ISO_BYTES}")
    iso_digest = sha256_file(iso_path)
    for name, expected_digest in sums.items():
        if sha256_file(source_dir / name) != expected_digest:
            raise ReleasePublisherError(f"source SHA256SUMS mismatch for {name}")
    iso_sha_path = source_dir / (iso_name + ".sha256")
    expected_sha_line = f"{iso_digest}  {iso_name}\n"
    try:
        actual_sha_line = iso_sha_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReleasePublisherError(f"cannot read {iso_sha_path.name}: {exc}") from exc
    if actual_sha_line != expected_sha_line:
        raise ReleasePublisherError(f"{iso_sha_path.name} is not the canonical ISO digest line")
    manifest = load_json_object(
        source_dir / "probe-release-manifest.json", "probe-release-manifest.json"
    )
    validate_manifest(
        manifest,
        version=version,
        head_sha=head_sha,
        run=run,
        iso_name=iso_name,
        iso_size=iso_size,
        iso_digest=iso_digest,
    )
    return {
        "iso_name": iso_name,
        "iso_size": iso_size,
        "iso_digest": iso_digest,
        "manifest": manifest,
    }


def _part_width(iso_size: int, max_part_bytes: int) -> int:
    count = (iso_size + max_part_bytes - 1) // max_part_bytes
    if count < 1 or count > MAX_PARTS:
        raise ReleasePublisherError(f"ISO would require {count} parts, maximum is {MAX_PARTS}")
    return max(3, len(str(count)))


def split_iso(
    iso_path: Path,
    output_dir: Path,
    *,
    version: str,
    max_part_bytes: int,
) -> list[dict[str, Any]]:
    iso_size = iso_path.stat().st_size
    if iso_size < 1 or iso_size > MAX_ISO_BYTES:
        raise ReleasePublisherError(f"ISO size {iso_size} is outside 1..{MAX_ISO_BYTES}")
    if max_part_bytes < 1:
        raise ReleasePublisherError("part size limit must be positive")
    width = _part_width(iso_size, max_part_bytes)
    parts: list[dict[str, Any]] = []
    with iso_path.open("rb") as source:
        sequence = 1
        offset = 0
        while offset < iso_size:
            size = min(max_part_bytes, iso_size - offset)
            name = f"{_release_dir_name(version)}.part{sequence:0{width}d}"
            target = output_dir / name
            digest = hashlib.sha256()
            remaining = size
            with target.open("xb") as sink:
                while remaining:
                    chunk = source.read(min(COPY_CHUNK, remaining))
                    if not chunk:
                        raise ReleasePublisherError("ISO ended before the expected part boundary")
                    sink.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            parts.append(
                {
                    "sequence": sequence,
                    "name": name,
                    "offset": offset,
                    "size_bytes": size,
                    "sha256": digest.hexdigest(),
                }
            )
            sequence += 1
            offset += size
    if any(part["size_bytes"] < 1 for part in parts):
        raise ReleasePublisherError("release parts must not be empty")
    return parts


def validate_parts_document(
    document: dict[str, Any],
    *,
    version: str,
    head_sha: str,
) -> list[dict[str, Any]]:
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ReleasePublisherError("parts schema_version must be 1")
    if document.get("product") != "xbits-probe":
        raise ReleasePublisherError("parts product must be xbits-probe")
    if document.get("release_version") != version:
        raise ReleasePublisherError("parts release_version differs from the tag")
    iso = document.get("iso")
    source = document.get("source")
    if not isinstance(iso, dict) or not isinstance(source, dict):
        raise ReleasePublisherError("parts iso and source must be objects")
    if source.get("repository") != EXPECTED_REPOSITORY:
        raise ReleasePublisherError("parts source repository differs from this repository")
    if source.get("workflow") != EXPECTED_SOURCE_WORKFLOW:
        raise ReleasePublisherError("parts source workflow differs from Probe ISO")
    if source.get("head_sha") != head_sha:
        raise ReleasePublisherError("parts source head differs from the tag target")
    require_positive_int(source.get("run_id"), "parts source run_id")
    require_positive_int(source.get("run_attempt"), "parts source run_attempt")
    require_positive_int(source.get("artifact_id"), "parts source artifact_id")
    if not isinstance(source.get("artifact_name"), str) or not source.get("artifact_name"):
        raise ReleasePublisherError("parts source artifact_name is missing")
    expected_artifact_name = f"xbits-probe-iso-{version}-amd64-{head_sha}"
    if source.get("artifact_name") != expected_artifact_name:
        raise ReleasePublisherError("parts source artifact_name differs from the tag/head binding")
    require_digest(source.get("artifact_digest"), "parts source artifact_digest")
    if iso.get("name") != _release_dir_name(version):
        raise ReleasePublisherError("parts ISO name differs from the release version")
    iso_size = require_positive_int(iso.get("size_bytes"), "parts ISO size")
    if iso_size > MAX_ISO_BYTES:
        raise ReleasePublisherError("parts ISO size exceeds the supported maximum")
    require_sha256(iso.get("sha256"), "parts ISO sha256")
    if document.get("max_part_bytes") != MAX_PART_BYTES:
        raise ReleasePublisherError("parts max_part_bytes must be the fixed 1.5 GiB limit")
    raw_parts = document.get("parts")
    if not isinstance(raw_parts, list) or not raw_parts:
        raise ReleasePublisherError("parts.parts must be a non-empty list")
    if len(raw_parts) > MAX_PARTS:
        raise ReleasePublisherError("parts.parts exceeds the supported part count")
    parts: list[dict[str, Any]] = []
    expected_offset = 0
    expected_sequence = 1
    for index, item in enumerate(raw_parts):
        if not isinstance(item, dict):
            raise ReleasePublisherError(f"parts[{index}] must be an object")
        if item.get("sequence") != expected_sequence:
            raise ReleasePublisherError("parts must be sorted with contiguous one-based sequences")
        if item.get("offset") != expected_offset:
            raise ReleasePublisherError("part offsets must be contiguous from zero")
        name = item.get("name")
        prefix = _release_dir_name(version) + ".part"
        if (
            not isinstance(name, str)
            or not name.startswith(prefix)
            or PART_NAME_RE.fullmatch(name) is None
        ):
            raise ReleasePublisherError(f"parts[{index}].name is invalid")
        digits = name[len(prefix) :]
        if int(digits) != expected_sequence or len(digits) < 3:
            raise ReleasePublisherError("part names must use the one-based sequence")
        size = require_positive_int(item.get("size_bytes"), f"parts[{index}].size_bytes")
        if size > MAX_PART_BYTES or (index < len(raw_parts) - 1 and size != MAX_PART_BYTES):
            raise ReleasePublisherError("only the final part may be smaller than 1.5 GiB")
        require_sha256(item.get("sha256"), f"parts[{index}].sha256")
        expected_offset += size
        expected_sequence += 1
        parts.append(item)
    if expected_offset != iso_size:
        raise ReleasePublisherError("part sizes do not sum to the ISO size")
    if len({part["name"] for part in parts}) != len(parts):
        raise ReleasePublisherError("part names must be unique")
    return parts


def expected_prepared_set(version: str, parts: list[dict[str, Any]]) -> set[str]:
    iso_name = _release_dir_name(version)
    return {
        part["name"] for part in parts
    } | {
        iso_name + ".parts.json",
        iso_name + ".sha256",
        "probe-release-manifest.json",
        "SHA256SUMS",
    }


def validate_prepared_assets(
    assets_dir: Path,
    *,
    version: str,
    head_sha: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    iso_name = _release_dir_name(version)
    parts_document = load_json_object(assets_dir / (iso_name + ".parts.json"), ".parts.json")
    parts = validate_parts_document(parts_document, version=version, head_sha=head_sha)
    expected = expected_prepared_set(version, parts)
    entries = list(assets_dir.iterdir())
    actual = {entry.name for entry in entries if entry.is_file() and not entry.is_symlink()}
    if actual != expected or any(entry.is_dir() or entry.is_symlink() for entry in entries):
        raise ReleasePublisherError(
            f"prepared asset set mismatch: expected {sorted(expected)}, got {sorted(actual)}"
        )
    sums = parse_sha256sums(assets_dir / "SHA256SUMS")
    if set(sums) != expected - {"SHA256SUMS"}:
        raise ReleasePublisherError("prepared SHA256SUMS must cover every asset except itself")
    for name, expected_digest in sums.items():
        if sha256_file(assets_dir / name) != expected_digest:
            raise ReleasePublisherError(f"prepared SHA256SUMS mismatch for {name}")
    iso_info = parts_document["iso"]
    full_digest = hashlib.sha256()
    total_size = 0
    for part in parts:
        path = assets_dir / part["name"]
        if path.stat().st_size != part["size_bytes"]:
            raise ReleasePublisherError(f"part size mismatch for {part['name']}")
        if sha256_file(path) != part["sha256"]:
            raise ReleasePublisherError(f"part digest mismatch for {part['name']}")
        if path.stat().st_size != part["size_bytes"]:
            raise ReleasePublisherError(f"part changed while publishing {part['name']}")
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(COPY_CHUNK), b""):
                full_digest.update(chunk)
        total_size += path.stat().st_size
    if total_size != iso_info["size_bytes"]:
        raise ReleasePublisherError("prepared parts do not reconstruct the ISO size")
    if full_digest.hexdigest() != iso_info["sha256"]:
        raise ReleasePublisherError("prepared parts do not reconstruct the ISO sha256")
    iso_sha_line = f"{iso_info['sha256']}  {iso_name}\n"
    try:
        actual_sha_line = (assets_dir / (iso_name + ".sha256")).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReleasePublisherError(f"cannot read prepared .iso.sha256: {exc}") from exc
    if actual_sha_line != iso_sha_line:
        raise ReleasePublisherError("prepared .iso.sha256 differs from .parts.json")
    manifest = load_json_object(
        assets_dir / "probe-release-manifest.json", "prepared probe-release-manifest.json"
    )
    source = parts_document["source"]
    run = {
        "id": source["run_id"],
        "run_attempt": source["run_attempt"],
    }
    validate_manifest(
        manifest,
        version=version,
        head_sha=head_sha,
        run=run,
        iso_name=iso_name,
        iso_size=iso_info["size_bytes"],
        iso_digest=iso_info["sha256"],
    )
    return parts_document, parts


def prepare_release(
    *,
    repository: str,
    ref: str,
    head_sha: str,
    work_dir: Path,
    output_dir: Path,
    client: GitHubClient,
    expected_artifact_digest: str | None = None,
) -> dict[str, Any]:
    validate_tool_identity(repository, head_sha)
    version, _tag = parse_release_ref(ref)
    if output_dir.is_symlink():
        raise ReleasePublisherError("output directory must not be a symlink")
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ReleasePublisherError("output directory must be absent or empty")
    output_dir.mkdir(parents=True, exist_ok=True)
    run = select_source_run(client, head_sha)
    artifact = select_source_artifact(client, run, version, head_sha)
    if expected_artifact_digest is not None:
        expected_artifact_digest = require_digest(
            expected_artifact_digest, "expected artifact digest"
        )
        if artifact["digest"] != expected_artifact_digest:
            raise ReleasePublisherError("source artifact digest differs from the expected digest")
    work_dir.mkdir(parents=True, exist_ok=True)
    archive_path = work_dir / "probe-iso-artifact.zip"
    client.download(
        f"/repos/{EXPECTED_REPOSITORY}/actions/artifacts/{artifact['id']}/zip",
        archive_path,
    )
    actual_artifact_digest = "sha256:" + sha256_file(archive_path)
    if actual_artifact_digest != artifact["digest"]:
        raise ReleasePublisherError(
            "downloaded source artifact digest differs from GitHub metadata: "
            f"expected {artifact['digest']}, got {actual_artifact_digest}"
        )
    if archive_path.stat().st_size != artifact["size_in_bytes"]:
        raise ReleasePublisherError(
            "downloaded source artifact size differs from GitHub metadata"
        )
    source_dir = work_dir / "source"
    if source_dir.exists():
        shutil.rmtree(source_dir)
    _safe_extract_source_artifact(archive_path, source_dir, version)
    archive_path.unlink()
    source = validate_source_release(
        source_dir,
        version=version,
        head_sha=head_sha,
        run=run,
    )
    iso_path = source_dir / source["iso_name"]
    parts = split_iso(
        iso_path,
        output_dir,
        version=version,
        max_part_bytes=MAX_PART_BYTES,
    )
    shutil.copyfile(
        source_dir / (source["iso_name"] + ".sha256"),
        output_dir / (source["iso_name"] + ".sha256"),
    )
    shutil.copyfile(
        source_dir / "probe-release-manifest.json",
        output_dir / "probe-release-manifest.json",
    )
    parts_document = {
        "schema_version": SCHEMA_VERSION,
        "product": "xbits-probe",
        "release_version": version,
        "iso": {
            "name": source["iso_name"],
            "size_bytes": source["iso_size"],
            "sha256": source["iso_digest"],
        },
        "source": {
            "repository": EXPECTED_REPOSITORY,
            "workflow": EXPECTED_SOURCE_WORKFLOW,
            "run_id": int(run["id"]),
            "run_attempt": int(run["run_attempt"]),
            "head_sha": head_sha,
            "artifact_id": int(artifact["id"]),
            "artifact_name": artifact["name"],
            "artifact_digest": artifact["digest"],
        },
        "max_part_bytes": MAX_PART_BYTES,
        "parts": parts,
    }
    parts_path = output_dir / (source["iso_name"] + ".parts.json")
    write_json(parts_path, parts_document)
    sums_entries: dict[str, str] = {}
    for path in sorted(output_dir.iterdir(), key=lambda item: item.name):
        if path.is_file() and path.name != "SHA256SUMS":
            sums_entries[path.name] = sha256_file(path)
    sums_text = "".join(
        f"{sums_entries[name]}  {name}\n" for name in sorted(sums_entries)
    )
    (output_dir / "SHA256SUMS").write_text(sums_text, encoding="utf-8")
    validate_prepared_assets(output_dir, version=version, head_sha=head_sha)
    shutil.rmtree(source_dir)
    return parts_document


def resolve_tag_target(client: GitHubClient, tag: str) -> str:
    encoded = urllib.parse.quote(tag, safe="")
    ref_data: dict[str, Any] | None = client.get_json(
        f"/repos/{EXPECTED_REPOSITORY}/git/ref/tags/{encoded}"
    )
    if ref_data is None:
        raise ReleasePublisherError(f"release tag {tag} does not exist")
    expected_ref = f"refs/tags/{tag}"
    if ref_data.get("ref") != expected_ref:
        raise ReleasePublisherError("GitHub returned a different release ref")
    current = ref_data
    for _depth in range(4):
        obj = current.get("object")
        if not isinstance(obj, dict):
            raise ReleasePublisherError("release ref has no object")
        object_type = obj.get("type")
        object_sha = obj.get("sha")
        if object_type == "commit" and isinstance(object_sha, str) and COMMIT_RE.fullmatch(object_sha):
            return object_sha
        if object_type != "tag" or not isinstance(object_sha, str) or COMMIT_RE.fullmatch(object_sha) is None:
            raise ReleasePublisherError("release ref must resolve to a commit")
        current = client.get_json(f"/repos/{EXPECTED_REPOSITORY}/git/tags/{object_sha}")
        if current is None:
            raise ReleasePublisherError("annotated release tag object is missing")
    raise ReleasePublisherError("release tag nesting exceeds the allowed depth")


def _release_assets(client: GitHubClient, release_id: int) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for page in range(1, 11):
        listing = client.get_json(
            f"/repos/{EXPECTED_REPOSITORY}/releases/{release_id}/assets?per_page=100&page={page}"
        )
        assert listing is not None
        assets = listing.get("assets")
        if not isinstance(assets, list):
            raise ReleasePublisherError("release asset listing has no assets list")
        for asset in assets:
            if not isinstance(asset, dict):
                raise ReleasePublisherError("release asset listing contains a non-object")
            name = asset.get("name")
            if not isinstance(name, str) or not name:
                raise ReleasePublisherError("release asset has no name")
            if name in result:
                raise ReleasePublisherError(f"release has duplicate asset name {name!r}")
            result[name] = asset
        if len(assets) < 100:
            return result
    raise ReleasePublisherError("release asset pagination exceeds ten pages")


def _verify_release_assets(
    assets: dict[str, dict[str, Any]],
    expected: dict[str, tuple[int, str]],
) -> None:
    if set(assets) != set(expected):
        raise ReleasePublisherError(
            f"release asset set mismatch: expected {sorted(expected)}, got {sorted(assets)}"
        )
    for name, (size, digest) in expected.items():
        asset = assets[name]
        if asset.get("size") != size:
            raise ReleasePublisherError(f"release asset size mismatch for {name}")
        if asset.get("digest") != "sha256:" + digest:
            raise ReleasePublisherError(f"release asset digest mismatch for {name}")
        if asset.get("state") not in {None, "uploaded"}:
            raise ReleasePublisherError(f"release asset {name} is not uploaded")


def _release_body(parts_document: dict[str, Any]) -> str:
    version = parts_document["release_version"]
    source = parts_document["source"]
    iso = parts_document["iso"]
    return (
        f"# xbits probe ISO {version}\n\n"
        f"- tag commit: `{source['head_sha']}`\n"
        f"- source workflow: `{source['workflow']}`\n"
        f"- source run: `{source['run_id']}` attempt `{source['run_attempt']}`\n"
        f"- source artifact: `{source['artifact_id']}`\n"
        f"- source artifact digest: `{source['artifact_digest']}`\n"
        f"- ISO: `{iso['name']}`\n"
        f"- ISO bytes: `{iso['size_bytes']}`\n"
        f"- ISO sha256: `{iso['sha256']}`\n"
        f"- parts: `{len(parts_document['parts'])}`\n\n"
        "The `.parts.json` list is ordered by `sequence`, which starts at 1. "
        "Each `offset` is a zero-based byte position from the start of the ISO. "
        "Part sizes are non-empty, contiguous, and sum to the ISO size. Download "
        "and verify `SHA256SUMS`, then verify every part's size and sha256 before "
        "concatenating them. If a part download fails or is truncated, discard "
        "that temporary file and redownload the complete part. Verify the full "
        "ISO size and sha256 after concatenation.\n"
    )


def publish_release(
    *,
    repository: str,
    ref: str,
    head_sha: str,
    assets_dir: Path,
    client: GitHubClient,
) -> dict[str, Any]:
    validate_tool_identity(repository, head_sha)
    version, tag = parse_release_ref(ref)
    ensure_head_is_on_default_branch(client, head_sha)
    if resolve_tag_target(client, tag) != head_sha:
        raise ReleasePublisherError("release tag target differs from the workflow head")
    parts_document, parts = validate_prepared_assets(
        assets_dir, version=version, head_sha=head_sha
    )
    expected = {
        name: (path.stat().st_size, sha256_file(path))
        for name in expected_prepared_set(version, parts)
        for path in [assets_dir / name]
    }
    release = client.get_json(
        f"/repos/{EXPECTED_REPOSITORY}/releases/tags/{urllib.parse.quote(tag, safe='')}",
        allow_not_found=True,
    )
    body = _release_body(parts_document)
    if release is None:
        release = client.send_json(
            "POST",
            f"/repos/{EXPECTED_REPOSITORY}/releases",
            {
                "tag_name": tag,
                "target_commitish": head_sha,
                "name": tag,
                "body": body,
                "draft": True,
                "prerelease": False,
                "generate_release_notes": False,
            },
        )
    if release.get("tag_name") != tag:
        raise ReleasePublisherError("existing release tag differs from the workflow tag")
    if release.get("target_commitish") != head_sha:
        raise ReleasePublisherError("existing release target differs from the workflow head")
    draft = release.get("draft")
    if not isinstance(draft, bool):
        raise ReleasePublisherError("GitHub release draft field must be boolean")
    release_id = require_positive_int(release.get("id"), "release id")
    assets = _release_assets(client, release_id)
    if not draft:
        _verify_release_assets(assets, expected)
        ensure_head_is_on_default_branch(client, head_sha)
        if resolve_tag_target(client, tag) != head_sha:
            raise ReleasePublisherError("release tag moved during publication")
        return release
    extras = set(assets) - set(expected)
    if extras:
        raise ReleasePublisherError(
            f"draft release contains unmanaged assets: {sorted(extras)}"
        )
    release = client.send_json(
        "PATCH",
        f"/repos/{EXPECTED_REPOSITORY}/releases/{release_id}",
        {"name": tag, "body": body, "draft": True, "prerelease": False},
    )
    for name, (size, digest) in sorted(expected.items()):
        current = _release_assets(client, release_id).get(name)
        if current is not None and current.get("size") == size and current.get("digest") == "sha256:" + digest:
            continue
        if current is not None:
            client.delete(
                f"/repos/{EXPECTED_REPOSITORY}/releases/assets/{require_positive_int(current.get('id'), f'asset {name} id')}"
            )
        last_error: Exception | None = None
        for attempt in range(3):
            try:
                client.upload_asset(EXPECTED_REPOSITORY, release_id, assets_dir / name)
                break
            except Exception as exc:  # upload retries reconcile partial server state below
                last_error = exc
                current = _release_assets(client, release_id).get(name)
                if (
                    current is not None
                    and current.get("size") == size
                    and current.get("digest") == "sha256:" + digest
                ):
                    break
                if current is not None:
                    client.delete(
                        f"/repos/{EXPECTED_REPOSITORY}/releases/assets/{require_positive_int(current.get('id'), f'asset {name} id')}"
                    )
                time.sleep(attempt + 1)
        else:
            raise ReleasePublisherError(f"release asset upload failed for {name}: {last_error}")
        current = _release_assets(client, release_id).get(name)
        if current is None or current.get("size") != size or current.get("digest") != "sha256:" + digest:
            raise ReleasePublisherError(f"release asset verification failed after upload: {name}")
    _verify_release_assets(_release_assets(client, release_id), expected)
    ensure_head_is_on_default_branch(client, head_sha)
    if resolve_tag_target(client, tag) != head_sha:
        raise ReleasePublisherError("release tag moved before finalization")
    finalized = client.send_json(
        "PATCH",
        f"/repos/{EXPECTED_REPOSITORY}/releases/{release_id}",
        {"draft": False},
    )
    if finalized.get("draft") is not False:
        raise ReleasePublisherError("GitHub did not finalize the release")
    _verify_release_assets(_release_assets(client, release_id), expected)
    ensure_head_is_on_default_branch(client, head_sha)
    if resolve_tag_target(client, tag) != head_sha:
        raise ReleasePublisherError("release tag moved after finalization")
    return finalized


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--repository", required=True)
    prepare_parser.add_argument("--ref", required=True)
    prepare_parser.add_argument("--head-sha", required=True)
    prepare_parser.add_argument("--work-dir", type=Path, required=True)
    prepare_parser.add_argument("--output-dir", type=Path, required=True)
    publish_parser = subparsers.add_parser("publish")
    publish_parser.add_argument("--repository", required=True)
    publish_parser.add_argument("--ref", required=True)
    publish_parser.add_argument("--head-sha", required=True)
    publish_parser.add_argument("--assets-dir", type=Path, required=True)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    token = os.environ.get("GITHUB_TOKEN", "") or os.environ.get("GH_TOKEN", "")
    try:
        client = GitHubClient(token)
        if args.command == "prepare":
            document = prepare_release(
                repository=args.repository,
                ref=args.ref,
                head_sha=args.head_sha,
                work_dir=args.work_dir.resolve(),
                output_dir=args.output_dir.resolve(),
                client=client,
            )
            print(
                f"prepared {len(document['parts'])} release parts for "
                f"{document['iso']['name']} ({document['iso']['sha256']})"
            )
        else:
            release = publish_release(
                repository=args.repository,
                ref=args.ref,
                head_sha=args.head_sha,
                assets_dir=args.assets_dir.resolve(),
                client=client,
            )
            print(f"published release {release.get('tag_name')} id {release.get('id')}")
    except ReleasePublisherError as exc:
        print(f"probe ISO release publisher error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
