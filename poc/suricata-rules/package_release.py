#!/usr/bin/env python3
"""Create a deterministic rule-update archive and release metadata."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from ruleset_common import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    RulesetError,
    sha256_file,
)
from ruleset_verifier import verify_ruleset


RELEASE_SCHEMA = "xbits.suricata-rules-release/v1"
ARCHIVE_NAME = "xbits-suricata-ruleset.tar.gz"
RELEASE_MANIFEST_NAME = "release-manifest.json"
SHA256SUMS_NAME = "SHA256SUMS"


def _json_bytes(document: Any) -> bytes:
    return (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def _package_files(package_dir: Path) -> list[tuple[str, Path]]:
    try:
        root_info = os.lstat(package_dir)
    except OSError as exc:
        raise RulesetError(f"cannot inspect package directory {package_dir}: {exc}") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise RulesetError(f"package directory must be a real directory: {package_dir}")

    files: list[tuple[str, Path]] = []
    for current, dirnames, filenames in os.walk(
        package_dir, topdown=True, followlinks=False
    ):
        dirnames.sort()
        filenames.sort()
        current_path = Path(current)
        for dirname in dirnames:
            candidate = current_path / dirname
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RulesetError(
                    f"package contains a symlink or non-directory: {candidate}"
                )
        for filename in filenames:
            candidate = current_path / filename
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RulesetError(
                    f"package contains a symlink or non-regular file: {candidate}"
                )
            relative = candidate.relative_to(package_dir).as_posix()
            files.append((relative, candidate))
    files.sort(key=lambda entry: entry[0])
    return files


def _write_archive(
    files: list[tuple[str, Path]], archive_path: Path
) -> dict[str, Any]:
    with archive_path.open("wb") as raw_handle:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_handle,
            compresslevel=9,
            mtime=0,
        ) as compressed:
            with tarfile.open(
                fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
            ) as archive:
                for relative, source in files:
                    info = tarfile.TarInfo(relative)
                    info.size = source.stat().st_size
                    info.mode = 0o444
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    with source.open("rb") as source_handle:
                        archive.addfile(info, source_handle)
    return {
        "filename": archive_path.name,
        "sha256": sha256_file(archive_path),
        "bytes": archive_path.stat().st_size,
        "entry_count": len(files),
        "deterministic": True,
        "format": "tar.gz",
    }


def package_release(
    package_dir: Path,
    output_dir: Path,
    *,
    baseline_path: Path = DEFAULT_BASELINE_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    mapping_path: Path = DEFAULT_MAPPING_PATH,
    source_tarball: Path | None = None,
) -> dict[str, Any]:
    package_dir = Path(package_dir)
    output_dir = Path(output_dir)
    package_real = Path(os.path.realpath(package_dir))
    output_real = Path(os.path.realpath(output_dir))
    if output_real == package_real or package_real in output_real.parents:
        raise RulesetError("release output directory must be outside the package directory")
    if os.path.lexists(output_dir):
        raise RulesetError(f"release output directory already exists: {output_dir}")

    verified = verify_ruleset(
        package_dir,
        reference_baseline_path=baseline_path,
        reference_policy_path=policy_path,
        reference_mapping_path=mapping_path,
        source_tarball_path=source_tarball,
    )
    files = _package_files(package_dir)

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{output_dir.name}.tmp-", dir=output_dir.parent)
    )
    try:
        archive_path = temporary / ARCHIVE_NAME
        archive_meta = _write_archive(files, archive_path)
        release_manifest: dict[str, Any] = {
            "schema": RELEASE_SCHEMA,
            "ruleset_version": verified["ruleset_version"],
            "ruleset_sha256": verified["ruleset_sha256"],
            "package_manifest_sha256": verified["manifest_sha256"],
            "package_sha256sums_sha256": verified["sha256sums_sha256"],
            "rule_count": verified["rule_count"],
            "excluded_count": verified["excluded_count"],
            "event_type_count": verified["event_type_count"],
            "file_count": verified["file_count"],
            "total_bytes": verified["total_bytes"],
            "source_rebuild_verified": bool(verified["source_rebuild_verified"]),
            "archive": archive_meta,
        }
        manifest_path = temporary / RELEASE_MANIFEST_NAME
        manifest_path.write_bytes(_json_bytes(release_manifest))
        manifest_sha = sha256_file(manifest_path)
        sums = (
            f"{archive_meta['sha256']}  {ARCHIVE_NAME}\n"
            f"{manifest_sha}  {RELEASE_MANIFEST_NAME}\n"
        )
        (temporary / SHA256SUMS_NAME).write_text(sums, encoding="utf-8")
        os.chmod(archive_path, 0o644)
        os.chmod(manifest_path, 0o644)
        os.chmod(temporary / SHA256SUMS_NAME, 0o644)
        os.rename(temporary, output_dir)
    except Exception:
        try:
            for child in temporary.iterdir():
                try:
                    os.chmod(child, 0o600)
                except OSError:
                    pass
        except OSError:
            pass
        import shutil

        shutil.rmtree(temporary, ignore_errors=True)
        raise

    return {
        **release_manifest,
        "output_dir": str(output_dir),
        "release_manifest_file": str(output_dir / RELEASE_MANIFEST_NAME),
        "release_manifest_sha256": manifest_sha,
        "sha256sums_file": str(output_dir / SHA256SUMS_NAME),
        "sha256sums_sha256": sha256_file(output_dir / SHA256SUMS_NAME),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Package a verified ruleset into a deterministic update archive."
    )
    parser.add_argument("--package-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--source-tarball", type=Path, default=None)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING_PATH)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = package_release(
            args.package_dir,
            args.output_dir,
            baseline_path=args.baseline,
            policy_path=args.policy,
            mapping_path=args.mapping,
            source_tarball=args.source_tarball,
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
