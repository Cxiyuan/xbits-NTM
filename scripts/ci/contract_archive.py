"""Shared archive-stream identity helpers for contract packaging checks."""

from __future__ import annotations

import gzip
import hashlib
import platform
import tarfile
import zlib
from pathlib import Path


ALLOWED_ZLIB_RUNTIME_VERSIONS = frozenset({"1.3"})


def assert_packager_runtime() -> None:
    """Fail closed when the archive packager uses an unreviewed zlib runtime."""

    python_version = platform.python_version()
    compile_version = zlib.ZLIB_VERSION
    runtime_version = getattr(zlib, "ZLIB_RUNTIME_VERSION", None)
    if runtime_version not in ALLOWED_ZLIB_RUNTIME_VERSIONS:
        raise RuntimeError(
            "unsupported contract packager zlib runtime "
            f"{runtime_version!r} (Python {python_version}, compile-time zlib {compile_version}); "
            "update the run-sheet and ALLOWED_ZLIB_RUNTIME_VERSIONS explicitly"
        )


def assert_no_pax_extensions(archive_path: Path) -> None:
    """Reject archive metadata that would require PAX or GNU extension records."""

    extended_types = {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK}
    with tarfile.open(archive_path, mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.type in extended_types or member.pax_headers:
                raise RuntimeError(f"contract fixture requires a PAX extended header for {member.name!r}")
            if member.type != tarfile.REGTYPE:
                raise RuntimeError(f"contract fixture only permits regular file members: {member.name!r}")


def uncompressed_tar_metadata(path: Path) -> tuple[str, int]:
    """Return the SHA-256 and byte size of the decompressed tar stream."""

    digest = hashlib.sha256()
    size = 0
    with gzip.open(path, mode="rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size
