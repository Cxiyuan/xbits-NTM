"""Shared archive-stream identity helpers for contract packaging checks."""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path


def uncompressed_tar_metadata(path: Path) -> tuple[str, int]:
    """Return the SHA-256 and byte size of the decompressed tar stream."""

    digest = hashlib.sha256()
    size = 0
    with gzip.open(path, mode="rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size
