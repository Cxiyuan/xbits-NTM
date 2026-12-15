#!/usr/bin/env python3
"""Download the pinned ET Open source tarball and verify its identity."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ruleset_common import DEFAULT_BASELINE_PATH, RulesetError, load_baseline


def fetch_source(
    baseline_path: Path = DEFAULT_BASELINE_PATH,
    *,
    output: Path,
    timeout: float = 60.0,
) -> dict[str, object]:
    baseline = load_baseline(Path(baseline_path))
    source = baseline["source"]
    url = str(source["source_url"])
    expected_sha = str(source["tarball_sha256"])
    expected_bytes = int(source["tarball_bytes"])

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"https", "file"}:
        raise RulesetError(
            f"source URL must use https or file scheme, got {parsed.scheme!r}"
        )

    output = Path(output)
    if os.path.lexists(output):
        info = os.lstat(output)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RulesetError(f"source output must be a regular file: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.tmp-", dir=output.parent
    )
    temporary = Path(temporary_name)
    digest = hashlib.sha256()
    received = 0
    try:
        with os.fdopen(descriptor, "wb") as target:
            try:
                with urllib.request.urlopen(url, timeout=timeout) as response:
                    declared = response.headers.get("Content-Length")
                    if declared is not None:
                        try:
                            declared_bytes = int(declared)
                        except ValueError:
                            declared_bytes = None
                        if declared_bytes is not None and declared_bytes != expected_bytes:
                            raise RulesetError(
                                "source Content-Length mismatch: "
                                f"expected {expected_bytes}, got {declared_bytes}"
                            )
                    while True:
                        block = response.read(1024 * 1024)
                        if not block:
                            break
                        received += len(block)
                        if received > expected_bytes:
                            raise RulesetError(
                                f"source download exceeded pinned size {expected_bytes}"
                            )
                        digest.update(block)
                        target.write(block)
                target.flush()
                os.fsync(target.fileno())
            except urllib.error.HTTPError as exc:
                raise RulesetError(f"cannot download source {url}: {exc}") from exc
            except urllib.error.URLError as exc:
                raise RulesetError(f"cannot download source {url}: {exc}") from exc
            except TimeoutError as exc:
                raise RulesetError(f"source download timed out: {url}") from exc
        if received != expected_bytes:
            raise RulesetError(
                f"source size mismatch: expected {expected_bytes}, got {received}"
            )
        actual_sha = digest.hexdigest()
        if actual_sha != expected_sha:
            raise RulesetError(
                f"source sha256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
        os.chmod(temporary, 0o644)
        os.replace(temporary, output)
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise

    return {
        "status": "pass",
        "source_url": url,
        "output": str(output),
        "bytes": received,
        "sha256": expected_sha,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch the pinned ET Open tarball and validate size and SHA-256."
    )
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE_PATH)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=60.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = fetch_source(
            args.baseline, output=args.output, timeout=args.timeout
        )
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
