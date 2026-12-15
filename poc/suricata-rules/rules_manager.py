#!/usr/bin/env python3
"""Immutable snapshot manager and Suricata hot-reload controller.

The manager separates the rule payload from the Suricata engine image. It
stores verified snapshots under releases/<ruleset_sha256>/, switches the
current symlink atomically, triggers a blocking Suricata reload-rules,
checks ruleset-stats for every tenant, and restores the previous snapshot
when reload or statistics verification fails.
"""

from __future__ import annotations

import csv
import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Protocol

from ruleset_common import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    HEX64_RE,
    RULESET_VERSION_RE,
    RulesetError,
    load_json_object,
    sha256_file,
)
from ruleset_verifier import verify_ruleset


SCHEMA_ACTIVE_STATE = "xbits.suricata-rules-active/v1"
SCHEMA_HISTORY = "xbits.suricata-rules-history/v1"
SCHEMA_S1_SNAPSHOT = "xbits.ruleset-snapshot.v1"
SCHEMA_STATUS = "xbits.suricata-rules-status/v1"

DEFAULT_ROOT = Path("/var/lib/xbits/suricata/rules")
DEFAULT_SOCKET_PATH = Path("/var/run/suricata/suricata-command.socket")
DEFAULT_RELOAD_TIMEOUT = 120.0

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_EXTRACTED_BYTES = 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10_000
MAX_SOCKET_RESPONSE_BYTES = 16 * 1024 * 1024
UINT32_MAX = (1 << 32) - 1

RELEASE_LINK_RE = re.compile(r"^releases/([0-9a-f]{64})$")
INT_TEXT_RE = re.compile(r"^[0-9]+$")
TRUST_FILENAMES = (
    "source-baseline.json",
    "exclusion-policy-v1.json",
    "event-types.zh.json",
)

ACTIVE_STATE_PREVIOUS_KEYS = (
    "schema",
    "ruleset_version",
    "ruleset_sha256",
    "manifest_sha256",
    "sha256sums_sha256",
    "reference_sha256",
    "rule_count",
    "excluded_count",
    "event_type_count",
    "release_path",
    "generation",
    "activated_at",
    "live_verified",
)

ACTIVE_STATE_KEYS = frozenset(
    {
        "schema",
        "status",
        "ruleset_version",
        "ruleset_sha256",
        "manifest_sha256",
        "sha256sums_sha256",
        "reference_sha256",
        "rule_count",
        "excluded_count",
        "event_type_count",
        "release_path",
        "current_symlink",
        "s1_snapshot_file",
        "generation",
        "activated_at",
        "live_verified",
        "live_stats",
        "previous",
    }
)


class RulesManagerError(RulesetError):
    """Raised when a ruleset update, activation, or rollback cannot complete."""


class SuricataController(Protocol):
    def reload_and_verify(self, expected_rule_count: int) -> list[dict[str, int]]:
        """Reload rules and return verified per-tenant ruleset statistics."""


@dataclass(frozen=True)
class ReferenceMetadata:
    baseline_path: Path
    policy_path: Path
    mapping_path: Path

    @classmethod
    def default(cls) -> "ReferenceMetadata":
        return cls(DEFAULT_BASELINE_PATH, DEFAULT_POLICY_PATH, DEFAULT_MAPPING_PATH)

    def read_files(self) -> dict[str, bytes]:
        files: dict[str, bytes] = {}
        for name, raw_path in zip(
            TRUST_FILENAMES,
            (self.baseline_path, self.policy_path, self.mapping_path),
            strict=True,
        ):
            path = Path(raw_path)
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise RulesManagerError(
                    f"trusted reference metadata is unavailable: {path}: {exc}"
                ) from exc
            if not stat.S_ISREG(info.st_mode):
                raise RulesManagerError(
                    f"trusted reference metadata must be a regular file: {path}"
                )
            try:
                files[name] = path.read_bytes()
            except OSError as exc:
                raise RulesManagerError(
                    f"cannot read trusted reference metadata {path}: {exc}"
                ) from exc
        return files


@dataclass(frozen=True)
class VerifiedRelease:
    release_dir: Path
    ruleset_version: str
    ruleset_sha256: str
    manifest_sha256: str
    sha256sums_sha256: str
    reference_sha256: str
    rule_count: int
    excluded_count: int
    event_type_count: int
    file_count: int
    total_bytes: int


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _json_bytes(document: Any) -> bytes:
    return (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def _compact_json_bytes(document: Any) -> bytes:
    return (
        json.dumps(
            document,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reference_digest(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name in TRUST_FILENAMES:
        data = files[name]
        digest.update(name.encode("utf-8") + b"\x00")
        digest.update(str(len(data)).encode("ascii") + b"\x00")
        digest.update(data)
    return digest.hexdigest()


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / (
        f".{path.name}.tmp-{os.getpid()}-{os.urandom(8).hex()}"
    )
    descriptor: int | None = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(temporary, flags, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(descriptor, view[written:])
            if count <= 0:
                raise OSError("short write while writing atomic rules file")
            written += count
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except Exception:
        if descriptor is not None:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _atomic_remove_file(path: Path) -> None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    path.unlink()
    _fsync_directory(path.parent)


def _atomic_symlink(link_path: Path, target: str) -> None:
    link_path = Path(link_path)
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(link_path) and not link_path.is_symlink():
        raise RulesManagerError(
            f"refusing to replace non-symlink path: {link_path}"
        )
    temporary = link_path.parent / (
        f".{link_path.name}.tmp-{os.getpid()}-{os.urandom(8).hex()}"
    )
    try:
        os.symlink(target, temporary)
        os.replace(temporary, link_path)
        _fsync_directory(link_path.parent)
    except Exception:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _remove_symlink(path: Path) -> None:
    path = Path(path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISLNK(info.st_mode):
        raise RulesManagerError(f"refusing to remove non-symlink path: {path}")
    path.unlink()
    _fsync_directory(path.parent)


@contextmanager
def _root_lock(root: Path, *, exclusive: bool) -> Iterator[None]:
    root = Path(root)
    if os.path.lexists(root):
        root_info = os.lstat(root)
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            raise RulesManagerError(f"rules root must be a real directory: {root}")
    elif not exclusive:
        yield
        return
    else:
        root.mkdir(parents=True, exist_ok=True)

    state_dir = root / "state"
    lock_path = state_dir / "manager.lock"
    if os.path.lexists(state_dir):
        state_info = os.lstat(state_dir)
        if stat.S_ISLNK(state_info.st_mode) or not stat.S_ISDIR(state_info.st_mode):
            raise RulesManagerError(f"rules state path must be a real directory: {state_dir}")
    else:
        if not exclusive:
            yield
            return
        os.mkdir(state_dir, 0o755)
    if os.path.lexists(lock_path):
        lock_info = os.lstat(lock_path)
        if stat.S_ISLNK(lock_info.st_mode) or not stat.S_ISREG(lock_info.st_mode):
            raise RulesManagerError(f"rules lock path must be a regular file: {lock_path}")
    else:
        if not exclusive:
            yield
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(lock_path, flags, 0o644)
        os.close(descriptor)
    mode = "a+" if exclusive else "r"
    with lock_path.open(mode, encoding="utf-8") as handle:
        fcntl.flock(
            handle.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        )
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RulesManagerError(f"{label} must be a non-empty string")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise RulesManagerError(f"{label} must be an integer")
    if value < minimum:
        raise RulesManagerError(f"{label} must be >= {minimum}")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise RulesManagerError(f"{label} must be a boolean")
    return value


def _require_sha256(value: Any, label: str) -> str:
    text = _require_str(value, label)
    if HEX64_RE.fullmatch(text) is None:
        raise RulesManagerError(f"{label} must be a lowercase 64-hex SHA-256")
    return text


def _normalize_archive_name(raw_name: str) -> str | None:
    if "\x00" in raw_name or "\\" in raw_name:
        raise RulesManagerError(
            f"archive member contains an unsafe character: {raw_name!r}"
        )
    pure = PurePosixPath(raw_name)
    if pure.is_absolute():
        raise RulesManagerError(f"archive member must be relative: {raw_name!r}")
    parts = [part for part in pure.parts if part != "."]
    if not parts:
        return None
    if any(part in ("", "..") for part in parts):
        raise RulesManagerError(
            f"archive member contains an unsafe path segment: {raw_name!r}"
        )
    return "/".join(parts)


def _ensure_directory_no_symlink(base: Path, target: Path) -> None:
    relative = target.relative_to(base)
    current = base
    for part in relative.parts:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, 0o700)
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RulesManagerError(
                f"staging path is not a real directory: {current}"
            )


def _check_real_directory(path: Path, label: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise RulesManagerError(f"{label} is unavailable: {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RulesManagerError(f"{label} must be a real directory: {path}")


def _ensure_real_directory(path: Path, label: str) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        try:
            os.mkdir(path, 0o755)
        except FileExistsError:
            pass
        except OSError as exc:
            raise RulesManagerError(
                f"cannot create {label} {path}: {exc}"
            ) from exc
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise RulesManagerError(
                f"{label} is unavailable after creation: {path}: {exc}"
            ) from exc
    except OSError as exc:
        raise RulesManagerError(f"{label} is unavailable: {path}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RulesManagerError(f"{label} must be a real directory: {path}")


def _copy_file_from_descriptor(source_fd: int, target: Path, expected: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    target_fd = os.open(target, flags, 0o600)
    try:
        copied = 0
        while True:
            block = os.read(source_fd, 1024 * 1024)
            if not block:
                break
            copied += len(block)
            if copied > expected:
                raise RulesManagerError(
                    f"source file grew while staging: {target}"
                )
            view = memoryview(block)
            offset = 0
            while offset < len(view):
                count = os.write(target_fd, view[offset:])
                if count <= 0:
                    raise OSError(f"short write while staging {target}")
                offset += count
        if copied != expected:
            raise RulesManagerError(
                f"source file size changed while staging: {target}"
            )
        os.fsync(target_fd)
    finally:
        os.close(target_fd)


def _copy_directory_package(source: Path, staging: Path) -> None:
    try:
        root_info = os.lstat(source)
    except OSError as exc:
        raise RulesManagerError(f"cannot inspect ruleset source {source}: {exc}") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise RulesManagerError(
            f"ruleset source must be a real directory: {source}"
        )

    member_count = 0
    total_bytes = 0
    for current, dirnames, filenames in os.walk(
        source, topdown=True, followlinks=False
    ):
        dirnames.sort()
        filenames.sort()
        current_path = Path(current)
        for dirname in list(dirnames):
            candidate = current_path / dirname
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RulesManagerError(
                    f"ruleset source contains a symlink or non-directory: {candidate}"
                )
            relative = candidate.relative_to(source)
            _ensure_directory_no_symlink(staging, staging / relative)
        for filename in filenames:
            candidate = current_path / filename
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RulesManagerError(
                    f"ruleset source contains a symlink or non-regular file: {candidate}"
                )
            member_count += 1
            if member_count > MAX_ARCHIVE_MEMBERS:
                raise RulesManagerError("ruleset source contains too many files")
            total_bytes += info.st_size
            if total_bytes > MAX_EXTRACTED_BYTES:
                raise RulesManagerError("ruleset source exceeds the extracted size limit")
            relative = candidate.relative_to(source)
            target = staging / relative
            _ensure_directory_no_symlink(staging, target.parent)
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            source_fd = os.open(candidate, flags)
            try:
                opened = os.fstat(source_fd)
                if not stat.S_ISREG(opened.st_mode):
                    raise RulesManagerError(
                        f"ruleset source entry is not a regular file: {candidate}"
                    )
                _copy_file_from_descriptor(source_fd, target, info.st_size)
            finally:
                os.close(source_fd)


def _archive_open_mode(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        return "r:gz"
    if name.endswith(".tar"):
        return "r:"
    raise RulesManagerError(
        "ruleset archive must use .tar, .tar.gz, or .tgz extension"
    )


def _extract_archive_package(archive_path: Path, staging: Path) -> None:
    try:
        info = os.lstat(archive_path)
    except OSError as exc:
        raise RulesManagerError(
            f"cannot inspect ruleset archive {archive_path}: {exc}"
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RulesManagerError(
            f"ruleset archive must be a regular file: {archive_path}"
        )
    if info.st_size > MAX_ARCHIVE_BYTES:
        raise RulesManagerError("ruleset archive exceeds the compressed size limit")

    mode = _archive_open_mode(archive_path)
    try:
        with tarfile.open(archive_path, mode=mode) as archive:
            members = archive.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise RulesManagerError("ruleset archive contains too many members")

            entries: list[tuple[tarfile.TarInfo, str]] = []
            seen: set[str] = set()
            file_paths: set[str] = set()
            directory_paths: set[str] = set()
            total_bytes = 0

            for member in members:
                normalized = _normalize_archive_name(member.name)
                if normalized is None:
                    if member.isdir():
                        continue
                    raise RulesManagerError(
                        "archive root entry must be a directory, not a file"
                    )
                if member.issym() or member.islnk():
                    raise RulesManagerError(
                        f"ruleset archive must not contain links: {member.name}"
                    )
                if getattr(member, "issparse", lambda: False)():
                    raise RulesManagerError(
                        f"ruleset archive must not contain sparse files: {member.name}"
                    )
                if member.isdir():
                    directory_paths.add(normalized)
                elif member.isreg():
                    if member.size < 0:
                        raise RulesManagerError(
                            f"archive member has a negative size: {member.name}"
                        )
                    total_bytes += member.size
                    if total_bytes > MAX_EXTRACTED_BYTES:
                        raise RulesManagerError(
                            "ruleset archive exceeds the extracted size limit"
                        )
                    file_paths.add(normalized)
                else:
                    raise RulesManagerError(
                        f"ruleset archive contains an unsupported member type: {member.name}"
                    )
                if normalized in seen:
                    raise RulesManagerError(
                        f"ruleset archive contains a duplicate path: {normalized}"
                    )
                seen.add(normalized)
                entries.append((member, normalized))

            all_paths = file_paths | directory_paths
            for path in file_paths:
                pure = PurePosixPath(path)
                for parent in pure.parents:
                    parent_text = parent.as_posix()
                    if parent_text in (".", ""):
                        continue
                    if parent_text in file_paths:
                        raise RulesManagerError(
                            f"archive path collision: {parent_text} is both file and parent"
                        )
            for path in all_paths:
                if path in file_paths and path in directory_paths:
                    raise RulesManagerError(
                        f"archive path collision: {path} is both file and directory"
                    )

            for member, normalized in entries:
                target = staging / normalized
                if member.isdir():
                    _ensure_directory_no_symlink(staging, target)
                    continue
                _ensure_directory_no_symlink(staging, target.parent)
                if os.path.lexists(target):
                    raise RulesManagerError(
                        f"archive extraction target already exists: {normalized}"
                    )
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise RulesManagerError(
                        f"cannot read archive member: {normalized}"
                    )
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                target_fd = os.open(target, flags, 0o600)
                try:
                    remaining = member.size
                    while remaining > 0:
                        block = extracted.read(min(1024 * 1024, remaining))
                        if not block:
                            raise RulesManagerError(
                                f"truncated archive member: {normalized}"
                            )
                        remaining -= len(block)
                        view = memoryview(block)
                        offset = 0
                        while offset < len(view):
                            count = os.write(target_fd, view[offset:])
                            if count <= 0:
                                raise OSError(
                                    f"short write while extracting {normalized}"
                                )
                            offset += count
                    if extracted.read(1):
                        raise RulesManagerError(
                            f"archive member exceeds declared size: {normalized}"
                        )
                    os.fsync(target_fd)
                finally:
                    os.close(target_fd)
    except RulesManagerError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise RulesManagerError(
            f"cannot safely extract ruleset archive {archive_path}: {exc}"
        ) from exc


def _assert_regular_tree(root: Path) -> None:
    try:
        root_info = os.lstat(root)
    except OSError as exc:
        raise RulesManagerError(f"cannot inspect package root {root}: {exc}") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise RulesManagerError(f"package root must be a real directory: {root}")
    for current, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False
    ):
        current_path = Path(current)
        for dirname in dirnames:
            candidate = current_path / dirname
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RulesManagerError(
                    f"package contains a symlink or non-directory: {candidate}"
                )
        for filename in filenames:
            candidate = current_path / filename
            info = os.lstat(candidate)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RulesManagerError(
                    f"package contains a symlink or non-regular file: {candidate}"
                )


def _freeze_tree(root: Path) -> None:
    for current, dirnames, filenames in os.walk(
        root, topdown=False, followlinks=False
    ):
        current_path = Path(current)
        for filename in filenames:
            candidate = current_path / filename
            os.chmod(candidate, 0o444)
        os.chmod(current_path, 0o555)


def _discard_staging(root: Path) -> None:
    if not os.path.lexists(root):
        return
    for current, dirnames, filenames in os.walk(root, topdown=False):
        current_path = Path(current)
        for filename in filenames:
            candidate = current_path / filename
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass
        try:
            os.chmod(current_path, 0o700)
        except OSError:
            pass
    shutil.rmtree(root, ignore_errors=True)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RulesManagerError(f"duplicate JSON key in Suricata response: {key!r}")
        result[key] = value
    return result


def _parse_json_object_line(line: bytes, label: str) -> dict[str, Any]:
    try:
        text = line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesManagerError(f"{label} is not valid UTF-8: {exc}") from exc
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise RulesManagerError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise RulesManagerError(f"{label} must be a JSON object")
    return value


def _require_suricata_ok(response: dict[str, Any], command: str) -> None:
    status = response.get("return")
    if status != "OK":
        raise RulesManagerError(
            f"Suricata command {command} failed: return={status!r}, "
            f"message={response.get('message')!r}"
        )


def validate_ruleset_stats(
    message: Any, expected_rule_count: int
) -> list[dict[str, int]]:
    if not isinstance(message, list) or not message:
        raise RulesManagerError(
            "Suricata ruleset-stats must return a non-empty tenant array"
        )
    normalized: list[dict[str, int]] = []
    failures: list[str] = []
    seen_ids: set[int] = set()
    for index, entry in enumerate(message):
        if not isinstance(entry, dict):
            raise RulesManagerError(
                f"Suricata ruleset-stats entry {index} must be an object"
            )
        for key in ("id", "rules_loaded", "rules_failed", "rules_skipped"):
            if key not in entry:
                raise RulesManagerError(
                    f"Suricata ruleset-stats entry {index} is missing {key}"
                )
        tenant_id = _require_int(entry["id"], f"ruleset-stats[{index}].id")
        loaded = _require_int(
            entry["rules_loaded"], f"ruleset-stats[{index}].rules_loaded"
        )
        failed = _require_int(
            entry["rules_failed"], f"ruleset-stats[{index}].rules_failed"
        )
        skipped = _require_int(
            entry["rules_skipped"], f"ruleset-stats[{index}].rules_skipped"
        )
        if tenant_id in seen_ids:
            raise RulesManagerError(
                f"Suricata ruleset-stats contains duplicate tenant id {tenant_id}"
            )
        seen_ids.add(tenant_id)
        if failed != 0:
            failures.append(f"tenant {tenant_id} rules_failed={failed}")
        if skipped != 0:
            failures.append(f"tenant {tenant_id} rules_skipped={skipped}")
        if loaded != expected_rule_count:
            failures.append(
                f"tenant {tenant_id} rules_loaded={loaded} "
                f"(expected {expected_rule_count})"
            )
        normalized.append(
            {
                "tenant_id": tenant_id,
                "rules_loaded": loaded,
                "rules_failed": failed,
                "rules_skipped": skipped,
            }
        )
    if failures:
        raise RulesManagerError(
            "Suricata ruleset-stats verification failed: " + "; ".join(failures)
        )
    normalized.sort(key=lambda item: item["tenant_id"])
    return normalized


class _UnixSocketLineReader:
    def __init__(self, sock: socket.socket, max_bytes: int = MAX_SOCKET_RESPONSE_BYTES):
        self.sock = sock
        self.max_bytes = max_bytes
        self.buffer = bytearray()

    def read_json(self, label: str) -> dict[str, Any]:
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self.buffer[:newline]).rstrip(b"\r")
                del self.buffer[: newline + 1]
                break
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RulesManagerError(
                    f"Suricata socket closed before responding to {label}"
                )
            self.buffer.extend(chunk)
            if len(self.buffer) > self.max_bytes:
                raise RulesManagerError(
                    f"Suricata {label} response exceeds {self.max_bytes} bytes"
                )
        return _parse_json_object_line(line, f"Suricata {label} response")


def _check_unix_socket(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError as exc:
        raise RulesManagerError(f"Suricata command socket does not exist: {path}") from exc
    except OSError as exc:
        raise RulesManagerError(
            f"cannot inspect Suricata command socket {path}: {exc}"
        ) from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise RulesManagerError(
            f"Suricata command path is not a real Unix socket: {path}"
        )


class SuricataSocketController:
    """Built-in Suricata unix-command client using the documented JSONL protocol."""

    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        *,
        timeout: float = DEFAULT_RELOAD_TIMEOUT,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)
        if self.timeout <= 0:
            raise RulesManagerError("reload timeout must be positive")

    def _send(self, sock: socket.socket, payload: dict[str, Any]) -> None:
        encoded = (
            json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n"
        ).encode("ascii")
        sock.sendall(encoded)

    def reload_and_verify(self, expected_rule_count: int) -> list[dict[str, int]]:
        _check_unix_socket(self.socket_path)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(str(self.socket_path))
                reader = _UnixSocketLineReader(sock)
                self._send(sock, {"version": "0.2"})
                handshake = reader.read_json("handshake")
                _require_suricata_ok(handshake, "handshake")
                self._send(sock, {"command": "reload-rules"})
                reload_response = reader.read_json("reload-rules")
                _require_suricata_ok(reload_response, "reload-rules")
                self._send(sock, {"command": "ruleset-stats"})
                stats_response = reader.read_json("ruleset-stats")
                _require_suricata_ok(stats_response, "ruleset-stats")
        except RulesManagerError:
            raise
        except (OSError, socket.timeout) as exc:
            raise RulesManagerError(
                f"Suricata socket operation failed at {self.socket_path}: {exc}"
            ) from exc
        return validate_ruleset_stats(
            stats_response.get("message"), expected_rule_count
        )


class SuricatascController:
    """Optional wrapper around an external suricatasc executable."""

    def __init__(
        self,
        executable: Path,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        *,
        timeout: float = DEFAULT_RELOAD_TIMEOUT,
    ) -> None:
        self.executable = Path(executable)
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)
        if self.timeout <= 0:
            raise RulesManagerError("reload timeout must be positive")
        if not self.executable.is_file() or not os.access(self.executable, os.X_OK):
            raise RulesManagerError(
                f"suricatasc executable is not runnable: {self.executable}"
            )

    def _command(self, command: str) -> dict[str, Any]:
        _check_unix_socket(self.socket_path)
        try:
            completed = subprocess.run(
                [str(self.executable), "-c", command, str(self.socket_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RulesManagerError(
                f"suricatasc {command} failed to run: {exc}"
            ) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            raise RulesManagerError(
                f"suricatasc {command} exited {completed.returncode}: {detail}"
            )
        raw = completed.stdout.strip()
        if not raw:
            raise RulesManagerError(f"suricatasc {command} returned no JSON")
        response = _parse_json_object_line(
            raw.encode("utf-8"), f"suricatasc {command} response"
        )
        _require_suricata_ok(response, command)
        return response

    def reload_and_verify(self, expected_rule_count: int) -> list[dict[str, int]]:
        self._command("reload-rules")
        stats_response = self._command("ruleset-stats")
        return validate_ruleset_stats(
            stats_response.get("message"), expected_rule_count
        )


class RulesManager:
    """Manage immutable rules snapshots and verified live activation."""

    def __init__(
        self,
        root: Path = DEFAULT_ROOT,
        *,
        reference: ReferenceMetadata | None = None,
    ) -> None:
        self.root = Path(root)
        self.reference = reference or ReferenceMetadata.default()
        self._reference_files = self.reference.read_files()
        self._reference_sha256 = _reference_digest(self._reference_files)
        self.releases_dir = self.root / "releases"
        self.state_dir = self.root / "state"
        self.trust_dir = self.root / "trust"
        self.current_link = self.root / "current"
        self.active_state_path = self.state_dir / "active.json"
        self.snapshot_path = self.state_dir / "ruleset-snapshot.json"
        self.history_path = self.state_dir / "history.jsonl"

    def _trust_paths(self, sha256: str) -> tuple[Path, Path, Path] | None:
        directory = self.trust_dir / sha256
        if os.path.lexists(self.trust_dir):
            _check_real_directory(self.trust_dir, "rules trust path")
        if not os.path.lexists(directory):
            return None
        info = os.lstat(directory)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RulesManagerError(f"trust record is not a real directory: {directory}")
        paths: list[Path] = []
        for name in TRUST_FILENAMES:
            path = directory / name
            try:
                file_info = os.lstat(path)
            except OSError as exc:
                raise RulesManagerError(
                    f"trust record is incomplete ({name}): {directory}: {exc}"
                ) from exc
            if stat.S_ISLNK(file_info.st_mode) or not stat.S_ISREG(file_info.st_mode):
                raise RulesManagerError(
                    f"trust record member is not a regular file: {path}"
                )
            paths.append(path)
        return paths[0], paths[1], paths[2]

    def _store_trust(self, sha256: str) -> str:
        directory = self.trust_dir / sha256
        _ensure_real_directory(self.trust_dir, "rules trust path")
        if os.path.lexists(directory):
            existing_paths = self._trust_paths(sha256)
            assert existing_paths is not None
            existing_files = {
                name: path.read_bytes()
                for name, path in zip(TRUST_FILENAMES, existing_paths, strict=True)
            }
            existing_digest = _reference_digest(existing_files)
            if existing_files != self._reference_files:
                raise RulesManagerError(
                    f"conflicting trusted reference metadata for release {sha256}"
                )
            return existing_digest

        temporary = Path(
            tempfile.mkdtemp(prefix=f".{sha256}.trust-", dir=self.trust_dir)
        )
        try:
            for name in TRUST_FILENAMES:
                _atomic_write_bytes(
                    temporary / name, self._reference_files[name], mode=0o444
                )
            os.chmod(temporary, 0o555)
            os.rename(temporary, directory)
            _fsync_directory(self.trust_dir)
        except Exception:
            if temporary.exists():
                try:
                    os.chmod(temporary, 0o700)
                    for child in temporary.iterdir():
                        try:
                            os.chmod(child, 0o600)
                        except OSError:
                            pass
                    shutil.rmtree(temporary, ignore_errors=True)
                except OSError:
                    pass
            raise
        return self._reference_sha256

    def _verify_with_paths(
        self,
        package_dir: Path,
        paths: tuple[Path, Path, Path],
        *,
        reference_sha256: str,
    ) -> VerifiedRelease:
        _assert_regular_tree(package_dir)
        try:
            result = verify_ruleset(
                package_dir,
                reference_baseline_path=paths[0],
                reference_policy_path=paths[1],
                reference_mapping_path=paths[2],
            )
        except RulesetError as exc:
            raise RulesManagerError(f"ruleset verification failed: {exc}") from exc
        return VerifiedRelease(
            release_dir=package_dir,
            ruleset_version=str(result["ruleset_version"]),
            ruleset_sha256=str(result["ruleset_sha256"]),
            manifest_sha256=str(result["manifest_sha256"]),
            sha256sums_sha256=str(result["sha256sums_sha256"]),
            reference_sha256=reference_sha256,
            rule_count=int(result["rule_count"]),
            excluded_count=int(result["excluded_count"]),
            event_type_count=int(result["event_type_count"]),
            file_count=int(result["file_count"]),
            total_bytes=int(result["total_bytes"]),
        )

    def _verify_staged(self, staging: Path) -> VerifiedRelease:
        paths = (
            self.reference.baseline_path,
            self.reference.policy_path,
            self.reference.mapping_path,
        )
        return self._verify_with_paths(
            staging, paths, reference_sha256=self._reference_sha256
        )

    def _verify_release_with_trust(self, sha256: str) -> VerifiedRelease:
        _require_sha256(sha256, "release ruleset_sha256")
        if os.path.lexists(self.releases_dir):
            _check_real_directory(self.releases_dir, "rules releases path")
        release_dir = self.releases_dir / sha256
        if not os.path.lexists(release_dir):
            raise RulesManagerError(f"ruleset release is not installed: {sha256}")
        paths = self._trust_paths(sha256)
        if paths is None:
            raise RulesManagerError(
                f"ruleset release {sha256} has no trusted reference record"
            )
        reference_files = {
            name: path.read_bytes()
            for name, path in zip(TRUST_FILENAMES, paths, strict=True)
        }
        release = self._verify_with_paths(
            release_dir,
            paths,
            reference_sha256=_reference_digest(reference_files),
        )
        if release.ruleset_sha256 != sha256:
            raise RulesManagerError(
                f"release directory {sha256} contains ruleset {release.ruleset_sha256}"
            )
        return release

    def _stage_source(self, source: Path) -> tuple[Path, VerifiedRelease]:
        self.root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.root))
        try:
            try:
                source_info = os.lstat(source)
            except OSError as exc:
                raise RulesManagerError(
                    f"cannot inspect ruleset source {source}: {exc}"
                ) from exc
            if stat.S_ISLNK(source_info.st_mode):
                raise RulesManagerError(
                    f"ruleset source must not be a symlink: {source}"
                )
            source_real = Path(os.path.realpath(source))
            root_real = Path(os.path.realpath(self.root))
            if (
                source_real == root_real
                or source_real in root_real.parents
                or root_real in source_real.parents
            ):
                raise RulesManagerError(
                    "ruleset source and managed rules root must not overlap"
                )
            if stat.S_ISDIR(source_info.st_mode):
                _copy_directory_package(source, staging)
            elif stat.S_ISREG(source_info.st_mode):
                _extract_archive_package(source, staging)
            else:
                raise RulesManagerError(
                    f"ruleset source must be a directory or archive: {source}"
                )
            _assert_regular_tree(staging)
            verified = self._verify_staged(staging)
            return staging, verified
        except Exception:
            _discard_staging(staging)
            raise

    def _ensure_release(
        self, staging: Path, verified: VerifiedRelease
    ) -> VerifiedRelease:
        _ensure_real_directory(self.releases_dir, "rules releases path")
        final_dir = self.releases_dir / verified.ruleset_sha256
        if os.path.lexists(final_dir):
            if os.path.islink(final_dir) or not final_dir.is_dir():
                raise RulesManagerError(
                    f"release path is not a real directory: {final_dir}"
                )
            existing_paths = self._trust_paths(verified.ruleset_sha256)
            if existing_paths is None:
                try:
                    existing = self._verify_with_paths(
                        final_dir,
                        (
                            self.reference.baseline_path,
                            self.reference.policy_path,
                            self.reference.mapping_path,
                        ),
                        reference_sha256=self._reference_sha256,
                    )
                except RulesManagerError as exc:
                    raise RulesManagerError(
                        f"existing release {verified.ruleset_sha256} is invalid: {exc}"
                    ) from exc
            else:
                existing_reference = {
                    name: path.read_bytes()
                    for name, path in zip(
                        TRUST_FILENAMES, existing_paths, strict=True
                    )
                }
                existing = self._verify_with_paths(
                    final_dir,
                    existing_paths,
                    reference_sha256=_reference_digest(existing_reference),
                )
            identity = (
                existing.ruleset_version,
                existing.ruleset_sha256,
                existing.manifest_sha256,
                existing.sha256sums_sha256,
                existing.rule_count,
                existing.excluded_count,
                existing.event_type_count,
            )
            incoming = (
                verified.ruleset_version,
                verified.ruleset_sha256,
                verified.manifest_sha256,
                verified.sha256sums_sha256,
                verified.rule_count,
                verified.excluded_count,
                verified.event_type_count,
            )
            if identity != incoming:
                raise RulesManagerError(
                    f"conflicting snapshot for ruleset_sha256 {verified.ruleset_sha256}"
                )
            if existing_paths is None:
                self._store_trust(verified.ruleset_sha256)
            elif existing.reference_sha256 != self._reference_sha256:
                raise RulesManagerError(
                    f"existing release {verified.ruleset_sha256} uses different trusted reference metadata"
                )
            _discard_staging(staging)
            return existing

        _freeze_tree(staging)
        try:
            os.rename(staging, final_dir)
        except Exception:
            _discard_staging(staging)
            raise
        _fsync_directory(self.releases_dir)
        try:
            self._store_trust(verified.ruleset_sha256)
        except Exception:
            try:
                _discard_staging(final_dir)
                _fsync_directory(self.releases_dir)
            except Exception:
                pass
            raise
        return VerifiedRelease(
            release_dir=final_dir,
            ruleset_version=verified.ruleset_version,
            ruleset_sha256=verified.ruleset_sha256,
            manifest_sha256=verified.manifest_sha256,
            sha256sums_sha256=verified.sha256sums_sha256,
            reference_sha256=self._reference_sha256,
            rule_count=verified.rule_count,
            excluded_count=verified.excluded_count,
            event_type_count=verified.event_type_count,
            file_count=verified.file_count,
            total_bytes=verified.total_bytes,
        )

    def _current_sha256(self) -> str | None:
        if not os.path.lexists(self.current_link):
            return None
        if os.path.lexists(self.releases_dir):
            _check_real_directory(self.releases_dir, "rules releases path")
        if not self.current_link.is_symlink():
            raise RulesManagerError(
                f"current must be a symlink: {self.current_link}"
            )
        target = os.readlink(self.current_link)
        match = RELEASE_LINK_RE.fullmatch(target)
        if match is None:
            raise RulesManagerError(
                f"current symlink has an invalid target: {target!r}"
            )
        sha256 = match.group(1)
        release_dir = self.releases_dir / sha256
        if os.path.islink(release_dir) or not release_dir.is_dir():
            raise RulesManagerError(
                f"current symlink points to a missing or invalid release: {target}"
            )
        return sha256

    def _validate_previous(self, previous: Any) -> dict[str, Any] | None:
        if previous is None:
            return None
        if not isinstance(previous, dict):
            raise RulesManagerError("active state previous must be an object or null")
        expected_keys = set(ACTIVE_STATE_PREVIOUS_KEYS)
        if set(previous) != expected_keys:
            raise RulesManagerError("active state previous key set drifted")
        if previous.get("schema") != SCHEMA_STATUS:
            raise RulesManagerError("active state previous schema drifted")
        _require_str(previous.get("ruleset_version"), "previous.ruleset_version")
        sha256 = _require_sha256(
            previous.get("ruleset_sha256"), "previous.ruleset_sha256"
        )
        _require_sha256(previous.get("manifest_sha256"), "previous.manifest_sha256")
        _require_sha256(
            previous.get("sha256sums_sha256"), "previous.sha256sums_sha256"
        )
        _require_sha256(
            previous.get("reference_sha256"), "previous.reference_sha256"
        )
        _require_int(previous.get("rule_count"), "previous.rule_count", minimum=1)
        _require_int(previous.get("excluded_count"), "previous.excluded_count")
        _require_int(
            previous.get("event_type_count"), "previous.event_type_count", minimum=1
        )
        if previous.get("release_path") != f"releases/{sha256}":
            raise RulesManagerError("previous.release_path is invalid")
        _require_int(previous.get("generation"), "previous.generation", minimum=1)
        _require_str(previous.get("activated_at"), "previous.activated_at")
        _require_bool(previous.get("live_verified"), "previous.live_verified")
        return dict(previous)

    def _validate_state(self, document: dict[str, Any]) -> dict[str, Any]:
        if set(document) != ACTIVE_STATE_KEYS:
            raise RulesManagerError("active state key set drifted")
        if document.get("schema") != SCHEMA_ACTIVE_STATE:
            raise RulesManagerError("active state schema drifted")
        status = document.get("status")
        if status not in {"active", "seeded"}:
            raise RulesManagerError("active state status must be active or seeded")
        _require_str(document.get("ruleset_version"), "ruleset_version")
        sha256 = _require_sha256(document.get("ruleset_sha256"), "ruleset_sha256")
        manifest_sha256 = _require_sha256(
            document.get("manifest_sha256"), "manifest_sha256"
        )
        sums_sha256 = _require_sha256(
            document.get("sha256sums_sha256"), "sha256sums_sha256"
        )
        _require_sha256(document.get("reference_sha256"), "reference_sha256")
        _require_int(document.get("rule_count"), "rule_count", minimum=1)
        _require_int(document.get("excluded_count"), "excluded_count")
        _require_int(document.get("event_type_count"), "event_type_count", minimum=1)
        if document.get("release_path") != f"releases/{sha256}":
            raise RulesManagerError("active state release_path is invalid")
        if document.get("current_symlink") != "current":
            raise RulesManagerError("active state current_symlink must be 'current'")
        if document.get("s1_snapshot_file") != "state/ruleset-snapshot.json":
            raise RulesManagerError("active state s1_snapshot_file is invalid")
        _require_int(document.get("generation"), "generation", minimum=1)
        _require_str(document.get("activated_at"), "activated_at")
        live_verified = _require_bool(document.get("live_verified"), "live_verified")
        live_stats = document.get("live_stats")
        if status == "active":
            if not live_verified:
                raise RulesManagerError("active state must be live_verified")
            if not isinstance(live_stats, list) or not live_stats:
                raise RulesManagerError("active state must include live_stats")
            expected = validate_ruleset_stats(
                [
                    {
                        "id": entry.get("tenant_id"),
                        "rules_loaded": entry.get("rules_loaded"),
                        "rules_failed": entry.get("rules_failed"),
                        "rules_skipped": entry.get("rules_skipped"),
                    }
                    for entry in live_stats
                    if isinstance(entry, dict)
                ],
                document["rule_count"],
            )
            if expected != live_stats:
                raise RulesManagerError("active state live_stats are invalid")
        else:
            if live_verified or live_stats is not None:
                raise RulesManagerError(
                    "seeded state must not claim live verification"
                )
        self._validate_previous(document.get("previous"))

        trust_paths = self._trust_paths(sha256)
        if trust_paths is None:
            raise RulesManagerError(
                f"release {sha256} has no trusted reference record"
            )
        trust_files = {
            name: path.read_bytes()
            for name, path in zip(TRUST_FILENAMES, trust_paths, strict=True)
        }
        if _reference_digest(trust_files) != document["reference_sha256"]:
            raise RulesManagerError(
                "active state reference_sha256 does not match trusted reference metadata"
            )

        release_dir = self.releases_dir / sha256
        if os.path.islink(release_dir) or not release_dir.is_dir():
            raise RulesManagerError(f"release directory is missing: {sha256}")
        manifest_path = release_dir / "manifest.json"
        sums_path = release_dir / "SHA256SUMS"
        for path in (manifest_path, sums_path):
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise RulesManagerError(
                    f"release {sha256} is missing integrity file {path.name}: {exc}"
                ) from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RulesManagerError(
                    f"release {sha256} integrity file must be a regular file: {path}"
                )
        if sha256_file(manifest_path) != manifest_sha256:
            raise RulesManagerError(f"release {sha256} manifest.json was modified")
        if sha256_file(sums_path) != sums_sha256:
            raise RulesManagerError(f"release {sha256} SHA256SUMS was modified")
        if self._current_sha256() != sha256:
            raise RulesManagerError("current symlink does not match active state")
        if not os.path.lexists(self.snapshot_path):
            raise RulesManagerError("S1 ruleset snapshot is missing")
        snapshot_info = os.lstat(self.snapshot_path)
        if stat.S_ISLNK(snapshot_info.st_mode) or not stat.S_ISREG(snapshot_info.st_mode):
            raise RulesManagerError(
                f"S1 ruleset snapshot must be a regular file: {self.snapshot_path}"
            )
        return document

    def _check_history_path(self) -> None:
        if not os.path.lexists(self.history_path):
            return
        try:
            info = os.lstat(self.history_path)
        except OSError as exc:
            raise RulesManagerError(
                f"cannot inspect rules history {self.history_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RulesManagerError(
                f"rules history must be a regular file: {self.history_path}"
            )

    def _load_active_state(self, *, required: bool) -> dict[str, Any] | None:
        if not os.path.lexists(self.active_state_path):
            if required:
                raise RulesManagerError("active rules state is missing")
            return None
        try:
            info = os.lstat(self.active_state_path)
        except OSError as exc:
            raise RulesManagerError(
                f"cannot inspect active rules state {self.active_state_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RulesManagerError(
                f"active rules state must be a regular file: {self.active_state_path}"
            )
        try:
            document = load_json_object(
                self.active_state_path, "active rules state"
            )
        except RulesetError as exc:
            raise RulesManagerError(str(exc)) from exc
        return self._validate_state(document)

    def _state_previous(self, state: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": SCHEMA_STATUS,
            "ruleset_version": state["ruleset_version"],
            "ruleset_sha256": state["ruleset_sha256"],
            "manifest_sha256": state["manifest_sha256"],
            "sha256sums_sha256": state["sha256sums_sha256"],
            "reference_sha256": state["reference_sha256"],
            "rule_count": state["rule_count"],
            "excluded_count": state["excluded_count"],
            "event_type_count": state["event_type_count"],
            "release_path": state["release_path"],
            "generation": state["generation"],
            "activated_at": state["activated_at"],
            "live_verified": state["live_verified"],
        }

    def _build_state(
        self,
        release: VerifiedRelease,
        *,
        status: str,
        live_stats: list[dict[str, int]] | None,
        previous: dict[str, Any] | None,
        generation: int,
    ) -> dict[str, Any]:
        document = {
            "schema": SCHEMA_ACTIVE_STATE,
            "status": status,
            "ruleset_version": release.ruleset_version,
            "ruleset_sha256": release.ruleset_sha256,
            "manifest_sha256": release.manifest_sha256,
            "sha256sums_sha256": release.sha256sums_sha256,
            "reference_sha256": release.reference_sha256,
            "rule_count": release.rule_count,
            "excluded_count": release.excluded_count,
            "event_type_count": release.event_type_count,
            "release_path": f"releases/{release.ruleset_sha256}",
            "current_symlink": "current",
            "s1_snapshot_file": "state/ruleset-snapshot.json",
            "generation": generation,
            "activated_at": _utc_now(),
            "live_verified": status == "active",
            "live_stats": live_stats,
            "previous": previous,
        }
        self._validate_previous(previous)
        return document

    def _render_s1_snapshot(
        self, release: VerifiedRelease, *, state_status: str
    ) -> bytes:
        ledger_path = release.release_dir / "ledger" / "rules.csv"
        try:
            handle = ledger_path.open("r", encoding="utf-8", newline="")
        except OSError as exc:
            raise RulesManagerError(
                f"cannot read rules ledger {ledger_path}: {exc}"
            ) from exc
        rules: list[dict[str, int]] = []
        seen_sids: set[int] = set()
        try:
            with handle:
                reader = csv.DictReader(handle)
                required = {"sid", "rev"}
                if reader.fieldnames is None or not required.issubset(
                    set(reader.fieldnames)
                ):
                    raise RulesManagerError(
                        f"rules ledger is missing required columns: {ledger_path}"
                    )
                for row_number, row in enumerate(reader, 2):
                    sid_text = row.get("sid")
                    rev_text = row.get("rev")
                    if (
                        sid_text is None
                        or rev_text is None
                        or INT_TEXT_RE.fullmatch(sid_text) is None
                        or INT_TEXT_RE.fullmatch(rev_text) is None
                    ):
                        raise RulesManagerError(
                            f"rules ledger row {row_number} has an invalid sid/rev"
                        )
                    sid = int(sid_text)
                    rev = int(rev_text)
                    if sid > UINT32_MAX or rev > UINT32_MAX:
                        raise RulesManagerError(
                            f"rules ledger row {row_number} sid/rev exceeds uint32"
                        )
                    if sid in seen_sids:
                        raise RulesManagerError(
                            f"rules ledger contains duplicate sid {sid}"
                        )
                    seen_sids.add(sid)
                    rules.append({"sid": sid, "rev": rev})
        except (csv.Error, UnicodeDecodeError) as exc:
            raise RulesManagerError(f"cannot parse rules ledger {ledger_path}: {exc}") from exc
        if len(rules) != release.rule_count:
            raise RulesManagerError(
                f"rules ledger row count {len(rules)} does not match rule_count {release.rule_count}"
            )
        rules.sort(key=lambda rule: (rule["sid"], rule["rev"]))
        snapshot = {
            "schema": SCHEMA_S1_SNAPSHOT,
            "status": state_status,
            "ruleset_version": release.ruleset_version,
            "ruleset_sha256": release.ruleset_sha256,
            "protected_rules": [],
            "rules": rules,
            "rule_groups": [],
        }
        return _compact_json_bytes(snapshot)

    def _append_history(
        self,
        action: str,
        status: str,
        *,
        detail: str = "",
        release: VerifiedRelease | None = None,
        ruleset_version: str | None = None,
        ruleset_sha256: str | None = None,
        previous_ruleset_sha256: str | None = None,
        live_verified: bool | None = None,
    ) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        entry: dict[str, Any] = {
            "schema": SCHEMA_HISTORY,
            "timestamp": _utc_now(),
            "action": action,
            "status": status,
            "ruleset_version": release.ruleset_version
            if release is not None
            else ruleset_version,
            "ruleset_sha256": release.ruleset_sha256
            if release is not None
            else ruleset_sha256,
            "previous_ruleset_sha256": previous_ruleset_sha256,
            "live_verified": live_verified,
            "detail": detail[:2048],
        }
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
        if os.path.lexists(self.history_path):
            info = os.lstat(self.history_path)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise RulesManagerError(
                    f"rules history must be a regular file: {self.history_path}"
                )
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self.history_path, flags, 0o644)
        except OSError as exc:
            raise RulesManagerError(
                f"cannot open rules history {self.history_path}: {exc}"
            ) from exc
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise RulesManagerError(
                    f"rules history must be a regular file: {self.history_path}"
                )
            data = line.encode("utf-8")
            written = 0
            while written < len(data):
                count = os.write(descriptor, data[written:])
                if count <= 0:
                    raise OSError("short write appending rules history")
                written += count
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _result_from_state(
        self, action: str, state: dict[str, Any], *, changed: bool
    ) -> dict[str, Any]:
        return {
            "action": action,
            "changed": changed,
            "status": state["status"],
            "ruleset_version": state["ruleset_version"],
            "ruleset_sha256": state["ruleset_sha256"],
            "manifest_sha256": state["manifest_sha256"],
            "sha256sums_sha256": state["sha256sums_sha256"],
            "reference_sha256": state["reference_sha256"],
            "rule_count": state["rule_count"],
            "excluded_count": state["excluded_count"],
            "event_type_count": state["event_type_count"],
            "generation": state["generation"],
            "activated_at": state["activated_at"],
            "live_verified": state["live_verified"],
            "live_stats": state["live_stats"],
            "release_path": str(self.root / state["release_path"]),
            "current_path": str(self.current_link),
            "s1_snapshot_file": str(self.root / state["s1_snapshot_file"]),
            "previous_ruleset_sha256": (
                state["previous"]["ruleset_sha256"]
                if state["previous"] is not None
                else None
            ),
        }

    def _same_active_release(
        self, state: dict[str, Any], release: VerifiedRelease
    ) -> bool:
        return (
            state["ruleset_sha256"] == release.ruleset_sha256
            and state["manifest_sha256"] == release.manifest_sha256
        )

    def _promote_seeded(
        self,
        state: dict[str, Any],
        release: VerifiedRelease,
        controller: SuricataController,
        *,
        action: str,
    ) -> dict[str, Any]:
        old_active_bytes = (
            self.active_state_path.read_bytes()
            if self.active_state_path.is_file()
            else None
        )
        old_snapshot_bytes = (
            self.snapshot_path.read_bytes() if self.snapshot_path.is_file() else None
        )
        snapshot_written = False
        active_written = False
        try:
            new_snapshot = self._render_s1_snapshot(release, state_status="active")
            live_stats = controller.reload_and_verify(release.rule_count)
            new_state = self._build_state(
                release,
                status="active",
                live_stats=live_stats,
                previous=state["previous"],
                generation=state["generation"] + 1,
            )
            _atomic_write_bytes(self.snapshot_path, new_snapshot)
            snapshot_written = True
            _atomic_write_bytes(self.active_state_path, _json_bytes(new_state))
            active_written = True
        except Exception as exc:
            try:
                if snapshot_written:
                    if old_snapshot_bytes is None:
                        _atomic_remove_file(self.snapshot_path)
                    else:
                        _atomic_write_bytes(self.snapshot_path, old_snapshot_bytes)
                if active_written:
                    if old_active_bytes is None:
                        _atomic_remove_file(self.active_state_path)
                    else:
                        _atomic_write_bytes(self.active_state_path, old_active_bytes)
            except Exception:
                pass
            self._append_history(
                action,
                "rolled_back",
                detail=f"{exc}; retained seeded snapshot {release.ruleset_sha256}",
                release=release,
                previous_ruleset_sha256=release.ruleset_sha256,
                live_verified=False,
            )
            raise RulesManagerError(
                f"failed to promote seeded ruleset {release.ruleset_sha256}: {exc}"
            ) from exc
        self._append_history(
            action,
            "success",
            release=release,
            previous_ruleset_sha256=release.ruleset_sha256,
            live_verified=True,
        )
        return new_state

    def _perform_live_switch(
        self,
        target: VerifiedRelease,
        controller: SuricataController | None,
        old_state: dict[str, Any] | None,
        *,
        action: str,
    ) -> dict[str, Any]:
        old_sha = old_state["ruleset_sha256"] if old_state is not None else None
        if (
            old_state is not None
            and old_state["status"] == "seeded"
            and self._same_active_release(old_state, target)
        ):
            if controller is None:
                self._append_history(
                    action,
                    "rejected",
                    detail="activation requires a Suricata controller",
                    release=target,
                    previous_ruleset_sha256=old_sha,
                )
                raise RulesManagerError(
                    "activating a ruleset requires a Suricata controller"
                )
            promoted = self._promote_seeded(
                old_state, target, controller, action=action
            )
            return self._result_from_state(action, promoted, changed=True)

        if (
            old_state is not None
            and old_state["status"] == "active"
            and old_state["live_verified"]
            and self._same_active_release(old_state, target)
        ):
            self._append_history(
                action,
                "unchanged",
                detail="ruleset is already active and live verified",
                release=target,
                previous_ruleset_sha256=old_sha,
                live_verified=True,
            )
            return self._result_from_state(action, old_state, changed=False)

        if controller is None:
            self._append_history(
                action,
                "rejected",
                detail="activation requires a Suricata controller",
                release=target,
                previous_ruleset_sha256=old_sha,
            )
            raise RulesManagerError(
                "activating a ruleset requires a Suricata controller"
            )

        current_sha = self._current_sha256()
        if current_sha != old_sha:
            self._append_history(
                action,
                "rejected",
                detail=f"current symlink mismatch: current={current_sha}, state={old_sha}",
                release=target,
                previous_ruleset_sha256=old_sha,
            )
            raise RulesManagerError(
                "current symlink does not match the recorded active ruleset"
            )
        if old_state is None:
            previous = None
            generation = 1
        else:
            previous = self._state_previous(old_state)
            generation = old_state["generation"] + 1

        old_active_bytes = (
            self.active_state_path.read_bytes()
            if self.active_state_path.is_file()
            else None
        )
        old_snapshot_bytes = (
            self.snapshot_path.read_bytes() if self.snapshot_path.is_file() else None
        )
        target_link = f"releases/{target.ruleset_sha256}"
        switched = False
        snapshot_written = False
        active_written = False
        try:
            _atomic_symlink(self.current_link, target_link)
            switched = True
            live_stats = controller.reload_and_verify(target.rule_count)
            new_state = self._build_state(
                target,
                status="active",
                live_stats=live_stats,
                previous=previous,
                generation=generation,
            )
            _atomic_write_bytes(
                self.snapshot_path,
                self._render_s1_snapshot(target, state_status="active"),
            )
            snapshot_written = True
            _atomic_write_bytes(
                self.active_state_path,
                _json_bytes(new_state),
            )
            active_written = True
        except Exception as exc:
            restore_error: Exception | None = None
            try:
                if old_sha is not None:
                    _atomic_symlink(self.current_link, f"releases/{old_sha}")
                    if old_state is not None and old_state["live_verified"]:
                        try:
                            controller.reload_and_verify(old_state["rule_count"])
                        except Exception as restore_exc:
                            restore_error = restore_exc
                else:
                    _remove_symlink(self.current_link)
                if snapshot_written:
                    if old_snapshot_bytes is None:
                        _atomic_remove_file(self.snapshot_path)
                    else:
                        _atomic_write_bytes(self.snapshot_path, old_snapshot_bytes)
                if active_written:
                    if old_active_bytes is None:
                        _atomic_remove_file(self.active_state_path)
                    else:
                        _atomic_write_bytes(
                            self.active_state_path, old_active_bytes
                        )
            except Exception as rollback_exc:
                restore_error = restore_error or rollback_exc

            detail = str(exc)
            if restore_error is not None:
                detail += f"; restore failed: {restore_error}"
            self._append_history(
                action,
                "rolled_back",
                detail=detail,
                release=target,
                previous_ruleset_sha256=old_sha,
                live_verified=False,
            )
            if restore_error is not None:
                raise RulesManagerError(
                    f"ruleset switch failed: {exc}; rollback to {old_sha} failed: {restore_error}"
                ) from exc
            raise RulesManagerError(
                f"ruleset switch failed: {exc}; restored previous release {old_sha}"
            ) from exc

        self._append_history(
            action,
            "success",
            release=target,
            previous_ruleset_sha256=old_sha,
            live_verified=True,
        )
        return self._result_from_state(action, new_state, changed=True)

    def install(
        self,
        source: Path,
        *,
        controller: SuricataController | None,
        expected_version: str | None = None,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        if expected_version is not None:
            if RULESET_VERSION_RE.fullmatch(expected_version) is None:
                raise RulesManagerError("expected version format is invalid")
        if expected_sha256 is not None:
            _require_sha256(expected_sha256, "expected ruleset_sha256")

        with _root_lock(self.root, exclusive=True):
            self._check_history_path()
            staging: Path | None = None
            try:
                staging, verified = self._stage_source(Path(source))
            except RulesManagerError as exc:
                self._append_history(
                    "install",
                    "rejected",
                    detail=str(exc),
                    ruleset_version=expected_version,
                    ruleset_sha256=expected_sha256,
                )
                raise
            try:
                try:
                    if (
                        expected_version is not None
                        and verified.ruleset_version != expected_version
                    ):
                        raise RulesManagerError(
                            f"expected ruleset_version {expected_version!r}, "
                            f"got {verified.ruleset_version!r}"
                        )
                    if (
                        expected_sha256 is not None
                        and verified.ruleset_sha256 != expected_sha256
                    ):
                        raise RulesManagerError(
                            f"expected ruleset_sha256 {expected_sha256}, "
                            f"got {verified.ruleset_sha256}"
                        )
                    candidate = self._ensure_release(staging, verified)
                    old_state = self._load_active_state(required=False)
                    current_sha = self._current_sha256()
                    if old_state is None and current_sha is not None:
                        raise RulesManagerError(
                            "current symlink exists without active rules state"
                        )
                    if old_state is not None and current_sha != old_state["ruleset_sha256"]:
                        raise RulesManagerError(
                            "current symlink does not match active rules state"
                        )
                except RulesManagerError as exc:
                    self._append_history(
                        "install",
                        "rejected",
                        detail=str(exc),
                        ruleset_version=expected_version,
                        ruleset_sha256=expected_sha256,
                    )
                    raise
            finally:
                if staging is not None:
                    _discard_staging(staging)
            return self._perform_live_switch(
                candidate, controller, old_state, action="install"
            )

    def bootstrap(
        self,
        source: Path,
        *,
        expected_version: str | None = None,
        expected_sha256: str | None = None,
    ) -> dict[str, Any]:
        if expected_version is not None:
            if RULESET_VERSION_RE.fullmatch(expected_version) is None:
                raise RulesManagerError("expected version format is invalid")
        if expected_sha256 is not None:
            _require_sha256(expected_sha256, "expected ruleset_sha256")

        with _root_lock(self.root, exclusive=True):
            self._check_history_path()
            staging: Path | None = None
            try:
                staging, verified = self._stage_source(Path(source))
            except RulesManagerError as exc:
                self._append_history(
                    "bootstrap",
                    "rejected",
                    detail=str(exc),
                    ruleset_version=expected_version,
                    ruleset_sha256=expected_sha256,
                )
                raise
            try:
                try:
                    if (
                        expected_version is not None
                        and verified.ruleset_version != expected_version
                    ):
                        raise RulesManagerError(
                            f"expected ruleset_version {expected_version!r}, "
                            f"got {verified.ruleset_version!r}"
                        )
                    if (
                        expected_sha256 is not None
                        and verified.ruleset_sha256 != expected_sha256
                    ):
                        raise RulesManagerError(
                            f"expected ruleset_sha256 {expected_sha256}, "
                            f"got {verified.ruleset_sha256}"
                        )
                    candidate = self._ensure_release(staging, verified)
                    old_state = self._load_active_state(required=False)
                    current_sha = self._current_sha256()
                    if old_state is None and current_sha is not None:
                        raise RulesManagerError(
                            "current symlink exists without active rules state"
                        )
                    if old_state is not None:
                        if current_sha != old_state["ruleset_sha256"]:
                            raise RulesManagerError(
                                "current symlink does not match active rules state"
                            )
                        if self._same_active_release(old_state, candidate):
                            self._append_history(
                                "bootstrap",
                                "unchanged",
                                detail="snapshot already present in shared rules volume",
                                release=candidate,
                                previous_ruleset_sha256=old_state["ruleset_sha256"],
                                live_verified=old_state["live_verified"],
                            )
                            return self._result_from_state(
                                "bootstrap", old_state, changed=False
                            )
                        raise RulesManagerError(
                            "shared rules volume already contains a different snapshot; "
                            "use install/activate or rollback explicitly"
                        )
                except RulesManagerError as exc:
                    self._append_history(
                        "bootstrap",
                        "rejected",
                        detail=str(exc),
                        ruleset_version=expected_version,
                        ruleset_sha256=expected_sha256,
                    )
                    raise
            finally:
                if staging is not None:
                    _discard_staging(staging)

            new_state = self._build_state(
                candidate,
                status="seeded",
                live_stats=None,
                previous=None,
                generation=1,
            )
            switched = False
            snapshot_written = False
            active_written = False
            try:
                _atomic_symlink(
                    self.current_link, f"releases/{candidate.ruleset_sha256}"
                )
                switched = True
                _atomic_write_bytes(
                    self.snapshot_path,
                    self._render_s1_snapshot(candidate, state_status="seeded"),
                )
                snapshot_written = True
                _atomic_write_bytes(
                    self.active_state_path, _json_bytes(new_state)
                )
                active_written = True
            except Exception as exc:
                try:
                    if switched:
                        _remove_symlink(self.current_link)
                    if snapshot_written:
                        _atomic_remove_file(self.snapshot_path)
                    if active_written:
                        _atomic_remove_file(self.active_state_path)
                except Exception:
                    pass
                self._append_history(
                    "bootstrap",
                    "rolled_back",
                    detail=f"{exc}; removed incomplete initial snapshot",
                    release=candidate,
                    previous_ruleset_sha256=None,
                    live_verified=False,
                )
                raise RulesManagerError(
                    f"cannot seed rules volume with {candidate.ruleset_sha256}: {exc}"
                ) from exc

            self._append_history(
                "bootstrap",
                "seeded",
                detail="snapshot seeded offline; live reload verification is pending",
                release=candidate,
                previous_ruleset_sha256=None,
                live_verified=False,
            )
            return self._result_from_state("bootstrap", new_state, changed=True)

    def activate(
        self,
        release_sha256: str,
        *,
        controller: SuricataController | None,
    ) -> dict[str, Any]:
        _require_sha256(release_sha256, "release ruleset_sha256")
        with _root_lock(self.root, exclusive=True):
            self._check_history_path()
            try:
                old_state = self._load_active_state(required=False)
                current_sha = self._current_sha256()
                if old_state is None and current_sha is not None:
                    raise RulesManagerError(
                        "current symlink exists without active rules state"
                    )
                if old_state is not None and current_sha != old_state["ruleset_sha256"]:
                    raise RulesManagerError(
                        "current symlink does not match active rules state"
                    )
                candidate = self._verify_release_with_trust(release_sha256)
            except RulesManagerError as exc:
                self._append_history(
                    "activate",
                    "rejected",
                    detail=str(exc),
                    ruleset_sha256=release_sha256,
                )
                raise
            return self._perform_live_switch(
                candidate, controller, old_state, action="activate"
            )

    def rollback(
        self,
        *,
        controller: SuricataController | None,
        target_sha256: str | None = None,
    ) -> dict[str, Any]:
        if target_sha256 is not None:
            _require_sha256(target_sha256, "target ruleset_sha256")
        with _root_lock(self.root, exclusive=True):
            self._check_history_path()
            old_state: dict[str, Any] | None = None
            try:
                old_state = self._load_active_state(required=True)
                current_sha = self._current_sha256()
                if current_sha != old_state["ruleset_sha256"]:
                    raise RulesManagerError(
                        "current symlink does not match active rules state"
                    )
                if target_sha256 is None:
                    previous = old_state["previous"]
                    if previous is None:
                        raise RulesManagerError("no previous release is recorded")
                    target_sha256 = previous["ruleset_sha256"]
                if target_sha256 == old_state["ruleset_sha256"]:
                    raise RulesManagerError(
                        "rollback target is already the active release"
                    )
                candidate = self._verify_release_with_trust(target_sha256)
                previous = old_state["previous"]
                if (
                    previous is not None
                    and previous["ruleset_sha256"] == candidate.ruleset_sha256
                    and previous["manifest_sha256"] != candidate.manifest_sha256
                ):
                    raise RulesManagerError(
                        "rollback target differs from the recorded previous release"
                    )
            except RulesManagerError as exc:
                self._append_history(
                    "rollback",
                    "rejected",
                    detail=str(exc),
                    ruleset_sha256=target_sha256,
                    previous_ruleset_sha256=(
                        old_state["ruleset_sha256"] if old_state is not None else None
                    ),
                )
                raise
            return self._perform_live_switch(
                candidate, controller, old_state, action="rollback"
            )

    def status(self) -> dict[str, Any]:
        with _root_lock(self.root, exclusive=False):
            if not os.path.lexists(self.active_state_path):
                if os.path.lexists(self.current_link):
                    raise RulesManagerError(
                        "current symlink exists without active rules state"
                    )
                return {
                    "schema": SCHEMA_STATUS,
                    "status": "uninitialized",
                    "root": str(self.root),
                    "current": None,
                }
            state = self._load_active_state(required=True)
            assert state is not None
            return {
                "schema": SCHEMA_STATUS,
                "status": state["status"],
                "root": str(self.root),
                "current": str(self.current_link),
                "release_path": str(self.root / state["release_path"]),
                "ruleset_version": state["ruleset_version"],
                "ruleset_sha256": state["ruleset_sha256"],
                "manifest_sha256": state["manifest_sha256"],
                "sha256sums_sha256": state["sha256sums_sha256"],
                "reference_sha256": state["reference_sha256"],
                "rule_count": state["rule_count"],
                "excluded_count": state["excluded_count"],
                "event_type_count": state["event_type_count"],
                "generation": state["generation"],
                "activated_at": state["activated_at"],
                "live_verified": state["live_verified"],
                "live_stats": state["live_stats"],
                "s1_snapshot_file": str(self.root / state["s1_snapshot_file"]),
                "s1_snapshot_present": self.snapshot_path.is_file(),
                "previous": state["previous"],
            }

    def verify_current(self) -> dict[str, Any]:
        with _root_lock(self.root, exclusive=False):
            state = self._load_active_state(required=True)
            assert state is not None
            release = self._verify_release_with_trust(state["ruleset_sha256"])
            expected_snapshot = self._render_s1_snapshot(
                release, state_status=state["status"]
            )
            try:
                actual_snapshot = self.snapshot_path.read_bytes()
            except OSError as exc:
                raise RulesManagerError(
                    f"cannot read S1 ruleset snapshot {self.snapshot_path}: {exc}"
                ) from exc
            if actual_snapshot != expected_snapshot:
                raise RulesManagerError(
                    "S1 ruleset snapshot does not match the current verified release"
                )
            for field in (
                "ruleset_version",
                "ruleset_sha256",
                "manifest_sha256",
                "sha256sums_sha256",
                "reference_sha256",
                "rule_count",
                "excluded_count",
                "event_type_count",
            ):
                if getattr(release, field) != state[field]:
                    raise RulesManagerError(
                        f"active state {field} does not match verified release"
                    )
            return {
                "status": "pass",
                "scope": "current",
                "live_verified": state["live_verified"],
                "ruleset_version": release.ruleset_version,
                "ruleset_sha256": release.ruleset_sha256,
                "manifest_sha256": release.manifest_sha256,
                "sha256sums_sha256": release.sha256sums_sha256,
                "reference_sha256": release.reference_sha256,
                "rule_count": release.rule_count,
                "excluded_count": release.excluded_count,
                "event_type_count": release.event_type_count,
                "file_count": release.file_count,
                "total_bytes": release.total_bytes,
            }

    def verify_release(self, release_sha256: str) -> dict[str, Any]:
        _require_sha256(release_sha256, "release ruleset_sha256")
        with _root_lock(self.root, exclusive=False):
            release = self._verify_release_with_trust(release_sha256)
            return {
                "status": "pass",
                "scope": "release",
                "ruleset_version": release.ruleset_version,
                "ruleset_sha256": release.ruleset_sha256,
                "manifest_sha256": release.manifest_sha256,
                "sha256sums_sha256": release.sha256sums_sha256,
                "reference_sha256": release.reference_sha256,
                "rule_count": release.rule_count,
                "excluded_count": release.excluded_count,
                "event_type_count": release.event_type_count,
                "file_count": release.file_count,
                "total_bytes": release.total_bytes,
            }

    def verify_source(self, source: Path) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="xbits-rules-verify-") as temporary:
            staging = Path(temporary) / "package"
            staging.mkdir(mode=0o700)
            source_path = Path(source)
            try:
                source_info = os.lstat(source_path)
            except OSError as exc:
                raise RulesManagerError(
                    f"cannot inspect ruleset source {source_path}: {exc}"
                ) from exc
            if stat.S_ISLNK(source_info.st_mode):
                raise RulesManagerError(
                    f"ruleset source must not be a symlink: {source_path}"
                )
            if stat.S_ISDIR(source_info.st_mode):
                _copy_directory_package(source_path, staging)
            elif stat.S_ISREG(source_info.st_mode):
                _extract_archive_package(source_path, staging)
            else:
                raise RulesManagerError(
                    f"ruleset source must be a directory or archive: {source_path}"
                )
            verified = self._verify_staged(staging)
            return {
                "status": "pass",
                "scope": "source",
                "source": str(source_path),
                "ruleset_version": verified.ruleset_version,
                "ruleset_sha256": verified.ruleset_sha256,
                "manifest_sha256": verified.manifest_sha256,
                "sha256sums_sha256": verified.sha256sums_sha256,
                "reference_sha256": verified.reference_sha256,
                "rule_count": verified.rule_count,
                "excluded_count": verified.excluded_count,
                "event_type_count": verified.event_type_count,
                "file_count": verified.file_count,
                "total_bytes": verified.total_bytes,
            }

    def bind(self, output: Path, *, release_sha256: str | None = None) -> dict[str, Any]:
        output = Path(output)
        output_lexical = Path(os.path.abspath(output))
        root_lexical = Path(os.path.abspath(self.root))
        output_real = Path(os.path.realpath(output))
        root_real = Path(os.path.realpath(self.root))
        if (
            output_lexical == root_lexical
            or root_lexical in output_lexical.parents
            or output_real == root_real
            or root_real in output_real.parents
        ):
            raise RulesManagerError(
                "ruleset snapshot output must be outside the managed rules root"
            )
        with _root_lock(self.root, exclusive=False):
            state = self._load_active_state(required=True)
            assert state is not None
            target_sha = release_sha256 or state["ruleset_sha256"]
            release = self._verify_release_with_trust(target_sha)
            status = (
                "active"
                if release.ruleset_sha256 == state["ruleset_sha256"]
                else "installed"
            )
            snapshot = self._render_s1_snapshot(release, state_status=status)
            _atomic_write_bytes(output, snapshot)
        return {
            "status": "pass",
            "output": str(output),
            "ruleset_version": release.ruleset_version,
            "ruleset_sha256": release.ruleset_sha256,
            "rule_count": release.rule_count,
            "snapshot_sha256": _sha256_bytes(snapshot),
        }
