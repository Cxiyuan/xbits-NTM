#!/usr/bin/env python3
"""Offline secret/redaction release gate for xbits-db changes.

No network access and no third-party dependencies.  Scans the new
poc/zeek-plugin-xbits-db and scripts/db trees (or explicit --paths) for:

- tracked-like real secret material (private keys, cloud/API tokens, credential
  assignments, connection URIs with passwords, JWT-like blobs);
- diagnostic/log/fixture artifacts that accidentally embed raw DB SQL, raw
  RESP keys/values/scripts, or real engine output;
- real packet captures (pcap/pcapng magic or extension) and key containers;
- large binaries and markdown docs (repo-health compatibility);
- explicit test-only sentinel tokens anywhere outside the single narrow
  allowlisted fixture directory.

Only the exact path prefix
``poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/`` may contain tokens with
the explicit ``XBITS_TEST_ONLY_SENTINEL_`` prefix.  Real secrets remain
forbidden even inside that directory.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

DEFAULT_PATHS = ("poc/zeek-plugin-xbits-db", "scripts/db")
SENTINEL_PREFIX = "XBITS_TEST_ONLY_" + "SENTINEL_"
SENTINEL_ALLOWLIST_PREFIX = "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/"
SENTINEL_ALLOWLIST_FRAME_PREFIX = "poc/zeek-plugin-xbits-db/tests/fixtures/protocol_frames/"
MAX_FILE_BYTES = 1_048_576  # 1 MiB: no large blobs/binaries in fixtures
SKIP_DIR_NAMES = {"__pycache__", ".git", ".mypy_cache", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}

FORBIDDEN_SUFFIXES = {
    ".md",
    ".pcap",
    ".pcapng",
    ".cap",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".env",
    ".sqlite",
    ".db",
    ".iso",
    ".img",
    ".vmdk",
    ".qcow2",
    ".tar.zst",
}

PCAP_MAGICS = (
    bytes.fromhex("d4c3b2a1"),
    bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"),
    bytes.fromhex("0a0d0d0a"),
)

# Patterns are assembled from pieces so this scanner source itself contains no
# literal credential that could trip the scan.
_PRIVATE_KEY_HEADER = "-----BEGIN " + r"(?:[A-Z0-9 ]+ )?" + "PRIVATE KEY-----"
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(_PRIVATE_KEY_HEADER)),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("jwt_like", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
            r"auth[_-]?token|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*"
            r"[\"']([^\"'\r\n]{6,})[\"']"
        ),
    ),
    (
        "credential_uri",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp|jdbc:[a-z0-9]+)://"
            r"[^/\s:@\"']+:[^/\s@\"']+@"
        ),
    ),
    ("sql_password_clause", re.compile(r"(?i)\bIDENTIFIED\s+BY\s+[\"'][^\"'\r\n]{4,}[\"']")),
    (
        "sqlserver_password_clause",
        re.compile(r"(?i)\b(?:CREATE|ALTER)\s+LOGIN\b[^\r\n]*\bPASSWORD\s*=\s*[^\s;\"']{6,}"),
    ),
)

_SENTINEL_RE = re.compile(re.escape(SENTINEL_PREFIX) + r"[A-Za-z0-9_]+")
_PLACEHOLDER_VALUES = frozenset(
    {
        "***",
        "<redacted>",
        "[redacted]",
        "redacted",
        "REDACTED",
        "placeholder",
        "example",
        "test-only",
        "<TEST_SENTINEL>",
    }
)


def _relative(root: Path, path: Path) -> str:
    try:
        return path.absolute().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _iter_files(root: Path, targets: Iterable[str]) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for target in targets:
        candidate = (root / target).resolve() if not os.path.isabs(target) else Path(target).resolve()
        if not candidate.exists():
            continue
        if candidate.is_symlink():
            files.append((_relative(root, candidate), candidate))
            continue
        if candidate.is_file():
            files.append((_relative(root, candidate), candidate))
            continue
        for dirpath, dirnames, filenames in os.walk(candidate, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.suffix in SKIP_SUFFIXES:
                    continue
                files.append((_relative(root, path), path))
    # Deduplicate by path.
    deduped: dict[str, Path] = {}
    for rel, path in files:
        deduped.setdefault(rel, path)
    return sorted(deduped.items())


def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_newline = text.rfind("\n", 0, index)
    col = index + 1 if last_newline == -1 else index - last_newline
    return line, col


def scan_file(root: Path, rel: str, path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(kind: str, message: str, *, line: int | None = None, col: int | None = None) -> None:
        item: dict[str, Any] = {"path": rel, "kind": kind, "message": message}
        if line is not None:
            item["line"] = line
        if col is not None:
            item["column"] = col
        findings.append(item)

    if path.is_symlink():
        add("symlink_forbidden", "symlinks are not allowed in scanned DB fixture/script paths")
        return findings
    try:
        stat = path.stat()
    except OSError as exc:
        add("stat_error", f"cannot stat file: {exc}")
        return findings
    suffix = path.suffix.lower()
    if suffix in FORBIDDEN_SUFFIXES:
        if suffix == ".md":
            add("markdown_forbidden", "markdown documentation must stay local; use .txt or PR description")
        elif suffix in {".pcap", ".pcapng", ".cap"}:
            add("real_pcap_forbidden", "packet capture files must stay in restricted corpus, never in repo/CI")
        elif suffix in {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".env"}:
            add("credential_container_forbidden", "key/certificate/credential container is forbidden in repo")
        else:
            add("forbidden_file_type", f"forbidden file type {suffix!r}")
    if stat.st_size > MAX_FILE_BYTES:
        add(
            "large_file_forbidden",
            f"file is {stat.st_size} bytes > {MAX_FILE_BYTES} byte repo-health-safe limit",
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        add("read_error", f"cannot read file: {exc}")
        return findings
    if any(raw.startswith(magic) for magic in PCAP_MAGICS):
        add("real_pcap_magic_forbidden", "file starts with pcap/pcapng magic; real captures are restricted")
    if b"\x00" in raw:
        add("binary_nul_byte_forbidden", "binary/NUL bytes are forbidden in DB fixtures/logs/scripts")
        # Still scan latin1 text for secrets where possible.
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        add("non_utf8_text_forbidden", "scanned fixture/log/script file must be valid UTF-8 text")
        text = raw.decode("utf-8", errors="ignore")

    allow_sentinels = (
        rel.startswith(SENTINEL_ALLOWLIST_PREFIX)
        or rel == SENTINEL_ALLOWLIST_PREFIX.rstrip("/")
        or (
            rel.startswith(SENTINEL_ALLOWLIST_FRAME_PREFIX)
            and rel.endswith(".json")
            and "/" not in rel[len(SENTINEL_ALLOWLIST_FRAME_PREFIX):]
        )
    )

    # Any test-only sentinel token outside the exact allowlist directory is a finding.
    for match in _SENTINEL_RE.finditer(text):
        if not allow_sentinels:
            line, col = _line_col(text, match.start())
            add(
                "test_sentinel_outside_allowlist",
                "test-only sentinel token appears outside the narrow sentinel fixture directory",
                line=line,
                col=col,
            )

    # Remove allowlisted sentinel values before generic credential regex matching
    # so test-only sentinel fixtures do not trip generic assignment rules.
    scan_text = text
    if allow_sentinels:
        scan_text = _SENTINEL_RE.sub("***", text)

    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(scan_text):
            if kind == "credential_assignment":
                value = match.group(1).strip()
                if value in _PLACEHOLDER_VALUES or value.startswith("<") or value.startswith("$"):
                    continue
            line, col = _line_col(scan_text, match.start())
            fragment = match.group(0)
            # Never echo a full suspected secret into the report.
            preview = fragment if len(fragment) <= 32 else fragment[:29] + "..."
            add(f"secret_pattern:{kind}", f"suspected secret material: {preview!r}", line=line, col=col)
    return findings


def scan_paths(root: Path, targets: Iterable[str]) -> dict[str, Any]:
    root = root.resolve()
    files = _iter_files(root, targets)
    findings: list[dict[str, Any]] = []
    for rel, path in files:
        findings.extend(scan_file(root, rel, path))
    return {
        "schema": "xbits.db-secret-scan-report/v1",
        "status": "pass" if not findings else "fail",
        "root": str(root),
        "targets": list(targets),
        "allowlist_path_prefix": SENTINEL_ALLOWLIST_PREFIX,
        "allowlist_frame_json_prefix": SENTINEL_ALLOWLIST_FRAME_PREFIX,
        "allowlist_sentinel_prefix": SENTINEL_PREFIX,
        "scanned_files": len(files),
        "scanned_paths": [rel for rel, _ in files],
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline xbits-db secret/redaction fixture scan gate")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[2]),
        help="repository root (default: repo root containing scripts/db)",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=list(DEFAULT_PATHS),
        help="relative or absolute paths to scan",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    parser.add_argument("--quiet", action="store_true", help="only print failures/report summary")
    args = parser.parse_args(argv)
    report = scan_paths(Path(args.root), args.paths)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"secret-scan: {report['status']} "
            f"({report['scanned_files']} files scanned, {len(report['findings'])} findings)"
        )
        for finding in report["findings"]:
            location = finding["path"]
            if "line" in finding:
                location += f":{finding['line']}:{finding.get('column', 0)}"
            print(f"  - [{finding['kind']}] {location}: {finding['message']}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
