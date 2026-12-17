#!/usr/bin/env python3
"""Offline test-side secret/hygiene scanner for xbits-db tests tree.

ADVISORY SCOPE / LIMITATIONS
----------------------------
This is a test-side pattern scanner, not the repository release gate and not a
proof of absence of sensitive data.  It can detect:
- known credential signatures by regex (private key blocks, cloud/API/GitHub/
  Slack/Google tokens, JWT-like blobs, credential assignments/URIs, SQL
  password clauses);
- explicit TEST-ONLY sentinel tokens (see prefix constants below), allowing
  them ONLY under narrow fixture paths and flagging them everywhere else;
- forbidden files: real pcap/pcapng magic or extensions, key/cert containers,
  markdown/text documentation files, NUL binary content, files > 1 MiB,
  symlinks, missing/empty scan targets and zero-file scans.

It does NOT claim to identify arbitrary raw SQL, RESP payloads, result rows or
real engine output that lacks an explicit sentinel marker or signature; the
fixture/redaction tests inject explicit test-only sentinels and assert zero
hits on sanitized outputs.

No network access and only Python standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

SENTINEL_PREFIX = "XBITS_TEST_ONLY_" + "SENTINEL_"
SENTINEL_ALLOWLIST_PREFIX = "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/"
DEFAULT_PATHS = ("poc/zeek-plugin-xbits-db/tests",)
MAX_FILE_BYTES = 1_048_576  # 1 MiB
SKIP_DIR_NAMES = {"__pycache__", ".git", ".mypy_cache", ".pytest_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo"}

FORBIDDEN_SUFFIXES = {
    ".md",
    ".txt",
    ".rst",
    ".adoc",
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

_PRIVATE_KEY_HEADER = "-----BEGIN " + r"(?:[A-Z0-9 ]+ )?" + "PRIVATE KEY-----"
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(_PRIVATE_KEY_HEADER)),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    (
        "jwt_like",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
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
        re.compile(
            r"(?i)\b(?:CREATE|ALTER)\s+LOGIN\b[^\r\n]*\bPASSWORD\s*=\s*[^\s;\"']{4,}"
        ),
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


def _resolve_target(root: Path, target: str) -> Path:
    return (root / target).resolve() if not os.path.isabs(target) else Path(target).resolve()


def _iter_target_files(root: Path, target: str) -> tuple[list[tuple[str, Path]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    files: list[tuple[str, Path]] = []
    candidate = _resolve_target(root, target)
    if not candidate.exists():
        findings.append(
            {
                "path": target,
                "kind": "target_missing",
                "message": "scan target does not exist; missing/zero-file targets must fail closed",
            }
        )
        return files, findings
    if candidate.is_file() or candidate.is_symlink():
        files.append((_relative(root, candidate), candidate))
        return files, findings
    if not candidate.is_dir():
        findings.append(
            {
                "path": target,
                "kind": "target_not_file_or_dir",
                "message": "scan target is neither a regular file nor a directory",
            }
        )
        return files, findings
    target_count = 0
    for dirpath, dirnames, filenames in os.walk(candidate, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix in SKIP_SUFFIXES:
                continue
            files.append((_relative(root, path), path))
            target_count += 1
    if target_count == 0:
        findings.append(
            {
                "path": target,
                "kind": "empty_target",
                "message": "scan target directory contains zero scannable files; must fail closed",
            }
        )
    return files, findings


def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_newline = text.rfind("\n", 0, index)
    col = index + 1 if last_newline == -1 else index - last_newline
    return line, col


def _is_sentinel_allowlisted(rel: str) -> bool:
    return rel.startswith(SENTINEL_ALLOWLIST_PREFIX) or rel == SENTINEL_ALLOWLIST_PREFIX.rstrip("/")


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
        add("symlink_forbidden", "symlinks are not allowed in scanned DB test fixture/tool paths")
        return findings
    try:
        stat = path.stat()
    except OSError as exc:
        add("stat_error", f"cannot stat file: {exc}")
        return findings
    suffix = path.suffix.lower()
    basename = path.name.lower()
    if basename.startswith("readme") and suffix not in FORBIDDEN_SUFFIXES:
        add("documentation_forbidden", "README/readme development documentation is forbidden in repo test tree")
    if suffix in FORBIDDEN_SUFFIXES:
        if suffix == ".md":
            add("markdown_forbidden", "markdown documentation must stay local; repo keeps no readme/dev docs")
        elif suffix in {".txt", ".rst", ".adoc"}:
            # CMakeLists.txt is build configuration, not documentation; exempt
            # only the exact basename while still running every content check.
            if path.name != "CMakeLists.txt":
                add("documentation_forbidden", f"documentation file type {suffix!r} is forbidden in repo test tree")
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
        add("binary_nul_byte_forbidden", "binary/NUL bytes are forbidden in DB fixtures/logs/tools")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        add("non_utf8_text_forbidden", "scanned fixture/log/tool file must be valid UTF-8 text")
        text = raw.decode("utf-8", errors="ignore")

    allow_sentinels = _is_sentinel_allowlisted(rel)
    for match in _SENTINEL_RE.finditer(text):
        if not allow_sentinels:
            line, col = _line_col(text, match.start())
            add(
                "test_sentinel_outside_allowlist",
                "test-only sentinel token appears outside the exact fixtures/sentinels/ path",
                line=line,
                col=col,
            )
    scan_text = _SENTINEL_RE.sub("***", text) if allow_sentinels else text
    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(scan_text):
            if kind == "credential_assignment":
                value = match.group(1).strip()
                if value in _PLACEHOLDER_VALUES or value.startswith("<") or value.startswith("$"):
                    continue
            line, col = _line_col(scan_text, match.start())
            fragment = match.group(0)
            preview = fragment if len(fragment) <= 32 else fragment[:29] + "..."
            add(f"secret_pattern:{kind}", f"suspected secret material: {preview!r}", line=line, col=col)
    return findings


def scan_paths(root: Path, targets: Iterable[str]) -> dict[str, Any]:
    root = root.resolve()
    targets_list = list(targets)
    findings: list[dict[str, Any]] = []
    deduped: dict[str, Path] = {}
    if not root.exists():
        findings.append(
            {
                "path": str(root),
                "kind": "root_missing",
                "message": "scan root does not exist; must fail closed",
            }
        )
    else:
        for target in targets_list:
            files, target_findings = _iter_target_files(root, target)
            findings.extend(target_findings)
            for rel, path in files:
                deduped.setdefault(rel, path)
    if not deduped:
        findings.append(
            {
                "path": str(root),
                "kind": "no_files_scanned",
                "message": "zero files scanned; missing/empty scans must fail closed",
            }
        )
    for rel, path in sorted(deduped.items()):
        findings.extend(scan_file(root, rel, path))
    return {
        "schema": "xbits.db-tests-secret-scan-report/v1",
        "tool_kind": "advisory_test_side_pattern_scanner",
        "status": "pass" if not findings else "fail",
        "root": str(root),
        "targets": targets_list,
        "allowlist_path_prefix": SENTINEL_ALLOWLIST_PREFIX,
        "allowlist_sentinel_prefix": SENTINEL_PREFIX,
        "scanned_files": len(deduped),
        "scanned_paths": sorted(deduped),
        "limitations": (
            "Pattern/sentinel scanner only; does not prove absence of arbitrary raw SQL/RESP "
            "or real engine output lacking sentinel markers/signatures. Not a release gate."
        ),
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Offline test-side advisory scanner (pattern-based + explicit test-sentinel prefix; "
            "not a release gate; does not detect arbitrary raw SQL/RESP without sentinel markers)"
        )
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[4]),
        help="repository root (default: repo root containing the plugin tests tree)",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=list(DEFAULT_PATHS),
        help="relative or absolute paths to scan; missing/empty targets fail closed",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON report")
    args = parser.parse_args(argv)
    report = scan_paths(Path(args.root), args.paths)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"advisory-secret-scan: {report['status']} "
            f"({report['scanned_files']} files scanned, {len(report['findings'])} findings; "
            "pattern/sentinel scope only, not a release gate)"
        )
        for finding in report["findings"]:
            location = finding["path"]
            if "line" in finding:
                location += f":{finding['line']}:{finding.get('column', 0)}"
            print(f"  - [{finding['kind']}] {location}: {finding['message']}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
