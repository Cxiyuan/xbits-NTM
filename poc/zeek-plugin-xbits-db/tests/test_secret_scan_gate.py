from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib.artifacts import REPO_ROOT, SCRIPTS_DB  # noqa: E402

if str(SCRIPTS_DB) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DB))

import release_gate  # noqa: E402
import secret_scan  # noqa: E402

SCANNER = SCRIPTS_DB / "secret_scan.py"
GATE = SCRIPTS_DB / "release_gate.py"


def _sentinel(suffix: str) -> str:
    return secret_scan.SENTINEL_PREFIX + suffix


def _private_key_blob() -> str:
    return "-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 64 + "\n-----END " + "PRIVATE KEY-----\n"


class SecretScanGateTests(unittest.TestCase):
    def _scan(self, root: Path, paths: list[str]) -> dict:
        return secret_scan.scan_paths(root, paths)

    def _kinds(self, report: dict) -> set[str]:
        return {finding["kind"] for finding in report["findings"]}

    def test_repo_default_paths_scan_clean_and_release_gate_passes(self) -> None:
        report = secret_scan.scan_paths(REPO_ROOT, list(secret_scan.DEFAULT_PATHS))
        self.assertEqual("pass", report["status"], report["findings"])
        self.assertGreater(report["scanned_files"], 0)
        self.assertIn("poc/zeek-plugin-xbits-db/tests/test_secret_scan_gate.py", report["scanned_paths"])
        gate_report = release_gate.run_gate(REPO_ROOT, list(secret_scan.DEFAULT_PATHS))
        self.assertEqual("pass", gate_report["status"], gate_report["findings"])

    def test_cli_json_contract_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            logs.mkdir()
            (logs / "clean.jsonl").write_text(
                json.dumps({"event": "db.session", "fields": {"postgresql.ssl_requested": {"state": "present", "value": True, "reason_code": None}}}) + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(SCANNER), "--root", str(root), "--paths", "logs", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual("pass", payload["status"])
            self.assertEqual("xbits.db-secret-scan-report/v1", payload["schema"])

            (logs / "leak.txt").write_text(_sentinel("LEAK_PW_12345"), encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, str(SCANNER), "--root", str(root), "--paths", "logs", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(1, proc2.returncode)
            payload2 = json.loads(proc2.stdout)
            self.assertEqual("fail", payload2["status"])
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(payload2))

    def test_sentinel_allowlist_is_narrow_path_and_prefix_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/case.json"
            allowed.parent.mkdir(parents=True)
            token = _sentinel("FAKE_PASSWORD_12345")
            allowed.write_text(
                json.dumps({"case_id": "synthetic", "password": token}),
                encoding="utf-8",
            )
            allowed_frame = root / "poc/zeek-plugin-xbits-db/tests/fixtures/protocol_frames/postgresql.json"
            allowed_frame.parent.mkdir(parents=True)
            allowed_frame.write_text(
                json.dumps({"synthetic": token}), encoding="utf-8"
            )
            report = self._scan(root, ["poc"])
            self.assertEqual("pass", report["status"], report["findings"])

            # Same token outside the allowlisted directories must fail.
            outside = root / "logs/outside.json"
            outside.parent.mkdir(parents=True)
            outside.write_text(json.dumps({"value": token}), encoding="utf-8")
            report_outside = self._scan(root, ["logs"])
            self.assertEqual("fail", report_outside["status"])
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(report_outside))

            # A real secret inside the allowlisted directory must still fail.
            real_secret = root / "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/real_key.txt"
            real_secret.write_text(_private_key_blob(), encoding="utf-8")
            report_real = self._scan(root, ["poc"])
            self.assertEqual("fail", report_real["status"])
            self.assertIn("secret_pattern:private_key_block", self._kinds(report_real))

            # A .md file even with sentinel filename is forbidden.
            md_file = root / "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/notes.md"
            md_file.write_text("not allowed documentation\n", encoding="utf-8")
            report_md = self._scan(root, ["poc"])
            self.assertIn("markdown_forbidden", self._kinds(report_md))

    def test_secret_patterns_detected_in_temp_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / "logs"
            artifacts.mkdir()
            password_value = "fake" + "_password_value_987654"
            cases = {
                "private_key.txt": _private_key_blob(),
                "aws.txt": "key=" + "AKIA" + "ABCDEFGHIJKLMNOP",
                "github.txt": "token=" + "ghp_" + "A" * 36,
                "slack.txt": "token=" + "xoxb-" + "1" * 20,
                "google.txt": "key=" + "AIza" + "B" * 35,
                "jwt.txt": "bearer=" + "eyJ" + "a" * 12 + "." + "eyJ" + "b" * 12 + "." + "c" * 12,
                "credential.json": json.dumps({"password": password_value}),
                "credential.ini": "api_key = '" + password_value + "'",
                "uri.txt": "postgres://" + "user" + ":" + "pass" + "@db.example:5432/app",
                "sql.txt": "CREATE LOGIN bob WITH PASSWORD = " + "Sup3rSecretPlaintext",
                "oracle_sql.txt": "CREATE USER bob IDENTIFIED BY " + "'Sup3rSecretPlaintext'",
            }
            for name, content in cases.items():
                (artifacts / name).write_text(content, encoding="utf-8")
            report = self._scan(root, ["logs"])
            self.assertEqual("fail", report["status"])
            kinds = self._kinds(report)
            for expected in (
                "secret_pattern:private_key_block",
                "secret_pattern:aws_access_key_id",
                "secret_pattern:github_token",
                "secret_pattern:slack_token",
                "secret_pattern:google_api_key",
                "secret_pattern:jwt_like",
                "secret_pattern:credential_assignment",
                "secret_pattern:credential_uri",
                "secret_pattern:sqlserver_password_clause",
                "secret_pattern:sql_password_clause",
            ):
                self.assertIn(expected, kinds)

    def test_binary_pcap_markdown_large_symlink_and_container_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "artifacts"
            target.mkdir()
            (target / "capture.pcap").write_bytes(b"not even pcap bytes")
            (target / "magic.bin").write_bytes(bytes.fromhex("d4c3b2a1") + b"rest")
            (target / "notes.md").write_text("doc\n", encoding="utf-8")
            (target / "key.pem").write_text("placeholder\n", encoding="utf-8")
            (target / ".env").write_text("PLACEHOLDER=value\n", encoding="utf-8")
            (target / "capture.sqlite").write_bytes(b"placeholder")
            (target / "nul.txt").write_bytes(b"abc\x00def")
            (target / "large.txt").write_bytes(b"A" * (secret_scan.MAX_FILE_BYTES + 1))
            link = target / "link.txt"
            os.symlink("notes.md", link)
            report = self._scan(root, ["artifacts"])
            kinds = self._kinds(report)
            for expected in (
                "real_pcap_forbidden",
                "real_pcap_magic_forbidden",
                "markdown_forbidden",
                "credential_container_forbidden",
                "forbidden_file_type",
                "binary_nul_byte_forbidden",
                "large_file_forbidden",
                "symlink_forbidden",
            ):
                self.assertIn(expected, kinds)

    def test_no_markdown_or_big_binary_in_repo_target_tree(self) -> None:
        report = self._scan(REPO_ROOT, ["poc/zeek-plugin-xbits-db", "scripts/db"])
        self.assertEqual("pass", report["status"], report["findings"])
        for relative in report["scanned_paths"]:
            self.assertFalse(relative.lower().endswith(".md"), relative)
            path = REPO_ROOT / relative
            self.assertLessEqual(path.stat().st_size, secret_scan.MAX_FILE_BYTES, relative)

    def test_release_gate_reports_missing_pr1_artifacts_when_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_root = Path(tmp)
            (empty_root / "logs").mkdir()
            optional = release_gate.run_gate(
                empty_root,
                ["logs"],
                expect_pr1_artifacts=False,
            )
            self.assertEqual("pass", optional["status"], optional["findings"])
            self.assertTrue(optional["dependency_pending"])
            required = release_gate.run_gate(
                empty_root,
                ["logs"],
                expect_pr1_artifacts=True,
            )
            self.assertEqual("fail", required["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in required["findings"]})

    def test_release_gate_cli_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GATE), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual("pass", payload["status"])
        self.assertIn("secret_scan", payload)
        self.assertIn("dependency_pending", payload)


if __name__ == "__main__":
    unittest.main()
