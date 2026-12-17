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

from lib.artifacts import REPO_ROOT, TOOLS_DIR  # noqa: E402

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import advisory_scan  # noqa: E402
import db_contract_check  # noqa: E402
import secret_scan  # noqa: E402

SCANNER = TOOLS_DIR / "secret_scan.py"
ADVISORY = TOOLS_DIR / "advisory_scan.py"
STRICT = TOOLS_DIR / "db_contract_check.py"


def _sentinel(suffix: str) -> str:
    return secret_scan.SENTINEL_PREFIX + suffix


def _private_key_blob() -> str:
    return "-----BEGIN " + "PRIVATE KEY-----\n" + "A" * 64 + "\n-----END " + "PRIVATE KEY-----\n"


class SecretScanAndCheckerTests(unittest.TestCase):
    def _scan(self, root: Path, paths: list[str]) -> dict:
        return secret_scan.scan_paths(root, paths)

    def _kinds(self, report: dict) -> set[str]:
        return {finding["kind"] for finding in report["findings"]}

    def test_repo_tests_tree_scans_clean_and_tools_layout(self) -> None:
        report = secret_scan.scan_paths(REPO_ROOT, list(secret_scan.DEFAULT_PATHS))
        self.assertEqual("pass", report["status"], report["findings"])
        self.assertGreater(report["scanned_files"], 0)
        self.assertEqual("advisory_test_side_pattern_scanner", report["tool_kind"])
        self.assertTrue(
            all(path.startswith("poc/zeek-plugin-xbits-db/tests/") for path in report["scanned_paths"])
        )
        self.assertIn(
            "poc/zeek-plugin-xbits-db/tests/test_secret_scan_gate.py",
            report["scanned_paths"],
        )
        self.assertFalse((REPO_ROOT / "scripts" / "db").exists())
        for name in (
            "secret_scan.py",
            "validate_coverage.py",
            "db_contract_check.py",
            "advisory_scan.py",
        ):
            self.assertTrue((TOOLS_DIR / name).is_file(), name)
        self.assertFalse((TOOLS_DIR / "release_gate.py").exists())

    def test_protocol_frames_contain_no_test_sentinel_tokens(self) -> None:
        frame_dir = TESTS_DIR / "fixtures" / "protocol_frames"
        for path in sorted(frame_dir.glob("*.json")):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(secret_scan.SENTINEL_PREFIX, text, path.name)

    def test_cli_json_contract_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            logs.mkdir()
            (logs / "clean.jsonl").write_text(
                json.dumps(
                    {
                        "event": "db.session",
                        "fields": {
                            "postgresql.ssl_requested": {
                                "state": "present",
                                "value": True,
                                "reason_code": None,
                            }
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-B", str(SCANNER), "--root", str(root), "--paths", "logs", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual("pass", payload["status"])
            self.assertEqual("xbits.db-tests-secret-scan-report/v1", payload["schema"])
            self.assertIn("limitations", payload)

            (logs / "leak.txt").write_text(_sentinel("LEAK_PW_12345"), encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, "-B", str(SCANNER), "--root", str(root), "--paths", "logs", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(1, proc2.returncode)
            payload2 = json.loads(proc2.stdout)
            self.assertEqual("fail", payload2["status"])
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(payload2))

    def test_sentinel_allowlist_only_exact_sentinels_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowed = root / "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/case.json"
            allowed.parent.mkdir(parents=True)
            token = _sentinel("FAKE_PASSWORD_12345")
            allowed.write_text(json.dumps({"case_id": "synthetic", "password": token}), encoding="utf-8")
            report = self._scan(root, ["poc"])
            self.assertEqual("pass", report["status"], report["findings"])

            # protocol_frames is NOT allowlisted; a sentinel there must fail.
            frame = root / "poc/zeek-plugin-xbits-db/tests/fixtures/protocol_frames/postgresql.json"
            frame.parent.mkdir(parents=True)
            frame.write_text(json.dumps({"synthetic": token}), encoding="utf-8")
            frame_report = self._scan(root, ["poc"])
            self.assertEqual("fail", frame_report["status"])
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(frame_report))
            self.assertEqual(
                "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/",
                frame_report["allowlist_path_prefix"],
            )

            outside = root / "logs/outside.json"
            outside.parent.mkdir(parents=True)
            outside.write_text(json.dumps({"value": token}), encoding="utf-8")
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(self._scan(root, ["logs"])))

            real_secret = root / "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/real_key.txt"
            real_secret.write_text(_private_key_blob(), encoding="utf-8")
            report_real = self._scan(root, ["poc"])
            self.assertIn("secret_pattern:private_key_block", self._kinds(report_real))
            self.assertIn("documentation_forbidden", self._kinds(report_real))

    def test_documentation_suffixes_readme_and_markdown_forbidden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifacts = root / "artifacts"
            artifacts.mkdir()
            (artifacts / "notes.md").write_text("doc\n", encoding="utf-8")
            (artifacts / "notes.txt").write_text("doc\n", encoding="utf-8")
            (artifacts / "README").write_text("doc\n", encoding="utf-8")
            (artifacts / "guide.rst").write_text("doc\n", encoding="utf-8")
            kinds = self._kinds(self._scan(root, ["artifacts"]))
            self.assertIn("markdown_forbidden", kinds)
            self.assertIn("documentation_forbidden", kinds)
            self.assertGreaterEqual(
                sum(1 for f in self._scan(root, ["artifacts"])["findings"] if f["kind"] == "documentation_forbidden"),
                3,
            )

    def test_cmake_lists_exemption_still_scans_all_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proto = root / "poc/zeek-plugin-xbits-db/tests/oracle"
            proto.mkdir(parents=True)
            cmake = proto / "CMakeLists.txt"
            cmake.write_text("cmake_minimum_required(VERSION 3.15)\n", encoding="utf-8")
            clean = self._scan(root, ["poc"])
            self.assertEqual("pass", clean["status"], clean["findings"])
            self.assertGreater(clean["scanned_files"], 0)

            cmake.write_text(
                "add_executable(x main.cc)\nset(X \"" + _sentinel("IN_CMAKE") + "\")\n",
                encoding="utf-8",
            )
            sentinel_report = self._scan(root, ["poc"])
            self.assertEqual("fail", sentinel_report["status"])
            self.assertIn("test_sentinel_outside_allowlist", self._kinds(sentinel_report))
            self.assertNotIn("documentation_forbidden", self._kinds(sentinel_report))

            cmake.write_text("# " + _private_key_blob(), encoding="utf-8")
            secret_report = self._scan(root, ["poc"])
            self.assertEqual("fail", secret_report["status"])
            self.assertIn("secret_pattern:private_key_block", self._kinds(secret_report))
            self.assertNotIn("documentation_forbidden", self._kinds(secret_report))

            cmake.write_text("cmake_minimum_required(VERSION 3.15)\n", encoding="utf-8")
            (proto / "notes.txt").write_text("doc\n", encoding="utf-8")
            other_txt = self._scan(root, ["poc"])
            self.assertEqual("fail", other_txt["status"])
            self.assertIn("documentation_forbidden", self._kinds(other_txt))

    def test_missing_and_zero_file_targets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty"
            empty.mkdir()
            kinds = self._kinds(self._scan(root, ["empty"]))
            self.assertIn("empty_target", kinds)
            self.assertIn("no_files_scanned", kinds)
            missing_kinds = self._kinds(self._scan(root, ["does-not-exist"]))
            self.assertIn("target_missing", missing_kinds)
            self.assertIn("no_files_scanned", missing_kinds)
            self.assertIn("root_missing", self._kinds(self._scan(root / "nope", ["x"])))
            proc = subprocess.run(
                [sys.executable, "-B", str(SCANNER), "--root", str(root), "--paths", "empty", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(0, proc.returncode)
            self.assertEqual("fail", json.loads(proc.stdout)["status"])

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

    def test_binary_pcap_large_and_symlink_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "artifacts"
            target.mkdir()
            (target / "capture.pcap").write_bytes(b"not even pcap bytes")
            (target / "magic.bin").write_bytes(bytes.fromhex("d4c3b2a1") + b"rest")
            (target / "key.pem").write_text("placeholder\n", encoding="utf-8")
            (target / ".env").write_text("PLACEHOLDER=value\n", encoding="utf-8")
            (target / "capture.sqlite").write_bytes(b"placeholder")
            (target / "nul.csv").write_bytes(b"abc\x00def")
            (target / "large.csv").write_bytes(b"A" * (secret_scan.MAX_FILE_BYTES + 1))
            os.symlink("capture.sqlite", target / "link.csv")
            kinds = self._kinds(self._scan(root, ["artifacts"]))
            for expected in (
                "real_pcap_forbidden",
                "real_pcap_magic_forbidden",
                "credential_container_forbidden",
                "forbidden_file_type",
                "binary_nul_byte_forbidden",
                "large_file_forbidden",
                "symlink_forbidden",
            ):
                self.assertIn(expected, kinds)

    def test_advisory_reports_pending_nonzero_until_pr1_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree = root / "poc/zeek-plugin-xbits-db/tests"
            tree.mkdir(parents=True)
            (tree / "clean.json").write_text(json.dumps({"fields": {}}), encoding="utf-8")
            report = advisory_scan.run_advisory(root, ["poc/zeek-plugin-xbits-db/tests"])
            self.assertFalse(report["gate"])
            self.assertEqual("pending_pr1_artifacts", report["status"])
            self.assertEqual(2, report["exit_code"])
            self.assertNotEqual("pass", report["status"])
            self.assertIn("overlay", report["pending_pr1_artifacts"])
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ADVISORY),
                    "--root",
                    str(root),
                    "--paths",
                    "poc/zeek-plugin-xbits-db/tests",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(2, proc.returncode)
            self.assertEqual("pending_pr1_artifacts", json.loads(proc.stdout)["status"])

            # A scan finding still wins as fail (exit 1).
            (tree / "leak.json").write_text(_sentinel("ADVISORY_LEAK"), encoding="utf-8")
            fail = advisory_scan.run_advisory(root, ["poc/zeek-plugin-xbits-db/tests"])
            self.assertEqual("fail", fail["status"])
            self.assertEqual(1, fail["exit_code"])

    def test_strict_contract_checker_fail_closed_and_cli_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = db_contract_check.run_check(root)
            self.assertEqual("fail", report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in report["findings"]})
            proc = subprocess.run(
                [sys.executable, "-B", str(STRICT), "--root", str(root), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(0, proc.returncode)
            self.assertEqual("fail", json.loads(proc.stdout)["status"])

        repo_report = db_contract_check.run_check(REPO_ROOT)
        all_present = all(Path(p).is_file() for p in repo_report["artifacts"].values())
        if all_present:
            self.assertEqual("pass", repo_report["status"], repo_report["findings"])
        else:
            self.assertEqual("fail", repo_report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in repo_report["findings"]})


if __name__ == "__main__":
    unittest.main()
