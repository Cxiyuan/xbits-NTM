from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
UI_HARNESS = ROOT / "poc" / "capture-gateway" / "harness" / "ui"
GENERATOR = UI_HARNESS / "generate_ui_fixtures.py"
VERIFIER = UI_HARNESS / "verify_ui_fixtures.py"
DEPLOYMENT_NOTES = (
    ROOT / "poc" / "capture-gateway" / "deploy" / "DEPLOYMENT.txt"
)
HEAD_SHA = "28d03198a7d3dd8291aecb590ad325414d9aac19"


class UiFixtureGeneratorMatrixTests(unittest.TestCase):
    def run_tool(self, argv: list[str]) -> str:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            argv,
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=f"command failed: {argv!r}\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
        )
        return completed.stdout

    def run_json_tool(self, argv: list[str]) -> dict:
        return json.loads(self.run_tool(argv))

    def test_both_frozen_contracts_generate_and_verify(self) -> None:
        cases = {
            "0.4.0": UI_HARNESS / "contracts" / "openapi-v0.4.0.yaml",
            "0.4.1": UI_HARNESS / "contracts" / "openapi-v0.4.1.yaml",
        }
        expected_login_status = {"0.4.0": 201, "0.4.1": 200}
        for version, openapi in cases.items():
            with self.subTest(contract_version=version), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "artifact"
                digest = hashlib.sha256(openapi.read_bytes()).hexdigest()
                common = [
                    "--contract-version",
                    version,
                    "--head-sha",
                    HEAD_SHA,
                    "--openapi-sha256",
                    digest,
                    "--openapi",
                    str(openapi),
                ]
                summary = self.run_json_tool(
                    [sys.executable, "-B", str(GENERATOR), "--output", str(output), *common]
                )
                verification_output = self.run_tool(
                    [sys.executable, "-B", str(VERIFIER), "--artifact-dir", str(output), *common]
                )
                self.assertIn("UI fixture verification PASS", verification_output)

                self.assertEqual(summary["contract_version"], version)
                self.assertEqual(summary["generator_version"], "1.1.0")
                self.assertEqual(
                    {entry.name for entry in output.iterdir()},
                    {"fixtures", "manifest.json", "SHA256SUMS"},
                )
                fixture = json.loads(
                    (output / "fixtures" / "HEALTHY" / "fixture.json").read_text(
                        encoding="utf-8"
                    )
                )
                login = fixture["responses"]["POST /v1/ui/session"]
                renew = fixture["responses"]["POST /v1/ui/session/renew"]
                self.assertEqual(login["status"], expected_login_status[version])
                self.assertEqual(renew["status"], 200)
                self.assertEqual(
                    "password_change_required" in login["body"], version == "0.4.1"
                )
                self.assertEqual(
                    "password_change_required" in renew["body"], version == "0.4.1"
                )

    def test_deployment_notes_bind_contract_recovery_to_head_sha(self) -> None:
        notes = DEPLOYMENT_NOTES.read_text(encoding="utf-8")
        self.assertIn("does not embed a copy of the OpenAPI document", notes)
        self.assertIn("manifest.head_sha", notes)
        self.assertIn('git show "$HEAD_SHA:', notes)
        self.assertIn("digest mismatch", notes)


if __name__ == "__main__":
    unittest.main()
