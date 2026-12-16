"""Positive/negative tests for scripts/ci/verify_zeek_site.py."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class VerifyZeekSiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        shutil.copytree(ROOT / "poc" / "zeek-site", self.root / "poc" / "zeek-site")
        shutil.copytree(
            ROOT / "poc" / "engine-images",
            self.root / "poc" / "engine-images",
            ignore=shutil.ignore_patterns("*.sh"),
        )
        (self.root / "scripts" / "ci").mkdir(parents=True)
        shutil.copy2(
            ROOT / "scripts" / "ci" / "verify_zeek_site.py",
            self.root / "scripts" / "ci" / "verify_zeek_site.py",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(self.root / "scripts" / "ci" / "verify_zeek_site.py")],
            capture_output=True,
            text=True,
            check=False,
        )

    def _site(self) -> Path:
        return self.root / "poc" / "zeek-site"

    def _delivery(self) -> dict:
        return json.loads((self._site() / "delivery-manifest.json").read_text(encoding="utf-8"))

    def _write_delivery(self, doc: dict) -> None:
        (self._site() / "delivery-manifest.json").write_text(
            json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    def test_positive_tree_passes(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("final image evidence verified", result.stdout)

    def test_sha_mismatch_negative(self) -> None:
        script = self._site() / "site" / "xbits-weird-only.zeek"
        script.write_text(script.read_text(encoding="utf-8") + "\n# drift\n", encoding="utf-8")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sha256 mismatch", result.stderr)

    def test_notice_pattern_negative(self) -> None:
        script = self._site() / "site" / "xbits-weird-only.zeek"
        script.write_text(script.read_text(encoding="utf-8") + "\n# Notice:: load\n", encoding="utf-8")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("forbidden notice pattern", result.stderr)

    def test_weird_protocol_negative(self) -> None:
        script = self._site() / "site" / "xbits-weird-only.zeek"
        text = script.read_text(encoding="utf-8").replace("protocol: string &log &optional;", "")
        script.write_text(text, encoding="utf-8")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("protocol field", result.stderr)

    def test_capture_loss_notice_and_local_load_negatives(self) -> None:
        capture = self._site() / "site" / "xbits-capture-loss.zeek"
        capture.write_text(capture.read_text(encoding="utf-8") + "\n# NOTICE(x)\n", encoding="utf-8")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("forbidden notice pattern", result.stderr)

        # Restore capture_loss and make local load upstream notice-dependent policy.
        shutil.copy2(
            ROOT / "poc" / "zeek-site" / "site" / "xbits-capture-loss.zeek",
            self._site() / "site" / "xbits-capture-loss.zeek",
        )
        local = self._site() / "site" / "local.zeek"
        local.write_text(
            local.read_text(encoding="utf-8") + "\n@load policy/misc/capture-loss\n",
            encoding="utf-8",
        )
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not load", result.stderr)

    def test_missing_golden_fixture_negative(self) -> None:
        (self._site() / "examples" / "event-zeek-conn.json").unlink()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("delivery example missing", result.stderr)

    def test_retired_reason_code_in_coverage_negative(self) -> None:
        coverage_path = self._site() / "field-coverage-v0.7.json"
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        coverage["reason_codes_used"].append("R_HEADER_REDACTION_FAILED")
        coverage_path.write_text(json.dumps(coverage, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        delivery = self._delivery()
        delivery["field_coverage"]["sha256"] = hashlib.sha256(coverage_path.read_bytes()).hexdigest()
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("retired reason codes", result.stderr)

    def test_final_image_and_pending_manifest_negatives(self) -> None:
        delivery = self._delivery()
        delivery["pending_image_rebuild"] = {"required": True}
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot claim runtime evidence while rebuild is pending", result.stderr)

        delivery = self._delivery()
        delivery["zeek_image"]["image_matches_current_site_tree"] = False
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("image_matches_current_site_tree=true", result.stderr)

        delivery = self._delivery()
        delivery["zeek_image"]["image_matches_current_site_tree"] = True
        delivery["image_rebuild_evidence"]["build_log"]["sha256"] = "0" * 64
        delivery["image_rebuild_evidence"]["build_log"]["sha256"] = "short"
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("image_rebuild_evidence.build_log requires path and sha256", result.stderr)

    def test_smb_decision_pending_removed_and_single_write_negatives(self) -> None:
        inventory_path = self._site() / "inventory.json"
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        inventory["log_fields_coverage"]["pending_main_coder_registration"] = [
            "smb.mapping.path",
            "smb.file.path",
        ]
        inventory_path.write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pending registration", result.stderr)

        # Restore inventory and break delivery contract decision instead.
        shutil.copy2(
            ROOT / "poc" / "zeek-site" / "inventory.json",
            self._site() / "inventory.json",
        )
        delivery = self._delivery()
        delivery["contract_decisions"]["smb_canonical_path"]["single_write"] = False
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("smb canonical path decision A single-write", result.stderr)

    def test_dockerfile_rebuild_steps_negative(self) -> None:
        dockerfile = self.root / "poc" / "engine-images" / "zeek" / "Dockerfile.zeek-902"
        dockerfile.write_text(
            dockerfile.read_text(encoding="utf-8").replace('test "$n" -eq 723', 'test "$n" -eq 722'),
            encoding="utf-8",
        )
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Dockerfile.zeek-902 missing pending rebuild step", result.stderr)


if __name__ == "__main__":
    unittest.main()
