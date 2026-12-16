"""Positive/negative tests for scripts/ci/verify_zeek_site.py (decision A closure)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLD_R3_IMAGE = "sha256:8926e20072c18e2f3a1de420cfedcde8e14bcd543fd36a764411e202637cd277"
OLD_INVALID_IMAGE = "sha256:a51fd12c4e75cda105a4ddb460915cf52ad3bf62637e48a970b3ed9bea9229b6"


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
        # Make the host staging tree reference self-contained in the temp repo.
        closure = self._closure()
        closure["host_site_tree"]["path"] = "poc/zeek-site"
        closure["host_site_tree"]["site_tree_sha256"] = self._site_tree_digest()
        closure["image_site_tree"]["site_tree_sha256"] = self._site_tree_digest()
        closure["site_tree"]["site_tree_sha256"] = self._site_tree_digest()
        self._write_json(self._closure_path(), closure)
        self._bind_closure_digest()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # --- helpers -----------------------------------------------------------
    def _run(self, *, env: dict | None = None) -> subprocess.CompletedProcess[str]:
        run_env = os.environ.copy()
        run_env["XBITS_VERIFY_DOCKER"] = "0"
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, "-B", str(self.root / "scripts" / "ci" / "verify_zeek_site.py")],
            capture_output=True,
            text=True,
            check=False,
            env=run_env,
        )

    def _site(self) -> Path:
        return self.root / "poc" / "zeek-site"

    def _delivery(self) -> dict:
        return json.loads((self._site() / "delivery-manifest.json").read_text(encoding="utf-8"))

    def _write_delivery(self, doc: dict) -> None:
        (self._site() / "delivery-manifest.json").write_text(
            json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    def _closure_path(self) -> Path:
        return self.root / "poc" / "engine-images" / "zeek" / "evidence-closure.json"

    def _closure(self) -> dict:
        return json.loads(self._closure_path().read_text(encoding="utf-8"))

    def _images_path(self) -> Path:
        return self.root / "poc" / "engine-images" / "images.json"

    def _images(self) -> dict:
        return json.loads(self._images_path().read_text(encoding="utf-8"))

    def _write_json(self, path: Path, doc: dict) -> None:
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def _site_tree_digest(self) -> str:
        entries = []
        site = self._site()
        for path in sorted(site.rglob("*")):
            if path.is_file():
                rel = path.relative_to(site).as_posix()
                if rel == "field-coverage-db-v0.7-r4.json":
                    continue
                entries.append(
                    (rel, hashlib.sha256(path.read_bytes()).hexdigest())
                )
        blob = "".join(f"{rel}\0{digest}\n" for rel, digest in entries).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()

    def _bind_closure_digest(self) -> None:
        closure_sha = hashlib.sha256(self._closure_path().read_bytes()).hexdigest()
        images = self._images()
        for item in images["images"]:
            if item.get("engine") == "zeek" and item.get("version") == "9.0.2" and item.get("stage") == "final":
                item["evidence_closure_sha256"] = closure_sha
        self._write_json(self._images_path(), images)

    def _refresh_log_binding(self, key: str, filename: str) -> None:
        log_path = self.root / "poc" / "engine-images" / "zeek" / "evidence" / filename
        digest = hashlib.sha256(log_path.read_bytes()).hexdigest()
        closure = self._closure()
        closure["evidence"][key]["sha256"] = digest
        self._write_json(self._closure_path(), closure)
        images = self._images()
        field = {
            "build_log": "build_log_sha256",
            "assertions_log": "assertions_log_sha256",
            "inspect_log": "inspect_log_sha256",
            "gateway_e2e_log": "smoke_log_sha256",
            "gateway_e2e_report": "e2e_report_sha256",
        }[key]
        for item in images["images"]:
            if item.get("engine") == "zeek" and item.get("version") == "9.0.2" and item.get("stage") == "final":
                item[field] = digest
        self._write_json(self._images_path(), images)
        self._bind_closure_digest()

    # --- positive ----------------------------------------------------------
    def test_positive_tree_passes(self) -> None:
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("final image evidence verified via evidence-closure", result.stdout)

    def test_ci_without_docker_still_verifies_closure(self) -> None:
        result = self._run(env={"XBITS_VERIFY_DOCKER": "0"})
        self.assertEqual(result.returncode, 0, result.stderr)
        closure = self._closure()
        closure["image"]["image_id"] = OLD_R3_IMAGE
        self._write_json(self._closure_path(), closure)
        self._bind_closure_digest()
        result = self._run(env={"XBITS_VERIFY_DOCKER": "0"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("new final image", result.stderr)

    # --- existing tree negatives ------------------------------------------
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

    # --- manifest self-reference / pending negatives -----------------------
    def test_final_image_and_pending_manifest_negatives(self) -> None:
        delivery = self._delivery()
        delivery["pending_image_rebuild"] = {"required": True}
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot claim runtime evidence while rebuild is pending", result.stderr)
        self.assertIn("must not contain pending_image_rebuild", result.stderr)

        delivery = self._delivery()
        delivery["zeek_image"]["image_matches_current_site_tree"] = False
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("image_matches_current_site_tree=true", result.stderr)

        delivery = self._delivery()
        delivery["zeek_image"]["image_matches_current_site_tree"] = True
        delivery["zeek_image"]["image_id"] = OLD_R3_IMAGE
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("self-referential", result.stderr)

        delivery = self._delivery()
        delivery["zeek_image"].pop("image_id", None)
        delivery["image_rebuild_evidence"]["build_log"]["sha256"] = "short"
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not embed self-referential/log sha256", result.stderr)

    def test_old_r3_manifest_with_old_image_and_pending_fails(self) -> None:
        delivery = self._delivery()
        delivery["zeek_image"]["image_id"] = OLD_R3_IMAGE
        delivery["zeek_image"]["image_digest"] = OLD_R3_IMAGE
        delivery["zeek_image"]["pending_rebuild"] = True
        delivery["zeek_image"]["image_matches_current_site_tree"] = False
        delivery["zeek_image"]["supersedes_image_id"] = OLD_INVALID_IMAGE
        delivery["gateway_e2e"]["images"] = {"xbits-zeek:9.0.2": OLD_R3_IMAGE}
        delivery["image_rebuild_evidence"]["image_id"] = OLD_R3_IMAGE
        self._write_delivery(delivery)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("self-referential", result.stderr)
        self.assertIn("pending_rebuild=false", result.stderr)
        self.assertIn("image_matches_current_site_tree=true", result.stderr)

    # --- closure/log content negatives ------------------------------------
    def test_pending_text_in_build_log_fails(self) -> None:
        log = self.root / "poc" / "engine-images" / "zeek" / "evidence" / "zeek-902-final-v07-fields-r4-build.log"
        log.write_text(log.read_text(encoding="utf-8") + "\npending image rebuild declared\n", encoding="utf-8")
        self._refresh_log_binding("build_log", log.name)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pending image rebuild declared", result.stderr)

    def test_closure_missing_or_hash_mismatch_fails(self) -> None:
        closure_path = self._closure_path()
        saved = closure_path.read_bytes()
        closure_path.unlink()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing poc/engine-images/zeek/evidence-closure.json", result.stderr)

        closure_path.write_bytes(saved)
        self._bind_closure_digest()
        closure = self._closure()
        closure["baked_delivery_manifest"]["sha256"] = "0" * 64
        self._write_json(closure_path, closure)
        self._bind_closure_digest()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("baked_delivery_manifest.sha256 differs from repository final", result.stderr)

    def test_closure_image_id_and_images_mismatch_fails(self) -> None:
        closure = self._closure()
        closure["image"]["image_id"] = OLD_R3_IMAGE
        self._write_json(self._closure_path(), closure)
        self._bind_closure_digest()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("new final image", result.stderr)

        closure = self._closure()
        new_id = json.loads((ROOT / "poc" / "engine-images" / "zeek" / "evidence-closure.json").read_text())["image"]["image_id"]
        closure["image"]["image_id"] = new_id
        self._write_json(self._closure_path(), closure)
        self._bind_closure_digest()
        images = self._images()
        for item in images["images"]:
            if item.get("engine") == "zeek" and item.get("version") == "9.0.2" and item.get("stage") == "final":
                item["image_id"] = OLD_R3_IMAGE
        self._write_json(self._images_path(), images)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("images.json zeek final image_id differs from evidence-closure", result.stderr)

        images = json.loads((ROOT / "poc" / "engine-images" / "images.json").read_text())
        self._write_json(self._images_path(), images)
        self._bind_closure_digest()
        closure = self._closure()
        closure["evidence"]["build_log"]["sha256"] = "f" * 64
        self._write_json(self._closure_path(), closure)
        self._bind_closure_digest()
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sha256 differs from evidence-closure", result.stderr)

    def test_assertions_log_without_manifest_sha_fails(self) -> None:
        log = self.root / "poc" / "engine-images" / "zeek" / "evidence" / "zeek-902-final-v07-fields-r4-assertions.log"
        manifest_sha = hashlib.sha256((self._site() / "delivery-manifest.json").read_bytes()).hexdigest()
        log.write_text(log.read_text(encoding="utf-8").replace(manifest_sha, "0" * 64), encoding="utf-8")
        self._refresh_log_binding("assertions_log", log.name)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not record final delivery manifest sha256", result.stderr)

    def test_docker_baked_manifest_mismatch_negative(self) -> None:
        closure = self._closure()
        expected_id = closure["image"]["image_id"]
        bin_dir = self.root / "fakebin"
        bin_dir.mkdir()
        fake = bin_dir / "docker"
        fake.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "image" ]; then echo "' + expected_id + '"; exit 0; fi\n'
            'if [ "$1" = "run" ]; then\n'
            '  case "$*" in\n'
            '    *sha256sum*) echo "0000000000000000000000000000000000000000000000000000000000000000  /opt/xbits/zeek/xbits-site/delivery-manifest.json"; exit 0;;\n'
            '    *) echo "39"; exit 0;;\n'
            '  esac\n'
            "fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        result = self._run(
            env={"XBITS_VERIFY_DOCKER": "1", "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("in-image delivery-manifest.json sha256 differs", result.stderr)

    def test_missing_evidence_files_fail_without_and_with_docker(self) -> None:
        closure = self._closure()
        evidence_dir = self.root / "poc" / "engine-images" / "zeek" / "evidence"
        for key in ("build_log", "assertions_log", "inspect_log", "gateway_e2e_report", "gateway_e2e_log"):
            path = self.root / closure["evidence"][key]["path"]
            self.assertTrue(path.is_file(), key)
            saved = path.read_bytes()
            path.unlink()
            for env in ({"XBITS_VERIFY_DOCKER": "0"}, {"XBITS_VERIFY_DOCKER": "1"}):
                result = self._run(env=env)
                self.assertNotEqual(result.returncode, 0, (key, env))
                self.assertIn("evidence file missing or not a regular file", result.stderr, (key, env))
            path.write_bytes(saved)
        # All five missing must also fail (never silently pass).
        saved_files = {}
        for key in ("build_log", "assertions_log", "inspect_log", "gateway_e2e_report", "gateway_e2e_log"):
            path = self.root / closure["evidence"][key]["path"]
            saved_files[path] = path.read_bytes()
            path.unlink()
        result = self._run(env={"XBITS_VERIFY_DOCKER": "0"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("evidence file missing or not a regular file", result.stderr)
        for path, data in saved_files.items():
            path.write_bytes(data)
        self.assertTrue(evidence_dir.is_dir())

    def test_closure_evidence_path_restrictions_fail(self) -> None:
        original = self._closure()
        cases = (
            ("poc/engine-images/zeek/evidence/does-not-exist.log", "evidence file missing or not a regular file"),
            ("/etc/passwd", "must be repository-relative"),
            ("poc/engine-images/zeek/evidence/../../../../etc/passwd", "must not contain '..'"),
            ("tests/../poc/zeek-site/delivery-manifest.json", "must not contain '..'"),
            ("outside/evidence.log", "must be under poc/engine-images/zeek/evidence/"),
        )
        for bad_path, needle in cases:
            closure = json.loads(json.dumps(original))
            closure["evidence"]["build_log"]["path"] = bad_path
            self._write_json(self._closure_path(), closure)
            self._bind_closure_digest()
            result = self._run()
            self.assertNotEqual(result.returncode, 0, bad_path)
            self.assertIn(needle, result.stderr, bad_path)
        self._write_json(self._closure_path(), original)
        self._bind_closure_digest()
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_runtime_evidence_claimed_and_final_flags_are_unconditional(self) -> None:
        base = self._delivery()
        doc = json.loads(json.dumps(base))
        doc.pop("runtime_evidence_claimed", None)
        self._write_delivery(doc)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("runtime_evidence_claimed must be true", result.stderr)

        doc = json.loads(json.dumps(base))
        doc["runtime_evidence_claimed"] = False
        doc["zeek_image"]["pending_rebuild"] = True
        doc["zeek_image"]["image_matches_current_site_tree"] = False
        doc["image_rebuild_evidence"]["rebuilt"] = False
        doc["image_rebuild_evidence"]["supersedes_image_id"] = "sha256:" + "0" * 64
        self._write_delivery(doc)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("runtime_evidence_claimed must be true", result.stderr)
        self.assertIn("pending_rebuild=false", result.stderr)
        self.assertIn("image_matches_current_site_tree=true", result.stderr)
        self.assertIn("must record image_rebuild_evidence for new image", result.stderr)

    def test_gateway_e2e_report_checks_entries_negative(self) -> None:
        report_path = self.root / "poc" / "engine-images" / "zeek" / "evidence" / "v07-fields-r4-gateway-e2e-report.json"
        original = report_path.read_text(encoding="utf-8")
        parsed = json.loads(original)
        self.assertEqual(len(parsed["checks"]), 142)
        self.assertEqual(parsed["checks_count"], 142)
        parsed["checks"][0]["pass"] = False
        report_path.write_text(json.dumps(parsed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self._refresh_log_binding("gateway_e2e_report", report_path.name)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checks must all have pass=true", result.stderr)

        parsed = json.loads(original)
        parsed["checks"] = parsed["checks"][:-1]
        self.assertEqual(parsed["status"], "pass")
        self.assertEqual(parsed["checks_count"], 142)
        report_path.write_text(json.dumps(parsed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self._refresh_log_binding("gateway_e2e_report", report_path.name)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("142 checks entries", result.stderr)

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
