from __future__ import annotations

import copy
import gzip
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.ci import create_contract_fixture as fixture
from scripts.ci.contract_archive import assert_no_pax_extensions, assert_packager_runtime, uncompressed_tar_metadata
from scripts.ci.contract_limitations import normalize_limitations
from scripts.ci.create_contract_fixture import _write_fixture_archive
from scripts.ci.update_m1_evidence import update_evidence
from scripts.ci.verify_contract_package import verify_contract_package
from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, build_contract_manifest


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "tests/fixtures/item63-contracts-v0.6.1.tar.gz"
ATTESTATION = ROOT / "tests/fixtures/item63-contract-attestation.json"
TAR_DIGEST = "21b297309f0b3b990592a24ac2b65aa73deefa3130d6db1c53fdd58184f790d3"
TAR_SIZE = 798720


class ContractAttestationTests(unittest.TestCase):
    def _limitations(self) -> list[dict[str, str]]:
        value = json.loads(ATTESTATION.read_text(encoding="utf-8"))["limitations"]
        self.assertIsInstance(value, list)
        return copy.deepcopy(value)

    def _generator_inputs(self, temporary_path: Path, limitations: list[dict[str, str]]) -> tuple[Path, ...]:
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(temporary_path, filter="data")
        bundle = temporary_path / "item63-contracts-v0.6.1"
        manifest_value = build_contract_manifest(bundle, expected_pin=DEFAULT_CONTRACT_PIN_PATH)
        manifest = temporary_path / "contract-bundle-manifest.json"
        manifest.write_text(json.dumps(manifest_value, sort_keys=True), encoding="utf-8")
        generated_types = temporary_path / "generated-contract-types.py"
        generated_types.write_text(
            '"""Generated fixture."""\n'
            f"CONTRACT_BUNDLE_SHA256 = {manifest_value['bundle_sha256']!r}\n",
            encoding="utf-8",
        )
        evidence = temporary_path / "evidence.json"
        evidence.write_text(
            json.dumps({"contract_binding": {}, "known_limitations": limitations}),
            encoding="utf-8",
        )
        attestation = temporary_path / "attestation.json"
        return manifest, generated_types, evidence, attestation, bundle

    def test_shared_archive_helper_reads_the_canonical_tar_stream(self) -> None:
        self.assertEqual(uncompressed_tar_metadata(ARCHIVE), (TAR_DIGEST, TAR_SIZE))

    def test_packager_runtime_allowlist_accepts_runtime_zlib_with_any_python(self) -> None:
        with (
            patch("scripts.ci.contract_archive.platform.python_version", return_value="3.12.8"),
            patch("scripts.ci.contract_archive.zlib.ZLIB_RUNTIME_VERSION", "1.3"),
            patch("scripts.ci.contract_archive.zlib.ZLIB_VERSION", "1.2.13"),
        ):
            assert_packager_runtime()

    def test_packager_runtime_allowlist_rejects_unreviewed_zlib_runtime(self) -> None:
        with (
            patch("scripts.ci.contract_archive.platform.python_version", return_value="3.12.8"),
            patch("scripts.ci.contract_archive.zlib.ZLIB_RUNTIME_VERSION", "1.2.13"),
            patch("scripts.ci.contract_archive.zlib.ZLIB_VERSION", "1.3"),
            self.assertRaisesRegex(RuntimeError, "update the run-sheet"),
        ):
            assert_packager_runtime()

    def test_packager_runtime_allowlist_reports_missing_zlib_runtime_explicitly(self) -> None:
        with (
            patch("scripts.ci.contract_archive.platform.python_version", return_value="3.12.8"),
            patch("scripts.ci.contract_archive.zlib", SimpleNamespace(ZLIB_VERSION="1.3")),
            self.assertRaisesRegex(RuntimeError, "unsupported contract packager zlib runtime"),
        ):
            assert_packager_runtime()

    def test_resolved_required_limitations_and_additions_are_allowed(self) -> None:
        limitations = self._limitations()
        limitations[0]["status"] = "resolved"
        limitations[0]["detail"] = "Closed; evidence: tests/fixtures/item63-contract-attestation.json"
        limitations.append(
            {
                "id": "V04-PACKAGING-PROCEDURE",
                "status": "unresolved",
                "detail": "The uncompressed tar stream recipe is deferred to v0.4.",
            }
        )

        normalized = normalize_limitations(limitations, label="test limitations")

        self.assertEqual(normalized, limitations)
        with tempfile.TemporaryDirectory() as temporary:
            attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
            attestation["limitations"] = limitations
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            digest = verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)
        self.assertEqual(digest, "a352184b176f4f889348c0495b123100f6e505d267df068f147cdd78e61ab8f5")

    def test_missing_required_limitation_is_rejected(self) -> None:
        limitations = self._limitations()[1:]
        with self.assertRaisesRegex(ValueError, "missing required ids"):
            normalize_limitations(limitations, label="test limitations")

    def test_unknown_limitation_status_is_rejected(self) -> None:
        limitations = self._limitations()
        limitations[0]["status"] = "waived"
        with self.assertRaisesRegex(ValueError, "status must be one of"):
            normalize_limitations(limitations, label="test limitations")

    def test_empty_or_whitespace_only_detail_is_rejected(self) -> None:
        for detail in ("", " \t\n"):
            with self.subTest(detail=detail):
                limitations = self._limitations()
                limitations[0]["detail"] = detail
                with self.assertRaisesRegex(ValueError, "detail must be a non-empty string"):
                    normalize_limitations(limitations, label="test limitations")

    def test_duplicate_limitation_id_is_rejected(self) -> None:
        limitations = self._limitations()
        limitations.append(copy.deepcopy(limitations[0]))
        with self.assertRaisesRegex(ValueError, "contains duplicate id"):
            normalize_limitations(limitations, label="test limitations")

    def test_verifier_accepts_additional_limitation(self) -> None:
        attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
        attestation["limitations"].append(
            {
                "id": "V04-PACKAGING-PROCEDURE",
                "status": "unresolved",
                "detail": "The uncompressed tar stream recipe is deferred to v0.4.",
            }
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            digest = verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)
        self.assertEqual(digest, "a352184b176f4f889348c0495b123100f6e505d267df068f147cdd78e61ab8f5")

    def test_attestation_binds_the_uncompressed_tar_stream(self) -> None:
        attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
        self.assertEqual(attestation["contract_archive_tar_sha256"], TAR_DIGEST)
        self.assertEqual(attestation["contract_archive_tar_size"], TAR_SIZE)

    def test_resolved_limitation_requires_an_evidence_pointer(self) -> None:
        limitations = self._limitations()
        limitations[0]["status"] = "resolved"
        with self.assertRaisesRegex(ValueError, "must contain an Evidence: path"):
            normalize_limitations(limitations, label="test limitations")

    def test_resolved_evidence_pointer_allows_wrappers_and_trailing_punctuation(self) -> None:
        for pointer in (
            "<https://example.invalid/evidence/item63>",
            '"local-docs/research/evidence.json"',
            "'tests/fixtures/item63-contract-attestation.json',",
        ):
            with self.subTest(pointer=pointer):
                limitations = self._limitations()
                limitations[0]["status"] = "resolved"
                limitations[0]["detail"] = f"Resolution complete. Evidence: {pointer}"
                self.assertEqual(normalize_limitations(limitations, label="test limitations"), limitations)

    def test_resolved_limitation_rejects_no_evidence_language(self) -> None:
        limitations = self._limitations()
        limitations[0]["status"] = "resolved"
        limitations[0]["detail"] = "No evidence was produced. Evidence: https://example.invalid/item63"
        with self.assertRaisesRegex(ValueError, "must contain an Evidence: path"):
            normalize_limitations(limitations, label="test limitations")

    def test_evidence_generator_preserves_resolved_and_added_limitations(self) -> None:
        limitations = self._limitations()
        limitations[0]["status"] = "resolved"
        limitations[0]["detail"] = "Closed; evidence: tests/fixtures/item63-contract-attestation.json"
        extra = {
            "id": "V04-PACKAGING-PROCEDURE",
            "status": "unresolved",
            "detail": "The uncompressed tar stream recipe is deferred to v0.4.",
        }
        limitations.append(extra)

        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = Path(temporary)
            manifest, generated_types, evidence, attestation, bundle = self._generator_inputs(temporary_path, limitations)
            update_evidence(
                pin=DEFAULT_CONTRACT_PIN_PATH,
                manifest=manifest,
                generated_types=generated_types,
                evidence=evidence,
                archive=ARCHIVE,
                sha256sums=bundle / "SHA256SUMS",
                ground_truth=bundle / "artifacts/gt-expected-133.json",
                scenario_manifest=bundle / "artifacts/scenario-manifest.json",
                attestation=attestation,
                commit=None,
            )
            generated_evidence = json.loads(evidence.read_text(encoding="utf-8"))
            attested = json.loads(attestation.read_text(encoding="utf-8"))
        self.assertEqual(attested["limitations"], limitations)
        for document in (generated_evidence, attested):
            for version_key in (
                "packager_python_version",
                "packager_zlib_compile_version",
                "packager_zlib_runtime_version",
            ):
                self.assertNotIn(version_key, document)

    def test_evidence_generator_rejects_generated_types_bundle_drift(self) -> None:
        limitations = self._limitations()
        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = Path(temporary)
            manifest, generated_types, evidence, attestation, bundle = self._generator_inputs(temporary_path, limitations)
            generated_types.write_text(
                '"""Generated fixture."""\n'
                f"CONTRACT_BUNDLE_SHA256 = {'0' * 64!r}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "CONTRACT_BUNDLE_SHA256 differs from the contract pin"):
                update_evidence(
                    pin=DEFAULT_CONTRACT_PIN_PATH,
                    manifest=manifest,
                    generated_types=generated_types,
                    evidence=evidence,
                    archive=ARCHIVE,
                    sha256sums=bundle / "SHA256SUMS",
                    ground_truth=bundle / "artifacts/gt-expected-133.json",
                    scenario_manifest=bundle / "artifacts/scenario-manifest.json",
                    attestation=attestation,
                    commit=None,
                )

    def test_verifier_rejects_uncompressed_tar_digest_drift(self) -> None:
        attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
        attestation["contract_archive_tar_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "uncompressed tar digest differs"):
                verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

    def test_verifier_rejects_uncompressed_tar_size_drift(self) -> None:
        attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
        attestation["contract_archive_tar_size"] = TAR_SIZE + 1
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "uncompressed tar size differs"):
                verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

    def test_verifier_rejects_archive_digest_field_drift(self) -> None:
        attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
        attestation["archive_sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "archive digest differs"):
                verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

    def test_verifier_rejects_archive_container_drift(self) -> None:
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.getmembers()
            archive.fileobj.seek(0)
            raw_tar = archive.fileobj.read()
        alternate_archive = gzip.compress(raw_tar, compresslevel=9, mtime=0)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "alternate.tar.gz"
            path.write_bytes(alternate_archive)
            self.assertEqual(hashlib.sha256(alternate_archive).hexdigest(), "022be9a0cb735f19af5abd03e2dfb5801bdf27df1ef3a328be25bb255ca32b67")
            self.assertEqual(uncompressed_tar_metadata(path), (TAR_DIGEST, TAR_SIZE))
            with self.assertRaisesRegex(RuntimeError, "archive digest differs"):
                verify_contract_package(path, DEFAULT_CONTRACT_PIN_PATH, ATTESTATION)

    def test_evidence_generator_is_not_gated_by_packager_zlib(self) -> None:
        limitations = self._limitations()
        with tempfile.TemporaryDirectory() as temporary:
            temporary_path = Path(temporary)
            manifest, generated_types, evidence, attestation, bundle = self._generator_inputs(temporary_path, limitations)
            with patch("scripts.ci.contract_archive.zlib.ZLIB_RUNTIME_VERSION", "1.2.13"):
                evidence_sha, attestation_sha = update_evidence(
                    pin=DEFAULT_CONTRACT_PIN_PATH,
                    manifest=manifest,
                    generated_types=generated_types,
                    evidence=evidence,
                    archive=ARCHIVE,
                    sha256sums=bundle / "SHA256SUMS",
                    ground_truth=bundle / "artifacts/gt-expected-133.json",
                    scenario_manifest=bundle / "artifacts/scenario-manifest.json",
                    attestation=attestation,
                    commit=None,
                )
            self.assertRegex(evidence_sha, r"^[0-9a-f]{64}$")
            self.assertRegex(attestation_sha, r"^[0-9a-f]{64}$")

    def test_verifier_distinguishes_missing_bound_fields_from_value_drift(self) -> None:
        fields = (
            "bundle_sha256",
            "pin_sha256",
            "archive_sha256",
            "sha256sums_sha256",
            "contract_archive_tar_sha256",
            "contract_archive_tar_size",
        )
        for field in fields:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
                del attestation[field]
                path = Path(temporary) / "attestation.json"
                path.write_text(json.dumps(attestation), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, rf"attestation is missing {field}"):
                    verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

        for artifact in ("ground_truth", "scenario_manifest"):
            with self.subTest(frozen_artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
                del attestation["frozen_artifacts"][artifact]["sha256"]
                path = Path(temporary) / "attestation.json"
                path.write_text(json.dumps(attestation), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, rf"attestation {artifact} is missing sha256"):
                    verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

        with tempfile.TemporaryDirectory() as temporary:
            attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
            attestation["frozen_artifacts"]["ground_truth"]["sha256"] = "0" * 64
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "attestation ground_truth digest differs"):
                verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

        with tempfile.TemporaryDirectory() as temporary:
            attestation = json.loads(ATTESTATION.read_text(encoding="utf-8"))
            attestation["frozen_artifacts"]["ground_truth"]["logical_name"] = None
            path = Path(temporary) / "attestation.json"
            path.write_text(json.dumps(attestation), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "attestation ground_truth logical name is missing"):
                verify_contract_package(ARCHIVE, DEFAULT_CONTRACT_PIN_PATH, path)

    def test_fixture_packager_rejects_pax_extended_headers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.write_bytes(b"")
            output = root / "fixture.tar.gz"
            with self.assertRaisesRegex(RuntimeError, "requires a PAX extended header"):
                _write_fixture_archive([("x" * 120, payload)], output)
            self.assertFalse(output.exists())

    def test_fixture_packager_rejects_non_regular_members(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            archive_path = Path(temporary) / "directory.tar.gz"
            with tarfile.open(archive_path, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
                member = tarfile.TarInfo("directory")
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            with self.assertRaisesRegex(RuntimeError, "only permits regular file members"):
                assert_no_pax_extensions(archive_path)

    def test_fixture_packager_direct_execution_imports_shared_guardrails(self) -> None:
        completed = subprocess.run(
            [sys.executable, "scripts/ci/create_contract_fixture.py", "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("usage:", completed.stdout)

    def test_fixture_packager_gate_runs_after_parse_and_before_packing(self) -> None:
        # Pin both call sites and their order; a future rename intentionally fails here.
        calls: list[str] = []
        with (
            patch.object(fixture, "assert_packager_runtime", side_effect=lambda: calls.append("gate")),
            patch.object(fixture, "create_fixture", side_effect=lambda *args, **kwargs: calls.append("pack")),
            patch.object(sys, "argv", ["prog", "--bundle", "b", "--output", "o"]),
        ):
            fixture.main()
        self.assertEqual(calls, ["gate", "pack"])

    def test_fixture_packager_help_does_not_run_the_gate(self) -> None:
        calls: list[str] = []
        with (
            patch.object(fixture, "assert_packager_runtime", side_effect=lambda: calls.append("gate")),
            patch.object(sys, "argv", ["prog", "--help"]),
            self.assertRaises(SystemExit) as caught,
        ):
            fixture.main()
        self.assertEqual(caught.exception.code, 0)
        self.assertEqual(calls, [])

    def test_fixture_packager_parse_error_does_not_run_the_gate(self) -> None:
        calls: list[str] = []
        with (
            patch.object(fixture, "assert_packager_runtime", side_effect=lambda: calls.append("gate")),
            patch.object(sys, "argv", ["prog"]),
            self.assertRaises(SystemExit) as caught,
        ):
            fixture.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
