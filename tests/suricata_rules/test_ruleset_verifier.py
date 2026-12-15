from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

from .support import (
    MANIFEST_PATH,
    SHA256SUMS_PATH,
    copy_package,
    make_synthetic,
    read_json,
    resign_package,
    rewrite_checksums,
    write_json,
)

from ruleset_common import RulesetError
from ruleset_verifier import verify_ruleset


def read_csv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


class RulesetVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-verifier-test-")
        self.root = Path(self._temporary.name)
        self.fixture = make_synthetic(self.root / "fixture")
        self.package = self.fixture.build("package")
        self.reference_kwargs = {
            "reference_baseline_path": self.fixture.baseline_path,
            "reference_policy_path": self.fixture.policy_path,
            "reference_mapping_path": self.fixture.mapping_path,
        }

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def copy(self, name: str) -> Path:
        destination = self.root / name
        return copy_package(self.package, destination)

    def verify(self, package_dir: Path):
        return verify_ruleset(package_dir, **self.reference_kwargs)

    def test_valid_package_passes_with_and_without_source_rebuild(self) -> None:
        result = self.verify(self.package)
        self.assertEqual("pass", result["status"])
        self.assertFalse(result["source_rebuild_verified"])
        rebuilt = verify_ruleset(
            self.package,
            source_tarball_path=self.fixture.tarball_path,
            **self.reference_kwargs,
        )
        self.assertEqual("pass", rebuilt["status"])
        self.assertTrue(rebuilt["source_rebuild_verified"])

    def test_tampered_included_ledger_is_rejected_after_resigning(self) -> None:
        changed = self.copy("included-action")
        fields, rows = read_csv(changed / "ledger" / "rules.csv")
        rows[0]["action"] = "drop"
        write_csv(changed / "ledger" / "rules.csv", fields, rows)
        resign_package(changed)
        with self.assertRaisesRegex(RulesetError, "action differs from xbits.rules"):
            self.verify(changed)

        truncated = self.copy("included-truncated")
        fields, rows = read_csv(truncated / "ledger" / "rules.csv")
        write_csv(truncated / "ledger" / "rules.csv", fields, rows[:-1])
        resign_package(truncated)
        with self.assertRaisesRegex(RulesetError, "rules.csv row count differs"):
            self.verify(truncated)

    def test_tampered_excluded_ledger_is_rejected_after_resigning(self) -> None:
        changed = self.copy("excluded-reason")
        fields, rows = read_csv(changed / "ledger" / "excluded.csv")
        rows[0]["exclusion_reasons"] = "chat"
        write_csv(changed / "ledger" / "excluded.csv", fields, rows)
        resign_package(changed)
        with self.assertRaisesRegex(RulesetError, "exclusion reasons do not match policy"):
            self.verify(changed)

        truncated = self.copy("excluded-truncated")
        fields, rows = read_csv(truncated / "ledger" / "excluded.csv")
        write_csv(truncated / "ledger" / "excluded.csv", fields, rows[:-1])
        resign_package(truncated)
        with self.assertRaisesRegex(RulesetError, "excluded.csv row count mismatch"):
            self.verify(truncated)

    def test_tampered_summary_is_rejected_after_resigning(self) -> None:
        cases = (
            (
                "basis",
                lambda doc: doc.__setitem__("ruleset_sha256_basis", "raw wire bytes"),
                "ruleset_sha256_basis drifted",
            ),
            (
                "emits",
                lambda doc: doc["counts"].__setitem__(
                    "included_emits_alert", doc["counts"]["included_emits_alert"] + 1
                ),
                "included_emits_alert mismatch",
            ),
            (
                "event-count",
                lambda doc: doc.__setitem__("event_type_count", 1),
                "event_type_count mismatch",
            ),
            (
                "cap",
                lambda doc: doc["five_percent_cap"].__setitem__("absolute_cap", 1),
                "five_percent_cap drifted",
            ),
        )
        for name, mutator, expected in cases:
            with self.subTest(name=name):
                changed = self.copy(f"summary-{name}")
                summary_path = changed / "ledger" / "summary.json"
                summary = read_json(summary_path)
                mutator(summary)
                write_json(summary_path, summary)
                resign_package(changed)
                with self.assertRaisesRegex(RulesetError, expected):
                    self.verify(changed)

    def test_cross_placed_or_extended_event_type_files_are_rejected_after_resigning(self) -> None:
        swapped = self.copy("event-swapped")
        misc_path = swapped / "rules-by-event-type" / "其他攻击" / "misc-attack.rules"
        trojan_path = swapped / "rules-by-event-type" / "木马活动" / "trojan-activity.rules"
        misc_bytes = misc_path.read_bytes()
        trojan_bytes = trojan_path.read_bytes()
        misc_path.write_bytes(trojan_bytes)
        trojan_path.write_bytes(misc_bytes)
        resign_package(swapped)
        with self.assertRaisesRegex(RulesetError, "bytes do not match the deterministic"):
            self.verify(swapped)

        extended = self.copy("event-extended")
        misc_path = extended / "rules-by-event-type" / "其他攻击" / "misc-attack.rules"
        misc_path.write_bytes(misc_path.read_bytes() + b"# unexpected trailing comment\n")
        resign_package(extended)
        with self.assertRaisesRegex(RulesetError, "bytes do not match the deterministic"):
            self.verify(extended)

    def test_xbits_extra_content_is_rejected_after_resigning(self) -> None:
        changed = self.copy("xbits-extra")
        xbits_path = changed / "xbits.rules"
        xbits_path.write_bytes(xbits_path.read_bytes() + b"# unexpected trailing comment\n")
        resign_package(changed, update_ruleset_sha=True, sync_summary_xbits_sha=True)
        with self.assertRaisesRegex(RulesetError, "xbits.rules bytes do not match"):
            self.verify(changed)

    def test_unexpected_and_missing_files_are_rejected(self) -> None:
        extra = self.copy("extra-file")
        (extra / "unexpected.txt").write_text("extra\n", encoding="utf-8")
        resign_package(extra)
        with self.assertRaisesRegex(RulesetError, "contains unexpected files: unexpected.txt"):
            self.verify(extra)

        extra_nested = self.copy("extra-nested")
        (extra_nested / "metadata" / "extra.json").write_text("{}\n", encoding="utf-8")
        resign_package(extra_nested)
        with self.assertRaisesRegex(RulesetError, "contains unexpected files: metadata/extra.json"):
            self.verify(extra_nested)

        missing = self.copy("missing-license")
        (missing / "license" / "LICENSE").unlink()
        resign_package(missing)
        with self.assertRaisesRegex(RulesetError, "package is missing required files: license/LICENSE"):
            self.verify(missing)

    def test_symlinks_and_python_bytecode_are_rejected(self) -> None:
        symlink_file = self.copy("symlink-file")
        (symlink_file / "link.txt").symlink_to(symlink_file / "xbits.rules")
        with self.assertRaisesRegex(RulesetError, "non-regular file"):
            self.verify(symlink_file)

        symlink_dir = self.copy("symlink-dir")
        (symlink_dir / "linked-ledger").symlink_to(symlink_dir / "ledger")
        with self.assertRaisesRegex(RulesetError, "symlink directory"):
            self.verify(symlink_dir)

        bytecode = self.copy("bytecode")
        cache_dir = bytecode / "__pycache__"
        cache_dir.mkdir()
        (cache_dir / "x.pyc").write_bytes(b"\x00")
        with self.assertRaisesRegex(RulesetError, "must not contain Python bytecode"):
            self.verify(bytecode)

    def test_manifest_and_checksum_tampering_is_rejected(self) -> None:
        missing_entry = self.copy("manifest-missing-entry")
        manifest_path = missing_entry / MANIFEST_PATH
        manifest = read_json(manifest_path)
        manifest["files"] = [entry for entry in manifest["files"] if entry["path"] != "xbits.rules"]
        write_json(manifest_path, manifest)
        rewrite_checksums(missing_entry)
        with self.assertRaisesRegex(RulesetError, "manifest.files must cover every content file"):
            self.verify(missing_entry)

        wrong_count = self.copy("manifest-wrong-count")
        manifest_path = wrong_count / MANIFEST_PATH
        manifest = read_json(manifest_path)
        manifest["rule_count"] = 5
        write_json(manifest_path, manifest)
        rewrite_checksums(wrong_count)
        with self.assertRaisesRegex(RulesetError, "manifest rule_count drifted"):
            self.verify(wrong_count)

        traversal = self.copy("manifest-traversal")
        manifest_path = traversal / MANIFEST_PATH
        manifest = read_json(manifest_path)
        manifest["files"][0]["path"] = "../escape"
        write_json(manifest_path, manifest)
        rewrite_checksums(traversal)
        with self.assertRaisesRegex(RulesetError, "unsafe path segment"):
            self.verify(traversal)

        bad_digest = self.copy("checksum-digest")
        sums_path = bad_digest / SHA256SUMS_PATH
        lines = sums_path.read_text(encoding="utf-8").splitlines(keepends=True)
        replacement = "1" if lines[0][0] != "1" else "0"
        lines[0] = replacement + lines[0][1:]
        sums_path.write_text("".join(lines), encoding="utf-8")
        with self.assertRaisesRegex(RulesetError, "SHA256SUMS digest mismatch"):
            self.verify(bad_digest)

        duplicate = self.copy("checksum-duplicate")
        sums_path = duplicate / SHA256SUMS_PATH
        lines = sums_path.read_text(encoding="utf-8").splitlines(keepends=True)
        sums_path.write_text("".join(lines + [lines[0]]), encoding="utf-8")
        with self.assertRaisesRegex(RulesetError, "duplicate path"):
            self.verify(duplicate)

        missing = self.copy("checksum-missing")
        sums_path = missing / SHA256SUMS_PATH
        lines = sums_path.read_text(encoding="utf-8").splitlines(keepends=True)
        sums_path.write_text("".join(lines[1:]), encoding="utf-8")
        with self.assertRaisesRegex(RulesetError, "SHA256SUMS must cover every package file"):
            self.verify(missing)

    def test_packaged_metadata_and_license_drift_are_rejected_after_resigning(self) -> None:
        metadata = self.copy("metadata-drift")
        metadata_path = metadata / "metadata" / "source-baseline.json"
        baseline = read_json(metadata_path)
        baseline["ruleset_version"] = "et-open-synthetic-v2"
        write_json(metadata_path, baseline)
        resign_package(metadata)
        with self.assertRaisesRegex(RulesetError, "packaged source-baseline.json differs"):
            self.verify(metadata)

        reformatted = self.copy("metadata-reformatted")
        mapping_path = reformatted / "metadata" / "event-types.zh.json"
        mapping_path.write_text(mapping_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        resign_package(reformatted)
        with self.assertRaisesRegex(RulesetError, "packaged event type mapping differs"):
            self.verify(reformatted)

        license_changed = self.copy("license-drift")
        license_path = license_changed / "license" / "BSD-License.txt"
        license_path.write_bytes(license_path.read_bytes() + b"# extra\n")
        resign_package(license_changed)
        with self.assertRaisesRegex(RulesetError, "BSD-License.txt size mismatch"):
            self.verify(license_changed)

        classification_changed = self.copy("classification-drift")
        classification_path = classification_changed / "config" / "classification.config"
        classification_path.write_bytes(classification_path.read_bytes() + b"# extra\n")
        resign_package(classification_changed)
        with self.assertRaisesRegex(RulesetError, "classification.config size mismatch"):
            self.verify(classification_changed)

    def test_source_rebuild_detects_source_derived_excluded_row_tampering(self) -> None:
        changed = self.copy("excluded-rev")
        fields, rows = read_csv(changed / "ledger" / "excluded.csv")
        rows[0]["rev"] = str(int(rows[0]["rev"]) + 1)
        write_csv(changed / "ledger" / "excluded.csv", fields, rows)
        resign_package(changed)
        with self.assertRaisesRegex(RulesetError, r"rebuilt files differ from package: .*ledger/excluded.csv"):
            verify_ruleset(
                changed,
                source_tarball_path=self.fixture.tarball_path,
                **self.reference_kwargs,
            )


if __name__ == "__main__":
    unittest.main()
