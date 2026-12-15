from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from .support import (
    BSD_LICENSE,
    BUILD_CLI,
    REPO_ROOT,
    VERIFY_CLI,
    base_rule_files,
    make_synthetic,
    read_json,
)

from ruleset_common import RulesetError, parse_rule_line
from ruleset_verifier import verify_ruleset


class RulesetBuilderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-builder-test-")
        self.root = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_parser_handles_raw_pcre_quotes_bidirectional_headers_and_escaped_semicolons(self) -> None:
        raw = base_rule_files()["rules/emerging-malware.rules"]
        parsed = {}
        for line_number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
            rule = parse_rule_line(line, "emerging-malware.rules", line_number)
            self.assertIsNotNone(rule)
            parsed[rule.sid] = rule

        self.assertEqual("alert", parsed[2000010].action)
        self.assertEqual(1, parsed[2000010].gid)
        self.assertFalse(parsed[2000010].has_noalert)
        self.assertTrue(parsed[2000010].emits_alert)
        self.assertEqual("drop", parsed[2000011].action)
        self.assertTrue(parsed[2000011].has_noalert)
        self.assertFalse(parsed[2000011].emits_alert)
        self.assertEqual("ET MALWARE Escaped\\;Semicolon", parsed[2000011].message)
        self.assertEqual(0, parsed[2000012].rev)
        self.assertTrue(parsed[2000012].has_noalert)
        self.assertFalse(
            parsed[2000013].has_noalert,
            "flowbits:set,noalert names a flowbit; it is not the noalert command",
        )
        self.assertTrue(parsed[2000013].emits_alert)

    def test_build_and_verify_synthetic_package_with_and_without_source_rebuild(self) -> None:
        fixture = make_synthetic(self.root)
        package_dir = fixture.build()

        reference_kwargs = {
            "reference_baseline_path": fixture.baseline_path,
            "reference_policy_path": fixture.policy_path,
            "reference_mapping_path": fixture.mapping_path,
        }
        result = verify_ruleset(package_dir, **reference_kwargs)
        self.assertEqual("pass", result["status"])
        self.assertEqual(4, result["rule_count"])
        self.assertEqual(4, result["excluded_count"])
        self.assertEqual(2, result["event_type_count"])
        self.assertEqual(14, result["file_count"])
        self.assertFalse(result["source_rebuild_verified"])

        rebuilt = verify_ruleset(
            package_dir,
            source_tarball_path=fixture.tarball_path,
            **reference_kwargs,
        )
        self.assertEqual("pass", rebuilt["status"])
        self.assertTrue(rebuilt["source_rebuild_verified"])
        self.assertEqual(result["ruleset_sha256"], rebuilt["ruleset_sha256"])

        xbits = (package_dir / "xbits.rules").read_text(encoding="utf-8")
        self.assertIn('pcre:"/^["\']?post/Ri";', xbits)
        self.assertIn('content:"foo\\;bar";', xbits)

        misc_file = package_dir / "rules-by-event-type" / "其他攻击" / "misc-attack.rules"
        trojan_file = package_dir / "rules-by-event-type" / "木马活动" / "trojan-activity.rules"
        self.assertTrue(misc_file.is_file())
        self.assertTrue(trojan_file.is_file())
        self.assertIn(BSD_LICENSE, misc_file.read_bytes())
        self.assertIn("# event_type_zh: 其他攻击".encode("utf-8"), misc_file.read_bytes())

        with (package_dir / "ledger" / "rules.csv").open(encoding="utf-8", newline="") as handle:
            included_rows = list(csv.DictReader(handle))
        self.assertEqual(["2000010", "2000011", "2000012", "2000013"], [r["sid"] for r in included_rows])
        self.assertEqual("false", included_rows[0]["has_noalert"])
        self.assertEqual("true", included_rows[1]["has_noalert"])
        self.assertEqual("false", included_rows[1]["emits_alert"])
        self.assertEqual("false", included_rows[3]["has_noalert"])
        self.assertEqual("true", included_rows[3]["emits_alert"])

        with (package_dir / "ledger" / "excluded.csv").open(encoding="utf-8", newline="") as handle:
            excluded_rows = {row["sid"]: row for row in csv.DictReader(handle)}
        self.assertEqual("ET INFO", excluded_rows["2000014"]["exclusion_reasons"])
        self.assertEqual("ET INFO|ET HUNTING", excluded_rows["2000015"]["exclusion_reasons"])
        self.assertEqual("ET HUNTING", excluded_rows["2000016"]["exclusion_reasons"])
        self.assertEqual("chat", excluded_rows["2000017"]["exclusion_reasons"])

        summary = read_json(package_dir / "ledger" / "summary.json")
        self.assertEqual(
            {
                "source_rule_files": 4,
                "active_rules": 8,
                "unique_sids": 8,
                "excluded_rules": 4,
                "included_rules": 4,
                "commented_action_rule_lines": 1,
                "included_actions": {"alert": 3, "drop": 1},
                "included_with_noalert": 2,
                "included_emits_alert": 2,
            },
            summary["counts"],
        )
        self.assertEqual(1, summary["exclusions"]["overlap_rules"])
        self.assertEqual(
            {"ET INFO": 2, "ET HUNTING": 2, "chat": 1, "games": 0, "current events": 0},
            summary["exclusions"]["category_counts"],
        )
        self.assertEqual(
            {
                "ET INFO": {"both": 1, "file": 1},
                "ET HUNTING": {"both": 1, "message": 1},
                "chat": {"file": 1},
                "games": {},
                "current events": {},
            },
            summary["exclusions"]["category_match_evidence"],
        )

    def test_build_is_byte_deterministic_across_two_runs(self) -> None:
        fixture = make_synthetic(self.root)
        package_a = fixture.build("package-a")
        package_b = fixture.build("package-b")
        files_a = sorted(p.relative_to(package_a).as_posix() for p in package_a.rglob("*") if p.is_file())
        files_b = sorted(p.relative_to(package_b).as_posix() for p in package_b.rglob("*") if p.is_file())
        self.assertEqual(files_a, files_b)
        for relative in files_a:
            self.assertEqual(
                (package_a / relative).read_bytes(),
                (package_b / relative).read_bytes(),
                f"non-deterministic file: {relative}",
            )

    def test_cli_build_and_verify_roundtrip(self) -> None:
        fixture = make_synthetic(self.root)
        package_dir = self.root / "cli-package"
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        build_cmd = [
            sys.executable,
            "-B",
            str(BUILD_CLI),
            "--source-tarball",
            str(fixture.tarball_path),
            "--output-dir",
            str(package_dir),
            "--baseline",
            str(fixture.baseline_path),
            "--policy",
            str(fixture.policy_path),
            "--mapping",
            str(fixture.mapping_path),
        ]
        build_result = subprocess.run(build_cmd, cwd=REPO_ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(0, build_result.returncode, build_result.stderr)
        build_json = json.loads(build_result.stdout)
        self.assertEqual(4, build_json["rule_count"])
        self.assertEqual(4, build_json["excluded_count"])

        verify_cmd = [
            sys.executable,
            "-B",
            str(VERIFY_CLI),
            "--package-dir",
            str(package_dir),
            "--source-tarball",
            str(fixture.tarball_path),
            "--baseline",
            str(fixture.baseline_path),
            "--policy",
            str(fixture.policy_path),
            "--mapping",
            str(fixture.mapping_path),
        ]
        verify_result = subprocess.run(verify_cmd, cwd=REPO_ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(0, verify_result.returncode, verify_result.stderr)
        verify_json = json.loads(verify_result.stdout)
        self.assertEqual("pass", verify_json["status"])
        self.assertTrue(verify_json["source_rebuild_verified"])

        second_build = subprocess.run(build_cmd, cwd=REPO_ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(2, second_build.returncode)
        self.assertIn("already exists", second_build.stderr)

        (package_dir / "xbits.rules").write_bytes((package_dir / "xbits.rules").read_bytes() + b"# tamper\n")
        tampered = subprocess.run(verify_cmd, cwd=REPO_ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(2, tampered.returncode)
        self.assertTrue(tampered.stderr.startswith("error:"))

    def test_baseline_license_sid_boundaries_are_enforced(self) -> None:
        for field, value in (("min_sid", 1_999_999), ("max_sid", 2_800_000)):
            with self.subTest(field=field):
                fixture = make_synthetic(
                    self.root / field,
                    baseline_mutator=lambda doc, f=field, v=value: doc["license"].__setitem__(f, v),
                )
                with self.assertRaisesRegex(RulesetError, f"{field} must equal"):
                    fixture.build()

    def test_source_identity_mismatches_are_rejected(self) -> None:
        cases = (
            (
                "sha",
                lambda doc: doc["source"].__setitem__("tarball_sha256", "0" * 64),
                "source tarball sha256 mismatch",
            ),
            (
                "size",
                lambda doc: doc["source"].__setitem__("tarball_bytes", doc["source"]["tarball_bytes"] + 1),
                "source tarball size mismatch",
            ),
        )
        for name, mutator, expected in cases:
            with self.subTest(name=name):
                fixture = make_synthetic(self.root / name, baseline_mutator=mutator)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

    def test_policy_sha_and_criteria_drift_are_rejected(self) -> None:
        fixture = make_synthetic(
            self.root / "sha",
            baseline_mutator=lambda doc: doc["policy"].__setitem__("sha256", "f" * 64),
        )
        with self.assertRaisesRegex(RulesetError, "exclusion policy sha256 mismatch"):
            fixture.build()

        def change_criterion(doc: dict) -> None:
            doc["criteria"][0]["match"] = "changed criterion"

        fixture = make_synthetic(self.root / "criteria", policy_mutator=change_criterion)
        with self.assertRaisesRegex(RulesetError, "exclusion criterion for 'ET INFO' drifted"):
            fixture.build()

    def test_unsafe_and_incomplete_source_archives_are_rejected(self) -> None:
        cases = (
            (
                "symlink",
                dict(tar_symlinks={"rules/evil-link.rules": "emerging-malware.rules"}),
                "must be a regular file",
            ),
            (
                "traversal",
                dict(tar_extra_paths=[("rules/../escape.rules", b"x")]),
                "unsafe source tar member path",
            ),
            (
                "outside-root",
                dict(tar_extra_paths=[("outside/evil.rules", b"x")]),
                "unexpected source tar member path",
            ),
            ("missing-license", dict(include_license=False), "missing required members"),
            (
                "missing-classification",
                dict(include_classification=False),
                "missing required members",
            ),
            (
                "extra-rule-file",
                dict(tar_extra_paths=[("rules/emerging-extra.rules", b"")]),
                "source rule file count mismatch",
            ),
        )
        for name, kwargs, expected in cases:
            with self.subTest(name=name):
                fixture = make_synthetic(self.root / name, **kwargs)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

    def test_source_member_digests_and_utf8_are_verified(self) -> None:
        cases = (
            (
                "license-sha",
                dict(
                    baseline_mutator=lambda doc: doc["license"]["files"][0].__setitem__(
                        "sha256", "0" * 64
                    )
                ),
                "rules/LICENSE sha256 mismatch",
            ),
            (
                "classification-sha",
                dict(
                    baseline_mutator=lambda doc: doc["classification_config"].__setitem__(
                        "sha256", "0" * 64
                    )
                ),
                "classification.config sha256 mismatch",
            ),
            (
                "classification-utf8",
                dict(classification=b"\xff\n"),
                "classification.config is not valid UTF-8",
            ),
        )
        for name, kwargs, expected in cases:
            with self.subTest(name=name):
                fixture = make_synthetic(self.root / name, **kwargs)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

        rules = base_rule_files()
        rules["rules/emerging-chat.rules"] = b"\xff\n"
        fixture = make_synthetic(self.root / "rule-utf8", rule_files=rules)
        with self.assertRaisesRegex(RulesetError, "emerging-chat.rules is not valid UTF-8"):
            fixture.build()

    def test_duplicate_and_non_bsd_sids_are_rejected(self) -> None:
        cases = (
            ("duplicate", "sid:2000010;", "duplicate SID"),
            ("gpl", "sid:1000001;", "outside the ET Open BSD SID range"),
            ("etpro", "sid:2800000;", "outside the ET Open BSD SID range"),
        )
        for name, replacement, expected in cases:
            with self.subTest(name=name):
                rules = base_rule_files()
                text = rules["rules/emerging-malware.rules"].decode("utf-8")
                rules["rules/emerging-malware.rules"] = text.replace(
                    "sid:2000013;", replacement, 1
                ).encode("utf-8")
                fixture = make_synthetic(self.root / name, rule_files=rules)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

    def test_malformed_active_rules_are_rejected(self) -> None:
        base = base_rule_files()["rules/emerging-malware.rules"].decode("utf-8")
        cases = (
            (
                "duplicate-sid",
                base.replace("sid:2000013;", "sid:2000013; sid:2000014;", 1),
                "exactly one sid",
            ),
            (
                "missing-close",
                base.replace("sid:2000013; rev:1;)", "sid:2000013; rev:1;", 1),
                "malformed active rule option block",
            ),
            (
                "unquoted-msg",
                base.replace(
                    'msg:"ET MALWARE Standalone Noalert"',
                    "msg:ET MALWARE Standalone Noalert",
                    1,
                ),
                "msg value must be double-quoted",
            ),
            (
                "empty-msg",
                base.replace('msg:"ET MALWARE Standalone Noalert"', 'msg:""', 1),
                "msg must not be empty",
            ),
            (
                "invalid-option",
                base.replace("classtype:misc-attack;", "bad$name:foo; classtype:misc-attack;", 1),
                "invalid rule option name",
            ),
            (
                "missing-direction",
                base.replace(
                    'alert udp any any -> any any (msg:"ET MALWARE Standalone Noalert"',
                    'alert udp any any == any any (msg:"ET MALWARE Standalone Noalert"',
                    1,
                ),
                "malformed active rule header",
            ),
        )
        for name, text, expected in cases:
            with self.subTest(name=name):
                rules = base_rule_files()
                rules["rules/emerging-malware.rules"] = text.encode("utf-8")
                fixture = make_synthetic(self.root / name, rule_files=rules)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

    def test_unknown_classtype_and_mapping_drift_are_rejected(self) -> None:
        rules = base_rule_files()
        rules["rules/emerging-malware.rules"] = (
            rules["rules/emerging-malware.rules"]
            .decode("utf-8")
            .replace("classtype:misc-attack;", "classtype:not-defined;", 1)
            .encode("utf-8")
        )
        fixture = make_synthetic(self.root / "unknown-class", rule_files=rules)
        with self.assertRaisesRegex(RulesetError, "undefined classtype"):
            fixture.build()

        def missing_type(doc: dict) -> None:
            doc["event_types"] = [item for item in doc["event_types"] if item["classtype"] != "trojan-activity"]

        fixture = make_synthetic(
            self.root / "missing-type",
            mapping_mutator=missing_type,
            baseline_mutator=lambda doc: doc["expected"].__setitem__("event_types", 1),
        )
        with self.assertRaisesRegex(RulesetError, "missing mappings: trojan-activity"):
            fixture.build()

        def add_unused_type(doc: dict) -> None:
            doc["event_types"].append({"classtype": "policy-violation", "name_zh": "策略违规"})

        fixture = make_synthetic(
            self.root / "unused-type",
            mapping_mutator=add_unused_type,
            baseline_mutator=lambda doc: doc["expected"].__setitem__("event_types", 3),
        )
        with self.assertRaisesRegex(RulesetError, "unused mappings: policy-violation"):
            fixture.build()

        fixtures = (
            (
                "duplicate-folder",
                lambda doc: doc["event_types"][1].__setitem__("name_zh", "其他攻击"),
                "duplicate Chinese event type folder",
            ),
            (
                "non-chinese-folder",
                lambda doc: doc["event_types"][1].__setitem__("name_zh", "Trojan Activity"),
                "must contain 1-32 Chinese characters",
            ),
        )
        for name, mutator, expected in fixtures:
            with self.subTest(name=name):
                fixture = make_synthetic(self.root / name, mapping_mutator=mutator)
                with self.assertRaisesRegex(RulesetError, expected):
                    fixture.build()

    def test_exclusion_count_drift_is_rejected(self) -> None:
        def drift(doc: dict) -> None:
            doc["expected"]["exclusion_counts"]["ET INFO"] = 3

        fixture = make_synthetic(self.root, baseline_mutator=drift)
        with self.assertRaisesRegex(RulesetError, "exclusion count mismatch for 'ET INFO'"):
            fixture.build()

    def test_license_file_must_be_comment_formatted(self) -> None:
        fixture = make_synthetic(
            self.root,
            bsd_license=b"BSD license without a comment marker\n",
        )
        with self.assertRaisesRegex(RulesetError, "BSD-License.txt must be comment-formatted"):
            fixture.build()


if __name__ == "__main__":
    unittest.main()
