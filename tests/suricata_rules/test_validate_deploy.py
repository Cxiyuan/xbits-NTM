from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from .support import REPO_ROOT

from ruleset_common import RulesetError
import validate_deploy


REPO_CONFIG = (
    REPO_ROOT / "poc" / "suricata-rules" / "deploy" / "suricata-rules.yaml"
)


class ValidateDeployTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-deploy-config-test-")
        self.root = Path(self._temporary.name)
        self.config_text = REPO_CONFIG.read_text(encoding="utf-8")
        self.rules = self.root / "xbits.rules"
        self.rules.write_text(
            "# synthetic rules\n"
            "alert tcp $HOME_NET any -> $EXTERNAL_NET $HTTP_PORTS "
            '(msg:"test"; sid:2000001; rev:1;)\n'
            "drop udp any any -> any any "
            '(msg:"test2"; sid:2000002; rev:2;)\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def write_config(self, text: str, name: str = "suricata-rules.yaml") -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def assert_config_fails(self, text: str, pattern: str) -> None:
        path = self.write_config(text)
        with self.assertRaisesRegex(RulesetError, pattern):
            validate_deploy.validate_deploy(path, rules_path=self.rules)

    def test_repository_deploy_fragment_passes_with_rule_variables(self) -> None:
        result = validate_deploy.validate_deploy(REPO_CONFIG, rules_path=self.rules)
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["defined_var_count"], 27)
        self.assertEqual(result["rule_count"], 2)
        self.assertEqual(
            result["referenced_vars"], ["EXTERNAL_NET", "HOME_NET", "HTTP_PORTS"]
        )
        self.assertEqual(result["rule_files"], ["xbits.rules"])
        self.assertFalse(result["outputs_defined"])
        self.assertEqual(
            result["unix_command"]["filename"],
            "/var/run/suricata/suricata-command.socket",
        )

    def test_yaml_magic_header_is_required(self) -> None:
        self.assert_config_fails(
            self.config_text.split("---\n", 1)[1],
            "must begin with '%YAML 1.1' and '---'",
        )
        self.assert_config_fails(
            self.config_text.replace("%YAML 1.1\n", "", 1),
            "must begin with '%YAML 1.1' and '---'",
        )
        self.assert_config_fails(
            self.config_text.replace("  address-groups:\n", "  address-groups:\n\t", 1),
            "tab characters",
        )

    def test_top_level_keys_are_closed_and_complete(self) -> None:
        self.assert_config_fails(
            self.config_text + "outputs:\n  - eve-log:\n      enabled: yes\n",
            "unexpected top-level key 'outputs'",
        )
        without_vars = (
            self.config_text.split("vars:\n", 1)[0]
            + "default-rule-path:"
            + self.config_text.split("default-rule-path:", 1)[1]
        )
        self.assert_config_fails(without_vars, "missing top-level keys")
        self.assert_config_fails(
            self.config_text.replace(
                "default-rule-path:", "default-rule-path:", 1
            ).replace(
                "rule-files:", "default-rule-path: /tmp/other\nrule-files:", 1
            ),
            "duplicates top-level key 'default-rule-path'",
        )

    def test_paths_rule_files_and_socket_are_exact(self) -> None:
        self.assert_config_fails(
            self.config_text.replace(
                "default-rule-path: /var/lib/xbits/suricata/rules/current",
                "default-rule-path: /tmp/rules",
            ),
            "default-rule-path must be",
        )
        self.assert_config_fails(
            self.config_text.replace("  - xbits.rules", "  - xbits.rules\n  - extra.rules"),
            r"exactly \[xbits.rules\]",
        )
        self.assert_config_fails(
            self.config_text.replace(
                "/var/lib/xbits/suricata/rules/current/config/classification.config",
                "/tmp/classification.config",
            ),
            "classification-file must be",
        )
        self.assert_config_fails(
            self.config_text.replace(
                "/var/run/suricata/suricata-command.socket",
                "/tmp/suricata-command.socket",
            ),
            "standard Suricata socket path",
        )
        self.assert_config_fails(
            self.config_text.replace("  enabled: yes", "  enabled: no"),
            "standard Suricata socket path",
        )

    def test_variable_groups_are_closed_and_duplicate_free(self) -> None:
        self.assert_config_fails(
            self.config_text.replace(
                '    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"',
                '    HOME_NET: "[192.168.0.0/16]"\n    HOME_NET: "[10.0.0.0/8]"',
            ),
            "duplicates variable HOME_NET",
        )
        self.assert_config_fails(
            self.config_text.replace(
                "  port-groups:\n", "  unexpected-group:\n    TEST: \"1\"\n  port-groups:\n"
            ),
            "unexpected var group",
        )
        self.assert_config_fails(
            self.config_text.replace(
                "    HTTP_PORTS: \"80\"", "    HOME_NET: \"80\""
            ),
            "both address-groups and port-groups: HOME_NET",
        )
        removed_port_groups = self.config_text.split("  port-groups:\n", 1)[0] + (
            "default-rule-path:" + self.config_text.split("default-rule-path:", 1)[1]
        )
        self.assert_config_fails(
            removed_port_groups,
            "must define address-groups and port-groups",
        )

    def test_rule_header_validation_rejects_unknown_variables_and_bad_rules(self) -> None:
        unknown = self.root / "unknown.rules"
        unknown.write_text(
            "alert tcp $NOT_DEFINED any -> any any "
            '(msg:"unknown"; sid:2000003; rev:1;)\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(RulesetError, "NOT_DEFINED"):
            validate_deploy.validate_deploy(REPO_CONFIG, rules_path=unknown)

        malformed = self.root / "malformed.rules"
        malformed.write_text("this is not a rule\n", encoding="utf-8")
        with self.assertRaisesRegex(RulesetError, "not a supported rule line"):
            validate_deploy.validate_deploy(REPO_CONFIG, rules_path=malformed)

        missing_options = self.root / "missing-options.rules"
        missing_options.write_text(
            "alert tcp any any -> any any\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(RulesetError, "missing an option block"):
            validate_deploy.validate_deploy(REPO_CONFIG, rules_path=missing_options)

        empty = self.root / "empty.rules"
        empty.write_text("# no rules\n", encoding="utf-8")
        with self.assertRaisesRegex(RulesetError, "contains no rules"):
            validate_deploy.validate_deploy(REPO_CONFIG, rules_path=empty)

    def test_cli_prints_json_and_returns_nonzero_on_failure(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = validate_deploy.main(
                ["--config", str(REPO_CONFIG), "--rules", str(self.rules)]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "pass")
        self.assertEqual(payload["rule_count"], 2)

        bad = self.write_config(
            self.config_text.replace("  - xbits.rules", "  - xbits.rules\n  - extra.rules")
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = validate_deploy.main(["--config", str(bad), "--rules", str(self.rules)])
        self.assertEqual(code, 2)
        self.assertIn("rule-files", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
