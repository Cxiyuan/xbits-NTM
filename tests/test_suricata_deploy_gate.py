from __future__ import annotations

import copy
import importlib.util
import tempfile
import unittest
from pathlib import Path

import yaml

from xbits_ntm.suricata import ConfigVerificationError, verify_suricata_config_file

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "poc" / "capture-gateway" / "deploy" / "suricata.yaml"
SCRIPT = ROOT / "scripts" / "ci" / "verify_suricata_deploy.py"


def load_gate_script():
    spec = importlib.util.spec_from_file_location("verify_suricata_deploy", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class SuricataDeployGateTest(unittest.TestCase):
    def test_deploy_and_fixture_enable_pgsql_app_layer(self) -> None:
        for path in (DEPLOY, ROOT / "tests" / "suricata" / "fixtures" / "suricata.yaml"):
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
            node = config.get("app-layer", {}).get("protocols", {}).get("pgsql", {})
            self.assertIs(node.get("enabled"), True, str(path))

    def test_deploy_config_and_compose_mount_gate(self) -> None:
        module = load_gate_script()
        module.check_suricata_volume()
        verification = verify_suricata_config_file(DEPLOY, expected_cid_seed=4919)
        self.assertTrue(verification.ok, verification.as_dict())
        paths = [check.path for check in verification.checks]
        self.assertIn("eve-log.alert.types", paths)
        self.assertIn("eve-log.eve.types", paths)
        self.assertNotIn("pcap-log.conditional", paths)
        self.assertNotIn("pcap-log.use-stream-depth", paths)
        self.assertEqual(module.main(), 0)

    def test_deploy_config_writes_to_non_root_runtime_log_dir(self) -> None:
        config = yaml.safe_load(DEPLOY.read_text(encoding="utf-8"))
        self.assertEqual("/run/xbits/suricata-logs", config.get("default-log-dir"))
        compose = yaml.safe_load(
            (ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml").read_text(
                encoding="utf-8"
            )
        )
        tmpfs = compose["services"]["suricata"].get("tmpfs", [])
        self.assertIn("/opt/xbits/suricata/var:rw,exec,mode=1777", tmpfs)

    def _verify_mutation(self, mutate) -> list[str]:
        config = yaml.safe_load(DEPLOY.read_text(encoding="utf-8"))
        mutated = copy.deepcopy(config)
        mutate(mutated)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "suricata.yaml"
            path.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
            verification = verify_suricata_config_file(path, expected_cid_seed=4919)
            self.assertFalse(verification.ok, verification.as_dict())
            return [check.path for check in verification.failures]

    def test_reverse_mutations_of_actual_deploy_file_fail(self) -> None:
        original = DEPLOY.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "suricata.yaml"
            path.write_text(original.replace("enabled: no", "enabled: yes", 1), encoding="utf-8")
            verification = verify_suricata_config_file(path, expected_cid_seed=4919)
            self.assertFalse(verification.ok)
            self.assertIn("pcap-log.enabled", [check.path for check in verification.failures])

        self.assertIn(
            "pcap-log.enabled",
            self._verify_mutation(
                lambda cfg: next(item["pcap-log"] for item in cfg["outputs"] if "pcap-log" in item).update(
                    {"enabled": "yes"}
                )
            ),
        )
        self.assertIn(
            "pcap-log.enabled",
            self._verify_mutation(
                lambda cfg: cfg.__setitem__(
                    "outputs", [item for item in cfg["outputs"] if "pcap-log" not in item]
                )
            ),
        )

        def eve_blocks(cfg):
            return [item["eve-log"] for item in cfg["outputs"] if "eve-log" in item]

        # Single EVE / missing alert socket.
        self.assertIn(
            "eve-log.outputs",
            self._verify_mutation(
                lambda cfg: cfg.__setitem__(
                    "outputs", [item for item in cfg["outputs"] if "pcap-log" in item] + [{"eve-log": eve_blocks(cfg)[1]}]
                )
            ),
        )
        self.assertIn(
            "eve-log.alert.types",
            self._verify_mutation(lambda cfg: eve_blocks(cfg)[0]["types"].append("tls")),
        )
        self.assertIn(
            "eve-log.eve.types",
            self._verify_mutation(lambda cfg: eve_blocks(cfg)[1]["types"].remove("tls")),
        )
        self.assertIn(
            "eve-log.eve.types",
            self._verify_mutation(lambda cfg: eve_blocks(cfg)[1]["types"].append("0x10000000")),
        )
        self.assertIn(
            "eve-log.eve.types",
            self._verify_mutation(
                lambda cfg: eve_blocks(cfg)[1].__setitem__(
                    "types",
                    ["ikev2" if value == "ike" else value for value in eve_blocks(cfg)[1]["types"]],
                )
            ),
        )
        self.assertIn(
            "eve-log.outputs",
            self._verify_mutation(
                lambda cfg: cfg["outputs"].insert(
                    0,
                    {
                        "eve-log": {
                            "enabled": "yes",
                            "filetype": "unix_stream",
                            "filename": "/run/xbits/sockets/suricata-01-other.sock",
                            "community-id": True,
                            "community-id-seed": 4919,
                            "types": ["stats"],
                        }
                    },
                )
            ),
        )
        self.assertIn(
            "eve-log.alert.filetype",
            self._verify_mutation(lambda cfg: eve_blocks(cfg)[0].__setitem__("filetype", "regular")),
        )
        self.assertIn(
            "eve-log.eve.filename",
            self._verify_mutation(lambda cfg: eve_blocks(cfg)[1].__setitem__("filename", "/var/log/suricata/eve.json")),
        )
        self.assertIn(
            "eve-log.filenames.distinct",
            self._verify_mutation(
                lambda cfg: eve_blocks(cfg)[1].__setitem__("filename", eve_blocks(cfg)[0]["filename"])
            ),
        )
        self.assertIn(
            "config.override_keys",
            self._verify_mutation(lambda cfg: cfg.__setitem__("mode", "multi")),
        )
        self.assertIn(
            "config.override_keys",
            self._verify_mutation(lambda cfg: cfg.__setitem__("include", "hidden.yaml")),
        )

    def test_compose_rejects_extra_masked_or_duplicate_suricata_mounts(self) -> None:
        module = load_gate_script()
        compose_path = ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml"
        base = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

        def make_config_rw(volumes: list[object]) -> None:
            for index, volume in enumerate(volumes):
                if "/etc/suricata/suricata.yaml" in str(volume):
                    volumes[index] = "./suricata.yaml:/etc/suricata/suricata.yaml:rw"
                    return
            raise AssertionError("test compose is missing the Suricata config mount")

        cases = [
            ("duplicate config mount", lambda volumes: volumes.append("./suricata.yaml:/etc/suricata/suricata.yaml:ro")),
            ("masking config file", lambda volumes: volumes.append("./evil.yaml:/etc/suricata/suricata.yaml:ro")),
            ("masking parent directory", lambda volumes: volumes.append("./evil:/etc/suricata:ro")),
            ("rw config mount", make_config_rw),
            ("missing run/xbits mount", lambda volumes: volumes.__setitem__(slice(None), [v for v in volumes if "/run/xbits" not in str(v)])),
        ]
        for name, mutate in cases:
            config = copy.deepcopy(base)
            mutate(config["services"]["suricata"]["volumes"])
            with tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "docker-compose.engines.yml"
                path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
                with self.assertRaises(AssertionError, msg=name):
                    module.check_suricata_volume(path)

    def test_missing_config_file_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "missing-suricata.yaml"
            with self.assertRaisesRegex(ConfigVerificationError, "cannot read Suricata configuration"):
                verify_suricata_config_file(missing, expected_cid_seed=4919)


if __name__ == "__main__":
    unittest.main()
