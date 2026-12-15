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
        self.assertIn(
            "app-layer.protocols.pgsql.enabled",
            self._verify_mutation(lambda cfg: cfg.pop("app-layer", None)),
        )
        self.assertIn(
            "app-layer.protocols.pgsql.enabled",
            self._verify_mutation(lambda cfg: cfg["app-layer"]["protocols"]["pgsql"].__setitem__("enabled", "no")),
        )

    def test_compose_rejects_extra_masked_or_duplicate_suricata_mounts(self) -> None:
        module = load_gate_script()
        compose_path = ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml"
        base = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        def add_base_extends(config):
            config["services"]["base"] = {
                "image": "x",
                "volumes": ["./evil.yaml:/etc/suricata/suricata.yaml:ro", "./logs:/var/log/suricata"],
            }
            config["services"]["suricata"]["extends"] = {"service": "base"}

        cases = [
            ("duplicate config mount", lambda volumes, svc, cfg: volumes.append("./suricata.yaml:/etc/suricata/suricata.yaml:ro")),
            ("masking config file", lambda volumes, svc, cfg: volumes.append("./evil.yaml:/etc/suricata/suricata.yaml:ro")),
            ("masking parent directory", lambda volumes, svc, cfg: volumes.append("./evil:/etc/suricata:ro")),
            ("rw config mount", lambda volumes, svc, cfg: volumes.__setitem__(1, "./suricata.yaml:/etc/suricata/suricata.yaml:rw")),
            ("missing run/xbits mount", lambda volumes, svc, cfg: volumes.__setitem__(slice(None), [v for v in volumes if "/run/xbits" not in str(v)])),
            ("double slash config mask", lambda volumes, svc, cfg: volumes.append("./evil.yaml://etc/suricata/suricata.yaml:ro")),
            ("double slash host log", lambda volumes, svc, cfg: volumes.append("./logs://var/log/suricata:rw")),
            ("parent slash config mask", lambda volumes, svc, cfg: volumes.append("./evil.yaml:/etc/suricata/../suricata/suricata.yaml:ro")),
            ("trailing slash config mask", lambda volumes, svc, cfg: volumes.append("./evil.yaml:/etc/suricata/suricata.yaml/:ro")),
            ("long syntax config mask", lambda volumes, svc, cfg: volumes.append({"type": "bind", "source": "./evil.yaml", "target": "/etc/suricata/suricata.yaml", "read_only": True})),
            ("readonly run/xbits", lambda volumes, svc, cfg: volumes.__setitem__(0, "/run/xbits:/run/xbits:ro")),
            ("run/xbits source mismatch", lambda volumes, svc, cfg: volumes.__setitem__(0, "./evil:/run/xbits")),
            ("service configs target mask", lambda volumes, svc, cfg: svc.__setitem__("configs", [{"source": "evil", "target": "/etc/suricata/suricata.yaml"}])),
            ("top-level configs", lambda volumes, svc, cfg: cfg.__setitem__("configs", {"evil": {"file": "./evil.yaml"}})),
            ("extends merging volume", lambda volumes, svc, cfg: add_base_extends(cfg)),
            ("volumes_from log service", lambda volumes, svc, cfg: svc.__setitem__("volumes_from", ["logger"])),
        ]
        for name, mutate in cases:
            config = copy.deepcopy(base)
            mutate(config["services"]["suricata"]["volumes"], config["services"]["suricata"], config)
            with tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "docker-compose.engines.yml"
                path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
                with self.assertRaises(AssertionError, msg=name):
                    module.check_suricata_volume(path)

        # Trailing slash on /run/xbits target normalizes to the same directory
        # and remains writable: accept.
        config = copy.deepcopy(base)
        config["services"]["suricata"]["volumes"][0] = "/run/xbits:/run/xbits/"
        config["services"]["suricata"]["volumes"][1] = f"{module.DEPLOY_CONFIG.resolve()}:/etc/suricata/suricata.yaml:ro"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "docker-compose.engines.yml"
            path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
            module.check_suricata_volume(path)

    def test_missing_config_file_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "missing-suricata.yaml"
            with self.assertRaisesRegex(ConfigVerificationError, "cannot read Suricata configuration"):
                verify_suricata_config_file(missing, expected_cid_seed=4919)


if __name__ == "__main__":
    unittest.main()
