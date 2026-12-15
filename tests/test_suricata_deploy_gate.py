from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.suricata import verify_suricata_config_file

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
        self.assertTrue(verify_suricata_config_file(DEPLOY, expected_cid_seed=4919).ok)
        self.assertEqual(module.main(), 0)

    def test_reverse_mutations_of_actual_deploy_file_fail(self) -> None:
        original = DEPLOY.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "suricata.yaml"
            path.write_text(original.replace("enabled: no", "enabled: yes", 1), encoding="utf-8")
            verification = verify_suricata_config_file(path, expected_cid_seed=4919)
            self.assertFalse(verification.ok)
            self.assertIn("pcap-log.enabled", [check.path for check in verification.failures])
            path.write_text(original.replace("  - pcap-log:", "  - removed-pcap-log:", 1), encoding="utf-8")
            verification = verify_suricata_config_file(path, expected_cid_seed=4919)
            self.assertFalse(verification.ok)
            self.assertIn("pcap-log.enabled", [check.path for check in verification.failures])


if __name__ == "__main__":
    unittest.main()
