from __future__ import annotations

import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "poc/capture-gateway/deploy/docker-compose.engines.yml"


class EngineComposeMountTests(unittest.TestCase):
    def test_suricata_mounts_target_the_image_install_prefix(self) -> None:
        compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))

        self.assertEqual(
            compose["services"]["suricata"]["volumes"],
            [
                "/var/log/suricata:/opt/xbits/suricata/var/log/suricata",
                "/var/lib/suricata:/opt/xbits/suricata/var/lib/suricata",
                "/etc/suricata:/opt/xbits/suricata/etc/suricata:ro",
            ],
        )


if __name__ == "__main__":
    unittest.main()
