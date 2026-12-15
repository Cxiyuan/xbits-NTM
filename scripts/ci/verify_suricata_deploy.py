#!/usr/bin/env python3
"""Deployment/CI static gate for Suricata evidence-source configuration.

Verifies the actual deploy/suricata.yaml through
xbits_ntm.suricata.config.verify_suricata_config_file and checks that the
engine compose deployment mounts that exact file into the Suricata container.
Also validates the Python template at tests/suricata/fixtures/suricata.yaml.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xbits_ntm.suricata import verify_suricata_config_file  # noqa: E402

DEPLOY_DIR = ROOT / "poc" / "capture-gateway" / "deploy"
DEPLOY_CONFIG = DEPLOY_DIR / "suricata.yaml"
COMPOSE = DEPLOY_DIR / "docker-compose.engines.yml"
FIXTURE_CONFIG = ROOT / "tests" / "suricata" / "fixtures" / "suricata.yaml"


def check_suricata_volume() -> None:
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    services = compose.get("services", {}) if isinstance(compose, dict) else {}
    suricata = services.get("suricata") if isinstance(services, dict) else None
    if not isinstance(suricata, dict):
        raise AssertionError("docker-compose.engines.yml missing suricata service")
    volumes = suricata.get("volumes") or []
    if not isinstance(volumes, list):
        raise AssertionError("suricata volumes must be a list")
    expected_target = "/etc/suricata/suricata.yaml:ro"
    matched = False
    for volume in volumes:
        text = str(volume)
        parts = text.split(":")
        if len(parts) < 3:
            continue
        source, target, mode = parts[0], parts[1], ":".join(parts[2:])
        if target != "/etc/suricata/suricata.yaml":
            continue
        if "ro" not in mode.split(","):
            raise AssertionError(f"suricata.yaml mount must be read-only: {text}")
        source_path = (DEPLOY_DIR / source).resolve() if not source.startswith("/") else Path(source).resolve()
        if source_path != DEPLOY_CONFIG.resolve():
            raise AssertionError(
                f"suricata mount source {source!r} does not resolve to {DEPLOY_CONFIG}"
            )
        matched = True
    if not matched:
        raise AssertionError(
            "docker-compose.engines.yml must mount ./suricata.yaml to /etc/suricata/suricata.yaml:ro"
        )


def main() -> int:
    deploy = verify_suricata_config_file(DEPLOY_CONFIG, expected_cid_seed=4919)
    if not deploy.ok:
        raise SystemExit("deploy/suricata.yaml failed static gate: " + str(deploy.as_dict()))
    fixture = verify_suricata_config_file(FIXTURE_CONFIG, expected_cid_seed=4919)
    if not fixture.ok:
        raise SystemExit("tests/suricata/fixtures/suricata.yaml failed static gate: " + str(fixture.as_dict()))
    check_suricata_volume()
    print(
        "suricata static gate: OK "
        f"deploy={DEPLOY_CONFIG} compose={COMPOSE.name} "
        f"pcap-log.enabled=false eve.community-id=true seed=4919"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
