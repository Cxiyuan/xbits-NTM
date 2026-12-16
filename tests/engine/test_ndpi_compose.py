"""Static contract for the nDPI engine compose deployment."""
from __future__ import annotations

import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml"

REQUIRED_PROVENANCE = {
    "XBITS_NDPI_BINARY_SHA256",
    "XBITS_NDPI_CONFIG_SHA256",
    "XBITS_EXPORTER_BINARY_SHA256",
    "XBITS_EXPORTER_CONFIG_SHA256",
    "XBITS_LICENSE_SHA256",
}


class NdpiComposeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
        cls.ndpi = cls.compose["services"]["ndpi"]

    def test_ndpi_runs_exporter_instead_of_upstream_reader(self) -> None:
        self.assertEqual(["/bin/sh", "-c"], self.ndpi.get("entrypoint"))
        command = self.ndpi.get("command", "")
        self.assertEqual(1, len(command), "sh -c must receive one command argument")
        rendered = " ".join(str(part) for part in command) if isinstance(command, list) else str(command)
        self.assertNotIn("ndpiReader", rendered)
        self.assertNotIn("/out/flows.csv", rendered)
        self.assertIn("setpriv", rendered)
        self.assertIn("/usr/local/bin/xbits-ndpi-exporter", rendered)
        self.assertIn("${CAPTURE_IFACE:-poc1}", rendered)
        self.assertIn("${XBITS_GATEWAY_UID:-1000}", rendered)
        self.assertNotIn("${XBITS_GATEWAY_UID:-0}", rendered)

    def test_ndpi_mounts_shared_runtime_tmpfs_only(self) -> None:
        volumes = self.ndpi.get("volumes", [])
        self.assertIn("/run/xbits:/run/xbits", volumes)
        self.assertIn("/etc/group:/etc/group:ro", volumes)
        self.assertFalse(any("/var/log/ndpi" in str(v) or "flow" in str(v).lower() for v in volumes))

    def test_ndpi_provenance_environment_fails_closed(self) -> None:
        env = self.ndpi.get("environment", {})
        self.assertIsInstance(env, dict)
        for name in REQUIRED_PROVENANCE:
            self.assertIn(name, env)
            self.assertIn(f"${{{name}:?", str(env[name]))
        for name in (
            "XBITS_NDPI_VERSION",
            "XBITS_LICENSE_MODE",
            "XBITS_RISK_BITMAP_VERSION",
            "XBITS_MODEL_VERSION",
        ):
            self.assertIn(name, env)

    def test_engine_services_use_reference_uid_and_socket_groups(self) -> None:
        expectations = {
            "suricata": (
                "${XBITS_SURICATA_UID:-1001}",
                "${XBITS_IO_SURICATA_GID:?",
                "${XBITS_XBITS_GID:?",
            ),
            "zeek": (
                "${XBITS_ZEEK_UID:-1002}",
                "${XBITS_IO_ZEEK_GID:?",
                "${XBITS_XBITS_GID:?",
            ),
            "ndpi": (
                "${XBITS_NDPI_UID:-1003}",
                "${XBITS_IO_NDPI_GID:?",
                "${XBITS_XBITS_GID:?",
            ),
        }
        for service, (uid, io_gid, xbits_gid) in expectations.items():
            body = self.compose["services"][service]
            self.assertEqual("0:0", str(body.get("user", "")), service)
            self.assertEqual(["/bin/sh", "-c"], body.get("entrypoint"), service)
            command = body.get("command", "")
            self.assertEqual(1, len(command), service)
            rendered = " ".join(str(part) for part in command) if isinstance(command, list) else str(command)
            self.assertIn("setpriv", rendered, service)
            self.assertIn(f"--reuid=\"{uid}\"", rendered, service)
            self.assertIn(f"--regid=\"{io_gid}", rendered, service)
            self.assertIn(io_gid, rendered, service)
            self.assertIn(xbits_gid, rendered, service)
            self.assertIn("--ambient-caps=+", rendered, service)
            groups = " ".join(str(item) for item in body.get("group_add", []))
            self.assertIn(xbits_gid, groups, service)
            volumes = [str(item) for item in body.get("volumes", [])]
            self.assertIn("/etc/group:/etc/group:ro", volumes, service)
            self.assertIn("/run/xbits:/run/xbits", volumes, service)
        self.assertIn("/run/xbits:/run/xbits", self.compose["services"]["zeek"].get("volumes", []))
        for service, caps in {"suricata": ("NET_RAW", "NET_ADMIN"), "zeek": ("NET_RAW",), "ndpi": ("NET_RAW",)}.items():
            cap_add = self.compose["services"][service].get("cap_add", [])
            for cap in caps:
                self.assertIn(cap, cap_add, service)


if __name__ == "__main__":
    unittest.main()
