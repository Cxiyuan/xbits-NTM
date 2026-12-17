"""Static contract for the item 97 systemd units and runtime health probes.

Covers: the capture-gateway unit (UID 1000 peer-UID contract, /run/xbits
lifecycle, Restart=always, boot enablement), the engine compose oneshot unit,
the Kafka connector gateway unit, the three runtime health probes, and the
artifact/workflow packaging that ships them.
"""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "poc" / "capture-gateway" / "deploy"
KAFKA_DEPLOY = ROOT / "poc" / "xbits-kafka-connector-gateway" / "deploy"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
KAFKA_WORKFLOW = ROOT / ".github" / "workflows" / "gateway-artifact.yml"
COMPOSE = DEPLOY / "docker-compose.engines.yml"

UNITS = {
    "capture-gateway": DEPLOY / "capture-gateway.service",
    "xbits-engines": DEPLOY / "xbits-engines.service",
    "xbits-kafka-connector-gateway": KAFKA_DEPLOY / "xbits-kafka-connector-gateway.service",
}
SCRIPTS = (
    DEPLOY / "xbits-healthcheck-status-socket.sh",
    DEPLOY / "xbits-healthcheck-suricata.sh",
    DEPLOY / "xbits-capture-gateway-ready.sh",
    KAFKA_DEPLOY / "xbits-connector-gateway-ready.sh",
)


def unit_values(text: str, key: str) -> list[str]:
    prefix = key + "="
    return [
        line[len(prefix):].strip()
        for line in text.splitlines()
        if line.startswith(prefix)
    ]


class UnitFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = {name: path.read_text(encoding="utf-8") for name, path in UNITS.items()}

    def test_capture_gateway_boot_and_identity_contract(self) -> None:
        text = self.texts["capture-gateway"]
        self.assertEqual(["1000"], unit_values(text, "User"))
        self.assertEqual(["xbits-sideband"], unit_values(text, "Group"))
        self.assertEqual(["always"], unit_values(text, "Restart"))
        self.assertIn("xbits", unit_values(text, "RuntimeDirectory")[0].split())
        self.assertEqual(["yes"], unit_values(text, "RuntimeDirectoryPreserve"))
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        starts = unit_values(text, "ExecStart")
        self.assertEqual(1, len(starts))
        self.assertIn("/opt/xbits-ntm/capture-gateway/bin/capture-gateway", starts[0])
        self.assertIn("--config /etc/xbits-ntm/capture-gateway/config.json", starts[0])
        # Manual mkdir dependency replaced by root-side ExecStartPre entries.
        pres = unit_values(text, "ExecStartPre")
        self.assertTrue(pres)
        self.assertTrue(all(item.startswith("+") for item in pres), pres)
        joined = "\n".join(pres)
        for path in (
            "/run/xbits/sockets",
            "/run/xbits/status",
            "/run/xbits/config",
            "/run/xbits/suricata-logs",
        ):
            self.assertIn(path, joined)
        self.assertIn("xbits-capture-gateway-ready.sh", unit_values(text, "ExecStartPost")[0])
        self.assertIn("XBITS_CAPTURE_GATEWAY_READY_URL", text)

    def test_engine_compose_oneshot_unit(self) -> None:
        text = self.texts["xbits-engines"]
        self.assertEqual(["oneshot"], unit_values(text, "Type"))
        self.assertEqual(["yes"], unit_values(text, "RemainAfterExit"))
        self.assertEqual(
            ["/usr/bin/docker compose -f /opt/xbits-ntm/capture-gateway/docker-compose.engines.yml up -d"],
            unit_values(text, "ExecStart"),
        )
        self.assertEqual(
            ["/usr/bin/docker compose -f /opt/xbits-ntm/capture-gateway/docker-compose.engines.yml down"],
            unit_values(text, "ExecStop"),
        )
        after = unit_values(text, "After")[0].split()
        for dependency in ("docker.service", "network-online.target", "capture-gateway.service"):
            self.assertIn(dependency, after)
        self.assertIn("network-online.target", unit_values(text, "Wants")[0].split())
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        # Stopping this unit must never delete the tmpfs the containers mount.
        self.assertFalse(unit_values(text, "RuntimeDirectory"))

    def test_kafka_connector_gateway_unit(self) -> None:
        text = self.texts["xbits-kafka-connector-gateway"]
        self.assertEqual(["1000"], unit_values(text, "User"))
        self.assertEqual(["always"], unit_values(text, "Restart"))
        self.assertIn("xbits", unit_values(text, "RuntimeDirectory")[0].split())
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        start = unit_values(text, "ExecStart")[0]
        self.assertIn("/opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway", start)
        self.assertIn("--config /etc/xbits-ntm/connector-gateway/config.json", start)
        pre = "\n".join(unit_values(text, "ExecStartPre"))
        self.assertIn("--check-config", pre)
        # Comments may explain why initialization is manual; the executed
        # command lines must never auto-initialize or reset local state.
        executed = "\n".join(
            unit_values(text, "ExecStart") + unit_values(text, "ExecStartPre")
        )
        self.assertNotIn("--init-local-state", executed)
        self.assertNotIn("--reset-local-state", executed)
        self.assertIn("xbits-connector-gateway-ready.sh", unit_values(text, "ExecStartPost")[0])
        state_dirs = unit_values(text, "StateDirectory")[0].split()
        self.assertIn("xbits-ntm/connector-gateway-state", state_dirs)
        self.assertIn("xbits-ntm/connector-gateway-epoch", state_dirs)
        self.assertEqual(["0700"], unit_values(text, "StateDirectoryMode"))


class HealthProbeTests(unittest.TestCase):
    def test_probe_scripts_are_executable_and_syntactically_valid(self) -> None:
        for script in SCRIPTS:
            with self.subTest(script=script.name):
                self.assertTrue(script.stat().st_mode & 0o111, script)
                result = subprocess.run(
                    ["sh", "-n", str(script)], capture_output=True, text=True, check=False
                )
                self.assertEqual(0, result.returncode, result.stderr)

    def test_engine_health_probe_uses_packet_and_status_socket_facts(self) -> None:
        text = (DEPLOY / "xbits-healthcheck-status-socket.sh").read_text(encoding="utf-8")
        self.assertIn("/proc/net/packet", text)
        self.assertIn("/proc/net/unix", text)
        self.assertIn("/proc", text)
        self.assertIn("00010000", text)  # SO_ACCEPTCONN listener flag
        # Must not rely on a bare file-existence check (stale after SIGKILL).
        self.assertNotIn("[ -S \"$sock\" ] && exit 0", text)

    def test_suricata_probe_uses_eve_sockets_without_unix_command(self) -> None:
        text = (DEPLOY / "xbits-healthcheck-suricata.sh").read_text(encoding="utf-8")
        self.assertIn("suricata-*-eve.sock", text)
        self.assertIn("suricata-*-alert.sock", text)
        self.assertIn("/proc/net/packet", text)
        # Freshness is scoped to the EVE socket paths: accepted stream sockets
        # keep the listener path with St=03, so unrelated connected sockets in
        # the process cannot fake EVE delivery.
        self.assertIn('$8 == path && $5 == "0001" && $6 == "03"', text)
        # Comments may name suricatasc/unix-command as rejected options; only
        # executed lines matter.
        executed = "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )
        for forbidden in ("suricatasc", "unix-command", "unix_command"):
            self.assertNotIn(forbidden, executed)
        suricata_yaml = (DEPLOY / "suricata.yaml").read_text(encoding="utf-8")
        self.assertNotIn("unix-command", suricata_yaml)

    def test_host_ready_probes_use_existing_interfaces_only(self) -> None:
        gateway = (DEPLOY / "xbits-capture-gateway-ready.sh").read_text(encoding="utf-8")
        self.assertIn("/readyz", gateway)
        self.assertIn("XBITS_CAPTURE_GATEWAY_READY_URL", gateway)
        connector = (KAFKA_DEPLOY / "xbits-connector-gateway-ready.sh").read_text(encoding="utf-8")
        self.assertIn("xbits.socket_ready.v1", connector)
        self.assertIn("gateway_pid", connector)
        self.assertIn("socket_inode", connector)


class ImageAndComposeHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))

    def test_ndpi_and_zeek_images_declare_healthcheck(self) -> None:
        for dockerfile in (
            ROOT / "poc" / "engine-images" / "ndpi" / "Dockerfile.ndpi-exporter",
            ROOT / "poc" / "engine-images" / "zeek" / "Dockerfile.zeek-902",
        ):
            with self.subTest(dockerfile=dockerfile.name):
                text = dockerfile.read_text(encoding="utf-8")
                self.assertIn("HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3", text)
                self.assertIn("/usr/local/bin/xbits-healthcheck-status-socket", text)
                self.assertIn(
                    "COPY poc/capture-gateway/deploy/xbits-healthcheck-status-socket.sh",
                    text,
                )

    def test_suricata_healthcheck_is_defined_in_compose(self) -> None:
        suricata = self.compose["services"]["suricata"]
        healthcheck = suricata["healthcheck"]
        self.assertEqual(
            ["CMD", "/bin/sh", "/usr/local/bin/xbits-healthcheck-suricata"],
            healthcheck["test"],
        )
        self.assertEqual("30s", healthcheck["interval"])
        self.assertEqual("5s", healthcheck["timeout"])
        self.assertEqual("30s", healthcheck["start_period"])
        self.assertEqual(3, healthcheck["retries"])
        self.assertIn(
            "./xbits-healthcheck-suricata.sh:/usr/local/bin/xbits-healthcheck-suricata:ro",
            suricata["volumes"],
        )
        self.assertIn("./suricata.yaml:/etc/suricata/suricata.yaml:ro", suricata["volumes"])

    def test_engine_healthchecks_are_not_duplicated_in_compose(self) -> None:
        # ndpi/zeek healthchecks live in the rebuilt images (Actions build);
        # compose must not override them with a second definition.
        self.assertNotIn("healthcheck", self.compose["services"]["ndpi"])
        self.assertNotIn("healthcheck", self.compose["services"]["zeek"])

    def test_ndpi_stop_grace_period_covers_drain(self) -> None:
        self.assertEqual("20s", self.compose["services"]["ndpi"]["stop_grace_period"])


class PackagingTests(unittest.TestCase):
    def test_capture_workflow_packages_units_and_probes(self) -> None:
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        for name in (
            "capture-gateway.service",
            "xbits-engines.service",
            "xbits-capture-gateway-ready.sh",
            "xbits-healthcheck-status-socket.sh",
            "xbits-healthcheck-suricata.sh",
        ):
            with self.subTest(name=name):
                self.assertIn(f"cp deploy/{name} dist/artifact/{name}", workflow)
                self.assertIn(f"dist/artifact/{name}", workflow)
        self.assertIn('"capture-gateway.service",', workflow)
        self.assertIn('"xbits-engines.service",', workflow)

    def test_kafka_workflow_packages_unit_and_probe(self) -> None:
        workflow = KAFKA_WORKFLOW.read_text(encoding="utf-8")
        for name in (
            "xbits-kafka-connector-gateway.service",
            "xbits-connector-gateway-ready.sh",
            "config.example.json",
            "LOCAL-STATE.txt",
        ):
            with self.subTest(name=name):
                self.assertIn(f"cp deploy/{name} dist/artifact/{name}", workflow)
                self.assertIn(f"./{name}", workflow)

    def test_deployment_texts_document_enable_steps(self) -> None:
        deployment = (DEPLOY / "DEPLOYMENT.txt").read_text(encoding="utf-8")
        self.assertIn("systemctl daemon-reload", deployment)
        self.assertIn(
            "systemctl enable --now capture-gateway.service xbits-engines.service",
            deployment,
        )
        self.assertIn("xbits-healthcheck-suricata.sh", deployment)
        local_state = (KAFKA_DEPLOY / "LOCAL-STATE.txt").read_text(encoding="utf-8")
        self.assertIn("systemctl daemon-reload", local_state)
        self.assertIn(
            "systemctl enable --now xbits-kafka-connector-gateway.service", local_state
        )


if __name__ == "__main__":
    unittest.main()
