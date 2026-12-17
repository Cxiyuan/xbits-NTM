"""Static and rendering tests for the engine deployment closeout."""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "poc" / "capture-gateway" / "deploy"
COMPOSE = DEPLOY / "docker-compose.engines.yml"
DOCUMENTATION = DEPLOY / "DEPLOYMENT.txt"
RENDERER = DEPLOY / "render-zeek-config.py"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def run_renderer(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RENDERER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class ZeekConfigRendererTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)
        self.config_dir = self.temp_path / "config"
        self.config_dir.mkdir(mode=0o775)
        self.output = self.config_dir / "zeek-plugin.conf"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def render(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return run_renderer(
            "--probe-id",
            "probe-19644-01",
            "--capture-point-id",
            "cp-19644-01",
            "--output",
            str(self.output),
            *extra,
        )

    def test_renders_exact_plugin_contract_with_mode_0644(self) -> None:
        result = self.render("--iface", "eth0", "--instance-id", "01")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(str(self.output), result.stdout.strip())
        self.assertEqual(
            {
                "schema": "xbits.zeek.logwriter.config.v1",
                "probe_id": "probe-19644-01",
                "iface": "eth0",
                "instance_id": "01",
                "capture_point_id": "cp-19644-01",
                "socket_dir": "/run/xbits/sockets",
                "status_socket_path": "/run/xbits/status/zeek-01.sock",
                "stream_map": {"weird": "weird", "xbits_http_raw": "raw", "*": "meta"},
                "queue": {"max_bytes": 16777216, "max_items": 8192},
                "gateway_uid": 1000,
            },
            json.loads(self.output.read_text(encoding="utf-8")),
        )
        self.assertEqual(0o644, stat.S_IMODE(self.output.stat().st_mode))
        self.assertEqual([self.output], list(self.config_dir.iterdir()))

    def test_defaults_and_atomic_overwrite(self) -> None:
        first = self.render()
        self.assertEqual(0, first.returncode, first.stderr)
        initial = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual("poc1", initial["iface"])
        self.assertEqual("01", initial["instance_id"])
        self.assertEqual({"max_bytes": 16777216, "max_items": 8192}, initial["queue"])

        second = self.render(
            "--iface",
            "ens192",
            "--instance-id",
            "edge-2",
            "--queue-max-bytes",
            "1048576",
            "--queue-max-items",
            "256",
        )
        self.assertEqual(0, second.returncode, second.stderr)
        updated = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual("ens192", updated["iface"])
        self.assertEqual("edge-2", updated["instance_id"])
        self.assertEqual("/run/xbits/status/zeek-edge-2.sock", updated["status_socket_path"])
        self.assertEqual({"max_bytes": 1048576, "max_items": 256}, updated["queue"])
        self.assertEqual(0o644, stat.S_IMODE(self.output.stat().st_mode))
        self.assertEqual([self.output], list(self.config_dir.iterdir()))

    def test_missing_required_and_invalid_values_fail_closed(self) -> None:
        cases = [
            (
                "missing probe_id",
                ["--capture-point-id", "cp-1", "--output", str(self.output)],
            ),
            (
                "missing capture_point_id",
                ["--probe-id", "probe-1", "--output", str(self.output)],
            ),
            (
                "empty probe_id",
                ["--probe-id=", "--capture-point-id", "cp-1", "--output", str(self.output)],
            ),
            (
                "engine-prefixed instance_id",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--instance-id=zeek-01",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "traversal instance_id",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--instance-id=a..b",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "leading punctuation instance_id",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--instance-id=-01",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "instance_id too long",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--instance-id",
                    "a" * 65,
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "iface with slash",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--iface=eth0/1",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "iface with whitespace",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--iface=poc 1",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "iface too long",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--iface",
                    "a" * 16,
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "zero max_bytes",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--queue-max-bytes=0",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "negative max_items",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--queue-max-items=-1",
                    "--output",
                    str(self.output),
                ],
            ),
            (
                "unsafe integer",
                [
                    "--probe-id",
                    "probe-1",
                    "--capture-point-id",
                    "cp-1",
                    "--queue-max-items=9007199254740992",
                    "--output",
                    str(self.output),
                ],
            ),
        ]
        for name, args in cases:
            with self.subTest(name=name):
                result = run_renderer(*args)
                self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertFalse(self.output.exists(), name)

    def test_missing_parent_and_non_regular_targets_fail_closed(self) -> None:
        missing = run_renderer(
            "--probe-id",
            "probe-1",
            "--capture-point-id",
            "cp-1",
            "--output",
            str(self.temp_path / "missing" / "zeek-plugin.conf"),
        )
        self.assertNotEqual(0, missing.returncode)
        self.assertIn("parent does not exist", missing.stderr)

        self.output.mkdir()
        directory_target = self.render()
        self.assertNotEqual(0, directory_target.returncode)
        self.assertIn("regular file", directory_target.stderr)

        real_file = self.temp_path / "real.conf"
        real_file.write_text("unchanged\n", encoding="utf-8")
        link_output = self.config_dir / "linked.conf"
        link_output.symlink_to(real_file)
        symlink_target = run_renderer(
            "--probe-id",
            "probe-1",
            "--capture-point-id",
            "cp-1",
            "--output",
            str(link_output),
        )
        self.assertNotEqual(0, symlink_target.returncode)
        self.assertIn("symlink", symlink_target.stderr)
        self.assertEqual("unchanged\n", real_file.read_text(encoding="utf-8"))

        real_parent = self.temp_path / "real-parent"
        real_parent.mkdir()
        linked_parent = self.temp_path / "linked-parent"
        linked_parent.symlink_to(real_parent, target_is_directory=True)
        symlink_parent = run_renderer(
            "--probe-id",
            "probe-1",
            "--capture-point-id",
            "cp-1",
            "--output",
            str(linked_parent / "zeek-plugin.conf"),
        )
        self.assertNotEqual(0, symlink_parent.returncode)
        self.assertIn("symlink", symlink_parent.stderr)
        self.assertEqual([], list(real_parent.iterdir()))

    def test_renderer_is_executable(self) -> None:
        mode = stat.S_IMODE(RENDERER.stat().st_mode)
        self.assertTrue(mode & stat.S_IXUSR, oct(mode))


class EngineComposeDeploymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
        cls.docs = DOCUMENTATION.read_text(encoding="utf-8")

    def test_zeek_plugin_config_is_mounted_read_only_from_runtime_config(self) -> None:
        volumes = [str(volume) for volume in self.compose["services"]["zeek"]["volumes"]]
        expected = "/run/xbits/config-root/zeek-plugin.conf:/etc/xbits/zeek-plugin.conf:ro"
        self.assertIn(expected, volumes)
        matching = [volume for volume in volumes if ":/etc/xbits/zeek-plugin.conf" in volume]
        self.assertEqual([expected], matching)

    def test_documentation_covers_uid_generation_mount_and_provenance(self) -> None:
        for required in (
            "render-zeek-config.py",
            "/run/xbits/config-root/zeek-plugin.conf:/etc/xbits/zeek-plugin.conf:ro",
            "XBITS_GATEWAY_UID",
            "gateway_uid=1000",
            "XBITS_NDPI_BINARY_SHA256",
            "XBITS_NDPI_CONFIG_SHA256",
            "XBITS_EXPORTER_BINARY_SHA256",
            "XBITS_EXPORTER_CONFIG_SHA256",
        ):
            self.assertIn(required, self.docs)

    def test_workflow_packages_the_zeek_config_renderer(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "cp deploy/render-zeek-config.py dist/artifact/render-zeek-config.py",
            workflow,
        )
        self.assertIn(
            "poc/capture-gateway/dist/artifact/render-zeek-config.py",
            workflow,
        )

    def test_compose_config_renders_gateway_uid_1000_and_zeek_mount(self) -> None:
        if shutil.which("docker") is None:
            self.skipTest("docker CLI is required for docker compose config rendering")
        version = subprocess.run(
            ["docker", "compose", "version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if version.returncode != 0:
            self.skipTest("docker compose plugin is required for config rendering")

        env = os.environ.copy()
        for name in (
            "XBITS_GATEWAY_UID",
            "CAPTURE_IFACE",
            "XBITS_SURICATA_UID",
            "XBITS_ZEEK_UID",
            "XBITS_NDPI_UID",
        ):
            env.pop(name, None)
        env.update(
            {
                "SURICATA_IMAGE": "xbits-suricata:8.0.8",
                "ZEEK_IMAGE": "xbits-zeek:9.0.2",
                "NDPI_IMAGE": "xbits-ndpi:6.0.0",
                "XBITS_XBITS_GID": "1000",
                "XBITS_IO_SURICATA_GID": "1001",
                "XBITS_IO_ZEEK_GID": "1002",
                "XBITS_IO_NDPI_GID": "1003",
                "XBITS_NDPI_BINARY_SHA256": "1" * 64,
                "XBITS_NDPI_CONFIG_SHA256": "2" * 64,
                "XBITS_EXPORTER_BINARY_SHA256": "3" * 64,
                "XBITS_EXPORTER_CONFIG_SHA256": "4" * 64,
                "XBITS_LICENSE_SHA256": "5" * 64,
            }
        )
        rendered = subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE), "config", "--format", "json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, rendered.returncode, rendered.stderr)
        config = json.loads(rendered.stdout)

        ndpi_command = " ".join(str(part) for part in config["services"]["ndpi"]["command"])
        self.assertIn('--gateway-uid "1000"', ndpi_command)
        zeek_volumes = config["services"]["zeek"]["volumes"]
        matching = [
            volume
            for volume in zeek_volumes
            if volume.get("target") == "/etc/xbits/zeek-plugin.conf"
        ]
        self.assertEqual(1, len(matching))
        volume = matching[0]
        self.assertEqual("bind", volume.get("type"))
        self.assertEqual("/run/xbits/config-root/zeek-plugin.conf", volume.get("source"))
        self.assertIs(True, volume.get("read_only"))


if __name__ == "__main__":
    unittest.main()
