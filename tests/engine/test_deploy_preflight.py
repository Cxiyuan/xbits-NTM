"""Functional tests for the read-only deployment preflight (B1/B4).

The script is the fail-closed gate behind the units' ExecStartPre, so it is
exercised with temporary fixtures instead of the real /etc and /var layout: a
missing registration sidecar, a legacy /etc/xbits marker, wrong modes and an
incomplete engines.env must all exit non-zero with an actionable message.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "poc" / "capture-gateway" / "deploy" / "xbits-deploy-preflight.sh"
UID = os.getuid()


def write_file(path: Path, content: str = "x\n", mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)
    return path


def make_dir(path: Path, mode: int) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(mode)
    return path


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "XBITS_PREFLIGHT_UID": str(UID),
            "XBITS_PREFLIGHT_SKIP_GROUPS": "1",
            "XBITS_PREFLIGHT_SKIP_CHECK_CONFIG": "1",
            "XBITS_PREFLIGHT_SKIP_COMPOSE": "1",
        }

    def tearDown(self) -> None:
        self._temp.cleanup()

    def run_preflight(self, mode: str, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        env.update(overrides)
        return subprocess.run(
            ["sh", str(SCRIPT), mode],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    # --- capture ---------------------------------------------------------
    def capture_fixture(self) -> dict[str, str]:
        return {
            "XBITS_PREFLIGHT_CAPTURE_BIN": str(
                write_file(self.root / "bin" / "capture-gateway", mode=0o755)
            ),
            "XBITS_PREFLIGHT_CAPTURE_CONFIG": str(
                write_file(self.root / "etc" / "capture.json", "{}")
            ),
            "XBITS_PREFLIGHT_SURICATA_CONFIG": str(
                write_file(self.root / "etc" / "suricata.yaml", "outputs: []\n")
            ),
            "XBITS_PREFLIGHT_RENDERER": str(
                write_file(self.root / "render-zeek-config.py", "")
            ),
            "XBITS_PREFLIGHT_CAPTURE_STATE": str(
                make_dir(self.root / "state" / "capture", 0o700)
            ),
        }

    def test_capture_passes_with_complete_new_layout(self) -> None:
        result = self.run_preflight("--capture", **self.capture_fixture())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("preflight ok", result.stdout)

    def test_capture_fails_when_new_layout_binary_is_missing(self) -> None:
        fixture = self.capture_fixture()
        Path(fixture["XBITS_PREFLIGHT_CAPTURE_BIN"]).unlink()
        result = self.run_preflight("--capture", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("FAIL", result.stderr)
        self.assertIn("capture-gateway", result.stderr)

    def test_capture_fails_when_config_keeps_a_legacy_path(self) -> None:
        fixture = self.capture_fixture()
        Path(fixture["XBITS_PREFLIGHT_CAPTURE_CONFIG"]).write_text(
            '{"recording": {"directory": "/var/lib/xbits-ntm/state-acc"}}\n',
            encoding="utf-8",
        )
        result = self.run_preflight("--capture", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy path", result.stderr)

    def test_capture_fails_on_wrong_state_mode(self) -> None:
        fixture = self.capture_fixture()
        Path(fixture["XBITS_PREFLIGHT_CAPTURE_STATE"]).chmod(0o755)
        result = self.run_preflight("--capture", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 700", result.stderr)

    # --- connector -------------------------------------------------------
    def connector_fixture(self) -> tuple[dict[str, str], Path, Path]:
        state_root = make_dir(self.root / "state" / "connector", 0o700)
        epoch_root = make_dir(self.root / "state" / "epoch", 0o700)
        write_file(state_root / "registration.json", "{}\n", mode=0o600)
        overrides = {
            "XBITS_PREFLIGHT_CONNECTOR_BIN": str(
                write_file(self.root / "bin" / "connector", mode=0o755)
            ),
            "XBITS_PREFLIGHT_CONNECTOR_CONFIG": str(
                write_file(self.root / "etc" / "connector.json", "{}")
            ),
            "XBITS_PREFLIGHT_STATE_ROOT": str(state_root),
            "XBITS_PREFLIGHT_EPOCH_ROOT": str(epoch_root),
            "XBITS_PREFLIGHT_LEGACY_MARKER": str(self.root / "legacy.marker"),
        }
        return overrides, state_root, epoch_root

    def test_connector_passes_with_registration_and_no_legacy_marker(self) -> None:
        overrides, _state, _epoch = self.connector_fixture()
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("legacy marker", result.stdout)

    def test_connector_fails_when_registration_is_missing(self) -> None:
        overrides, state_root, _epoch = self.connector_fixture()
        (state_root / "registration.json").unlink()
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_when_legacy_marker_still_exists(self) -> None:
        overrides, _state, _epoch = self.connector_fixture()
        write_file(Path(overrides["XBITS_PREFLIGHT_LEGACY_MARKER"]))
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy marker", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_when_config_keeps_a_legacy_path(self) -> None:
        overrides, _state, _epoch = self.connector_fixture()
        Path(overrides["XBITS_PREFLIGHT_CONNECTOR_CONFIG"]).write_text(
            '{"sideband_socket": "/etc/xbits/capture-attest.sock"}\n', encoding="utf-8"
        )
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy path", result.stderr)

    def test_connector_fails_on_wrong_state_root_mode(self) -> None:
        overrides, state_root, _epoch = self.connector_fixture()
        state_root.chmod(0o755)
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 700", result.stderr)

    def test_connector_reads_state_root_from_the_config(self) -> None:
        overrides, state_root, epoch_root = self.connector_fixture()
        config = Path(overrides["XBITS_PREFLIGHT_CONNECTOR_CONFIG"])
        config.write_text(
            json.dumps(
                {"state_root": str(state_root), "epoch_high_water_root": str(epoch_root)}
            ),
            encoding="utf-8",
        )
        overrides.pop("XBITS_PREFLIGHT_STATE_ROOT")
        overrides.pop("XBITS_PREFLIGHT_EPOCH_ROOT")
        result = self.run_preflight("--connector", **overrides)
        self.assertEqual(0, result.returncode, result.stderr)

    # --- engines ---------------------------------------------------------
    def engines_manifest(self, complete: bool = True) -> str:
        keys = (
            "SURICATA_IMAGE ZEEK_IMAGE NDPI_IMAGE XBITS_XBITS_GID "
            "XBITS_IO_SURICATA_GID XBITS_IO_ZEEK_GID XBITS_IO_NDPI_GID "
            "XBITS_NDPI_BINARY_SHA256 XBITS_NDPI_CONFIG_SHA256 "
            "XBITS_EXPORTER_BINARY_SHA256 XBITS_EXPORTER_CONFIG_SHA256 "
            "XBITS_LICENSE_SHA256 XBITS_PROBE_ID XBITS_CAPTURE_POINT_ID"
        ).split()
        lines = ["# engines.env fixture"]
        for key in keys:
            value = f"value-{key}" if complete else ""
            lines.append(f"{key}={value}")
        return "\n".join(lines) + "\n"

    def engines_fixture(self, complete: bool = True) -> dict[str, str]:
        return {
            "XBITS_PREFLIGHT_COMPOSE": str(
                write_file(self.root / "compose" / "docker-compose.engines.yml", "services: {}\n")
            ),
            "XBITS_PREFLIGHT_RENDERER": str(
                write_file(self.root / "render-zeek-config.py", "")
            ),
            "XBITS_PREFLIGHT_ENGINES_ENV": str(
                write_file(self.root / "etc" / "engines.env", self.engines_manifest(complete), mode=0o600)
            ),
        }

    def test_engines_passes_with_complete_env(self) -> None:
        result = self.run_preflight("--engines", **self.engines_fixture())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("engines.env SURICATA_IMAGE is set", result.stdout)

    def test_engines_fails_when_a_manifest_value_is_empty(self) -> None:
        result = self.run_preflight("--engines", **self.engines_fixture(complete=False))
        self.assertEqual(1, result.returncode)
        self.assertIn("SURICATA_IMAGE is empty or missing", result.stderr)

    def test_engines_fails_when_engines_env_is_missing(self) -> None:
        overrides = self.engines_fixture()
        Path(overrides["XBITS_PREFLIGHT_ENGINES_ENV"]).unlink()
        result = self.run_preflight("--engines", **overrides)
        self.assertEqual(1, result.returncode)
        self.assertIn("engines.env", result.stderr)

    def test_bad_mode_is_rejected(self) -> None:
        result = self.run_preflight("--nonsense")
        self.assertEqual(2, result.returncode)
        self.assertIn("usage", result.stderr)

    def test_all_fails_when_one_component_fails(self) -> None:
        env = dict(self.env)
        env.update(self.capture_fixture())
        env.update(self.engines_fixture())
        overrides, state_root, _epoch = self.connector_fixture()
        (state_root / "registration.json").unlink()
        env.update(overrides)
        result = subprocess.run(
            ["sh", str(SCRIPT), "--all"], capture_output=True, text=True, env=env, check=False
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)

    def test_script_is_executable(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR, SCRIPT)


if __name__ == "__main__":
    unittest.main()
