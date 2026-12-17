"""Functional tests for the read-only deployment preflight (B1/B4/R2/R3/R5).

The script is the fail-closed gate behind the units' ExecStartPre, so it is
exercised with real files and a fake docker/connector binary instead of the
real /etc and /var layout. Covered: missing/legacy state, registration schema
and identity (R2), compose interpolation through --env-file (R3), group
existence only (R5), engines.env root:root 0600 (ops review) and the rejection
of XBITS_PREFLIGHT_SKIP_* bypass variables.
"""
from __future__ import annotations

import grp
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
OWNED_GROUP = grp.getgrgid(os.getgid()).gr_name
REGISTRATION_SCHEMA = "xbits.local-state.registration.v1"
TAGS = {
    "suricata": "xbits-suricata:8.0.8",
    "zeek": "xbits-zeek:9.0.2",
    "ndpi": "xbits-ndpi:6.0.0",
}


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
        self.bin_dir = self.root / "fakebin"
        self.bin_dir.mkdir()
        self.docker_log = self.root / "docker.log"
        self.docker_ids = self.root / "docker-ids.txt"
        self.env = {
            "PATH": f"{self.bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "XBITS_PREFLIGHT_UID": str(UID),
            "XBITS_PREFLIGHT_ROOT_UID": str(UID),
            "XBITS_PREFLIGHT_GROUPS": OWNED_GROUP,
            "XBITS_TEST_DOCKER_LOG": str(self.docker_log),
            "XBITS_TEST_DOCKER_IDS": str(self.docker_ids),
        }
        self.env.update(self.engines_manifest_files())

    def tearDown(self) -> None:
        self._temp.cleanup()

    # --- helpers ---------------------------------------------------------
    def engines_manifest_files(self) -> dict[str, str]:
        manifest = {"local_only": True, "images": []}
        ids = []
        for engine, tag in TAGS.items():
            image_id = f"sha256:{engine}-approved"
            manifest["images"].append(
                {"engine": engine, "tags": {tag: image_id}, "image_id": image_id}
            )
            ids.append(f"{tag}={image_id}")
        manifest_path = write_file(
            self.root / "manifest" / "engine-images.json",
            json.dumps(manifest, indent=2),
            0o644,
        )
        self.docker_ids.write_text("\n".join(ids) + "\n", encoding="utf-8")
        fake = self.bin_dir / "docker"
        fake.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$XBITS_TEST_DOCKER_LOG"\n'
            'case "$1" in\n'
            "  compose)\n"
            '    case "$*" in *--env-file*) exit "${DOCKER_FAKE_COMPOSE_RC:-0}";;\n'
            '    *) echo "fake docker: compose without --env-file" >&2; exit 9;;\n'
            "    esac;;\n"
            "  image)\n"
            '    tag="$5"\n'
            '    id=$(sed -n "s/^$tag=//p" "$XBITS_TEST_DOCKER_IDS" | head -n 1)\n'
            '    [ -n "$id" ] || exit 1\n'
            '    printf "%s\\n" "$id"\n'
            "    exit 0;;\n"
            "esac\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
        return {"XBITS_PREFLIGHT_IMAGE_MANIFEST": str(manifest_path)}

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
        self.assertIn("group", result.stdout)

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

    def test_capture_fails_when_a_socket_group_is_missing(self) -> None:
        result = self.run_preflight(
            "--capture",
            XBITS_PREFLIGHT_GROUPS="xbits-missing-group-r5",
            **self.capture_fixture(),
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("group xbits-missing-group-r5 is missing", result.stderr)

    # --- connector -------------------------------------------------------
    def connector_config(self) -> Path:
        return write_file(
            self.root / "etc" / "connector.json",
            json.dumps(
                {
                    "probe_id": "probe-r2-01",
                    "iface": "poc1",
                    "gateway_instance_id": "gateway-01",
                    "state_root": str(self.root / "state" / "connector"),
                    "epoch_high_water_root": str(self.root / "state" / "epoch"),
                }
            ),
        )

    def registration_payload(self, **overrides: object) -> dict[str, object]:
        payload = {
            "schema": REGISTRATION_SCHEMA,
            "probe_id": "probe-r2-01",
            "iface": "poc1",
            "gateway_instance_id": "gateway-01",
            "last_epoch": 1,
            "registered_at": "2026-12-17T00:00:00.000000Z",
        }
        payload.update(overrides)
        return payload

    def connector_fixture(self, registration: dict[str, object] | None = None) -> dict[str, str]:
        state_root = make_dir(self.root / "state" / "connector", 0o700)
        make_dir(self.root / "state" / "epoch", 0o700)
        write_file(
            state_root / "registration.json",
            json.dumps(registration if registration is not None else self.registration_payload())
            + "\n",
            0o600,
        )
        fake = self.bin_dir / "connector"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)
        return {
            "XBITS_PREFLIGHT_CONNECTOR_BIN": str(fake),
            "XBITS_PREFLIGHT_CONNECTOR_CONFIG": str(self.connector_config()),
            "XBITS_PREFLIGHT_LEGACY_MARKER": str(self.root / "legacy.marker"),
        }

    def test_connector_passes_with_valid_registration(self) -> None:
        result = self.run_preflight("--connector", **self.connector_fixture())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("connector registration valid", result.stdout)
        self.assertIn("legacy marker", result.stdout)

    def test_connector_fails_on_empty_registration_object(self) -> None:
        result = self.run_preflight("--connector", **self.connector_fixture({}))
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)
        self.assertIn("schema", result.stderr)

    def test_connector_fails_on_registration_identity_mismatch(self) -> None:
        result = self.run_preflight(
            "--connector",
            **self.connector_fixture(self.registration_payload(probe_id="probe-other")),
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match", result.stderr)

    def test_connector_fails_when_last_epoch_is_invalid(self) -> None:
        result = self.run_preflight(
            "--connector",
            **self.connector_fixture(self.registration_payload(last_epoch=0)),
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("last_epoch", result.stderr)

    def test_connector_fails_when_registration_is_missing(self) -> None:
        fixture = self.connector_fixture()
        (Path(fixture["XBITS_PREFLIGHT_CONNECTOR_CONFIG"]).parent / "unused").exists()
        (self.root / "state" / "connector" / "registration.json").unlink()
        result = self.run_preflight("--connector", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_when_legacy_marker_still_exists(self) -> None:
        fixture = self.connector_fixture()
        write_file(Path(fixture["XBITS_PREFLIGHT_LEGACY_MARKER"]))
        result = self.run_preflight("--connector", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy marker", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_on_wrong_state_root_mode(self) -> None:
        fixture = self.connector_fixture()
        (self.root / "state" / "connector").chmod(0o755)
        result = self.run_preflight("--connector", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 700", result.stderr)

    def test_connector_fails_on_wrong_connector_env_mode(self) -> None:
        fixture = self.connector_fixture()
        env_file = write_file(self.root / "etc" / "connector.env", "X=y\n", 0o644)
        result = self.run_preflight(
            "--connector", XBITS_PREFLIGHT_CONNECTOR_ENV=str(env_file), **fixture
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 600", result.stderr)

    # --- engines ---------------------------------------------------------
    def engines_env(self, **overrides: str) -> Path:
        values = {
            "SURICATA_IMAGE": TAGS["suricata"],
            "ZEEK_IMAGE": TAGS["zeek"],
            "NDPI_IMAGE": TAGS["ndpi"],
            "XBITS_XBITS_GID": "987",
            "XBITS_IO_SURICATA_GID": "985",
            "XBITS_IO_ZEEK_GID": "984",
            "XBITS_IO_NDPI_GID": "983",
            "XBITS_NDPI_BINARY_SHA256": "a" * 64,
            "XBITS_NDPI_CONFIG_SHA256": "b" * 64,
            "XBITS_EXPORTER_BINARY_SHA256": "c" * 64,
            "XBITS_EXPORTER_CONFIG_SHA256": "d" * 64,
            "XBITS_LICENSE_SHA256": "e" * 64,
            "XBITS_PROBE_ID": "probe-r2-01",
            "XBITS_CAPTURE_POINT_ID": "cp-r2-01",
        }
        values.update(overrides)
        body = "\n".join(f"{key}={value}" for key, value in values.items()) + "\n"
        return write_file(self.root / "etc" / "engines.env", body, 0o600)

    def engines_fixture(self, env_file: Path | None = None) -> dict[str, str]:
        return {
            "XBITS_PREFLIGHT_COMPOSE": str(
                write_file(self.root / "compose" / "docker-compose.engines.yml", "services: {}\n")
            ),
            "XBITS_PREFLIGHT_RENDERER": str(
                write_file(self.root / "render-zeek-config.py", "")
            ),
            "XBITS_PREFLIGHT_ENGINES_ENV": str(env_file or self.engines_env()),
        }

    def test_engines_passes_with_complete_env_and_matching_images(self) -> None:
        result = self.run_preflight("--engines", **self.engines_fixture())
        self.assertEqual(0, result.returncode, result.stderr)
        for needle in (
            "engines env",
            "engines.env SURICATA_IMAGE is set",
            "id matches the approved manifest",
            "docker compose config parses",
        ):
            self.assertIn(needle, result.stdout)
        log = self.docker_log.read_text(encoding="utf-8")
        self.assertIn("--env-file", log)
        self.assertIn("config -q", log)

    def test_engines_fails_when_env_is_writable(self) -> None:
        env_file = self.engines_env()
        env_file.chmod(0o666)
        result = self.run_preflight("--engines", **self.engines_fixture(env_file))
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 600", result.stderr)

    def test_engines_fails_when_env_owner_is_not_root(self) -> None:
        result = self.run_preflight(
            "--engines",
            XBITS_PREFLIGHT_ROOT_UID=str(UID + 1),
            **self.engines_fixture(),
        )
        self.assertEqual(1, result.returncode)
        self.assertIn(f"expected mode 600 uid {UID + 1}", result.stderr)

    def test_engines_fails_when_a_manifest_value_is_empty(self) -> None:
        env_file = self.engines_env(SURICATA_IMAGE="")
        result = self.run_preflight("--engines", **self.engines_fixture(env_file))
        self.assertEqual(1, result.returncode)
        self.assertIn("SURICATA_IMAGE is empty or missing", result.stderr)

    def test_engines_fails_when_image_id_differs_from_manifest(self) -> None:
        self.docker_ids.write_text(
            "\n".join(
                f"{tag}=sha256:unexpected" if engine == "zeek" else f"{tag}=sha256:{engine}-approved"
                for engine, tag in TAGS.items()
            )
            + "\n",
            encoding="utf-8",
        )
        result = self.run_preflight("--engines", **self.engines_fixture())
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match the approved manifest", result.stderr)

    def test_engines_fails_when_tag_is_not_in_the_manifest(self) -> None:
        env_file = self.engines_env(NDPI_IMAGE="xbits-ndpi:9.9.9")
        result = self.run_preflight("--engines", **self.engines_fixture(env_file))
        self.assertEqual(1, result.returncode)
        self.assertIn("no approved entry", result.stderr)

    def test_engines_fails_when_compose_config_fails(self) -> None:
        result = self.run_preflight(
            "--engines", DOCKER_FAKE_COMPOSE_RC="1", **self.engines_fixture()
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("docker compose", result.stderr)

    def test_engines_fails_when_env_file_declares_a_skip_variable(self) -> None:
        env_file = self.engines_env(XBITS_PREFLIGHT_SKIP_COMPOSE="1")
        result = self.run_preflight("--engines", **self.engines_fixture(env_file))
        self.assertEqual(1, result.returncode)
        self.assertIn("bypass variable", result.stderr)

    def test_fails_when_process_env_carries_a_skip_variable(self) -> None:
        # systemd loads EnvironmentFile into the preflight process, so a skip
        # variable that reaches the process environment must fail closed too.
        result = self.run_preflight(
            "--engines", XBITS_PREFLIGHT_SKIP_COMPOSE="1", **self.engines_fixture()
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("skip/bypass variables are not supported", result.stderr)

    def test_engines_fails_when_engines_env_is_missing(self) -> None:
        fixture = self.engines_fixture()
        Path(fixture["XBITS_PREFLIGHT_ENGINES_ENV"]).unlink()
        result = self.run_preflight("--engines", **fixture)
        self.assertEqual(1, result.returncode)
        self.assertIn("engines.env", result.stderr)

    # --- misc ------------------------------------------------------------
    def test_bad_mode_is_rejected(self) -> None:
        result = self.run_preflight("--nonsense")
        self.assertEqual(2, result.returncode)
        self.assertIn("usage", result.stderr)

    def test_all_fails_when_one_component_fails(self) -> None:
        env = dict(self.env)
        env.update(self.capture_fixture())
        env.update(self.engines_fixture())
        env.update(self.connector_fixture())
        (self.root / "state" / "connector" / "registration.json").unlink()
        result = subprocess.run(
            ["sh", str(SCRIPT), "--all"], capture_output=True, text=True, env=env, check=False
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)

    def test_script_is_executable(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR, SCRIPT)


if __name__ == "__main__":
    unittest.main()
