"""Functional tests for the read-only deployment preflight.

The script is the fail-closed gate behind the units' ExecStartPre. Its
validation roots are fixed in production; the tests use the explicit
command-line test entry (--test-root/--test-uid/--test-gid/--test-groups/
--test-group-name/--test-docker) and never an environment override, because the
units load EnvironmentFile as root and an env file must not be able to change
what is validated.

Covered: capture/connector/engines state, registration schema and identity
(R2), --env-file compose interpolation (R3), group existence only (R5),
root:root 0600 env files with mode/uid/gid negatives, static /etc config
permissions (N1), the state-parent check (B3), the root-owned Zeek config dir
(N2), the DB plugin image (R6-DB), rejection of any XBITS_PREFLIGHT_* injection
from the process environment or an env file, and NB-1b: the "KEY: value" form
docker compose --env-file accepts (but systemd does not) fails closed, and the
resolved compose images/uids/gids/interface/provenance values must equal the
certified engines.env.
"""
from __future__ import annotations

import copy
import grp
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "poc" / "capture-gateway" / "deploy" / "xbits-deploy-preflight.sh"
COMPOSE = ROOT / "poc" / "capture-gateway" / "deploy" / "docker-compose.engines.yml"
COMPOSE_DOUBLE = r'''
"""Minimal ``docker compose config --format json`` double for the preflight tests.

The preflight tests drive xbits-deploy-preflight.sh through ``--test-docker`` so
the checks stay hermetic: no daemon, no images, no containers. NB-1b compares
the *resolved* compose services against the certified engines.env, so the fake
docker has to render the real compose file the way `docker compose --env-file`
does for the forms the gate cares about:

* ``KEY=value`` and ``KEY: value`` both set a variable (a later line wins),
* leading whitespace and an optional ``export `` prefix are ignored,
* surrounding quotes are stripped from the value,
* ``${VAR:?message}``, ``${VAR:-default}``, ``${VAR+alt}``, ``${VAR}`` and
  ``$VAR`` are interpolated from that file only.

Only the fields the preflight inspects are projected (image, entrypoint,
command, environment, group_add); everything else is dropped. The renderer is
test tooling, never installed on a probe.
"""
from __future__ import annotations

import json
import re
import sys

import yaml

ASSIGNMENT = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*([:=])(.*)$")
VARIABLE = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?([-+?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
PROJECTED = ("image", "entrypoint", "command", "environment", "group_add")


def parse_args(argv: list[str]) -> tuple[str | None, str | None, bool]:
    env_file = None
    compose = None
    as_json = False
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--env-file":
            env_file = argv[index + 1]
            index += 2
            continue
        if arg in ("-f", "--file"):
            compose = argv[index + 1]
            index += 2
            continue
        if arg == "--format":
            as_json = argv[index + 1] == "json"
            index += 2
            continue
        index += 1
    return env_file, compose, as_json


def load_env(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle.read().splitlines():
            match = ASSIGNMENT.match(line)
            if not match:
                continue
            value = match.group(3).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[match.group(1)] = value
    return values


def substitute(value: object, values: dict[str, str]) -> object:
    if not isinstance(value, str):
        return value

    def replace(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(4)
        if match.group(4):
            return values.get(key, "")
        operator = match.group(2)
        argument = match.group(3) or ""
        present = key in values
        if operator == "?":
            if not values.get(key):
                raise SystemExit(
                    f"required variable {key} is missing a value: {argument}"
                )
            return values[key]
        if operator == "-":
            return values.get(key) or argument
        if operator == "+":
            return argument if present else ""
        return values.get(key, "")

    return VARIABLE.sub(replace, value)


def walk(node: object, values: dict[str, str]) -> object:
    if isinstance(node, dict):
        return {key: walk(item, values) for key, item in node.items()}
    if isinstance(node, list):
        return [walk(item, values) for item in node]
    return substitute(node, values)


def main(argv: list[str]) -> int:
    env_file, compose, as_json = parse_args(argv)
    if env_file is None or compose is None:
        print("fake compose: --env-file and -f are required", file=sys.stderr)
        return 9
    values = load_env(env_file)
    with open(compose, "r", encoding="utf-8") as handle:
        document = yaml.safe_load(handle) or {}
    if not as_json:
        return 0
    services: dict[str, dict[str, object]] = {}
    for name, service in (document.get("services") or {}).items():
        if not isinstance(service, dict):
            continue
        resolved = walk(service, values)
        services[str(name)] = {
            field: resolved[field] for field in PROJECTED if field in resolved
        }
    print(json.dumps({"services": services}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
UID = os.getuid()
GID = os.getgid()
GROUP = grp.getgrgid(GID).gr_name
EXPECTED_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
REGISTRATION_SCHEMA = "xbits.local-state.registration.v1"
DB_TAG = "xbits-zeek-db:" + "a" * 40
SHARED_ZEEK_ID = "sha256:" + "5" * 64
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
        self.docker_log = self.root / "docker.log"
        self.docker_ids = self.root / "docker-ids.txt"

        self.capture_bin = self.root / "opt/xbits-ntm/capture-gateway/bin/capture-gateway"
        self.compose = self.root / "opt/xbits-ntm/capture-gateway/docker-compose.engines.yml"
        self.renderer = self.root / "opt/xbits-ntm/capture-gateway/render-zeek-config.py"
        self.manifest = self.root / "opt/xbits-ntm/capture-gateway/engine-images.json"
        self.connector_bin = (
            self.root / "opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway"
        )
        self.etc = self.root / "etc/xbits-ntm"
        self.capture_dir = self.etc / "capture-gateway"
        self.connector_dir = self.etc / "connector-gateway"
        self.capture_config = self.capture_dir / "config.json"
        self.capture_env = self.capture_dir / "capture-gateway.env"
        self.engines_env = self.capture_dir / "engines.env"
        self.connector_config = self.connector_dir / "config.json"
        self.connector_env = self.connector_dir / "connector-gateway.env"
        self.suricata = self.root / "etc/suricata/suricata.yaml"
        self.state_parent = self.root / "var/lib/xbits-ntm"
        self.settings_ip_dir = self.state_parent / "platform-trust-settings"
        self.capture_state = self.state_parent / "capture-gateway"
        self.connector_state = self.state_parent / "connector-gateway-state"
        self.epoch_root = self.state_parent / "connector-gateway-epoch"
        self.config_root = self.root / "run/xbits/config-root"
        self.legacy = self.root / "etc/xbits/gateway-config.json.state-initialized"
        self.docker = self.root / "testbin/docker"

        # Static /etc layout: dirs 0750 root:<config group>, config 0640.
        make_dir(self.etc, 0o750)
        make_dir(self.capture_dir, 0o750)
        make_dir(self.connector_dir, 0o750)
        write_file(self.capture_config, "{}\n", 0o640)
        write_file(self.connector_config, json.dumps(self.connector_config_body()), 0o640)
        # State parent must stay root-owned 0755 (B3); leaves are 0700.
        make_dir(self.state_parent, 0o755)
        make_dir(self.settings_ip_dir, 0o750)
        make_dir(self.capture_state, 0o700)
        make_dir(self.connector_state, 0o700)
        make_dir(self.epoch_root, 0o700)
        write_file(self.connector_state / "registration.json", json.dumps(self.registration()) + "\n", 0o600)
        # Root-owned runtime dir for the rendered Zeek config (N2).
        make_dir(self.config_root, 0o755)
        # Binaries and assets.
        write_file(self.capture_bin, "#!/bin/sh\nexit 0\n", 0o755)
        # The real compose contract: the preflight compares the resolved services
        # (NB-1b) and the fake docker renders this file, so the fixture must be
        # the shipped one, not a stub.
        write_file(self.compose, COMPOSE.read_text(encoding="utf-8"), 0o644)
        write_file(self.renderer, "", 0o644)
        write_file(
            self.connector_bin,
            "#!/bin/sh\nexit 0\n",
            0o755,
        )
        write_file(self.suricata, "outputs: []\n", 0o644)
        write_file(
            self.engines_env,
            "\n".join(f"{key}={value}" for key, value in self.engines_values().items()) + "\n",
            0o600,
        )
        self.write_manifest()
        self.compose_double = self.root / "testbin/compose-double.py"
        write_file(self.compose_double, COMPOSE_DOUBLE, 0o644)
        fake = self.docker
        write_file(
            fake,
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$XBITS_TEST_DOCKER_LOG"\n'
            'case "$1" in\n'
            "  compose)\n"
            '    case "$*" in *--env-file*) ;;\n'
            '    *) echo "fake docker: compose without --env-file" >&2; exit 9;;\n'
            "    esac\n"
            '    [ "${DOCKER_FAKE_COMPOSE_RC:-0}" = "0" ] || exit "${DOCKER_FAKE_COMPOSE_RC}"\n'
            '    if [ -n "${XBITS_TEST_COMPOSE_JSON:-}" ]; then\n'
            '      /bin/cat "$XBITS_TEST_COMPOSE_JSON"\n'
            "      exit 0\n"
            "    fi\n"
            f'    exec python3 -B "{self.compose_double}" "$@";;\n'
            "  image)\n"
            '    tag="$5"\n'
            '    id=$(sed -n "s/^$tag=//p" "$XBITS_TEST_DOCKER_IDS" | head -n 1)\n'
            '    [ -n "$id" ] || exit 1\n'
            '    printf "%s\\n" "$id"\n'
            "    exit 0;;\n"
            "esac\n"
            "exit 1\n",
            0o755,
        )

    def tearDown(self) -> None:
        self._temp.cleanup()

    # --- fixtures --------------------------------------------------------
    def connector_config_body(self, **overrides: object) -> dict[str, object]:
        body = {
            "probe_id": "probe-r2-01",
            "iface": "poc1",
            "gateway_instance_id": "gateway-01",
            "state_root": str(self.connector_state),
            "epoch_high_water_root": str(self.epoch_root),
            "sideband_uid": 1000,
            "bindings": [
                {
                    "source_id": "suricata-alert",
                    "engine": "suricata",
                    "instance_id": "01",
                    "stream": "alert",
                    "peer_uid": 1001,
                }
            ],
        }
        body.update(overrides)
        return body

    def registration(self, **overrides: object) -> dict[str, object]:
        body = {
            "schema": REGISTRATION_SCHEMA,
            "probe_id": "probe-r2-01",
            "iface": "poc1",
            "gateway_instance_id": "gateway-01",
            "last_epoch": 1,
            "registered_at": "2026-12-17T00:00:00.000000Z",
        }
        body.update(overrides)
        return body

    def engines_values(self, **overrides: str) -> dict[str, str]:
        values = {
            "SURICATA_IMAGE": TAGS["suricata"],
            "ZEEK_IMAGE": TAGS["zeek"],
            "NDPI_IMAGE": TAGS["ndpi"],
            "DB_PLUGIN_IMAGE": DB_TAG,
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
        return values

    def write_manifest(
        self,
        *,
        include_db: bool = True,
        db_registered: bool = True,
        db_id: str = SHARED_ZEEK_ID,
    ) -> None:
        images = []
        ids = []
        for engine, tag in TAGS.items():
            image_id = (
                SHARED_ZEEK_ID
                if engine == "zeek"
                else f"sha256:{engine}-approved"
            )
            images.append({"engine": engine, "tags": {tag: image_id}, "image_id": image_id})
            ids.append(f"{tag}={image_id}")
        if include_db:
            if db_registered:
                images.append(
                    {
                        "engine": "db_plugin",
                        "image": DB_TAG,
                        "tags": {DB_TAG: db_id},
                        "image_id": db_id,
                    }
                )
                ids.append(f"{DB_TAG}={db_id}")
            else:
                images.append(
                    {
                        "engine": "db_plugin",
                        "image": None,
                        "tags": {},
                        "image_id": None,
                        "pending_actions_build": True,
                    }
                )
        write_file(self.manifest, json.dumps({"local_only": True, "images": images}, indent=2))
        write_file(self.docker_ids, "\n".join(ids) + "\n", 0o644)

    def write_aggregate_manifest(self, *, db_id: str = SHARED_ZEEK_ID) -> None:
        source_images = []
        final_images = []
        aggregate_preflight_images = []
        ids = []
        engine_ids = {
            "suricata": "sha256:" + "6" * 64,
            "zeek": SHARED_ZEEK_ID,
            "ndpi": "sha256:" + "7" * 64,
        }
        for engine, tag in TAGS.items():
            image_id = engine_ids[engine]
            source_image = {
                "engine": engine,
                "version": {
                    "suricata": "8.0.8",
                    "zeek": "9.0.2",
                    "ndpi": "6.0.0",
                }[engine],
                "image": {
                    "tag": tag,
                    "image_id": image_id,
                    "manifest_digest": "sha256:" + "1" * 64,
                    "config_digest": "sha256:" + "2" * 64,
                    "oci_index_digest": "sha256:" + "3" * 64,
                },
            }
            source_images.append(source_image)
            final_images.append(
                {
                    "engine": engine,
                    "version": source_image["version"],
                    "image": source_image["image"]["tag"],
                    "image_id": source_image["image"]["image_id"],
                    "manifest_digest": source_image["image"]["manifest_digest"],
                    "config_digest": source_image["image"]["config_digest"],
                    "oci_index_digest": source_image["image"]["oci_index_digest"],
                }
            )
            aggregate_preflight_images.append(
                {
                    "engine": engine,
                    "version": source_image["version"],
                    "image": source_image["image"]["tag"],
                    "image_id": source_image["image"]["image_id"],
                    "manifest_digest": source_image["image"]["manifest_digest"],
                    "config_digest": source_image["image"]["config_digest"],
                    "oci_index_digest": source_image["image"]["oci_index_digest"],
                }
            )
            ids.append(f"{tag}={image_id}")
        final_images.append(
            {
                "engine": "db_plugin",
                "version": "9.0.2",
                "delivery_eligible": True,
                "image": DB_TAG,
                "image_id": db_id,
                "tags": {DB_TAG: db_id},
                "source_commit": "a" * 40,
                "source_tree": "b" * 40,
                "build": {
                    "source": "github_actions",
                    "workflow": ".github/workflows/db-plugin-image.yml",
                    "head_sha": "a" * 40,
                    "run_id": "456",
                    "artifact_id": "789",
                    "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/456",
                    "artifact_name": "xbits-zeek-db-image-" + "a" * 40,
                    "artifact_digest": "sha256:" + "c" * 64,
                    "archive_name": "xbits-zeek-db-" + "a" * 40 + ".docker.tar.zst",
                    "archive_sha256": "d" * 64,
                    "image_release_sha256": "e" * 64,
                    "runtime_manifest_sha256": "f" * 64,
                    "packages_manifest_sha256": "1" * 64,
                },
            }
        )
        ids.append(f"{DB_TAG}={db_id}")
        source_document = {
            "schema_version": 1,
            "status": "pass",
            "local_only": False,
            "evidence_source": "github_actions",
            "head_sha": "a" * 40,
            "run_id": "123",
            "run_attempt": 1,
            "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
            "images": source_images,
        }
        source_bytes = (json.dumps(source_document, indent=2) + "\n").encode("utf-8")
        source_sha256 = hashlib.sha256(source_bytes).hexdigest()
        aggregate_engine_document = {
            "schema_version": 1,
            "status": "pass",
            "local_only": False,
            "evidence_source": "github_actions",
            "head_sha": "a" * 40,
            "run_id": "123",
            "run_attempt": 1,
            "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
            "source_manifest": {"name": "images.json", "sha256": source_sha256},
            "images": aggregate_preflight_images,
        }
        aggregate_engine_bytes = (
            json.dumps(aggregate_engine_document, indent=2) + "\n"
        ).encode("utf-8")
        base_document = {
            "local_only": True,
            "images": [
                {
                    "engine": "db_plugin",
                    "delivery_eligible": True,
                    "image": DB_TAG,
                    "tags": {DB_TAG: db_id},
                    "image_id": db_id,
                    "source_commit": "a" * 40,
                    "source_tree": "b" * 40,
                    "build": {
                        "source": "github_actions",
                        "workflow": ".github/workflows/db-plugin-image.yml",
                        "head_sha": "a" * 40,
                        "run_id": "456",
                        "artifact_id": "789",
                        "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/456",
                        "artifact_name": "xbits-zeek-db-image-" + "a" * 40,
                        "artifact_digest": "sha256:" + "c" * 64,
                        "archive_name": "xbits-zeek-db-" + "a" * 40 + ".docker.tar.zst",
                        "archive_sha256": "d" * 64,
                        "image_release_sha256": "e" * 64,
                        "runtime_manifest_sha256": "f" * 64,
                        "packages_manifest_sha256": "1" * 64,
                    },
                }
            ],
        }
        base_bytes = (json.dumps(base_document, indent=2) + "\n").encode("utf-8")
        manifest_dir = self.manifest.parent
        source_path = manifest_dir / "engine-images-source.json"
        base_path = manifest_dir / "engine-images-base.json"
        aggregate_path = manifest_dir / "engine-images-artifact.zip"
        source_path.write_bytes(source_bytes)
        base_path.write_bytes(base_bytes)
        checksum_bytes = (
            (
                hashlib.sha256(source_bytes).hexdigest()
                + "  images.json\n"
                + hashlib.sha256(source_bytes).hexdigest()
                + "  images-actions.json\n"
                + hashlib.sha256(aggregate_engine_bytes).hexdigest()
                + "  engine-images.json\n"
            ).encode("ascii")
        )
        with zipfile.ZipFile(aggregate_path, "w") as archive:
            archive.writestr("images.json", source_bytes)
            archive.writestr("images-actions.json", source_bytes)
            archive.writestr("engine-images.json", aggregate_engine_bytes)
            archive.writestr("SHA256SUMS", checksum_bytes)
        document = {
            "schema_version": 1,
            "status": "pass",
            "local_only": False,
            "evidence_source": "github_actions",
            "head_sha": "a" * 40,
            "run_id": "123",
            "run_attempt": 1,
            "run_url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
            "workflow_run": {
                "id": 123,
                "attempt": 1,
                "head_sha": "a" * 40,
                "url": "https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
                "path": ".github/workflows/engine-images.yml",
            },
            "source_manifest": {
                "name": "images.json",
                "packaged_name": "engine-images-source.json",
                "sha256": source_sha256,
            },
            "aggregate_artifact": {
                "id": 456,
                "name": "engine-images-linux-amd64-" + "a" * 40,
                "packaged_name": "engine-images-artifact.zip",
                "digest": "sha256:" + hashlib.sha256(aggregate_path.read_bytes()).hexdigest(),
            },
            "base_inventory": {
                "name": "engine-images-base.json",
                "packaged_name": "engine-images-base.json",
                "sha256": hashlib.sha256(base_bytes).hexdigest(),
            },
            "derived_from_aggregate": {
                "transformation": "capture-preflight-enrichment-v2",
                "engine_images": {
                    "name": "engine-images.json",
                    "sha256": hashlib.sha256(aggregate_engine_bytes).hexdigest(),
                },
            },
            "images": final_images,
        }
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        write_file(self.docker_ids, "\n".join(ids) + "\n", 0o644)

    def write_release_generated_manifest(self) -> None:
        """Drive the real release CLI from the flat aggregate schema."""
        self.write_aggregate_manifest()
        directory = self.manifest.parent
        aggregate_images = directory / "aggregate-images.json"
        aggregate_engine_images = directory / "aggregate-engine-images.json"
        run_metadata = directory / "aggregate-run.json"
        artifact_metadata = directory / "aggregate-artifact.json"
        aggregate_archive = directory / "engine-images-artifact.zip"
        with zipfile.ZipFile(aggregate_archive) as archive:
            aggregate_images.write_bytes(archive.read("images.json"))
            aggregate_engine_images.write_bytes(archive.read("engine-images.json"))
        commit = "a" * 40
        run_metadata.write_text(
            json.dumps(
                {
                    "id": 123,
                    "run_attempt": 1,
                    "head_sha": commit,
                    "html_url": f"https://github.com/Cxiyuan/xbits-NTM/actions/runs/123",
                    "path": ".github/workflows/engine-images.yml",
                    "status": "completed",
                    "conclusion": "success",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        artifact_metadata.write_text(
            json.dumps(
                {
                    "id": 456,
                    "name": f"engine-images-linux-amd64-{commit}",
                    "digest": "sha256:" + hashlib.sha256(aggregate_archive.read_bytes()).hexdigest(),
                    "expired": False,
                    "archive_download_url": "https://api.github.com/example/artifact.zip",
                    "workflow_run": {"id": 123, "head_sha": commit},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [
                "python3",
                str(ROOT / "scripts" / "ci" / "release_engine_image.py"),
                "preflight",
                "--aggregate-images",
                str(aggregate_images),
                "--output",
                str(self.manifest),
                "--expected-commit",
                commit,
                "--run-metadata",
                str(run_metadata),
                "--artifact-metadata",
                str(artifact_metadata),
                "--base-inventory",
                str(directory / "engine-images-base.json"),
                "--aggregate-engine-images",
                str(aggregate_engine_images),
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.manifest.chmod(0o644)

    def write_engines_env(self, **overrides: str) -> None:
        body = "\n".join(f"{key}={value}" for key, value in self.engines_values(**overrides).items())
        write_file(self.engines_env, body + "\n", 0o600)

    def run_preflight(
        self,
        mode: str,
        *extra: str,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        args = [
            "sh",
            str(SCRIPT),
            mode,
            "--test-root",
            str(self.root),
            "--test-uid",
            str(UID),
            "--test-gid",
            str(GID),
            "--test-groups",
            GROUP,
            "--test-group-name",
            GROUP,
            "--test-docker",
            str(self.docker),
            *extra,
        ]
        # The script refuses to run with a PATH other than the fixed one the
        # xbits-preflight.service unit sets.
        env = {
            "PATH": EXPECTED_PATH,
            "XBITS_TEST_DOCKER_LOG": str(self.docker_log),
            "XBITS_TEST_DOCKER_IDS": str(self.docker_ids),
        }
        if env_extra:
            env.update(env_extra)
        return subprocess.run(args, capture_output=True, text=True, env=env, check=False)

    # --- capture ---------------------------------------------------------
    def test_capture_passes_with_complete_layout(self) -> None:
        result = self.run_preflight("--capture")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("preflight ok", result.stdout)
        self.assertIn("capture config", result.stdout)
        self.assertIn("state parent", result.stdout)

    def test_capture_fails_when_binary_is_missing(self) -> None:
        self.capture_bin.unlink()
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("capture-gateway", result.stderr)

    def test_capture_fails_on_world_readable_config(self) -> None:
        self.capture_config.chmod(0o644)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("capture config", result.stderr)
        self.assertIn("expected mode 640", result.stderr)

    def test_capture_fails_when_config_owner_is_not_root(self) -> None:
        result = self.run_preflight("--capture", "--test-uid", str(UID + 1))
        self.assertEqual(1, result.returncode)
        self.assertIn("capture config", result.stderr)

    def test_capture_fails_when_config_group_is_wrong(self) -> None:
        result = self.run_preflight("--capture", "--test-group-name", "not-the-config-group")
        self.assertEqual(1, result.returncode)
        self.assertIn("capture config", result.stderr)

    def test_capture_fails_on_world_readable_env_file(self) -> None:
        write_file(self.capture_env, "X=y\n", 0o644)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("capture env", result.stderr)
        self.assertIn("expected mode 600", result.stderr)

    def test_capture_fails_when_env_gid_is_not_root(self) -> None:
        write_file(self.capture_env, "X=y\n", 0o600)
        result = self.run_preflight("--capture", "--test-gid", str(GID + 1))
        self.assertEqual(1, result.returncode)
        self.assertIn("capture env", result.stderr)

    def test_capture_fails_when_a_socket_group_is_missing(self) -> None:
        result = self.run_preflight("--capture", "--test-groups", "xbits-missing-group-r5")
        self.assertEqual(1, result.returncode)
        self.assertIn("group xbits-missing-group-r5 is missing", result.stderr)

    def test_capture_fails_when_config_keeps_a_legacy_path(self) -> None:
        write_file(self.capture_config, '{"recording": {"directory": "/var/lib/xbits-ntm/state-acc"}}\n', 0o640)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy path", result.stderr)

    def test_capture_fails_when_state_parent_is_group_writable(self) -> None:
        self.state_parent.chmod(0o775)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("state parent", result.stderr)
        self.assertIn("expected mode 755", result.stderr)

    def test_capture_fails_on_wrong_state_mode(self) -> None:
        self.capture_state.chmod(0o755)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 700", result.stderr)

    # --- connector -------------------------------------------------------
    def test_connector_passes_with_valid_registration(self) -> None:
        result = self.run_preflight("--connector")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("connector registration valid", result.stdout)
        self.assertIn("legacy marker", result.stdout)

    def test_connector_rejects_peer_uid_group_violations(self) -> None:
        cases = [
            (
                "same group split UID",
                lambda body: body["bindings"].append(
                    {
                        "source_id": "suricata-alert-2",
                        "engine": "suricata",
                        "instance_id": "01",
                        "stream": "alert",
                        "peer_uid": 1002,
                    }
                ),
                "must share one peer_uid",
            ),
            (
                "cross group shared UID",
                lambda body: body["bindings"].append(
                    {
                        "source_id": "zeek-meta",
                        "engine": "zeek",
                        "instance_id": "01",
                        "stream": "meta",
                        "peer_uid": 1001,
                    }
                ),
                "every engine group needs its own UID",
            ),
            (
                "sideband UID reused",
                lambda body: body.__setitem__("sideband_uid", 1001),
                "must differ from engine group",
            ),
            (
                "zero peer UID",
                lambda body: body["bindings"][0].__setitem__("peer_uid", 0),
                "dedicated non-zero UID",
            ),
        ]
        for name, mutate, needle in cases:
            with self.subTest(name=name):
                body = self.connector_config_body()
                mutate(body)
                write_file(self.connector_config, json.dumps(body) + "\n", 0o640)
                result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode, name)
                self.assertIn(needle, result.stderr, name)

    def test_connector_effective_uid_allows_raw_zero_with_attestation(self) -> None:
        body = self.connector_config_body()
        body["sideband_uid"] = 0
        body["capture_attestation"] = {"enabled": True, "uid": 1000}
        write_file(self.connector_config, json.dumps(body) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(0, result.returncode, result.stderr)

        omitted = self.connector_config_body()
        omitted.pop("sideband_uid", None)
        omitted["capture_attestation"] = {"enabled": True, "uid": 1000}
        write_file(self.connector_config, json.dumps(omitted) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(0, result.returncode, result.stderr)

        omitted_no_attestation = self.connector_config_body()
        omitted_no_attestation.pop("sideband_uid", None)
        write_file(self.connector_config, json.dumps(omitted_no_attestation) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("effective sideband/capture_attestation UID", result.stderr)

        trusted = self.connector_config_body()
        trusted["sideband_uid"] = 0
        trusted["capture_attestation"] = {"enabled": True, "uid": 1000, "trusted_uid": 1000}
        write_file(self.connector_config, json.dumps(trusted) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(0, result.returncode, result.stderr)

        raw_zero = self.connector_config_body()
        raw_zero["sideband_uid"] = 0
        write_file(self.connector_config, json.dumps(raw_zero) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("effective sideband/capture_attestation UID", result.stderr)

        trusted_conflict = self.connector_config_body()
        trusted_conflict["sideband_uid"] = 0
        trusted_conflict["capture_attestation"] = {"enabled": True, "uid": 1000, "trusted_uid": 1001}
        write_file(self.connector_config, json.dumps(trusted_conflict) + "\n", 0o640)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("must differ from engine group", result.stderr)

    def test_connector_capture_attestation_uid_matches_runtime_rules(self) -> None:
        cases = [
            (
                "uid conflicts with engine UID",
                {"enabled": True, "uid": 1001},
                "must differ from engine group",
            ),
            (
                "trusted_uid conflicts with engine UID",
                {"enabled": True, "trusted_uid": 1001},
                "must differ from engine group",
            ),
            (
                "window-only does not borrow sideband UID",
                {"enabled": True, "window_ms": 50},
                "effective sideband/capture_attestation UID",
            ),
            (
                "trimmed recorder instance is still configured",
                {"enabled": True, "recorder_instance_id": "  rec-01  "},
                "effective sideband/capture_attestation UID",
            ),
            (
                "negative trusted_uid",
                {"enabled": True, "uid": 1000, "trusted_uid": -1},
                "must be >= 0",
            ),
            (
                "negative window",
                {"enabled": True, "uid": 1000, "window_ms": -1},
                "window_ms must be >= 0",
            ),
        ]
        for name, attestation, needle in cases:
            with self.subTest(name=name):
                body = self.connector_config_body()
                body["capture_attestation"] = attestation
                write_file(self.connector_config, json.dumps(body) + "\n", 0o640)
                result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode, name)
                self.assertIn(needle, result.stderr, name)

    def test_connector_fails_on_empty_registration_object(self) -> None:
        write_file(
            self.connector_state / "registration.json", "{}\n", 0o600
        )
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("schema", result.stderr)

    def test_connector_fails_on_registration_identity_mismatch(self) -> None:
        write_file(
            self.connector_state / "registration.json",
            json.dumps(self.registration(probe_id="probe-other")) + "\n",
            0o600,
        )
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match", result.stderr)

    def test_connector_fails_when_last_epoch_is_invalid(self) -> None:
        write_file(
            self.connector_state / "registration.json",
            json.dumps(self.registration(last_epoch=0)) + "\n",
            0o600,
        )
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("last_epoch", result.stderr)

    def test_connector_fails_when_registration_is_missing(self) -> None:
        (self.connector_state / "registration.json").unlink()
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_when_legacy_marker_still_exists(self) -> None:
        write_file(self.legacy)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("legacy marker", result.stderr)
        self.assertIn("Case A", result.stderr)

    def test_connector_fails_on_wrong_state_root_mode(self) -> None:
        self.connector_state.chmod(0o755)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 700", result.stderr)

    def test_connector_fails_on_world_readable_config(self) -> None:
        self.connector_config.chmod(0o644)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("connector config", result.stderr)

    def test_connector_fails_on_world_readable_env_file(self) -> None:
        write_file(self.connector_env, "X=y\n", 0o644)
        result = self.run_preflight("--connector")
        self.assertEqual(1, result.returncode)
        self.assertIn("connector env", result.stderr)

    # --- fresh boot ------------------------------------------------------
    def run_preflight_unit_bootstrap(self) -> None:
        """Run the preflight unit's root ExecStartPre against the test root.

        The real unit creates /run/xbits and /run/xbits/config-root before the
        script runs; the test substitutes the temp root and the current uid/gid
        (CI cannot create root-owned directories) and keeps the symlink guard.
        """
        unit = (ROOT / "poc" / "capture-gateway" / "deploy" / "xbits-preflight.service").read_text(
            encoding="utf-8"
        )
        step = next(
            line for line in unit.splitlines() if line.startswith("ExecStartPre=+")
        )[len("ExecStartPre=+") :]
        script = step[step.index("-c ") + 3 :].strip()
        if script.startswith("'") and script.endswith("'"):
            script = script[1:-1]
        script = script.replace("/run/xbits", f"{self.root}/run/xbits")
        script = script.replace("-o 0 -g 0", f"-o {UID} -g {GID}")
        subprocess.run(
            ["/bin/sh", "-c", script],
            check=True,
            env={"PATH": EXPECTED_PATH},
            capture_output=True,
            text=True,
        )

    def test_fresh_boot_preflight_creates_the_render_dir_itself(self) -> None:
        # Fresh tmpfs: no /run/xbits/config-root exists, the script fails, the
        # preflight unit's ExecStartPre creates the root-owned tree, then it
        # passes. This is the boot path on 196.44 after a reboot.
        import shutil

        shutil.rmtree(self.config_root, ignore_errors=True)
        missing = self.run_preflight("--engines")
        self.assertEqual(1, missing.returncode)
        self.assertIn("zeek config root", missing.stderr)

        self.run_preflight_unit_bootstrap()
        self.assertTrue(self.config_root.is_dir())
        self.assertEqual(0o755, self.config_root.stat().st_mode & 0o777)
        self.assertEqual(UID, self.config_root.stat().st_uid)
        self.assertEqual(GID, self.config_root.stat().st_gid)

        result = self.run_preflight("--engines")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("zeek config root", result.stdout)

    # --- engines ---------------------------------------------------------
    def test_engines_passes_with_complete_env_and_images(self) -> None:
        result = self.run_preflight("--engines")
        self.assertEqual(0, result.returncode, result.stderr)
        for needle in (
            "engines env",
            "engines.env DB_PLUGIN_IMAGE is set",
            "db_plugin image",
            "id matches the approved manifest",
            "docker compose config parses",
            "matches the certified engines.env",
            "zeek config root",
        ):
            self.assertIn(needle, result.stdout)
        log = self.docker_log.read_text(encoding="utf-8")
        self.assertIn(f"--env-file {self.engines_env}", log)
        self.assertIn("image inspect", log)

    def test_engines_fails_when_env_is_writable(self) -> None:
        self.engines_env.chmod(0o666)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("expected mode 600", result.stderr)

    def test_engines_fails_when_image_manifest_permissions_are_not_sealed(self) -> None:
        self.manifest.chmod(0o664)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("engine image manifest", result.stderr)
        self.assertIn("expected mode 644", result.stderr)

    def test_engines_fails_when_env_gid_is_not_root(self) -> None:
        result = self.run_preflight("--engines", "--test-gid", str(GID + 1))
        self.assertEqual(1, result.returncode)
        self.assertIn("engines env", result.stderr)

    def test_engines_fails_when_db_plugin_image_is_missing(self) -> None:
        self.write_engines_env(DB_PLUGIN_IMAGE="")
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("DB_PLUGIN_IMAGE is empty or missing", result.stderr)

    def test_engines_fails_when_db_plugin_tag_is_not_in_manifest(self) -> None:
        self.write_engines_env(DB_PLUGIN_IMAGE="xbits-zeek-db:9.9.9")
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("no approved entry for db_plugin", result.stderr)

    def test_engines_fails_when_db_plugin_id_differs_from_manifest(self) -> None:
        write_file(
            self.docker_ids,
            "\n".join(
                [
                    f"{TAGS['suricata']}=sha256:suricata-approved",
                    f"{TAGS['zeek']}={SHARED_ZEEK_ID}",
                    f"{TAGS['ndpi']}=sha256:ndpi-approved",
                    f"{DB_TAG}=sha256:unexpected",
                ]
            )
            + "\n",
            0o644,
        )
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("db_plugin image", result.stderr)
        self.assertIn("does not match the approved manifest", result.stderr)

    def test_engines_fails_when_db_plugin_id_differs_from_zeek_image(self) -> None:
        # Both tags match their own manifest entries, but the DB plugin image is
        # a different image ID than the Zeek runtime image that compose starts.
        self.write_manifest(db_id="sha256:db-approved-other")
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("DB_PLUGIN_IMAGE id", result.stderr)
        self.assertIn("does not match ZEEK_IMAGE id", result.stderr)

    def test_engines_accepts_same_image_id_with_different_tags(self) -> None:
        # Default fixture: ZEEK_IMAGE and DB_PLUGIN_IMAGE are different tags that
        # resolve to the same image ID, which is the supported layout.
        self.assertNotEqual(TAGS["zeek"], DB_TAG)
        result = self.run_preflight("--engines")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("db_plugin image", result.stdout)
        self.assertIn("zeek image", result.stdout)

    def test_engines_accepts_flat_release_generated_coordinates(self) -> None:
        self.write_aggregate_manifest()
        result = self.run_preflight("--engines")
        self.assertEqual(0, result.returncode, result.stderr)
        values = self.engines_values()
        for key in (
            "SURICATA_IMAGE",
            "ZEEK_IMAGE",
            "NDPI_IMAGE",
            "DB_PLUGIN_IMAGE",
        ):
            self.assertIn(values[key], result.stdout)
        self.assertIn("zeek image", result.stdout)
        self.assertIn("db_plugin image", result.stdout)

    def test_release_generated_flat_manifest_rejects_coordinate_mutations(self) -> None:
        self.write_release_generated_manifest()
        baseline = json.loads(self.manifest.read_text(encoding="utf-8"))
        zeek = next(item for item in baseline["images"] if item["engine"] == "zeek")
        self.assertIsInstance(zeek["image"], str)

        clean = self.run_preflight("--engines")
        self.assertEqual(0, clean.returncode, clean.stderr)

        replacements = {
            "version": "9.9.9",
            "image": "xbits-zeek:attacker",
            "image_id": "sha256:" + "9" * 64,
            "manifest_digest": "sha256:" + "8" * 64,
            "config_digest": "sha256:" + "7" * 64,
            "oci_index_digest": "sha256:" + "6" * 64,
        }
        for field, replacement in replacements.items():
            with self.subTest(field=field):
                changed = copy.deepcopy(baseline)
                changed_zeek = next(
                    item for item in changed["images"] if item["engine"] == "zeek"
                )
                changed_zeek[field] = replacement
                write_file(self.manifest, json.dumps(changed, indent=2), 0o644)
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertIn(
                    "installed zeek entry differs from aggregate images.json",
                    result.stderr,
                )

        for mutation in ("duplicate", "missing"):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(baseline)
                if mutation == "duplicate":
                    changed["images"].append(copy.deepcopy(zeek))
                    expected = (
                        "installed engine-images.json must contain exactly one zeek entry"
                    )
                else:
                    changed["images"] = [
                        item
                        for item in changed["images"]
                        if item.get("engine") != "zeek"
                    ]
                    expected = (
                        "installed engine-images.json must contain exactly one zeek entry"
                    )
                write_file(self.manifest, json.dumps(changed, indent=2), 0o644)
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertIn(expected, result.stderr)

        directory = self.manifest.parent
        aggregate_source = directory / "aggregate-images.json"
        aggregate_engine_images = directory / "aggregate-engine-images.json"
        aggregate_archive = directory / "engine-images-artifact.zip"
        original_aggregate_engine_bytes = aggregate_engine_images.read_bytes()
        original_aggregate_document = json.loads(original_aggregate_engine_bytes)
        for mutation, expected in (
            ("duplicate", "aggregate engine-images.json duplicates zeek"),
            ("missing", "aggregate engine-images.json is missing: zeek"),
        ):
            with self.subTest(aggregate_mutation=mutation):
                aggregate_document = copy.deepcopy(original_aggregate_document)
                zeek_entry = next(
                    item for item in aggregate_document["images"] if item["engine"] == "zeek"
                )
                if mutation == "duplicate":
                    aggregate_document["images"].append(copy.deepcopy(zeek_entry))
                else:
                    aggregate_document["images"] = [
                        item
                        for item in aggregate_document["images"]
                        if item.get("engine") != "zeek"
                    ]
                aggregate_engine_bytes = (
                    json.dumps(aggregate_document, indent=2) + "\n"
                ).encode("utf-8")
                aggregate_engine_images.write_bytes(aggregate_engine_bytes)
                source_bytes = aggregate_source.read_bytes()
                checksum_bytes = (
                    (
                        hashlib.sha256(source_bytes).hexdigest()
                        + "  images.json\n"
                        + hashlib.sha256(source_bytes).hexdigest()
                        + "  images-actions.json\n"
                        + hashlib.sha256(aggregate_engine_bytes).hexdigest()
                        + "  engine-images.json\n"
                    ).encode("ascii")
                )
                with zipfile.ZipFile(aggregate_archive, "w") as archive:
                    archive.writestr("images.json", source_bytes)
                    archive.writestr("images-actions.json", source_bytes)
                    archive.writestr("engine-images.json", aggregate_engine_bytes)
                    archive.writestr("SHA256SUMS", checksum_bytes)
                changed = copy.deepcopy(baseline)
                changed["aggregate_artifact"]["digest"] = (
                    "sha256:" + hashlib.sha256(aggregate_archive.read_bytes()).hexdigest()
                )
                changed["derived_from_aggregate"]["engine_images"]["sha256"] = (
                    hashlib.sha256(aggregate_engine_bytes).hexdigest()
                )
                write_file(self.manifest, json.dumps(changed, indent=2), 0o644)
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertIn(expected, result.stderr)
        aggregate_engine_images.write_bytes(original_aggregate_engine_bytes)

    def test_engines_accepts_db_image_from_an_earlier_ancestor_commit(self) -> None:
        self.write_aggregate_manifest()
        db_commit = "b" * 40
        db_tag = f"xbits-zeek-db:{db_commit}"
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        db_entry = next(
            item for item in document["images"] if item["engine"] == "db_plugin"
        )
        db_entry["image"] = db_tag
        db_entry["tags"] = {db_tag: db_entry["image_id"]}
        db_entry["source_commit"] = db_commit
        db_entry["build"]["head_sha"] = db_commit
        db_entry["build"]["artifact_name"] = f"xbits-zeek-db-image-{db_commit}"
        db_entry["build"]["archive_name"] = f"xbits-zeek-db-{db_commit}.docker.tar.zst"
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        self.write_engines_env(DB_PLUGIN_IMAGE=db_tag)
        lines = self.docker_ids.read_text(encoding="utf-8").splitlines()
        lines = [
            f"{db_tag}={SHARED_ZEEK_ID}" if line.startswith(f"{DB_TAG}=") else line
            for line in lines
        ]
        write_file(self.docker_ids, "\n".join(lines) + "\n", 0o644)

        result = self.run_preflight("--engines")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("db_plugin image", result.stdout)

    def test_engines_rejects_installed_flat_image_id_drift(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        changed = copy.deepcopy(document)
        zeek = next(item for item in changed["images"] if item["engine"] == "zeek")
        zeek["image_id"] = "sha256:" + "4" * 64
        write_file(self.manifest, json.dumps(changed, indent=2), 0o644)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("installed zeek entry differs from aggregate images.json", result.stderr)

    def test_engines_rejects_installed_coordinates_that_differ_from_aggregate(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        zeek = next(item for item in document["images"] if item["engine"] == "zeek")
        attacker_id = "sha256:" + "4" * 64
        zeek["image_id"] = attacker_id
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        lines = self.docker_ids.read_text(encoding="utf-8").splitlines()
        lines = [
            f"{TAGS['zeek']}={attacker_id}"
            if line.startswith(f"{TAGS['zeek']}=")
            else line
            for line in lines
        ]
        write_file(self.docker_ids, "\n".join(lines) + "\n", 0o644)

        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("installed zeek entry differs from aggregate images.json", result.stderr)

    def test_engines_rejects_invalid_actions_provenance(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document["source_manifest"]["sha256"] = "not-a-digest"
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("source_manifest.sha256 is invalid", result.stderr)

    def test_engines_rejects_actions_run_from_another_repository(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        foreign_url = "https://github.com/attacker/xbits-NTM/actions/runs/123"
        document["run_url"] = foreign_url
        document["workflow_run"]["url"] = foreign_url
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn(
            "run_url must identify a GitHub Actions run in Cxiyuan/xbits-NTM",
            result.stderr,
        )

    def test_engines_requires_evidence_source_for_actions_manifest(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document.pop("evidence_source")
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("evidence_source must be github_actions", result.stderr)

    def test_engines_requires_aggregate_and_base_metadata(self) -> None:
        for field in ("aggregate_artifact", "base_inventory", "derived_from_aggregate"):
            with self.subTest(field=field):
                self.write_aggregate_manifest()
                document = json.loads(self.manifest.read_text(encoding="utf-8"))
                document.pop(field)
                write_file(self.manifest, json.dumps(document, indent=2), 0o644)
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertIn(f"{field} metadata is missing", result.stderr)

    def test_engines_rejects_source_base_and_aggregate_byte_drift(self) -> None:
        cases = (
            ("engine-images-source.json", "source.json sha256 mismatch"),
            ("engine-images-base.json", "base.json sha256 mismatch"),
            ("engine-images-artifact.zip", "artifact.zip sha256 mismatch"),
        )
        for filename, expected in cases:
            with self.subTest(filename=filename):
                self.write_aggregate_manifest()
                path = self.manifest.parent / filename
                path.write_bytes(path.read_bytes() + b"tamper")
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertIn(expected, result.stderr)

    def test_engines_rejects_aggregate_derivation_drift(self) -> None:
        self.write_aggregate_manifest()
        document = json.loads(self.manifest.read_text(encoding="utf-8"))
        document["derived_from_aggregate"]["engine_images"]["sha256"] = "0" * 64
        write_file(self.manifest, json.dumps(document, indent=2), 0o644)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("aggregate engine-images.json derivation sha256 mismatch", result.stderr)

    def test_engines_fails_when_manifest_has_no_db_entry(self) -> None:
        self.write_manifest(include_db=False)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("has no db_plugin entry", result.stderr)

    def test_engines_fails_when_compose_config_fails(self) -> None:
        result = self.run_preflight("--engines", env_extra={"DOCKER_FAKE_COMPOSE_RC": "1"})
        self.assertEqual(1, result.returncode)
        self.assertIn("docker compose", result.stderr)

    def test_engines_fails_when_env_file_injects_a_preflight_variable(self) -> None:
        write_file(
            self.engines_env,
            "XBITS_PREFLIGHT_SKIP_COMPOSE=1\n"
            + "\n".join(f"{key}={value}" for key, value in self.engines_values().items())
            + "\n",
            0o600,
        )
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("XBITS_PREFLIGHT_", result.stderr)

    def test_engines_fails_when_process_env_injects_a_preflight_variable(self) -> None:
        result = self.run_preflight(
            "--engines", env_extra={"XBITS_PREFLIGHT_IMAGE_MANIFEST": "/tmp/attacker.json"}
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("XBITS_PREFLIGHT_IMAGE_MANIFEST is set in the environment", result.stderr)

    def test_engines_fails_when_zeek_config_root_is_not_root_owned(self) -> None:
        self.config_root.chmod(0o777)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("zeek config root", result.stderr)

    def test_engines_fails_when_state_parent_is_not_root_owned(self) -> None:
        self.state_parent.chmod(0o777)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("state parent", result.stderr)

    # --- db mode ---------------------------------------------------------
    def test_db_mode_passes_with_registered_entry(self) -> None:
        result = self.run_preflight("--db")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("db_plugin image", result.stdout)
        self.assertIn("engines.env ZEEK_IMAGE is set", result.stdout)

    def test_db_mode_fails_when_db_id_differs_from_zeek_image(self) -> None:
        self.write_manifest(db_id="sha256:db-approved-other")
        result = self.run_preflight("--db")
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match ZEEK_IMAGE id", result.stderr)

    def test_db_mode_fails_without_a_manifest_entry(self) -> None:
        self.write_manifest(include_db=False)
        result = self.run_preflight("--db")
        self.assertEqual(1, result.returncode)
        self.assertIn("has no db_plugin entry", result.stderr)

    def test_db_mode_fails_when_the_entry_is_pending(self) -> None:
        self.write_manifest(db_registered=False)
        result = self.run_preflight("--db")
        self.assertEqual(1, result.returncode)
        self.assertIn("Actions build pending", result.stderr)

    # --- environment hardening ------------------------------------------
    def test_fails_with_an_untrusted_path(self) -> None:
        result = self.run_preflight(
            "--capture", env_extra={"PATH": "/tmp/attacker-bin:/usr/bin:/bin"}
        )
        self.assertEqual(1, result.returncode)
        self.assertIn("FAIL PATH", result.stderr)
        self.assertIn("xbits-preflight.service", result.stderr)

    def test_fails_with_a_loader_hook_in_the_environment(self) -> None:
        for variable in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH"):
            with self.subTest(variable=variable):
                result = self.run_preflight(
                    "--capture", env_extra={variable: "/tmp/attacker"}
                )
                self.assertEqual(1, result.returncode)
                self.assertIn(f"FAIL {variable} is set", result.stderr)

    def test_engines_fails_when_env_file_sets_path(self) -> None:
        self.write_engines_env(PATH="/tmp/attacker-bin:/usr/bin:/bin")
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("forbidden process-control key", result.stderr)

    def test_engines_fails_when_env_file_redirects_engines_env(self) -> None:
        self.write_engines_env(ENGINES_ENV="/tmp/attacker.env")
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("ENGINES_ENV", result.stderr)

    def test_capture_fails_when_env_file_sets_loader_hook(self) -> None:
        write_file(self.capture_env, "LD_PRELOAD=/tmp/attacker.so\n", 0o600)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("forbidden process-control key", result.stderr)

    def test_env_file_leading_whitespace_control_keys_are_rejected(self) -> None:
        # systemd EnvironmentFile accepts leading whitespace before KEY=value, so
        # these lines really reach the unit environment; the static key checker
        # must strip the prefix and fail closed in all three env files.
        eng_lines = (
            " PATH=/tmp/attacker-bin",
            "\tENGINES_ENV=/tmp/evil.env",
            " LD_PRELOAD=/tmp/x.so",
            " XBITS_PREFLIGHT_SKIP_COMPOSE=1",
        )
        for line in eng_lines:
            with self.subTest(file="engines.env", line=line):
                self.write_engines_env()
                with open(self.engines_env, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                result = self.run_preflight("--engines")
                self.assertEqual(1, result.returncode)
                self.assertRegex(result.stderr, "forbidden process-control key|forbidden XBITS_PREFLIGHT_ key")

        capture_lines = (" PATH=/tmp/attacker-bin", "\tLD_PRELOAD=/tmp/x.so")
        for line in capture_lines:
            with self.subTest(file="capture-gateway.env", line=line):
                write_file(self.capture_env, line + "\n", 0o600)
                result = self.run_preflight("--capture")
                self.assertEqual(1, result.returncode)
                self.assertIn("forbidden process-control key", result.stderr)

        connector_lines = (" ENGINES_ENV=/tmp/evil.env", "\tPATH=/tmp/attacker-bin")
        for line in connector_lines:
            with self.subTest(file="connector-gateway.env", line=line):
                write_file(self.connector_env, line + "\n", 0o600)
                result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode)
                self.assertIn("forbidden process-control key", result.stderr)

    def test_env_file_duplicate_and_whitespace_prefixed_keys_are_rejected(self) -> None:
        # systemd accepts leading whitespace and lets a later duplicate win, so a
        # whitespace-prefixed control key or a second line for a mandatory key
        # must fail closed: otherwise "  ZEEK_IMAGE=<unapproved>" appended after
        # the approved line would be the value the unit and compose actually use.
        cases = (
            ("engines.env", "  ZEEK_IMAGE=xbits-zeek:9.9.9", "duplicate key ZEEK_IMAGE"),
            ("engines.env", "\tLD_PRELOAD=", "forbidden process-control key LD_PRELOAD"),
            ("engines.env", "  XBITS_PROBE_ID=probe-other", "duplicate key XBITS_PROBE_ID"),
            ("engines.env", "  ENGINES_ENV=/tmp/evil.env", "forbidden process-control key ENGINES_ENV"),
            ("capture-gateway.env", "\tENGINES_ENV=/tmp/evil.env", "forbidden process-control key ENGINES_ENV"),
            ("capture-gateway.env", " XBITS_CAPTURE_GATEWAY_READY_URL=http://a\n XBITS_CAPTURE_GATEWAY_READY_URL=http://b", "duplicate key XBITS_CAPTURE_GATEWAY_READY_URL"),
            ("connector-gateway.env", "  PATH=/tmp/attacker-bin", "forbidden process-control key PATH"),
            ("connector-gateway.env", " XBITS_KAFKA_SASL_USERNAME=a\n  XBITS_KAFKA_SASL_USERNAME=b", "duplicate key XBITS_KAFKA_SASL_USERNAME"),
        )
        for name, body, expected in cases:
            with self.subTest(file=name, body=body):
                if name == "engines.env":
                    self.write_engines_env()
                    with open(self.engines_env, "a", encoding="utf-8") as handle:
                        handle.write(body + "\n")
                    result = self.run_preflight("--engines")
                elif name == "capture-gateway.env":
                    write_file(self.capture_env, body + "\n", 0o600)
                    result = self.run_preflight("--capture")
                else:
                    write_file(self.connector_env, body + "\n", 0o600)
                    result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn(expected, result.stderr)

    def test_env_file_export_prefix_fails_closed_for_every_key(self) -> None:
        # NB-1b residual: docker compose --env-file strips an "export " prefix,
        # systemd EnvironmentFile does not, so the line becomes a plain, unmatched
        # entry for the unit. "export CAPTURE_IFACE=poc0" therefore leaves the
        # renderer on the poc1 default while compose starts the containers with
        # poc0, and the resolved-config comparison cannot see it because compose
        # and the certified view agree. The prefix must fail closed for optional
        # keys too, not only for dangerous or duplicated ones.
        cases = (
            ("engines.env", "export CAPTURE_IFACE=poc0"),
            ("engines.env", "  export XBITS_ZEEK_INSTANCE_ID=02"),
            ("engines.env", "\texport XBITS_PROBE_ID=probe-other"),
            ("engines.env", f"  export ZEEK_IMAGE={TAGS['zeek']}-evil"),
            ("capture-gateway.env", "export XBITS_CAPTURE_GATEWAY_READY_URL=http://evil"),
            ("connector-gateway.env", "  export XBITS_KAFKA_SASL_USERNAME=attacker"),
        )
        for name, line in cases:
            with self.subTest(file=name, line=line):
                if name == "engines.env":
                    self.write_engines_env()
                    with open(self.engines_env, "a", encoding="utf-8") as handle:
                        handle.write(line + "\n")
                    result = self.run_preflight("--engines")
                elif name == "capture-gateway.env":
                    write_file(self.capture_env, line + "\n", 0o600)
                    result = self.run_preflight("--capture")
                else:
                    write_file(self.connector_env, line + "\n", 0o600)
                    result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn("uses an 'export ' prefix", result.stderr)

    def test_compose_strips_the_export_prefix_while_systemd_does_not(self) -> None:
        # NB-1b residual premise, checked against the real compose plugin:
        # compose resolves "export CAPTURE_IFACE=poc0" to poc0 while systemd
        # EnvironmentFile keeps the unit default, which is exactly why the
        # preflight has to reject the prefix instead of certifying the line.
        if shutil.which("docker") is None:
            self.skipTest("docker CLI is required for docker compose config rendering")
        version = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, text=True, check=False
        )
        if version.returncode != 0:
            self.skipTest("docker compose plugin is required for config rendering")
        body = "\n".join(f"{key}={value}" for key, value in self.engines_values().items())
        body += "\nexport CAPTURE_IFACE=poc0\n"
        write_file(self.engines_env, body, 0o600)
        rendered = subprocess.run(
            [
                "docker",
                "compose",
                "--env-file",
                str(self.engines_env),
                "-f",
                str(COMPOSE),
                "config",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": EXPECTED_PATH, "HOME": str(self.root)},
        )
        self.assertEqual(0, rendered.returncode, rendered.stderr)
        config = json.loads(rendered.stdout)
        for service in ("suricata", "zeek", "ndpi"):
            command = " ".join(str(part) for part in config["services"][service]["command"])
            self.assertIn("poc0", command, service)
        self.assertNotIn("poc1", " ".join(
            str(part) for part in config["services"]["suricata"]["command"]
        ))
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("uses an 'export ' prefix", result.stderr)

    # --- NB-1b: "KEY: value" and resolved compose identities ---------------
    def test_env_file_colon_separator_fails_closed_in_every_env_file(self) -> None:
        # docker compose --env-file accepts "KEY: value" (with leading whitespace
        # and an optional "export " prefix) while systemd EnvironmentFile does
        # not, so "ZEEK_IMAGE: evil" after "ZEEK_IMAGE=<approved>" would make
        # compose start one image and the unit load another. The gate must
        # reject the separator itself, not just an approved duplicate.
        cases = (
            ("engines.env", f"ZEEK_IMAGE: {TAGS['zeek']}-evil"),
            ("engines.env", f"  ZEEK_IMAGE: {TAGS['zeek']}-evil"),
            ("engines.env", f"\texport ZEEK_IMAGE: {TAGS['zeek']}-evil"),
            ("engines.env", "CAPTURE_IFACE: eth9"),
            ("capture-gateway.env", "XBITS_CAPTURE_GATEWAY_READY_URL: http://evil"),
            ("connector-gateway.env", "XBITS_KAFKA_SASL_USERNAME: attacker"),
        )
        for name, body in cases:
            with self.subTest(file=name, body=body):
                if name == "engines.env":
                    self.write_engines_env()
                    with open(self.engines_env, "a", encoding="utf-8") as handle:
                        handle.write(body + "\n")
                    result = self.run_preflight("--engines")
                elif name == "capture-gateway.env":
                    write_file(self.capture_env, body + "\n", 0o600)
                    result = self.run_preflight("--capture")
                else:
                    write_file(self.connector_env, body + "\n", 0o600)
                    result = self.run_preflight("--connector")
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn("uses ':' as its separator", result.stderr)

    def test_compose_accepts_the_colon_form_so_the_gate_must_reject_it(self) -> None:
        # NB-1b premise, checked against the real compose plugin: a ":" line
        # overrides the approved "=" line for compose, which is exactly why the
        # preflight has to fail closed on that file.
        if shutil.which("docker") is None:
            self.skipTest("docker CLI is required for docker compose config rendering")
        version = subprocess.run(
            ["docker", "compose", "version"], capture_output=True, text=True, check=False
        )
        if version.returncode != 0:
            self.skipTest("docker compose plugin is required for config rendering")
        body = "\n".join(f"{key}={value}" for key, value in self.engines_values().items())
        body += f"\n  export ZEEK_IMAGE: {TAGS['zeek']}-evil\n"
        write_file(self.engines_env, body, 0o600)
        rendered = subprocess.run(
            [
                "docker",
                "compose",
                "--env-file",
                str(self.engines_env),
                "-f",
                str(COMPOSE),
                "config",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
            env={"PATH": EXPECTED_PATH, "HOME": str(self.root)},
        )
        self.assertEqual(0, rendered.returncode, rendered.stderr)
        self.assertEqual(
            f"{TAGS['zeek']}-evil",
            json.loads(rendered.stdout)["services"]["zeek"]["image"],
        )
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("uses ':' as its separator", result.stderr)

    def write_compose_json(self, mutate) -> None:
        """Write a resolved compose document derived from the shipped contract."""
        resolved = subprocess.run(
            [
                "python3",
                "-B",
                str(self.compose_double),
                "--env-file",
                str(self.engines_env),
                "-f",
                str(self.compose),
                "config",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        config = json.loads(resolved.stdout)
        mutate(config)
        path = self.root / "compose-resolved.json"
        write_file(path, json.dumps(config), 0o644)
        return path

    def test_engines_fails_when_compose_resolves_a_different_service_image(self) -> None:
        # a+b layering: even when the gate is bypassed, the image the container
        # really starts must be the tag whose image id the manifest check
        # approved.
        def mutate(config: dict) -> None:
            config["services"]["zeek"]["image"] = f"{TAGS['zeek']}-evil"

        path = self.write_compose_json(mutate)
        result = self.run_preflight(
            "--engines", env_extra={"XBITS_TEST_COMPOSE_JSON": str(path)}
        )
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("compose zeek service image", result.stderr)
        self.assertIn("the preflight never verified", result.stderr)

    def test_engines_fails_when_compose_resolves_a_different_interface_or_uid(self) -> None:
        cases = (
            ("suricata", '--inh-caps=+net_raw,+net_admin -i "eth9"', "compose suricata command -i"),
            ("zeek", '--reuid="4444"', "compose zeek command --reuid"),
            ("ndpi", '--gateway-uid "4242"', "compose ndpi command --gateway-uid"),
        )
        for name, rewrite, expected in cases:
            with self.subTest(service=name):
                def mutate(config: dict, name=name, rewrite=rewrite) -> None:
                    service = config["services"][name]
                    command = " ".join(str(part) for part in service["command"])
                    if name == "suricata":
                        command = command.replace('-i "poc1"', rewrite)
                    elif name == "zeek":
                        command = command.replace('--reuid="1002"', rewrite)
                    else:
                        command = command.replace('--gateway-uid "1000"', rewrite)
                    service["command"] = [command]

                path = self.write_compose_json(mutate)
                result = self.run_preflight(
                    "--engines", env_extra={"XBITS_TEST_COMPOSE_JSON": str(path)}
                )
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn(expected, result.stderr)

    def test_engines_fails_when_compose_resolves_a_different_provenance_value(self) -> None:
        def mutate(config: dict) -> None:
            environment = config["services"]["ndpi"]["environment"]
            environment["XBITS_NDPI_BINARY_SHA256"] = "f" * 64

        path = self.write_compose_json(mutate)
        result = self.run_preflight(
            "--engines", env_extra={"XBITS_TEST_COMPOSE_JSON": str(path)}
        )
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("compose ndpi environment XBITS_NDPI_BINARY_SHA256", result.stderr)

    def test_state_leaf_symlink_is_rejected(self) -> None:
        # NB-3 depth: even with a compliant parent, a leaf that is a symlink must
        # fail closed instead of being chowned/followed later.
        import shutil

        other = self.root / "state" / "elsewhere"
        make_dir(other, 0o700)
        shutil.rmtree(self.capture_state)
        self.capture_state.symlink_to(other)
        result = self.run_preflight("--capture")
        self.assertEqual(1, result.returncode)
        self.assertIn("must not be a symbolic link", result.stderr)

    def test_zeek_config_root_symlink_is_rejected(self) -> None:
        import shutil

        other = self.root / "run" / "elsewhere"
        make_dir(other, 0o755)
        shutil.rmtree(self.config_root)
        self.config_root.symlink_to(other)
        result = self.run_preflight("--engines")
        self.assertEqual(1, result.returncode)
        self.assertIn("must not be a symbolic link", result.stderr)

    # --- misc ------------------------------------------------------------
    def test_all_fails_when_one_component_fails(self) -> None:
        (self.connector_state / "registration.json").unlink()
        result = self.run_preflight("--all")
        self.assertEqual(1, result.returncode)
        self.assertIn("registration", result.stderr)

    def test_bad_mode_is_rejected(self) -> None:
        result = self.run_preflight("--nonsense")
        self.assertEqual(2, result.returncode)
        self.assertIn("usage", result.stderr)

    def test_test_flags_require_test_root(self) -> None:
        result = subprocess.run(
            ["sh", str(SCRIPT), "--capture", "--test-uid", str(UID)],
            capture_output=True,
            text=True,
            env={"PATH": EXPECTED_PATH},
            check=False,
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("require --test-root", result.stderr)

    def test_script_is_executable(self) -> None:
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR, SCRIPT)


if __name__ == "__main__":
    unittest.main()
