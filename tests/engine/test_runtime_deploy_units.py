"""Static contract for the item 97 systemd units and runtime health probes.

Covers: the capture-gateway unit (UID 1000 peer-UID contract, /run/xbits
lifecycle, Restart=always, boot enablement), the engine compose oneshot unit,
the Kafka connector gateway unit, the three runtime health probes, and the
artifact/workflow packaging that ships them.
"""
from __future__ import annotations

import json
import os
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
    "xbits-preflight": DEPLOY / "xbits-preflight.service",
    "xbits-kafka-connector-gateway": KAFKA_DEPLOY / "xbits-kafka-connector-gateway.service",
}
MAIN_UNITS = ("capture-gateway", "xbits-engines", "xbits-kafka-connector-gateway")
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


def exec_pre_scripts(text: str) -> list[str]:
    """Return the shell bodies of the privileged `ExecStartPre=+` commands."""
    scripts = []
    for value in unit_values(text, "ExecStartPre"):
        if not value.startswith("+"):
            continue
        marker = "-c "
        index = value.find(marker)
        if index == -1:
            continue
        script = value[index + len(marker):].strip()
        if script.startswith("'") and script.endswith("'"):
            script = script[1:-1]
        scripts.append(script)
    return scripts


def install_commands(script: str) -> list[tuple[str, list[str]]]:
    """Parse `install -d ...` invocations into (owner, target paths)."""
    commands = []
    for segment in script.split(";"):
        tokens = segment.strip().split()
        if len(tokens) < 3 or tokens[0] not in ("install", "/usr/bin/install") or tokens[1] != "-d":
            continue
        owner = "0"
        targets = []
        index = 2
        while index < len(tokens):
            token = tokens[index]
            if token == "-o":
                owner = tokens[index + 1]
                index += 2
            elif token in ("-g", "-m"):
                index += 2
            elif token.startswith("-"):
                index += 1
            else:
                targets.append(token)
                index += 1
        commands.append((owner, targets))
    return commands


def guard_lists(script: str) -> list[set[str]]:
    """Return the path sets of `for d in ...; do` symlink guards."""
    guards = []
    marker = "for d in "
    start = 0
    while True:
        index = script.find(marker, start)
        if index == -1:
            return guards
        end = script.find("; do", index)
        if end == -1:
            return guards
        guards.append(set(script[index + len(marker):end].split()))
        start = end


class UnitFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = {name: path.read_text(encoding="utf-8") for name, path in UNITS.items()}

    def test_capture_gateway_boot_and_identity_contract(self) -> None:
        text = self.texts["capture-gateway"]
        self.assertEqual(["1000"], unit_values(text, "User"))
        self.assertEqual(["xbits-sideband"], unit_values(text, "Group"))
        self.assertEqual(["always"], unit_values(text, "Restart"))
        # /run/xbits must never be a RuntimeDirectory (see the security test).
        runtime_dirs = unit_values(text, "RuntimeDirectory")[0].split()
        self.assertNotIn("xbits", runtime_dirs)
        self.assertIn("xbits-ntm/capture-gateway", runtime_dirs)
        self.assertEqual(["0700"], unit_values(text, "RuntimeDirectoryMode"))
        self.assertEqual(["yes"], unit_values(text, "RuntimeDirectoryPreserve"))
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        starts = unit_values(text, "ExecStart")
        self.assertEqual(1, len(starts))
        self.assertIn("/opt/xbits-ntm/capture-gateway/bin/capture-gateway", starts[0])
        self.assertIn("--config /etc/xbits-ntm/capture-gateway/config.json", starts[0])
        groups = unit_values(text, "SupplementaryGroups")[0].split()
        for group in (
            "xbits",
            "xbits-sideband",
            "xbits-io-suricata",
            "xbits-io-zeek",
            "xbits-io-ndpi",
        ):
            self.assertIn(group, groups)
        # Validation lives in xbits-preflight.service (no EnvironmentFile), which
        # this unit requires; it must not run it inline any more (structural fix).
        pres = unit_values(text, "ExecStartPre")
        self.assertTrue(pres)
        joined = "\n".join(pres)
        self.assertFalse(any("xbits-deploy-preflight.sh" in item for item in pres), pres)
        self.assertIn("xbits-preflight.service", unit_values(text, "Requires")[0].split())
        self.assertIn("xbits-preflight.service", unit_values(text, "After")[0].split())
        root_steps = [item for item in pres if item.startswith("+")]
        self.assertEqual(2, len(root_steps), root_steps)
        for item in root_steps:
            self.assertIn("/usr/bin/install", item)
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
        # The compose path is fixed in the root-owned unit argv; EnvironmentFile
        # must not be able to redirect it (ops final review).
        self.assertEqual(
            [
                "/usr/bin/docker compose --env-file ${ENGINES_ENV} -f "
                "/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml up -d"
            ],
            unit_values(text, "ExecStart"),
        )
        self.assertEqual(
            [
                "/usr/bin/docker compose --env-file ${ENGINES_ENV} -f "
                "/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml down"
            ],
            unit_values(text, "ExecStop"),
        )
        self.assertIn(
            "ENGINES_ENV=/etc/xbits-ntm/capture-gateway/engines.env",
            unit_values(text, "Environment"),
        )
        self.assertNotIn("${XBITS_ENGINE_COMPOSE}", text)
        self.assertFalse(
            any(
                item.startswith("XBITS_ENGINE_COMPOSE=")
                for item in unit_values(text, "Environment")
            )
        )
        after = unit_values(text, "After")[0].split()
        requires = unit_values(text, "Requires")[0].split()
        for dependency in (
            "docker.service",
            "network-online.target",
            "capture-gateway.service",
            "xbits-kafka-connector-gateway.service",
        ):
            self.assertIn(dependency, after)
        # R6: data-plane fail-closed. The engines must not start when capture or
        # the connector fails, so both are hard dependencies, not Wants.
        for dependency in (
            "docker.service",
            "capture-gateway.service",
            "xbits-kafka-connector-gateway.service",
            "xbits-preflight.service",
        ):
            self.assertIn(dependency, requires)
        wants = unit_values(text, "Wants")[0].split()
        self.assertIn("network-online.target", wants)
        self.assertNotIn("capture-gateway.service", wants)
        self.assertNotIn("xbits-kafka-connector-gateway.service", wants)
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        # Stopping this unit must never delete the tmpfs the containers mount.
        self.assertFalse(unit_values(text, "RuntimeDirectory"))
        # Preflight runs in xbits-preflight.service; the engine unit only renders
        # the reboot-safe Zeek config before compose (B5/P6).
        pres = unit_values(text, "ExecStartPre")
        self.assertFalse(any("xbits-deploy-preflight.sh" in item for item in pres), pres)
        render = [item for item in pres if "render-zeek-config.py" in item]
        self.assertEqual(1, len(render), pres)
        self.assertIn("/run/xbits/config-root/zeek-plugin.conf", render[0])
        self.assertIn("XBITS_PROBE_ID", render[0])
        self.assertIn("XBITS_CAPTURE_POINT_ID", render[0])
        self.assertIn("/usr/bin/python3", render[0])

    def test_kafka_connector_gateway_unit(self) -> None:
        text = self.texts["xbits-kafka-connector-gateway"]
        self.assertEqual(["1000"], unit_values(text, "User"))
        self.assertEqual(["always"], unit_values(text, "Restart"))
        # The shared /run/xbits tree is created by root, never by systemd as
        # User= (that would let UID 1000 plant symlinks for root install steps).
        self.assertFalse(unit_values(text, "RuntimeDirectory"))
        self.assertEqual(["multi-user.target"], unit_values(text, "WantedBy"))
        start = unit_values(text, "ExecStart")[0]
        self.assertIn("/opt/xbits-ntm/connector-gateway/bin/xbits-kafka-connector-gateway", start)
        self.assertIn("--config /etc/xbits-ntm/connector-gateway/config.json", start)
        groups = unit_values(text, "SupplementaryGroups")[0].split()
        for group in (
            "xbits",
            "xbits-sideband",
            "xbits-io-suricata",
            "xbits-io-zeek",
            "xbits-io-ndpi",
        ):
            self.assertIn(group, groups)
        pre = "\n".join(unit_values(text, "ExecStartPre"))
        self.assertIn("--check-config", pre)
        self.assertNotIn("xbits-deploy-preflight.sh", pre)
        self.assertIn("xbits-preflight.service", unit_values(text, "Requires")[0].split())
        self.assertIn("xbits-preflight.service", unit_values(text, "After")[0].split())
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


class LoaderHardeningTests(unittest.TestCase):
    """N1 (advisor round 3): a mis-created EnvironmentFile must not inject
    loader hooks into the root ExecStartPre steps, and compose must ignore a
    stray project .env."""

    UNSET_VARS = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH")

    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = {name: path.read_text(encoding="utf-8") for name, path in UNITS.items()}

    def test_every_unit_unsets_loader_variables(self) -> None:
        for name, text in self.texts.items():
            with self.subTest(unit=name):
                values = unit_values(text, "UnsetEnvironment")
                self.assertEqual(1, len(values), values)
                tokens = values[0].split()
                for variable in self.UNSET_VARS:
                    self.assertIn(variable, tokens)
                # UnsetEnvironment must apply to the whole unit (Service section),
                # not only to a single command line.
                self.assertIn("\nUnsetEnvironment=", "\n" + text)

    def test_engines_compose_uses_the_fixed_env_file(self) -> None:
        text = self.texts["xbits-engines"]
        for command in unit_values(text, "ExecStart") + unit_values(text, "ExecStop"):
            self.assertIn("--env-file ${ENGINES_ENV}", command)


class PreflightUnitTests(unittest.TestCase):
    """Structural fix: validation runs in a dedicated root oneshot unit that loads
    no EnvironmentFile, so an env file cannot change PATH, loader hooks or tools
    before the checks run."""

    PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    @classmethod
    def setUpClass(cls) -> None:
        cls.preflight = UNITS["xbits-preflight"].read_text(encoding="utf-8")
        cls.main = {name: UNITS[name].read_text(encoding="utf-8") for name in MAIN_UNITS}

    def test_preflight_unit_loads_no_environment_file(self) -> None:
        self.assertFalse(unit_values(self.preflight, "EnvironmentFile"))
        self.assertEqual(["oneshot"], unit_values(self.preflight, "Type"))
        self.assertEqual(["root"], unit_values(self.preflight, "User"))
        # No [Install]: it is pulled in by the main units and re-runs per start.
        self.assertNotIn("[Install]", self.preflight)

    def test_preflight_unit_has_fixed_path_and_absolute_exec_start(self) -> None:
        self.assertIn(f"PATH={self.PATH}", unit_values(self.preflight, "Environment"))
        start = unit_values(self.preflight, "ExecStart")
        self.assertEqual(1, len(start))
        self.assertTrue(start[0].startswith("/opt/xbits-ntm/bin/xbits-deploy-preflight.sh"))
        self.assertIn("--all", start[0])
        tokens = unit_values(self.preflight, "UnsetEnvironment")[0].split()
        for variable in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH"):
            self.assertIn(variable, tokens)

    def test_preflight_unit_depends_on_docker_and_orders_before_main_units(self) -> None:
        requires = unit_values(self.preflight, "Requires")[0].split()
        after = unit_values(self.preflight, "After")[0].split()
        self.assertIn("docker.service", requires)
        self.assertIn("docker.service", after)
        before = unit_values(self.preflight, "Before")[0].split()
        for unit in (
            "capture-gateway.service",
            "xbits-kafka-connector-gateway.service",
            "xbits-engines.service",
        ):
            self.assertIn(unit, before)

    def test_preflight_unit_creates_the_tmpfs_render_dir_before_checks(self) -> None:
        # /run/xbits is empty after a reboot while the engine checks require
        # /run/xbits/config-root, and the main units' ExecStartPre runs later.
        pres = unit_values(self.preflight, "ExecStartPre")
        self.assertEqual(1, len(pres), pres)
        step = pres[0]
        self.assertTrue(step.startswith("+"), step)
        for path in ("/run/xbits", "/run/xbits/config-root"):
            self.assertIn(path, step)
            self.assertIn(f"/usr/bin/install -d -o 0 -g 0 -m 0755 {path}", step)
        self.assertIn('[ -L "$d" ]', step)

    def test_main_units_require_the_preflight_unit_and_do_not_run_it_inline(self) -> None:
        for name, text in self.main.items():
            with self.subTest(unit=name):
                self.assertIn("xbits-preflight.service", unit_values(text, "Requires")[0].split())
                self.assertIn("xbits-preflight.service", unit_values(text, "After")[0].split())
                self.assertFalse(
                    any(
                        "xbits-deploy-preflight.sh" in item
                        for item in unit_values(text, "ExecStartPre")
                    )
                )


class StateDirectoryLayoutTests(unittest.TestCase):
    """B3: StateDirectory may only list leaves; the shared parent
    /var/lib/xbits-ntm must stay root:root 0755 and is never chowned to User=."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = {name: path.read_text(encoding="utf-8") for name, path in UNITS.items()}

    def test_state_directories_are_leaves_only(self) -> None:
        for name, text in self.texts.items():
            with self.subTest(unit=name):
                listed = []
                for value in unit_values(text, "StateDirectory"):
                    listed.extend(value.split())
                if not listed:
                    continue
                self.assertNotIn("xbits-ntm", listed)
                for first in listed:
                    for second in listed:
                        if first == second:
                            continue
                        self.assertFalse(
                            second.startswith(first + "/"),
                            f"{name}: StateDirectory lists both {first} and its child {second}",
                        )

    def test_state_parent_is_documented_as_root_owned(self) -> None:
        deployment = (DEPLOY / "DEPLOYMENT.txt").read_text(encoding="utf-8")
        self.assertIn("stat -c '%a %u %g' /var/lib/xbits-ntm", deployment)
        self.assertIn("root:root 0755", deployment)


class RootExecStartPreSecurityTests(unittest.TestCase):
    """Regression guard for the review finding: a root `ExecStartPre=+ install
    -d` must not follow a symbolic link planted by the service user, so no unit
    may give /run/xbits to User= and every install target needs a symlink guard
    and a parent that root owns."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = {name: path.read_text(encoding="utf-8") for name, path in UNITS.items()}

    def test_shared_runtime_tree_is_not_a_runtime_directory(self) -> None:
        for name, text in self.texts.items():
            with self.subTest(unit=name):
                for value in unit_values(text, "RuntimeDirectory"):
                    self.assertNotIn(
                        "xbits",
                        value.split(),
                        "RuntimeDirectory=xbits hands /run/xbits to User= and "
                        "systemd re-chowns it on every start",
                    )

    def test_every_root_install_has_a_symlink_guard(self) -> None:
        for name, text in self.texts.items():
            with self.subTest(unit=name):
                scripts = exec_pre_scripts(text)
                # The preflight oneshot has no privileged runtime-dir step.
                if not scripts:
                    continue
                for script in scripts:
                    commands = install_commands(script)
                    if not commands:
                        continue
                    self.assertIn('[ -L "$d" ]', script)
                    self.assertIn("exit 1", script)
                    guards = guard_lists(script)
                    self.assertTrue(guards, script)
                    for _owner, targets in commands:
                        for target in targets:
                            self.assertTrue(
                                any(target in guard for guard in guards),
                                f"{name}: {target} is installed without a symlink guard",
                            )

    def test_install_parent_is_root_owned_not_user_writable(self) -> None:
        for name, text in self.texts.items():
            with self.subTest(unit=name):
                user = unit_values(text, "User")
                user = user[0] if user else "0"
                owners: dict[str, str] = {}
                for script in exec_pre_scripts(text):
                    for owner, targets in install_commands(script):
                        for target in targets:
                            owners[target] = owner
                if not owners:
                    continue
                for target in owners:
                    parent = str(Path(target).parent)
                    if parent in ("/", "/run"):
                        continue
                    self.assertIn(parent, owners, f"{name}: parent {parent} is not created by root")
                    self.assertEqual(
                        "0", owners[parent],
                        f"{name}: parent {parent} must be root owned (got {owners[parent]})",
                    )
                    if user != "0":
                        self.assertNotEqual(
                            user, owners[parent],
                            f"{name}: {target} is installed below {parent}, which User={user} can modify",
                        )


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

    def test_suricata_probe_uses_capture_and_connector_readiness(self) -> None:
        text = (DEPLOY / "xbits-healthcheck-suricata.sh").read_text(encoding="utf-8")
        self.assertIn("suricata-*-alert.sock", text)
        self.assertNotIn("suricata-*-eve.sock", text)
        self.assertIn("suricata-*-alert.sock", text)
        self.assertIn("/proc/net/packet", text)
        # The EVE write path is: connector ingress owns the listening socket,
        # Suricata connects as a client. The probe must check that readiness
        # record (socket_ready.v1 + inode) and the connected client socket, and
        # must NOT require Suricata PID 1 to own the listening socket (B6).
        self.assertIn("xbits.socket_ready.v1", text)
        self.assertIn("socket_inode", text)
        self.assertIn('$4 == "00010000"', text)  # connector listener is alive
        self.assertIn('$8 == path && $5 == "0001" && $6 == "03"', text)
        self.assertNotIn("listener owned by PID 1", text)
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

    def test_zeek_has_no_host_log_bind_mount(self) -> None:
        zeek = self.compose["services"]["zeek"]
        volumes = [str(item) for item in zeek.get("volumes", [])]
        self.assertFalse(
            any("/opt/zeek/logs" in item for item in volumes),
            "zero-log policy: /opt/zeek/logs must not be a host bind mount",
        )
        self.assertIn("/opt/zeek/logs:rw,mode=1777", zeek.get("tmpfs", []))
        self.assertIn("/run/xbits/config-root/zeek-plugin.conf:/etc/xbits/zeek-plugin.conf:ro", volumes)


class PackagingTests(unittest.TestCase):
    def test_capture_workflow_packages_units_and_probes(self) -> None:
        workflow = CI_WORKFLOW.read_text(encoding="utf-8")
        for name in (
            "capture-gateway.service",
            "xbits-engines.service",
            "xbits-preflight.service",
            "xbits-capture-gateway-ready.sh",
            "xbits-healthcheck-status-socket.sh",
            "xbits-healthcheck-suricata.sh",
            "xbits-deploy-preflight.sh",
            "engines.env.example",
            "capture-gateway.env.example",
        ):
            with self.subTest(name=name):
                self.assertIn(f"cp deploy/{name} dist/artifact/{name}", workflow)
                self.assertIn(f"dist/artifact/{name}", workflow)
        self.assertIn('"capture-gateway.service",', workflow)
        self.assertIn('"xbits-engines.service",', workflow)
        self.assertIn('"xbits-preflight.service",', workflow)
        self.assertIn('"xbits-deploy-preflight.sh",', workflow)
        self.assertIn('"engines.env.example",', workflow)
        self.assertIn('"capture-gateway.env.example",', workflow)

    def test_kafka_workflow_packages_unit_and_probe(self) -> None:
        workflow = KAFKA_WORKFLOW.read_text(encoding="utf-8")
        for name in (
            "xbits-kafka-connector-gateway.service",
            "xbits-connector-gateway-ready.sh",
            "config.example.json",
            "LOCAL-STATE.txt",
            "connector-gateway.env.example",
        ):
            with self.subTest(name=name):
                self.assertIn(f"cp deploy/{name} dist/artifact/{name}", workflow)
                self.assertIn(f"./{name}", workflow)
        # The preflight script and unit have a single source in the capture
        # deploy tree and are packaged into both artifacts.
        for name in ("xbits-deploy-preflight.sh", "xbits-preflight.service"):
            self.assertIn(
                f"cp ../capture-gateway/deploy/{name} dist/artifact/{name}",
                workflow,
            )
            self.assertIn(f"./{name}", workflow)

    def test_engine_images_manifest_declares_pending_db_plugin_entry(self) -> None:
        manifest = json.loads(
            (ROOT / "poc" / "engine-images" / "images.json").read_text(encoding="utf-8")
        )
        entries = [
            item for item in manifest["images"] if item.get("engine") == "db_plugin"
        ]
        self.assertEqual(1, len(entries), entries)
        entry = entries[0]
        # The immutable DB plugin id comes from the Actions build; the repository
        # keeps an explicit pending entry so the preflight fails closed instead of
        # silently skipping the DB image (R6-DB).
        self.assertIs(True, entry.get("pending_actions_build"))
        self.assertIsNone(entry.get("image_id"))
        self.assertEqual({}, entry.get("tags"))
        self.assertEqual("DB_PLUGIN_IMAGE", entry.get("runtime_env_key"))

    def test_engines_env_example_lists_db_plugin_image(self) -> None:
        text = (DEPLOY / "engines.env.example").read_text(encoding="utf-8")
        self.assertIn("DB_PLUGIN_IMAGE=", text)

    def test_engines_unit_hardcodes_compose_path_and_env_file(self) -> None:
        text = (DEPLOY / "xbits-engines.service").read_text(encoding="utf-8")
        self.assertNotIn("${XBITS_ENGINE_COMPOSE}", text)
        self.assertIn(
            "ExecStart=/usr/bin/docker compose --env-file ${ENGINES_ENV} -f "
            "/opt/xbits-ntm/capture-gateway/docker-compose.engines.yml up -d",
            text,
        )
        self.assertIn(
            "Environment=ENGINES_ENV=/etc/xbits-ntm/capture-gateway/engines.env", text
        )

    def test_deployment_texts_document_enable_steps(self) -> None:
        deployment = (DEPLOY / "DEPLOYMENT.txt").read_text(encoding="utf-8")
        self.assertIn("systemctl daemon-reload", deployment)
        self.assertIn(
            "systemctl enable --now capture-gateway.service xbits-engines.service",
            deployment,
        )
        self.assertIn("xbits-healthcheck-suricata.sh", deployment)
        # /run/xbits stays root owned and the /etc config tree is traversable by
        # the gateway group; env files are root:root 0600 (EnvironmentFile is
        # read by root and overrides Environment=).
        self.assertIn("install -d -o 0    -g 0       -m 0755 /run/xbits", deployment)
        self.assertIn("rm -rf /run/xbits", deployment)
        self.assertIn(
            "install -d -m 0750 -o 0 -g xbits-sideband /etc/xbits-ntm", deployment
        )
        self.assertIn("engines.env capture-gateway.env", deployment)
        self.assertIn("engine-images.json", deployment)
        self.assertIn("root:root 0600", deployment)
        self.assertIn("group existence", deployment)
        self.assertIn("engine-images.json", deployment)
        # B2: the unit gate path and the installed path must agree, not just be
        # documented in prose.
        self.assertIn("XBITS_SURICATA_CONFIG=/etc/suricata/suricata.yaml", deployment)
        self.assertIn(
            "install -m 0644 -o 0 -g 0 suricata.yaml /etc/suricata/suricata.yaml",
            deployment,
        )
        self.assertIn(
            "install -m 0755 xbits-deploy-preflight.sh /opt/xbits-ntm/bin/xbits-deploy-preflight.sh",
            deployment,
        )
        self.assertIn("xbits-deploy-preflight.sh --all", deployment)
        self.assertIn("stat -c '%a %u %g' /var/lib/xbits-ntm", deployment)
        self.assertIn("/run/xbits/config-root/zeek-plugin.conf", deployment)
        self.assertIn("DB_PLUGIN_IMAGE", deployment)
        local_state = (KAFKA_DEPLOY / "LOCAL-STATE.txt").read_text(encoding="utf-8")
        self.assertIn("systemctl daemon-reload", local_state)
        self.assertIn(
            "systemctl enable --now xbits-kafka-connector-gateway.service", local_state
        )
        self.assertIn(
            "install -d -m 0750 -o 0 -g xbits-sideband /etc/xbits-ntm/connector-gateway",
            local_state,
        )
        self.assertIn("connector-gateway.env.example", local_state)
        self.assertIn("xbits.local-state.registration.v1", local_state)
        self.assertIn("SupplementaryGroups", local_state)


if __name__ == "__main__":
    unittest.main()


class PlatformTrustDeployUnitTests(unittest.TestCase):
    """The platform egress trust apply helper is root-only and shipped."""

    def setUp(self) -> None:
        self.path_unit = DEPLOY / "systemd" / "xbits-platform-trust-apply.path"
        self.service_unit = DEPLOY / "systemd" / "xbits-platform-trust-apply.service"
        self.tmpfiles = DEPLOY / "tmpfiles.d" / "xbits-platform-trust.conf"
        self.preflight = (DEPLOY / "xbits-deploy-preflight.sh").read_text(encoding="utf-8")
        self.ci = CI_WORKFLOW.read_text(encoding="utf-8")

    def test_path_unit_watches_the_intent(self) -> None:
        text = self.path_unit.read_text(encoding="utf-8")
        self.assertIn(
            "PathChanged=/var/lib/xbits-ntm/platform-trust/apply.json", text
        )
        self.assertIn("Unit=xbits-platform-trust-apply.service", text)

    def test_service_unit_runs_root_only_and_writes_only_trust_paths(self) -> None:
        text = self.service_unit.read_text(encoding="utf-8")
        self.assertIn("User=root", text)
        self.assertIn(
            "ExecStart=/usr/local/lib/xbits-ntm/bin/xbits-platform-trust-apply", text
        )
        self.assertIn(
            "ReadWritePaths=/etc/xbits-ntm/platform-trust /var/lib/xbits-ntm/platform-trust",
            text,
        )
        self.assertIn("NoNewPrivileges=yes", text)
        self.assertNotIn("EnvironmentFile=", text)
        self.assertNotIn("CAP_CHOWN=", text)

    def test_tmpfiles_keeps_the_active_record_unwritable_by_the_gateway(self) -> None:
        text = self.tmpfiles.read_text(encoding="utf-8")
        self.assertIn(
            "d /etc/xbits-ntm/platform-trust 0750 root xbits-sideband -", text
        )
        self.assertIn(
            "d /var/lib/xbits-ntm/platform-trust 2770 root xbits-platform-trust -", text
        )

    def test_preflight_validates_trust_paths_when_present(self) -> None:
        self.assertIn("check_platform_trust", self.preflight)
        self.assertIn("PLATFORM_TRUST_DIR", self.preflight)
        self.assertIn("PLATFORM_INTENT_DIR", self.preflight)

    def test_ci_builds_and_packages_the_applier_and_units(self) -> None:
        for needle in (
            "poc/platform-trust",
            "xbits-platform-trust-apply",
            "deploy/systemd/xbits-platform-trust-apply.path",
            "deploy/systemd/xbits-platform-trust-apply.service",
            "deploy/tmpfiles.d/xbits-platform-trust.conf",
        ):
            self.assertIn(needle, self.ci)

    def test_no_deploy_script_offers_a_tls_bypass(self) -> None:
        forbidden = ("InsecureSkipVerify", "--insecure", "mc -k", "ssl_verify=false")
        for path in sorted(DEPLOY.rglob("*")) + sorted(KAFKA_DEPLOY.rglob("*")):
            if not path.is_file() or path.suffix not in {
                ".sh",
                ".service",
                ".path",
                ".timer",
                ".conf",
                ".socket",
            }:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for token in forbidden:
                self.assertNotIn(token, text, f"{path} offers the bypass {token}")


class PlatformTrustRealIdentityScriptTests(unittest.TestCase):
    """The CI real-identity/preflight script exists, is executable, and covers
    the connector/capture group split."""

    def test_script_is_executable_and_checks_both_identities(self) -> None:
        script = DEPLOY / "verify-platform-trust-identity.sh"
        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        text = script.read_text(encoding="utf-8")
        for needle in (
            "setpriv",
            "xbits-platform-trust",
            "Permission denied",
            "--trust-only",
            "capture-gateway unit is granted the intent group",
            "connector unit is not granted the intent group",
        ):
            self.assertIn(needle, text)
