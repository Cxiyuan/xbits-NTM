#!/usr/bin/env python3
"""Deployment/CI static gate for Suricata evidence-source configuration.

Verifies the actual deploy/suricata.yaml through
xbits_ntm.suricata.config.verify_suricata_config_file and checks that the
engine compose deployment mounts that exact file into the Suricata container.
Also validates the Python template at tests/suricata/fixtures/suricata.yaml.
"""

from __future__ import annotations

import posixpath
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xbits_ntm.suricata import ConfigVerificationError, verify_suricata_config_file  # noqa: E402

DEPLOY_DIR = ROOT / "poc" / "capture-gateway" / "deploy"
DEPLOY_CONFIG = DEPLOY_DIR / "suricata.yaml"
COMPOSE = DEPLOY_DIR / "docker-compose.engines.yml"
FIXTURE_CONFIG = ROOT / "tests" / "suricata" / "fixtures" / "suricata.yaml"


def _normalize_mount_path(value: str) -> str:
    """Normalize a container/host mount path without POSIX `//` ambiguity."""
    text = str(value).strip()
    if not text:
        return ""
    while text.startswith("//"):
        text = text[1:]
    if not text.startswith("/"):
        text = "/" + text
    normalized = posixpath.normpath(text)
    while normalized.startswith("//"):
        normalized = normalized[1:]
    if normalized != "/":
        normalized = normalized.rstrip("/")
    return normalized


def _parse_volume(volume: object) -> tuple[str, str, list[str]] | None:
    """Return (source, normalized target, mode tokens) for a compose mount."""
    if isinstance(volume, str):
        parts = volume.split(":")
        if len(parts) < 2:
            return None
        source = parts[0].strip()
        target = parts[1].strip()
        modes = [token.strip().lower() for token in parts[2].split(",") if token.strip()] if len(parts) >= 3 else []
        return source, _normalize_mount_path(target), modes
    if isinstance(volume, dict):
        source = str(volume.get("source") or volume.get("src") or "").strip()
        target = str(volume.get("target") or volume.get("dst") or volume.get("destination") or "").strip()
        if not target:
            return None
        modes = []
        if volume.get("read_only") is True:
            modes.append("ro")
        elif volume.get("read_only") is False:
            modes.append("rw")
        for key in ("consistency", "bind", "volume"):
            if key in volume and isinstance(volume[key], dict):
                if volume[key].get("read_only") is True and "ro" not in modes:
                    modes.append("ro")
                if volume[key].get("read_only") is False and "rw" not in modes:
                    modes.append("rw")
        return source, _normalize_mount_path(target), modes
    return None


def check_suricata_volume(compose_path: Path | None = None) -> None:
    compose_path = Path(compose_path) if compose_path is not None else COMPOSE
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose.get("services", {}) if isinstance(compose, dict) else {}
    suricata = services.get("suricata") if isinstance(services, dict) else None
    if not isinstance(suricata, dict):
        raise AssertionError("docker-compose.engines.yml missing suricata service")
    # Compose inheritance/reference mechanisms can inject mounts that are not
    # visible in the suricata service body. Fail closed instead of expanding
    # them implicitly.
    if isinstance(compose, dict) and "configs" in compose:
        raise AssertionError("docker-compose.engines.yml top-level configs are not allowed (fail-closed)")
    for mechanism in ("extends", "configs", "volumes_from"):
        if mechanism in suricata:
            raise AssertionError(
                f"suricata service must not use compose {mechanism} (fail-closed; effective mounts cannot be verified)"
            )
    volumes = suricata.get("volumes") or []
    if not isinstance(volumes, list):
        raise AssertionError("suricata volumes must be a list")

    target = "/etc/suricata/suricata.yaml"
    expected_source = DEPLOY_CONFIG.resolve()
    matched = 0
    has_run_xbits = False
    for volume in volumes:
        parsed = _parse_volume(volume)
        if parsed is None:
            continue
        source, mount_target, modes = parsed
        if mount_target == "/run/xbits":
            if _normalize_mount_path(source) != mount_target:
                raise AssertionError(
                    f"/run/xbits must be bind-mounted from the same host directory (got source {source!r})"
                )
            if "ro" in modes:
                raise AssertionError(f"/run/xbits must be read-write (ro rejected): {volume!r}")
            has_run_xbits = True
            continue
        if mount_target == "/var/log/suricata" or mount_target.startswith("/var/log/suricata/"):
            raise AssertionError(f"suricata must not mount a host log directory: {volume}")
        # Any mount at the config target, or a parent directory that could mask
        # it, is an override/masking mount. Only the single exact read-only
        # deploy/suricata.yaml mount is allowed.
        masks_target = (
            mount_target == target
            or mount_target == "/"
            or target.startswith(mount_target.rstrip("/") + "/")
        )
        if not masks_target:
            continue
        if mount_target != target:
            raise AssertionError(
                f"suricata config path is masked by extra mount {volume!r} at {mount_target}"
            )
        matched += 1
        if matched > 1:
            raise AssertionError(f"suricata.yaml must be mounted exactly once; extra mount: {volume!r}")
        if "rw" in modes or "ro" not in modes:
            raise AssertionError(f"suricata.yaml mount must be read-only (ro): {volume!r}")
        source_path = (compose_path.parent / source).resolve() if not source.startswith("/") else Path(source).resolve()
        if source_path != expected_source:
            raise AssertionError(
                f"suricata mount source {source!r} does not resolve to {expected_source} (got {source_path})"
            )

    if matched != 1:
        raise AssertionError(
            "docker-compose.engines.yml must mount ./suricata.yaml to "
            "/etc/suricata/suricata.yaml:ro exactly once (and allow no masking mount)"
        )
    if not has_run_xbits:
        raise AssertionError(
            "suricata service must mount /run/xbits read-write from the same host directory "
            "for the dual EVE unix sockets"
        )


def main() -> int:
    try:
        deploy = verify_suricata_config_file(DEPLOY_CONFIG, expected_cid_seed=4919)
    except ConfigVerificationError as exc:
        raise SystemExit(f"deploy/suricata.yaml failed static gate: {exc}") from exc
    if not deploy.ok:
        raise SystemExit("deploy/suricata.yaml failed static gate: " + str(deploy.as_dict()))
    try:
        fixture = verify_suricata_config_file(FIXTURE_CONFIG, expected_cid_seed=4919)
    except ConfigVerificationError as exc:
        raise SystemExit(f"tests/suricata/fixtures/suricata.yaml failed static gate: {exc}") from exc
    if not fixture.ok:
        raise SystemExit("tests/suricata/fixtures/suricata.yaml failed static gate: " + str(fixture.as_dict()))
    check_suricata_volume()
    print(
        "suricata static gate: OK "
        f"deploy={DEPLOY_CONFIG} compose={COMPOSE.name} "
        "dual-eve unix-socket alert+17-non-alert config-key mapped set equality "
        "no local file / no top-level override / no masked mount "
        "pcap-log.enabled=false eve.community-id=true seed=4919"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
