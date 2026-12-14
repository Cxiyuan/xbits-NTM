"""Verify the Suricata settings that M1 depends on."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import yaml

from .errors import ConfigVerificationError
from .types import ConfigCheck, ConfigVerification


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"yes", "true", "on", "1"}:
            return True
        if lowered in {"no", "false", "off", "0"}:
            return False
    return None


def _lookup(config: Mapping[str, Any], path: str) -> Any:
    current: Any = config
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def verify_suricata_config(config: Mapping[str, Any], *, source: str = "<memory>") -> ConfigVerification:
    """Check mode and pcap-log settings required by the frozen architecture."""

    mode = _lookup(config, "mode")
    enabled = _as_bool(_lookup(config, "pcap-log.enabled"))
    conditional = _lookup(config, "pcap-log.conditional")
    use_stream_depth = _as_bool(_lookup(config, "pcap-log.use-stream-depth"))
    checks = (
        ConfigCheck("mode", "multi", mode, mode == "multi"),
        ConfigCheck("pcap-log.enabled", True, enabled, enabled is True),
        ConfigCheck("pcap-log.conditional", "alerts", conditional, conditional == "alerts"),
        ConfigCheck("pcap-log.use-stream-depth", False, use_stream_depth, use_stream_depth is False),
    )
    return ConfigVerification(source=source, checks=checks)


def parse_suricata_config_text(text: str, *, source: str = "<memory>") -> ConfigVerification:
    try:
        config = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigVerificationError(f"cannot parse Suricata configuration: {exc}") from exc
    if not isinstance(config, dict):
        raise ConfigVerificationError("Suricata configuration must be a YAML mapping")
    return verify_suricata_config(config, source=source)


def verify_suricata_config_file(path: Path) -> ConfigVerification:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigVerificationError(f"cannot read Suricata configuration {path}: {exc}") from exc
    return parse_suricata_config_text(text, source=str(path))
