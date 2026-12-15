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


def _as_cid_seed(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 0 <= value <= 65535:
        return value
    return None


def _lookup(config: Mapping[str, Any], path: str) -> Any:
    current: Any = config
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _output_blocks(config: Mapping[str, Any], name: str) -> tuple[Mapping[str, Any], ...]:
    blocks: list[Mapping[str, Any]] = []
    outputs = config.get("outputs")
    if isinstance(outputs, list):
        for item in outputs:
            if not isinstance(item, Mapping):
                continue
            value = item.get(name)
            if isinstance(value, Mapping):
                blocks.append(value)
    # Keep accepting the simplified top-level form used by earlier fixtures.
    direct = config.get(name)
    if isinstance(direct, Mapping):
        blocks.append(direct)
    return tuple(blocks)


def _active_output_block(blocks: tuple[Mapping[str, Any], ...]) -> Mapping[str, Any] | None:
    if not blocks:
        return None
    for block in blocks:
        if _as_bool(block.get("enabled")) is True:
            return block
    return blocks[0]


def verify_suricata_config(
    config: Mapping[str, Any],
    *,
    source: str = "<memory>",
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    """Check runmode, pcap-log disabled, and EVE Community ID settings required by M1.

    r3/v0.7 single evidence source: Suricata pcap-log is disabled so only the
    recorder/capture-gateway produces evidence pcap and temporary recordings.
    """

    if expected_cid_seed is not None:
        validated_seed = _as_cid_seed(expected_cid_seed)
        if validated_seed is None:
            raise ConfigVerificationError("expected_cid_seed must be an integer in 0..65535")
        expected_cid_seed = validated_seed

    pcap_log = _active_output_block(_output_blocks(config, "pcap-log"))
    eve_log = _active_output_block(_output_blocks(config, "eve-log"))

    mode = _lookup(config, "mode")
    if mode is None and pcap_log is not None:
        mode = pcap_log.get("mode")
    enabled = _as_bool(pcap_log.get("enabled")) if pcap_log is not None else None
    conditional = pcap_log.get("conditional") if pcap_log is not None else None
    use_stream_depth = _as_bool(pcap_log.get("use-stream-depth")) if pcap_log is not None else None

    eve_enabled = _as_bool(eve_log.get("enabled")) if eve_log is not None else None
    eve_community_id = _as_bool(eve_log.get("community-id")) if eve_log is not None else None
    raw_cid_seed = eve_log.get("community-id-seed") if eve_log is not None else None
    parsed_cid_seed = _as_cid_seed(raw_cid_seed)
    seed_expected: Any = expected_cid_seed if expected_cid_seed is not None else "integer 0..65535"
    seed_ok = parsed_cid_seed is not None and (
        expected_cid_seed is None or parsed_cid_seed == expected_cid_seed
    )

    checks = (
        ConfigCheck("mode", "multi", mode, mode == "multi"),
        ConfigCheck("pcap-log.enabled", False, enabled, enabled is False),
        ConfigCheck("pcap-log.conditional", "alerts", conditional, conditional == "alerts"),
        ConfigCheck("pcap-log.use-stream-depth", False, use_stream_depth, use_stream_depth is False),
        ConfigCheck("eve-log.enabled", True, eve_enabled, eve_enabled is True),
        ConfigCheck("eve-log.community-id", True, eve_community_id, eve_community_id is True),
        ConfigCheck("eve-log.community-id-seed", seed_expected, raw_cid_seed, seed_ok),
    )
    return ConfigVerification(source=source, checks=checks)


def parse_suricata_config_text(
    text: str,
    *,
    source: str = "<memory>",
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    try:
        config = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigVerificationError(f"cannot parse Suricata configuration: {exc}") from exc
    if not isinstance(config, dict):
        raise ConfigVerificationError("Suricata configuration must be a YAML mapping")
    return verify_suricata_config(config, source=source, expected_cid_seed=expected_cid_seed)


def verify_suricata_config_file(
    path: Path,
    *,
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigVerificationError(f"cannot read Suricata configuration {path}: {exc}") from exc
    return parse_suricata_config_text(
        text,
        source=str(path),
        expected_cid_seed=expected_cid_seed,
    )
