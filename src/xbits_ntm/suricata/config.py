"""Verify the Suricata settings that M1 depends on."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import yaml

from .errors import ConfigVerificationError
from .types import ConfigCheck, ConfigVerification


# Frozen r3 EVE alert-only contract: Suricata emits one alert EVE block to a
# Unix socket. The second non-alert EVE output is intentionally removed so the
# platform has one Suricata evidence source (alert) and no xbits.suri.eve path.
SURICATA_EVE_ALERT_TYPES = ("alert",)

# r3 EVE output must be a Unix socket, never a local file.
SURICATA_EVE_SOCKET_FILETYPES = ("unix_stream", "unix_dgram")

# Complete inner-key allowlist for the alert EVE output. Payload/packet/
# metadata keys are rejected fail-closed.
SURICATA_EVE_ALLOWED_KEYS = (
    "enabled",
    "filetype",
    "filename",
    "community-id",
    "community-id-seed",
    "types",
)

# Top-level keys that can override/mask the verified outputs or inject hidden
# configuration (legacy gate `mode` precedence, Suricata include/runmode, or
# legacy direct top-level output blocks). Rejected fail-closed.
SURICATA_CONFIG_FORBIDDEN_TOP_LEVEL_KEYS = (
    "mode",
    "runmode",
    "host-mode",
    "conditional",
    "use-stream-depth",
    "include",
    "eve-log",
    "pcap-log",
    "unix-command",
    "payload",
    "packet",
    "logging",
    "stats",
)


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys at every level."""


def _construct_mapping(loader: _StrictSafeLoader, node, deep=False):
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ConfigVerificationError(f"duplicate YAML key {key!r} is rejected")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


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


def _find_nested_outputs(config: Mapping[str, Any], path: str = "") -> list[str]:
    """Return every outputs key that is not the single top-level key."""

    found: list[str] = []
    for key, value in config.items():
        child = f"{path}.{key}" if path else str(key)
        if key == "outputs" and path:
            found.append(child)
        if isinstance(value, Mapping):
            found.extend(_find_nested_outputs(value, child))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, Mapping):
                    found.extend(_find_nested_outputs(item, f"{child}[{index}]"))
    return found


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
    return tuple(blocks)


def _block_types(block: Mapping[str, Any]) -> list[str]:
    raw = block.get("types")
    if not isinstance(raw, list):
        return []
    values: list[str] = []
    for item in raw:
        if isinstance(item, str):
            values.append(item.strip())
        else:
            # Non-string entries are unregistered/anonymous invalid tokens.
            values.append(f"<invalid:{item!r}>")
    return values


def _block_filetype(block: Mapping[str, Any]) -> str:
    value = block.get("filetype")
    return value.strip() if isinstance(value, str) else ""


def _block_filename(block: Mapping[str, Any]) -> str:
    value = block.get("filename")
    return value.strip() if isinstance(value, str) else ""


def _valid_eve_socket_filename(filename: str) -> bool:
    normalized = filename.strip().lower()
    return bool(normalized) and normalized.endswith(".sock") and len(normalized) > len(".sock")


def _block_enabled(block: Mapping[str, Any]) -> bool:
    if "enabled" not in block or block.get("enabled") is None:
        # Suricata output modules default to enabled when not explicitly set.
        return True
    return _as_bool(block.get("enabled")) is True


def _block_community_id(block: Mapping[str, Any]) -> bool:
    return _as_bool(block.get("community-id")) is True


def verify_suricata_config(
    config: Mapping[str, Any],
    *,
    source: str = "<memory>",
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    """Check the r3 alert-only EVE and closed pcap-log static contract.

    Exactly one top-level ``eve-log`` output is allowed and it must contain only
    ``types: [alert]``. ``pcap-log`` must be explicitly disabled. Suricata must
    not emit a second non-alert EVE block. Nested ``logging.outputs``, duplicate
    YAML keys and non-top-level outputs are rejected by the strict parser.
    """

    if expected_cid_seed is not None:
        validated_seed = _as_cid_seed(expected_cid_seed)
        if validated_seed is None:
            raise ConfigVerificationError("expected_cid_seed must be an integer in 0..65535")
        expected_cid_seed = validated_seed

    override_keys = [key for key in SURICATA_CONFIG_FORBIDDEN_TOP_LEVEL_KEYS if key in config]
    nested_outputs = _find_nested_outputs(config)

    outputs = config.get("outputs")
    output_names: list[str] = []
    if isinstance(outputs, list):
        for item in outputs:
            if isinstance(item, Mapping):
                output_names.extend(str(name) for name in item)
    unknown_outputs = sorted(name for name in output_names if name not in {"eve-log", "pcap-log"})
    unknown_eve_keys: list[str] = []
    for block in _output_blocks(config, "eve-log"):
        for key in block:
            if str(key) not in SURICATA_EVE_ALLOWED_KEYS:
                unknown_eve_keys.append(str(key))
    unknown_eve_keys = sorted(set(unknown_eve_keys))
    pcap_blocks = _output_blocks(config, "pcap-log")
    eve_blocks = _output_blocks(config, "eve-log")

    pcap_enabled: Any = None
    if len(pcap_blocks) == 1:
        raw_enabled = pcap_blocks[0].get("enabled")
        pcap_enabled = _as_bool(raw_enabled) if raw_enabled is not None else None

    alert_types: list[str] = []
    alert_filetype = ""
    alert_filename = ""
    if len(eve_blocks) == 1:
        alert_types = _block_types(eve_blocks[0])
        alert_filetype = _block_filetype(eve_blocks[0])
        alert_filename = _block_filename(eve_blocks[0])

    alert_filetype_ok = len(eve_blocks) == 1 and alert_filetype in SURICATA_EVE_SOCKET_FILETYPES
    alert_filename_ok = len(eve_blocks) == 1 and _valid_eve_socket_filename(alert_filename)

    enabled_ok = bool(eve_blocks) and all(_block_enabled(block) for block in eve_blocks)
    enabled_actual = enabled_ok
    community_ok = bool(eve_blocks) and all(_block_community_id(block) for block in eve_blocks)
    community_actual = community_ok

    raw_seed_actual = eve_blocks[0].get("community-id-seed") if len(eve_blocks) == 1 else None
    if not eve_blocks:
        seed_ok = False
    else:
        parsed_seeds = [_as_cid_seed(block.get("community-id-seed")) for block in eve_blocks]
        seed_ok = all(
            seed is not None and (expected_cid_seed is None or seed == expected_cid_seed)
            for seed in parsed_seeds
        )
    seed_expected: Any = expected_cid_seed if expected_cid_seed is not None else "integer 0..65535"

    checks = (
        ConfigCheck(
            "mode",
            None,
            config.get("mode") if "mode" in config else None,
            "mode" not in config,
        ),
        ConfigCheck(
            "config.override_keys",
            [],
            override_keys,
            not override_keys,
        ),
        ConfigCheck(
            "config.outputs",
            "top-level outputs block sequence",
            sorted(nested_outputs),
            not nested_outputs,
        ),
        ConfigCheck(
            "config.outputs.blocks",
            ["eve-log", "pcap-log"],
            sorted(set(output_names)),
            not unknown_outputs,
        ),
        ConfigCheck(
            "eve-log.keys",
            list(SURICATA_EVE_ALLOWED_KEYS),
            unknown_eve_keys,
            not unknown_eve_keys,
        ),
        ConfigCheck("pcap-log.count", 1, len(pcap_blocks), len(pcap_blocks) == 1),
        ConfigCheck(
            "pcap-log.enabled",
            False,
            pcap_enabled,
            len(pcap_blocks) == 1 and pcap_enabled is False,
        ),
        ConfigCheck(
            "eve-log.outputs",
            1,
            len(eve_blocks),
            len(eve_blocks) == 1,
        ),
        ConfigCheck(
            "eve-log.alert.types",
            list(SURICATA_EVE_ALERT_TYPES),
            alert_types,
            len(eve_blocks) == 1 and alert_types == list(SURICATA_EVE_ALERT_TYPES),
        ),
        ConfigCheck(
            "eve-log.alert.filetype",
            list(SURICATA_EVE_SOCKET_FILETYPES),
            alert_filetype,
            alert_filetype_ok,
        ),
        ConfigCheck(
            "eve-log.alert.filename",
            "unix socket path (*.sock)",
            alert_filename,
            alert_filename_ok,
        ),
        ConfigCheck("eve-log.enabled", True, enabled_actual, enabled_ok),
        ConfigCheck("eve-log.community-id", True, community_actual, community_ok),
        ConfigCheck("eve-log.community-id-seed", seed_expected, raw_seed_actual, seed_ok),
    )
    return ConfigVerification(source=source, checks=checks)


def parse_suricata_config_text(
    text: str,
    *,
    source: str = "<memory>",
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    try:
        config = yaml.load(text, Loader=_StrictSafeLoader)
    except ConfigVerificationError:
        raise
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
