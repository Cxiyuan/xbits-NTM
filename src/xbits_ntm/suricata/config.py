"""Verify the Suricata settings that M1 depends on."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

import yaml

from .errors import ConfigVerificationError
from .types import ConfigCheck, ConfigVerification


# Frozen r3 EVE non-alert canonical type list (17 types). The canonical list is
# the contract vocabulary (event_type / frozen manifest names); Suricata 8.0.8
# uses different output module keys for three of them. The static gate maps the
# canonical names 1:1 to the real config keys without relaxing set equality.
SURICATA_EVE_NON_ALERT_TYPES = (
    "anomaly",
    "dns",
    "fileinfo",
    "flow",
    "ftp",
    "http",
    "http2",
    "ikev2",
    "kerberos",
    "mqtt",
    "pgsql",
    "quic",
    "rdp",
    "smb",
    "smtp",
    "ssh",
    "tls",
)

# Canonical manifest name -> Suricata 8.0.8 eve-log config module key.
# `files` emits event_type `fileinfo`, `ike` replaces deprecated `ikev2`, and
# `krb5` is the config key for canonical kerberos. The other 14 keys are
# identical (http2 stays http2 even though its EVE header shares http object).
SURICATA_EVE_CONFIG_KEY_MAP = {
    "fileinfo": "files",
    "ikev2": "ike",
    "kerberos": "krb5",
}

# Deprecated/broken config keys that must be rejected with an actionable error.
SURICATA_EVE_DEPRECATED_CONFIG_KEYS = {
    "ikev2": "ike",
    "fileinfo": "files",
    "kerberos": "krb5",
}

# r3 dual-EVE outputs must be Unix sockets, never local files.
SURICATA_EVE_SOCKET_FILETYPES = ("unix_stream", "unix_dgram")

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
)


def suricata_eve_config_keys() -> tuple[str, ...]:
    """Return the frozen manifest mapped to real Suricata 8.0.8 config keys."""

    return tuple(SURICATA_EVE_CONFIG_KEY_MAP.get(name, name) for name in SURICATA_EVE_NON_ALERT_TYPES)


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


def _seed_actual(blocks: tuple[Mapping[str, Any], ...]) -> Any:
    if not blocks:
        return None
    raw_values = [block.get("community-id-seed") for block in blocks]
    if len(raw_values) == 1:
        return raw_values[0]
    parsed = {_as_cid_seed(value) for value in raw_values}
    if len(parsed) == 1:
        return raw_values[0]
    return raw_values


def verify_suricata_config(
    config: Mapping[str, Any],
    *,
    source: str = "<memory>",
    expected_cid_seed: int | None = None,
) -> ConfigVerification:
    """Check the r3 dual-EVE and closed pcap-log static contract.

    The alert output must contain only ``types: [alert]``. The non-alert EVE
    output must explicitly enumerate exactly the frozen 17 non-alert types,
    expressed with the real Suricata 8.0.8 config keys (``files``/``ike``/
    ``krb5`` for canonical ``fileinfo``/``ikev2``/``kerberos``). ``pcap-log``
    must be explicitly disabled; legacy pcap-log tuning fields are not required.
    """

    if expected_cid_seed is not None:
        validated_seed = _as_cid_seed(expected_cid_seed)
        if validated_seed is None:
            raise ConfigVerificationError("expected_cid_seed must be an integer in 0..65535")
        expected_cid_seed = validated_seed

    override_keys = [key for key in SURICATA_CONFIG_FORBIDDEN_TOP_LEVEL_KEYS if key in config]

    pcap_blocks = _output_blocks(config, "pcap-log")
    eve_blocks = _output_blocks(config, "eve-log")

    pcap_enabled: Any = None
    if len(pcap_blocks) == 1:
        raw_enabled = pcap_blocks[0].get("enabled")
        pcap_enabled = _as_bool(raw_enabled) if raw_enabled is not None else None

    alert_blocks = [block for block in eve_blocks if "alert" in _block_types(block)]
    non_alert_blocks = [block for block in eve_blocks if block not in alert_blocks]

    alert_types: list[str] = []
    alert_filetype = ""
    alert_filename = ""
    if len(alert_blocks) == 1:
        alert_types = _block_types(alert_blocks[0])
        alert_filetype = _block_filetype(alert_blocks[0])
        alert_filename = _block_filename(alert_blocks[0])

    expected_eve_keys = sorted(suricata_eve_config_keys())
    eve_types: list[str] = []
    eve_filetype = ""
    eve_filename = ""
    if len(non_alert_blocks) == 1:
        eve_types = _block_types(non_alert_blocks[0])
        eve_filetype = _block_filetype(non_alert_blocks[0])
        eve_filename = _block_filename(non_alert_blocks[0])

    alert_filetype_ok = len(alert_blocks) == 1 and alert_filetype in SURICATA_EVE_SOCKET_FILETYPES
    eve_filetype_ok = len(non_alert_blocks) == 1 and eve_filetype in SURICATA_EVE_SOCKET_FILETYPES
    alert_filename_ok = len(alert_blocks) == 1 and _valid_eve_socket_filename(alert_filename)
    eve_filename_ok = len(non_alert_blocks) == 1 and _valid_eve_socket_filename(eve_filename)
    filenames_distinct = bool(alert_filename) and bool(eve_filename) and alert_filename != eve_filename

    enabled_ok = bool(eve_blocks) and all(_block_enabled(block) for block in eve_blocks)
    enabled_actual = enabled_ok
    community_ok = bool(eve_blocks) and all(_block_community_id(block) for block in eve_blocks)
    community_actual = community_ok

    raw_seed_actual = _seed_actual(eve_blocks)
    if not eve_blocks:
        seed_ok = False
    else:
        parsed_seeds = [_as_cid_seed(block.get("community-id-seed")) for block in eve_blocks]
        all_valid = all(seed is not None for seed in parsed_seeds)
        equal_seeds = all_valid and len(set(parsed_seeds)) == 1
        seed_ok = equal_seeds and (
            expected_cid_seed is None or all(seed == expected_cid_seed for seed in parsed_seeds)
        )
    seed_expected: Any = expected_cid_seed if expected_cid_seed is not None else "integer 0..65535"

    pgsql_enabled_actual: Any = None
    node: Any = config
    for key in ("app-layer", "protocols", "pgsql"):
        if isinstance(node, Mapping) and key in node:
            node = node[key]
        else:
            node = None
            break
    if isinstance(node, Mapping):
        pgsql_enabled_actual = _as_bool(node.get("enabled")) if node.get("enabled") is not None else None
    pgsql_required = "pgsql" in eve_types
    pgsql_ok = (not pgsql_required) or pgsql_enabled_actual is True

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
        ConfigCheck("pcap-log.count", 1, len(pcap_blocks), len(pcap_blocks) == 1),
        ConfigCheck(
            "pcap-log.enabled",
            False,
            pcap_enabled,
            len(pcap_blocks) == 1 and pcap_enabled is False,
        ),
        ConfigCheck("eve-log.outputs", 2, len(eve_blocks), len(eve_blocks) == 2),
        ConfigCheck(
            "eve-log.alert.count",
            1,
            len(alert_blocks),
            len(alert_blocks) == 1,
        ),
        ConfigCheck(
            "eve-log.eve.count",
            1,
            len(non_alert_blocks),
            len(non_alert_blocks) == 1,
        ),
        ConfigCheck(
            "eve-log.alert.types",
            ["alert"],
            alert_types,
            len(alert_blocks) == 1 and alert_types == ["alert"],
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
        ConfigCheck(
            "eve-log.eve.types",
            expected_eve_keys,
            sorted(eve_types),
            len(non_alert_blocks) == 1 and sorted(eve_types) == expected_eve_keys,
        ),
        ConfigCheck(
            "eve-log.eve.filetype",
            list(SURICATA_EVE_SOCKET_FILETYPES),
            eve_filetype,
            eve_filetype_ok,
        ),
        ConfigCheck(
            "eve-log.eve.filename",
            "unix socket path (*.sock)",
            eve_filename,
            eve_filename_ok,
        ),
        ConfigCheck(
            "eve-log.filenames.distinct",
            True,
            filenames_distinct,
            filenames_distinct,
        ),
        ConfigCheck("eve-log.enabled", True, enabled_actual, enabled_ok),
        ConfigCheck("eve-log.community-id", True, community_actual, community_ok),
        ConfigCheck("eve-log.community-id-seed", seed_expected, raw_seed_actual, seed_ok),
        ConfigCheck(
            "app-layer.protocols.pgsql.enabled",
            True,
            pgsql_enabled_actual,
            pgsql_ok,
        ),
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
