"""Zeek script/config inventory and Community ID policy binding.

The inventory is the only thing allowed to prove that Zeek's Community ID
policy was loaded.  If it is absent the adapter reports ``not_observed``; it
never computes a Community ID outside Zeek.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .errors import ZeekContractError
from .model import CommunityIdPolicy, canonical_json_bytes, sha256_bytes

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ZERO_SHA256 = "0" * 64


@dataclass(frozen=True)
class ZeekScript:
    name: str
    sha256: str
    loaded: bool
    package: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "sha256": self.sha256, "loaded": self.loaded, "package": self.package}


@dataclass(frozen=True)
class ZeekInventory:
    schema: str
    zeek_version: str
    instance_id: str
    binary_sha256: str
    config_sha256: str
    scripts: tuple[ZeekScript, ...]
    policy_path: str | None = None
    script_dir: str | None = None

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> "ZeekInventory":
        if not isinstance(value, Mapping):
            raise ZeekContractError("Zeek inventory must be a JSON object")
        schema = value.get("schema")
        if schema != "xbits.zeek.inventory/v1":
            raise ZeekContractError(f"unsupported Zeek inventory schema {schema!r}")
        scripts_value = value.get("scripts")
        if not isinstance(scripts_value, list) or not scripts_value:
            raise ZeekContractError("Zeek inventory must list at least one script")
        scripts: list[ZeekScript] = []
        names: set[str] = set()
        for item in scripts_value:
            if not isinstance(item, Mapping):
                raise ZeekContractError("Zeek inventory script entries must be objects")
            name = item.get("name")
            if not isinstance(name, str) or not name:
                raise ZeekContractError("Zeek inventory script name must be non-empty")
            if name in names:
                raise ZeekContractError(f"duplicate Zeek inventory script {name}")
            names.add(name)
            digest = item.get("sha256")
            if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None or digest == ZERO_SHA256:
                raise ZeekContractError(f"Zeek script {name} requires a non-zero SHA-256")
            loaded = item.get("loaded")
            if not isinstance(loaded, bool):
                raise ZeekContractError(f"Zeek script {name} loaded must be boolean")
            package = item.get("package")
            if package is not None and not isinstance(package, str):
                raise ZeekContractError(f"Zeek script {name} package must be a string or null")
            scripts.append(ZeekScript(name=name, sha256=digest, loaded=loaded, package=package))
        for key in ("binary_sha256", "config_sha256"):
            digest = value.get(key)
            if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None or digest == ZERO_SHA256:
                raise ZeekContractError(f"Zeek inventory {key} must be a non-zero SHA-256")
        version = value.get("zeek_version")
        if not isinstance(version, str) or not version:
            raise ZeekContractError("Zeek inventory zeek_version must be non-empty")
        instance_id = value.get("instance_id")
        if not isinstance(instance_id, str) or not instance_id:
            raise ZeekContractError("Zeek inventory instance_id must be non-empty")
        policy_path = value.get("policy_path")
        if policy_path is not None and not isinstance(policy_path, str):
            raise ZeekContractError("Zeek inventory policy_path must be a string or null")
        script_dir = value.get("script_dir")
        if script_dir is not None and not isinstance(script_dir, str):
            raise ZeekContractError("Zeek inventory script_dir must be a string or null")
        return cls(
            schema=schema,
            zeek_version=version,
            instance_id=instance_id,
            binary_sha256=value["binary_sha256"],
            config_sha256=value["config_sha256"],
            scripts=tuple(scripts),
            policy_path=policy_path,
            script_dir=script_dir,
        )

    @classmethod
    def from_path(cls, path: Path | str) -> "ZeekInventory":
        try:
            value = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ZeekContractError(f"cannot read Zeek inventory: {exc}") from exc
        return cls.from_json(value)

    def loaded_scripts(self) -> tuple[ZeekScript, ...]:
        return tuple(script for script in self.scripts if script.loaded)

    def find_loaded(self, policy_path: str) -> tuple[ZeekScript, ...]:
        normalized = policy_path.rstrip("/")
        matches = []
        for script in self.scripts:
            name = script.name.rstrip("/")
            if not script.loaded:
                continue
            if name == normalized or name.endswith(f"/{normalized}") or name == f"{normalized}.zeek":
                matches.append(script)
        return tuple(matches)

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "zeek_version": self.zeek_version,
            "instance_id": self.instance_id,
            "binary_sha256": self.binary_sha256,
            "config_sha256": self.config_sha256,
            "policy_path": self.policy_path,
            "script_dir": self.script_dir,
            "scripts": [script.to_json() for script in self.scripts],
        }

    def digest(self) -> str:
        return sha256_bytes(canonical_json_bytes(self.to_json()))

    def script_inventory(self) -> list[dict[str, Any]]:
        return [script.to_json() for script in self.scripts]


def resolve_community_id_policy(inventory: ZeekInventory, run_manifest: Mapping[str, Any]) -> CommunityIdPolicy:
    """Bind the inventory to the manifest's Zeek Community ID policy.

    A missing *loaded* policy is a first-class ``not_observed`` result.  A
    contradictory inventory (wrong path, wrong source mapping, invalid seed)
    is a contract error and is rejected.
    """

    community = run_manifest.get("community_id")
    if not isinstance(community, Mapping):
        raise ZeekContractError("run manifest lacks community_id")
    algorithm = community.get("algorithm")
    if algorithm != "community-id-v1":
        raise ZeekContractError(f"unsupported Community ID algorithm {algorithm!r}")
    seed = community.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool) or not 0 <= seed <= 65535:
        raise ZeekContractError("run manifest Community ID seed must be an integer in [0, 65535]")
    sources = community.get("sources")
    if not isinstance(sources, Mapping) or sources.get("zeek") != "zeek_policy":
        raise ZeekContractError("run manifest must bind Zeek to community_id_source=zeek_policy")
    policy_path = community.get("zeek_policy_path")
    if not isinstance(policy_path, str) or not policy_path:
        raise ZeekContractError("run manifest must declare zeek_policy_path")
    if inventory.policy_path is not None and inventory.policy_path.rstrip("/") != policy_path.rstrip("/"):
        raise ZeekContractError(
            f"inventory policy path {inventory.policy_path!r} differs from manifest {policy_path!r}"
        )

    matches = inventory.find_loaded(policy_path)
    if not matches:
        return CommunityIdPolicy(
            state="not_observed",
            source="zeek_policy",
            seed=seed,
            policy_path=policy_path,
            script_sha256=None,
            reason_code="R_ENGINE_UNAVAILABLE",
            loaded=False,
        )
    if len(matches) != 1:
        raise ZeekContractError(f"multiple loaded scripts match Community ID policy {policy_path!r}")
    script = matches[0]
    return CommunityIdPolicy(
        state="present",
        source="zeek_policy",
        seed=seed,
        policy_path=policy_path,
        script_sha256=script.sha256,
        reason_code=None,
        loaded=True,
    )


def policy_matches_manifest(policy: CommunityIdPolicy, run_manifest: Mapping[str, Any]) -> bool:
    """Return whether the resolved policy is the manifest's declared policy."""

    community = run_manifest.get("community_id", {})
    return (
        policy.source == "zeek_policy"
        and policy.policy_path.rstrip("/") == str(community.get("zeek_policy_path", "")).rstrip("/")
        and policy.seed == community.get("seed")
    )
