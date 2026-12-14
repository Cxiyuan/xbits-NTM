"""U8 paired-input support without claiming a joint U8 verdict."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.mapping import EventProvenanceBinding, build_event
from xbits_ntm.ndpi.model import ExporterRecord


PAIR_NAMESPACE = uuid.UUID("d3a5c7e9-1b4f-5d80-9a2c-8e6f0b1d3c57")


@dataclass(frozen=True)
class U8Pair:
    pair_id: str
    flow_identity: dict[str, Any]
    enabled_event: dict[str, Any] | None
    disabled_event: dict[str, Any] | None
    disabled_state: str
    status: str = "paired_input_only"


@dataclass(frozen=True)
class U8Comparison:
    status: str
    conclusion_values_unchanged: bool
    confidence_changes: tuple[str, ...]
    compared_keys: tuple[str, ...]

    def to_mapping(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "conclusion_values_unchanged": self.conclusion_values_unchanged,
            "confidence_changes": list(self.confidence_changes),
            "compared_keys": list(self.compared_keys),
        }


def build_u8_pair(
    record: ExporterRecord,
    binding: EventProvenanceBinding,
    *,
    run_marker: str,
    cid_seed: int,
) -> U8Pair:
    """Return the nDPI-on input and the explicit nDPI-off (no fabricated event) input."""

    enabled_event = build_event(record, binding, run_marker=run_marker, cid_seed=cid_seed)
    correlation = enabled_event["correlation"]
    identity = {
        "run_marker": run_marker,
        "instance_id": record.instance_id,
        "local_flow_id": record.local_flow_id,
        "community_id": correlation["community_id"],
        "cid_seed": correlation["seed"],
        "direction": correlation["direction"],
        "tuple": correlation["tuple"],
        "observed_start": record.observed_start,
        "observed_end": record.observed_end,
        "raw_sha256": record.raw_sha256,
    }
    pair_id = str(uuid.uuid5(PAIR_NAMESPACE, "|".join(str(identity[key]) for key in sorted(identity))))
    return U8Pair(
        pair_id=pair_id,
        flow_identity=identity,
        enabled_event=enabled_event,
        disabled_event=None,
        disabled_state="not_observed",
    )


def compare_u8_conclusions(
    enabled: Mapping[str, Mapping[str, Any]],
    disabled: Mapping[str, Mapping[str, Any]],
) -> U8Comparison:
    """Check that disabling nDPI changes only confidence, never a conclusion value.

    This helper produces adapter-level paired evidence only.  It deliberately
    reports ``paired_input_only`` rather than PASS; the final U8 verdict belongs
    to the Tester/main-program joint run.
    """

    if set(enabled) != set(disabled):
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "U8 on/off inputs cover different conclusion keys")
    confidence_changes: list[str] = []
    for key in sorted(enabled):
        on_value = enabled[key]
        off_value = disabled[key]
        if on_value.get("conclusion") != off_value.get("conclusion"):
            raise NdpiAdapterError(
                "E_AUTHORITY_CONFLICT",
                f"U8 conclusion changed for {key}: {on_value.get('conclusion')!r} -> {off_value.get('conclusion')!r}",
            )
        if on_value.get("confidence") != off_value.get("confidence"):
            confidence_changes.append(key)
    return U8Comparison(
        status="paired_input_only",
        conclusion_values_unchanged=True,
        confidence_changes=tuple(confidence_changes),
        compared_keys=tuple(sorted(enabled)),
    )
