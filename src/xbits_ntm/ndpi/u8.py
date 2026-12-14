"""U8 input support without claiming a capture pair or a joint U8 verdict."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Callable, Mapping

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
    pairing_established: bool = False
    status: str = "enabled_only_unpaired"


@dataclass(frozen=True)
class U8Comparison:
    status: str
    compared_total: int
    conclusion_changes: int
    counterexamples: int
    counterexample_keys: tuple[str, ...]
    confidence_changes: tuple[str, ...]
    compared_keys: tuple[str, ...]

    @property
    def conclusion_values_unchanged(self) -> bool:
        return self.conclusion_changes == 0

    def to_mapping(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "compared_total": self.compared_total,
            "conclusion_changes": self.conclusion_changes,
            "counterexamples": self.counterexamples,
            "counterexample_keys": list(self.counterexample_keys),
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
    liveness_checker: Callable[[], bool] | None = None,
) -> U8Pair:
    """Return the nDPI-on input and the explicit nDPI-off (no fabricated event) input."""

    enabled_event = build_event(
        record,
        binding,
        run_marker=run_marker,
        cid_seed=cid_seed,
        liveness_checker=liveness_checker,
    )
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
    """Count conclusion counterexamples between two already-collected maps.

    This helper produces adapter-level comparison evidence only.  It does not
    establish that the inputs came from a real U8 capture pair and it does not
    report PASS; the final U8 verdict belongs to the Tester/main-program joint
    run.
    """

    if set(enabled) != set(disabled):
        raise NdpiAdapterError("E_AUTHORITY_CONFLICT", "U8 on/off inputs cover different conclusion keys")
    compared_keys = tuple(sorted(enabled))
    confidence_changes: list[str] = []
    counterexample_keys: list[str] = []
    for key in compared_keys:
        on_value = enabled[key]
        off_value = disabled[key]
        if on_value.get("conclusion") != off_value.get("conclusion"):
            counterexample_keys.append(key)
        elif on_value.get("confidence") != off_value.get("confidence"):
            confidence_changes.append(key)
    return U8Comparison(
        status="adapter_comparison_only",
        compared_total=len(compared_keys),
        conclusion_changes=len(counterexample_keys),
        counterexamples=len(counterexample_keys),
        counterexample_keys=tuple(counterexample_keys),
        confidence_changes=tuple(confidence_changes),
        compared_keys=compared_keys,
    )
