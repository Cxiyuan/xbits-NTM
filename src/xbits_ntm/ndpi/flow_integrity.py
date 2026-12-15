"""nDPI flow completeness and evidence-source binding checks (r3 K2 helper).

HELPER/TOOL ONLY: offline unit helper; not K2 acceptance evidence, K2 not
verified, AC-K-28 remains unverified.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence


@dataclass(frozen=True)
class FlowIdentity:
    canonical_five_tuple: tuple[Any, ...]
    protocol_set: tuple[str, ...]
    direction: str
    packet_count_multiset: tuple[int, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "FlowIdentity":
        five = value.get("canonical_five_tuple")
        if not isinstance(five, (list, tuple)) or len(five) != 5:
            raise ValueError("canonical_five_tuple must have 5 elements")
        protocols = value.get("protocol_set")
        if not isinstance(protocols, (list, tuple)) or not protocols:
            raise ValueError("protocol_set is required")
        direction = value.get("direction")
        if not isinstance(direction, str) or not direction:
            raise ValueError("direction is required")
        counts = value.get("packet_count_multiset")
        if not isinstance(counts, (list, tuple)) or not counts:
            raise ValueError("packet_count_multiset is required")
        return cls(
            canonical_five_tuple=tuple(five),
            protocol_set=tuple(sorted(str(item) for item in protocols)),
            direction=direction,
            packet_count_multiset=tuple(int(item) for item in counts),
        )

    def sort_key(self) -> tuple[Any, ...]:
        return (
            self.canonical_five_tuple,
            self.protocol_set,
            self.direction,
            self.packet_count_multiset,
        )


@dataclass(frozen=True)
class FlowIntegrityResult:
    verdict: str
    triggers: tuple[str, ...]
    expected_count: int
    exported_count: int

    @property
    def passed(self) -> bool:
        return self.verdict == "PASS"

    def to_mapping(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "triggers": list(self.triggers),
            "expected_count": self.expected_count,
            "exported_count": self.exported_count,
        }


def check_flow_multiset(
    expected: Iterable[FlowIdentity | Mapping[str, Any]],
    exported: Iterable[FlowIdentity | Mapping[str, Any]],
) -> FlowIntegrityResult:
    expected_items = [
        item if isinstance(item, FlowIdentity) else FlowIdentity.from_mapping(item) for item in expected
    ]
    exported_items = [
        item if isinstance(item, FlowIdentity) else FlowIdentity.from_mapping(item) for item in exported
    ]
    triggers: list[str] = []
    if len(expected_items) == 0:
        triggers.append("expected_empty")
    if len(exported_items) == 0 and len(expected_items) > 0:
        triggers.extend(["header_only_zero_rows", "zero_rows"])
    expected_counter = Counter(item.sort_key() for item in expected_items)
    exported_counter = Counter(item.sort_key() for item in exported_items)
    if len(expected_items) == len(exported_items) and expected_counter != exported_counter:
        if any(count > 1 for count in exported_counter.values()) and any(
            count > 1 for count in expected_counter.values()
        ):
            triggers.append("same_count_duplicate_flow_substitution")
        elif any(count > 1 for count in exported_counter.values()):
            triggers.append("same_count_duplicate_flow_substitution")
        else:
            triggers.append("same_count_wrong_flow_substitution")
    if expected_counter != exported_counter:
        missing = expected_counter - exported_counter
        if missing:
            for key in missing:
                five = key[0]
                if "udp" in str(five[4]).lower() or key[1] == ("Unknown",):
                    triggers.append("missing_unknown_udp")
            triggers.append("multiflow_missing")
    if not triggers and expected_counter != exported_counter:
        triggers.append("multiset_mismatch")
    trigger_tuple = tuple(dict.fromkeys(triggers))
    return FlowIntegrityResult(
        verdict="PASS" if not trigger_tuple else "RED",
        triggers=trigger_tuple,
        expected_count=len(expected_items),
        exported_count=len(exported_items),
    )


def flows_csv_rows(csv_text: str) -> tuple[str | None, int]:
    lines = [line for line in csv_text.splitlines() if line.strip()]
    if not lines:
        return None, 0
    return lines[0], max(len(lines) - 1, 0)


def check_flows_csv_not_completeness(expected_flows: int, csv_text: str) -> FlowIntegrityResult:
    header, data_rows = flows_csv_rows(csv_text)
    triggers: list[str] = []
    if data_rows == 0:
        triggers.extend(["header_only_zero_rows", "zero_rows"])
    if data_rows != expected_flows:
        triggers.append("multiflow_missing")
    if "Unknown" in (header or ""):
        triggers.append("flows_csv_caveat")
    trigger_tuple = tuple(dict.fromkeys(triggers))
    return FlowIntegrityResult(
        verdict="PASS" if not trigger_tuple else "RED",
        triggers=trigger_tuple,
        expected_count=expected_flows,
        exported_count=data_rows,
    )


def validate_evidence_source(
    *,
    production_path: bool,
    synthetic_path: bool,
    allow_synthetic: bool,
    pcap_sha256_headers: str | None,
    computed_pcap_sha256: str | None,
    pseudo_production: bool = False,
) -> tuple[str, ...]:
    triggers: list[str] = []
    if production_path and not synthetic_path:
        pass
    elif synthetic_path:
        if not allow_synthetic:
            triggers.append("synthetic_without_allow_synthetic")
    else:
        triggers.append("out_of_package_path")
    if pseudo_production:
        triggers.append("pseudo_production")
    if not pcap_sha256_headers and not computed_pcap_sha256:
        triggers.append("wrong_pcap_sha_no_headers")
    elif pcap_sha256_headers and computed_pcap_sha256 and pcap_sha256_headers != computed_pcap_sha256:
        triggers.append("wrong_pcap_sha_no_headers")
    return tuple(dict.fromkeys(triggers))
