"""nDPI adapter orchestration over exporter files."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.liveness import LivenessResult, probe_liveness
from xbits_ntm.ndpi.mapping import EventProvenanceBinding, build_event, build_fact_draft
from xbits_ntm.ndpi.model import ExporterRecord
from xbits_ntm.ndpi.reader import NdpiReadResult, ReadFailure, read_exporter


@dataclass(frozen=True)
class NdpiAdapterConfig:
    run_marker: str
    cid_seed: int
    binding: EventProvenanceBinding
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.run_marker:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "run_marker is required")
        if not isinstance(self.cid_seed, int) or isinstance(self.cid_seed, bool) or not 0 <= self.cid_seed <= 65535:
            raise NdpiAdapterError("E_CONTRACT_INVALID", "cid_seed must be 0..65535")


@dataclass(frozen=True)
class AdapterOutput:
    record: ExporterRecord
    fact_draft: dict | None
    event: dict | None


@dataclass(frozen=True)
class AdapterRun:
    outputs: tuple[AdapterOutput, ...] = field(default_factory=tuple)
    failures: tuple[ReadFailure, ...] = field(default_factory=tuple)
    read_result: NdpiReadResult | None = None


class NdpiAdapter:
    def __init__(self, config: NdpiAdapterConfig) -> None:
        self.config = config

    def process_record(self, record: ExporterRecord) -> AdapterOutput:
        if not self.config.enabled:
            return AdapterOutput(record=record, fact_draft=None, event=None)
        fact_draft = build_fact_draft(
            record,
            self.config.binding,
            run_marker=self.config.run_marker,
            cid_seed=self.config.cid_seed,
        )
        event = build_event(
            record,
            self.config.binding,
            run_marker=self.config.run_marker,
            cid_seed=self.config.cid_seed,
        )
        return AdapterOutput(record=record, fact_draft=fact_draft, event=event)

    def process_file(self, path: Path | str) -> AdapterRun:
        read_result = read_exporter(path)
        outputs = tuple(self.process_record(record) for record in read_result.records)
        return AdapterRun(outputs=outputs, failures=read_result.failures, read_result=read_result)

    def liveness(self, checker: Callable[[], bool], *, checked_at: str) -> LivenessResult:
        return probe_liveness(checker, checked_at=checked_at)
