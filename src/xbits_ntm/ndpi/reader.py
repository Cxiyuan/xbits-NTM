"""Resilient JSONL reader for an independent nDPI exporter."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.model import ExporterRecord


@dataclass(frozen=True)
class ReadFailure:
    line_number: int
    byte_offset: int
    error_code: str
    message: str
    raw_sha256: str | None = None
    stage: str = "read"
    reason_code: str = "R_MALFORMED_RECORD"

    def to_mapping(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "byte_offset": self.byte_offset,
            "error_code": self.error_code,
            "reason_code": self.reason_code,
            "message": self.message,
            "raw_sha256": self.raw_sha256,
            "stage": self.stage,
        }


@dataclass(frozen=True)
class NdpiReadResult:
    records: tuple[ExporterRecord, ...] = field(default_factory=tuple)
    failures: tuple[ReadFailure, ...] = field(default_factory=tuple)
    file_sha256: str = ""
    bytes_read: int = 0
    line_count: int = 0


def read_exporter(path: Path | str, *, strict: bool = False) -> NdpiReadResult:
    """Read complete exporter records and retain every bad line as a failure row."""

    source = Path(path)
    records: list[ExporterRecord] = []
    failures: list[ReadFailure] = []
    digest = hashlib.sha256()
    byte_offset = 0
    line_count = 0
    try:
        stream = source.open("rb")
    except OSError as exc:
        raise NdpiAdapterError("E_RAW_DECODE", f"cannot open exporter input {source}: {exc}") from exc

    with stream:
        for raw_line in stream:
            line_count += 1
            digest.update(raw_line)
            line = raw_line.rstrip(b"\r\n")
            raw_sha256 = hashlib.sha256(line).hexdigest()
            current_offset = byte_offset
            byte_offset += len(raw_line)
            if not line:
                failure = ReadFailure(
                    line_count,
                    current_offset,
                    "E_RAW_DECODE",
                    "blank exporter line",
                    raw_sha256,
                )
                failures.append(failure)
                if strict:
                    raise NdpiAdapterError("E_RAW_DECODE", f"line {line_count}: blank exporter line")
                continue
            try:
                payload = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                failure = ReadFailure(
                    line_count,
                    current_offset,
                    "E_RAW_DECODE",
                    f"invalid UTF-8 or JSON: {exc}",
                    raw_sha256,
                )
                failures.append(failure)
                if strict:
                    raise NdpiAdapterError("E_RAW_DECODE", f"line {line_count}: {failure.message}") from exc
                continue
            declared_raw_sha = payload.get("raw_sha256") if isinstance(payload, dict) else None
            if declared_raw_sha is not None and declared_raw_sha != raw_sha256:
                failure = ReadFailure(
                    line_count,
                    current_offset,
                    "E_RAW_DECODE",
                    "declared raw_sha256 does not match the exporter line bytes",
                    raw_sha256,
                )
                failures.append(failure)
                if strict:
                    raise NdpiAdapterError("E_RAW_DECODE", f"line {line_count}: {failure.message}")
                continue
            try:
                record = ExporterRecord.from_mapping(
                    payload,
                    source_path=str(source),
                    record_line=line_count,
                    byte_offset=current_offset,
                    raw_sha256=raw_sha256,
                )
            except NdpiAdapterError as exc:
                reason = "R_FIELD_ENUM_UNKNOWN" if exc.code == "E_FIELD_ENUM_UNKNOWN" else "R_MALFORMED_RECORD"
                failure = ReadFailure(
                    line_count,
                    current_offset,
                    exc.code,
                    exc.message,
                    raw_sha256,
                    reason_code=reason,
                )
                failures.append(failure)
                if strict:
                    raise
                continue
            records.append(record)

    return NdpiReadResult(
        records=tuple(records),
        failures=tuple(failures),
        file_sha256=digest.hexdigest(),
        bytes_read=byte_offset,
        line_count=line_count,
    )
