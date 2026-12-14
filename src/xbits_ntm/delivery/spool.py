"""Durable local spool with event_id idempotency and replayable journal."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from xbits_ntm.delivery.clock import Clock, SystemClock
from xbits_ntm.delivery.errors import ReceiptValidationError, SinkRejected
from xbits_ntm.delivery.model import ValidatedEvent, canonical_json_bytes, sha256_bytes
from xbits_ntm.delivery.receipt import validate_receipt
from xbits_ntm.delivery.storage import atomic_write_bytes, atomic_write_json


@dataclass(frozen=True)
class SpoolEntry:
    event_id: str
    content_sha256: str
    semantic_sha256: str
    payload: bytes
    enqueued_at: str
    sequence: int
    path: Path
    meta_path: Path


@dataclass(frozen=True)
class SpoolPutResult:
    status: str
    entry: SpoolEntry


class FileSpool:
    """A per-event file spool that keeps payloads until explicitly purged."""

    def __init__(self, root: Path | str, *, clock: Clock | None = None) -> None:
        self.root = Path(root)
        self.events_dir = self.root / "events"
        self.receipts_dir = self.root / "receipts"
        self.failures_dir = self.root / "failures"
        self.log_path = self.root / "delivery.log"
        self.sequence_path = self.root / "sequence"
        for directory in (self.events_dir, self.receipts_dir, self.failures_dir):
            directory.mkdir(parents=True, exist_ok=True)
        self.clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._journal_seq = self._count_log_lines()

    def _count_log_lines(self) -> int:
        if not self.log_path.is_file():
            return 0
        return sum(1 for line in self.log_path.read_text(encoding="utf-8").splitlines() if line)

    def _event_path(self, event_id: str) -> Path:
        return self.events_dir / f"{event_id}.json"

    def _meta_path(self, event_id: str) -> Path:
        return self.events_dir / f"{event_id}.meta.json"

    def _receipt_path(self, event_id: str) -> Path:
        return self.receipts_dir / f"{event_id}.json"

    def _next_sequence(self) -> int:
        with self._lock:
            try:
                current = int(self.sequence_path.read_text(encoding="utf-8").strip())
            except (OSError, ValueError):
                current = 0
            following = current + 1
            atomic_write_bytes(self.sequence_path, f"{following}\n".encode("ascii"))
            return following

    def _entry(self, event_id: str) -> SpoolEntry | None:
        event_path = self._event_path(event_id)
        if not event_path.is_file():
            return None
        meta_path = self._meta_path(event_id)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
        payload = event_path.read_bytes()
        return SpoolEntry(
            event_id=event_id,
            content_sha256=sha256_bytes(payload),
            semantic_sha256=meta.get("semantic_sha256", ""),
            payload=payload,
            enqueued_at=meta.get("enqueued_at", ""),
            sequence=int(meta.get("sequence", 0)),
            path=event_path,
            meta_path=meta_path,
        )

    def put(self, event: ValidatedEvent, *, enqueued_at: str | None = None) -> SpoolPutResult:
        event_path = self._event_path(event.event_id)
        if event_path.exists():
            existing = event_path.read_bytes()
            if existing == event.payload:
                entry = self._entry(event.event_id)
                if entry is None:  # pragma: no cover - path existed immediately above
                    raise ReceiptValidationError("spool event disappeared during duplicate check")
                return SpoolPutResult("duplicate", entry)
            raise SinkRejected(f"event_id {event.event_id} already exists with different content")
        sequence = self._next_sequence()
        enqueued = enqueued_at or self.clock.now_utc()
        meta = {
            "event_id": event.event_id,
            "sequence": sequence,
            "enqueued_at": enqueued,
            "content_sha256": event.content_sha256,
            "semantic_sha256": event.semantic_sha256,
        }
        try:
            atomic_write_bytes(event_path, event.payload, exclusive=True)
        except FileExistsError:
            existing = event_path.read_bytes()
            if existing == event.payload:
                entry = self._entry(event.event_id)
                if entry is None:  # pragma: no cover
                    raise ReceiptValidationError("spool event disappeared during duplicate check")
                return SpoolPutResult("duplicate", entry)
            raise SinkRejected(f"event_id {event.event_id} already exists with different content")
        atomic_write_json(self._meta_path(event.event_id), meta)
        entry = SpoolEntry(
            event_id=event.event_id,
            content_sha256=event.content_sha256,
            semantic_sha256=event.semantic_sha256,
            payload=event.payload,
            enqueued_at=enqueued,
            sequence=sequence,
            path=event_path,
            meta_path=self._meta_path(event.event_id),
        )
        self.journal(
            {
                "op": "enqueue",
                "event_id": event.event_id,
                "content_sha256": event.content_sha256,
                "semantic_sha256": event.semantic_sha256,
                "recorded_at": enqueued,
            }
        )
        return SpoolPutResult("accepted", entry)

    def get(self, event_id: str) -> SpoolEntry | None:
        return self._entry(event_id)

    def pending(self) -> tuple[SpoolEntry, ...]:
        entries: list[SpoolEntry] = []
        for path in self.events_dir.glob("*.json"):
            if path.name.endswith(".meta.json"):
                continue
            event_id = path.stem
            if self._receipt_path(event_id).exists():
                continue
            entry = self._entry(event_id)
            if entry is not None:
                entries.append(entry)
        return tuple(sorted(entries, key=lambda item: (item.sequence, item.event_id)))

    def receipt(self, event_id: str) -> dict[str, Any] | None:
        path = self._receipt_path(event_id)
        if not path.is_file():
            return None
        try:
            receipt = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReceiptValidationError(f"cannot read receipt for {event_id}: {exc}") from exc
        validate_receipt(receipt)
        return receipt

    def save_receipt(self, receipt: Mapping[str, Any]) -> None:
        return self._save_receipt(receipt, journal=True)

    def _save_receipt(self, receipt: Mapping[str, Any], *, journal: bool) -> None:
        validate_receipt(receipt)
        entry = self.get(receipt["event_id"])
        if entry is None:
            raise ReceiptValidationError("cannot acknowledge an event absent from the spool")
        if entry.content_sha256 != receipt["content_sha256"]:
            raise ReceiptValidationError("receipt content_sha256 does not match the spooled event")
        atomic_write_json(self._receipt_path(receipt["event_id"]), receipt)
        if journal:
            self.journal(
                {
                    "op": "ack",
                    "event_id": receipt["event_id"],
                    "status": receipt["status"],
                    "retry_count": receipt["retry_count"],
                    "content_sha256": receipt["content_sha256"],
                    "recorded_at": receipt["accepted_at"],
                }
            )

    def save_receipt_only(self, receipt: Mapping[str, Any]) -> None:
        self._save_receipt(receipt, journal=False)

    def failure_count(self, event_id: str) -> int:
        """Return the cumulative number of recorded failures for an event."""

        return sum(
            1
            for record in self.replay_log()
            if record.get("op") == "failure" and record.get("event_id") == event_id
        )

    def record_failure(
        self,
        event_id: str,
        attempt: int,
        error_code: str,
        message: str,
        *,
        recorded_at: str,
        details: Mapping[str, Any] | None = None,
    ) -> Path:
        entry = self.get(event_id)
        failure_dir = self.failures_dir / event_id
        failure_dir.mkdir(parents=True, exist_ok=True)
        path = failure_dir / f"attempt-{attempt:04d}.json"
        suffix = 1
        while path.exists():
            path = failure_dir / f"attempt-{attempt:04d}-{suffix}.json"
            suffix += 1
        record = {
            "event_id": event_id,
            "attempt": attempt,
            "error_code": error_code,
            "message": message,
            "recorded_at": recorded_at,
            "content_sha256": entry.content_sha256 if entry is not None else None,
            "semantic_sha256": entry.semantic_sha256 if entry is not None else None,
            "details": dict(details or {}),
        }
        atomic_write_json(path, record)
        self.journal(
            {
                "op": "failure",
                "event_id": event_id,
                "attempt": attempt,
                "error_code": error_code,
                "content_sha256": record["content_sha256"],
                "recorded_at": recorded_at,
            }
        )
        return path

    def journal(self, record: Mapping[str, Any]) -> None:
        with self._lock:
            self._journal_seq += 1
            entry = {"seq": self._journal_seq, **record}
            self.root.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
                stream.flush()
                os.fsync(stream.fileno())

    def replay_log(self) -> tuple[dict[str, Any], ...]:
        return replay_delivery_log(self.log_path)

    def spool_sha256(self) -> str:
        digest = hashlib.sha256()
        for entry in sorted(self.pending(), key=lambda item: item.event_id):
            digest.update(entry.event_id.encode("ascii"))
            digest.update(b"\0")
            digest.update(entry.payload)
            digest.update(b"\0")
        return digest.hexdigest()


def replay_delivery_log(path: Path | str) -> tuple[dict[str, Any], ...]:
    source = Path(path)
    if not source.is_file():
        return ()
    records: list[dict[str, Any]] = []
    previous_seq = 0
    for line_number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        if not line:
            raise ReceiptValidationError(f"blank delivery log line {line_number}")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ReceiptValidationError(f"invalid delivery log line {line_number}: {exc}") from exc
        if not isinstance(record, dict):
            raise ReceiptValidationError(f"delivery log line {line_number} is not an object")
        sequence = record.get("seq")
        if not isinstance(sequence, int) or sequence <= previous_seq:
            raise ReceiptValidationError(f"delivery log seq is not strictly increasing at line {line_number}")
        previous_seq = sequence
        records.append(record)
    return tuple(records)
