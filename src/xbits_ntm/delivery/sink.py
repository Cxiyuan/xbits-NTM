"""Transport-neutral sinks and failure injection for delivery tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable, Protocol

from xbits_ntm.delivery.clock import Clock, SystemClock
from xbits_ntm.delivery.errors import SinkRejected
from xbits_ntm.delivery.model import sha256_bytes
from xbits_ntm.delivery.receipt import SinkAck
from xbits_ntm.delivery.storage import atomic_write_bytes


FailureHook = Callable[[str, bytes, int], bool | None]


class EventSink(Protocol):
    name: str

    def send(self, event_id: str, payload: bytes, content_sha256: str) -> SinkAck | None: ...


class MockSink:
    """In-memory sink with deterministic at-least-once semantics and injection."""

    name = "mock-sink"

    def __init__(
        self,
        *,
        clock: Clock | None = None,
        failure_hook: FailureHook | None = None,
        drop_attempts: tuple[int, ...] = (),
    ) -> None:
        self.clock = clock or SystemClock()
        self.failure_hook = failure_hook
        self.drop_attempts = frozenset(drop_attempts)
        self.attempts: dict[str, int] = {}
        self.objects: dict[str, bytes] = {}
        self.sent_payloads: list[bytes] = []
        self.accepted_count = 0
        self.duplicate_count = 0
        self.rejected_count = 0

    def send(self, event_id: str, payload: bytes, content_sha256: str) -> SinkAck | None:
        attempt = self.attempts.get(event_id, 0) + 1
        self.attempts[event_id] = attempt
        self.sent_payloads.append(bytes(payload))
        actual = sha256_bytes(payload)
        if actual != content_sha256:
            self.rejected_count += 1
            raise SinkRejected("content_sha256 does not match the offered payload")
        if self.failure_hook is not None:
            hook_result = self.failure_hook(event_id, payload, attempt)
            if hook_result is False:
                return None
        if attempt in self.drop_attempts:
            return None
        accepted_at = self.clock.now_utc()
        if event_id in self.objects:
            if self.objects[event_id] == payload:
                self.duplicate_count += 1
                return SinkAck(event_id, self.name, accepted_at, "duplicate", actual)
            self.rejected_count += 1
            raise SinkRejected("event_id already exists with different content")
        self.objects[event_id] = bytes(payload)
        self.accepted_count += 1
        return SinkAck(event_id, self.name, accepted_at, "accepted", actual)


class FileSpoolSink:
    """Durable file sink that persists an event before returning an acknowledgement."""

    name = "file-spool"

    def __init__(self, root: Path | str, *, clock: Clock | None = None) -> None:
        self.root = Path(root)
        self.clock = clock or SystemClock()
        self.objects_dir = self.root / "objects"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.root / "sink.log"
        self._journal_seq = self._count_log_lines()
        self.accepted_count = 0
        self.duplicate_count = 0
        self.rejected_count = 0

    def _count_log_lines(self) -> int:
        if not self.log_path.is_file():
            return 0
        return sum(1 for line in self.log_path.read_text(encoding="utf-8").splitlines() if line)

    def _journal(self, record: dict) -> None:
        self._journal_seq += 1
        entry = {"seq": self._journal_seq, **record}
        self.root.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def _object_path(self, event_id: str) -> Path:
        return self.objects_dir / f"{event_id}.json"

    def send(self, event_id: str, payload: bytes, content_sha256: str) -> SinkAck | None:
        actual = sha256_bytes(payload)
        if actual != content_sha256:
            self.rejected_count += 1
            raise SinkRejected("content_sha256 does not match the offered payload")
        path = self._object_path(event_id)
        accepted_at = self.clock.now_utc()
        if path.exists():
            existing = path.read_bytes()
            if existing == payload:
                self.duplicate_count += 1
                self._journal({"op": "sink_duplicate", "event_id": event_id, "content_sha256": actual, "recorded_at": accepted_at})
                return SinkAck(event_id, self.name, accepted_at, "duplicate", actual)
            self.rejected_count += 1
            self._journal({"op": "sink_reject", "event_id": event_id, "content_sha256": actual, "recorded_at": accepted_at})
            raise SinkRejected("event_id already exists with different content")
        try:
            atomic_write_bytes(path, payload, exclusive=True)
        except FileExistsError:
            existing = path.read_bytes()
            if existing == payload:
                self.duplicate_count += 1
                self._journal({"op": "sink_duplicate", "event_id": event_id, "content_sha256": actual, "recorded_at": accepted_at})
                return SinkAck(event_id, self.name, accepted_at, "duplicate", actual)
            self.rejected_count += 1
            raise SinkRejected("event_id already exists with different content")
        self.accepted_count += 1
        self._journal({"op": "sink_accept", "event_id": event_id, "content_sha256": actual, "recorded_at": accepted_at})
        return SinkAck(event_id, self.name, accepted_at, "accepted", actual)

    def read_object(self, event_id: str) -> bytes:
        return self._object_path(event_id).read_bytes()


class FailureInjectingSink:
    """Decorator for injecting sink failures before delegating to a real sink."""

    def __init__(self, delegate: EventSink, failure_hook: FailureHook) -> None:
        self.delegate = delegate
        self.failure_hook = failure_hook
        self.name = delegate.name
        self.attempts: dict[str, int] = {}

    def send(self, event_id: str, payload: bytes, content_sha256: str) -> SinkAck | None:
        attempt = self.attempts.get(event_id, 0) + 1
        self.attempts[event_id] = attempt
        if self.failure_hook(event_id, payload, attempt) is False:
            return None
        return self.delegate.send(event_id, payload, content_sha256)
