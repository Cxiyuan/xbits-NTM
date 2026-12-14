"""At-least-once delivery service with retry and failure isolation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from xbits_ntm.delivery.clock import Clock, SystemClock
from xbits_ntm.delivery.errors import (
    DeliveryError,
    LocalStorageUnavailable,
    ReceiptValidationError,
    SinkRejected,
    SinkUnavailable,
)
from xbits_ntm.delivery.model import validate_event
from xbits_ntm.delivery.receipt import make_receipt, validate_receipt
from xbits_ntm.delivery.sink import EventSink
from xbits_ntm.delivery.spool import FileSpool, SpoolEntry


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay_seconds: float = 0.0
    max_delay_seconds: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.max_attempts, int) or self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if self.base_delay_seconds < 0 or self.max_delay_seconds < 0:
            raise ValueError("retry delays must be nonnegative")

    def delay(self, failed_attempt: int) -> float:
        delay = self.base_delay_seconds * (2 ** max(0, failed_attempt - 1))
        if self.max_delay_seconds:
            delay = min(delay, self.max_delay_seconds)
        return delay


@dataclass
class DeliveryMetrics:
    offered: int = 0
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    retry_attempts: int = 0
    failed_attempts: int = 0
    storage_failures: int = 0
    sink_unavailable: int = 0
    sink_rejected: int = 0
    pending: int = 0

    def to_mapping(self) -> dict[str, int]:
        return {
            "offered": self.offered,
            "accepted": self.accepted,
            "duplicates": self.duplicates,
            "rejected": self.rejected,
            "retry_attempts": self.retry_attempts,
            "failed_attempts": self.failed_attempts,
            "storage_failures": self.storage_failures,
            "sink_unavailable": self.sink_unavailable,
            "sink_rejected": self.sink_rejected,
            "pending": self.pending,
        }


@dataclass(frozen=True)
class RetryBatchResult:
    receipts: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    failures: tuple[dict[str, Any], ...] = field(default_factory=tuple)


class DeliveryService:
    def __init__(
        self,
        spool: FileSpool,
        sink: EventSink,
        *,
        policy: RetryPolicy | None = None,
        clock: Clock | None = None,
        metrics: DeliveryMetrics | None = None,
    ) -> None:
        self.spool = spool
        self.sink = sink
        self.policy = policy or RetryPolicy()
        self.clock = clock or SystemClock()
        self.metrics = metrics or DeliveryMetrics()

    def publish(self, event: Mapping[str, Any], *, enqueued_at: str | None = None) -> dict[str, Any]:
        validated = validate_event(event)
        self.metrics.offered += 1
        try:
            put_result = self.spool.put(validated, enqueued_at=enqueued_at or self.clock.now_utc())
        except SinkRejected as exc:
            self.metrics.rejected += 1
            self.metrics.pending = len(self.spool.pending())
            self.spool.record_failure(
                validated.event_id,
                0,
                exc.code,
                exc.message,
                recorded_at=self.clock.now_utc(),
                details={
                    "attempted_content_sha256": validated.content_sha256,
                    "attempted_semantic_sha256": validated.semantic_sha256,
                },
            )
            raise

        if put_result.status == "duplicate":
            existing = self.spool.receipt(validated.event_id)
            if existing is not None:
                self.metrics.duplicates += 1
                duplicate = make_receipt(
                    event_id=validated.event_id,
                    sink=self.sink.name,
                    accepted_at=self.clock.now_utc(),
                    status="duplicate",
                    retry_count=self.spool.failure_count(validated.event_id),
                    content_sha256=validated.content_sha256,
                )
                try:
                    self.spool.journal(
                        {
                            "op": "duplicate",
                            "event_id": validated.event_id,
                            "status": "already_acked",
                            "content_sha256": validated.content_sha256,
                            "recorded_at": duplicate["accepted_at"],
                        }
                    )
                except OSError as exc:
                    self.metrics.storage_failures += 1
                    raise LocalStorageUnavailable(
                        f"cannot journal duplicate delivery for {validated.event_id}: {exc}"
                    ) from exc
                self.metrics.pending = len(self.spool.pending())
                return duplicate

        try:
            return self._deliver_entry(put_result.entry)
        finally:
            self.metrics.pending = len(self.spool.pending())

    def _deliver_entry(self, entry: SpoolEntry, *, policy: RetryPolicy | None = None) -> dict[str, Any]:
        policy = policy or self.policy
        last_error: Exception | None = None
        for attempt in range(1, policy.max_attempts + 1):
            try:
                ack = self.sink.send(entry.event_id, entry.payload, entry.content_sha256)
                if ack is None:
                    raise SinkUnavailable("sink returned no acknowledgement; refusing silent drop")
                if ack.event_id != entry.event_id or ack.content_sha256 != entry.content_sha256:
                    raise SinkRejected("sink acknowledgement does not match the offered event")
                if ack.status not in {"accepted", "duplicate"}:
                    raise SinkRejected(f"sink acknowledgement status is not success: {ack.status}")
            except SinkRejected as exc:
                return self._fail_entry(entry, attempt, exc)
            except ReceiptValidationError as exc:
                rejection = SinkRejected(f"sink acknowledgement violates the receipt contract: {exc.message}")
                return self._fail_entry(entry, attempt, rejection)
            except (SinkUnavailable, OSError, TimeoutError) as exc:
                last_error = exc
                self.metrics.sink_unavailable += 1
                self._record_failure(entry, attempt, "E_SINK_UNAVAILABLE", str(exc))
                if attempt >= policy.max_attempts:
                    break
                self.metrics.retry_attempts += 1
                self.clock.sleep(policy.delay(attempt))
                continue

            try:
                retry_count = self.spool.failure_count(entry.event_id)
            except OSError as exc:
                self.metrics.storage_failures += 1
                raise LocalStorageUnavailable(
                    f"cannot read the delivery journal for {entry.event_id}: {exc}"
                ) from exc
            try:
                receipt = make_receipt(
                    event_id=entry.event_id,
                    sink=ack.sink or self.sink.name,
                    accepted_at=ack.accepted_at,
                    status=ack.status,
                    retry_count=retry_count,
                    content_sha256=ack.content_sha256,
                )
            except ReceiptValidationError as exc:
                rejection = SinkRejected(f"sink acknowledgement violates the receipt contract: {exc.message}")
                return self._fail_entry(entry, attempt, rejection)

            try:
                self.spool.save_receipt_only(receipt)
                self.spool.journal(
                    {
                        "op": "ack",
                        "event_id": entry.event_id,
                        "status": ack.status,
                        "retry_count": retry_count,
                        "content_sha256": receipt["content_sha256"],
                        "recorded_at": receipt["accepted_at"],
                    }
                )
                self.spool.journal(
                    {
                        "op": "delivered",
                        "event_id": entry.event_id,
                        "status": ack.status,
                        "attempt": attempt,
                        "retry_count": retry_count,
                        "content_sha256": entry.content_sha256,
                        "recorded_at": receipt["accepted_at"],
                    }
                )
            except OSError as exc:
                self.metrics.storage_failures += 1
                raise LocalStorageUnavailable(
                    f"cannot persist the delivery receipt/journal for {entry.event_id}: {exc}"
                ) from exc

            if ack.status == "accepted":
                self.metrics.accepted += 1
            else:
                self.metrics.duplicates += 1
            return receipt
        raise SinkUnavailable(f"delivery failed after {policy.max_attempts} attempt(s): {last_error}")

    def _record_failure(self, entry: SpoolEntry, attempt: int, code: str, message: str) -> None:
        self.metrics.failed_attempts += 1
        try:
            self.spool.record_failure(
                entry.event_id,
                attempt,
                code,
                message,
                recorded_at=self.clock.now_utc(),
            )
        except OSError as exc:
            self.metrics.storage_failures += 1
            raise LocalStorageUnavailable(
                f"cannot persist failure evidence for {entry.event_id}: {exc}"
            ) from exc

    def _fail_entry(
        self,
        entry: SpoolEntry,
        attempt: int,
        error: SinkRejected,
    ) -> dict[str, Any]:
        self.metrics.sink_rejected += 1
        self._record_failure(entry, attempt, error.code, error.message)
        self.metrics.pending = len(self.spool.pending())
        raise error

    def retry_pending(self, *, limit: int | None = None, policy: RetryPolicy | None = None) -> RetryBatchResult:
        entries = self.spool.pending()
        if limit is not None:
            entries = entries[:limit]
        receipts: list[dict[str, Any]] = []
        failures: list[dict[str, Any]] = []
        for entry in entries:
            try:
                receipts.append(self._deliver_entry(entry, policy=policy))
            except DeliveryError as exc:
                failures.append({"event_id": entry.event_id, "error_code": exc.code, "message": exc.message})
        self.metrics.pending = len(self.spool.pending())
        return RetryBatchResult(receipts=tuple(receipts), failures=tuple(failures))

    def status(self, event_id: str) -> dict[str, Any] | None:
        return self.spool.receipt(event_id)

    def replay_log(self) -> tuple[dict[str, Any], ...]:
        return self.spool.replay_log()
