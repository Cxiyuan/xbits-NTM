"""At-least-once delivery over a durable local spool.

The delivery layer is transport-neutral: the same ``EventSink`` protocol and
``DeliveryService`` semantics are intended for the M1 file spool and later
Kafka/API adapters.  Delivery acknowledgements never replace a semantic verdict
and never mutate the event payload.
"""

from xbits_ntm.delivery.clock import Clock, SystemClock
from xbits_ntm.delivery.errors import (
    DeliveryError,
    EvidenceValidationError,
    LocalStorageUnavailable,
    ReceiptValidationError,
    SinkRejected,
    SinkUnavailable,
)
from xbits_ntm.delivery.evidence import build_manifest, load_and_validate_manifest, validate_manifest, write_manifest
from xbits_ntm.delivery.model import ValidatedEvent, canonical_json_bytes, validate_event
from xbits_ntm.delivery.receipt import (
    RECEIPT_FIELDS,
    SinkAck,
    make_receipt,
    receipt_is_semantic_pass,
    validate_receipt,
)
from xbits_ntm.delivery.service import DeliveryMetrics, DeliveryService, RetryBatchResult, RetryPolicy
from xbits_ntm.delivery.sink import EventSink, FailureInjectingSink, FileSpoolSink, MockSink
from xbits_ntm.delivery.spool import FileSpool, SpoolEntry, SpoolPutResult, replay_delivery_log

__all__ = [
    "Clock",
    "DeliveryError",
    "DeliveryMetrics",
    "DeliveryService",
    "EvidenceValidationError",
    "EventSink",
    "FailureInjectingSink",
    "FileSpool",
    "FileSpoolSink",
    "LocalStorageUnavailable",
    "MockSink",
    "RECEIPT_FIELDS",
    "ReceiptValidationError",
    "RetryBatchResult",
    "RetryPolicy",
    "SinkAck",
    "SinkRejected",
    "SinkUnavailable",
    "SpoolEntry",
    "SpoolPutResult",
    "SystemClock",
    "ValidatedEvent",
    "canonical_json_bytes",
    "build_manifest",
    "load_and_validate_manifest",
    "make_receipt",
    "receipt_is_semantic_pass",
    "replay_delivery_log",
    "validate_event",
    "validate_manifest",
    "validate_receipt",
    "write_manifest",
]
