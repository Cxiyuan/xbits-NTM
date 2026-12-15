"""nDPI adapter boundary for item 63 M1.

The adapter consumes an independent nDPI classification exporter, computes the
Community ID itself from the manifest seed and observed flow direction, and
emits only ``flow_classification`` observations.  It never emits
``signature_hit`` or a TRUE finding, and it never claims TLS certificate, SAN,
or fingerprint authority.
"""

from xbits_ntm.ndpi.adapter import AdapterOutput, AdapterRun, NdpiAdapter, NdpiAdapterConfig
from xbits_ntm.ndpi.community_id import (
    community_id_payload_from_proto,
    compute_community_id,
    compute_community_id_from_proto,
)
from xbits_ntm.ndpi.errors import NdpiAdapterError
from xbits_ntm.ndpi.liveness import LivenessResult, LivenessState, probe_liveness
from xbits_ntm.ndpi.mapping import (
    EventProvenanceBinding,
    TlsCrossCheck,
    build_event,
    build_fact_draft,
    cross_check_tls_value,
    emits_alert,
    validate_fact_draft,
    validate_non_alerting,
)
from xbits_ntm.ndpi.model import (
    Classification,
    ExporterRecord,
    NdpiProvenance,
    QuicObservation,
    RiskBit,
    TlsObservation,
    Tuple5,
)
from xbits_ntm.ndpi.raw_hint import NormalizedHint, normalize_raw_hint
from xbits_ntm.ndpi.reader import NdpiReadResult, ReadFailure, read_exporter
from xbits_ntm.ndpi.u8 import U8Comparison, U8Pair, build_u8_pair, compare_u8_conclusions

__all__ = [
    "AdapterOutput",
    "AdapterRun",
    "Classification",
    "EventProvenanceBinding",
    "ExporterRecord",
    "LivenessResult",
    "LivenessState",
    "NdpiAdapter",
    "NdpiAdapterConfig",
    "NdpiAdapterError",
    "NdpiProvenance",
    "NdpiReadResult",
    "NormalizedHint",
    "QuicObservation",
    "ReadFailure",
    "RiskBit",
    "TlsCrossCheck",
    "TlsObservation",
    "Tuple5",
    "U8Comparison",
    "U8Pair",
    "build_event",
    "build_fact_draft",
    "build_u8_pair",
    "compare_u8_conclusions",
    "community_id_payload_from_proto",
    "compute_community_id",
    "compute_community_id_from_proto",
    "cross_check_tls_value",
    "emits_alert",
    "normalize_raw_hint",
    "probe_liveness",
    "read_exporter",
    "validate_fact_draft",
    "validate_non_alerting",
]
