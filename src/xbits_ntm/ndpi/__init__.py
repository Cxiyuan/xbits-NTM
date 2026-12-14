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
    build_event,
    build_fact_draft,
    emits_alert,
    validate_fact_draft,
    validate_non_alerting,
)
from xbits_ntm.ndpi.model import Classification, ExporterRecord, NdpiProvenance, RiskBit, Tuple5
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
    "ReadFailure",
    "RiskBit",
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
    "emits_alert",
    "probe_liveness",
    "read_exporter",
    "validate_fact_draft",
    "validate_non_alerting",
]
