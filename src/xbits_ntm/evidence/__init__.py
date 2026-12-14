"""Recorder evidence resolver package (item 63 M1-05)."""

from .errors import EvidenceError, EvidenceGateError, EvidenceIndexError, EvidenceResolutionError
from .index import SCHEMA_PATH, load_index, validate_index
from .projection import project_evidence_key, validate_manifest_projection, validate_projection
from .replay import (
    assert_replay_command_binds_evidence,
    build_replay_command,
    replay_command_binds_evidence,
)
from .resolver import (
    EVIDENCE_EXPIRED,
    EVIDENCE_UNRESOLVED,
    assert_true_evidence,
    resolve_evidence,
    resolve_from_path,
    supports_true_evidence,
    validate_true_evidence,
)
from .timeutil import parse_utc_microseconds, utc_microseconds
from .types import EvidenceResolution, EvidenceViolation

__all__ = [
    "EVIDENCE_EXPIRED",
    "EVIDENCE_UNRESOLVED",
    "EvidenceError",
    "EvidenceGateError",
    "EvidenceIndexError",
    "EvidenceResolution",
    "EvidenceResolutionError",
    "EvidenceViolation",
    "SCHEMA_PATH",
    "assert_replay_command_binds_evidence",
    "assert_true_evidence",
    "build_replay_command",
    "load_index",
    "parse_utc_microseconds",
    "project_evidence_key",
    "replay_command_binds_evidence",
    "resolve_evidence",
    "resolve_from_path",
    "supports_true_evidence",
    "utc_microseconds",
    "validate_index",
    "validate_manifest_projection",
    "validate_projection",
    "validate_true_evidence",
]
