"""Zeek log-set ingestion, merge, and authority mapping for item 63.

The package is deliberately read-only: it turns Zeek ASCII logs and a Zeek
script/config inventory into deterministic session facts and parse/health
observations.  It never computes a Community ID, and it never overrides the
frozen field-authority table.
"""

from .errors import ZeekContractError, ZeekError, ZeekParseError
from .model import (
    FIELD_STATES,
    BadLine,
    CommunityIdPolicy,
    FieldState,
    ParseHealth,
    RawRecordRef,
    SessionFact,
    ZeekLog,
    ZeekLogSet,
    ZeekRecord,
)
from .reader import read_zeek_log, read_zeek_log_set, read_zeek_log_set_from_files
from .inventory import ZeekInventory, resolve_community_id_policy
from .authority import FieldAuthority, FieldRegistry, build_field_state
from .smb import split_smb_username
from .capture_loss import CaptureLossObservation, evaluate_capture_loss, evaluate_flow_loss
from .mapping import map_record
from .merge import MergeResult, merge_log_set

__all__ = [
    "FIELD_STATES",
    "BadLine",
    "CaptureLossObservation",
    "CommunityIdPolicy",
    "FieldAuthority",
    "FieldRegistry",
    "FieldState",
    "MergeResult",
    "ParseHealth",
    "RawRecordRef",
    "SessionFact",
    "ZeekContractError",
    "ZeekError",
    "ZeekInventory",
    "ZeekLog",
    "ZeekLogSet",
    "ZeekParseError",
    "ZeekRecord",
    "build_field_state",
    "evaluate_capture_loss",
    "evaluate_flow_loss",
    "map_record",
    "merge_log_set",
    "read_zeek_log",
    "read_zeek_log_set",
    "read_zeek_log_set_from_files",
    "resolve_community_id_policy",
    "split_smb_username",
]
