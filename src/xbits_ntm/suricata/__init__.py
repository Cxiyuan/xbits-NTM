"""Suricata adapter package (item 63 M1-03A)."""

from .adapter import SuricataAdapter, SuricataRunContext
from .config import parse_suricata_config_text, verify_suricata_config, verify_suricata_config_file
from .contract import ContractIdentity, contract_identity_from_bytes, load_contract_identity
from .errors import (
    ConfigVerificationError,
    FieldAuthorityError,
    RuleIdentityError,
    SuricataAdapterError,
    SuricataMappingError,
)
from .eve import EveLine, EveReadResult, read_eve, read_eve_bytes, read_eve_text
from .fields import FieldRegistryIndex, assert_tls_fingerprint_authority
from .rules import (
    RuleAvailability,
    RuleIdentityIndex,
    parse_rule_file,
    parse_rule_line,
    parse_rule_load_log_text,
    read_rule_file,
    read_rule_load_log,
    resolve_rule_availability,
    split_rule_options,
)
from .stats import parse_stats_text, read_stats
from .types import (
    ConfigCheck,
    ConfigVerification,
    MappedEveResult,
    ParseFailure,
    ProtocolObservation,
    RuleIdentity,
    RuleLoadReport,
    SignatureHit,
    StatsReadResult,
    StatsSnapshot,
    parse_utc_microseconds,
    utc_microseconds,
)

__all__ = [
    "ConfigCheck",
    "ConfigVerification",
    "ConfigVerificationError",
    "ContractIdentity",
    "EveLine",
    "EveReadResult",
    "FieldAuthorityError",
    "FieldRegistryIndex",
    "MappedEveResult",
    "ParseFailure",
    "ProtocolObservation",
    "RuleAvailability",
    "RuleIdentity",
    "RuleIdentityError",
    "RuleIdentityIndex",
    "RuleLoadReport",
    "SignatureHit",
    "StatsReadResult",
    "StatsSnapshot",
    "SuricataAdapter",
    "SuricataAdapterError",
    "SuricataMappingError",
    "SuricataRunContext",
    "assert_tls_fingerprint_authority",
    "contract_identity_from_bytes",
    "load_contract_identity",
    "parse_rule_file",
    "parse_rule_line",
    "parse_rule_load_log_text",
    "parse_stats_text",
    "parse_suricata_config_text",
    "parse_utc_microseconds",
    "read_eve",
    "read_eve_bytes",
    "read_eve_text",
    "read_rule_file",
    "read_rule_load_log",
    "read_stats",
    "resolve_rule_availability",
    "split_rule_options",
    "utc_microseconds",
    "verify_suricata_config",
    "verify_suricata_config_file",
]
