#!/usr/bin/env python3
"""Generate deterministic tester-owned UI contract fixtures for the frozen contract.

The source of truth is the frozen scenario manifest (scenarios.v1.json) plus
the byte-pinned OpenAPI document stored beside this script.  Every response
payload is derived from the frozen schema shape and validated against that
schema by verify_ui_fixtures.py before upload.

The generated artifact is deterministic: it contains no wall-clock values,
random identifiers, absolute local paths or environment-dependent ordering.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import yaml

GENERATOR_NAME = "capture-gateway-ui-fixtures-generator"
DEFAULT_GENERATOR_VERSION = "1.1.0"

# Frozen 0.4.0 defaults.  Every binding field is overridable by CLI argument or
# CI workflow input so the same generator/scenario source can be re-run for a
# later frozen head without editing constants.
DEFAULT_CONTRACT_VERSION = "0.4.0"
DEFAULT_HEAD_SHA = "aa574a6c70beac9d77fd21b459cebfcc67b7abf3"
DEFAULT_OPENAPI_SHA256 = (
    "85abb08e437a137d76535c623550fe217a5ff11947aabd91f55273e0ce6a0096"
)
DEFAULT_FIXTURE_CASES = [
    "HEALTHY",
    "ZERO",
    "NULL_SELECTED",
    "STATE_SERVICE_DEGRADED",
    "STATE_UPLOAD_RETRY",
    "STATE_RESOURCE_WATERMARK",
    "STATE_STALE_OFFLINE",
    "GAPS",
    "EMPTY",
    "AUTH_401",
    "SERVER_5XX",
    "V03_MISSING",
]

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[3]
SCENARIO_PATH = SCRIPT_DIR / "scenarios.v1.json"
OPENAPI_PATH = SCRIPT_DIR / "contracts" / "openapi-v0.4.0.yaml"
DEFAULT_OUTPUT = REPO_ROOT / "poc-artifacts" / "ui-fixtures"

T0 = "2026-12-15T00:00:00Z"
HASH_A = "sha256:" + ("a" * 64)
HASH_B = "sha256:" + ("b" * 64)
HASH_C = "sha256:" + ("c" * 64)
SHA_D = "d" * 64
SHA_E = "e" * 64
FIXTURE_REQUEST_ID = "req-fixture-0001"
SERVICE_COMMIT = DEFAULT_HEAD_SHA
SERVICE_VERSION = DEFAULT_CONTRACT_VERSION
CSRF_TOKEN = "csrf-fixture-token-0123456789abcdef0123456789abcdef"
PROTECTED_EXEMPT = {"POST /v1/ui/session"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode("utf-8")


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def merge_override(base: Any, override: Any) -> Any:
    """Recursively merge objects; replace scalars, lists and explicit nulls."""
    if isinstance(base, dict) and isinstance(override, dict):
        merged = copy.deepcopy(base)
        for key, value in override.items():
            if key in merged:
                merged[key] = merge_override(merged[key], value)
            else:
                merged[key] = copy.deepcopy(value)
        return merged
    return copy.deepcopy(override)


PATH_TOKEN = re.compile(r"([A-Za-z0-9_]+)(?:\[([0-9]+)\])?")


def parse_path(path: str) -> list[tuple[str, int | None]]:
    tokens: list[tuple[str, int | None]] = []
    for part in path.split("."):
        match = PATH_TOKEN.fullmatch(part)
        if not match:
            raise ValueError(f"unsupported mutation path component: {part!r}")
        tokens.append((match.group(1), int(match.group(2)) if match.group(2) else None))
    return tokens


def set_path(document: Any, path: str, value: Any) -> None:
    tokens = parse_path(path)
    current = document
    for index, (key, item_index) in enumerate(tokens):
        last = index == len(tokens) - 1
        if not isinstance(current, dict):
            raise ValueError(f"cannot traverse key {key!r} in non-object at {path!r}")
        if key not in current:
            if item_index is not None:
                raise ValueError(f"missing list {key!r} at {path!r}")
            current[key] = None
        if item_index is not None:
            sequence = current[key]
            if not isinstance(sequence, list):
                raise ValueError(f"{key!r} is not a list at {path!r}")
            if item_index >= len(sequence):
                raise ValueError(f"index {item_index} out of range at {path!r}")
            if last:
                sequence[item_index] = copy.deepcopy(value)
            else:
                current = sequence[item_index]
        else:
            if last:
                current[key] = copy.deepcopy(value)
            else:
                current = current[key]


def get_path(document: Any, path: str) -> Any:
    current = document
    for key, item_index in parse_path(path):
        if not isinstance(current, dict) or key not in current:
            raise KeyError(f"missing key {key!r} in {path!r}")
        current = current[key]
        if item_index is not None:
            if not isinstance(current, list) or item_index >= len(current):
                raise KeyError(f"missing index {item_index} in {path!r}")
            current = current[item_index]
    return current


def error_envelope(
    code: str,
    message: str,
    request_id: str,
    timestamp: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {
        "code": code,
        "message": message,
        "request_id": request_id,
        "timestamp": timestamp,
    }
    if details is not None:
        error["details"] = copy.deepcopy(details)
    return {"error": error}


def response(
    status: int,
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    response_headers = {"Content-Type": "application/json"}
    if headers:
        response_headers.update(headers)
    if status == 204:
        response_headers = headers or {}
    return {"status": status, "headers": response_headers, "body": body}


def resolve_openapi_ref(document: dict[str, Any], value: Any) -> Any:
    """Resolve a local OpenAPI reference and reject indirection failures."""
    seen: set[str] = set()
    current = value
    while isinstance(current, dict) and "$ref" in current:
        reference = current["$ref"]
        if not isinstance(reference, str) or not reference.startswith("#/"):
            raise SystemExit(f"unsupported OpenAPI reference: {reference!r}")
        if reference in seen:
            raise SystemExit(f"cyclic OpenAPI reference: {reference}")
        seen.add(reference)
        target: Any = document
        for component in reference[2:].split("/"):
            component = component.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or component not in target:
                raise SystemExit(f"unresolvable OpenAPI reference: {reference}")
            target = target[component]
        current = target
    return current


def openapi_json_response_contract(
    openapi: dict[str, Any],
    method: str,
    path: str,
) -> tuple[int, set[str]]:
    """Return the unique successful status and required JSON object fields."""
    paths = openapi.get("paths")
    if not isinstance(paths, dict) or path not in paths:
        raise SystemExit(f"frozen OpenAPI does not declare path {path}")
    operation = resolve_openapi_ref(openapi, paths[path])
    if not isinstance(operation, dict):
        raise SystemExit(f"frozen OpenAPI path {path} is not an object")
    operation = operation.get(method.lower())
    if not isinstance(operation, dict):
        raise SystemExit(f"frozen OpenAPI does not declare {method.upper()} {path}")
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        raise SystemExit(f"frozen OpenAPI {method.upper()} {path} has no responses")
    successful = [str(code) for code in responses if re.fullmatch(r"2[0-9][0-9]", str(code))]
    if len(successful) != 1:
        raise SystemExit(
            f"frozen OpenAPI {method.upper()} {path} must declare exactly one 2xx response, "
            f"got {successful}"
        )
    status_code = int(successful[0])
    response_object = resolve_openapi_ref(openapi, responses[successful[0]])
    if not isinstance(response_object, dict):
        raise SystemExit(f"successful response for {method.upper()} {path} is not an object")
    content = response_object.get("content")
    json_content = content.get("application/json") if isinstance(content, dict) else None
    schema = json_content.get("schema") if isinstance(json_content, dict) else None
    schema = resolve_openapi_ref(openapi, schema)
    if not isinstance(schema, dict):
        raise SystemExit(
            f"successful response for {method.upper()} {path} has no JSON object schema"
        )
    if schema.get("type") not in {None, "object"}:
        raise SystemExit(
            f"successful response for {method.upper()} {path} must be an object schema"
        )
    required = schema.get("required")
    if not isinstance(required, list) or not all(isinstance(item, str) for item in required):
        raise SystemExit(
            f"successful response for {method.upper()} {path} must declare schema.required"
        )
    return status_code, set(required)


def baseline_resources() -> list[dict[str, Any]]:
    return [
        {
            "kind": "memory_bytes",
            "component": "gateway",
            "current": 268435456,
            "limit": 34359738368,
            "ratio": 0.0078125,
            "state": "NORMAL",
            "sampled_at": T0,
            "source": "proc",
        },
        {
            "kind": "cpu",
            "component": "gateway",
            "current": 0.05,
            "limit": 16,
            "ratio": 0.003125,
            "state": "NORMAL",
            "sampled_at": T0,
            "source": "proc",
        },
        {
            "kind": "disk_bytes",
            "component": "gateway",
            "current": 1073741824,
            "limit": 214748364800,
            "ratio": 0.005,
            "state": "NORMAL",
            "sampled_at": T0,
            "source": "statfs",
        },
    ]


def baseline_clock() -> dict[str, Any]:
    return {
        "state": "SYNCED",
        "source_type": "chrony",
        "stratum": 2,
        "offset_ms": 0.5,
        "max_error_ms": 1.5,
        "last_sync_at": T0,
        "sampled_at": T0,
    }


def baseline_capture_status() -> dict[str, Any]:
    return {
        "source": "pcap",
        "state": "RUNNING",
        "offered_source": "pcap_file",
        "interface": "eth0",
        "ring_mib": 256,
        "fanout_profile": "real",
        "requested_profile": "16p",
        "effective_profile": "16p",
        "started_at": T0,
    }


def baseline_service() -> dict[str, Any]:
    return {
        "version": SERVICE_VERSION,
        "commit": SERVICE_COMMIT,
        "state": "RUNNING",
        "ready": True,
    }


FEED_SPECS = [
    ("suricata", "suricata", "capture", 99),
    ("zeek", "zeek", "capture", 23),
    ("ndpi", "ndpi", "capture", 24),
    ("recorder", "recorder", "recorder", 25),
]


def baseline_applied_feeds() -> list[dict[str, Any]]:
    return [
        {
            "feed_id": feed_id,
            "engine": engine,
            "interface": "eth0",
            "queue_capacity": 4096,
            "configured_fanout_id": fanout_id,
            "fanout_id": fanout_id,
            "fanout_status": "frozen",
        }
        for feed_id, engine, _role, fanout_id in FEED_SPECS
    ]


def baseline_feed_status(entry: tuple[str, str, str, int]) -> dict[str, Any]:
    feed_id, engine, _role, fanout_id = entry
    return {
        "feed_id": feed_id,
        "engine": engine,
        "interface": "eth0",
        "queue_capacity": 4096,
        "configured_fanout_id": fanout_id,
        "fanout_id": fanout_id,
        "fanout_status": "frozen",
        "state": "READY",
        "queue_depth": 0,
        "drops": 0,
        "last_packet_at": T0,
        "restart_count": 0,
        "gap_count": 0,
    }


def baseline_metrics_feeds() -> list[dict[str, Any]]:
    feeds: list[dict[str, Any]] = []
    for feed_id, _engine, role, _fanout_id in FEED_SPECS:
        feeds.append(
            {
                "feed_id": feed_id,
                "role": role,
                "state": "READY",
                "counter_epoch": 1,
                "n_received": 128,
                "n_ingested": 128,
                "ring_drops": 0,
                "feed_queue_drops": 0,
                "reconciliation": {
                    "state": "ok",
                    "unexplained": 0,
                    "counter_reset": False,
                    "sent_sampled_at": T0,
                    "ingested_sampled_at": T0,
                    "sample_interval_ms": 1000,
                    "tick_send_rate_fps": 1000.0,
                },
                "queue_depth": 0,
                "queue_capacity": 4096,
                "drops": 0,
                "last_packet_at": T0,
                "restart_count": 0,
                "gap_count": 0,
            }
        )
    return feeds


def baseline_filter_status() -> dict[str, Any]:
    return {
        "id": "filter-allow-web",
        "revision": 1,
        "desired_revision": 1,
        "applied_revision": 1,
        "version": "filter/v1",
        "hash": HASH_A,
        "desired_hash": HASH_A,
        "applied_hash": HASH_A,
        "apply_state": "APPLIED",
        "interface": "eth0",
        "rules": 1,
        "updated_at": T0,
        "applied_at": T0,
        "last_error": None,
    }


def baseline_filter_spec() -> dict[str, Any]:
    return {
        "interface": "eth0",
        "rules": [
            {
                "protocols": ["tcp", "udp"],
                "src_cidrs": ["10.0.0.0/8"],
                "dst_cidrs": ["192.0.2.10/32"],
                "src_ports": ["1024-65535"],
                "dst_ports": ["443", "8443"],
                "direction": "bidirectional",
                "any_endpoint": False,
            }
        ],
    }


def baseline_recording_status() -> dict[str, Any]:
    return {
        "id": "rec-001",
        "state": "COMPLETED",
        "revision": 1,
        "updated_at": T0,
        "manifest": {
            "recording_id": "rec-001",
            "artifact": "rec-001.pcapng",
            "format": "pcapng",
            "bytes": 1048576,
            "packets": 128,
            "first_packet": T0,
            "last_packet": T0,
            "checksum": {"algorithm": "sha256", "value": SHA_D},
            "complete": True,
        },
        "artifact": {
            "available": True,
            "size_bytes": 1048576,
            "sha256": SHA_D,
            "remote_state": "CONFIRMED",
        },
        "upload": {
            "state": "CONFIRMED",
            "bytes_total": 1048576,
            "bytes_confirmed": 1048576,
            "backlog_bytes": 0,
            "current_rate_bytes_per_second": 0,
            "attempts": 1,
            "next_retry_at": None,
            "last_error_code": None,
            "segments": [
                {
                    "segment_seq": 0,
                    "state": "CONFIRMED",
                    "bytes_total": 1048576,
                    "bytes_confirmed": 1048576,
                    "current_rate_bytes_per_second": 0,
                    "client_sha256": SHA_D,
                    "remote_checksum": SHA_E,
                    "remote_object_id": "obj-rec-001-0",
                    "attempts": 1,
                    "next_retry_at": None,
                    "last_error_code": None,
                }
            ],
        },
    }


def baseline_capabilities() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "sources": [
            {
                "name": "disabled",
                "kind": "control-plane",
                "available": True,
                "packet_format": "none",
            },
            {
                "name": "mock",
                "kind": "synthetic",
                "available": True,
                "packet_format": "64-byte deterministic frames",
            },
            {
                "name": "af_packet",
                "kind": "live",
                "available": False,
                "reason": "live capture backend is not implemented in P0",
                "packet_format": "raw link-layer frames",
            },
            {
                "name": "pcap",
                "kind": "replay",
                "available": True,
                "packet_format": "pcap/pcapng",
            },
        ],
        "fanout": {
            "mechanism": "Linux PACKET_FANOUT",
            "per_engine_socket": True,
            "cross_engine_fanout": False,
        },
        "filter": {
            "version": "filter/v1",
            "raw_bpf_external_api": False,
            "protocols": ["tcp", "udp", "icmp", "icmpv6"],
            "directions": ["forward", "bidirectional"],
        },
        "recording": {
            "format": "pcapng",
            "available": True,
        },
        "metrics": {"unknown_representation": "null"},
        "kafka": {
            "capture_metrics_only": True,
            "raw_packets": False,
            "business_events": False,
        },
        "ui": {
            "embedded": True,
            "static_base_path": "/ui/",
            "session_auth": True,
            "csrf": True,
            "overview_aggregate": True,
            "browser_history_samples": 0,
        },
        "observability": {
            "resource_watermarks": True,
            "clock_status": True,
            "bounded_logs": True,
            "log_ring_default_entries": 2048,
            "log_ring_max_entries": 8192,
            "log_max_retention_seconds": 86400,
        },
        "downloads": {
            "local_artifact_ticket": True,
            "ticket_ttl_seconds": 60,
            "byte_range": True,
        },
    }


def baseline_metrics() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "generated_at": T0,
        "monotonic_ns": 123456789000,
        "snapshot_seq": 42,
        "sample_kind": "snapshot",
        "capture": {
            "run_marker": "fixture-healthy-run-001",
            "offered_source": "pcap_file",
            "counter_epoch": 1,
            "window_started_at": T0,
            "source_total_frames": 128,
            "n_sent": 128,
            "n_received": 512,
            "n_ingested": 512,
            "n_written": 128,
            "ring_drops": 0,
            "feed_queue_drops": 0,
            "recorder_drops": 0,
            "filtered_out": 128,
            "expected_advanced_by_filter": 128,
            "missing_frames": 0,
            "missing_seq": 0,
            "dup_seq": 0,
            "truncated_by_snaplen": 0,
            "malformed_decode": 0,
            "truncated_frames": 0,
            "malformed_packets": 0,
            "reconciliation": {
                "state": "ok",
                "unexplained": 0,
                "run_state": "complete",
                "counter_reset": False,
            },
        },
        "component_drops": {
            "ring": 0,
            "feed": 0,
            "recorder": 0,
            "filter": 0,
        },
        "rule_revision": 1,
        "config_revision": 2,
        "desired_config_revision": 2,
        "applied_config_revision": 2,
        "capture_continuity": "CONTINUOUS",
        "resources": baseline_resources(),
        "clock": baseline_clock(),
        "feeds": baseline_metrics_feeds(),
    }


def baseline_applied_config() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "config_revision": 2,
        "desired_revision": 2,
        "applied_revision": 2,
        "desired_hash": HASH_A,
        "applied_hash": HASH_A,
        "revision_state": "APPLIED",
        "fanout_profile": "real",
        "requested_profile": "16p",
        "effective_profile": "16p",
        "effective_profile_source": "explicit-config",
        "applied_at": T0,
        "feeds": baseline_applied_feeds(),
        "revision_error": None,
    }


def baseline_desired_config() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "desired_revision": 2,
        "applied_revision": 2,
        "desired_hash": HASH_A,
        "applied_hash": HASH_A,
        "revision_state": "APPLIED",
        "updated_at": T0,
        "last_error": None,
        "config": {
            "fanout_profile": "real",
            "requested_profile": "16p",
        },
    }


def baseline_logs() -> dict[str, Any]:
    return {
        "items": [
            {
                "seq": 1,
                "timestamp": T0,
                "component": "capture",
                "severity": "INFO",
                "code": "capture_started",
                "message": "capture source started",
                "request_id": FIXTURE_REQUEST_ID,
                "feed_id": None,
                "recording_id": None,
            },
            {
                "seq": 2,
                "timestamp": T0,
                "component": "recorder",
                "severity": "INFO",
                "code": "recording_completed",
                "message": "recording rec-001 completed",
                "request_id": "req-fixture-0002",
                "feed_id": None,
                "recording_id": "rec-001",
            },
        ],
        "next_since_seq": 2,
    }


def baseline_overview() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": T0,
        "service": baseline_service(),
        "capture": baseline_capture_status(),
        "resources": baseline_resources(),
        "clock": baseline_clock(),
        "desired_config_revision": 2,
        "applied_config_revision": 2,
        "active_recordings": [],
        "source_errors": [],
    }


UI_SESSION_FIELD_VALUES: dict[str, Any] = {
    "csrf_token": CSRF_TOKEN,
    "principal": {
        "id": "operator-1",
        "display_name": "Fixture Operator",
        "role": "operator",
        "permissions": ["settings:read"],
    },
    "idle_expires_at": "2026-12-15T00:30:00Z",
    "absolute_expires_at": "2026-12-15T08:00:00Z",
    "password_change_required": False,
}


def baseline_ui_session(required_fields: set[str]) -> dict[str, Any]:
    unknown = sorted(required_fields - set(UI_SESSION_FIELD_VALUES))
    if unknown:
        raise SystemExit(
            "frozen UiSession schema requires fields without deterministic fixture values: "
            + ", ".join(unknown)
        )
    return {
        field: copy.deepcopy(value)
        for field, value in UI_SESSION_FIELD_VALUES.items()
        if field in required_fields
    }


SETTINGS_FIELD_MODES: dict[str, list[tuple[str, str]]] = {
    "platform": [("kafka_brokers", "HOT")],
    "capture": [
        ("ring_mib", "RESTART"),
        ("warn_percent", "HOT"),
        ("degrade_percent", "HOT"),
    ],
    "recording": [
        ("default_ttl_seconds", "NEXT_RECORDING"),
        ("max_ttl_seconds", "NEXT_RECORDING"),
        ("default_snaplen", "NEXT_RECORDING"),
        ("max_artifact_bytes", "NEXT_RECORDING"),
    ],
    "filters": [("max_active_sets", "RESTART")],
    "suppression": [
        ("max_entries", "RESTART"),
        ("clock_skew_seconds", "HOT"),
        ("command_rate_per_second", "HOT"),
        ("command_rate_burst", "HOT"),
    ],
    "normalization": [
        ("ndpi.ja3s_fingerprint_enabled", "RESTART"),
        ("ndpi.ja4c_fingerprint_enabled", "RESTART"),
        ("ndpi.tls_max_blocks", "RESTART"),
    ],
}

SETTINGS_VALUES: dict[str, dict[str, Any]] = {
    "platform": {"kafka_brokers": ["kafka-1.example:9092"]},
    "capture": {"ring_mib": 256, "warn_percent": 80, "degrade_percent": 90},
    "recording": {
        "default_ttl_seconds": 3600,
        "max_ttl_seconds": 86400,
        "default_snaplen": 262144,
        "max_artifact_bytes": 2147483648,
    },
    "filters": {"max_active_sets": 64},
    "suppression": {
        "max_entries": 4096,
        "clock_skew_seconds": 5,
        "command_rate_per_second": 20,
        "command_rate_burst": 100,
    },
    "normalization": {
        "ndpi": {
            "ja3s_fingerprint_enabled": True,
            "ja4c_fingerprint_enabled": True,
            "tls_max_blocks": 0,
        }
    },
}


def baseline_settings_field_states(category: str) -> list[dict[str, Any]]:
    return [
        {
            "field": field,
            "apply_mode": apply_mode,
            "apply_state": "APPLIED",
            "last_error": None,
        }
        for field, apply_mode in SETTINGS_FIELD_MODES[category]
    ]


def baseline_settings_category(category: str, include_platform_ip: bool = False) -> dict[str, Any]:
    state: dict[str, Any] = {
        "desired_revision": 2,
        "applied_revision": 2,
        "source": "mysql",
        "apply_state": "APPLIED",
        "desired": copy.deepcopy(SETTINGS_VALUES[category]),
        "applied": copy.deepcopy(SETTINGS_VALUES[category]),
        "field_states": baseline_settings_field_states(category),
    }
    if category == "platform" and include_platform_ip:
        state["platform_ip"] = "172.16.196.77"
        state["platform_ip_updated_at"] = T0
    if category == "normalization":
        state["derived"] = {
            "ndpi": {
                "ja4r": "AVAILABLE",
                "risk_bitmap_version": "2026.01",
                "model_version": "v1.2.3",
                "config_sha256": HASH_A,
                "exporter_config_sha256": HASH_B,
            }
        }
    state.update(
        {
            "updated_at": T0,
            "updated_by": "fixture-admin",
            "applied_at": T0,
            "last_error": None,
        }
    )
    if category == "platform":
        state.update(
            {
                "default_port": 9092,
                "health": {
                    "state": "CONNECTED",
                    "checked_at": T0,
                    "latency_ms": 12,
                    "last_error": None,
                },
            }
        )
    return state


def baseline_settings_summary() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": T0,
        "store_state": "READY",
        "apply_state": "APPLIED",
        "pending_sections": [],
        "pending_restart_sections": [],
        "failed_sections": [],
    }


def baseline_settings_snapshot(include_platform_ip: bool = False) -> dict[str, Any]:
    bootstrap_effective = {
        "platform": {"kafka_brokers": ["bootstrap-kafka:9092"]},
        "capture": {"ring_mib": 128, "warn_percent": 80, "degrade_percent": 90},
        "recording": {
            "default_ttl_seconds": 3600,
            "max_ttl_seconds": 86400,
            "default_snaplen": 262144,
            "max_artifact_bytes": 2147483648,
        },
        "filters": {"max_active_sets": 64},
        "suppression": {
            "max_entries": 4096,
            "clock_skew_seconds": 5,
            "command_rate_per_second": 20,
            "command_rate_burst": 100,
        },
        "normalization": {
            "ndpi": {
                "ja3s_fingerprint_enabled": True,
                "ja4c_fingerprint_enabled": True,
                "tls_max_blocks": 0,
            }
        },
    }
    return {
        "schema_version": 1,
        "generated_at": T0,
        "store": {
            "connection_state": "CONNECTED",
            "state": "READY",
            "schema_version": 1,
            "migration_version": 3,
            "last_error": None,
        },
        "summary": baseline_settings_summary(),
        "system_info": {
            "bootstrap": {
                "source": "file",
                "loaded_at": T0,
                "effective_settings": bootstrap_effective,
            },
            "capture": {
                "interface": "eth0",
                "probe_id": "probe-fixture-01",
                "gateway_id": "gateway-fixture-01",
                "fanout_profile": "16p",
                "feeds": [
                    {
                        "feed_id": feed_id,
                        "engine": engine,
                        "interface": "eth0",
                        "fanout_id": fanout_id,
                    }
                    for feed_id, engine, _role, fanout_id in FEED_SPECS
                ],
            },
            "engines": {
                "suricata_version": "8.0.8",
                "zeek_version": "9.0.2",
                "ndpi_version": "6.0.0",
                "ndpi_risk_bitmap_version": "2026.01",
                "ndpi_model_version": "v1.2.3",
            },
            "rules_image": {
                "image": "registry.example/xbits-rules:1.2.3",
                "version": "1.2.3",
                "digest": HASH_A,
                "source_commit": "abcdef0123456789abcdef0123456789abcdef01",
                "ruleset_version": "2026.12",
                "ruleset_sha256": SHA_D,
            },
            "kafka_transport": {
                "tls_configured": True,
                "sasl_configured": None,
            },
            "switches": {
                "suppression_enabled": True,
                "audit_enabled": True,
                "capture_attestation_enabled": None,
            },
            "retention": {
                "recording_default_ttl_seconds": 3600,
                "recording_max_ttl_seconds": 86400,
                "pcap_staging_max_bytes": 1073741824,
                "log_max_retention_seconds": 604800,
            },
        },
        "platform": baseline_settings_category("platform", include_platform_ip),
        "capture": baseline_settings_category("capture"),
        "recording": baseline_settings_category("recording"),
        "filters": baseline_settings_category("filters"),
        "suppression": baseline_settings_category("suppression"),
        "normalization": baseline_settings_category("normalization"),
    }


def scenario_declares_settings(scenario: dict[str, Any]) -> bool:
    explicit = scenario.get("include_settings")
    if explicit is not None:
        return bool(explicit)
    return "/v1/settings" in json.dumps(
        scenario.get("cases", {}), ensure_ascii=False, sort_keys=True
    )


def baseline_responses(
    *,
    include_settings: bool,
    include_platform_ip: bool,
    login_status: int,
    login_required_fields: set[str],
    renew_status: int,
    renew_required_fields: set[str],
) -> dict[str, dict[str, Any]]:
    capture_body = {
        "schema_version": 1,
        "service": baseline_service(),
        "capture": baseline_capture_status(),
        "config_revision": 2,
        "generated_at": T0,
    }
    responses: dict[str, dict[str, Any]] = {
        "GET /healthz": response(200, {"status": "ok", "timestamp": T0}),
        "GET /readyz": response(200, {"status": "ready", "timestamp": T0}),
        "GET /v1/capture": response(200, capture_body),
        "GET /v1/capture/capabilities": response(200, baseline_capabilities()),
        "GET /v1/config/applied": response(200, baseline_applied_config()),
        "GET /v1/config/desired": response(200, baseline_desired_config()),
        "GET /v1/feeds": response(
            200, {"items": [baseline_feed_status(entry) for entry in FEED_SPECS]}
        ),
        "GET /v1/filters": response(200, {"items": [baseline_filter_status()]}),
        "GET /v1/filters/filter-allow-web": response(
            200, {**baseline_filter_status(), "spec": baseline_filter_spec()}
        ),
        "GET /v1/recordings": response(200, {"items": [baseline_recording_status()]}),
        "GET /v1/recordings/rec-001": response(200, baseline_recording_status()),
        "GET /v1/metrics": response(200, baseline_metrics()),
        "GET /v1/logs": response(200, baseline_logs()),
        "GET /v1/ui/overview": response(200, baseline_overview()),
        "POST /v1/ui/session": response(
            login_status,
            baseline_ui_session(login_required_fields),
            headers={"Set-Cookie": "session=fixture; HttpOnly; SameSite=Strict; Path=/"},
        ),
        "POST /v1/ui/session/renew": response(
            renew_status,
            baseline_ui_session(renew_required_fields),
            headers={"Set-Cookie": "session=fixture; HttpOnly; SameSite=Strict; Path=/"},
        ),
        "DELETE /v1/ui/session": response(204, None),
    }
    for entry in FEED_SPECS:
        feed_id = entry[0]
        responses[f"GET /v1/feeds/{feed_id}"] = response(
            200, baseline_feed_status(entry)
        )
    if include_settings:
        responses["GET /v1/settings"] = response(
            200, baseline_settings_snapshot(include_platform_ip=include_platform_ip)
        )
        responses["GET /v1/settings/summary"] = response(
            200, baseline_settings_summary()
        )
    return responses


def apply_error(
    target: dict[str, Any],
    endpoint: str,
    spec: dict[str, Any],
) -> None:
    status = int(spec["status"])
    headers = {"Content-Type": "application/json"}
    if isinstance(spec.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in spec["headers"].items()})
    details = spec.get("details")
    if details is not None and not isinstance(details, dict):
        raise AssertionError("error response details must be an object when present")
    body = error_envelope(
        str(spec["code"]),
        str(spec["message"]),
        str(spec.get("request_id", FIXTURE_REQUEST_ID)),
        str(spec.get("timestamp", T0)),
        details,
    )
    target[endpoint] = response(status, body, headers=headers)


def build_case_fixture(
    case_name: str,
    case: dict[str, Any],
    *,
    context: dict[str, Any],
) -> dict[str, Any]:
    responses = copy.deepcopy(
        baseline_responses(
            include_settings=bool(context["include_settings"]),
            include_platform_ip=context.get("contract_version") == "0.4.1",
            login_status=int(context["login_status"]),
            login_required_fields=set(context["login_required_fields"]),
            renew_status=int(context["renew_status"]),
            renew_required_fields=set(context["renew_required_fields"]),
        )
    )

    for endpoint in case.get("remove_responses", []) or []:
        responses.pop(endpoint, None)

    for endpoint, override in (case.get("response_overrides") or {}).items():
        if endpoint not in responses:
            raise AssertionError(f"{case_name}: override for unknown endpoint {endpoint}")
        if not isinstance(override, dict):
            raise AssertionError(f"{case_name}: response override for {endpoint} must be an object")
        body = responses[endpoint].get("body")
        if not isinstance(body, dict):
            raise AssertionError(f"{case_name}: override target {endpoint} has non-object body")
        responses[endpoint]["body"] = merge_override(body, override)

    for endpoint, addition in (case.get("response_additions") or {}).items():
        if endpoint in responses:
            raise AssertionError(f"{case_name}: duplicate response addition {endpoint}")
        if not isinstance(addition, dict):
            raise AssertionError(f"{case_name}: response addition {endpoint} must be an object")
        responses[endpoint] = response(
            int(addition["status"]),
            copy.deepcopy(addition.get("body")),
            headers=copy.deepcopy(addition.get("headers")),
        )

    for mutation in case.get("mutations", []) or []:
        endpoint = mutation["endpoint"]
        if endpoint not in responses:
            raise AssertionError(f"{case_name}: mutation for unknown endpoint {endpoint}")
        if responses[endpoint].get("body") is None:
            responses[endpoint]["body"] = {}
        set_path(responses[endpoint]["body"], mutation["path"], mutation.get("value"))

    for endpoint, paths in (case.get("null_paths") or {}).items():
        if endpoint not in responses:
            raise AssertionError(f"{case_name}: null_paths for unknown endpoint {endpoint}")
        for path in paths:
            set_path(responses[endpoint]["body"], path, None)

    protected_error = case.get("protected_error")
    if protected_error is not None:
        exemptions = set(case.get("protected_error_exemptions") or [])
        unknown_exemptions = exemptions - set(responses)
        if unknown_exemptions:
            raise AssertionError(
                f"{case_name}: protected_error_exemptions reference unknown endpoints: "
                + ", ".join(sorted(unknown_exemptions))
            )
        for endpoint in sorted(list(responses.keys())):
            method, path = endpoint.split(" ", 1)
            if not path.startswith("/v1/"):
                continue
            if endpoint in PROTECTED_EXEMPT or endpoint in exemptions:
                continue
            apply_error(responses, endpoint, protected_error)

    for error_spec in case.get("error_responses", []) or []:
        endpoint = error_spec["endpoint"]
        if " " not in endpoint:
            raise AssertionError(f"{case_name}: invalid error endpoint {endpoint!r}")
        apply_error(responses, endpoint, error_spec)

    selection_config = context["selection_config"]
    selection = {
        "header": selection_config["header"],
        "query": selection_config["query"],
        "value": case_name,
        "default": case_name == selection_config["default"],
    }
    fixture = {
        "schema_version": 1,
        "case": case_name,
        "artifact_name": context["artifact_name"],
        "contract_version": context["contract_version"],
        "openapi_sha256": context["openapi_sha256"],
        "head_sha": context["head_sha"],
        "generator_version": context["generator_version"],
        "selection": selection,
        "description": case["description"],
        "expected_failure": bool(case.get("expected_failure", False)),
        "negative_condition": case.get("negative_condition"),
        "expected_ui": list(case.get("expected_ui", [])),
        "declared_conditions": copy.deepcopy(case.get("declared_conditions", {})),
        "declared_null_fields": copy.deepcopy(case.get("null_paths", {})),
        "responses": {
            endpoint: responses[endpoint] for endpoint in sorted(responses)
        },
    }
    return fixture


def build_manifest_case(
    case_name: str,
    case: dict[str, Any],
    fixture: dict[str, Any],
    fixture_file: str,
    fixture_sha256: str,
    selection_config: dict[str, Any],
) -> dict[str, Any]:
    requests: list[dict[str, Any]] = []
    expected_failures: list[dict[str, Any]] = []
    for endpoint in sorted(fixture["responses"]):
        item = fixture["responses"][endpoint]
        method, path = endpoint.split(" ", 1)
        status = int(item["status"])
        body = item.get("body")
        error_code = None
        error_body = None
        if status >= 400:
            if not isinstance(body, dict) or not isinstance(body.get("error"), dict):
                raise AssertionError(
                    f"{case_name}: error response {endpoint} lacks ErrorEnvelope"
                )
            error_code = body["error"].get("code")
            error_body = body
        request_entry = {
            "method": method,
            "path": path,
            "url": path,
            "selection_query": f"fixture={case_name}",
            "expected_http_status": status,
            "expected_error_code": error_code,
            "expected_error_body": error_body,
            "fixture_pointer": f"{fixture_file}#/responses/{endpoint}",
        }
        requests.append(request_entry)
        if status >= 400:
            expected_failures.append(
                {
                    "method": method,
                    "path": path,
                    "url": path,
                    "expected_http_status": status,
                    "expected_error_code": error_code,
                    "expected_error_body": error_body,
                    "condition": case.get("negative_condition"),
                }
            )

    expected_failure = bool(case.get("expected_failure", False))
    if expected_failure and not expected_failures:
        raise AssertionError(f"{case_name}: expected_failure requires error responses")
    if not expected_failure and expected_failures:
        raise AssertionError(
            f"{case_name}: unexpected error responses in non-failure fixture: "
            + ", ".join(f"{item['method']} {item['path']}" for item in expected_failures)
        )

    if expected_failures:
        primary = expected_failures[0]
        expected_http_status = int(primary["expected_http_status"])
        expected_error_code = primary["expected_error_code"]
        expected_error_body = primary["expected_error_body"]
    else:
        expected_http_status = 200
        expected_error_code = None
        expected_error_body = None

    representative_url = selection_config["representative_url"].format(case=case_name)
    return {
        "root": case_name,
        "description": case["description"],
        "fixture_file": fixture_file,
        "fixture_sha256": fixture_sha256,
        "fixture_url": representative_url,
        "selection_method": {
            "header": selection_config["header"],
            "query": selection_config["query"],
            "value": case_name,
            "default": case_name == selection_config["default"],
        },
        "urls": sorted({entry["url"] for entry in requests}),
        "expected_http_status": expected_http_status,
        "expected_error_code": expected_error_code,
        "expected_error_body": expected_error_body,
        "expected_ui": list(case.get("expected_ui", [])),
        "expected_failure": expected_failure,
        "negative_condition": case.get("negative_condition"),
        "declared_conditions": copy.deepcopy(case.get("declared_conditions", {})),
        "declared_null_fields": copy.deepcopy(case.get("null_paths", {})),
        "requests": requests,
        "expected_failures": expected_failures,
    }


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def validate_inputs(
    *,
    contract_version: str | None = None,
    head_sha: str | None = None,
    openapi_sha256: str | None = None,
    openapi_path: Path | None = None,
    artifact_name: str | None = None,
    generator_version: str | None = None,
    scenario_path: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    scenario_file = (scenario_path or SCENARIO_PATH).resolve()
    if not scenario_file.is_file():
        raise SystemExit(f"scenario source is missing: {scenario_file}")
    scenario = json.loads(scenario_file.read_text(encoding="utf-8"))

    resolved_contract_version = str(
        contract_version
        or scenario.get("contract_version")
        or DEFAULT_CONTRACT_VERSION
    )
    resolved_head_sha = str(head_sha or scenario.get("head_sha") or DEFAULT_HEAD_SHA)
    resolved_openapi_sha256 = str(
        openapi_sha256
        or scenario.get("openapi_sha256")
        or DEFAULT_OPENAPI_SHA256
    )
    resolved_generator_version = str(
        generator_version
        or scenario.get("generator_version")
        or DEFAULT_GENERATOR_VERSION
    )
    scenario_openapi_source = scenario.get("openapi_source") or "contracts/openapi-v0.4.0.yaml"
    resolved_openapi_path = (
        Path(openapi_path).resolve()
        if openapi_path is not None
        else (SCRIPT_DIR / scenario_openapi_source).resolve()
    )
    if not resolved_openapi_path.is_file():
        raise SystemExit(f"frozen OpenAPI source is missing: {resolved_openapi_path}")
    actual_openapi_sha = sha256_file(resolved_openapi_path)
    if actual_openapi_sha != resolved_openapi_sha256:
        raise SystemExit(
            "frozen OpenAPI sha256 drift: "
            f"expected {resolved_openapi_sha256}, got {actual_openapi_sha}"
        )
    openapi = yaml.safe_load(resolved_openapi_path.read_text(encoding="utf-8"))

    if scenario.get("schema_version") != 1:
        raise SystemExit("scenario manifest schema_version must be 1")
    openapi_version = str(openapi.get("info", {}).get("version"))
    if openapi_version != resolved_contract_version:
        raise SystemExit(
            "frozen OpenAPI info.version must equal the requested contract_version "
            f"{resolved_contract_version!r}, got {openapi_version!r}"
        )
    policy = openapi.get("x-ui-fixture-policy", {})
    case_names = list((scenario.get("cases") or {}).keys())
    scenario_cases = scenario.get("fixture_cases")
    if scenario_cases is not None and list(scenario_cases) != case_names:
        raise SystemExit(
            "scenario fixture_cases must match the ordered scenario cases; "
            f"fixture_cases={scenario_cases}, cases={case_names}"
        )
    if policy.get("fixture_cases") is not None and list(policy["fixture_cases"]) != case_names:
        raise SystemExit(
            "frozen OpenAPI fixture_cases must match scenario cases; "
            f"openapi={policy.get('fixture_cases')}, scenario={case_names}"
        )
    if not case_names:
        raise SystemExit("scenario manifest must define at least one fixture case")

    policy_template = policy.get("artifact_name_template")
    scenario_template = scenario.get("artifact_name_template")
    template = scenario_template or policy_template
    if policy_template and scenario_template and policy_template != scenario_template:
        raise SystemExit("artifact_name_template mismatch between OpenAPI and scenario")
    if template:
        templated_artifact_name = str(template).replace(
            "${contract_version}", resolved_contract_version
        ).replace("${head_sha}", resolved_head_sha)
    else:
        templated_artifact_name = (
            f"capture-gateway-ui-fixtures-{resolved_contract_version}-{resolved_head_sha}"
        )
    resolved_artifact_name = artifact_name or templated_artifact_name
    if artifact_name is not None and template and resolved_artifact_name != templated_artifact_name:
        raise SystemExit(
            "artifact_name does not match artifact_name_template for the requested "
            f"contract_version/head_sha: expected {templated_artifact_name}, "
            f"got {resolved_artifact_name}"
        )
    if scenario.get("source_path") and policy.get("source_path") and (
        scenario["source_path"] != policy["source_path"]
    ):
        raise SystemExit("source_path mismatch between OpenAPI and scenario")
    if scenario.get("scenario_manifest") and policy.get("scenario_manifest") and (
        scenario["scenario_manifest"] != policy["scenario_manifest"]
    ):
        raise SystemExit("scenario_manifest mismatch between OpenAPI and scenario")

    return scenario, openapi, {
        "artifact_name": resolved_artifact_name,
        "contract_version": resolved_contract_version,
        "head_sha": resolved_head_sha,
        "openapi_sha256": resolved_openapi_sha256,
        "generator_version": resolved_generator_version,
        "scenario_sha256": sha256_file(scenario_file),
        "openapi_source": display_path(resolved_openapi_path),
        "fixture_cases": case_names,
    }


def generate(
    output: Path,
    *,
    contract_version: str | None = None,
    head_sha: str | None = None,
    openapi_sha256: str | None = None,
    openapi_path: Path | None = None,
    artifact_name: str | None = None,
    generator_version: str | None = None,
    scenario_path: Path | None = None,
) -> dict[str, Any]:
    global SERVICE_COMMIT, SERVICE_VERSION
    scenario, openapi, meta = validate_inputs(
        contract_version=contract_version,
        head_sha=head_sha,
        openapi_sha256=openapi_sha256,
        openapi_path=openapi_path,
        artifact_name=artifact_name,
        generator_version=generator_version,
        scenario_path=scenario_path,
    )
    SERVICE_COMMIT = meta["head_sha"]
    SERVICE_VERSION = meta["contract_version"]
    login_status, login_required_fields = openapi_json_response_contract(
        openapi,
        "post",
        "/v1/ui/session",
    )
    renew_status, renew_required_fields = openapi_json_response_contract(
        openapi,
        "post",
        "/v1/ui/session/renew",
    )
    context = {
        **meta,
        "selection_config": scenario["selection"],
        "include_settings": scenario_declares_settings(scenario),
        "login_status": login_status,
        "login_required_fields": login_required_fields,
        "renew_status": renew_status,
        "renew_required_fields": renew_required_fields,
    }
    case_names = meta["fixture_cases"]

    if output.exists():
        shutil.rmtree(output)
    fixtures_dir = output / "fixtures"
    fixtures_dir.mkdir(parents=True)

    fixture_files: dict[str, bytes] = {}
    fixtures: dict[str, dict[str, Any]] = {}
    manifest_fixtures: dict[str, dict[str, Any]] = {}

    for case_name in case_names:
        case = scenario["cases"][case_name]
        fixture = build_case_fixture(case_name, case, context=context)
        fixture_file = f"fixtures/{case_name}/fixture.json"
        fixture_bytes = json_bytes(fixture)
        fixture_sha256 = sha256_bytes(fixture_bytes)
        fixture_files[fixture_file] = fixture_bytes
        fixtures[case_name] = fixture
        manifest_fixtures[case_name] = build_manifest_case(
            case_name,
            case,
            fixture,
            fixture_file,
            fixture_sha256,
            context["selection_config"],
        )

    index = {
        "schema_version": 1,
        "contract_version": meta["contract_version"],
        "openapi_sha256": meta["openapi_sha256"],
        "head_sha": meta["head_sha"],
        "generator_version": meta["generator_version"],
        "fixture_cases": case_names,
        "fixtures": {
            case_name: {
                "fixture_file": manifest_fixtures[case_name]["fixture_file"],
                "fixture_sha256": manifest_fixtures[case_name]["fixture_sha256"],
            }
            for case_name in case_names
        },
    }
    index_bytes = json_bytes(index)
    fixture_index_file = "fixtures/index.v1.json"
    fixture_files[fixture_index_file] = index_bytes
    fixture_sha256 = sha256_bytes(index_bytes)

    manifest = {
        "schema_version": 1,
        "artifact_name": meta["artifact_name"],
        "contract_version": meta["contract_version"],
        "openapi_sha256": meta["openapi_sha256"],
        "head_sha": meta["head_sha"],
        "generator_name": GENERATOR_NAME,
        "generator_version": meta["generator_version"],
        "fixture_sha256": fixture_sha256,
        "fixture_sha256_scope": (
            "sha256 of fixtures/index.v1.json, the canonical inventory of the "
            f"{len(case_names)} root fixture files"
        ),
        "fixture_index": fixture_index_file,
        "source_path": scenario["source_path"],
        "scenario_manifest": scenario["scenario_manifest"],
        "scenario_manifest_sha256": meta["scenario_sha256"],
        "openapi_source": meta["openapi_source"],
        "consumer": scenario["consumer"],
        "frontend_authored_mocks": scenario["frontend_authored_mocks"],
        "negative_case_validation": scenario["negative_case_validation"],
        "selection": scenario["selection"],
        "fixture_cases": case_names,
        "fixtures": manifest_fixtures,
    }
    manifest_bytes = json_bytes(manifest)

    for relative, data in fixture_files.items():
        target = output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (output / "manifest.json").write_bytes(manifest_bytes)

    checksum_files: dict[str, bytes] = {
        "manifest.json": manifest_bytes,
        **fixture_files,
    }
    lines = [
        f"{sha256_bytes(checksum_files[relative])}  {relative}\n"
        for relative in sorted(checksum_files)
    ]
    (output / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")

    return {
        "output": str(output),
        "artifact_name": meta["artifact_name"],
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "fixture_sha256": fixture_sha256,
        "sha256sums_sha256": sha256_file(output / "SHA256SUMS"),
        "generator_version": meta["generator_version"],
        "openapi_sha256": meta["openapi_sha256"],
        "head_sha": meta["head_sha"],
        "contract_version": meta["contract_version"],
        "case_count": len(case_names),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="artifact staging directory (default: poc-artifacts/ui-fixtures)",
    )
    parser.add_argument(
        "--contract-version",
        default=None,
        help="contract version (default: scenarios.v1.json contract_version)",
    )
    parser.add_argument(
        "--head-sha",
        default=None,
        help="frozen head SHA (default: scenarios.v1.json head_sha)",
    )
    parser.add_argument(
        "--openapi-sha256",
        default=None,
        help="expected sha256 of the frozen OpenAPI file (default: scenarios.v1.json)",
    )
    parser.add_argument(
        "--openapi",
        type=Path,
        default=None,
        help="frozen OpenAPI file (default: scenario openapi_source beside this script)",
    )
    parser.add_argument(
        "--scenario",
        type=Path,
        default=None,
        help="scenario manifest (default: scenarios.v1.json beside this script)",
    )
    parser.add_argument(
        "--artifact-name",
        default=None,
        help="artifact name (default: derived from artifact_name_template)",
    )
    parser.add_argument(
        "--generator-version",
        default=None,
        help="generator version recorded in manifest (default: scenario/default)",
    )
    args = parser.parse_args(argv)
    summary = generate(
        args.output.resolve(),
        contract_version=args.contract_version,
        head_sha=args.head_sha,
        openapi_sha256=args.openapi_sha256,
        openapi_path=args.openapi,
        artifact_name=args.artifact_name,
        generator_version=args.generator_version,
        scenario_path=args.scenario,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
