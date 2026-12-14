"""Mechanical metrics validation mirroring CI-MET-001..009."""

from __future__ import annotations

import math
from typing import Any, Iterable, Mapping

from .errors import MetricsValidationError
from .model import MetricsProvenance, worst_state

GROUPS = ("capture", "session_completeness", "queues", "parse_failures", "fragment_boundary")


def _ensure(condition: bool, invariant: str, message: str) -> None:
    if not condition:
        raise MetricsValidationError(invariant, message)


def _close(actual: Any, expected: float, epsilon: float = 1e-9) -> bool:
    return isinstance(actual, (int, float)) and not isinstance(actual, bool) and math.isclose(actual, expected, rel_tol=0.0, abs_tol=epsilon)


def _schema_errors(schema: Mapping[str, Any], document: Any) -> list[str]:
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:  # pragma: no cover - operator environment
        raise MetricsValidationError("SCHEMA-METRICS", "jsonschema is required for schema validation") from exc
    errors = sorted(Draft202012Validator(schema, format_checker=None).iter_errors(document), key=lambda item: list(item.absolute_path))
    return [f"${'.'.join(str(part) for part in error.absolute_path)}: {error.message}" for error in errors[:20]]


def validate_metrics(
    metrics: Any,
    *,
    schema: Mapping[str, Any] | None = None,
    runtime_registry: Mapping[str, Any] | None = None,
    expected_provenance: MetricsProvenance | None = None,
) -> None:
    if not isinstance(metrics, Mapping):
        raise MetricsValidationError("SCHEMA-METRICS", "metrics snapshot must be an object")
    if schema is not None:
        errors = _schema_errors(schema, metrics)
        _ensure(not errors, "SCHEMA-METRICS", "; ".join(errors))
    for key in ("run_marker", "epoch", "sampled_at", "sample_interval_ms"):
        _ensure(key in metrics, "CI-MET-002", f"top-level {key} is missing")
    for group in GROUPS:
        _ensure(group in metrics, "CI-MET-001", f"required group {group} is missing")
    if expected_provenance is not None:
        _ensure(metrics.get("provenance") == expected_provenance.to_json(), "CI-MET-001", "provenance does not match the frozen bundle")

    metric_codes: Mapping[str, Mapping[str, Any]] = {}
    if runtime_registry is not None:
        metric_codes = {item["code"]: item for item in runtime_registry.get("metric_codes", [])}

    for group in GROUPS:
        value = metrics[group]
        for key in ("run_marker", "epoch", "sampled_at", "sample_interval_ms"):
            _ensure(value.get(key) == metrics[key], "CI-MET-002", f"{key} differs between envelope and {group}")
        if metric_codes:
            for code in value.get("reason_codes", []):
                _ensure(code in metric_codes, "CI-REG-002", f"unknown metric code {code}")
                _ensure(group in metric_codes[code]["allowed_groups"], "CI-REG-002", f"{code} is not valid in {group}")
        if value.get("observed_state") in {"partial", "unavailable"}:
            _ensure(bool(value.get("reason_codes")), "CI-MET-001", f"{group} is {value.get('observed_state')} without a reason")

    expected_worst = worst_state([metrics[group]["observed_state"] for group in GROUPS])
    _ensure(metrics.get("observed_state") == expected_worst, "CI-MET-001", "top-level observed_state is not the worst group state")

    capture = metrics["capture"]
    if capture.get("offered") == 0:
        _ensure(capture.get("observed_state") != "complete", "CI-MET-006", "zero offered traffic cannot be complete")
        _ensure("M_CAPTURE_PARTIAL" in capture.get("reason_codes", []), "CI-MET-006", "zero offered traffic requires M_CAPTURE_PARTIAL")
        _ensure(capture.get("app_loss_pct") is None and capture.get("kernel_loss_pct") is None, "CI-MET-006", "zero offered traffic cannot assert 0% loss")
    app_den = capture.get("app_loss_denominator")
    kernel_den = capture.get("kernel_loss_denominator")
    if app_den is not None:
        _ensure(app_den.get("kind") != "interface_rx", "CI-MET-006", "app loss cannot use interface_rx")
    if kernel_den is not None:
        _ensure(kernel_den.get("kind") == "interface_rx", "CI-MET-006", "kernel loss must use interface_rx")
    for domain, drops, pct, den in (
        ("app", capture.get("drops", {}).get("app"), capture.get("app_loss_pct"), app_den),
        ("kernel", capture.get("drops", {}).get("kernel"), capture.get("kernel_loss_pct"), kernel_den),
    ):
        if all(value is not None for value in (drops, pct, den)):
            if den.get("value") == 0:
                _ensure(drops == 0 and pct is None, "CI-MET-006", f"{domain} zero denominator asserted a percentage")
            else:
                _ensure(_close(pct, 100.0 * drops / den["value"], 1e-7), "CI-MET-006", f"{domain} loss percentage does not match counts")
    loss_domain = capture.get("loss_domain")
    app_drops = capture.get("drops", {}).get("app")
    kernel_drops = capture.get("drops", {}).get("kernel")
    if loss_domain == "none":
        _ensure(app_drops == 0 and kernel_drops == 0, "CI-MET-006", "loss_domain=none requires zero drops")
        _ensure(capture.get("app_loss_pct") == 0 and capture.get("kernel_loss_pct") == 0, "CI-MET-006", "loss_domain=none requires zero percentages")
    elif loss_domain == "app":
        _ensure(isinstance(app_drops, int) and app_drops >= 1 and kernel_drops == 0, "CI-MET-006", "loss_domain=app is inconsistent with drops")
    elif loss_domain == "kernel":
        _ensure(app_drops == 0 and isinstance(kernel_drops, int) and kernel_drops >= 1, "CI-MET-006", "loss_domain=kernel is inconsistent with drops")
    elif loss_domain == "both":
        _ensure(isinstance(app_drops, int) and app_drops >= 1 and isinstance(kernel_drops, int) and kernel_drops >= 1, "CI-MET-006", "loss_domain=both requires both drops")
    elif loss_domain == "unknown":
        _ensure(capture.get("observed_state") in {"partial", "unavailable"}, "CI-MET-006", "loss_domain=unknown cannot be complete")
        _ensure(capture.get("app_loss_pct") is None and capture.get("kernel_loss_pct") is None, "CI-MET-006", "loss_domain=unknown requires null percentages")

    session = metrics["session_completeness"]
    protocols: set[str] = set()
    for row in session.get("protocols", []):
        _ensure(row.get("protocol") not in protocols, "CI-MET-004", "duplicate session protocol row")
        protocols.add(row.get("protocol"))
        values = [row.get(key) for key in ("sessions_seen", "sessions_complete", "sessions_incomplete", "ratio")]
        if all(value is not None for value in values):
            _ensure(values[0] == values[1] + values[2], "CI-MET-004", f"{row['protocol']} session totals do not reconcile")
            expected = None if values[0] == 0 else values[1] / values[0]
            _ensure((expected is None and values[3] is None) or (expected is not None and _close(values[3], expected)), "CI-MET-004", f"{row['protocol']} completeness ratio mismatch")

    queues = metrics["queues"]
    modules: set[str] = set()
    for row in queues.get("modules", []):
        _ensure(row.get("module") not in modules, "CI-MET-007", "duplicate queue module row")
        modules.add(row.get("module"))
        if row.get("depth") is not None and row.get("high_watermark") is not None:
            _ensure(row["depth"] <= row["high_watermark"], "CI-MET-007", f"{row['module']} depth exceeds high watermark")
        if all(row.get(key) is not None for key in ("enqueued", "dequeued", "dropped")):
            _ensure(row["dequeued"] + row["dropped"] <= row["enqueued"], "CI-MET-007", f"{row['module']} cumulative queue accounting is impossible")

    parse = metrics["parse_failures"]
    parser_keys: set[tuple[str, str]] = set()
    for row in parse.get("parsers", []):
        key = (row.get("protocol"), row.get("parser"))
        _ensure(key not in parser_keys, "CI-MET-005", "duplicate parser row")
        parser_keys.add(key)
        values = [row.get(name) for name in ("attempts", "failures", "ratio")]
        if all(value is not None for value in values):
            _ensure(values[1] <= values[0], "CI-MET-005", f"{key} failures exceed attempts")
            expected = None if values[0] == 0 else values[1] / values[0]
            _ensure((expected is None and values[2] is None) or (expected is not None and _close(values[2], expected)), "CI-MET-005", f"{key} parse ratio mismatch")
        if row.get("failures") is not None:
            _ensure(sum(row.get("reason_counts", {}).values()) == row["failures"], "CI-MET-005", f"{key} reason_counts do not reconcile")

    boundary = metrics["fragment_boundary"]
    if boundary.get("capture_first_packet_index") is not None and boundary.get("capture_last_packet_index") is not None:
        _ensure(boundary["capture_first_packet_index"] <= boundary["capture_last_packet_index"], "CI-MET-008", "capture shard packet indexes are reversed")


def validate_metrics_stream(metrics: Iterable[Any], **kwargs: Any) -> None:
    last: dict[tuple[str, int], int] = {}
    ids: set[str] = set()
    count = 0
    for item in metrics:
        count += 1
        validate_metrics(item, **kwargs)
        metrics_id = item.get("metrics_id")
        _ensure(metrics_id not in ids, "CI-MET-009", f"duplicate metrics_id {metrics_id}")
        ids.add(metrics_id)
        key = (item.get("run_marker"), item.get("epoch"))
        seq = item.get("seq")
        _ensure(key not in last or seq > last[key], "CI-MET-009", f"seq is not strictly increasing for {key}")
        last[key] = seq
    _ensure(count > 0, "CI-MET-009", "metrics stream is empty")


def explain_injection(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Describe state/reason deltas between two snapshots."""

    explanations: list[dict[str, Any]] = []
    for group in GROUPS:
        before_group = before[group]
        after_group = after[group]
        added = [code for code in after_group.get("reason_codes", []) if code not in before_group.get("reason_codes", [])]
        same_reasons = set(before_group.get("reason_codes", [])) == set(after_group.get("reason_codes", []))
        if before_group.get("observed_state") != after_group.get("observed_state") or not same_reasons:
            explanations.append(
                {
                    "group": group,
                    "before_state": before_group.get("observed_state"),
                    "after_state": after_group.get("observed_state"),
                    "added_reason_codes": added,
                }
            )
        if group == "capture":
            before_capture = before_group
            after_capture = after_group
            if (
                before_capture.get("loss_domain") != after_capture.get("loss_domain")
                or before_capture.get("app_loss_pct") != after_capture.get("app_loss_pct")
                or before_capture.get("kernel_loss_pct") != after_capture.get("kernel_loss_pct")
            ):
                explanations.append(
                    {
                        "group": "capture",
                        "loss_domain": {
                            "before": before_capture.get("loss_domain"),
                            "after": after_capture.get("loss_domain"),
                        },
                        "app_loss_pct": {
                            "before": before_capture.get("app_loss_pct"),
                            "after": after_capture.get("app_loss_pct"),
                        },
                        "kernel_loss_pct": {
                            "before": before_capture.get("kernel_loss_pct"),
                            "after": after_capture.get("kernel_loss_pct"),
                        },
                    }
                )
    return explanations
