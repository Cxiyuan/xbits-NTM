#!/usr/bin/env python3
"""Render a probe deployment config from a shipped example.

The capture and connector configs are JSON documents with a few deployment
identities repeated in several places (probe_id, iface, capture point id and
Kafka brokers).  Rendering them on the probe keeps the examples immutable and
avoids hand-edits that can drift between the embedded and runtime values.

Only identity fields are rewritten.  Credentials are never read or written
here; the connector reads secrets from connector-gateway.env by variable name.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

KEYWORD_KEYS = ("probe_id", "iface", "capture_point_id", "gateway_capture_point_id")


class RenderError(RuntimeError):
    pass


def render(value: Any, probe_id: str, iface: str, capture_point_id: str, brokers: list[str]) -> Any:
    if isinstance(value, dict):
        rendered: dict[str, Any] = {}
        for key, item in value.items():
            if key == "probe_id":
                rendered[key] = probe_id
            elif key == "iface":
                rendered[key] = iface
            elif key in ("capture_point_id", "gateway_capture_point_id"):
                rendered[key] = capture_point_id
            elif key == "brokers" and isinstance(item, list):
                rendered[key] = list(brokers)
            else:
                rendered[key] = render(item, probe_id, iface, capture_point_id, brokers)
        return rendered
    if isinstance(value, list):
        return [render(item, probe_id, iface, capture_point_id, brokers) for item in value]
    return value


def count_identity_fields(value: Any) -> int:
    count = 0
    if isinstance(value, dict):
        for key, item in value.items():
            if key in KEYWORD_KEYS:
                count += 1
            count += count_identity_fields(item)
    elif isinstance(value, list):
        for item in value:
            count += count_identity_fields(item)
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--kind", choices=("capture", "connector"), required=True)
    parser.add_argument("--probe-id", required=True)
    parser.add_argument("--iface", required=True)
    parser.add_argument("--capture-point-id", required=True)
    parser.add_argument("--kafka-brokers", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    for name, value in (
        ("probe id", args.probe_id),
        ("interface", args.iface),
        ("capture point id", args.capture_point_id),
    ):
        if not value.strip():
            raise RenderError(f"{name} must not be empty")
    brokers = [item.strip() for item in args.kafka_brokers.split(",") if item.strip()]
    if not brokers:
        raise RenderError("at least one Kafka broker is required")

    try:
        document = json.loads(args.template.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RenderError(f"cannot read template {args.template}: {exc}") from exc
    if not isinstance(document, dict):
        raise RenderError("template must contain a JSON object")

    rendered = render(document, args.probe_id, args.iface, args.capture_point_id, brokers)
    if count_identity_fields(document) == 0:
        raise RenderError(f"{args.template} has no deployment identity fields to render")

    output = args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{output.name}.", dir=str(output.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(rendered, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o640)
        os.replace(temporary, output)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    print(f"rendered {args.kind} config to {output}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RenderError as exc:
        print(f"xbits-probe-render-config: {exc}", file=sys.stderr)
        sys.exit(1)
