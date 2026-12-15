#!/usr/bin/env python3
"""Verify a generated v0.3.3 UI fixture artifact before upload.

Checks the artifact directory layout, manifest binding, SHA256SUMS coverage,
the exact 12-root case set, per-case declarations and every contract response
body against the byte-pinned v0.3.3 OpenAPI document.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker, RefResolver

DEFAULT_CONTRACT_VERSION = "0.3.3"
DEFAULT_HEAD_SHA = "5ac8dd0834726a2ed517346b07e2d72e828e3744"
DEFAULT_OPENAPI_SHA256 = (
    "7e43002e893b4225b58e03443225289324cf39aaa3a771782623528320c828b4"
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
NEGATIVE_CASES = {"AUTH_401", "SERVER_5XX", "V03_MISSING"}
FIXTURE_DIR = Path(__file__).resolve().parent
FROZEN_OPENAPI = FIXTURE_DIR / "contracts" / "openapi-v0.3.3.yaml"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
PATH_TOKEN = re.compile(r"([A-Za-z0-9_]+)(?:\[([0-9]+)\])?")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def fail(message: str) -> None:
    raise AssertionError(message)


def parse_path(path: str) -> list[tuple[str, int | None]]:
    tokens: list[tuple[str, int | None]] = []
    for part in path.split("."):
        match = PATH_TOKEN.fullmatch(part)
        if not match:
            fail(f"unsupported path component {part!r} in {path!r}")
        tokens.append((match.group(1), int(match.group(2)) if match.group(2) else None))
    return tokens


def get_path(document: Any, path: str) -> Any:
    current = document
    for key, item_index in parse_path(path):
        if not isinstance(current, dict) or key not in current:
            fail(f"missing key {key!r} at {path!r}")
        current = current[key]
        if item_index is not None:
            if not isinstance(current, list) or item_index >= len(current):
                fail(f"missing index {item_index} at {path!r}")
            current = current[item_index]
    return current


def collect_null_paths(value: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{prefix}.{key}" if prefix else key
            if child is None:
                paths.append(child_path)
            else:
                paths.extend(collect_null_paths(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = f"{prefix}[{index}]"
            if child is None:
                paths.append(child_path)
            else:
                paths.extend(collect_null_paths(child, child_path))
    return paths


def resolve_ref(document: dict[str, Any], value: Any) -> Any:
    seen: set[str] = set()
    current = value
    while isinstance(current, dict) and "$ref" in current:
        ref = current["$ref"]
        if ref in seen:
            fail(f"cyclic $ref {ref}")
        seen.add(ref)
        if not ref.startswith("#/"):
            fail(f"unsupported non-local $ref {ref}")
        node: Any = document
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                fail(f"unresolvable $ref {ref}")
            node = node[part]
        current = node
    return current


def find_path_template(spec: dict[str, Any], concrete_path: str) -> str | None:
    paths = spec.get("paths", {})
    if concrete_path in paths:
        return concrete_path
    matches: list[str] = []
    for template in paths:
        if "{" not in template:
            continue
        pattern = re.sub(r"\{[^/]+\}", r"[^/]+", template)
        if re.fullmatch(pattern, concrete_path):
            matches.append(template)
    if len(matches) > 1:
        fail(f"ambiguous OpenAPI path templates for {concrete_path}: {matches}")
    return matches[0] if matches else None


def response_schema(
    spec: dict[str, Any],
    method: str,
    concrete_path: str,
    status: int,
) -> tuple[dict[str, Any] | None, bool]:
    """Return (schema, declared_by_openapi) for an endpoint response."""
    template = find_path_template(spec, concrete_path)
    if template is None:
        fail(f"endpoint {method} {concrete_path} is not declared by frozen OpenAPI")
    path_item = resolve_ref(spec, spec["paths"][template])
    operation = path_item.get(method.lower())
    if not isinstance(operation, dict):
        fail(f"method {method} is not declared for {concrete_path}")
    responses = operation.get("responses", {})
    key = str(status)
    if key not in responses:
        if status >= 400:
            return None, False
        fail(
            f"{method} {concrete_path} returns undeclared status {status}; "
            f"declared={sorted(responses)}"
        )
    response_object = resolve_ref(spec, responses[key])
    content = response_object.get("content") or {}
    json_content = content.get("application/json")
    if not json_content:
        return None, True
    schema = json_content.get("schema")
    if not isinstance(schema, dict):
        return None, True
    return schema, True


def build_validators(spec: dict[str, Any]) -> dict[str, Draft202012Validator]:
    resolver = RefResolver.from_schema(spec)
    format_checker = FormatChecker()
    validators: dict[str, Draft202012Validator] = {}
    for name, schema in spec.get("components", {}).get("schemas", {}).items():
        validators[name] = Draft202012Validator(
            schema, resolver=resolver, format_checker=format_checker
        )
    return validators


def validate_against_schema(
    spec: dict[str, Any],
    validators: dict[str, Draft202012Validator],
    schema: dict[str, Any],
    body: Any,
    label: str,
) -> None:
    resolver = RefResolver.from_schema(spec)
    validator = Draft202012Validator(
        schema, resolver=resolver, format_checker=FormatChecker()
    )
    errors = sorted(validator.iter_errors(body), key=lambda error: list(error.path))
    if errors:
        detail = "; ".join(
            f"{'/'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors[:5]
        )
        fail(f"{label} violates frozen v0.3.3 schema: {detail}")


def parse_sha256sums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_number, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            fail(f"SHA256SUMS line {line_number} is malformed: {line!r}")
        digest, relative = match.groups()
        if relative in entries:
            fail(f"SHA256SUMS lists {relative} more than once")
        entries[relative] = digest
    return entries


def verify(
    artifact_dir: Path,
    *,
    contract_version: str | None = None,
    head_sha: str | None = None,
    openapi_sha256: str | None = None,
    openapi_path: Path | None = None,
    artifact_name: str | None = None,
) -> dict[str, Any]:
    if not artifact_dir.is_dir():
        fail(f"artifact directory is missing: {artifact_dir}")

    resolved_contract_version = str(contract_version or DEFAULT_CONTRACT_VERSION)
    resolved_head_sha = str(head_sha or DEFAULT_HEAD_SHA)
    resolved_openapi_sha256 = str(openapi_sha256 or DEFAULT_OPENAPI_SHA256)
    openapi_file = (openapi_path or FROZEN_OPENAPI).resolve()
    openapi_sha = sha256_file(openapi_file)
    if openapi_sha != resolved_openapi_sha256:
        fail(
            f"frozen OpenAPI sha256 mismatch: expected {resolved_openapi_sha256}, "
            f"got {openapi_sha}"
        )
    spec = yaml.safe_load(openapi_file.read_text(encoding="utf-8"))
    if str(spec.get("info", {}).get("version")) != resolved_contract_version:
        fail("frozen OpenAPI info.version mismatch")
    policy = spec.get("x-ui-fixture-policy", {})
    declared_cases = policy.get("fixture_cases")
    if declared_cases is not None:
        if not isinstance(declared_cases, list) or not declared_cases:
            fail("frozen OpenAPI fixture_cases must be a non-empty list")
        expected_cases = [str(item) for item in declared_cases]
    else:
        expected_cases = list(DEFAULT_FIXTURE_CASES)
    artifact_template = policy.get("artifact_name_template", "")
    if artifact_template:
        expected_from_template = str(artifact_template).replace(
            "${contract_version}", resolved_contract_version
        ).replace("${head_sha}", resolved_head_sha)
    else:
        expected_from_template = (
            f"capture-gateway-ui-fixtures-{resolved_contract_version}-{resolved_head_sha}"
        )
    expected_artifact_name = artifact_name or expected_from_template
    if artifact_name is not None and artifact_name != expected_from_template:
        fail(
            "artifact_name_template does not resolve to the requested artifact name: "
            f"expected {expected_from_template}, got {artifact_name}"
        )

    top_level = {entry.name for entry in artifact_dir.iterdir()}
    expected_top_level = {"fixtures", "manifest.json", "SHA256SUMS"}
    if top_level != expected_top_level:
        fail(
            f"artifact top-level entries must be {sorted(expected_top_level)}, "
            f"got {sorted(top_level)}"
        )

    fixtures_dir = artifact_dir / "fixtures"
    if not fixtures_dir.is_dir():
        fail("fixtures/ is not a directory")
    fixture_entries = {entry.name for entry in fixtures_dir.iterdir()}
    expected_fixture_entries = set(expected_cases) | {"index.v1.json"}
    if fixture_entries != expected_fixture_entries:
        fail(
            "fixtures/ entries must be exactly the 12 root cases plus index.v1.json; "
            f"extra={sorted(fixture_entries - expected_fixture_entries)}, "
            f"missing={sorted(expected_fixture_entries - fixture_entries)}"
        )
    for case_name in expected_cases:
        case_dir = fixtures_dir / case_name
        if not case_dir.is_dir():
            fail(f"root fixture directory is missing: fixtures/{case_name}")
        case_entries = sorted(entry.name for entry in case_dir.iterdir())
        if case_entries != ["fixture.json"]:
            fail(
                f"fixtures/{case_name}/ must contain exactly fixture.json, got {case_entries}"
            )

    actual_files: set[str] = set()
    for path in sorted(artifact_dir.rglob("*")):
        if path.is_file():
            relative = path.relative_to(artifact_dir).as_posix()
            if relative != "SHA256SUMS":
                actual_files.add(relative)

    checksums = parse_sha256sums(artifact_dir / "SHA256SUMS")
    checksum_paths = set(checksums)
    if checksum_paths != actual_files:
        fail(
            "SHA256SUMS must cover every artifact file except itself; "
            f"unlisted={sorted(actual_files - checksum_paths)}, "
            f"missing_files={sorted(checksum_paths - actual_files)}"
        )
    for relative, digest in checksums.items():
        actual = sha256_file(artifact_dir / relative)
        if actual != digest:
            fail(
                f"SHA256SUMS mismatch for {relative}: expected {digest}, got {actual}"
            )

    manifest_path = artifact_dir / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    if checksums.get("manifest.json") != sha256_bytes(manifest_bytes):
        fail("SHA256SUMS entry for manifest.json does not match the actual file")

    required = {
        "contract_version",
        "openapi_sha256",
        "head_sha",
        "generator_version",
        "fixture_sha256",
    }
    missing = sorted(required - set(manifest))
    if missing:
        fail(f"manifest.json is missing required fields: {missing}")
    if manifest["contract_version"] != resolved_contract_version:
        fail(f"contract_version must be {resolved_contract_version}")
    if manifest["openapi_sha256"] != resolved_openapi_sha256:
        fail("manifest openapi_sha256 mismatch")
    if manifest["head_sha"] != resolved_head_sha:
        fail("manifest head_sha mismatch")
    if not isinstance(manifest["generator_version"], str) or not manifest["generator_version"]:
        fail("generator_version must be a non-empty string")
    if manifest.get("artifact_name") != expected_artifact_name:
        fail("manifest artifact_name mismatch")
    if manifest.get("fixture_cases") != expected_cases:
        fail("manifest fixture_cases must equal the ordered 12-root list")
    if manifest.get("consumer") != "tester-only":
        fail("manifest consumer must be tester-only")
    if manifest.get("frontend_authored_mocks") != "forbidden":
        fail("manifest frontend_authored_mocks must be forbidden")
    if manifest.get("negative_case_validation") != (
        "expected-failure-must-match-declared-condition"
    ):
        fail("manifest negative_case_validation mismatch")

    fixture_index = manifest.get("fixture_index", "fixtures/index.v1.json")
    if fixture_index != "fixtures/index.v1.json":
        fail("manifest fixture_index must be fixtures/index.v1.json")
    index_bytes = (artifact_dir / fixture_index).read_bytes()
    index_sha = sha256_bytes(index_bytes)
    if not HEX64.fullmatch(str(manifest["fixture_sha256"])):
        fail("manifest fixture_sha256 is not a 64-character lowercase hex digest")
    if manifest["fixture_sha256"] != index_sha:
        fail(
            f"manifest fixture_sha256 does not match actual {fixture_index}: "
            f"{manifest['fixture_sha256']} != {index_sha}"
        )
    if checksums.get(fixture_index) != manifest["fixture_sha256"]:
        fail("manifest fixture_sha256 does not match its SHA256SUMS entry")
    index = json.loads(index_bytes.decode("utf-8"))
    if index.get("fixture_cases") != expected_cases:
        fail("fixtures/index.v1.json fixture_cases mismatch")

    manifest_fixtures = manifest.get("fixtures")
    if not isinstance(manifest_fixtures, dict):
        fail("manifest.fixtures must be an object")
    if list(manifest_fixtures.keys()) != expected_cases:
        fail(
            "manifest.fixtures keys must be the ordered 12 roots; got "
            f"{list(manifest_fixtures.keys())}"
        )

    validators = build_validators(spec)
    error_schema = spec["components"]["schemas"]["ErrorEnvelope"]
    summary_cases: dict[str, Any] = {}
    declared_null_count = 0

    for case_name in expected_cases:
        entry = manifest_fixtures[case_name]
        fixture_file = f"fixtures/{case_name}/fixture.json"
        if entry.get("root") != case_name:
            fail(f"{case_name}: manifest root mismatch")
        if entry.get("fixture_file") != fixture_file:
            fail(f"{case_name}: manifest fixture_file mismatch")
        fixture_path = artifact_dir / fixture_file
        fixture_sha = sha256_file(fixture_path)
        if entry.get("fixture_sha256") != fixture_sha:
            fail(
                f"{case_name}: manifest fixture_sha256 mismatch "
                f"({entry.get('fixture_sha256')} != {fixture_sha})"
            )
        if checksums.get(fixture_file) != fixture_sha:
            fail(f"{case_name}: SHA256SUMS fixture digest mismatch")
        if index.get("fixtures", {}).get(case_name, {}).get("fixture_sha256") != fixture_sha:
            fail(f"{case_name}: fixtures/index.v1.json digest mismatch")
        if index.get("fixtures", {}).get(case_name, {}).get("fixture_file") != fixture_file:
            fail(f"{case_name}: fixtures/index.v1.json file mismatch")

        selection = entry.get("selection_method") or {}
        if selection.get("header") != "X-Fixture-Case" or selection.get("query") != "fixture":
            fail(f"{case_name}: selection_method must declare header X-Fixture-Case and query fixture")
        if selection.get("value") != case_name:
            fail(f"{case_name}: selection_method value mismatch")
        if case_name not in str(entry.get("fixture_url", "")):
            fail(f"{case_name}: fixture_url must bind the selected case")
        expected_ui = entry.get("expected_ui")
        if not isinstance(expected_ui, list) or not expected_ui or not all(
            isinstance(item, str) and item for item in expected_ui
        ):
            fail(f"{case_name}: expected_ui must be a non-empty string list")
        if not isinstance(entry.get("expected_http_status"), int):
            fail(f"{case_name}: expected_http_status must be an integer")
        if not isinstance(entry.get("expected_failure"), bool):
            fail(f"{case_name}: expected_failure must be a boolean")
        if bool(entry["expected_failure"]) != (case_name in NEGATIVE_CASES):
            fail(f"{case_name}: unexpected expected_failure flag")
        if case_name in NEGATIVE_CASES:
            if not entry.get("negative_condition"):
                fail(f"{case_name}: negative_condition must be declared")
            if not isinstance(entry.get("expected_error_code"), str):
                fail(f"{case_name}: expected_error_code must be declared")
            if not isinstance(entry.get("expected_error_body"), dict):
                fail(f"{case_name}: expected_error_body must be declared")
            if not entry.get("expected_failures"):
                fail(f"{case_name}: expected_failures must be declared")
        else:
            if entry.get("negative_condition") is not None:
                fail(f"{case_name}: positive case must not declare negative_condition")

        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        if fixture.get("case") != case_name:
            fail(f"{case_name}: fixture.json case mismatch")
        for field, expected in (
            ("contract_version", resolved_contract_version),
            ("openapi_sha256", resolved_openapi_sha256),
            ("head_sha", resolved_head_sha),
            ("artifact_name", expected_artifact_name),
            ("generator_version", manifest["generator_version"]),
        ):
            if fixture.get(field) != expected:
                fail(f"{case_name}: fixture.json {field} mismatch")
        responses = fixture.get("responses")
        if not isinstance(responses, dict) or not responses:
            fail(f"{case_name}: fixture.json responses must be a non-empty object")

        requests = entry.get("requests")
        if not isinstance(requests, list) or len(requests) != len(responses):
            fail(f"{case_name}: manifest requests must match fixture responses one-to-one")
        request_by_key = {
            f"{item['method']} {item['path']}": item
            for item in requests
        }
        if set(request_by_key) != set(responses):
            fail(f"{case_name}: manifest request endpoints differ from fixture responses")

        actual_failures: list[dict[str, Any]] = []
        for endpoint in sorted(responses):
            request_item = request_by_key[endpoint]
            item = responses[endpoint]
            if not isinstance(item, dict) or not isinstance(item.get("status"), int):
                fail(f"{case_name}: malformed response for {endpoint}")
            status = item["status"]
            body = item.get("body")
            method, concrete_path = endpoint.split(" ", 1)
            if request_item.get("expected_http_status") != status:
                fail(f"{case_name}: {endpoint} manifest status mismatch")
            if status >= 400:
                if not isinstance(body, dict) or not isinstance(body.get("error"), dict):
                    fail(f"{case_name}: {endpoint} error response lacks ErrorEnvelope")
                code = body["error"].get("code")
                if request_item.get("expected_error_code") != code:
                    fail(f"{case_name}: {endpoint} manifest error code mismatch")
                if request_item.get("expected_error_body") != body:
                    fail(f"{case_name}: {endpoint} manifest error body mismatch")
                actual_failures.append(
                    {
                        "method": method,
                        "path": concrete_path,
                        "status": status,
                        "error_code": code,
                    }
                )
            else:
                if request_item.get("expected_error_code") is not None:
                    fail(f"{case_name}: {endpoint} success response declares an error code")
                if request_item.get("expected_error_body") is not None:
                    fail(f"{case_name}: {endpoint} success response declares an error body")

            schema, declared = response_schema(
                spec, method, concrete_path, status
            )
            label = f"{case_name} {endpoint} status {status}"
            if schema is not None:
                validate_against_schema(spec, validators, schema, body, label)
            elif status == 204:
                if body is not None:
                    fail(f"{label}: 204 response must not have a JSON body")
            elif status >= 400:
                validate_against_schema(spec, validators, error_schema, body, label)
                if declared:
                    # A declared error response without a content schema is not
                    # expected in the frozen v0.3.3 document.
                    fail(f"{label}: declared error response lacks a JSON schema")
            else:
                fail(f"{label}: success response lacks a JSON schema")

        if case_name in NEGATIVE_CASES:
            declared_failures = entry.get("expected_failures") or []
            if len(actual_failures) != len(declared_failures):
                fail(
                    f"{case_name}: expected_failures count does not match fixture error responses"
                )
            for actual, declared_failure in zip(actual_failures, declared_failures):
                if (
                    actual["method"] != declared_failure.get("method")
                    or actual["path"] != declared_failure.get("path")
                    or actual["status"] != declared_failure.get("expected_http_status")
                    or actual["error_code"] != declared_failure.get("expected_error_code")
                ):
                    fail(
                        f"{case_name}: declared failure does not match fixture response: "
                        f"{declared_failure} vs {actual}"
                    )
            primary = entry["expected_failures"][0]
            if entry["expected_http_status"] != primary["expected_http_status"]:
                fail(f"{case_name}: top-level expected_http_status must match primary failure")
            if entry["expected_error_code"] != primary["expected_error_code"]:
                fail(f"{case_name}: top-level expected_error_code must match primary failure")
            if entry["expected_error_body"] != primary["expected_error_body"]:
                fail(f"{case_name}: top-level expected_error_body must match primary failure")
        else:
            if entry.get("expected_failures"):
                fail(f"{case_name}: positive case must not declare expected_failures")
            if entry["expected_http_status"] != 200:
                fail(f"{case_name}: positive case primary status must be 200")
            if entry.get("expected_error_code") is not None or entry.get("expected_error_body") is not None:
                fail(f"{case_name}: positive case must not declare error fields")

        declared_nulls = fixture.get("declared_null_fields") or {}
        if entry.get("declared_null_fields") != declared_nulls:
            fail(f"{case_name}: manifest declared_null_fields mismatch")
        for endpoint, paths in declared_nulls.items():
            if endpoint not in responses:
                fail(f"{case_name}: declared_null_fields endpoint missing: {endpoint}")
            body = responses[endpoint].get("body")
            for path in paths:
                value = get_path(body, path)
                if value is not None:
                    fail(f"{case_name}: declared null {endpoint} {path} is {value!r}")
                declared_null_count += 1
        if case_name == "NULL_SELECTED":
            if not declared_nulls:
                fail("NULL_SELECTED must list declared null fields")
            for endpoint in sorted(responses):
                body = responses[endpoint].get("body")
                actual_nulls = set(collect_null_paths(body))
                declared_here = set(declared_nulls.get(endpoint, []))
                undeclared = sorted(actual_nulls - declared_here)
                if undeclared:
                    fail(
                        f"NULL_SELECTED {endpoint} has undeclared null fields: {undeclared}"
                    )
        summary_cases[case_name] = {
            "responses": len(responses),
            "expected_failure": entry["expected_failure"],
            "fixture_sha256": fixture_sha,
            "declared_null_fields": sum(len(paths) for paths in declared_nulls.values()),
        }

    for relative in checksums:
        if relative not in actual_files:
            fail(f"SHA256SUMS references missing file {relative}")

    return {
        "status": "pass",
        "artifact_name": manifest["artifact_name"],
        "contract_version": manifest["contract_version"],
        "openapi_sha256": manifest["openapi_sha256"],
        "head_sha": manifest["head_sha"],
        "generator_version": manifest["generator_version"],
        "fixture_sha256": manifest["fixture_sha256"],
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "sha256sums_sha256": sha256_file(artifact_dir / "SHA256SUMS"),
        "sha256sums_entries": len(checksums),
        "declared_null_fields_checked": declared_null_count,
        "cases": summary_cases,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        required=True,
        help="generated artifact staging directory containing fixtures/, manifest.json, SHA256SUMS",
    )
    parser.add_argument(
        "--contract-version",
        default=DEFAULT_CONTRACT_VERSION,
        help="expected contract_version in manifest and frozen OpenAPI",
    )
    parser.add_argument(
        "--head-sha",
        default=DEFAULT_HEAD_SHA,
        help="expected head_sha in manifest and fixture files",
    )
    parser.add_argument(
        "--openapi-sha256",
        default=DEFAULT_OPENAPI_SHA256,
        help="expected sha256 of the frozen OpenAPI file",
    )
    parser.add_argument(
        "--openapi",
        type=Path,
        default=FROZEN_OPENAPI,
        help="frozen OpenAPI file to validate against",
    )
    parser.add_argument(
        "--artifact-name",
        default=None,
        help="expected artifact name (default: derived from OpenAPI template)",
    )
    args = parser.parse_args(argv)
    try:
        summary = verify(
            args.artifact_dir.resolve(),
            contract_version=args.contract_version,
            head_sha=args.head_sha,
            openapi_sha256=args.openapi_sha256,
            openapi_path=args.openapi,
            artifact_name=args.artifact_name,
        )
    except AssertionError as exc:
        print(f"UI fixture verification FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2, sort_keys=True))
    print("UI fixture verification PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
