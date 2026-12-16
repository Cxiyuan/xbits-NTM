#!/usr/bin/env python3
"""CI static lock for the frozen Zeek 9.0.2 site tree (poc/zeek-site)."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "poc" / "zeek-site"

REQUIRED_SITE = {
    "site/local.zeek",
    "site/xbits-weird-only.zeek",
    "site/xbits-http-structured.zeek",
    "site/xbits-http-raw.zeek",
    "share/zeek/base/init-default.zeek",
    "share/zeek/base/protocols/http/main.zeek",
}
FORBIDDEN = [
    re.compile(r"base/frameworks/notice"),
    re.compile(r"Notice::"),
    re.compile(r"notice\.log"),
    re.compile(r"NOTICE\("),
]


def main() -> int:
    errors: list[str] = []
    manifest_path = SITE / "script-sha256.json"
    if not manifest_path.is_file():
        print("missing poc/zeek-site/script-sha256.json", file=sys.stderr)
        return 1
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = doc.get("scripts", [])
    if not entries:
        errors.append("script-sha256.json has no scripts")
    paths = {e.get("path") for e in entries}
    missing_required = sorted(REQUIRED_SITE - paths)
    if missing_required:
        errors.append("manifest missing required scripts: " + ", ".join(missing_required))
    seen_files = set()
    for entry in entries:
        rel = entry.get("path", "")
        p = SITE / rel
        if not p.is_file():
            errors.append(f"manifest file missing: {rel}")
            continue
        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != entry.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}: {digest} != {entry.get('sha256')}")
        if len(data) != entry.get("bytes"):
            errors.append(f"byte count mismatch for {rel}: {len(data)} != {entry.get('bytes')}")
        seen_files.add(rel)
    actual_zeek = {
        p.relative_to(SITE).as_posix()
        for p in SITE.rglob("*.zeek")
    }
    unlisted = sorted(actual_zeek - seen_files)
    if unlisted:
        errors.append("unlisted .zeek scripts in poc/zeek-site: " + ", ".join(unlisted))
    extra_manifest = sorted(seen_files - actual_zeek)
    if extra_manifest:
        errors.append("manifest lists non-.zeek/missing files: " + ", ".join(extra_manifest))
    # Static notice gate across all frozen scripts.
    for rel in sorted(actual_zeek):
        text = (SITE / rel).read_text(encoding="utf-8")
        for pat in FORBIDDEN:
            if pat.search(text):
                errors.append(f"forbidden notice pattern {pat.pattern!r} in {rel}")
    # Semantic boundary checks.
    local = (SITE / "site/local.zeek").read_text(encoding="utf-8")
    for required in (
        "redef digest_salt = \"xbits-zeek-902-batch1-site\"",
        "@load ./xbits-weird-only.zeek",
        "@load ./xbits-http-raw.zeek",
        "@load ./xbits-http-structured.zeek",
    ):
        if required not in local:
            errors.append(f"site/local.zeek missing {required!r}")
    weird = (SITE / "site/xbits-weird-only.zeek").read_text(encoding="utf-8")
    for forbidden in ("0.0.0.0", "unknown_transport", "XbitsWeird::emit_weird(name, F, \"\", F, conn_id()", "f$id, addl"):
        if forbidden in weird:
            errors.append(f"weird-only script still contains forbidden construct {forbidden!r}")
    if "emit_weird_no_conn" not in weird:
        errors.append("weird-only script must use connection-less emission for flow/net/file weirds")
    structured = (SITE / "site/xbits-http-structured.zeek").read_text(encoding="utf-8")
    for required in (
        "original_name", "truncation_reason", "X-API-KEY", "X-AUTH-TOKEN", "X-ACCESS-TOKEN",
        "cookie_names", "auth_scheme", "auth_username", "auth_realm", "auth_session_id",
        "raw_ref_object", "\"present\"", "\"purged\"", "\"missing\"", "\"not_observed\"",
        "sanitize_uri", "xbits_http_raw_block", "compute_line_range",
        "last_response_interim", "is_valid_base64_token",
    ):
        if required not in structured:
            errors.append(f"structured script missing {required!r}")
    for forbidden in (
        "|t$req_headers| + |t$resp_headers| + 2",
        "line_count =",
        "else if ( |decoded| > 0 )",
    ):
        if forbidden in structured:
            errors.append(f"structured script contains forbidden/regressed construct {forbidden!r}")
    handler_start = structured.find("event http_all_headers")
    handler_text = structured[handler_start:] if handler_start >= 0 else ""
    if "h$name" in handler_text:
        errors.append("structured script must not use Zeek uppercased h$name in http_all_headers")
    raw = (SITE / "site/xbits-http-raw.zeek").read_text(encoding="utf-8")
    for required in ("raw_base64", "plugin_tcp_reassembly"):
        if required not in raw:
            errors.append(f"raw script missing {required!r}")
    for forbidden in ("mime_header_list", "raw_header_block", "cat(block"):
        if forbidden in raw:
            errors.append(f"raw script must not reconstruct headers in script ({forbidden!r})")
    http_main = (SITE / "share/zeek/base/protocols/http/main.zeek").read_text(encoding="utf-8")
    if "Log::create_stream(HTTP::LOG" in http_main or "Log::write(HTTP::LOG" in http_main:
        errors.append("default http log stream/write must remain removed from frozen http/main.zeek")
    inventory = json.loads((SITE / "inventory.json").read_text(encoding="utf-8"))
    if inventory.get("http", {}).get("raw", {}).get("capture_layer") != "plugin_tcp_reassembly_tap":
        errors.append("inventory must declare raw HTTP capture_layer=plugin_tcp_reassembly_tap")
    if set(inventory.get("http", {}).get("structured", {}).get("raw_ref_states", [])) != {
        "present", "purged", "missing", "not_observed"
    }:
        errors.append("inventory raw_ref_states must be the frozen four states")
    inv_structured = inventory.get("http", {}).get("structured", {})
    if "always null" not in str(inv_structured.get("auth_session_id_policy", "")):
        errors.append("inventory must document http.auth.session_id always-null policy")
    if "valid non-secret Basic username" not in str(inv_structured.get("auth_username_policy", "")):
        errors.append("inventory must document valid Basic username policy")
    if "RawHttpTap" not in str(inv_structured.get("raw_ref_line_range_policy", "")):
        errors.append("inventory must document RawHttpTap line_range source")
    delivery_path = SITE / "delivery-manifest.json"
    if not delivery_path.is_file():
        errors.append("missing poc/zeek-site/delivery-manifest.json")
    else:
        delivery = json.loads(delivery_path.read_text(encoding="utf-8"))
        if delivery.get("runtime_evidence_claimed") is not True:
            errors.append("delivery manifest runtime_evidence_claimed must be true")
        if delivery.get("frozen") is not True:
            errors.append("delivery manifest frozen must be true")
        zimg = delivery.get("zeek_image", {})
        expected_zeek = "sha256:a51fd12c4e75cda105a4ddb460915cf52ad3bf62637e48a970b3ed9bea9229b6"
        expected_ndpi = "sha256:f0e1f7b23ecbc34afb3dfb59ad6e7cfa9baf85cc603d69b39bded49672a7ceee"
        if zimg.get("image_id") != expected_zeek:
            errors.append(f"delivery manifest zeek image id drifted: {zimg.get('image_id')}")
        if delivery.get("ndpi_image", {}).get("image_id") != expected_ndpi:
            errors.append("delivery manifest ndpi image id drifted")
        if delivery.get("nine_zero_one", {}).get("delivery_eligible") is not False:
            errors.append("9.0.1 must be marked delivery_eligible=false (rollback only)")
        if delivery.get("nine_zero_one", {}).get("rollback_only") is not True:
            errors.append("9.0.1 must be marked rollback_only=true")
        if delivery.get("script_sha256_manifest", {}).get("sha256") != hashlib.sha256(manifest_path.read_bytes()).hexdigest():
            errors.append("delivery manifest script-sha256.json hash mismatch")
        inv_path = SITE / "inventory.json"
        if delivery.get("inventory", {}).get("sha256") != hashlib.sha256(inv_path.read_bytes()).hexdigest():
            errors.append("delivery manifest inventory.json hash mismatch")
        diff = delivery.get("field_regression_diff", {})
        if not diff.get("data", {}).get("fields_901") or not diff.get("data", {}).get("fields_902"):
            errors.append("delivery manifest must include 9.0.1 vs 9.0.2 field regression diff")
        stop = delivery.get("graceful_stop_and_queue_evidence", {})
        if stop.get("zeek_sigterm_exit") != 0 or stop.get("zeek_no_sigkill_137") is not True:
            errors.append("delivery manifest graceful stop evidence must show SIGTERM exit 0 and no SIGKILL")
        if delivery.get("gateway_e2e", {}).get("status") != "pass":
            errors.append("delivery manifest gateway E2E status must be pass")
        if delivery.get("b1_feasibility", {}).get("pure_script_possible") is not False:
            errors.append("delivery manifest must state B1 pure script infeasible / plugin tap boundary")
        decisions = delivery.get("contract_decisions", {})
        if decisions.get("http_auth_session_id", {}).get("decision") != "always_null":
            errors.append("delivery manifest must record session_id always_null decision")
        if decisions.get("http_auth_username", {}).get("decision") != "valid_basic_user_pass_username_only":
            errors.append("delivery manifest must record valid Basic username decision")
        if "RawHttpTap" not in str(decisions.get("http_raw_ref_line_range", {}).get("source", "")):
            errors.append("delivery manifest must record RawHttpTap line_range source")
        for name, entry in delivery.get("examples", {}).items():
            ep = ROOT / entry.get("path", "")
            if not ep.is_file():
                errors.append(f"delivery example missing: {name}")
            elif hashlib.sha256(ep.read_bytes()).hexdigest() != entry.get("sha256"):
                errors.append(f"delivery example sha mismatch: {name}")
            elif hashlib.sha256(json.loads(ep.read_text(encoding="utf-8"))["payload"].encode()).hexdigest() != entry.get("payload_sha256"):
                errors.append(f"delivery example payload sha mismatch: {name}")
    images_path = ROOT / "poc" / "engine-images" / "images.json"
    if not images_path.is_file():
        errors.append("missing poc/engine-images/images.json")
    else:
        images = json.loads(images_path.read_text(encoding="utf-8"))
        entries_by_key = {
            (item.get("engine"), item.get("version"), item.get("stage")): item
            for item in images.get("images", [])
        }
        zeek_final = entries_by_key.get(("zeek", "9.0.2", "final"), {})
        if zeek_final.get("image_id") != expected_zeek:
            errors.append("images.json zeek final image_id drifted")
        if not zeek_final.get("delivery_manifest_sha256"):
            errors.append("images.json zeek final must record delivery_manifest_sha256")
        ndpi = entries_by_key.get(("ndpi", "6.0.0", None), {})
        if ndpi.get("image_id") != expected_ndpi:
            errors.append("images.json ndpi image_id drifted")
        zeek_901 = entries_by_key.get(("zeek", "9.0.1", None), {})
        if zeek_901.get("delivery_eligible") is not False or zeek_901.get("rollback_only") is not True:
            errors.append("images.json must mark 9.0.1 rollback_only and not delivery eligible")
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"zeek site frozen tree verified: {len(entries)} scripts, sha256/bytes match, notice static gate clean; delivery manifest/images locked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
