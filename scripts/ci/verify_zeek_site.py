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
    "site/xbits-capture-loss.zeek",
    "share/zeek/base/init-default.zeek",
    "share/zeek/base/protocols/http/main.zeek",
}
ACTIVE_REASON_CODES = frozenset({
    "R_NO_HANDSHAKE", "R_SCAN_NO_HANDSHAKE", "R_RESUMED", "R_PROTO_NO_CERT", "R_LOSS_WINDOW",
    "R_SINGLE_DIR_SPAN", "R_UDP_NO_LOSS_OBS", "R_H2_UNPARSED", "R_PAYLOAD_OFF",
    "R_SAN_OTHER_FIELDS", "R_MALFORMED_SAN", "R_VALIDATION_POLICY_OFF", "R_FP_LOW_COVERAGE",
    "R_FP_UNVALIDATED", "R_BLACKLIST_UNSET", "R_SMB_UNKNOWN_STATUS", "R_DERIVED_UNAVAILABLE",
    "R_OUT_OF_SCOPE", "R_KRB_PREAUTH_OFF", "R_KRB_PRINCIPAL_UNKNOWN", "R_KRB_PADATA_NA",
    "R_NO_SIGNATURE", "R_SVC_LIST_UNSET", "R_CAPTURE_STARTED_MIDWAY", "R_RULE_DISABLED",
    "R_TS_CLOCK_SKEW", "R_ENGINE_UNAVAILABLE", "R_NO_SNI", "R_SNI_OBSCURED", "R_BASELINE_UNSET",
    "R_GRANULE_STATE_MISSING", "R_ASSET_SCOPE_UNKNOWN", "R_SMB_DOMAIN_ABSENT",
    "R_DERIVED_LOW_CONF", "R_SVC_LIST_STALE",
    "R_ANALYZER_UNAVAILABLE", "R_ANALYZER_RECORD_MISSING", "R_ENCRYPTED_CONTENT",
    "R_REASSEMBLY_INCOMPLETE", "R_CAPTURE_LOSS", "R_MALFORMED_RECORD",
    "R_FIELD_STRUCTURALLY_ABSENT", "R_FIELD_NOT_APPLICABLE", "R_FIELD_ENUM_UNKNOWN",
    "R_OBJECT_MISSING", "R_OBJECT_PENDING", "R_OBJECT_UPLOAD_FAILED", "R_OBJECT_TRUNCATED",
    "R_OBJECT_BACKPRESSURE", "R_PROTOCOL_OUT_OF_SCOPE", "R_PROTOCOL_DEFERRED",
    "R_MATCH_SPAN_UNAVAILABLE", "R_MATCH_SPAN_AMBIGUOUS", "R_RAW_CREDENTIAL_ACCESS",
    "R_C20_TRUNCATED_NOT_APPLICABLE", "R_C20_MALFORMED_NOT_APPLICABLE",
    "R_C20_ENCRYPTED_NOT_APPLICABLE", "R_C20_ANALYZER_UNAVAILABLE_NOT_APPLICABLE",
    "R_FALSE_POSITIVE_WEB_SCANNER",
})
RETIRED_REASON_CODES = frozenset({"R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"})
GOLDEN_LOG_FAMILIES = {
    "conn", "http", "tls", "dns", "smb", "capture_loss", "weird",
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
        "@load ./xbits-capture-loss.zeek",
        "@load ./xbits-http-raw.zeek",
        "@load ./xbits-http-structured.zeek",
    ):
        if required not in local:
            errors.append(f"site/local.zeek missing {required!r}")
    for forbidden in ("policy/misc/capture-loss", "base/frameworks/notice"):
        if forbidden in local:
            errors.append(f"site/local.zeek must not load {forbidden!r}")
    weird = (SITE / "site/xbits-weird-only.zeek").read_text(encoding="utf-8")
    for forbidden in ("0.0.0.0", "unknown_transport", "XbitsWeird::emit_weird(name, F, \"\", F, conn_id()", "f$id, addl"):
        if forbidden in weird:
            errors.append(f"weird-only script still contains forbidden construct {forbidden!r}")
    if "emit_weird_no_conn" not in weird:
        errors.append("weird-only script must use connection-less emission for flow/net/file weirds")
    if "protocol: string &log" not in weird:
        errors.append("weird-only script must emit additive protocol field for weird.protocol scope mapping")
    if "rec$protocol = source" not in weird:
        errors.append("weird-only script must derive protocol from actual weird source without guessing")
    capture_loss = (SITE / "site" / "xbits-capture-loss.zeek").read_text(encoding="utf-8")
    for required in (
        "Log::create_stream", "$path=\"capture_loss\"", "get_gap_stats",
        "percent_lost", "ts_delta", "peer", "gaps", "acks",
    ):
        if required not in capture_loss:
            errors.append(f"capture-loss script missing {required!r}")
    for forbidden in ("CaptureLoss::Too_", "NOTICE(", "Notice::", "base/frameworks/notice"):
        if forbidden in capture_loss:
            errors.append(f"capture-loss script contains forbidden notice construct {forbidden!r}")
    structured = (SITE / "site/xbits-http-structured.zeek").read_text(encoding="utf-8")
    for required in (
        "original_name", "truncation_reason", "X-API-KEY", "X-AUTH-TOKEN", "X-ACCESS-TOKEN",
        "cookie_names", "auth_scheme", "auth_username", "auth_realm", "auth_session_id",
        "raw_ref_object", "\"present\"", "\"purged\"", "\"missing\"", "\"not_observed\"",
        "sanitize_uri", "xbits_http_raw_block", "compute_line_range",
        "last_response_interim", "is_valid_base64_token",
        "trans_depth", "uri_path", "query_names", "request_header_names", "response_header_names",
        "set_cookie_names", "auth_present", "auth_length", "status_msg", "request_body_len",
        "response_body_len", "orig_mime_types", "resp_mime_types", "user_agent", "referrer",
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
    if "protocol" not in inventory.get("weird", {}).get("fields", []):
        errors.append("inventory weird.fields must include additive protocol field")
    cl_inv = inventory.get("capture_loss", {})
    if cl_inv.get("script") != "site/xbits-capture-loss.zeek" or not cl_inv.get("notice_framework_loaded") is False:
        errors.append("inventory must declare notice-free capture_loss script")
    coverage_cfg = inventory.get("log_fields_coverage", {})
    if set(coverage_cfg.get("logs", [])) != GOLDEN_LOG_FAMILIES:
        errors.append("inventory log_fields_coverage must cover exactly the 7 log families")
    if coverage_cfg.get("active_reason_codes_only") is not True or coverage_cfg.get("pr59_fields_not_redone") is not True:
        errors.append("inventory must pin active-reason-only and PR #59 no-redo policy")
    if coverage_cfg.get("pending_main_coder_registration"):
        errors.append("inventory must not leave smb.mapping.path/smb.file.path pending registration")
    smb_decision = coverage_cfg.get("main_coder_decision", {})
    if (
        smb_decision.get("decision") != "A"
        or smb_decision.get("smb_canonical_paths") != ["smb.mapping.path", "smb.file.path"]
        or smb_decision.get("single_write") is not True
        or smb_decision.get("no_dual_write_smb_path") is not True
        or smb_decision.get("legacy_v06_1_smb_path_compat") is not True
    ):
        errors.append("inventory must record smb canonical path decision A with single-write and legacy compat")
    if inventory.get("script_sha256") != {e.get("path"): e.get("sha256") for e in entries}:
        errors.append("inventory script_sha256 map differs from script-sha256.json")
    delivery_path = SITE / "delivery-manifest.json"
    if not delivery_path.is_file():
        errors.append("missing poc/zeek-site/delivery-manifest.json")
    else:
        delivery = json.loads(delivery_path.read_text(encoding="utf-8"))
        if delivery.get("frozen") is not True:
            errors.append("delivery manifest frozen must be true")
        zimg = delivery.get("zeek_image", {})
        expected_zeek = "sha256:8926e20072c18e2f3a1de420cfedcde8e14bcd543fd36a764411e202637cd277"
        old_zeek = "sha256:a51fd12c4e75cda105a4ddb460915cf52ad3bf62637e48a970b3ed9bea9229b6"
        expected_ndpi = "sha256:bec7d433e7c3a70be1aa81b4be0abde28691ef00c8c99aa54976cec83dddf499"
        if zimg.get("image_id") != expected_zeek:
            errors.append(f"delivery manifest zeek image id drifted: {zimg.get('image_id')}")
        if delivery.get("ndpi_image", {}).get("image_id") != expected_ndpi:
            errors.append("delivery manifest ndpi image id drifted")
        pending = delivery.get("pending_image_rebuild")
        if delivery.get("runtime_evidence_claimed") is True:
            if isinstance(pending, dict) and pending.get("required") is True:
                errors.append("delivery manifest cannot claim runtime evidence while rebuild is pending")
            if zimg.get("image_matches_current_site_tree") is not True:
                errors.append("final delivery manifest must mark image_matches_current_site_tree=true")
            if zimg.get("pending_rebuild") is not False:
                errors.append("final delivery manifest must mark zeek_image.pending_rebuild=false")
            if zimg.get("supersedes_image_id") != old_zeek:
                errors.append("final delivery manifest must supersede invalid a51fd12c image")
            rebuild = delivery.get("image_rebuild_evidence", {})
            if (
                not isinstance(rebuild, dict)
                or rebuild.get("rebuilt") is not True
                or rebuild.get("image_id") != expected_zeek
                or rebuild.get("supersedes_image_id") != old_zeek
            ):
                errors.append("final delivery manifest must record image_rebuild_evidence for new image")
            else:
                for key in ("build_log", "assertions_log", "inspect_log", "gateway_e2e_report", "gateway_e2e_log"):
                    entry = rebuild.get(key, {})
                    digest = entry.get("sha256") if isinstance(entry, dict) else None
                    if not isinstance(entry, dict) or not entry.get("path") or not isinstance(digest, str) or len(digest) != 64:
                        errors.append(f"image_rebuild_evidence.{key} requires path and sha256")
                if "not_sent" not in str(rebuild.get("probe_bot_notification", "")):
                    errors.append("image_rebuild_evidence must state probe bot was not notified by worker")
        else:
            if not isinstance(pending, dict) or pending.get("required") is not True:
                errors.append("delivery manifest with runtime_evidence_claimed=false must declare pending_image_rebuild.required=true")
            else:
                if pending.get("not_rebuilt_in_this_pr") is not True:
                    errors.append("pending_image_rebuild must state not_rebuilt_in_this_pr=true")
                if pending.get("supersedes_image_id") != old_zeek:
                    errors.append("pending_image_rebuild must supersede the last-built a51fd12c image")
                if pending.get("build_command") != "bash poc/engine-images/zeek/build-zeek-902.sh":
                    errors.append("pending_image_rebuild build_command drifted")
                evidence = " ".join(str(x) for x in pending.get("required_evidence", []))
                if "new image_id" not in evidence or "sha256" not in evidence:
                    errors.append("pending_image_rebuild must list new image and evidence hash steps")
                if pending.get("probe_bot_notification") != "do_not_notify_until_new_image_id_recorded_and_owner_approves":
                    errors.append("pending_image_rebuild probe bot notification gate drifted")
            if zimg.get("image_matches_current_site_tree") is not False:
                errors.append("stale site tree delivery manifest must mark image_matches_current_site_tree=false")
            if zimg.get("pending_rebuild") is not True:
                errors.append("stale site tree delivery manifest must mark zeek_image.pending_rebuild=true")
            if zimg.get("last_built_script_sha256_manifest_sha256") != "07864bdd8b6dbf6a7b6b2e8d00de47429d9ed029089c7df47a84a819dcf4fd55":
                errors.append("last-built script manifest sha drifted")
        if delivery.get("nine_zero_one", {}).get("delivery_eligible") is not False:
            errors.append("9.0.1 must be marked delivery_eligible=false (rollback only)")
        if delivery.get("nine_zero_one", {}).get("rollback_only") is not True:
            errors.append("9.0.1 must be marked rollback_only=true")
        if delivery.get("script_sha256_manifest", {}).get("sha256") != hashlib.sha256(manifest_path.read_bytes()).hexdigest():
            errors.append("delivery manifest script-sha256.json hash mismatch")
        inv_path = SITE / "inventory.json"
        if delivery.get("inventory", {}).get("sha256") != hashlib.sha256(inv_path.read_bytes()).hexdigest():
            errors.append("delivery manifest inventory.json hash mismatch")
        coverage_path = SITE / "field-coverage-v0.7.json"
        if not coverage_path.is_file():
            errors.append("missing poc/zeek-site/field-coverage-v0.7.json")
        else:
            coverage_doc = json.loads(coverage_path.read_text(encoding="utf-8"))
            fc = delivery.get("field_coverage", {})
            if fc.get("sha256") != hashlib.sha256(coverage_path.read_bytes()).hexdigest():
                errors.append("delivery manifest field-coverage sha mismatch")
            logs = set(coverage_doc.get("logs", {}))
            if logs != GOLDEN_LOG_FAMILIES:
                errors.append("field-coverage must list all 7 logs")
            used = set(coverage_doc.get("reason_codes_used", []))
            unknown_used = sorted(used - ACTIVE_REASON_CODES)
            if unknown_used:
                errors.append("field-coverage uses non-active reason codes: " + ", ".join(unknown_used))
            retired_hits = sorted(used & RETIRED_REASON_CODES)
            if retired_hits:
                errors.append("field-coverage uses retired reason codes: " + ", ".join(retired_hits))
            for family, body in coverage_doc.get("logs", {}).items():
                if not isinstance(body, dict) or not body.get("pr59_existing_fields"):
                    errors.append(f"field-coverage {family} must mark PR #59 existing fields")
            smb_cov = coverage_doc.get("logs", {}).get("smb", {})
            if smb_cov.get("pending_main_coder_registration"):
                errors.append("field-coverage must remove pending_main_coder_registration for SMB")
            smb_cov_decision = smb_cov.get("main_coder_decision", {})
            if (
                smb_cov_decision.get("decision") != "A"
                or set(smb_cov_decision.get("mapping", {}).items()) != {
                    ("smb_mapping.path", "smb.mapping.path"),
                    ("smb_files.path", "smb.file.path"),
                }
                or smb_cov_decision.get("single_write") is not True
                or smb_cov_decision.get("no_dual_write_smb_path") is not True
            ):
                errors.append("field-coverage smb must record decision A mapping and single-write")
            if not {"smb.mapping.path", "smb.file.path"} <= set(smb_cov.get("added_fields", [])):
                errors.append("field-coverage smb added_fields must include smb.mapping.path and smb.file.path")
            if "smb.path" in smb_cov.get("added_fields", []):
                errors.append("field-coverage smb added_fields must not dual-write smb.path")
        golden = delivery.get("golden_events", {})
        events = golden.get("events", {}) if isinstance(golden, dict) else {}
        if set(events) != GOLDEN_LOG_FAMILIES:
            errors.append("delivery manifest golden_events must cover exactly 7 log families")
        for family, meta in events.items():
            name = meta.get("name") if isinstance(meta, dict) else None
            if not name or name not in delivery.get("examples", {}):
                errors.append(f"golden event for {family} missing from examples: {name}")
                continue
            event_path = ROOT / "poc" / "zeek-site" / "examples" / name
            if not event_path.is_file():
                errors.append(f"golden event file missing: {name}")
                continue
            event_doc = json.loads(event_path.read_text(encoding="utf-8"))
            payload_text = event_doc.get("payload")
            if not isinstance(payload_text, str):
                errors.append(f"golden event {name} payload must be JSON string")
                continue
            for retired in RETIRED_REASON_CODES:
                if retired in payload_text:
                    errors.append(f"golden event {name} references retired reason code {retired}")
            if event_doc.get("stream") not in {"meta", "weird"}:
                errors.append(f"golden event {name} stream must be meta or weird")
            try:
                payload_obj = json.loads(payload_text)
            except json.JSONDecodeError as exc:
                errors.append(f"golden event {name} payload is not JSON: {exc}")
                continue
            if not isinstance(payload_obj, dict):
                errors.append(f"golden event {name} payload must be an object")
        if "site/xbits-capture-loss.zeek" not in delivery.get("required_reviewed_scripts", {}):
            errors.append("delivery manifest missing required reviewed script site/xbits-capture-loss.zeek")
        smb_golden = events.get("smb", {}) if isinstance(events, dict) else {}
        smb_golden_fields = set(smb_golden.get("canonical_fields", []))
        if not {"smb.mapping.path", "smb.file.path"} <= smb_golden_fields:
            errors.append("golden smb canonical_fields must include smb.mapping.path and smb.file.path")
        if "smb.path" in smb_golden_fields:
            errors.append("golden smb canonical_fields must not include legacy smb.path")
        if set(smb_golden.get("forbidden_dual_write_alias", [])) != {"smb.path"}:
            errors.append("golden smb must pin forbidden dual-write alias smb.path")
        diff = delivery.get("field_regression_diff", {})
        if not diff.get("data", {}).get("fields_901") or not diff.get("data", {}).get("fields_902"):
            errors.append("delivery manifest must include 9.0.1 vs 9.0.2 field regression diff")
        stop = delivery.get("graceful_stop_and_queue_evidence", {})
        if stop.get("zeek_sigterm_exit") != 0 or stop.get("zeek_no_sigkill_137") is not True:
            errors.append("delivery manifest graceful stop evidence must show SIGTERM exit 0 and no SIGKILL")
        if delivery.get("gateway_e2e", {}).get("status") != "pass":
            errors.append("delivery manifest gateway E2E status must be pass")
        if delivery.get("gateway_e2e", {}).get("images", {}).get("xbits-zeek:9.0.2") != expected_zeek:
            errors.append("delivery manifest gateway E2E must be bound to final new zeek image")
        if delivery.get("b1_feasibility", {}).get("pure_script_possible") is not False:
            errors.append("delivery manifest must state B1 pure script infeasible / plugin tap boundary")
        decisions = delivery.get("contract_decisions", {})
        if decisions.get("http_auth_session_id", {}).get("decision") != "always_null":
            errors.append("delivery manifest must record session_id always_null decision")
        if decisions.get("http_auth_username", {}).get("decision") != "valid_basic_user_pass_username_only":
            errors.append("delivery manifest must record valid Basic username decision")
        if "RawHttpTap" not in str(decisions.get("http_raw_ref_line_range", {}).get("source", "")):
            errors.append("delivery manifest must record RawHttpTap line_range source")
        smb_decision = decisions.get("smb_canonical_path", {})
        if (
            smb_decision.get("decision") != "A"
            or set(smb_decision.get("mapping", {}).items()) != {
                ("smb_mapping.path", "smb.mapping.path"),
                ("smb_files.path", "smb.file.path"),
            }
            or smb_decision.get("single_write") is not True
            or smb_decision.get("forbidden_v07_output_alias") != "smb.path"
        ):
            errors.append("delivery manifest must record smb canonical path decision A single-write without smb.path")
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
        if zeek_final.get("supersedes_image_id") != old_zeek:
            errors.append("images.json zeek final must supersede invalid a51fd12c")
        if zeek_final.get("delivery_manifest_sha256") != hashlib.sha256((SITE / "delivery-manifest.json").read_bytes()).hexdigest():
            errors.append("images.json delivery_manifest_sha256 differs from current delivery manifest")
        if zeek_final.get("script_sha256_json_sha256") != hashlib.sha256(manifest_path.read_bytes()).hexdigest():
            errors.append("images.json script_sha256_json_sha256 differs from current manifest")
        if zeek_final.get("inventory_json_sha256") != hashlib.sha256((SITE / "inventory.json").read_bytes()).hexdigest():
            errors.append("images.json inventory_json_sha256 differs from current inventory")
        ndpi = entries_by_key.get(("ndpi", "6.0.0", None), {})
        if ndpi.get("image_id") != expected_ndpi:
            errors.append("images.json ndpi image_id drifted")
        zeek_901 = entries_by_key.get(("zeek", "9.0.1", None), {})
        if zeek_901.get("delivery_eligible") is not False or zeek_901.get("rollback_only") is not True:
            errors.append("images.json must mark 9.0.1 rollback_only and not delivery eligible")
    dockerfile = ROOT / "poc" / "engine-images" / "zeek" / "Dockerfile.zeek-902"
    if not dockerfile.is_file():
        errors.append("missing poc/engine-images/zeek/Dockerfile.zeek-902")
    else:
        df = dockerfile.read_text(encoding="utf-8")
        for required in ("xbits-capture-loss.zeek", "test \"$n\" -eq 723", "protocol: string &log"):
            if required not in df:
                errors.append(f"Dockerfile.zeek-902 missing pending rebuild step {required!r}")
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"zeek site v0.7 field tree verified: {len(entries)} scripts, sha256/bytes match, notice static gate clean; 7 golden logs + active reason codes clean; final image evidence verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
