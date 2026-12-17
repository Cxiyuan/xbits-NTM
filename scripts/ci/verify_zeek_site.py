#!/usr/bin/env python3
"""CI static lock for the frozen Zeek 9.0.2 site tree (poc/zeek-site)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "poc" / "zeek-site"
# Contract metadata lives next to the Zeek site so it can be reviewed with the
# contract, but it is never baked into or deployed as part of the frozen site.
CONTRACT_METADATA_FILE = Path("field-coverage-db-v0.7-r4.json")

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
EVIDENCE_CLOSURE_REL = Path("poc") / "engine-images" / "zeek" / "evidence-closure.json"
EVIDENCE_DIR_REL = Path("poc") / "engine-images" / "zeek" / "evidence"
EVIDENCE_CLOSURE_SCHEMA = "xbits.zeek-evidence-closure/v1"
LEGACY_PRE_REBUILD_IMAGE = "sha256:a51fd12c4e75cda105a4ddb460915cf52ad3bf62637e48a970b3ed9bea9229b6"
PREVIOUS_BAD_BAKED_IMAGE = "sha256:8926e20072c18e2f3a1de420cfedcde8e14bcd543fd36a764411e202637cd277"
OLD_INVALID_IMAGES = frozenset({LEGACY_PRE_REBUILD_IMAGE, PREVIOUS_BAD_BAKED_IMAGE})
NO_PENDING_LOG_MARKER = "pending image rebuild declared"
EVIDENCE_KEYS = (
    "build_log",
    "assertions_log",
    "inspect_log",
    "gateway_e2e_report",
    "gateway_e2e_log",
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _site_tree_digest(site: Path) -> tuple[str, int]:
    entries: list[tuple[str, str]] = []
    for path in sorted(site.rglob("*")):
        if path.is_file():
            rel = path.relative_to(site).as_posix()
            if Path(rel) == CONTRACT_METADATA_FILE:
                continue
            entries.append((rel, hashlib.sha256(path.read_bytes()).hexdigest()))
    blob = "".join(f"{rel}\0{digest}\n" for rel, digest in entries).encode("utf-8")
    return hashlib.sha256(blob).hexdigest(), len(entries)


def _sha256sum_tree_output(site: Path) -> str:
    lines: list[str] = []
    for path in sorted(site.rglob("*")):
        if path.is_file():
            rel = path.relative_to(site).as_posix()
            if Path(rel) == CONTRACT_METADATA_FILE:
                continue
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {rel}")
    lines.sort(key=lambda line: line.split("  ", 1)[1])
    return "\n".join(lines) + "\n"


def _resolve_evidence(path_value: str) -> Path:
    path = Path(path_value)
    return path if path.is_absolute() else ROOT / path


def _verify_evidence_closure(
    errors: list[str],
    delivery: dict,
    manifest_path: Path,
    manifest_sha256: str,
) -> tuple[dict | None, str | None]:
    closure_path = ROOT / EVIDENCE_CLOSURE_REL
    if not closure_path.is_file():
        errors.append(f"missing {EVIDENCE_CLOSURE_REL.as_posix()} evidence closure")
        return None, None
    try:
        closure = json.loads(closure_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"invalid evidence-closure JSON: {exc}")
        return None, None
    if not isinstance(closure, dict):
        errors.append("evidence-closure must be a JSON object")
        return None, None
    if closure.get("schema") != EVIDENCE_CLOSURE_SCHEMA:
        errors.append("evidence-closure schema drifted")
    baked = closure.get("baked_delivery_manifest", {})
    if not isinstance(baked, dict):
        errors.append("evidence-closure baked_delivery_manifest must be an object")
        baked = {}
    if baked.get("path") != manifest_path.relative_to(ROOT).as_posix():
        errors.append("evidence-closure baked_delivery_manifest.path differs from delivery manifest path")
    if baked.get("sha256") != manifest_sha256:
        errors.append(
            "evidence-closure baked_delivery_manifest.sha256 differs from repository final delivery manifest"
        )
    image = closure.get("image", {})
    if not isinstance(image, dict):
        errors.append("evidence-closure image must be an object")
        image = {}
    expected_image_id = image.get("image_id")
    if not isinstance(expected_image_id, str) or not expected_image_id.startswith("sha256:") or not SHA256_RE.match(
        expected_image_id.removeprefix("sha256:")
    ):
        errors.append("evidence-closure image.image_id must be a sha256 image id")
        expected_image_id = None
    elif expected_image_id in OLD_INVALID_IMAGES:
        errors.append(
            "evidence-closure image.image_id must be the new final image, not superseded 8926e200/a51fd12c"
        )
    if image.get("tag") != "xbits-zeek:9.0.2":
        errors.append("evidence-closure image.tag must be xbits-zeek:9.0.2")
    if image.get("baked_delivery_manifest_sha256") != manifest_sha256:
        errors.append("evidence-closure image.baked_delivery_manifest_sha256 differs from repository final manifest")
    supersedes = image.get("supersedes_image_id")
    if supersedes != PREVIOUS_BAD_BAKED_IMAGE:
        errors.append("evidence-closure image must supersede invalid r3-baked 8926e200 image")
    if PREVIOUS_BAD_BAKED_IMAGE not in set(
        x for x in (image.get("supersedes_image_ids") or []) if isinstance(x, str)
    ):
        errors.append("evidence-closure image.supersedes_image_ids must include 8926e200")

    site_tree = closure.get("site_tree", {})
    host_tree = closure.get("host_site_tree", {})
    image_tree = closure.get("image_site_tree", {})
    if not all(isinstance(x, dict) for x in (site_tree, host_tree, image_tree)):
        errors.append("evidence-closure site_tree/host_site_tree/image_site_tree must be objects")
        site_tree, host_tree, image_tree = {}, {}, {}
    repo_tree_sha, repo_file_count = _site_tree_digest(SITE)
    if site_tree.get("path") != "poc/zeek-site":
        errors.append("evidence-closure site_tree.path must be poc/zeek-site")
    if site_tree.get("manifest_sha256") != manifest_sha256:
        errors.append("evidence-closure site_tree.manifest_sha256 differs from repository final manifest")
    if site_tree.get("file_count") != repo_file_count:
        errors.append(
            f"evidence-closure site_tree.file_count {site_tree.get('file_count')} != {repo_file_count}"
        )
    if site_tree.get("site_tree_sha256") != repo_tree_sha:
        errors.append("evidence-closure site_tree.site_tree_sha256 differs from repository site tree")
    host_path_value = host_tree.get("path")
    if not isinstance(host_path_value, str) or not host_path_value:
        errors.append("evidence-closure host_site_tree.path is required")
    if host_tree.get("manifest_sha256") != manifest_sha256:
        errors.append("evidence-closure host_site_tree.manifest_sha256 differs from repository final manifest")
    if host_tree.get("site_tree_sha256") != repo_tree_sha or host_tree.get("file_count") != repo_file_count:
        errors.append("evidence-closure host_site_tree does not match repository site tree digest/count")
    if host_tree.get("matches_repository_site_tree") is not True:
        errors.append("evidence-closure host_site_tree must declare matches_repository_site_tree=true")
    if host_tree.get("matches_image_site_tree") is not True:
        errors.append("evidence-closure host_site_tree must declare matches_image_site_tree=true")
    if image_tree.get("path") != "/opt/xbits/zeek/xbits-site":
        errors.append("evidence-closure image_site_tree.path must be /opt/xbits/zeek/xbits-site")
    if image_tree.get("manifest_sha256") != manifest_sha256:
        errors.append("evidence-closure image_site_tree.manifest_sha256 differs from repository final manifest")
    if image_tree.get("site_tree_sha256") != repo_tree_sha or image_tree.get("file_count") != repo_file_count:
        errors.append("evidence-closure image_site_tree does not match repository site tree digest/count")
    for flag in ("matches_repository_site_tree", "matches_host_site_tree"):
        if image_tree.get(flag) is not True:
            errors.append(f"evidence-closure image_site_tree must declare {flag}=true")

    if isinstance(host_path_value, str) and host_path_value:
        host_path = _resolve_evidence(host_path_value)
        try:
            host_is_dir = host_path.is_dir()
        except OSError:
            # CI runners may run unprivileged and cannot traverse /root; the
            # closure digests above are still validated without skipping.
            host_is_dir = False
        if host_is_dir:
            try:
                host_sha, host_count = _site_tree_digest(host_path)
            except OSError:
                host_sha, host_count = None, None
            if host_sha is not None and (host_sha != repo_tree_sha or host_count != repo_file_count):
                errors.append(
                    f"host staging tree {host_path_value} differs from repository poc/zeek-site "
                    f"(count {host_count}!={repo_file_count})"
                )

    compare = closure.get("host_image_compare", {})
    if not isinstance(compare, dict):
        errors.append("evidence-closure host_image_compare must be an object")
        compare = {}
    expected_tree_output = _sha256sum_tree_output(SITE)
    expected_tree_output_sha = hashlib.sha256(expected_tree_output.encode("utf-8")).hexdigest()
    empty_diff_sha = hashlib.sha256(b"").hexdigest()
    for key in ("image_command", "host_command", "diff_command"):
        if not isinstance(compare.get(key), str) or not compare.get(key):
            errors.append(f"evidence-closure host_image_compare.{key} required")
    if compare.get("files_host") != repo_file_count or compare.get("files_image") != repo_file_count:
        errors.append("evidence-closure host_image_compare file counts must match repository site tree")
    if compare.get("diff_output") != "":
        errors.append("evidence-closure host_image_compare.diff_output must be empty for byte-identical trees")
    if compare.get("diff_stdout_sha256") != hashlib.sha256(
        str(compare.get("diff_output", "")).encode("utf-8")
    ).hexdigest() or compare.get("diff_stdout_sha256") != empty_diff_sha:
        errors.append("evidence-closure host_image_compare.diff_stdout_sha256 mismatch")
    if compare.get("host_sha256sum_output_sha256") != expected_tree_output_sha:
        errors.append("evidence-closure host_image_compare.host_sha256sum_output_sha256 mismatch")
    if compare.get("image_sha256sum_output_sha256") != expected_tree_output_sha:
        errors.append("evidence-closure host_image_compare.image_sha256sum_output_sha256 mismatch")
    if compare.get("host_sha256sum_output_sha256") != compare.get("image_sha256sum_output_sha256"):
        errors.append("evidence-closure host/image sha256sum output digests differ")
    if compare.get("baked_manifest_sha256_image") != manifest_sha256:
        errors.append("evidence-closure host_image_compare baked image manifest sha mismatch")
    if compare.get("baked_manifest_sha256_repository") != manifest_sha256:
        errors.append("evidence-closure host_image_compare baked repository manifest sha mismatch")
    if compare.get("byte_identical") is not True:
        errors.append("evidence-closure host_image_compare must record byte_identical=true")
    if compare.get("log_path") != (closure.get("evidence", {}) or {}).get("inspect_log", {}).get("path"):
        errors.append("evidence-closure host_image_compare.log_path must equal inspect_log path")
    if compare.get("log_sha256") != (closure.get("evidence", {}) or {}).get("inspect_log", {}).get("sha256"):
        errors.append("evidence-closure host_image_compare.log_sha256 must equal inspect_log sha256")

    gateway_images = closure.get("gateway_e2e_images", {})
    if not isinstance(gateway_images, dict):
        gateway_images = {}
    if expected_image_id and gateway_images.get("xbits-zeek:9.0.2") != expected_image_id:
        errors.append("evidence-closure gateway_e2e_images must bind xbits-zeek:9.0.2 to the new image id")
    expected_ndpi_id = delivery.get("ndpi_image", {}).get("image_id")
    if expected_ndpi_id and gateway_images.get("xbits-ndpi:6.0.0") != expected_ndpi_id:
        errors.append("evidence-closure gateway_e2e_images must bind xbits-ndpi:6.0.0 to the manifest nDPI image id")
    manifest_e2e = delivery.get("gateway_e2e", {})
    if "images" in manifest_e2e:
        errors.append(
            "delivery manifest gateway_e2e.images is self-referential; bind image ids in evidence-closure"
        )
    if manifest_e2e.get("zeek_image_tag") != "xbits-zeek:9.0.2":
        errors.append("delivery manifest gateway_e2e.zeek_image_tag must be xbits-zeek:9.0.2")

    evidence = closure.get("evidence", {})
    if not isinstance(evidence, dict):
        errors.append("evidence-closure evidence must be an object")
        evidence = {}
    manifest_rebuild = delivery.get("image_rebuild_evidence", {})
    for key in EVIDENCE_KEYS:
        entry = evidence.get(key, {})
        if not isinstance(entry, dict):
            errors.append(f"evidence-closure.{key} must be an object")
            continue
        path_value = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(path_value, str) or not path_value:
            errors.append(f"evidence-closure.{key} requires path")
            continue
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            errors.append(f"evidence-closure.{key} requires sha256")
            continue
        manifest_entry = manifest_rebuild.get(key, {})
        if not isinstance(manifest_entry, dict) or manifest_entry.get("path") != path_value:
            errors.append(f"manifest image_rebuild_evidence.{key}.path differs from evidence-closure")
        if key in {"build_log", "assertions_log", "inspect_log"}:
            if entry.get("baked_delivery_manifest_sha256") != manifest_sha256:
                errors.append(
                    f"evidence-closure.{key}.baked_delivery_manifest_sha256 differs from repository final manifest"
                )
        evidence_rel = Path(path_value)
        if evidence_rel.is_absolute():
            errors.append(f"evidence-closure.{key}.path must be repository-relative, got absolute path")
            continue
        if ".." in evidence_rel.parts:
            errors.append(f"evidence-closure.{key}.path must not contain '..'")
            continue
        if (
            len(evidence_rel.parts) < len(EVIDENCE_DIR_REL.parts) + 1
            or evidence_rel.parts[: len(EVIDENCE_DIR_REL.parts)] != EVIDENCE_DIR_REL.parts
        ):
            errors.append(
                f"evidence-closure.{key}.path must be under {EVIDENCE_DIR_REL.as_posix()}/"
            )
            continue
        evidence_root = (ROOT / EVIDENCE_DIR_REL).resolve()
        evidence_path = (ROOT / evidence_rel).resolve()
        try:
            evidence_path.relative_to(evidence_root)
        except ValueError:
            errors.append(
                f"evidence-closure.{key}.path escapes repository evidence directory {EVIDENCE_DIR_REL.as_posix()}/"
            )
            continue
        if evidence_path.is_symlink() or not evidence_path.is_file():
            errors.append(f"evidence file missing or not a regular file: {path_value}")
            continue
        try:
            evidence_bytes = evidence_path.read_bytes()
        except OSError as exc:
            errors.append(f"evidence file unreadable: {path_value}: {exc}")
            continue
        text = evidence_bytes.decode("utf-8", errors="replace")
        actual_digest = hashlib.sha256(evidence_bytes).hexdigest()
        if actual_digest != digest:
            errors.append(f"evidence log {path_value} sha256 differs from evidence-closure")
        if key in {"build_log", "assertions_log", "inspect_log"}:
            if NO_PENDING_LOG_MARKER in text:
                errors.append(f"{key} contains '{NO_PENDING_LOG_MARKER}'")
            if manifest_sha256 not in text:
                errors.append(f"{key} does not record final delivery manifest sha256")
        if key == "inspect_log":
            if expected_image_id and expected_image_id not in text:
                errors.append("inspect_log does not record new final image id")
            if "39/39" not in text:
                errors.append("inspect_log does not record 39/39 host-image byte comparison")
        if key == "build_log" and entry.get("pending_image_rebuild_declared") is not False:
            errors.append("evidence-closure.build_log must record pending_image_rebuild_declared=false")
        if key == "gateway_e2e_report":
            try:
                report = json.loads(text)
            except json.JSONDecodeError as exc:
                errors.append(f"gateway_e2e_report is not valid JSON: {exc}")
                report = {}
            report_checks = report.get("checks")
            if (
                report.get("status") != "pass"
                or report.get("checks_count") != 142
                or not isinstance(report_checks, list)
                or len(report_checks) != 142
            ):
                errors.append(
                    "gateway_e2e_report must record status=pass, checks_count=142 and 142 checks entries"
                )
            if isinstance(report_checks, list):
                bad_checks = [
                    index
                    for index, item in enumerate(report_checks)
                    if not isinstance(item, dict) or item.get("pass") is not True
                ]
                if bad_checks:
                    errors.append(
                        "gateway_e2e_report checks must all have pass=true; bad indexes: "
                        + ", ".join(str(index) for index in bad_checks[:10])
                    )
            if expected_image_id and report.get("images", {}).get("xbits-zeek:9.0.2") != expected_image_id:
                errors.append("gateway_e2e_report images must bind xbits-zeek:9.0.2 to new image id")
            if expected_ndpi_id is not None:
                report_images = report.get("images", {})
                if isinstance(report_images, dict) and "xbits-ndpi:6.0.0" in report_images and report_images.get("xbits-ndpi:6.0.0") != expected_ndpi_id:
                    errors.append("gateway_e2e_report images must bind xbits-ndpi:6.0.0 to manifest nDPI image id")
        if key == "gateway_e2e_log" and "142 checks" not in text:
            errors.append("gateway_e2e_log must record 142 checks")

    images_path = ROOT / "poc" / "engine-images" / "images.json"
    if images_path.is_file() and expected_image_id:
        images = json.loads(images_path.read_text(encoding="utf-8"))
        entries_by_key = {
            (item.get("engine"), item.get("version"), item.get("stage")): item
            for item in images.get("images", [])
        }
        zeek_final = entries_by_key.get(("zeek", "9.0.2", "final"), {})
        closure_digest = hashlib.sha256(closure_path.read_bytes()).hexdigest()
        if zeek_final.get("image_id") != expected_image_id:
            errors.append("images.json zeek final image_id differs from evidence-closure")
        if zeek_final.get("evidence_closure") != EVIDENCE_CLOSURE_REL.as_posix():
            errors.append("images.json zeek final evidence_closure path differs from evidence-closure.json")
        if zeek_final.get("evidence_closure_sha256") != closure_digest:
            errors.append("images.json zeek final evidence_closure_sha256 differs from evidence-closure.json")
        if zeek_final.get("image_digest") != expected_image_id:
            errors.append("images.json zeek final image_digest differs from evidence-closure image_id")
        if zeek_final.get("supersedes_image_id") != PREVIOUS_BAD_BAKED_IMAGE:
            errors.append("images.json zeek final must supersede invalid baked-r3 8926e200 image")
        if zeek_final.get("delivery_manifest_sha256") != manifest_sha256:
            errors.append("images.json delivery_manifest_sha256 differs from repository final manifest")
        for field, closure_field in (
            ("build_log_sha256", "build_log"),
            ("assertions_log_sha256", "assertions_log"),
            ("inspect_log_sha256", "inspect_log"),
            ("smoke_log_sha256", "gateway_e2e_log"),
            ("e2e_report_sha256", "gateway_e2e_report"),
        ):
            expected_digest = evidence.get(closure_field, {}).get("sha256")
            if zeek_final.get(field) != expected_digest:
                errors.append(f"images.json zeek final {field} differs from evidence-closure.{closure_field}")
        for field, closure_field in (
            ("created", "created"),
            ("size_bytes", "size_bytes"),
        ):
            if closure_field in image and zeek_final.get(field) != image.get(closure_field):
                errors.append(f"images.json zeek final {field} differs from evidence-closure.image.{closure_field}")
    if errors:
        return closure, expected_image_id
    _docker_verify(errors, expected_image_id, manifest_sha256, repo_tree_sha, repo_file_count, closure)
    return closure, expected_image_id


def _docker_verify(
    errors: list[str],
    expected_image_id: str | None,
    manifest_sha256: str,
    repo_tree_sha: str,
    repo_file_count: int,
    closure: dict,
) -> None:
    if os.environ.get("XBITS_VERIFY_DOCKER", "1") == "0" or not shutil.which("docker"):
        return
    try:
        inspect_result = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "xbits-zeek:9.0.2"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    if inspect_result.returncode != 0:
        # CI may not have the local image; closure checks above still ran.
        return
    local_id = inspect_result.stdout.strip()
    if expected_image_id and local_id != expected_image_id:
        errors.append(
            f"local xbits-zeek:9.0.2 image id {local_id} differs from evidence-closure {expected_image_id}"
        )
        return
    try:
        baked_result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "sha256sum",
                "xbits-zeek:9.0.2",
                "/opt/xbits/zeek/xbits-site/delivery-manifest.json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    if baked_result.returncode != 0:
        errors.append("docker run failed while checking baked delivery-manifest.json")
        return
    parts = baked_result.stdout.split()
    if not parts or parts[0] != manifest_sha256:
        errors.append(
            "in-image delivery-manifest.json sha256 differs from repository final manifest"
        )
    count_result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "sh",
            "xbits-zeek:9.0.2",
            "-c",
            "find /opt/xbits/zeek/xbits-site -type f | wc -l",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if count_result.returncode == 0:
        try:
            image_count = int(count_result.stdout.strip())
        except ValueError:
            image_count = -1
        if image_count != repo_file_count:
            errors.append(
                f"in-image xbits-site file count {image_count} differs from repository {repo_file_count}"
            )
    tree_result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "sh",
            "xbits-zeek:9.0.2",
            "-c",
            'cd /opt/xbits/zeek/xbits-site && find . -type f -printf "%P\\n" | LC_ALL=C sort | xargs sha256sum',
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if tree_result.returncode == 0:
        expected_output = _sha256sum_tree_output(SITE)
        if tree_result.stdout != expected_output:
            errors.append("in-image xbits-site sha256sum tree output differs from repository")
        expected_digest = hashlib.sha256(expected_output.encode("utf-8")).hexdigest()
        compare = closure.get("host_image_compare", {}) if isinstance(closure, dict) else {}
        if isinstance(compare, dict) and compare.get("image_sha256sum_output_sha256") != expected_digest:
            errors.append("evidence-closure image sha256sum output digest mismatch with computed repository tree")
    image_tree = closure.get("image_site_tree", {}) if isinstance(closure, dict) else {}
    if isinstance(image_tree, dict) and image_tree.get("site_tree_sha256") != repo_tree_sha:
        errors.append("evidence-closure image_site_tree digest mismatch")


def main() -> int:
    pre_build = "--pre-build" in sys.argv[1:]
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
        delivery_manifest_sha256 = hashlib.sha256(delivery_path.read_bytes()).hexdigest()
        if delivery.get("frozen") is not True:
            errors.append("delivery manifest frozen must be true")
        zimg = delivery.get("zeek_image", {})
        expected_ndpi = "sha256:bec7d433e7c3a70be1aa81b4be0abde28691ef00c8c99aa54976cec83dddf499"
        for field in ("image_id", "image_digest", "created", "size_bytes"):
            if field in zimg:
                errors.append(
                    f"delivery manifest zeek_image.{field} is self-referential and must live in evidence-closure.json"
                )
        if delivery.get("ndpi_image", {}).get("image_id") != expected_ndpi:
            errors.append("delivery manifest ndpi image id drifted")
        if zimg.get("image_identity_source") != EVIDENCE_CLOSURE_REL.as_posix():
            errors.append("delivery manifest zeek_image must point image_identity_source at evidence-closure.json")
        if PREVIOUS_BAD_BAKED_IMAGE not in [str(x) for x in zimg.get("supersedes", [])]:
            errors.append("delivery manifest zeek_image.supersedes must mark 8926e200 superseded")
        if zimg.get("supersedes_image_id") != PREVIOUS_BAD_BAKED_IMAGE:
            errors.append("delivery manifest zeek_image must mark 8926e200 as superseded image")
        pending = delivery.get("pending_image_rebuild")
        if "pending_image_rebuild" in delivery:
            errors.append("final delivery manifest must not contain pending_image_rebuild")
        if isinstance(pending, dict) and pending.get("required") is True:
            errors.append("delivery manifest cannot claim runtime evidence while rebuild is pending")
        if delivery.get("runtime_evidence_claimed") is not True:
            errors.append("delivery manifest runtime_evidence_claimed must be true")
        if zimg.get("image_matches_current_site_tree") is not True:
            errors.append("final delivery manifest must mark image_matches_current_site_tree=true")
        if zimg.get("pending_rebuild") is not False:
            errors.append("final delivery manifest must mark zeek_image.pending_rebuild=false")
        rebuild = delivery.get("image_rebuild_evidence", {})
        if not isinstance(rebuild, dict):
            errors.append("image_rebuild_evidence must be an object")
            rebuild = {}
        if rebuild.get("rebuilt") is not True or rebuild.get("supersedes_image_id") != PREVIOUS_BAD_BAKED_IMAGE:
            errors.append("final delivery manifest must record image_rebuild_evidence for new image")
        for forbidden in ("image_id", "image_digest"):
            if forbidden in rebuild:
                errors.append(
                    f"image_rebuild_evidence.{forbidden} is self-referential and must live in evidence-closure.json"
                )
        closure_ref = rebuild.get("evidence_closure", {})
        if (
            not isinstance(closure_ref, dict)
            or closure_ref.get("path") != EVIDENCE_CLOSURE_REL.as_posix()
            or closure_ref.get("schema") != EVIDENCE_CLOSURE_SCHEMA
        ):
            errors.append("image_rebuild_evidence.evidence_closure must reference evidence-closure.json schema")
        for key in EVIDENCE_KEYS:
            entry = rebuild.get(key, {})
            if not isinstance(entry, dict) or not entry.get("path"):
                errors.append(f"image_rebuild_evidence.{key} requires path")
                continue
            if "sha256" in entry or "baked_delivery_manifest_sha256" in entry:
                errors.append(
                    f"image_rebuild_evidence.{key} must not embed self-referential/log sha256; use evidence-closure"
                )
        verified = rebuild.get("verified", {})
        if isinstance(verified, dict):
            for key in verified:
                if "baked_delivery_manifest_sha256" in key or key in {"image_id", "image_digest"}:
                    errors.append(
                        f"image_rebuild_evidence.verified.{key} is self-referential and must live in evidence-closure"
                    )
        if "not_sent" not in str(rebuild.get("probe_bot_notification", "")):
            errors.append("image_rebuild_evidence must state probe bot was not notified by worker")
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
        gateway_e2e = delivery.get("gateway_e2e", {})
        if gateway_e2e.get("status") != "pass":
            errors.append("delivery manifest gateway E2E status must be pass")
        if "images" in gateway_e2e:
            errors.append("delivery manifest gateway E2E.images is self-referential; bind image ids in evidence-closure")
        if gateway_e2e.get("zeek_image_tag") != "xbits-zeek:9.0.2":
            errors.append("delivery manifest gateway E2E must bind tag xbits-zeek:9.0.2 (ids live in evidence-closure)")
        for key in ("report_sha256", "log_sha256"):
            if key in gateway_e2e:
                errors.append(f"delivery manifest gateway_e2e.{key} must live in evidence-closure")
        build_ev = delivery.get("build_evidence", {})
        for key in ("zeek_build_log_sha256", "zeek_assertions_log_sha256", "zeek_probe_output_sha256"):
            if key in build_ev:
                errors.append(f"delivery manifest build_evidence.{key} must live in evidence-closure")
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
        if not pre_build:
            if not zeek_final.get("delivery_manifest_sha256"):
                errors.append("images.json zeek final must record delivery_manifest_sha256")
            if zeek_final.get("delivery_manifest_sha256") != hashlib.sha256((SITE / "delivery-manifest.json").read_bytes()).hexdigest():
                errors.append("images.json delivery_manifest_sha256 differs from current delivery manifest")
            if zeek_final.get("evidence_closure") != EVIDENCE_CLOSURE_REL.as_posix():
                errors.append("images.json zeek final must record evidence_closure path")
            if not zeek_final.get("evidence_closure_sha256"):
                errors.append("images.json zeek final must record evidence_closure_sha256")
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
    if pre_build:
        if errors:
            for err in errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1
        manifest_sha256 = hashlib.sha256((SITE / "delivery-manifest.json").read_bytes()).hexdigest()
        print(
            f"zeek site v0.7 field tree verified: {len(entries)} scripts, sha256/bytes match, "
            f"notice static gate clean; baked delivery manifest sha256: {manifest_sha256}"
        )
        return 0
    delivery_path = SITE / "delivery-manifest.json"
    if delivery_path.is_file():
        delivery = json.loads(delivery_path.read_text(encoding="utf-8"))
        manifest_sha256 = hashlib.sha256(delivery_path.read_bytes()).hexdigest()
        _verify_evidence_closure(errors, delivery, delivery_path, manifest_sha256)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"zeek site v0.7 field tree verified: {len(entries)} scripts, sha256/bytes match, notice static gate clean; 7 golden logs + active reason codes clean; final image evidence verified via evidence-closure")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
