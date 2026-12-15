from __future__ import annotations

import copy
import importlib.util
import json
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "tests" / "fixtures" / "item63-contracts-v0.6.1.tar.gz"
OFFLINE_MANIFEST = ROOT / "tests" / "fixtures" / "run-manifest-offline.json"
ONLINE_MANIFEST = ROOT / "tests" / "fixtures" / "run-manifest-online.json"

_BUNDLE: Path | None = None
_VALIDATOR: Any = None


def contract_bundle() -> Path:
    global _BUNDLE
    if _BUNDLE is None:
        temporary = Path(tempfile.mkdtemp(prefix="item63-zeek-contracts-"))
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(temporary)
        _BUNDLE = temporary / "item63-contracts-v0.6.1"
    return _BUNDLE


def contract_validator() -> Any:
    global _VALIDATOR
    if _VALIDATOR is None:
        path = contract_bundle() / "contract-validator.py"
        spec = importlib.util.spec_from_file_location("item63_contract_validator", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("cannot load contract-validator.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _VALIDATOR = module.ContractValidator(contract_bundle())
    return _VALIDATOR


def load_json(path: Path | str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_manifest(name: str = "offline") -> dict[str, Any]:
    return load_json(OFFLINE_MANIFEST if name == "offline" else ONLINE_MANIFEST)


def field_registry() -> Any:
    from xbits_ntm.zeek.authority import FieldRegistry

    bundle = contract_bundle()
    return FieldRegistry.from_path(
        bundle / "field-registry-v1.json",
        reason_registry_path=bundle / "reason-codes-v1.json",
    )


def reason_codes() -> dict[str, dict[str, Any]]:
    registry = load_json(contract_bundle() / "reason-codes-v1.json")
    return {item["code"]: item for item in registry["codes"]}


def zeek_inventory(*, policy_loaded: bool = True, policy_path: str | None = None) -> dict[str, Any]:
    manifest = run_manifest("offline")
    engine = manifest["engines"]["zeek"]
    effective_path = policy_path or manifest["community_id"]["zeek_policy_path"]
    scripts = [
        {
            "name": effective_path,
            "sha256": "1" * 64,
            "loaded": policy_loaded,
            "package": "zeek-community-id",
        },
        {
            "name": "local",
            "sha256": "2" * 64,
            "loaded": True,
            "package": None,
        },
        {
            "name": "protocols/ssl",
            "sha256": "3" * 64,
            "loaded": True,
            "package": "zeek-base",
        },
    ]
    return {
        "schema": "xbits.zeek.inventory/v1",
        "zeek_version": engine["version"],
        "instance_id": "zeek-1",
        "binary_sha256": engine["binary_sha256"],
        "config_sha256": engine["config_sha256"],
        "policy_path": effective_path,
        "script_dir": "/opt/zeek/share/zeek",
        "scripts": scripts,
    }


def write_zeek_log(
    directory: Path | str,
    filename: str,
    path: str,
    fields: Sequence[str],
    types: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    close: bool = True,
) -> Path:
    if len(fields) != len(types):
        raise ValueError("fields and types must have equal length")
    lines = [
        r"#separator \x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        f"#path\t{path}",
        "#open\t2026-12-14-00-00-00",
        "#fields\t" + "\t".join(fields),
        "#types\t" + "\t".join(types),
    ]
    for row in rows:
        cells = []
        for value in row:
            if value is None:
                cells.append("-")
            elif value == "":
                cells.append("(empty)")
            elif isinstance(value, bool):
                cells.append("T" if value else "F")
            else:
                cells.append(str(value))
        lines.append("\t".join(cells))
    if close:
        lines.append("#close\t2026-12-14-00-01-00")
    target = Path(directory) / filename
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def build_event(
    session: Any,
    *,
    manifest_name: str = "offline",
    inventory_value: Mapping[str, Any] | None = None,
    conclusion: str = "TRUE",
    reason_code: str | None = None,
    present_fields_only: bool = True,
) -> dict[str, Any]:
    """Project a merged session into a frozen-contract event for validation."""

    manifest = run_manifest(manifest_name)
    inventory = inventory_value or zeek_inventory()
    base = load_json(contract_bundle() / "fixtures" / "positive" / "event.json")
    event = copy.deepcopy(base)
    event["event_kind"] = "session"
    seed = manifest["community_id"]["seed"]
    run_marker = manifest["run_marker"]
    started_at = session.started_at or "2026-12-14T00:00:00.000000Z"
    event["producer"] = {
        "engine": "zeek",
        "engine_version": inventory["zeek_version"],
        "instance_id": inventory["instance_id"],
        "binary_sha256": inventory["binary_sha256"],
        "config_sha256": inventory["config_sha256"],
    }
    event["observed_at"] = {
        "start": started_at,
        "end": started_at,
        "utc": started_at,
        "monotonic_ns": 1,
        "clock_offset_ms": 0,
        "precision": "microsecond",
    }
    if session.community_id:
        correlation = {
            "level": "L1",
            "algorithm": "community-id-v1",
            "community_id_source": "zeek_policy",
            "seed": seed,
            "community_id": session.community_id,
            "direction": "client_to_server",
            "tuple": dict(session.tuple),
            "instance_id": inventory["instance_id"],
            "local_flow_id": session.uid,
            "cid_split": "unknown",
            "level_reason": "community_id_match",
            "time_delta_ms": None,
        }
    else:
        correlation = {
            "level": "L2",
            "algorithm": "community-id-v1",
            "community_id_source": "zeek_policy",
            "seed": seed,
            "community_id": None,
            "direction": "client_to_server",
            "tuple": dict(session.tuple),
            "instance_id": inventory["instance_id"],
            "local_flow_id": session.uid,
            "cid_split": "unknown",
            "level_reason": "tuple_time_overlap",
            "time_delta_ms": 0.0,
        }
    event["correlation"] = correlation
    all_fields = {name: state.to_json() for name, state in session.fields.items()}
    # Frozen v0.6.1 contract event projection: the pinned bundle predates the
    # v0.7 active overlay canonical names smb.mapping.path/smb.file.path.  The
    # session itself stays v0.7 single-write; only this frozen v0.6.1 event
    # fixture maps a present v0.7 SMB path to the legacy smb.path field so the
    # frozen validator can still check the rest of the event contract.
    legacy_path = None
    for v07_name in ("smb.mapping.path", "smb.file.path"):
        candidate = all_fields.get(v07_name)
        if candidate is not None and candidate["state"] == "present":
            legacy_path = candidate
        all_fields.pop(v07_name, None)
    if legacy_path is not None:
        all_fields.setdefault("smb.path", legacy_path)
    if present_fields_only:
        fields = {name: state for name, state in all_fields.items() if state["state"] == "present"}
    else:
        fields = dict(all_fields)
    event["fields"] = fields
    nonpresent = sorted(name for name, state in fields.items() if state["state"] != "present")
    event["evidence_key"] = {
        "run_marker": run_marker,
        "community_id": session.community_id,
        "cid_seed": seed,
        "direction": "client_to_server",
        "flow_time": {"start": started_at, "end": started_at},
        "local_flow_id": session.uid,
    }
    event["evidence_ref"].update(
        {
            "run_marker": run_marker,
            "community_id": session.community_id,
            "cid_seed": seed,
        }
    )
    raw_ref = session.raw_ref.to_json()
    event["raw_ref"] = {
        "source_path": raw_ref["source_path"],
        "record_line": raw_ref["record_line"],
        "byte_offset": raw_ref["byte_offset"],
        "raw_sha256": raw_ref["raw_sha256"],
        "rotation_id": raw_ref["rotation_id"],
        "rotation_state": raw_ref["rotation_state"],
    }
    known_reasons = reason_codes()
    health_reasons = [
        code
        for code in dict.fromkeys(session.health_reason_codes)
        if code in known_reasons and "health" in known_reasons[code]["applicable_scopes"]
    ]
    loss = session.capture_loss
    if loss is not None and loss.loss_domain == "app" and loss.app_loss_pct is not None:
        loss_domain = "app"
        loss_window_pct = loss.app_loss_pct
    elif loss is not None and loss.loss_domain == "none":
        loss_domain = "none"
        loss_window_pct = 0
    else:
        loss_domain = "unknown"
        loss_window_pct = None
    event["health"] = {
        "loss_domain": loss_domain,
        "loss_window_pct": loss_window_pct,
        "engine_state": "RUNNING",
        "clock_state": "ok",
        "evidence_status": "resolved",
        "reason_codes": health_reasons,
    }
    finding = event["finding"]
    finding["conclusion"] = conclusion
    finding["reason_code"] = reason_code
    finding["missing_fields"] = nonpresent
    finding["confidence"] = "A" if conclusion == "TRUE" else None
    finding["suppressed_by"] = None
    if conclusion == "TRUE" and nonpresent:
        raise ValueError("TRUE findings cannot carry non-present fields")
    return event


def assert_valid_event(event: Mapping[str, Any]) -> None:
    contract_validator().validate_event(dict(event))


CONN_FIELDS = (
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "community_id",
)
CONN_TYPES = (
    "time",
    "string",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "string",
    "interval",
    "count",
    "count",
    "string",
    "bool",
    "bool",
    "count",
    "string",
    "count",
    "count",
    "count",
    "count",
    "string",
)


def conn_row(uid: str = "C1", *, community_id: str | None = "1:testcid") -> tuple[Any, ...]:
    return (
        "1797206400.000000",
        uid,
        "192.0.2.10",
        49152,
        "198.51.100.20",
        445,
        "tcp",
        "smb",
        "0.5",
        1200,
        800,
        "SF",
        "T",
        "F",
        0,
        "ShADadfF",
        5,
        1400,
        4,
        1000,
        community_id,
    )


def build_full_log_set(
    directory: Path | str,
    *,
    conn_close: bool = True,
    conn_rows: Sequence[Sequence[Any]] | None = None,
    smb_username: str = "corp\\Alice",
    smb_status: str = "0x00000000",
    write_capture_loss: bool = True,
) -> Path:
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    write_zeek_log(
        target,
        "conn.log",
        "conn",
        CONN_FIELDS,
        CONN_TYPES,
        conn_rows if conn_rows is not None else [conn_row()],
        close=conn_close,
    )
    write_zeek_log(
        target,
        "ssl.log",
        "ssl",
        (
            "ts",
            "uid",
            "id.orig_h",
            "id.orig_p",
            "id.resp_h",
            "id.resp_p",
            "version",
            "cipher",
            "server_name",
            "next_protocol",
            "established",
            "resumed",
            "ja3",
            "ja3s",
            "client_alpns",
            "server_alpns",
        ),
        (
            "time",
            "string",
            "addr",
            "port",
            "addr",
            "port",
            "string",
            "string",
            "string",
            "string",
            "bool",
            "bool",
            "string",
            "string",
            "set[string]",
            "set[string]",
        ),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                445,
                "TLSv13",
                "TLS_AES_128_GCM_SHA256",
                "server.example",
                "h2",
                True,
                False,
                "a" * 32,
                "b" * 32,
                "h2,http/1.1",
                "h2",
            )
        ],
    )
    write_zeek_log(
        target,
        "x509.log",
        "x509",
        (
            "ts",
            "uid",
            "id.orig_h",
            "id.orig_p",
            "id.resp_h",
            "id.resp_p",
            "certificate.subject",
            "certificate.issuer",
            "certificate.not_valid_before",
            "certificate.not_valid_after",
            "basic_constraints.ca",
            "fingerprint",
            "san.dns",
            "san.ip",
            "san.uri",
            "san.email",
            "san.other_fields",
        ),
        (
            "time",
            "string",
            "addr",
            "port",
            "addr",
            "port",
            "string",
            "string",
            "time",
            "time",
            "bool",
            "string",
            "set[string]",
            "set[addr]",
            "set[string]",
            "set[string]",
            "set[string]",
        ),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                445,
                "/CN=server.example",
                "/CN=Test CA",
                "1790000000.000000",
                "1810000000.000000",
                True,
                "c" * 64,
                "server.example",
                "198.51.100.20",
                "-",
                "-",
                "-",
            )
        ],
    )
    write_zeek_log(
        target,
        "smb_mapping.log",
        "smb_mapping",
        (
            "ts",
            "uid",
            "id.orig_h",
            "id.orig_p",
            "id.resp_h",
            "id.resp_p",
            "path",
            "service",
            "native_file_system",
            "share_type",
            "username",
            "status",
        ),
        ("time", "string", "addr", "port", "addr", "port", "string", "string", "string", "string", "string", "string"),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                445,
                "\\\\server\\share",
                "Microsoft Network File System",
                "NTFS",
                "DISK",
                smb_username,
                smb_status,
            )
        ],
    )
    write_zeek_log(
        target,
        "smtp.log",
        "smtp",
        ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "helo", "mailfrom", "rcptto", "subject"),
        ("time", "string", "addr", "port", "addr", "port", "string", "string", "string", "string"),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                25,
                "mail.example",
                "alice@example.test",
                "bob@example.test",
                "hello",
            )
        ],
    )
    write_zeek_log(
        target,
        "ftp.log",
        "ftp",
        ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "command", "arg", "user", "reply_code"),
        ("time", "string", "addr", "port", "addr", "port", "string", "string", "string", "count"),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                21,
                "USER",
                "alice",
                "alice",
                230,
            )
        ],
    )
    write_zeek_log(
        target,
        "kerberos.log",
        "kerberos",
        ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "client", "service", "success", "error_msg", "preauth", "cipher"),
        ("time", "string", "addr", "port", "addr", "port", "string", "string", "bool", "string", "bool", "string"),
        [
            (
                "1797206400.000000",
                "C1",
                "192.0.2.10",
                49152,
                "198.51.100.20",
                88,
                "alice@EXAMPLE.TEST",
                "krbtgt/EXAMPLE.TEST",
                True,
                "-",
                True,
                "aes256-cts-hmac-sha1-96",
            )
        ],
    )
    if write_capture_loss:
        write_zeek_log(
            target,
            "capture_loss.log",
            "capture_loss",
            ("ts", "peer", "gaps", "acks", "percent_lost"),
            ("time", "string", "count", "count", "double"),
            [("1797206401.000000", "zeek", 5, 1000, 0.5)],
        )
    return target
