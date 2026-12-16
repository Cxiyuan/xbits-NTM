"""Reader for Zeek ASCII log files.

Only the ASCII writer format is accepted.  Bad rows are counted and skipped;
they are never repaired by guessing.  A log without its ``#close`` marker is
reported as incomplete so downstream code cannot turn a partial conn.log into
a normal business FALSE.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .errors import ZeekParseError
from .model import BadLine, ZeekLog, ZeekLogSet, ZeekRecord, format_utc_microseconds, sha256_bytes

_DATA_LINE_PATHS = frozenset(
    {
        "conn",
        "ssl",
        "x509",
        "http",
        "dns",
        "smb_mapping",
        "smb_files",
        "smtp",
        "ftp",
        "kerberos",
        "capture_loss",
        "weird",
    }
)
_PATH_ALIASES: Mapping[str, tuple[str, ...]] = {
    "conn": ("conn",),
    "ssl": ("ssl", "tls"),
    "x509": ("x509",),
    "http": ("http",),
    "dns": ("dns",),
    "smb": ("smb_mapping", "smb_files"),
    "smb_mapping": ("smb_mapping",),
    "smb_files": ("smb_files",),
    "smtp": ("smtp",),
    "ftp": ("ftp",),
    "kerberos": ("kerberos",),
    "capture_loss": ("capture_loss",),
    "weird": ("weird",),
}
_INTEGER_TYPES = frozenset({"count", "int", "port"})
_NUMBER_TYPES = frozenset({"double", "time", "interval"})
_CONTAINER_TYPES = frozenset({"set", "vector"})


def _decode_separator(value: str) -> str:
    value = value.strip()
    if value in {r"\x09", "\\x09"}:
        return "\t"
    if value.startswith("0x") and len(value) == 4:
        try:
            return chr(int(value, 16))
        except ValueError:
            pass
    if value == "\\t":
        return "\t"
    return value or "\t"


def _header(line: str) -> tuple[str, str] | None:
    if line.startswith("#separator"):
        parts = line.split(None, 1)
        return ("separator", parts[1] if len(parts) > 1 else "")
    body = line[1:]
    if "\t" in body:
        key, _, value = body.partition("\t")
        return key, value
    parts = body.split(None, 1)
    if len(parts) == 1:
        return parts[0], ""
    return parts[0], parts[1]


def _parse_scalar(type_name: str, raw: str) -> Any:
    if type_name in _INTEGER_TYPES:
        if raw == "":
            raise ValueError("empty integer")
        return int(raw, 10)
    if type_name in _NUMBER_TYPES:
        if raw == "":
            raise ValueError("empty number")
        return float(raw)
    if type_name == "bool":
        if raw in {"T", "true", "1"}:
            return True
        if raw in {"F", "false", "0"}:
            return False
        raise ValueError(f"invalid bool {raw!r}")
    return raw


def parse_zeek_value(
    type_name: str,
    raw: str,
    *,
    set_separator: str,
    empty_field: str,
    unset_field: str,
) -> Any:
    """Decode one Zeek ASCII cell without inventing a value for unset cells."""

    if raw == unset_field:
        return None
    if raw == empty_field:
        if type_name.startswith(("set[", "vector[")):
            return []
        return ""
    if type_name.startswith("set[") or type_name.startswith("vector["):
        inner = type_name[type_name.index("[") + 1 : -1]
        if raw == "":
            return []
        return [_parse_scalar(inner, item) for item in raw.split(set_separator)]
    if type_name.startswith("table["):
        return raw
    return _parse_scalar(type_name, raw)


def read_zeek_log(
    path: Path | str,
    *,
    requested_path: str | None = None,
    instance_id: str = "zeek-1",
    expected_paths: Iterable[str] | None = None,
    rotation_state: str = "not_rotated",
    rotation_id: str | None = None,
) -> ZeekLog:
    """Read one Zeek ASCII log file into deterministic records and failures."""

    source = Path(path)
    try:
        payload = source.read_bytes()
    except OSError as exc:
        raise ZeekParseError(f"cannot read Zeek log {source}: {exc}") from exc

    separator = "\t"
    set_separator = ","
    empty_field = "(empty)"
    unset_field = "-"
    fields: tuple[str, ...] | None = None
    types: tuple[str, ...] | None = None
    log_path: str | None = None
    opened_at: str | None = None
    closed_at: str | None = None
    records: list[ZeekRecord] = []
    bad_lines: list[BadLine] = []
    saw_close = False
    data_after_close = False
    byte_offset = 0

    raw_lines = payload.splitlines(keepends=True)
    for index, raw_line in enumerate(raw_lines, start=1):
        if raw_line.endswith(b"\n"):
            raw_line = raw_line[:-1]
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        line_offset = byte_offset
        byte_offset += len(raw_line) + 1
        try:
            line = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            bad_lines.append(
                BadLine(
                    line_number=index,
                    byte_offset=line_offset,
                    reason="invalid_utf8",
                    detail=str(exc),
                    raw_sha256=sha256_bytes(raw_line),
                )
            )
            continue

        if line.startswith("#"):
            parsed_header = _header(line)
            if parsed_header is None:
                continue
            key, value = parsed_header
            if key == "separator":
                separator = _decode_separator(value)
            elif key == "set_separator":
                set_separator = value
            elif key == "empty_field":
                empty_field = value
            elif key == "unset_field":
                unset_field = value
            elif key == "path":
                log_path = value
            elif key == "open":
                opened_at = value
            elif key == "close":
                closed_at = value
                saw_close = True
            elif key == "fields":
                fields = tuple(value.split(separator))
            elif key == "types":
                if fields is None:
                    bad_lines.append(
                        BadLine(
                            line_number=index,
                            byte_offset=line_offset,
                            reason="types_before_fields",
                            detail="#types appeared before #fields",
                            raw_sha256=sha256_bytes(raw_line),
                        )
                    )
                types = tuple(value.split(separator))
                if fields is not None and len(types) != len(fields):
                    bad_lines.append(
                        BadLine(
                            line_number=index,
                            byte_offset=line_offset,
                            reason="field_type_count_mismatch",
                            detail=f"{len(fields)} fields but {len(types)} types",
                            raw_sha256=sha256_bytes(raw_line),
                        )
                    )
                    types = None
            continue

        if line == "":
            continue
        if saw_close:
            data_after_close = True
        if fields is None:
            bad_lines.append(
                BadLine(
                    line_number=index,
                    byte_offset=line_offset,
                    reason="missing_fields_header",
                    detail="data row appeared before #fields",
                    raw_sha256=sha256_bytes(raw_line),
                )
            )
            continue
        values = line.split(separator)
        if len(values) != len(fields):
            bad_lines.append(
                BadLine(
                    line_number=index,
                    byte_offset=line_offset,
                    reason="field_count_mismatch",
                    detail=f"expected {len(fields)} fields, got {len(values)}",
                    raw_sha256=sha256_bytes(raw_line),
                )
            )
            continue
        # #types can legally arrive after #fields but before data.  If it never
        # arrived, every column is untrusted and must not become a record.
        if types is None:
            bad_lines.append(
                BadLine(
                    line_number=index,
                    byte_offset=line_offset,
                    reason="missing_types_header",
                    detail="data row appeared before #types",
                    raw_sha256=sha256_bytes(raw_line),
                )
            )
            continue
        decoded: dict[str, Any] = {}
        failure: str | None = None
        try:
            for name, type_name, cell in zip(fields, types, values):
                decoded[name] = parse_zeek_value(
                    type_name,
                    cell,
                    set_separator=set_separator,
                    empty_field=empty_field,
                    unset_field=unset_field,
                )
        except (ValueError, KeyError) as exc:
            failure = str(exc)
        if failure is not None:
            bad_lines.append(
                BadLine(
                    line_number=index,
                    byte_offset=line_offset,
                    reason="invalid_value",
                    detail=failure,
                    raw_sha256=sha256_bytes(raw_line),
                )
            )
            continue
        records.append(
            ZeekRecord(
                log_path=log_path or requested_path or source.name,
                line_number=index,
                byte_offset=line_offset,
                values=decoded,
                raw_sha256=sha256_bytes(raw_line),
            )
        )

    if fields is None:
        incomplete_reason = "missing_fields_header"
    elif not saw_close:
        incomplete_reason = "missing_close"
    elif data_after_close:
        incomplete_reason = "data_after_close"
    else:
        incomplete_reason = None
    complete = incomplete_reason is None

    accepted_paths = tuple(expected_paths) if expected_paths is not None else ()
    if requested_path is not None and log_path is not None and accepted_paths:
        if not _path_matches(log_path, accepted_paths):
            bad_lines.append(
                BadLine(
                    line_number=1,
                    byte_offset=0,
                    reason="log_path_mismatch",
                    detail=f"expected one of {accepted_paths}, found {log_path}",
                    raw_sha256=sha256_bytes(payload),
                )
            )
            complete = False
            incomplete_reason = "log_path_mismatch"

    return ZeekLog(
        requested_path=requested_path or log_path or source.name,
        log_path=log_path,
        source_path=str(source),
        instance_id=instance_id,
        fields=fields or (),
        separator=separator,
        records=tuple(records),
        bad_lines=tuple(bad_lines),
        opened_at=opened_at,
        closed_at=closed_at,
        complete=complete,
        incomplete_reason=incomplete_reason,
        rotation_state=rotation_state,
        rotation_id=rotation_id,
    )


def _path_matches(log_path: str, accepted_paths: Sequence[str]) -> bool:
    for accepted in accepted_paths:
        if log_path == accepted or log_path.endswith(f"/{accepted}"):
            return True
    return False


def read_zeek_log_set(
    log_dir: Path | str,
    *,
    required_paths: Sequence[str],
    instance_id: str = "zeek-1",
) -> ZeekLogSet:
    """Discover ``<path>.log`` files (including rotations) under one directory."""

    root = Path(log_dir)
    logs: dict[str, tuple[ZeekLog, ...]] = {}
    missing: list[str] = []
    for requested in required_paths:
        aliases = _PATH_ALIASES.get(requested, (requested,))
        candidates: list[Path] = []
        for alias in aliases:
            candidates.extend(sorted(root.glob(f"{alias}.log*")))
        seen: set[Path] = set()
        files: list[Path] = []
        for candidate in candidates:
            if candidate.is_file() and candidate not in seen:
                seen.add(candidate)
                files.append(candidate)
        if not files:
            missing.append(requested)
            continue
        parsed: list[ZeekLog] = []
        for path in files:
            rotation_state = "rotated" if len(files) > 1 else "not_rotated"
            rotation_id = path.name if rotation_state == "rotated" else None
            parsed.append(
                read_zeek_log(
                    path,
                    requested_path=requested,
                    instance_id=instance_id,
                    expected_paths=aliases,
                    rotation_state=rotation_state,
                    rotation_id=rotation_id,
                )
            )
        logs[requested] = tuple(parsed)
    return ZeekLogSet(instance_id=instance_id, logs=logs, missing=tuple(missing))


def read_zeek_log_set_from_files(
    files: Mapping[str, Sequence[Path | str]],
    *,
    instance_id: str = "zeek-1",
) -> ZeekLogSet:
    """Read explicit log files keyed by their logical Zeek path."""

    logs: dict[str, tuple[ZeekLog, ...]] = {}
    missing: list[str] = []
    for requested, paths in files.items():
        aliases = _PATH_ALIASES.get(requested, (requested,))
        parsed: list[ZeekLog] = []
        for path in paths:
            candidate = Path(path)
            if not candidate.is_file():
                missing.append(requested)
                continue
            parsed.append(
                read_zeek_log(
                    candidate,
                    requested_path=requested,
                    instance_id=instance_id,
                    expected_paths=aliases,
                    rotation_state="rotated" if len(paths) > 1 else "not_rotated",
                    rotation_id=candidate.name if len(paths) > 1 else None,
                )
            )
        if parsed:
            logs[requested] = tuple(parsed)
        elif not paths:
            missing.append(requested)
    return ZeekLogSet(instance_id=instance_id, logs=logs, missing=tuple(dict.fromkeys(missing)))
