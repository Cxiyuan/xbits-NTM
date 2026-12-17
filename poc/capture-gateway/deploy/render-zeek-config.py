#!/usr/bin/env python3
"""Render the strict Zeek logwriter config mounted at /etc/xbits/zeek-plugin.conf."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
from pathlib import Path


SCHEMA = "xbits.zeek.logwriter.config.v1"
DEFAULT_IFACE = "poc1"
DEFAULT_INSTANCE_ID = "01"
DEFAULT_QUEUE_MAX_BYTES = 16_777_216
DEFAULT_QUEUE_MAX_ITEMS = 8_192
MAX_SAFE_INTEGER = 9_007_199_254_740_991
GATEWAY_UID = 1000
SOCKET_DIR = "/run/xbits/sockets"
DEFAULT_OUTPUT = "/run/xbits/config-root/zeek-plugin.conf"
STREAM_MAP = {"weird": "weird", "xbits_http_raw": "raw", "*": "meta"}


class ConfigError(ValueError):
    """Raised when deployment input violates the Zeek plugin or output contract."""


def _required_text(value: str, name: str) -> str:
    if value == "":
        raise ConfigError(f"{name} must not be empty")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ConfigError(f"{name} must not contain control characters")
    return value


def _validate_iface(value: str) -> str:
    encoded = value.encode("utf-8")
    if not encoded:
        raise ConfigError("iface must not be empty")
    if len(encoded) >= 16:
        raise ConfigError("iface must be at most 15 bytes (IFNAMSIZ limit)")
    if value in (".", ".."):
        raise ConfigError("iface must not be '.' or '..'")
    for char in value:
        if ord(char) < 0x21 or ord(char) > 0x7E or char in "/:":
            raise ConfigError("iface must be a printable Linux interface name without '/', ':', or whitespace")
    return value


def _validate_instance_id(value: str) -> str:
    if not value:
        raise ConfigError("instance_id must not be empty")
    if len(value) > 64:
        raise ConfigError("instance_id is too long (max 64 bytes)")
    allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
    if any(char not in allowed for char in value):
        raise ConfigError("instance_id contains invalid character; allowed [A-Za-z0-9._-]")
    if not value[0].isascii() or not value[0].isalnum():
        raise ConfigError("instance_id must start with an alphanumeric character")
    if ".." in value:
        raise ConfigError("instance_id must not contain '..'")
    lowered = value.lower()
    if lowered == "zeek" or lowered.startswith(("zeek-", "zeek_", "zeek.")):
        raise ConfigError("instance_id must not carry the engine prefix 'zeek'")
    return value


def _positive_safe_int(value: int, name: str) -> int:
    if value < 1 or value > MAX_SAFE_INTEGER:
        raise ConfigError(f"{name} must be a positive integer no greater than {MAX_SAFE_INTEGER}")
    return value


def _write_atomic(output_path: str, payload: bytes) -> None:
    output = Path(output_path)
    if not output.name or output.name in (".", ".."):
        raise ConfigError(f"invalid output path: {output_path}")
    parent = output.parent
    try:
        parent_stat = os.lstat(parent)
    except FileNotFoundError as exc:
        raise ConfigError(f"output parent does not exist: {parent}") from exc
    if stat.S_ISLNK(parent_stat.st_mode):
        raise ConfigError(f"output parent must not be a symlink: {parent}")
    if not stat.S_ISDIR(parent_stat.st_mode):
        raise ConfigError(f"output parent must be a directory: {parent}")

    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(parent, open_flags)
    except OSError as exc:
        raise ConfigError(f"cannot open output parent {parent}: {exc.strerror or exc}") from exc

    temp_name = f".{output.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    try:
        try:
            existing = os.stat(output.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise ConfigError(f"output path must not be a symlink: {output}")
            if not stat.S_ISREG(existing.st_mode):
                raise ConfigError(f"output path must be a regular file or absent: {output}")

        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(temp_name, create_flags, 0o644, dir_fd=dir_fd)
        try:
            os.fchmod(fd, 0o644)
            offset = 0
            while offset < len(payload):
                written = os.write(fd, payload[offset:])
                if written <= 0:
                    raise OSError("short write while rendering Zeek plugin config")
                offset += written
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
        os.close(fd)

        try:
            os.replace(temp_name, output.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def build_config(
    *,
    probe_id: str,
    iface: str,
    instance_id: str,
    capture_point_id: str,
    queue_max_bytes: int,
    queue_max_items: int,
) -> dict[str, object]:
    probe_id = _required_text(probe_id, "probe_id")
    iface = _validate_iface(iface)
    instance_id = _validate_instance_id(instance_id)
    capture_point_id = _required_text(capture_point_id, "capture_point_id")
    queue_max_bytes = _positive_safe_int(queue_max_bytes, "queue.max_bytes")
    queue_max_items = _positive_safe_int(queue_max_items, "queue.max_items")

    return {
        "schema": SCHEMA,
        "probe_id": probe_id,
        "iface": iface,
        "instance_id": instance_id,
        "capture_point_id": capture_point_id,
        "socket_dir": SOCKET_DIR,
        "status_socket_path": f"/run/xbits/status/zeek-{instance_id}.sock",
        "stream_map": dict(STREAM_MAP),
        "queue": {"max_bytes": queue_max_bytes, "max_items": queue_max_items},
        "gateway_uid": GATEWAY_UID,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Atomically render /etc/xbits/zeek-plugin.conf for the local Zeek image."
    )
    parser.add_argument("--probe-id", required=True, help="registered probe_id")
    parser.add_argument("--iface", default=DEFAULT_IFACE, help=f"capture interface (default: {DEFAULT_IFACE})")
    parser.add_argument(
        "--instance-id",
        default=DEFAULT_INSTANCE_ID,
        help=f"Zeek instance_id (default: {DEFAULT_INSTANCE_ID})",
    )
    parser.add_argument("--capture-point-id", required=True, help="registered capture_point_id")
    parser.add_argument(
        "--queue-max-bytes",
        type=int,
        default=DEFAULT_QUEUE_MAX_BYTES,
        help=f"queue.max_bytes (default: {DEFAULT_QUEUE_MAX_BYTES})",
    )
    parser.add_argument(
        "--queue-max-items",
        type=int,
        default=DEFAULT_QUEUE_MAX_ITEMS,
        help=f"queue.max_items (default: {DEFAULT_QUEUE_MAX_ITEMS})",
    )
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help=f"output path (default: {DEFAULT_OUTPUT})")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        config = build_config(
            probe_id=args.probe_id,
            iface=args.iface,
            instance_id=args.instance_id,
            capture_point_id=args.capture_point_id,
            queue_max_bytes=args.queue_max_bytes,
            queue_max_items=args.queue_max_items,
        )
        payload = (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        _write_atomic(args.output, payload)
    except (ConfigError, OSError) as exc:
        parser.exit(1, f"{parser.prog}: error: {exc}\n")
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
