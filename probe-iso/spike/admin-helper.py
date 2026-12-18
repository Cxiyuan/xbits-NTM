#!/usr/bin/env python3
"""WP0 spike: root-side helper for web-console SSH maintenance.

The capture gateway (UID 1000) calls this root service over a local Unix
socket.  The helper owns the privileged operations; it never accepts shell
commands or client-chosen paths.  This prototype demonstrates the protocol,
peer-UID check, state file and ssh-gate integration; the authoritative admin
hash (argon2), boot-surviving expiry timer and the capture-gateway
/v1/system/ssh-maintenance routes are implemented by the module team.

Request (one JSON object, <=4096 bytes):
  {"version": 1, "operation": "status"}
  {"version": 1, "operation": "enable", "hours": 24, "admin_password": "..."}
  {"version": 1, "operation": "disable"}
Response: {"ok": true, ...} or {"ok": false, "error": "..."}
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import socketserver
import stat
import struct
import subprocess
import sys
from datetime import datetime, timedelta, timezone

SOCKET_PATH = "/run/xbits/admin-helper.sock"
STATE_DIR = pathlib.Path("/var/lib/xbits-ntm/admin")
STATE_PATH = STATE_DIR / "state.json"
ADMIN_HASH = STATE_DIR / "admin.passwd"
GATE = "/usr/local/sbin/xbits-ssh-gate"
ROOT_SUFFIX = ".xbit@probe"
MAX_REQUEST = 4096
ALLOWED_UID = 1000


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def load_state() -> dict:
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {
            "must_change": True,
            "root_ssh_enabled": False,
            "expires_at": None,
            "last_change": None,
        }


def write_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    temporary = STATE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(STATE_PATH)


def verify_admin_password(password: str) -> bool:
    # TODO(module dev): use argon2id and the helper-owned authoritative hash.
    # This prototype supports a shadow-style hash if one is present and fails
    # closed when it is absent.
    try:
        stored = ADMIN_HASH.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    if not stored:
        return False
    try:
        import crypt  # noqa: PLC0415 - available on Python 3.12, TODO argon2

        return crypt.crypt(password, stored) == stored
    except ImportError:
        return False


def ssh_gate(*arguments: str) -> None:
    subprocess.run([GATE, *arguments], check=True)


def expire_if_needed() -> dict:
    state = load_state()
    expires = state.get("expires_at")
    if not state.get("root_ssh_enabled") or not isinstance(expires, str):
        return state
    try:
        deadline = datetime.fromisoformat(expires)
    except ValueError:
        deadline = utc_now()
    if deadline.tzinfo is None:
        deadline = deadline.replace(tzinfo=timezone.utc)
    if utc_now() >= deadline:
        try:
            ssh_gate("--disable")
        finally:
            state.update(
                {
                    "root_ssh_enabled": False,
                    "expires_at": None,
                    "last_change": utc_now().isoformat(),
                }
            )
            write_state(state)
    return state


def handle(request: dict) -> dict:
    if request.get("version") != 1:
        return {"ok": False, "error": "unsupported protocol version"}
    operation = request.get("operation")
    state = expire_if_needed()

    if operation == "status":
        return {
            "ok": True,
            "must_change": bool(state.get("must_change", False)),
            "root_ssh_enabled": bool(state.get("root_ssh_enabled", False)),
            "expires_at": state.get("expires_at"),
        }

    if operation == "enable":
        hours = request.get("hours", 24)
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 24:
            return {"ok": False, "error": "hours must be 1..24"}
        password = request.get("admin_password")
        if not isinstance(password, str) or not password:
            return {"ok": False, "error": "admin re-authentication is required"}
        if not verify_admin_password(password):
            return {"ok": False, "error": "admin authentication failed"}
        if not os.access(GATE, os.X_OK):
            return {"ok": False, "error": "ssh gate helper is not installed"}
        root_password = password + ROOT_SUFFIX
        try:
            subprocess.run(
                ["chpasswd"],
                input=f"root:{root_password}\n",
                text=True,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ssh_gate("--enable", "--hours", str(hours))
        except subprocess.CalledProcessError:
            return {"ok": False, "error": "failed to enable root SSH maintenance"}
        state.update(
            {
                "root_ssh_enabled": True,
                "expires_at": (utc_now() + timedelta(hours=hours)).isoformat(),
                "last_change": utc_now().isoformat(),
            }
        )
        write_state(state)
        return {"ok": True, "expires_at": state["expires_at"]}

    if operation == "disable":
        try:
            ssh_gate("--disable")
        except subprocess.CalledProcessError:
            return {"ok": False, "error": "failed to disable root SSH maintenance"}
        state.update(
            {
                "root_ssh_enabled": False,
                "expires_at": None,
                "last_change": utc_now().isoformat(),
            }
        )
        write_state(state)
        return {"ok": True}

    return {"ok": False, "error": "unsupported operation"}


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        credentials = self.request.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        _pid, uid, _gid = struct.unpack("3i", credentials)
        if uid != ALLOWED_UID:
            self.request.sendall(b'{"ok":false,"error":"peer uid rejected"}\n')
            return
        data = self.request.recv(MAX_REQUEST + 1)
        if len(data) > MAX_REQUEST:
            self.request.sendall(b'{"ok":false,"error":"request too large"}\n')
            return
        try:
            request = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.request.sendall(b'{"ok":false,"error":"invalid JSON"}\n')
            return
        if not isinstance(request, dict):
            self.request.sendall(b'{"ok":false,"error":"request must be an object"}\n')
            return
        try:
            response = handle(request)
        except Exception as exc:  # noqa: BLE001 - never leak details/credentials
            print(f"admin-helper: internal error: {type(exc).__name__}", file=sys.stderr)
            response = {"ok": False, "error": "internal error"}
        self.request.sendall((json.dumps(response, sort_keys=True) + "\n").encode("utf-8"))


class Server(socketserver.UnixStreamServer):
    def server_bind(self) -> None:
        path = pathlib.Path(SOCKET_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o755)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        super().server_bind()
        os.chmod(SOCKET_PATH, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)
        try:
            import grp  # noqa: PLC0415

            os.chown(SOCKET_PATH, 0, grp.getgrnam("xbits-sideband").gr_gid)
        except (KeyError, PermissionError):
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expire", action="store_true", help="disable an expired root SSH window and exit")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("admin-helper must run as root")
    if args.expire:
        expire_if_needed()
        return 0
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    with Server(SOCKET_PATH, Handler) as server:
        server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
