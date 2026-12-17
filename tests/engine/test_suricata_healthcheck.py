"""Functional tests for the Suricata runtime healthcheck (B6).

The EVE unix_stream paths are owned (listen) by the connector gateway ingress
and Suricata connects as a client, so the probe must accept that topology. The
tests drive the real script against temporary /proc-like tables and real unix
socket files, covering the positive case and the false-positive/false-negative
guards: a stale ready record, a missing ingress listener and a missing client
connection must all fail.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "poc" / "capture-gateway" / "deploy" / "xbits-healthcheck-suricata.sh"

PACKET_INODE = 111
LISTENER_INODE = 222
CLIENT_INODE = 333
UNIX_HEADER = "Num       RefCount Protocol Flags    Type St Inode Path"
PACKET_HEADER = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode"


class SuricataHealthcheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.sock_dir = self.root / "sockets"
        self.sock_dir.mkdir()
        self.ready_dir = self.root / "ready"
        self.ready_dir.mkdir()
        self.fd_dir = self.root / "fd"
        self.fd_dir.mkdir()
        self.sockets = []
        self._listeners = []
        self.client_inodes = []
        self.accepted_inodes = []
        for index, stream in enumerate(("eve", "alert"), start=1):
            path = self.sock_dir / f"suricata-01-{stream}.sock"
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(str(path))
            listener.listen(1)
            self._listeners.append(listener)
            self.sockets.append(path)
            self.client_inodes.append(330 + index)
            self.accepted_inodes.append(430 + index)
            (self.ready_dir / f"suricata-01-{stream}.ready").write_text(
                json.dumps(
                    {
                        "v": "xbits.socket_ready.v1",
                        "engine": "suricata",
                        "instance_id": "01",
                        "stream": stream,
                        "socket_path": str(path),
                        "socket_inode": path.stat().st_ino,
                        "gateway_pid": os.getpid(),
                        "ready_at": "2026-12-17T00:00:00Z",
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        self.unix_lines = [UNIX_HEADER]
        for index, path in enumerate(self.sockets):
            inode = path.stat().st_ino
            # Connector ingress listener (owned by the gateway process).
            self.unix_lines.append(
                f"ffff0000: 00000002 00000000 00010000 0001 01 {inode} {path}"
            )
            # Accepted side of that listener (gateway process, path retained).
            self.unix_lines.append(
                f"ffff1111: 00000003 00000000 00000000 0001 03 "
                f"{self.accepted_inodes[index]} {path}"
            )
            # Suricata's connecting socket: connected but with no path.
            self.unix_lines.append(
                f"ffff2222: 00000003 00000000 00000000 0001 03 {self.client_inodes[index]}"
            )
        self.packet_lines = [
            PACKET_HEADER,
            f"ffff2222 3 3 88cc 2 1 0 0 {PACKET_INODE}",
        ]
        # PID 1 fd table stand-in: one AF_PACKET handle and the EVE writers.
        self.add_fd(3, PACKET_INODE)
        for index, inode in enumerate(self.client_inodes, start=4):
            self.add_fd(index, inode)

    def tearDown(self) -> None:
        for listener in self._listeners:
            listener.close()
        self._temp.cleanup()

    def add_fd(self, number: int, inode: int) -> None:
        target = self.fd_dir / str(number)
        target.symlink_to(f"socket:[{inode}]")

    def run_probe(
        self,
        *,
        unix_lines: list[str] | None = None,
        packet_lines: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        unix_table = self.root / "unix.table"
        packet_table = self.root / "packet.table"
        unix_table.write_text("\n".join(unix_lines or self.unix_lines) + "\n", encoding="utf-8")
        packet_table.write_text(
            "\n".join(packet_lines or self.packet_lines) + "\n", encoding="utf-8"
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "XBITS_HC_PID": "1",
            "XBITS_HC_FD_DIR": str(self.fd_dir),
            "XBITS_HC_EVE_GLOBS": (
                f"{self.sock_dir}/suricata-*-eve.sock {self.sock_dir}/suricata-*-alert.sock"
            ),
            "XBITS_HC_READY_DIR": str(self.ready_dir),
            "XBITS_HC_UNIX_TABLE": str(unix_table),
            "XBITS_HC_PACKET_TABLE": str(packet_table),
        }
        return subprocess.run(
            ["sh", str(SCRIPT)], capture_output=True, text=True, env=env, check=False
        )

    def test_positive_capture_and_attached_eve_consumer(self) -> None:
        result = self.run_probe()
        self.assertEqual(0, result.returncode, result.stderr)

    def test_negative_missing_ready_record(self) -> None:
        (self.ready_dir / "suricata-01-alert.ready").unlink()
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("ready record", result.stderr)

    def test_negative_ready_inode_mismatch(self) -> None:
        ready = self.ready_dir / "suricata-01-eve.ready"
        data = json.loads(ready.read_text(encoding="utf-8"))
        data["socket_inode"] = 1
        ready.write_text(json.dumps(data), encoding="utf-8")
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match", result.stderr)

    def test_negative_missing_ingress_listener(self) -> None:
        lines = [
            line
            for line in self.unix_lines
            if not (line.endswith(".sock") and " 00010000 " in line)
        ]
        result = self.run_probe(unix_lines=lines)
        self.assertEqual(1, result.returncode)
        self.assertIn("no listening connector ingress", result.stderr)

    def test_negative_no_writer_attached_to_ingress(self) -> None:
        lines = [
            line
            for line in self.unix_lines
            if not (line.endswith(".sock") and " 0001 03 " in line)
        ]
        result = self.run_probe(unix_lines=lines)
        self.assertEqual(1, result.returncode)
        self.assertIn("no writer attached", result.stderr)

    def test_negative_missing_client_connection(self) -> None:
        # Remove one writer socket from the PID 1 fd table: the connected count
        # must then fall below the number of EVE paths.
        (self.fd_dir / "4").unlink()
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("connected unix sockets", result.stderr)

    def test_negative_unrelated_connected_socket_is_not_enough(self) -> None:
        # An unrelated connected socket that PID 1 does not own must not count
        # towards the EVE writer requirement.
        (self.fd_dir / "4").unlink()
        self.unix_lines.append(
            f"ffff3333: 00000003 00000000 00000000 0001 03 {CLIENT_INODE}"
        )
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("connected unix sockets", result.stderr)

    def test_negative_no_af_packet_handle(self) -> None:
        (self.fd_dir / "3").unlink()
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("AF_PACKET", result.stderr)

    def test_script_is_syntactically_valid(self) -> None:
        result = subprocess.run(
            ["sh", "-n", str(SCRIPT)], capture_output=True, text=True, check=False
        )
        self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
