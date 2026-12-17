"""Functional tests for the Suricata runtime healthcheck (B6/R1).

The EVE unix_stream paths are listened on by the connector gateway ingress and
Suricata connects as a client. The tests therefore build the real kernel
topology with actual AF_UNIX sockets (bind/listen/connect/accept) and read the
real /proc/net/unix, instead of hand-writing client rows that the kernel never
creates. Only the AF_PACKET handle is a procfs stand-in (an unprivileged test
process cannot open one), which is documented next to the fixture.

Covered negatives: a listener without an accepted writer, a bound-but-not-
listening socket path, a missing/mismatched xbits.socket_ready.v1 record, an
accepted writer on a different EVE path, and a missing AF_PACKET handle.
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

PACKET_INODE = 9999  # procfs stand-in; a real AF_PACKET needs CAP_NET_RAW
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
        self._sockets: list[socket.socket] = []
        self.paths: dict[str, Path] = {}
        # AF_PACKET stand-in: a socket:[inode] fd link plus a packet table row.
        (self.fd_dir / "3").symlink_to(f"socket:[{PACKET_INODE}]")
        self.packet_table = self.root / "packet.table"
        self.packet_table.write_text(
            "\n".join([PACKET_HEADER, f"ffff2222 3 3 88cc 2 1 0 0 {PACKET_INODE}"]) + "\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        for sock in self._sockets:
            sock.close()
        self._temp.cleanup()

    def keep(self, sock: socket.socket) -> socket.socket:
        self._sockets.append(sock)
        return sock

    def bind_stream(self, stream: str, *, listen: bool = True) -> tuple[Path, socket.socket | None]:
        path = self.sock_dir / f"suricata-01-{stream}.sock"
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(path))
        self.keep(listener)
        if listen:
            listener.listen(1)
        self.paths[stream] = path
        return path, listener if listen else None

    def connect_writer(self, listener: socket.socket) -> socket.socket:
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(self.paths[self.stream]))
        self.keep(client)
        accepted, _ = listener.accept()
        self.keep(accepted)
        return client

    def write_ready(self, stream: str, *, inode: int | None = None) -> Path:
        path = self.paths[stream]
        ready = self.ready_dir / f"suricata-01-{stream}.ready"
        ready.write_text(
            json.dumps(
                {
                    "v": "xbits.socket_ready.v1",
                    "engine": "suricata",
                    "instance_id": "01",
                    "stream": stream,
                    "socket_path": str(path),
                    "socket_inode": path.stat().st_ino if inode is None else inode,
                    "gateway_pid": os.getpid(),
                    "ready_at": "2026-12-17T00:00:00Z",
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return ready

    def build_stream(self, stream: str, *, listen: bool = True, connect: bool = True) -> None:
        self.stream = stream
        path, listener = self.bind_stream(stream, listen=listen)
        if listener is not None and connect:
            self.connect_writer(listener)
        self.write_ready(stream)

    def run_probe(self) -> subprocess.CompletedProcess[str]:
        globs = " ".join(
            str(self.sock_dir / pattern)
            for pattern in ("suricata-*-eve.sock", "suricata-*-alert.sock")
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "XBITS_HC_PID": "1",
            "XBITS_HC_FD_DIR": str(self.fd_dir),
            "XBITS_HC_EVE_GLOBS": globs,
            "XBITS_HC_READY_DIR": str(self.ready_dir),
            "XBITS_HC_PACKET_TABLE": str(self.packet_table),
            # No XBITS_HC_UNIX_TABLE override: the script reads the real
            # /proc/net/unix produced by the kernel for these sockets.
        }
        return subprocess.run(
            ["sh", str(SCRIPT)], capture_output=True, text=True, env=env, check=False
        )

    # --- positive -------------------------------------------------------
    def test_positive_real_listener_and_accepted_writer(self) -> None:
        self.build_stream("eve")
        self.build_stream("alert")
        result = self.run_probe()
        self.assertEqual(0, result.returncode, result.stderr)

    # --- topology negatives --------------------------------------------
    def test_negative_listener_without_accepting_writer(self) -> None:
        self.build_stream("eve", connect=False)
        self.build_stream("alert")
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("no writer attached", result.stderr)

    def test_negative_bound_socket_that_never_listens(self) -> None:
        self.build_stream("eve", listen=False, connect=False)
        self.build_stream("alert")
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("no listening connector ingress", result.stderr)

    def test_negative_writer_on_a_different_path_is_not_enough(self) -> None:
        self.build_stream("eve")
        # alert has a listener but no accepted writer; put an accepted writer on
        # an unrelated path and make sure it cannot satisfy the alert check.
        _, alert_listener = self.bind_stream("alert", listen=True)
        assert alert_listener is not None
        self.paths["unrelated"] = self.sock_dir / "unrelated.sock"
        unrelated_listener = socket.socket(socket.AF_UNIX)
        unrelated_listener.bind(str(self.paths["unrelated"]))
        unrelated_listener.listen(1)
        self.keep(unrelated_listener)
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(self.paths["unrelated"]))
        self.keep(client)
        accepted, _ = unrelated_listener.accept()
        self.keep(accepted)
        self.write_ready("alert")
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("no writer attached", result.stderr)

    def test_negative_missing_ready_record(self) -> None:
        self.build_stream("eve")
        self.build_stream("alert")
        (self.ready_dir / "suricata-01-alert.ready").unlink()
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("ready record", result.stderr)

    def test_negative_ready_inode_mismatch(self) -> None:
        self.build_stream("eve")
        self.build_stream("alert")
        self.write_ready("eve", inode=1)
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("does not match", result.stderr)

    def test_negative_no_af_packet_handle(self) -> None:
        self.build_stream("eve")
        self.build_stream("alert")
        (self.fd_dir / "3").unlink()
        result = self.run_probe()
        self.assertEqual(1, result.returncode)
        self.assertIn("AF_PACKET", result.stderr)

    # --- the kernel fact behind R1 --------------------------------------
    def test_unbound_client_socket_has_no_proc_net_unix_row(self) -> None:
        # This is why a client-row based check can never work: the kernel does
        # not register the connecting side under the pathname.
        self.stream = "eve"
        _, listener = self.bind_stream("eve", listen=True)
        assert listener is not None
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(self.paths["eve"]))
        self.keep(client)
        accepted, _ = listener.accept()
        self.keep(accepted)
        client_inode = os.fstat(client.fileno()).st_ino
        path = str(self.paths["eve"])
        rows = [row.split() for row in Path("/proc/net/unix").read_text(encoding="utf-8").splitlines()[1:]]
        client_rows = [row for row in rows if len(row) > 6 and row[6] == str(client_inode)]
        # The kernel may list the connected client, but never under the EVE
        # pathname: that is exactly why the old per-path client lookup always
        # returned nothing (R1).
        self.assertFalse(
            any(len(row) > 7 and row[7] == path for row in client_rows),
            f"client socket is registered under {path}; R1 reasoning changed",
        )
        accepted_rows = [
            row
            for row in rows
            if len(row) > 7 and row[7] == path and row[4] == "0001" and row[5] == "03"
        ]
        self.assertTrue(accepted_rows, "kernel does not expose the accepted writer row")

    def test_script_has_no_client_connection_count(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("connected_owned", text)
        self.assertNotIn("expected_connections", text)

    def test_script_is_syntactically_valid(self) -> None:
        result = subprocess.run(
            ["sh", "-n", str(SCRIPT)], capture_output=True, text=True, check=False
        )
        self.assertEqual(0, result.returncode, result.stderr)


if __name__ == "__main__":
    unittest.main()
