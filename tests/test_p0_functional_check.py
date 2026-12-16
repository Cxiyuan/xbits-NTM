from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "poc" / "capture-gateway" / "harness" / "scripts" / "p0-functional-check.sh"
TESTDATA = ROOT / "poc" / "capture-gateway" / "testdata"
COUNTER = re.compile(r"^([a-z0-9_]+)=([0-9]+)$", re.MULTILINE)


def _write_executable(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(f"#!/usr/bin/env bash\nset -eu\n{body}\n", encoding="utf-8")
    path.chmod(0o755)


def count_only(path: Path) -> tuple[str, dict[str, int]]:
    completed = subprocess.run(
        ["bash", str(SCRIPT), "--count-only", str(path)],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return completed.stdout, {name: int(value) for name, value in COUNTER.findall(completed.stdout)}


def _ipv4_tcp_frame() -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        0,
        0,
        64,
        6,
        0,
        bytes((192, 0, 2, 1)),
        bytes((198, 51, 100, 2)),
    )
    tcp = struct.pack("!HHIIHHHH", 49152, 443, 0, 0, 5 << 12, 0, 0, 0)
    return ethernet + ipv4 + tcp


def _write_big_endian_zero_udp_pcap(path: Path) -> None:
    frame = _ipv4_tcp_frame()
    data = bytearray(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index in range(2):
        data.extend(struct.pack(">IIII", index, 0, len(frame), len(frame)))
        data.extend(frame)
    path.write_bytes(data)


class P0FunctionalCheckCountTests(unittest.TestCase):
    def test_fixed_little_endian_corpus_is_fully_matching(self) -> None:
        output, counts = count_only(TESTDATA / "fixed-64b.pcap")
        self.assertIn("endianness=little-endian", output)
        self.assertEqual(
            {
                "packets": 128,
                "udp": 128,
                "udp_dst_9000": 128,
                "match_some_delivered": 384,
                "filtered_out": 0,
                "recording_packets": 128,
            },
            counts,
        )

    def test_big_endian_mixed_corpus_uses_filter_matches_not_total_frames(self) -> None:
        output, counts = count_only(TESTDATA / "mixed-5tuple-be.pcap")
        self.assertIn("endianness=big-endian", output)
        self.assertEqual(
            {
                "packets": 12,
                "udp": 8,
                "udp_dst_9000": 8,
                "match_some_delivered": 24,
                "filtered_out": 12,
                "recording_packets": 12,
            },
            counts,
        )

    def test_zero_match_corpus_expects_zero_delivery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-zero-match-") as temporary:
            pcap = Path(temporary) / "tcp-only-be.pcap"
            _write_big_endian_zero_udp_pcap(pcap)
            output, counts = count_only(pcap)
        self.assertIn("endianness=big-endian", output)
        self.assertEqual(2, counts["packets"])
        self.assertEqual(0, counts["udp"])
        self.assertEqual(0, counts["udp_dst_9000"])
        self.assertEqual(0, counts["match_some_delivered"])
        self.assertEqual(6, counts["filtered_out"])
        self.assertEqual(2, counts["recording_packets"])


class P0FunctionalCheckPortTests(unittest.TestCase):
    def source(
        self,
        body: str,
        *args: str,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash",
                "-c",
                'set -euo pipefail; source "$1"; shift; ' + body,
                "bash",
                str(SCRIPT),
                *args,
            ],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

    def test_port_ceiling_is_capped_below_kernel_ephemeral_range(self) -> None:
        for low, expected in (
            (12000, 12000),
            (20000, 20000),
            (32768, 32768),
            (40000, 32768),
        ):
            with self.subTest(low=low):
                result = self.source('p0_management_port_ceiling "$1"', str(low))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(str(expected), result.stdout.strip())

        for low in ("", "not-a-number", "9999", "10000"):
            with self.subTest(low=low):
                result = self.source('p0_management_port_ceiling "$1"', low)
                self.assertNotEqual(result.returncode, 0)

    def test_port_is_free_rejects_bound_non_listening_socket(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            blocked = self.source('port_is_free "$1"', str(port))
            self.assertNotEqual(blocked.returncode, 0)
        finally:
            sock.close()

        free = self.source('port_is_free "$1"', str(port))
        self.assertEqual(free.returncode, 0, free.stderr)

    def test_next_free_port_skips_bound_port_and_respects_ceiling(self) -> None:
        holder: socket.socket | None = None
        occupied: int | None = None
        try:
            for port in range(18000, 24000):
                candidate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    candidate.bind(("127.0.0.1", port))
                except OSError:
                    candidate.close()
                    continue
                holder = candidate
                occupied = port
                break
            self.assertIsNotNone(occupied)
            self.assertIsNotNone(holder)

            result = self.source('next_free_port "$1" 24000', str(occupied))
            self.assertEqual(result.returncode, 0, result.stderr)
            selected = int(result.stdout.strip())
            self.assertNotEqual(selected, occupied)
            self.assertGreaterEqual(selected, 10000)
            self.assertLess(selected, 24000)

            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.bind(("127.0.0.1", selected))
            finally:
                probe.close()
        finally:
            if holder is not None:
                holder.close()

    def test_next_free_port_honors_excluded_ports(self) -> None:
        result = self.source('next_free_port 10000 10002 "10000:10001"')
        self.assertNotEqual(result.returncode, 0)

    def test_stop_gateway_kills_process_after_bounded_term_wait(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-stop-stubborn-") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            _write_executable(bin_dir, "sleep", "exit 0")
            ready = root / "ready"
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import pathlib, signal, time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"pathlib.Path({str(ready)!r}).write_text('ready'); "
                    "time.sleep(30)",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(100):
                    if ready.exists():
                        break
                    subprocess.run(["sleep", "0.02"], check=True)
                self.assertTrue(ready.exists(), "stubborn process did not become ready")
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
                result = self.source('stop_gateway "$1"', str(process.pid), env=env)
                process.wait(timeout=5)
            finally:
                self._stop_process(process)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(process.poll())

    def _spawn_live_process(self) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @staticmethod
    def _stop_process(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def test_wait_for_gateway_returns_when_health_succeeds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-wait-ok-") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            _write_executable(bin_dir, "curl", "exit 0")
            log = root / "gateway.log"
            log.write_text("", encoding="utf-8")
            process = self._spawn_live_process()
            try:
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
                result = self.source(
                    'wait_for_gateway "$1" "$2" "$3"',
                    "12345",
                    str(process.pid),
                    str(log),
                    env=env,
                )
            finally:
                self._stop_process(process)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wait_for_gateway_fails_fast_when_process_exits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-wait-exit-") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            _write_executable(bin_dir, "curl", "exit 1")
            log = root / "gateway.log"
            log.write_text(
                "listen tcp 127.0.0.1:12345: bind: address already in use\n",
                encoding="utf-8",
            )
            exited = subprocess.Popen([sys.executable, "-c", "pass"])
            exited.wait()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
            result = self.source(
                'wait_for_gateway "$1" "$2" "$3"',
                "12345",
                str(exited.pid),
                str(log),
                env=env,
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bind: address already in use", result.stderr)
        self.assertIn("gateway exited during startup on port 12345", result.stderr)

    def test_wait_for_gateway_timeout_prints_log_and_socket_owner(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p0-wait-timeout-") as temporary:
            root = Path(temporary)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            _write_executable(bin_dir, "curl", "exit 1")
            _write_executable(bin_dir, "sleep", "exit 0")
            _write_executable(bin_dir, "ss", 'printf "ss-args:%s\\n" "$*"')
            log = root / "gateway.log"
            log.write_text("gateway still starting\n", encoding="utf-8")
            process = self._spawn_live_process()
            try:
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
                result = self.source(
                    'wait_for_gateway "$1" "$2" "$3"',
                    "12345",
                    str(process.pid),
                    str(log),
                    env=env,
                )
            finally:
                self._stop_process(process)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("gateway still starting", result.stderr)
        self.assertIn("ss-args:-Htan sport = :12345", result.stderr)
        self.assertIn("gateway never became healthy on port 12345", result.stderr)

    def test_all_gateway_starts_use_bind_probed_ports_and_diagnostic_wait(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("ss -lnt", text)
        self.assertIn("sysctl -n net.ipv4.ip_local_port_range", text)
        self.assertIn('PORT_CEILING="$(p0_management_port_ceiling "$EPHEMERAL_LOW")"', text)
        self.assertIn('if [[ -n "${P0_CHECK_PORT:-}" ]]; then', text)
        self.assertIn('PORT="$P0_CHECK_PORT"', text)
        self.assertIn('PORT="$(next_free_port "$candidate" "$PORT_CEILING")"', text)
        self.assertIn(
            'PORT2="$(next_free_port "$((PORT+1))" "$PORT_CEILING" "$PORT")"',
            text,
        )
        self.assertIn(
            's2="$(next_free_port "$((PORT2+1))" "$PORT_CEILING" "$PORT:$PORT2")"',
            text,
        )
        self.assertIn('sock.bind(("127.0.0.1", int(sys.argv[1])))', text)
        self.assertIn('if ! kill -0 "$pid" 2>/dev/null; then', text)
        self.assertIn('if kill -0 "$pid" 2>/dev/null; then', text)
        self.assertIn(
            'curl -fsS --connect-timeout 1 --max-time 2 "http://127.0.0.1:$port/healthz"',
            text,
        )
        self.assertIn('tail -n 80 "$log" >&2', text)
        self.assertIn('ss -Htan "sport = :$port" >&2', text)
        self.assertIn('stop_gateway "$GATEWAY_PID"', text)
        self.assertIn('for log in "$WORKDIR"/gateway*.log; do', text)
        self.assertIn(
            'wait_for_gateway "$PORT" "$GATEWAY_PID" "$WORKDIR/gateway.log"', text
        )
        self.assertIn(
            'wait_for_gateway "$PORT2" "$GATEWAY_PID" "$WORKDIR/gateway-queuedrop.log"',
            text,
        )
        self.assertIn(
            'wait_for_gateway "$s2" "$GATEWAY_PID" "$WORKDIR/gateway-resume.log"',
            text,
        )


if __name__ == "__main__":
    unittest.main()
