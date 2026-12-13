"""Unit tests for the PoC traffic and evidence tooling.

These tests are intentionally independent of root, netns, tcpreplay and any
physical interface.  They run in GitHub Actions via the ``PoC tools`` job.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.pcap import pcap_info  # noqa: E402
from tools.traffic.traffic_lib import (  # noqa: E402
    compute_bps_from_pps,
    compute_pps,
    parse_proc_net_dev,
    parse_softnet_stat,
    parse_tcpreplay_output,
)


def run_tool(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )


class TrafficGenerationTests(unittest.TestCase):
    def test_fast_generator_lengths_and_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pcaps"
            result = run_tool(
                "tools/traffic/generate_pcaps.py",
                "--engine",
                "fast",
                "--basis",
                "both",
                "--packets",
                "1200",
                "--outdir",
                str(out),
                "--quiet",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = {
                "imix-wire.pcap": {60: 700, 590: 400, 1510: 100},
                "small64-wire.pcap": {60: 1200},
                "imix-pcap.pcap": {64: 700, 594: 400, 1514: 100},
                "small64-pcap.pcap": {64: 1200},
            }
            for name, histogram in expected.items():
                info = pcap_info(out / name)
                self.assertEqual(info.packets, 1200)
                self.assertEqual(
                    {int(k): v for k, v in info.lengths.items()}, histogram
                )
            manifest = json.loads((out / "pcap-manifest.json").read_text())
            self.assertFalse(manifest["length_convention"]["pcap_includes_fcs"])
            self.assertEqual(
                manifest["length_convention"]["wire_overhead_bytes_per_frame"], 4
            )
            self.assertEqual(
                manifest["length_convention"]["line_overhead_bytes_per_frame"], 24
            )
            self.assertEqual(manifest["engine"], "fast")

    def test_scapy_generator_matches_lengths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pcaps"
            result = run_tool(
                "tools/traffic/generate_pcaps.py",
                "--engine",
                "scapy",
                "--basis",
                "wire",
                "--packets",
                "120",
                "--outdir",
                str(out),
                "--quiet",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            info = pcap_info(out / "small64-wire.pcap")
            self.assertEqual(info.packets, 120)
            self.assertEqual({int(k): v for k, v in info.lengths.items()}, {60: 120})

    def test_pcapng_reader(self) -> None:
        try:
            from scapy.all import Ether, IP, Raw, UDP
            from scapy.utils import PcapNgWriter
        except ImportError:  # pragma: no cover
            self.skipTest("Scapy is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pcapng"
            writer = PcapNgWriter(str(path))
            try:
                for index in range(3):
                    writer.write(
                        Ether()
                        / IP(src="10.0.0.1", dst="192.0.2.2")
                        / UDP(sport=1000, dport=2000)
                        / Raw(b"x" * 18)
                    )
            finally:
                writer.close()
            info = pcap_info(path)
            self.assertEqual(info.format, "pcapng")
            self.assertEqual(info.packets, 3)
            self.assertEqual(info.max_len, 60)


class CalculationTests(unittest.TestCase):
    def test_compute_pps_for_64b_wire_frame(self) -> None:
        pps = compute_pps(1_000_000_000, 60, line_overhead=24)
        self.assertAlmostEqual(pps, 1_488_095.238, places=3)
        pcap_bps, line_bps = compute_bps_from_pps(pps, 60, line_overhead=24)
        self.assertAlmostEqual(pcap_bps, 714_285_714.0, places=0)
        self.assertAlmostEqual(line_bps, 1_000_000_000.0, places=0)

    def test_compute_pps_for_imix_wire_basis(self) -> None:
        self.assertAlmostEqual(compute_pps(1_000_000_000, 357.5), 327_654.0, delta=1.0)


class ParsingTests(unittest.TestCase):
    def test_parse_tcpreplay_output_uses_last_actual(self) -> None:
        text = """
Actual: 1001 packets (60060 bytes) sent in 1.00 seconds
Rated: 60056.5 Bps, 0.480 Mbps, 1000.94 pps
Actual: 2001 packets (120060 bytes) sent in 2.00 seconds
Rated: 60028.7 Bps, 0.480 Mbps, 1000.47 pps
Statistics for network device: poc-tx0
\tSuccessful packets:        2001
\tFailed packets:            0
\tTruncated packets:         0
\tRetried packets (ENOBUFS): 0
\tRetried packets (EAGAIN):  0
"""
        parsed = parse_tcpreplay_output(text)
        self.assertEqual(parsed["actual_packets"], 2001)
        self.assertEqual(parsed["actual_bytes"], 120060)
        self.assertAlmostEqual(parsed["actual_seconds"], 2.0)
        self.assertAlmostEqual(parsed["actual_pps"], 1000.5)
        self.assertEqual(parsed["successful_packets"], 2001)
        self.assertEqual(parsed["failed_packets"], 0)
        self.assertEqual(parsed["retried_enobufs"], 0)

    def test_parse_proc_net_dev(self) -> None:
        text = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 1 2 3 4 5 6 7000 7 8 9 10 11 12 13
"""
        parsed = parse_proc_net_dev(text)
        self.assertEqual(parsed["lo"]["rx_bytes"], 1000)
        self.assertEqual(parsed["lo"]["rx_packets"], 10)
        self.assertEqual(parsed["lo"]["rx_drop"], 2)
        self.assertEqual(parsed["lo"]["tx_bytes"], 7000)

    def test_parse_softnet_stat(self) -> None:
        text = "00000001 00000002 00000003 0\n00000004 00000005 00000006 0\n"
        parsed = parse_softnet_stat(text)
        self.assertEqual(parsed["cpu_count"], 2)
        self.assertEqual(parsed["processed"], 5)
        self.assertEqual(parsed["dropped"], 7)
        self.assertEqual(parsed["time_squeeze"], 9)


class EvidenceTests(unittest.TestCase):
    def test_init_generates_structure_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-init"
            result = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--operator",
                "test",
                "--purpose",
                "init structure test",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in (
                "commands",
                "stats",
                "resources",
                "pcaps",
                "environment",
                "artifacts",
            ):
                self.assertTrue((bundle / name).is_dir(), name)
            for name in (
                "manifest.json",
                "README.md",
                "CHECKLIST.md",
                "environment/environment.json",
                "stats/stats.jsonl",
                "stats/stats.schema.md",
                "resources/resources.jsonl",
                "resources/resources.schema.md",
                "commands/commands.jsonl",
                "commands/commands.schema.md",
                "pcaps/README.md",
                "VERDICT.md",
            ):
                self.assertTrue((bundle / name).is_file(), name)

            manifest = json.loads((bundle / "manifest.json").read_text())
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["run_id"], bundle.name)
            self.assertEqual(
                manifest["commit"], "0123456789abcdef0123456789abcdef01234567"
            )
            self.assertEqual(manifest["artifact"]["name"], "none")
            self.assertEqual(manifest["artifact"]["digest"], "none")
            self.assertTrue(manifest["artifact"]["note"])
            self.assertEqual(manifest["verdict"], "incomplete")
            for key in (
                "machine",
                "os",
                "kernel",
                "arch",
                "cgroup",
                "poc_limits",
                "interfaces",
                "filter",
            ):
                self.assertIn(key, manifest["environment"])
            self.assertTrue(manifest["window"]["started_at"])
            self.assertEqual(manifest["stats"]["file"], "stats/stats.jsonl")
            self.assertEqual(
                manifest["resources"]["file"], "resources/resources.jsonl"
            )
            self.assertEqual(manifest["commands"]["file"], "commands/commands.jsonl")
            expected_checks = {
                "traffic-imix-arrival",
                "traffic-64b-arrival",
                "capture-imix-zero-loss",
                "capture-64b-drop",
                "isolation-consumer-exit",
                "isolation-consumer-hang",
                "isolation-consumer-slow",
                "resource-limits",
            }
            self.assertEqual(
                {check["id"] for check in manifest["checks"]}, expected_checks
            )
            for check in manifest["checks"]:
                self.assertEqual(check["verdict"], "not_run")
                self.assertTrue(check["description"])
                self.assertTrue(check["target"] == "")
                self.assertTrue(check["measured"] == "")
                self.assertTrue(check["evidence"] == "")
            checklist = (bundle / "CHECKLIST.md").read_text()
            for check_id in expected_checks:
                self.assertIn(check_id, checklist)

    def test_evidence_round_trip_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pcaps = tmp_path / "pcaps"
            generate = run_tool(
                "tools/traffic/generate_pcaps.py",
                "--engine",
                "fast",
                "--basis",
                "wire",
                "--packets",
                "120",
                "--outdir",
                str(pcaps),
                "--quiet",
            )
            self.assertEqual(generate.returncode, 0, generate.stderr)
            bundle = tmp_path / "run-001"
            init = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--operator",
                "test",
                "--purpose",
                "unit test",
                "--force",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            (bundle / "pcaps" / "sample.pcap").write_bytes(
                (pcaps / "small64-wire.pcap").read_bytes()
            )
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            for check in manifest["checks"]:
                check["verdict"] = "pass"
                check["target"] = "unit"
                check["measured"] = "unit"
                check["evidence"] = "pcaps/sample.pcap"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            (bundle / "stats" / "stats.jsonl").write_text(
                json.dumps({"ts": "2026-01-01T00:00:00Z", "rx_pps": 1}) + "\n"
            )
            (bundle / "resources" / "resources.jsonl").write_text(
                json.dumps({"ts": "2026-01-01T00:00:00Z", "cpu": 0.1, "mem_mib": 1}) + "\n"
            )
            with (bundle / "commands" / "commands.jsonl").open("a") as handle:
                handle.write(
                    json.dumps(
                        {
                            "ts": "2026-01-01T00:00:00Z",
                            "argv": ["tcpreplay", "-i", "lo"],
                            "exit_code": 0,
                        }
                    )
                    + "\n"
                )
            seal = run_tool(
                "tools/evidence/evidence.py", "seal", "--dir", str(bundle), "--tar"
            )
            self.assertEqual(seal.returncode, 0, seal.stderr)
            verify = run_tool(
                "tools/evidence/evidence.py",
                "verify",
                "--dir",
                str(bundle),
                "--require-verdict",
                "pass",
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            self.assertTrue((tmp_path / "run-001.tar.gz").is_file())

            with (bundle / "stats" / "stats.jsonl").open("a") as handle:
                handle.write("tamper\n")
            tampered = run_tool(
                "tools/evidence/evidence.py", "verify", "--dir", str(bundle)
            )
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn("sha256 mismatch", tampered.stdout)


class SamplerTests(unittest.TestCase):
    def test_sampler_writes_timestamped_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "samples.jsonl"
            result = run_tool(
                "tools/evidence/sampler.py",
                "--out",
                str(out),
                "--samples",
                "1",
                "--iface",
                "lo",
                "--no-ss",
                "--no-tc",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            record = json.loads(out.read_text().splitlines()[0])
            self.assertIn("ts", record)
            self.assertIn("lo", record["interfaces"])
            self.assertIn("softnet", record)


if __name__ == "__main__":
    unittest.main()
