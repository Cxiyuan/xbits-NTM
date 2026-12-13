"""Unit tests for the PoC traffic and evidence tooling.

These tests are intentionally independent of root, netns, tcpreplay and any
physical interface.  They run in GitHub Actions via the ``PoC tools`` job.
"""

from __future__ import annotations

import copy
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
from tools.evidence import evidence as evidence_module  # noqa: E402
from tools.traffic.arrival_check import evaluate, rx_errors_line  # noqa: E402
from tools.traffic.traffic_lib import (  # noqa: E402
    compute_bps_from_pps,
    compute_pps,
    parse_proc_net_dev,
    parse_softnet_stat,
    parse_ss_packet_sockets,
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


class RepoHealthTests(unittest.TestCase):
    def test_all_tracked_markdown_is_rejected(self) -> None:
        import importlib.util

        path = ROOT / "scripts" / "ci" / "repo_health.py"
        spec = importlib.util.spec_from_file_location("repo_health", path)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        for tracked in (
            "README.md",
            "docs/design.md",
            "tools/notes/README.md",
            "tools/docs/design.md",
            "a/b/c/notes.MD",
        ):
            self.assertTrue(module._is_dev_doc_path(tracked), tracked)
        for tracked in ("tools/traffic/send.py", "ci/requirements.txt", "a/b/c.go"):
            self.assertFalse(module._is_dev_doc_path(tracked), tracked)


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


class EvaluationTests(unittest.TestCase):
    def parsed(self, **overrides):
        value = {
            "actual_pps": 1000.0,
            "actual_bps": 600_000.0,
            "failed_packets": 0,
            "truncated_packets": 0,
            "retried_enobufs": 0,
        }
        value.update(overrides)
        return value

    def diff(self, **overrides):
        value = {
            "window_s": 10.0,
            "proc_net_dev": {
                "rx_pps": 1000.0,
                "rx_pcap_bps": 600_000.0,
                "rx_packets": 10_000,
                "rx_drop": 0,
                "known": True,
            },
            "ip_stats": {
                "rx_pps": 1000.0,
                "rx_pcap_bps": 600_000.0,
                "rx_packets": 10_000,
                "rx_dropped": 0,
                "rx_missed_errors": 0,
                "known": True,
            },
            "softnet": {"dropped": 0, "known": True},
            "ss": {"available": True, "drop_sum_delta": 0},
            "tc": {"available": True, "known": True, "dropped": 0},
            "ethtool_drops": {},
            "ethtool_known": True,
        }
        value.update(overrides)
        return value

    def run_eval(self, parsed=None, diff=None, **overrides):
        options = {
            "pps": 1000.0,
            "pcap_bps": 600_000.0,
            "tolerance_pct": 1.0,
            "byte_tolerance_pct": 2.0,
            "allow_drop_pct": 0.0,
            "ignore_softnet": False,
            "allow_missing_socket_drops": False,
            "allow_missing_interface_drops": False,
            "allow_missing_softnet": False,
            "allow_missing_tc": False,
            "allow_missing_ethtool": False,
            "criterion": "loss_0.1pct",
            "allow_sender_failures": 0,
            "exit_code": 0,
            "timed_out": False,
        }
        options.update(overrides)
        return evaluate(parsed or self.parsed(), diff or self.diff(), **options)

    def test_all_four_conditions_pass(self):
        result = self.run_eval()
        self.assertEqual(result.overall, "pass")
        self.assertTrue(result.sender_ok and result.pps_ok and result.bytes_ok and result.drops_ok)

    def test_sender_failure_fails(self):
        result = self.run_eval(parsed=self.parsed(failed_packets=1))
        self.assertFalse(result.sender_ok)
        self.assertEqual(result.overall, "fail")

    def test_pps_mismatch_fails(self):
        diff = self.diff()
        diff["proc_net_dev"]["rx_pps"] = 900.0
        result = self.run_eval(diff=diff)
        self.assertFalse(result.pps_ok)
        self.assertEqual(result.overall, "fail")

    def test_byte_mismatch_fails(self):
        diff = self.diff()
        diff["proc_net_dev"]["rx_pcap_bps"] = 500_000.0
        result = self.run_eval(diff=diff)
        self.assertFalse(result.bytes_ok)
        self.assertEqual(result.overall, "fail")

    def test_drop_over_allowance_fails(self):
        diff = self.diff()
        diff["proc_net_dev"]["rx_drop"] = 1
        diff["ip_stats"]["rx_dropped"] = 1
        result = self.run_eval(diff=diff)
        self.assertFalse(result.drops_ok)
        self.assertEqual(result.overall, "fail")

    def test_rx_errors_line_marks_unknown_not_zero(self):
        diff = self.diff()
        diff["proc_net_dev"]["known"] = False
        diff["ip_stats"]["known"] = True
        result = self.run_eval(diff=diff)
        line = rx_errors_line(result)
        self.assertIn("dev.rx_errs=unknown", line)
        self.assertIn("ip.rx_errors=0 (known)", line)
        self.assertIn("errors, not drops", line)

    def test_missing_sender_stats_is_incomplete(self):
        parsed = self.parsed()
        del parsed["failed_packets"]
        result = self.run_eval(parsed=parsed)
        self.assertIn("sender_stats", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_nonzero_exit_fails(self):
        result = self.run_eval(exit_code=1)
        self.assertFalse(result.exit_ok)
        self.assertEqual(result.overall, "fail")

    def test_missing_socket_drops_is_incomplete_by_default(self):
        diff = self.diff()
        diff["ss"] = {"available": False, "drop_sum_delta": 0}
        result = self.run_eval(diff=diff)
        self.assertFalse(result.socket_drops_known)
        self.assertFalse(result.socket_drops_ok)
        self.assertEqual(result.overall, "incomplete")

    def test_zero_loss_rx_errors_are_not_drops(self):
        diff = self.diff()
        diff["proc_net_dev"]["rx_errs"] = 7
        result = self.run_eval(diff=diff, criterion="zero_loss")
        self.assertEqual(result.overall, "pass")
        self.assertEqual(result.drop_sources["interface"]["rx_errors"], 7)

    def test_zero_loss_any_known_drop_source_nonzero_fails(self):
        diff = self.diff()
        diff["softnet"]["dropped"] = 1
        result = self.run_eval(diff=diff, criterion="zero_loss")
        self.assertFalse(result.drops_ok)
        self.assertEqual(result.overall, "fail")

    def test_zero_loss_all_sources_zero_passes(self):
        result = self.run_eval(criterion="zero_loss")
        self.assertTrue(result.drops_ok)
        self.assertEqual(result.overall, "pass")

    def test_softnet_unknown_is_incomplete(self):
        diff = self.diff()
        diff["softnet"] = {"dropped": 0, "known": False}
        result = self.run_eval(diff=diff)
        self.assertIn("softnet", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_softnet_unknown_can_be_explicitly_allowed(self):
        diff = self.diff()
        diff["softnet"] = {"dropped": 0, "known": False}
        result = self.run_eval(diff=diff, allow_missing_softnet=True)
        self.assertEqual(result.overall, "pass")

    def test_tc_unknown_is_incomplete(self):
        diff = self.diff()
        diff["tc"] = {"available": False, "known": False, "dropped": 0}
        result = self.run_eval(diff=diff)
        self.assertIn("tc_drops", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_tc_unknown_can_be_explicitly_allowed(self):
        diff = self.diff()
        diff["tc"] = {"available": False, "known": False, "dropped": 0}
        result = self.run_eval(diff=diff, allow_missing_tc=True)
        self.assertEqual(result.overall, "pass")

    def test_interface_unknown_is_incomplete(self):
        diff = self.diff()
        diff["proc_net_dev"]["known"] = False
        diff["ip_stats"]["known"] = False
        result = self.run_eval(diff=diff)
        self.assertIn("proc_net_dev", result.missing_sources)
        self.assertIn("ip_stats", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_proc_net_dev_unknown_alone_is_incomplete(self):
        diff = self.diff()
        diff["proc_net_dev"]["known"] = False
        result = self.run_eval(diff=diff)
        self.assertIn("proc_net_dev", result.missing_sources)
        self.assertNotIn("ip_stats", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_ip_stats_unknown_alone_is_incomplete(self):
        diff = self.diff()
        diff["ip_stats"]["known"] = False
        result = self.run_eval(diff=diff)
        self.assertIn("ip_stats", result.missing_sources)
        self.assertNotIn("proc_net_dev", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_ethtool_unknown_is_incomplete(self):
        diff = self.diff()
        diff["ethtool_known"] = False
        result = self.run_eval(diff=diff)
        self.assertIn("ethtool", result.missing_sources)
        self.assertEqual(result.overall, "incomplete")

    def test_ethtool_unknown_can_be_explicitly_allowed(self):
        diff = self.diff()
        diff["ethtool_known"] = False
        result = self.run_eval(diff=diff, allow_missing_ethtool=True)
        self.assertEqual(result.overall, "pass")

    def test_overlapping_drop_sources_use_max_not_sum(self):
        diff = self.diff()
        diff["proc_net_dev"]["rx_drop"] = 0
        diff["proc_net_dev"]["rx_fifo"] = 5
        diff["ethtool_known"] = True
        diff["ethtool_drops"] = {"rx_missed_errors": 5}
        result = self.run_eval(diff=diff, allow_drop_pct=0.1)
        self.assertEqual(result.interface_drops, 5)
        self.assertEqual(result.observed_drops, 5)

    def test_missing_socket_drops_can_be_explicitly_allowed(self):
        diff = self.diff()
        diff["ss"] = {"available": False, "drop_sum_delta": 0}
        result = self.run_eval(diff=diff, allow_missing_socket_drops=True)
        self.assertTrue(result.socket_drops_ok)
        self.assertEqual(result.overall, "pass")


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
    def test_ss_parser_reports_unavailable_for_empty_output(self) -> None:
        missing = parse_ss_packet_sockets("")
        self.assertFalse(missing["available"])
        empty_success = parse_ss_packet_sockets("", command_ok=True)
        self.assertFalse(empty_success["available"])
        header_only = parse_ss_packet_sockets("State Recv-Q Send-Q Local Address:Port Peer Address:Port\n", command_ok=True)
        self.assertFalse(header_only["available"])
        self.assertEqual(header_only["entries"], [])
        sample = 'p_raw UNCONN 0 0 0.0.0.0:* *:* users:(("mock",pid=42,fd=4)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d3)'
        parsed = parse_ss_packet_sockets(sample, command_ok=True)
        self.assertTrue(parsed["available"])
        self.assertEqual(parsed["drop_sum"], 3)
        self.assertEqual(parsed["entries"][0]["pid"], 42)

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


def write_arrival_evidence(bundle: Path, check_id: str, verdict: str = "pass") -> None:
    delta = {
        "window_s": 10.0,
        "proc_net_dev": {
            "rx_pps": 1000.0,
            "rx_pcap_bps": 600000.0,
            "rx_packets": 10000,
            "rx_drop": 0,
            "rx_fifo": 0,
            "rx_errs": 0,
            "known": True,
        },
        "ip_stats": {
            "rx_pps": 1000.0,
            "rx_pcap_bps": 600000.0,
            "rx_packets": 10000,
            "rx_dropped": 0,
            "rx_missed_errors": 0,
            "known": True,
        },
        "softnet": {"dropped": 0, "known": True},
        "ss": {"available": True, "known": True, "drop_sum_delta": 0},
        "tc": {"available": True, "known": True, "dropped": 0},
        "ethtool_drops": {},
        "ethtool_known": True,
    }
    parsed = {
        "actual_pps": 1000.0,
        "actual_bps": 600000.0,
        "failed_packets": 0,
        "truncated_packets": 0,
        "retried_enobufs": 0,
    }
    target = {
        "pps": 1000.0,
        "pcap_bps": 600000.0,
        "tolerance_pct": 1.0,
        "byte_tolerance_pct": 2.0,
        "allow_drop_pct": 0.0,
        "allow_missing_socket_drops": False,
        "allow_missing_interface_drops": False,
        "allow_missing_softnet": False,
        "allow_missing_tc": False,
        "allow_missing_ethtool": False,
        "ignore_softnet": False,
        "criterion": "loss_0.1pct",
        "allow_sender_failures": 0,
    }
    if verdict == "fail":
        parsed["failed_packets"] = 1
    elif verdict == "incomplete":
        delta["ss"]["available"] = False
    evaluation = evaluate(
        parsed,
        delta,
        pps=target["pps"],
        pcap_bps=target["pcap_bps"],
        tolerance_pct=target["tolerance_pct"],
        byte_tolerance_pct=target["byte_tolerance_pct"],
        allow_drop_pct=target["allow_drop_pct"],
        ignore_softnet=target["ignore_softnet"],
        allow_missing_socket_drops=target["allow_missing_socket_drops"],
        allow_missing_interface_drops=target["allow_missing_interface_drops"],
        allow_missing_softnet=target["allow_missing_softnet"],
        allow_missing_tc=target["allow_missing_tc"],
        allow_missing_ethtool=target["allow_missing_ethtool"],
        criterion=target["criterion"],
        allow_sender_failures=target["allow_sender_failures"],
        exit_code={"pass": 0, "fail": 1, "incomplete": 2}[verdict],
        timed_out=False,
    )
    measured = {
        "rx_pps": delta["proc_net_dev"]["rx_pps"],
        "target_pps": target["pps"],
        "rx_pcap_bps": delta["proc_net_dev"]["rx_pcap_bps"],
        "target_pcap_bps": target["pcap_bps"],
        "observed_drops": evaluation.observed_drops,
        "window_s": evaluation.window,
        "verdict": evaluation.overall,
    }
    measured_text = "rx_pps=1000.000;target_pps=1000.000;rx_pcap_bps=600000.000;target_pcap_bps=600000.000;observed_drops=0;window_s=10.000;verdict=" + evaluation.overall
    payload = {
        "schema_version": 1,
        "kind": "arrival-check",
        "check_id": check_id,
        "target": target,
        "delta": delta,
        "parsed": parsed,
        "exit_code": {"pass": 0, "fail": 1, "incomplete": 2}[evaluation.overall],
        "timed_out": False,
        "window": {"seconds": evaluation.window},
        "verdict": evaluation.overall,
        "measured": measured,
        "measured_text": measured_text,
        "checks": {
            "sender_ok": evaluation.sender_ok,
            "pps_ok": evaluation.pps_ok,
            "bytes_ok": evaluation.bytes_ok,
            "drops_ok": evaluation.drops_ok,
            "exit_ok": evaluation.exit_ok,
            "socket_drops_ok": evaluation.socket_drops_ok,
        },
    }
    path = bundle / "stats" / f"arrival-{check_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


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

    def test_init_force_rejects_unknown_and_clear_removes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-reuse"
            init = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            stale = bundle / "pcaps" / "old.pcap"
            stale.write_bytes(b"stale")
            refused = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--force",
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("unknown", (refused.stdout + refused.stderr).lower())
            self.assertTrue(stale.is_file())
            cleared = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--clear",
            )
            self.assertEqual(cleared.returncode, 0, cleared.stderr)
            self.assertFalse(stale.exists())

    def test_inventory_sha256_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-inventory"
            init = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            seal = run_tool("tools/evidence/evidence.py", "seal", "--dir", str(bundle))
            self.assertEqual(seal.returncode, 0, seal.stderr)
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["inventory_sha256"] = "0" * 64
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            verify = run_tool("tools/evidence/evidence.py", "verify", "--dir", str(bundle))
            self.assertNotEqual(verify.returncode, 0)
            self.assertIn("inventory_sha256", verify.stdout)

    def test_target_rejects_pseudo_booleans_and_criterion_case(self) -> None:
        bad_values = ["false", 1, [False], None]
        for bad in bad_values:
            with tempfile.TemporaryDirectory() as tmp:
                bundle = Path(tmp) / "run-bool"
                write_arrival_evidence(bundle, "traffic-imix-arrival")
                path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
                payload = json.loads(path.read_text())
                payload["target"]["allow_missing_socket_drops"] = bad
                errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
                self.assertTrue(any("allow_missing_socket_drops" in error for error in errors), bad)
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-criterion"
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
            payload = json.loads(path.read_text())
            payload["target"]["criterion"] = "ZERO_LOSS"
            errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
            self.assertTrue(any("criterion" in error for error in errors))

    def test_target_rejects_bool_as_number(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-number-bool"
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
            payload = json.loads(path.read_text())
            payload["target"]["pps"] = True
            payload["measured"]["rx_pps"] = True
            errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
            self.assertTrue(any("target.pps" in error for error in errors))
            self.assertTrue(any("measured.rx_pps" in error for error in errors))

    def test_allow_flags_must_match_commands_for_all_five(self) -> None:
        keys = (
            ("allow_missing_socket_drops", "allow-missing-socket-drops"),
            ("allow_missing_interface_drops", "allow-missing-interface-drops"),
            ("allow_missing_softnet", "allow-missing-softnet"),
            ("allow_missing_tc", "allow-missing-tc"),
            ("allow_missing_ethtool", "allow-missing-ethtool"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-allow"
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
            base = json.loads(path.read_text())
            init_commands = [{"ts": "2026-01-01T00:00:00Z", "argv": ["python3", "evidence.py", "init"], "exit_code": 0}]
            for key, flag in keys:
                payload = copy.deepcopy(base)
                payload["target"][key] = True
                errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload, init_commands)
                self.assertTrue(any(key in error for error in errors), key)
                payload["target"][key] = False
                commands = [{"ts": "2026-01-01T00:00:00Z", "argv": ["arrival_check.py", "--" + flag + "=true"], "exit_code": 0}]
                errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload, commands)
                self.assertTrue(any(key in error for error in errors), key)

    def test_allow_flag_matching_accepts_dash_underscore_and_equals(self) -> None:
        commands = [{"argv": ["arrival_check.py", "--allow_missing_tc=true"], "exit_code": 0}]
        self.assertTrue(evidence_module.command_flag_present(commands, "allow-missing-tc"))
        commands = [{"command": "arrival_check.py --allow-missing-ethtool", "exit_code": 0}]
        self.assertTrue(evidence_module.command_flag_present(commands, "allow-missing-ethtool"))

    def test_arrival_recompute_rejects_measured_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-measured-mismatch"
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
            payload = json.loads(path.read_text())
            payload["measured"]["rx_pps"] = 999.0
            errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
            self.assertTrue(any("measured.rx_pps" in error for error in errors))

    def test_arrival_recompute_rejects_exit_code_verdict_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-exit-conflict"
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            path = bundle / "stats" / "arrival-traffic-imix-arrival.json"
            payload = json.loads(path.read_text())
            payload["exit_code"] = 2
            errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
            self.assertTrue(any("exit_code" in error for error in errors))

    def test_handwritten_arrival_without_recompute_fails(self) -> None:
        payload = {
            "kind": "arrival-check",
            "check_id": "traffic-imix-arrival",
            "verdict": "pass",
            "measured": {"verdict": "pass"},
            "measured_text": "handwritten pass",
            "checks": {"sender_ok": True, "pps_ok": True, "bytes_ok": True, "drops_ok": True, "exit_ok": True, "socket_drops_ok": True},
        }
        errors = evidence_module.validate_arrival_evidence("traffic-imix-arrival", payload)
        self.assertTrue(any("target" in error or "delta" in error or "parsed" in error for error in errors))

    def test_seal_downgrades_traffic_pass_without_arrival(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-no-arrival"
            init = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            for check in manifest["checks"]:
                check["verdict"] = "pass"
                check["evidence"] = "stats/fabricated.json"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            seal = run_tool("tools/evidence/evidence.py", "seal", "--dir", str(bundle))
            self.assertEqual(seal.returncode, 0, seal.stderr)
            sealed = json.loads(manifest_path.read_text())
            self.assertEqual(sealed["verdict"], "incomplete")
            traffic = {check["id"]: check for check in sealed["checks"] if check["id"] in ("traffic-imix-arrival", "traffic-64b-arrival")}
            self.assertEqual({check["verdict"] for check in traffic.values()}, {"not_run"})
            verify = run_tool("tools/evidence/evidence.py", "verify", "--dir", str(bundle), "--require-verdict", "pass")
            self.assertNotEqual(verify.returncode, 0)

    def test_verify_rejects_traffic_pass_without_arrival(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-direct-verify"
            (bundle / "stats").mkdir(parents=True)
            manifest = {
                "checks": [
                    {"id": "traffic-imix-arrival", "verdict": "pass", "evidence": "stats/fabricated.json"},
                    {"id": "traffic-64b-arrival", "verdict": "pass", "evidence": "stats/fabricated.json"},
                ]
            }
            errors = evidence_module.verify_arrival_checks(bundle, manifest)
            self.assertTrue(any("without arrival file" in error for error in errors))

    def test_arrival_evidence_verdict_mismatch_fails_seal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "run-arrival-mismatch"
            init = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(bundle),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            write_arrival_evidence(bundle, "traffic-imix-arrival", verdict="fail")
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            for check in manifest["checks"]:
                check["verdict"] = "pass"
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            seal = run_tool("tools/evidence/evidence.py", "seal", "--dir", str(bundle))
            self.assertEqual(seal.returncode, 0, seal.stderr)
            sealed = json.loads(manifest_path.read_text())
            traffic = {check["id"]: check for check in sealed["checks"]}
            if traffic["traffic-imix-arrival"]["verdict"] != "fail":
                self.fail("arrival fail verdict was not propagated")

    def test_clear_refuses_directory_without_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "not-a-bundle"
            directory.mkdir()
            (directory / "keep.txt").write_text("keep")
            result = run_tool(
                "tools/evidence/evidence.py",
                "init",
                "--dir",
                str(directory),
                "--commit",
                "0123456789abcdef0123456789abcdef01234567",
                "--clear",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((directory / "keep.txt").is_file())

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
            write_arrival_evidence(bundle, "traffic-imix-arrival")
            write_arrival_evidence(bundle, "traffic-64b-arrival")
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
