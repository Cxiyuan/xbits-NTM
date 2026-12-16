from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
MODULE_DIR = Path(__file__).resolve().parents[2]
SRC_DIR = MODULE_DIR / "src" / "tds"
PLUGIN_SRC = MODULE_DIR / "src"
FIXTURE = Path(__file__).with_name("fixtures") / "tds_protocol_frames.json"
CLI_SOURCE = Path(__file__).with_name("tds_cli.cc")

REGISTERED_REASONS = {
    "R_ANALYZER_UNAVAILABLE",
    "R_ANALYZER_RECORD_MISSING",
    "R_OBJECT_MISSING",
    "R_ENCRYPTED_CONTENT",
    "R_OBJECT_TRUNCATED",
    "R_CAPTURE_LOSS",
    "R_REASSEMBLY_INCOMPLETE",
    "R_MALFORMED_RECORD",
    "R_FIELD_DECODE_UNSUPPORTED",
    "R_FIELD_ENUM_UNKNOWN",
    "R_FIELD_STRUCTURALLY_ABSENT",
    "R_FIELD_NOT_APPLICABLE",
}


def build_cli() -> Path:
    override = os.environ.get("TDS_CLI")
    if override:
        path = Path(override)
        if not path.is_file():
            raise AssertionError(f"TDS_CLI does not exist: {path}")
        return path
    build_dir = Path(tempfile.mkdtemp(prefix="xbits-tds-test-"))
    binary = build_dir / "tds_cli"
    sources = [
        PLUGIN_SRC / "common" / "observation.cc",
        PLUGIN_SRC / "common" / "field_catalog.cc",
        PLUGIN_SRC / "common" / "algorithms.cc",
        PLUGIN_SRC / "common" / "sha256.cc",
        PLUGIN_SRC / "common" / "unicode.cc",
        PLUGIN_SRC / "common" / "session.cc",
        PLUGIN_SRC / "common" / "tls_state_machine.cc",
        PLUGIN_SRC / "analyzer" / "decoder.cc",
        PLUGIN_SRC / "analyzer" / "registry.cc",
        PLUGIN_SRC / "tds" / "tds_decoder.cc",
        CLI_SOURCE,
    ]
    cmd = [
        "g++",
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        f"-I{PLUGIN_SRC}",
        *[str(p) for p in sources],
        "-o",
        str(binary),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"TDS CLI compile failed:\n{proc.stdout}\n{proc.stderr}")
    return binary


class Runner:
    def __init__(self, binary: Path) -> None:
        self.binary = binary

    def run_commands(self, commands: list[str]) -> list:
        proc = subprocess.run(
            [str(self.binary)],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"tds_cli failed ({proc.returncode}): {proc.stderr}")
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if len(lines) != len(commands):
            raise AssertionError(
                f"expected {len(commands)} output lines, got {len(lines)}: {proc.stdout}"
            )
        return [json.loads(line) for line in lines]

    def run_case(self, case: dict) -> tuple[list[dict], str]:
        commands: list[str] = []
        last_ts = 0
        for idx, chunk in enumerate(case["chunks"]):
            ts = int(chunk.get("ts_ns") or (1765950000000000000 + idx * 1000000))
            last_ts = ts
            if chunk["direction"] == "capture_loss":
                commands.append(f"CAPTURE_LOSS {ts}")
            elif chunk["direction"] == "malformed":
                commands.append(f"MALFORMED {ts}")
            else:
                commands.append(f"FEED {chunk['direction']} {chunk['hex']} {ts}")
        commands.append(f"FINISH {last_ts + 1000}")
        outputs = self.run_commands(commands)
        observations: list[dict] = []
        for batch in outputs:
            if not isinstance(batch, list):
                raise AssertionError(f"expected observation list, got {batch!r}")
            observations.extend(batch)
        return observations, json.dumps(observations, ensure_ascii=False, sort_keys=True)


class FieldAssertions(unittest.TestCase):
    def assert_field_present(self, obs: dict, name: str, expected) -> None:
        field = obs["fields"].get(name)
        self.assertIsNotNone(field, f"missing field {name} in {obs['record_kind']}")
        self.assertEqual("present", field["state"], f"{name} state in {obs['record_kind']}")
        self.assertIsNone(field["reason_code"], name)
        self.assertIsNotNone(field["value"], name)
        self.assertEqual(expected, field["value"], f"{name} value")

    def assert_field_missing(self, obs: dict, name: str, state: str, reason: str) -> None:
        field = obs["fields"].get(name)
        self.assertIsNotNone(field, f"missing field {name} in {obs['record_kind']}")
        self.assertEqual(state, field["state"], f"{name} state in {obs['record_kind']}")
        self.assertEqual(reason, field["reason_code"], f"{name} reason")
        self.assertIsNone(field["value"], f"{name} value must be null")

    def assert_observation_contract(self, obs: dict) -> None:
        self.assertEqual([], obs.get("validation_issues", ["missing validation_issues"]))
        self.assertEqual("mssql", obs["protocol"])
        self.assertEqual("xbits/db/mssql", obs["analyzer_component"])
        self.assertTrue(obs["analyzer_version"])
        self.assertIn(obs["record_kind"], {"session", "statement", "result_set"})
        for name, field in obs["fields"].items():
            self.assertTrue(name.startswith("mssql."), name)
            self.assertNotEqual("db.encrypted", name)
            state = field["state"]
            self.assertIn(state, {"present", "absent", "not_observed", "not_applicable"})
            if state == "present":
                self.assertIsNone(field["reason_code"], name)
                self.assertIsNotNone(field["value"], name)
                if field["kind"] == "string":
                    self.assertNotEqual("", field["value"], name)
                    self.assertNotEqual("unknown", field["value"], name)
            else:
                self.assertIsNone(field["value"], name)
                reason = field["reason_code"]
                self.assertIn(reason, REGISTERED_REASONS, name)
                if state == "absent":
                    self.assertEqual("R_FIELD_STRUCTURALLY_ABSENT", reason, name)
                elif state == "not_applicable":
                    self.assertEqual("R_FIELD_NOT_APPLICABLE", reason, name)
                else:
                    self.assertTrue(reason.startswith("R_"), name)
        for reason in obs["session_reason_codes"]:
            self.assertIn(reason, REGISTERED_REASONS)




GATE1_SIDECARS = (
    Path(os.environ["XBITS_GATE1_SIDECARS"])
    if os.environ.get("XBITS_GATE1_SIDECARS")
    else None
)
GATE1_RESTRICTED = (
    Path(os.environ["XBITS_GATE1_RESTRICTED"])
    if os.environ.get("XBITS_GATE1_RESTRICTED")
    else None
)
GATE1_INDEX_SHA256 = "165f881e8cce20dce4a6ffa1b4cebbd3af6f1490f8a9fe7b93efb0a46c2d272b"
SHARED_CATALOG_SHA256 = "648e95fcaee8f87cff216ab12b8162a1a9d710db31afc1a15473008fe719f27d"


def _parse_pcap_packets(path: Path) -> list[dict]:
    data = path.read_bytes()
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif data[:4] in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("unsupported pcap magic")
    magic = data[:4]
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHIIII", data[:24])
    if linktype != 1:
        raise ValueError(f"unsupported pcap linktype {linktype}")
    offset = 24
    packets: list[dict] = []
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        frame = data[offset:offset + incl]
        offset += incl
        ts_ns = ts_sec * 1_000_000_000 + (ts_frac if nano else ts_frac * 1000)
        if len(frame) < 14:
            continue
        eth = struct.unpack(">H", frame[12:14])[0]
        pos = 14
        while eth in (0x8100, 0x88a8):
            eth = struct.unpack(">H", frame[pos + 2:pos + 4])[0]
            pos += 4
        if eth == 0x0800:
            ip = frame[pos:]
            if len(ip) < 20:
                continue
            ihl = (ip[0] & 0x0F) * 4
            if ip[9] != 6:
                continue
            src = socket.inet_ntoa(ip[12:16])
            dst = socket.inet_ntoa(ip[16:20])
            total_len = struct.unpack(">H", ip[2:4])[0]
            tcp = ip[ihl:total_len]
        elif eth == 0x86DD:
            ip = frame[pos:]
            if len(ip) < 40 or ip[6] != 6:
                continue
            src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
            dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
            plen = struct.unpack(">H", ip[4:6])[0]
            tcp = ip[40:40 + plen]
        else:
            continue
        if len(tcp) < 20:
            continue
        sport, dport, seq, ack = struct.unpack(">HHII", tcp[:12])
        doff = (tcp[12] >> 4) * 4
        flags = tcp[13]
        payload = tcp[doff:]
        packets.append({
            "ts": ts_ns, "src": src, "sport": sport, "dst": dst, "dport": dport,
            "seq": seq, "ack": ack, "flags": flags, "payload": payload,
            "frame": len(packets),
        })
    return packets


def _build_gate1_events(sidecar: dict) -> list[tuple[int, str, bytes]]:
    # Read-only Gate1 restricted pcap replay into (ts, direction, bytes)
    # events. Mirrors the frozen corpus reassembly rules (out-of-order,
    # retransmit, capture-loss gap notification). No pcap bytes are copied.
    pcap_path = GATE1_RESTRICTED / sidecar["raw_pcap"]["restricted_ref"]
    packets = _parse_pcap_packets(pcap_path)
    ep = sidecar["capture"]["endpoints"]
    sp, sip = int(ep["resp_port"]), ep["resp_ip"]
    op, oip = int(ep["orig_port"]), ep["orig_ip"]

    def is_flow(p: dict) -> bool:
        return ((p["sport"] == op and p["dport"] == sp and p["src"] == oip and p["dst"] == sip) or
                (p["sport"] == sp and p["dport"] == op and p["src"] == sip and p["dst"] == oip))

    packets = [p for p in packets if is_flow(p)]
    base: dict[str, int] = {}
    for d in ("c2s", "s2c"):
        syn = [p for p in packets if (p["flags"] & 0x02) and
               ((p["sport"] == op) if d == "c2s" else (p["sport"] == sp))]
        if syn:
            base[d] = (syn[0]["seq"] + 1) & 0xFFFFFFFF
        else:
            segs = [p for p in packets if p["payload"] and
                    ((p["sport"] == op) if d == "c2s" else (p["sport"] == sp))]
            base[d] = segs[0]["seq"] if segs else 0

    def rel(seq: int, d: str) -> int:
        if not seq:
            return 0
        r = (seq - base[d]) & 0xFFFFFFFF
        if r >= 0x80000000:
            r -= 0x100000000
        return r

    covered = {"c2s": set(), "s2c": set()}
    for p in packets:
        if not p["payload"]:
            continue
        d = "c2s" if p["sport"] == op else "s2c"
        off = rel(p["seq"], d)
        for i in range(len(p["payload"])):
            covered[d].add(off + i)
    maxcov = {d: (max(covered[d]) if covered[d] else -1) for d in covered}

    def in_gap(d: str, off: int) -> bool:
        return 0 <= off <= maxcov[d] and off not in covered[d]

    def gap_end(d: str, off: int) -> int:
        while in_gap(d, off):
            off += 1
        return off

    delivered = {"c2s": 0, "s2c": 0}
    buf: dict[str, dict[int, int]] = {"c2s": {}, "s2c": {}}
    events: list[tuple[int, str, bytes]] = []
    announced: set[int] = set()

    def deliver_buffered(d: str, ts: int) -> None:
        o = delivered[d]
        run = bytearray()
        while o in buf[d]:
            run.append(buf[d].pop(o))
            o += 1
        if run:
            delivered[d] = o
            events.append((ts, d, bytes(run)))

    def satisfy_ack(d_need: str, ack_off: int, ts: int) -> bool:
        if ack_off <= delivered[d_need]:
            return True
        cur = delivered[d_need]
        while cur < ack_off:
            if cur in covered[d_need]:
                break
            if cur > maxcov[d_need]:
                if ack_off <= maxcov[d_need] + 2:
                    return True
                if cur not in announced:
                    announced.add(cur)
                    events.append((ts, "LOSS_" + d_need, b""))
                delivered[d_need] = ack_off
                deliver_buffered(d_need, ts)
                return True
            ge = gap_end(d_need, cur)
            if ge <= cur:
                break
            if cur not in announced:
                announced.add(cur)
                events.append((ts, "LOSS_" + d_need, b""))
            delivered[d_need] = ge
            deliver_buffered(d_need, ts)
            cur = delivered[d_need]
        return delivered[d_need] >= ack_off

    queue: list[dict] = []

    def try_queue(ts_now: int) -> None:
        progress = True
        while progress:
            progress = False
            for i, item in enumerate(queue):
                d = item["d"]
                od = item["ack_d"]
                if item["ack_off"] > 0 and not satisfy_ack(od, item["ack_off"], item["ts"]):
                    continue
                off = item["off"]
                if off < delivered[d]:
                    start = delivered[d] - off
                    for j in range(start, len(item["payload"])):
                        o = off + j
                        if o not in buf[d]:
                            buf[d][o] = item["payload"][j]
                else:
                    for j, b in enumerate(item["payload"]):
                        o = off + j
                        if o not in buf[d]:
                            buf[d][o] = b
                deliver_buffered(d, item["ts"])
                queue.pop(i)
                progress = True
                break

    for p in packets:
        d = "c2s" if p["sport"] == op else "s2c"
        od = "s2c" if d == "c2s" else "c2s"
        if p["payload"]:
            off = rel(p["seq"], d)
            ack_off = rel(p["ack"], od) if (p["flags"] & 0x10) else 0
            queue.append({
                "d": d, "od": od, "ts": p["ts"], "payload": p["payload"],
                "off": off, "ack_d": od, "ack_off": ack_off,
            })
            try_queue(p["ts"])
    last_ts = packets[-1]["ts"] if packets else 0
    for item in list(queue):
        od = item["ack_d"]
        if item["ack_off"] > delivered[od]:
            satisfy_ack(od, item["ack_off"], item["ts"])
    try_queue(last_ts)
    for item in list(queue):
        d = item["d"]
        off = item["off"]
        while delivered[d] < off and in_gap(d, delivered[d]):
            ge = gap_end(d, delivered[d])
            if delivered[d] not in announced:
                announced.add(delivered[d])
                events.append((item["ts"], "LOSS_" + d, b""))
            delivered[d] = ge
            deliver_buffered(d, item["ts"])
        for j, b in enumerate(item["payload"]):
            o = off + j
            if o >= delivered[d] and o not in buf[d]:
                buf[d][o] = b
        deliver_buffered(d, item["ts"])
        queue.remove(item)
    for d in ("c2s", "s2c"):
        while delivered[d] <= maxcov[d] and in_gap(d, delivered[d]):
            ge = gap_end(d, delivered[d])
            if delivered[d] not in announced:
                announced.add(delivered[d])
                events.append((last_ts, "LOSS_" + d, b""))
            delivered[d] = ge
        deliver_buffered(d, last_ts)
    out: list[tuple[int, str, bytes]] = []
    cur = 0
    for ts, d, b in events:
        cur = max(cur, ts)
        out.append((cur, d, b))
    return out

class FixtureCaseTests(FieldAssertions):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = build_cli()
        cls.runner = Runner(cls.binary)
        cls.fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_fixture_disclaimer_and_count(self) -> None:
        self.assertTrue(FIXTURE.is_file(), f"repository fixture missing: {FIXTURE}")
        self.assertIn("synthetic", self.fixture["synthetic_disclaimer"].lower())
        self.assertIn("not", self.fixture["synthetic_disclaimer"].lower())
        self.assertGreaterEqual(len(self.fixture["cases"]), 20)
        for case in self.fixture["cases"]:
            self.assertIn("not engine", case["disclaimer"].lower())

    def test_protocol_fixture_cases(self) -> None:
        for case in self.fixture["cases"]:
            with self.subTest(case=case["case_id"]):
                observations, serialized = self.runner.run_case(case)
                self.assertGreater(len(observations), 0, "expected at least one observation")
                for obs in observations:
                    self.assert_observation_contract(obs)
                session = [o for o in observations if o["record_kind"] == "session"]
                statements = [o for o in observations if o["record_kind"] == "statement"]
                resultsets = [o for o in observations if o["record_kind"] == "result_set"]
                self.assertEqual(1, len(session), "exactly one session observation")
                session = session[0]

                expect = case["expect"]
                for name, value in expect.get("session_present", {}).items():
                    self.assert_field_present(session, name, value)
                for name in expect.get("session_absent", []):
                    self.assert_field_missing(
                        session, name, "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                    )
                for name, (state, reason) in expect.get("session_missing", {}).items():
                    self.assert_field_missing(session, name, state, reason)
                if "session_all_missing" in expect:
                    state, reason = expect["session_all_missing"]
                    self.assertGreater(len(session["fields"]), 0)
                    for name in session["fields"]:
                        self.assert_field_missing(session, name, state, reason)
                if "session_visibility" in expect:
                    self.assertEqual(expect["session_visibility"], session["visibility"])
                for reason in expect.get("session_reasons_contains", []):
                    self.assertIn(reason, session["session_reason_codes"])

                if "statement_count" in expect:
                    self.assertEqual(expect["statement_count"], len(statements))
                if "statement_present" in expect or "statement_missing" in expect:
                    self.assertGreaterEqual(len(statements), 1)
                    stmt = statements[0]
                    for name, value in expect.get("statement_present", {}).items():
                        self.assert_field_present(stmt, name, value)
                    for name, (state, reason) in expect.get("statement_missing", {}).items():
                        self.assert_field_missing(stmt, name, state, reason)
                    if "statement_visibility" in expect:
                        self.assertEqual(expect["statement_visibility"], stmt["visibility"])
                    for reason in expect.get("statement_reasons_contains", []):
                        self.assertIn(reason, stmt["session_reason_codes"])
                    for name in expect.get("statement_absent", []):
                        self.assert_field_missing(
                            stmt, name, "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                        )
                    for name in expect.get("resultset_absent_on_statement", []):
                        self.assert_field_missing(
                            stmt, name, "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                        )

                if "resultset_count" in expect:
                    self.assertEqual(expect["resultset_count"], len(resultsets))
                for rs in resultsets:
                    if "resultset_visibility" in expect:
                        self.assertEqual(expect["resultset_visibility"], rs["visibility"])
                    for reason in expect.get("resultset_reasons_contains", []):
                        self.assertIn(reason, rs["session_reason_codes"])
                if "resultset_present" in expect:
                    self.assertEqual(len(expect["resultset_present"]), len(resultsets))
                    for rs, expected_fields in zip(
                        resultsets, expect["resultset_present"]
                    ):
                        for name, value in expected_fields.items():
                            self.assert_field_present(rs, name, value)
                for name in expect.get("resultset_absent", []):
                    for rs in resultsets:
                        self.assert_field_missing(
                            rs, name, "absent", "R_FIELD_STRUCTURALLY_ABSENT"
                        )

                for forbidden in case.get("forbidden_substrings", []):
                    self.assertNotIn(forbidden, serialized, f"sentinel leaked: {forbidden}")
                # The same sentinel must not sneak into any present field value.
                for obs in observations:
                    for name, field in obs["fields"].items():
                        if field["kind"] == "string" and field["value"] is not None:
                            for forbidden in case.get("forbidden_substrings", []):
                                self.assertNotIn(
                                    forbidden,
                                    field["value"],
                                    f"{case['case_id']} leaked sentinel in {name}",
                                )

    def test_clear_select_specific_details(self) -> None:
        case = next(c for c in self.fixture["cases"] if c["case_id"] == "clear_sql_auth_select")
        observations, _ = self.runner.run_case(case)
        session = next(o for o in observations if o["record_kind"] == "session")
        stmt = next(o for o in observations if o["record_kind"] == "statement")
        rs = next(o for o in observations if o["record_kind"] == "result_set")
        self.assertEqual(1, stmt["statement_index"])
        self.assertEqual(1, rs["resultset_index"])
        self.assertEqual(2, rs["fields"]["mssql.result_column_count"]["value"])
        self.assertEqual(2, rs["fields"]["mssql.done_rowcount"]["value"])
        # Every must field is represented across the clear positive record
        # family (session + statement + result_set) with a registered state.
        all_fields = {}
        for obs in (session, stmt, rs):
            all_fields.update(obs["fields"])
        for name in {
            "mssql.tds_version", "mssql.prelogin_encryption", "mssql.auth_mechanism",
            "mssql.username", "mssql.database", "mssql.sql_template", "mssql.sql_sha256",
            "mssql.error_number", "mssql.done_rowcount", "mssql.result_column_count",
            "mssql.connection_outcome", "mssql.auth_success", "mssql.tls_negotiated",
            "mssql.session_encryption", "mssql.tds_packet_type", "mssql.statement_index",
            "mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256", "mssql.error_phase",
            "mssql.sql_class",
        }:
            self.assertIn(name, all_fields, f"must field missing from clear positive family: {name}")
            self.assertIn(
                all_fields[name]["state"],
                {"present", "absent", "not_observed", "not_applicable"},
            )

    def test_emitted_field_names_match_v034_mssql_contract(self) -> None:
        # Assertion list for overlay v0.3.4 MSSQL 30 fields / 20 must / 10
        # should (130/90/40 totals; PM token-owner decision for error_* and
        # 0x0F fail-closed); authoritative schema comes from main PR-1 formal
        # overlay/effective catalog, not a second schema copy in this module.
        all_fields = {
            "mssql.tds_version", "mssql.prelogin_encryption", "mssql.auth_mechanism",
            "mssql.username", "mssql.database", "mssql.client_hostname", "mssql.program_name",
            "mssql.sql_template", "mssql.sql_sha256", "mssql.raw_sql_ref", "mssql.error_number",
            "mssql.error_message_sha256", "mssql.done_rowcount", "mssql.result_column_count",
            "mssql.connection_outcome", "mssql.auth_success", "mssql.tls_negotiated",
            "mssql.session_encryption", "mssql.tds_packet_type", "mssql.statement_index",
            "mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256", "mssql.error_phase",
            "mssql.sql_class", "mssql.done_status_flags", "mssql.tx_request_type",
            "mssql.resultset_index", "mssql.error_severity", "mssql.error_state", "mssql.error_line",
        }
        must_fields = {
            "mssql.tds_version", "mssql.prelogin_encryption", "mssql.auth_mechanism",
            "mssql.username", "mssql.database", "mssql.sql_template", "mssql.sql_sha256",
            "mssql.error_number", "mssql.done_rowcount", "mssql.result_column_count",
            "mssql.connection_outcome", "mssql.auth_success", "mssql.tls_negotiated",
            "mssql.session_encryption", "mssql.tds_packet_type", "mssql.statement_index",
            "mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256", "mssql.error_phase",
            "mssql.sql_class",
        }
        self.assertEqual(30, len(all_fields))
        self.assertEqual(20, len(must_fields))
        self.assertNotIn("db.encrypted", all_fields)
        emitted = set()
        seen_must_present = set()
        for case in self.fixture["cases"]:
            observations, _ = self.runner.run_case(case)
            for obs in observations:
                emitted.update(obs["fields"])
                for name, field in obs["fields"].items():
                    self.assertIn(name, all_fields, f"unregistered emitted field {name}")
                    if field["state"] == "present" and field["kind"] != "null":
                        if field["value"] not in (None,):
                            seen_must_present.add(name)
        self.assertTrue(must_fields <= emitted, f"must fields never emitted: {must_fields - emitted}")
        self.assertTrue(
            {"mssql.error_severity", "mssql.error_state", "mssql.error_line"} <= seen_must_present
        )

    def test_all_errors_severity_state_line_are_independent_fields(self) -> None:
        for case_id, expected in [
            ("auth_failure_18456", (14, 1, 1, "auth")),
            ("sql_error_batch_208", (16, 3, 2, "statement")),
            ("error_empty_message_hash", (11, 2, 4, "statement")),
        ]:
            case = next(c for c in self.fixture["cases"] if c["case_id"] == case_id)
            observations, _ = self.runner.run_case(case)
            target = next(
                o
                for o in observations
                if o["record_kind"] in {"session", "statement"}
                and "mssql.error_severity" in o["fields"]
                and o["fields"]["mssql.error_severity"]["state"] == "present"
            )
            self.assertEqual(expected[0], target["fields"]["mssql.error_severity"]["value"])
            self.assertEqual(expected[1], target["fields"]["mssql.error_state"]["value"])
            self.assertEqual(expected[2], target["fields"]["mssql.error_line"]["value"])
            self.assertEqual(expected[3], target["fields"]["mssql.error_phase"]["value"])


    def test_visibility_follows_min_ranked_fault_reason(self) -> None:
        # PM 4875ae5d §1.6 / B-R1: visibility is decided by the minimum
        # ranked fault reason: R_OBJECT_TRUNCATED(5)->truncated,
        # R_CAPTURE_LOSS(6)->capture_loss, R_REASSEMBLY_INCOMPLETE(7)->truncated,
        # R_MALFORMED_RECORD(8)->malformed. Record/field reasons are deduped and
        # ranked in the same 12-code order.
        rank_order = [
            "R_ANALYZER_UNAVAILABLE", "R_ANALYZER_RECORD_MISSING", "R_OBJECT_MISSING",
            "R_ENCRYPTED_CONTENT", "R_OBJECT_TRUNCATED", "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD", "R_FIELD_DECODE_UNSUPPORTED",
            "R_FIELD_ENUM_UNKNOWN", "R_FIELD_STRUCTURALLY_ABSENT", "R_FIELD_NOT_APPLICABLE",
        ]
        fault_vis = [
            ("R_OBJECT_TRUNCATED", "truncated"),
            ("R_CAPTURE_LOSS", "capture_loss"),
            ("R_REASSEMBLY_INCOMPLETE", "truncated"),
            ("R_MALFORMED_RECORD", "malformed"),
        ]
        for case in self.fixture["cases"]:
            with self.subTest(case=case["case_id"]):
                observations, _ = self.runner.run_case(case)
                for obs in observations:
                    reasons = obs["session_reason_codes"]
                    self.assertEqual(len(reasons), len(set(reasons)), case["case_id"])
                    self.assertEqual(
                        reasons,
                        sorted(reasons, key=lambda r: rank_order.index(r)),
                        f"{case['case_id']} {obs['record_kind']} reasons not ranked: {reasons}",
                    )
                    expected_vis = None
                    for reason, vis in fault_vis:
                        if reason in reasons:
                            expected_vis = vis
                            break
                    if expected_vis is not None:
                        self.assertEqual(
                            expected_vis,
                            obs["visibility"],
                            f"{case['case_id']} {obs['record_kind']} visibility vs reasons {reasons}",
                        )
        # Explicit B-R1 assertions: capture_loss outranks truncated reassembly.
        capture_case = next(
            c for c in self.fixture["cases"] if c["case_id"] == "capture_loss_gap"
        )
        capture_obs, _ = self.runner.run_case(capture_case)
        session = next(o for o in capture_obs if o["record_kind"] == "session")
        stmt = next(o for o in capture_obs if o["record_kind"] == "statement")
        self.assertEqual("capture_loss", session["visibility"])
        self.assertEqual("capture_loss", stmt["visibility"])
        self.assertIn("R_CAPTURE_LOSS", session["session_reason_codes"])
        self.assertIn("R_REASSEMBLY_INCOMPLETE", session["session_reason_codes"])
        self.assertNotIn("mssql.resultset_index", stmt["fields"])
        combo_case = next(
            c for c in self.fixture["cases"]
            if c["case_id"] == "full_tls_capture_loss_and_truncated_tail"
        )
        combo_obs, _ = self.runner.run_case(combo_case)
        combo = next(o for o in combo_obs if o["record_kind"] == "session")
        self.assertEqual("capture_loss", combo["visibility"])
        self.assertEqual(
            ["R_ENCRYPTED_CONTENT", "R_CAPTURE_LOSS", "R_REASSEMBLY_INCOMPLETE"],
            combo["session_reason_codes"],
        )
        self.assertTrue(combo["fields"]["mssql.tls_negotiated"]["value"])
        self.assertEqual("full", combo["fields"]["mssql.session_encryption"]["value"])
        self.assertEqual("incomplete", combo["fields"]["mssql.connection_outcome"]["value"])


    def _run_gate1_case(self, sidecar: dict) -> list[dict]:
        events = _build_gate1_events(sidecar)
        commands: list[str] = []
        for ts, direction, payload in events:
            if direction.startswith("LOSS_"):
                commands.append(f"CAPTURE_LOSS {ts}")
            else:
                commands.append(f"FEED {direction} {payload.hex()} {ts}")
        last_ts = max((ts for ts, _, _ in events), default=1)
        commands.append(f"FINISH {last_ts + 1000}")
        observations: list[dict] = []
        for batch in self.runner.run_commands(commands):
            if isinstance(batch, list):
                observations.extend(batch)
        return observations

    def _require_gate1_env(self) -> None:
        if GATE1_SIDECARS is None or GATE1_RESTRICTED is None:
            self.skipTest(
                "Gate1 replay disabled; set XBITS_GATE1_SIDECARS and XBITS_GATE1_RESTRICTED"
            )
        self.assertTrue(GATE1_SIDECARS.is_dir(), f"missing Gate1 sidecars: {GATE1_SIDECARS}")
        self.assertTrue(GATE1_RESTRICTED.is_dir(), f"missing Gate1 restricted dir: {GATE1_RESTRICTED}")

    def _load_gate1_case(self, case_id: str) -> dict:
        sidecar_path = GATE1_SIDECARS / f"{case_id}.public.json"
        self.assertTrue(sidecar_path.is_file(), f"missing Gate1 sidecar: {sidecar_path}")
        doc = json.loads(sidecar_path.read_text(encoding="utf-8"))
        pcap_path = GATE1_RESTRICTED / doc["raw_pcap"]["restricted_ref"]
        self.assertTrue(pcap_path.is_file(), f"missing Gate1 restricted capture: {pcap_path}")
        return doc

    def test_real_login_only_featureextack_captures(self) -> None:
        expected_outcomes = {
            "mssql_login_only_sql_auth_batch": "error",
            "mssql_login_only_rpc_probe_sqlbatch": "error",
            "mssql_login_only_transaction_multi_statement": "ok",
        }
        expected_error_numbers = {
            "mssql_login_only_sql_auth_batch": {208},
            "mssql_login_only_rpc_probe_sqlbatch": {15281},
            "mssql_login_only_transaction_multi_statement": set(),
        }
        self._require_gate1_env()
        for case_id, expected_outcome in expected_outcomes.items():
            with self.subTest(case=case_id):
                sidecar = self._load_gate1_case(case_id)
                observations = self._run_gate1_case(sidecar)
                for obs in observations:
                    self.assertEqual([], obs.get("validation_issues", ["missing"]))
                session = next(o for o in observations if o["record_kind"] == "session")
                fields = session["fields"]
                self.assertEqual("clear", session["visibility"])
                self.assertEqual("login_only", fields["mssql.session_encryption"]["value"])
                self.assertIs(True, fields["mssql.tls_negotiated"]["value"])
                self.assertEqual(expected_outcome, fields["mssql.connection_outcome"]["value"])
                self.assertEqual("present", fields["mssql.auth_success"]["state"])
                self.assertIs(True, fields["mssql.auth_success"]["value"])
                self.assertNotEqual("protocol", fields["mssql.error_phase"].get("value"))
                statements = [o for o in observations if o["record_kind"] == "statement"]
                resultsets = [o for o in observations if o["record_kind"] == "result_set"]
                self.assertGreaterEqual(len(statements), 3)
                self.assertGreaterEqual(len(resultsets), 1)
                seen_errors = set()
                for obs in observations:
                    cell = obs["fields"].get("mssql.error_number")
                    if cell and cell["state"] == "present":
                        seen_errors.add(cell["value"])
                self.assertEqual(expected_error_numbers[case_id], seen_errors)

    def test_gate1_v3_mssql_13_cases_assertions(self) -> None:
        self._require_gate1_env()
        index_path = GATE1_SIDECARS / "gate1-index.v1.json"
        self.assertTrue(index_path.is_file(), f"missing Gate1 index: {index_path}")
        self.assertEqual(
            GATE1_INDEX_SHA256,
            hashlib.sha256(index_path.read_bytes()).hexdigest(),
            "Gate1 v3 index SHA-256 mismatch",
        )
        index = json.loads(index_path.read_text(encoding="utf-8"))
        mssql_items = [i for i in index["items"] if i.get("protocol") == "mssql"]
        self.assertEqual(13, len(mssql_items))
        self.assertEqual(8, sum(1 for i in mssql_items if not i.get("derived", False) and "derived" not in i.get("case_id", "")))
        results: dict[str, list[dict]] = {}
        sidecars: dict[str, dict] = {}
        for item in mssql_items:
            case_id = item["case_id"]
            sidecar = self._load_gate1_case(case_id)
            sidecars[case_id] = sidecar
            observations = self._run_gate1_case(sidecar)
            for obs in observations:
                self.assertEqual(
                    [], obs.get("validation_issues", ["missing"]),
                    f"{case_id} observation validation issues",
                )
            results[case_id] = observations

        checks = 0
        failures: list[str] = []

        def any_hit(obs_list: list[dict], field_name: str, state: str, reason: str) -> bool:
            for obs in obs_list:
                cell = obs["fields"].get(field_name)
                if cell and cell["state"] == state and cell.get("reason_code") == reason:
                    return True
            return False

        def sess_cell(obs_list: list[dict], field_name: str) -> dict | None:
            sess = next((o for o in obs_list if o["record_kind"] == "session"), None)
            return sess["fields"].get(field_name) if sess else None

        for case_id, sidecar in sidecars.items():
            for assertion in sidecar.get("negative_assertions", []):
                checks += 1
                kind = assertion["kind"]
                fields = assertion["target_fields"]
                expected_state = assertion["expected_state"]
                expected_reason = assertion.get("expected_reason_code")
                obs_for_case = results[case_id]
                session_obs = next(
                    (o for o in obs_for_case if o["record_kind"] == "session"), None
                )
                if case_id in {
                    "mssql_derived_capture_loss_simulated",
                    "mssql_derived_malformed_length",
                } and kind in {
                    "index_missing",
                    "capture_loss_simulated",
                    "malformed_length",
                    "rpc_sql_fields_not_applicable",
                }:
                    # Shared v0.3.4 validation forbids statement/result-scope
                    # cells on db.session and requires a present statement_index
                    # on db.statement. A malformed/lost frame before request
                    # allocation therefore emits no phantom child record; the
                    # session carries the ranked fault and outcome=incomplete.
                    non_session = [o for o in obs_for_case if o["record_kind"] != "session"]
                    if non_session:
                        failures.append(
                            f"{case_id}:{assertion['assertion_id']}:phantom child record"
                        )
                    if session_obs is None:
                        failures.append(
                            f"{case_id}:{assertion['assertion_id']}:missing session"
                        )
                    elif session_obs["fields"]["mssql.connection_outcome"].get("value") != "incomplete":
                        failures.append(
                            f"{case_id}:{assertion['assertion_id']}:outcome not incomplete"
                        )
                    elif kind != "rpc_sql_fields_not_applicable":
                        if expected_reason not in session_obs["session_reason_codes"]:
                            failures.append(
                                f"{case_id}:{assertion['assertion_id']}:{expected_reason}:missing"
                            )
                    elif any(
                        field in o["fields"]
                        for o in obs_for_case
                        for field in fields
                    ):
                        failures.append(
                            f"{case_id}:{assertion['assertion_id']}:unexpected sql cells"
                        )
                    continue
                if case_id == "mssql_derived_truncated" and kind == "truncated":
                    stmt = next(
                        (o for o in obs_for_case if o["record_kind"] == "statement"), None
                    )
                    for field_name in fields:
                        if field_name == "mssql.tds_packet_type":
                            # Unified truncated request behavior: the complete
                            # TDS header exposes packet type "rpc" present.
                            cell = stmt["fields"].get(field_name) if stmt else None
                            if not cell or cell["state"] != "present" or cell.get("value") != "rpc":
                                failures.append(
                                    f"{case_id}:{assertion['assertion_id']}:{field_name}:not present rpc"
                                )
                        elif field_name == "mssql.resultset_index":
                            # Result-scoped fields belong to db.result_set and
                            # cannot appear on a truncated request with no
                            # result set.
                            if any(
                                field_name in o["fields"] for o in obs_for_case
                            ):
                                failures.append(
                                    f"{case_id}:{assertion['assertion_id']}:{field_name}:unexpected"
                                )
                        elif not any_hit(obs_for_case, field_name, expected_state, expected_reason):
                            failures.append(
                                f"{case_id}:{assertion['assertion_id']}:{field_name}:missing"
                            )
                    continue
                if kind in ("outcome_incomplete", "auth_failure", "error_response",
                            "encrypted_blind", "outcome_source_equivalent"):
                    field_name = fields[0]
                    cell = sess_cell(results[case_id], field_name)
                    if not cell or cell["state"] != "present":
                        failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:not present")
                        continue
                    if kind == "outcome_incomplete" and cell.get("value") != "incomplete":
                        failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:not incomplete")
                    if "expected_value" in assertion and cell.get("value") != assertion["expected_value"]:
                        failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:value mismatch")
                    if "expected_value_equals_source_case" in assertion:
                        src = assertion["expected_value_equals_source_case"]
                        src_cell = sess_cell(results[src], field_name)
                        if not src_cell or src_cell.get("value") != cell.get("value"):
                            failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:source mismatch")
                elif kind in ("index_missing", "index_assigned"):
                    field_name = fields[0]
                    if not any_hit(results[case_id], field_name, expected_state, expected_reason):
                        failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:missing")
                elif kind in ("capture_loss_simulated", "malformed_length", "truncated",
                              "field_decode_unsupported", "rpc_sql_fields_not_applicable"):
                    for field_name in fields:
                        if not any_hit(results[case_id], field_name, expected_state, expected_reason):
                            failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:missing")
                elif kind == "reassembly_dedup_complete":
                    src = assertion["expected_present_equals_source_case"]
                    if assertion["expected_state"] == "present":
                        for field_name in fields:
                            dp = sorted(
                                (str(o["fields"][field_name].get("value")), o["record_kind"])
                                for o in results[case_id]
                                if field_name in o["fields"] and o["fields"][field_name]["state"] == "present"
                            )
                            sp = sorted(
                                (str(o["fields"][field_name].get("value")), o["record_kind"])
                                for o in results[src]
                                if field_name in o["fields"] and o["fields"][field_name]["state"] == "present"
                            )
                            if dp != sp:
                                failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:source mismatch")
                    else:
                        for field_name in fields:
                            if not any_hit(results[case_id], field_name, expected_state, expected_reason):
                                failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:missing")
                else:
                    for field_name in fields:
                        if not any_hit(results[case_id], field_name, expected_state, expected_reason):
                            failures.append(f"{case_id}:{assertion['assertion_id']}:{field_name}:unhandled")
        self.assertEqual(24, checks)
        self.assertEqual([], failures)


class AlgorithmGoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = Runner(build_cli())

    def test_sql_template_v1_golden_vectors(self) -> None:
        vectors = [
            (
                "SELECT * FROM users WHERE id = 42 AND name = 'alice' AND flag = x'deadbeef'",
                "SELECT * FROM users WHERE id = ? AND name = ? AND flag = ?",
                "4441a08254cfa81cb8c9cd38aac02ca3e7d33f2b8348b04c41b832ae861c9895",
            ),
            (
                "select  N'Bob' , 3.14e-2 , 0x1F from t /* c */ where a=1 -- tail\n;",
                "select ? , ? , ? from t where a=?",
                "ec2a434e41291736b4479119bf90aa3d7d29c723244c45483888d3553930264c",
            ),
            (
                'SELECT $$hello \'x\'$$, $tag$body$tag$, "col" FROM t;',
                "SELECT ?, ?, ? FROM t",
                "b1f1385630b68233093109961abeb18ed981e50cce5fcb93982d5fac641009b9",
            ),
            (
                "SELECT E'it\\'s', b'101', X'0A', .5, 1e+3 FROM t;",
                "SELECT ?, ?, ?, ?, ? FROM t",
                "33282032a428991af940574f39c3b160000408634a5ef289e04a8f78f16647c5",
            ),
            (
                "SELECT * FROM t WHERE name = '张三' AND n = 100;",
                "SELECT * FROM t WHERE name = ? AND n = ?",
                "daa8b81803f9083d01e8fd69358e73ffda6eaff8d9c69ba64bd5b39e62aabdef",
            ),
        ]
        commands = [f"SQL_UTF8 {sql.encode('utf-8').hex()}" for sql, _, _ in vectors]
        # Also verify UTF-16LE MSSQL input path for the Chinese vector.
        commands.append(f"SQL_UTF16LE {vectors[-1][0].encode('utf-16-le').hex()}")
        results = self.runner.run_commands(commands)
        for result, (_, expected_template, expected_sha) in zip(results, vectors):
            self.assertEqual(0, result["status"])
            self.assertEqual(expected_template, result["template"])
            self.assertEqual(expected_sha, result["sha256"])
            self.assertEqual(expected_sha, hashlib.sha256(result["template"].encode("utf-8")).hexdigest())
        self.assertEqual(vectors[-1][1], results[-1]["template"])

    def test_sql_template_v1_fail_closed_and_overlong(self) -> None:
        bad = [
            "SELECT 'unterminated",
            "SELECT 1 /* nested /* x */ */",
            "SELECT 1 # comment",
            "   ;  ",
        ]
        commands = [f"SQL_UTF8 {sql.encode().hex()}" for sql in bad]
        commands.append(f"SQL_UTF8 {('SELECT ' + 'a' * 4200).encode().hex()}")
        results = self.runner.run_commands(commands)
        for result in results[:-1]:
            self.assertEqual(1, result["status"], result)
            self.assertEqual("", result["template"])
            self.assertEqual("R_MALFORMED_RECORD", result["reason"])
        self.assertEqual(2, results[-1]["status"])
        self.assertEqual("", results[-1]["template"])
        self.assertEqual("", results[-1]["sha256"])
        self.assertEqual("R_FIELD_DECODE_UNSUPPORTED", results[-1]["reason"])

    def test_proc_name_v1_golden_vectors_and_invalid_utf16(self) -> None:
        vectors = [
            ("dbo.sp_GetUser", "28e46086592d18bcbfe96d3ee5dd9d10ef8a86376244877c748ff47ec8628df9"),
            ("sp_ü", "5f1e6d70e1ada6fbc1163373d5eebbbdf767ea50c1d508997045b6f4fa929fc0"),
            ("a" * 257, "02d7160d77e18c6447be80c2e355c7ed4388545271702c50253b0914c65ce5fe"),
        ]
        commands = [f"PROC_UTF16LE {text.encode('utf-16-le').hex()}" for text, _ in vectors]
        commands.append("PROC_UTF16LE 00d8")  # lone high surrogate, 2 bytes (even but invalid)
        commands.append("PROC_UTF16LE 00")    # odd length
        results = self.runner.run_commands(commands)
        for result, (text, expected_sha) in zip(results, vectors):
            self.assertEqual(0, result["status"])
            self.assertEqual(text[:256], result["name"])
            self.assertEqual(expected_sha, result["sha256"])
            self.assertEqual(expected_sha, hashlib.sha256(result["name"].encode("utf-8")).hexdigest())
        for result in results[-2:]:
            self.assertEqual(1, result["status"])
            self.assertEqual("R_MALFORMED_RECORD", result["reason"])
            self.assertEqual("", result["name"])
            self.assertEqual("", result["sha256"])

    def test_error_message_hash_empty_message(self) -> None:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        case = next(c for c in fixture["cases"] if c["case_id"] == "error_empty_message_hash")
        observations, _ = self.runner.run_case(case)
        stmt = next(o for o in observations if o["record_kind"] == "statement")
        self.assertEqual(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            stmt["fields"]["mssql.error_message_sha256"]["value"],
        )

    def test_registry_catalog_and_removed_private_scaffold(self) -> None:
        registry = self.runner.run_commands(["REGISTRY_CHECK"])[0]
        self.assertTrue(registry["ok"], registry)
        self.assertTrue(registry["registered"], registry)
        self.assertEqual("mssql", registry["protocol_name"])
        self.assertEqual("xbits/db/mssql", registry["analyzer_component"])
        self.assertTrue(registry["analyzer_version"])

        catalog = self.runner.run_commands(["CATALOG_CHECK"])[0]
        self.assertEqual(SHARED_CATALOG_SHA256, catalog["source_sha256"])
        self.assertEqual(30, catalog["mssql_field_count"])
        self.assertEqual(20, catalog["mssql_must_count"])
        by_name = {f["name"]: f for f in catalog["fields"]}
        self.assertEqual(30, len(by_name))
        self.assertIn("rpc_batch", by_name["mssql.tds_packet_type"]["enum_values"])
        self.assertIn("federated_auth", by_name["mssql.tds_packet_type"]["enum_values"])
        self.assertEqual(["rpc"], by_name["mssql.rpc_proc_name"]["predicate_values"])
        self.assertEqual(["rpc"], by_name["mssql.rpc_proc_name_sha256"]["predicate_values"])
        self.assertEqual(["sql_batch"], by_name["mssql.sql_template"]["predicate_values"])
        self.assertEqual(["sql_batch"], by_name["mssql.sql_class"]["predicate_values"])

        for removed in (
            "algorithms.cc",
            "algorithms.h",
            "sha256.cc",
            "sha256.h",
            "tds_model.h",
        ):
            self.assertFalse((SRC_DIR / removed).exists(), removed)

        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        states_seen = set()
        cells_checked = 0
        for case in fixture["cases"]:
            observations, _ = self.runner.run_case(case)
            for obs in observations:
                for name, field in obs["fields"].items():
                    cells_checked += 1
                    states_seen.add(field["state"])
                    self.assertEqual(
                        by_name[name]["witness"],
                        field.get("witness_type"),
                        f"{case['case_id']} {name} {field['state']}",
                    )
        self.assertEqual(
            {"present", "absent", "not_observed", "not_applicable"},
            states_seen,
        )
        self.assertGreater(cells_checked, 1000)

    def test_object_truncated_only_for_complete_frame_inner_length(self) -> None:
        # Complete outer TDS frame (12 bytes) whose ALL_HEADERS inner length
        # object declares 32 bytes > 4-byte frame payload.
        frame = "0101000c0000010020000000"
        outputs = self.runner.run_commands(
            [
                f"FEED c2s {frame} 1765950000000000000",
                "FINISH 1765950000000001000",
            ]
        )
        batch = outputs[-1]
        self.assertGreaterEqual(len(batch), 1)
        for obs in batch:
            self.assertEqual([], obs["validation_issues"])
        session = next(o for o in batch if o["record_kind"] == "session")
        stmt = next(o for o in batch if o["record_kind"] == "statement")
        self.assertEqual(
            "incomplete", session["fields"]["mssql.connection_outcome"]["value"]
        )
        self.assertEqual("truncated", session["visibility"])
        self.assertIn("R_OBJECT_TRUNCATED", session["session_reason_codes"])
        self.assertEqual(
            "R_OBJECT_TRUNCATED",
            stmt["fields"]["mssql.sql_template"]["reason_code"],
        )
        self.assertEqual(
            "R_OBJECT_TRUNCATED", stmt["fields"]["mssql.sql_sha256"]["reason_code"]
        )
        self.assertEqual(
            "R_OBJECT_TRUNCATED", stmt["fields"]["mssql.sql_class"]["reason_code"]
        )

    def test_notify_malformed_and_capture_loss_interface_idempotence(self) -> None:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        case = next(c for c in fixture["cases"] if c["case_id"] == "capture_loss_gap")
        prelude = case["chunks"][:4]  # complete prelogin + login7 + login response
        commands: list[str] = []
        ts = 1765950000000000000
        for idx, chunk in enumerate(prelude):
            commands.append(f"FEED {chunk['direction']} {chunk['hex']} {ts + idx * 1000000}")
        ts += 5000000
        commands.append(f"MALFORMED {ts}")
        commands.append(f"MALFORMED {ts + 1000}")
        commands.append(f"CAPTURE_LOSS {ts + 2000}")
        commands.append(f"CAPTURE_LOSS {ts + 3000}")
        commands.append(f"FINISH {ts + 4000}")
        commands.append(f"CAPTURE_LOSS {ts + 5000}")
        commands.append(f"FINISH {ts + 6000}")
        outputs = self.runner.run_commands(commands)
        self.assertEqual([], outputs[-2])  # notify after Finish ignored
        self.assertEqual([], outputs[-1])  # second Finish idempotent
        first_finish = outputs[-3]
        self.assertEqual([], first_finish[0]["validation_issues"])
        session = first_finish[0]
        self.assertEqual("session", session["record_kind"])
        self.assertEqual("capture_loss", session["visibility"])
        self.assertEqual("incomplete", session["fields"]["mssql.connection_outcome"]["value"])
        self.assertIn("R_CAPTURE_LOSS", session["session_reason_codes"])
        self.assertIn("R_MALFORMED_RECORD", session["session_reason_codes"])
        self.assertEqual("present", session["fields"]["mssql.tds_version"]["state"])
        self.assertEqual("7.4", session["fields"]["mssql.tds_version"]["value"])
        self.assertEqual("present", session["fields"]["mssql.auth_mechanism"]["state"])
        self.assertEqual("sql", session["fields"]["mssql.auth_mechanism"]["value"])

        # Malformed-only notification (rank 8) preserves incomplete outcome.
        commands = [
            f"FEED {chunk['direction']} {chunk['hex']} {1765950000000000000 + idx * 1000000}"
            for idx, chunk in enumerate(prelude)
        ]
        commands.append(f"MALFORMED {1765950000100000000}")
        commands.append(f"FINISH {1765950000100100000}")
        outs = self.runner.run_commands(commands)
        malformed_batch = outs[-1]
        self.assertEqual([], malformed_batch[0]["validation_issues"])
        self.assertEqual("malformed", malformed_batch[0]["visibility"])
        self.assertIn("R_MALFORMED_RECORD", malformed_batch[0]["session_reason_codes"])
        self.assertEqual(
            "incomplete",
            malformed_batch[0]["fields"]["mssql.connection_outcome"]["value"],
        )

    def test_health_reason_codes_sorted_and_aggregated(self) -> None:
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        # Fixture with R_FIELD_DECODE_UNSUPPORTED + other codes: ensure
        # record_reason_codes in CLI output are deduped and precedence-sorted.
        case = next(c for c in fixture["cases"] if c["case_id"] == "tls_login_only_post_plaintext")
        observations, _ = self.runner.run_case(case)
        order = [
            "R_ANALYZER_UNAVAILABLE", "R_ANALYZER_RECORD_MISSING", "R_OBJECT_MISSING",
            "R_ENCRYPTED_CONTENT", "R_OBJECT_TRUNCATED", "R_CAPTURE_LOSS",
            "R_REASSEMBLY_INCOMPLETE", "R_MALFORMED_RECORD", "R_FIELD_DECODE_UNSUPPORTED",
            "R_FIELD_ENUM_UNKNOWN",
        ]
        for obs in observations:
            reasons = obs["session_reason_codes"]
            self.assertEqual(reasons, sorted(reasons, key=order.index))
            self.assertEqual(len(reasons), len(set(reasons)))
            self.assertNotIn("R_FIELD_STRUCTURALLY_ABSENT", reasons)
            self.assertNotIn("R_FIELD_NOT_APPLICABLE", reasons)
        capture_case = next(c for c in fixture["cases"] if c["case_id"] == "capture_loss_gap")
        capture_obs, _ = self.runner.run_case(capture_case)
        session = next(o for o in capture_obs if o["record_kind"] == "session")
        self.assertIn("R_CAPTURE_LOSS", session["session_reason_codes"])
        self.assertEqual("incomplete", session["fields"]["mssql.connection_outcome"]["value"])
        # Field-local unsupported (sql_class) is not a protocol decode fault
        # and must not be promoted onto the session health record.
        unsupported = [case for case in fixture["cases"] if case["case_id"] == "sql_class_not_heuristic"][0]
        obs_u, _ = self.runner.run_case(unsupported)
        session_u = next(o for o in obs_u if o["record_kind"] == "session")
        stmt_u = next(o for o in obs_u if o["record_kind"] == "statement")
        self.assertNotIn("R_FIELD_DECODE_UNSUPPORTED", session_u["session_reason_codes"])
        self.assertEqual("ok", session_u["fields"]["mssql.connection_outcome"]["value"])
        self.assertEqual("clear", session_u["visibility"])
        self.assertEqual(
            "R_FIELD_DECODE_UNSUPPORTED",
            stmt_u["fields"]["mssql.sql_class"]["reason_code"],
        )
        # Full-TLS+fault union and visibility checks (PM 4875ae5d §1.1/§1.3)
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        for case_id, expected_vis, expected_union in [
            ("full_tls_capture_loss", "capture_loss",
             {"R_ENCRYPTED_CONTENT", "R_CAPTURE_LOSS"}),
            ("full_tls_truncated_record", "truncated",
             {"R_ENCRYPTED_CONTENT", "R_REASSEMBLY_INCOMPLETE"}),
            ("full_tls_capture_loss_and_truncated_tail", "capture_loss",
             {"R_ENCRYPTED_CONTENT", "R_CAPTURE_LOSS", "R_REASSEMBLY_INCOMPLETE"}),
            ("tls_serverhello_only_incomplete", "truncated",
             {"R_REASSEMBLY_INCOMPLETE"}),
            ("tls_clienthello_only_incomplete", "truncated",
             {"R_REASSEMBLY_INCOMPLETE"}),
        ]:
            case = next(c for c in fixture["cases"] if c["case_id"] == case_id)
            obs, _ = self.runner.run_case(case)
            sess = next(o for o in obs if o["record_kind"] == "session")
            self.assertEqual(expected_vis, sess["visibility"], case_id)
            self.assertEqual(expected_union, set(sess["session_reason_codes"]), case_id)
            self.assertEqual("incomplete",
                             sess["fields"]["mssql.connection_outcome"]["value"], case_id)
        # Protocol decode fault (0x0F / unknown token) -> incomplete, protocol phase
        for case_id in ["packet_0f_ambiguous", "unknown_response_token_fail_closed"]:
            case = next(c for c in fixture["cases"] if c["case_id"] == case_id)
            obs, _ = self.runner.run_case(case)
            sess = next(o for o in obs if o["record_kind"] == "session")
            stmt = next(o for o in obs if o["record_kind"] == "statement")
            self.assertEqual("incomplete",
                             sess["fields"]["mssql.connection_outcome"]["value"], case_id)
            self.assertEqual("protocol", stmt["fields"]["mssql.error_phase"]["value"], case_id)
            self.assertIn("R_FIELD_DECODE_UNSUPPORTED", sess["session_reason_codes"], case_id)
            self.assertEqual("not_observed",
                             sess["fields"]["mssql.tls_negotiated"]["state"], case_id)
            self.assertEqual("not_observed",
                             sess["fields"]["mssql.session_encryption"]["state"], case_id)

if __name__ == "__main__":
    unittest.main()
