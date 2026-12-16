from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib.artifacts import (  # noqa: E402
    REPO_ROOT,
    V0_3_4_JSON_SHA256,
    field_index,
    load_overlay,
)
from lib import normalization as norm  # noqa: E402
import db_contract_check  # noqa: E402
import validate_coverage  # noqa: E402

FIXTURE_DIR = TESTS_DIR / "fixtures" / "protocol_frames"
PROTOCOLS = ("postgresql", "mysql", "redis", "mssql", "oracle")

REQUIRED_REASON_CODES = {
    "R_FIELD_ENUM_UNKNOWN",
    "R_FIELD_DECODE_UNSUPPORTED",
    "R_ENCRYPTED_CONTENT",
    "R_REASSEMBLY_INCOMPLETE",
    "R_MALFORMED_RECORD",
    "R_ANALYZER_UNAVAILABLE",
    "R_ANALYZER_RECORD_MISSING",
    "R_FIELD_STRUCTURALLY_ABSENT",
}
STATES = {"present", "absent", "not_observed", "not_applicable"}
REQUIRED_TAGS = {
    "postgresql": {
        "simple_query",
        "extended_query",
        "copy",
        "error",
        "ssl",
        "tls",
        "encrypted",
        "fragmented",
        "truncated",
        "malformed",
        "unknown_enum",
        "statement_index",
        "resultset_index",
        "multi_statement",
        "absent",
        "present",
        "not_observed",
    },
    "mysql": {
        "handshake",
        "ssl",
        "capability",
        "query",
        "prepare",
        "execute",
        "multi_statement",
        "tls",
        "encrypted",
        "multi_resultset",
        "fragmented",
        "truncated",
        "malformed",
        "unknown_enum",
        "statement_index",
        "resultset_index",
        "absent",
        "present",
        "not_observed",
        "change_user",
        "local_infile",
    },
    "redis": {
        "resp2",
        "resp3",
        "pipeline",
        "acl_hello_auth",
        "error",
        "reply_types",
        "tls",
        "encrypted",
        "fragmented",
        "truncated",
        "malformed",
        "unknown_enum",
        "pipeline_index",
        "absent",
        "present",
        "not_observed",
        "port_only_negative",
    },
    "mssql": {
        "prelogin",
        "login7",
        "tls",
        "sqlbatch",
        "rpc",
        "error",
        "multi_resultset",
        "multi_statement",
        "ntlm",
        "kerberos",
        "unknown_enum",
        "encrypted",
        "fragmented",
        "truncated",
        "malformed",
        "analyzer_unavailable",
        "statement_index",
        "resultset_index",
        "absent",
        "present",
        "not_observed",
    },
    "oracle": {
        "tns_connect",
        "accept",
        "auth",
        "ttc_execute",
        "fetch",
        "ora_error",
        "native_encryption",
        "tcps",
        "plsql",
        "multi_statement",
        "unknown_enum",
        "encrypted",
        "fragmented",
        "truncated",
        "malformed",
        "analyzer_unavailable",
        "statement_index",
        "resultset_index",
        "absent",
        "present",
        "not_observed",
    },
}
ENCRYPTED_EVIDENCE_TOKENS = (
    "tls_server_hello",
    "ssl_reply_S",
    "ttc_native_encryption_accepted",
)


def _resp_element_end(data: bytes, pos: int) -> int:
    kind = data[pos:pos + 1]
    crlf = data.find(b"\r\n", pos)
    if crlf == -1:
        raise AssertionError(f"unterminated RESP element at {pos}")
    if kind in (b"+", b"-", b":", b",", b"#", b"_", b"("):
        return crlf + 2
    if kind in (b"$", b"!", b"="):
        length = int(data[pos + 1:crlf])
        if length < 0:
            return crlf + 2
        end = crlf + 2 + length + 2
        if end > len(data):
            raise AssertionError(f"RESP bulk length exceeds frame at {pos}")
        return end
    if kind in (b"*", b"~", b">", b"%"):
        count = int(data[pos + 1:crlf])
        if kind == b"%":
            count *= 2
        cursor = crlf + 2
        if count < 0:
            return crlf + 2
        for _ in range(count):
            cursor = _resp_element_end(data, cursor)
        return cursor
    raise AssertionError(f"unknown RESP type byte {kind!r} at {pos}")


def _check_pg_frame(data: bytes) -> None:
    if data in (b"S", b"N"):
        return
    if data[:1] in (b"\x16", b"\x17"):
        return
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise AssertionError("truncated PostgreSQL length prefix")
        if data[pos] == 0:
            length = int.from_bytes(data[pos:pos + 4], "big")
            if length < 8 or pos + length > len(data):
                raise AssertionError("invalid PostgreSQL startup/SSLRequest length")
            pos += length
        else:
            length = int.from_bytes(data[pos + 1:pos + 5], "big")
            if length < 4 or pos + 1 + length > len(data):
                raise AssertionError(f"invalid PostgreSQL message length {length}")
            pos += 1 + length
    assert pos == len(data)


def _check_mysql_frame(data: bytes) -> None:
    if data[:1] in (b"\x16", b"\x17"):
        return
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise AssertionError("truncated MySQL packet header")
        length = int.from_bytes(data[pos:pos + 3], "little")
        if pos + 4 + length > len(data):
            raise AssertionError("MySQL packet length exceeds frame")
        pos += 4 + length
    assert pos == len(data)


def _check_redis_frame(data: bytes) -> None:
    if data[:1] in (b"\x16", b"\x17"):
        return
    pos = 0
    while pos < len(data):
        pos = _resp_element_end(data, pos)
    assert pos == len(data)


def _check_tds_frame(data: bytes) -> None:
    if data[:1] in (b"\x16", b"\x17"):
        return
    if len(data) < 8:
        raise AssertionError("TDS frame shorter than 8-byte header")
    length = int.from_bytes(data[2:4], "big")
    if length < 8 or length != len(data):
        raise AssertionError(f"invalid TDS packet length {length} vs {len(data)}")


def _check_tns_frame(data: bytes) -> None:
    if data[:1] in (b"\x16", b"\x17"):
        return
    if len(data) < 8:
        raise AssertionError("TNS frame shorter than 8-byte header")
    length = int.from_bytes(data[0:2], "big")
    if length < 8 or length != len(data):
        raise AssertionError(f"invalid TNS packet length {length} vs {len(data)}")


def _check_frames(protocol: str, scenario: dict[str, Any]) -> None:
    tags = set(scenario.get("coverage_tags", []))
    skip_length_check = bool(tags & {"malformed", "truncated", "unknown_enum"})
    last_ts = -1
    for frame in scenario["frames"]:
        direction = frame["direction"]
        assert direction in {"c2s", "s2c"}, (scenario["case_id"], direction)
        ts = frame["capture_ts_ns"]
        assert isinstance(ts, int) and ts > 0, scenario["case_id"]
        assert ts >= last_ts, f"{scenario['case_id']} timestamps must be nondecreasing"
        last_ts = ts
        data = bytes.fromhex(frame["bytes_hex"])
        assert data, f"{scenario['case_id']} empty frame"
        if "fragment_hex" in frame:
            parts = [bytes.fromhex(part) for part in frame["fragment_hex"]]
            assert len(parts) > 1, f"{scenario['case_id']} fragment list must split frame"
            assert b"".join(parts) == data, f"{scenario['case_id']} fragments must join to bytes"
        if skip_length_check:
            continue
        {
            "postgresql": _check_pg_frame,
            "mysql": _check_mysql_frame,
            "redis": _check_redis_frame,
            "mssql": _check_tds_frame,
            "oracle": _check_tns_frame,
        }[protocol](data)


def _iter_cells(scenario: dict[str, Any]):
    for observation in scenario["expected_observations"]:
        for name, cell in observation.get("fields", {}).items():
            yield observation, name, cell


class ProtocolFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents: dict[str, dict[str, Any]] = {}
        for protocol in PROTOCOLS:
            path = FIXTURE_DIR / f"{protocol}.json"
            cls.documents[protocol] = json.loads(path.read_text(encoding="utf-8"))

    def test_disclaimer_and_synthetic_only_boundary(self) -> None:
        for protocol, doc in self.documents.items():
            with self.subTest(protocol=protocol):
                self.assertEqual("xbits.db-protocol-frame-fixtures/v1", doc["schema"])
                self.assertEqual(protocol, doc["protocol"])
                self.assertEqual("synthetic_protocol_frames_unit_test_only", doc["source_kind"])
                notice = (doc["notice"] + " " + doc["real_pcap_policy"]).lower()
                self.assertIn("parser unit-test fixtures only", notice)
                self.assertIn("not real engine acceptance", notice)
                self.assertIn("/root/xbits-db-real-corpus/restricted/", doc["real_pcap_policy"])
                self.assertGreaterEqual(len(doc["scenarios"]), 8)
                raw = json.dumps(doc)
                self.assertNotIn("db.encrypted", raw)
                self.assertNotIn("XBITS_TEST_ONLY_" + "SENTINEL_", raw)

    def test_required_scenario_tag_coverage(self) -> None:
        for protocol, doc in self.documents.items():
            tags = {tag for scenario in doc["scenarios"] for tag in scenario["coverage_tags"]}
            missing = REQUIRED_TAGS[protocol] - tags
            with self.subTest(protocol=protocol):
                self.assertFalse(missing, f"missing scenario coverage tags: {sorted(missing)}")

    def test_global_state_and_reason_code_matrix(self) -> None:
        states: set[str] = set()
        reasons: set[str] = set()
        for doc in self.documents.values():
            for scenario in doc["scenarios"]:
                for _, _, cell in _iter_cells(scenario):
                    states.add(cell["state"])
                    if cell.get("reason_code"):
                        reasons.add(cell["reason_code"])
        self.assertEqual(STATES, states)
        self.assertTrue(REQUIRED_REASON_CODES.issubset(reasons), sorted(REQUIRED_REASON_CODES - reasons))

    def test_frame_framing_and_fragment_reassembly(self) -> None:
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                with self.subTest(protocol=protocol, case=scenario["case_id"]):
                    _check_frames(protocol, scenario)

    def test_observation_state_reason_invariants(self) -> None:
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                context = scenario.get("context", {})
                analyzer_unavailable = context.get("analyzer_available") is False
                for observation, name, cell in _iter_cells(scenario):
                    with self.subTest(protocol=protocol, case=scenario["case_id"], field=name):
                        self.assertTrue(
                            name.startswith(protocol + "."),
                            f"unexpected field prefix {name}",
                        )
                        state = cell["state"]
                        self.assertIn(state, STATES)
                        if state == "present":
                            self.assertIsNotNone(cell["value"])
                            self.assertIsNone(cell["reason_code"])
                            if name.endswith("error_phase"):
                                self.assertNotEqual("unknown", cell["value"])
                            if name.endswith("raw_sql_ref"):
                                self.fail("raw_sql_ref must stay not_applicable by default")
                        else:
                            self.assertIsNone(cell["value"])
                            self.assertIsNotNone(cell["reason_code"])
                            if state == "absent":
                                self.assertEqual("R_FIELD_STRUCTURALLY_ABSENT", cell["reason_code"])
                            elif state == "not_applicable":
                                self.assertEqual("R_FIELD_NOT_APPLICABLE", cell["reason_code"])
                            else:
                                self.assertNotIn(
                                    cell["reason_code"],
                                    {"R_FIELD_STRUCTURALLY_ABSENT", "R_FIELD_NOT_APPLICABLE"},
                                )
                        if cell.get("reason_code") == "R_ANALYZER_UNAVAILABLE":
                            self.assertTrue(
                                analyzer_unavailable,
                                "R_ANALYZER_UNAVAILABLE requires analyzer not deployed/disabled/crashed",
                            )
                        if analyzer_unavailable and cell["state"] != "present":
                            self.assertEqual("R_ANALYZER_UNAVAILABLE", cell["reason_code"])
                        if cell.get("reason_code") == "R_FIELD_DECODE_UNSUPPORTED":
                            self.assertEqual("not_observed", state)
                            self.assertIsNone(cell["value"])

    def test_encrypted_outcome_requires_real_handshake_witness(self) -> None:
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                observations = scenario["expected_observations"]
                fields = {k: v for obs in observations for k, v in obs.get("fields", {}).items()}
                witnesses = [w for obs in observations for w in obs.get("present_witnesses", [])]
                plaintext = " ".join(" ".join(s["coverage_tags"]) for s in [scenario]) if False else " ".join(scenario["coverage_tags"])
                outcome = fields.get(f"{protocol}.connection_outcome", {})
                encrypted_true_fields = [
                    name
                    for name, cell in fields.items()
                    if cell.get("state") == "present"
                    and (
                        cell.get("value") is True and name.endswith(("ssl_negotiated", "tls_detected", "tls_negotiated", "native_encryption"))
                        or (name.endswith("session_encryption") and cell.get("value") in {"login_only", "full"})
                    )
                ]
                outcome_encrypted = outcome.get("state") == "present" and outcome.get("value") == "encrypted"
                if outcome_encrypted or encrypted_true_fields:
                    with self.subTest(protocol=protocol, case=scenario["case_id"]):
                        self.assertTrue(
                            any(any(token in witness for token in ENCRYPTED_EVIDENCE_TOKENS) for witness in witnesses),
                            f"encrypted evidence requires real handshake witness; got {witnesses}",
                        )
                if "port_only_negative" in scenario["coverage_tags"]:
                    with self.subTest(protocol=protocol, case=scenario["case_id"]):
                        self.assertNotEqual("encrypted", outcome.get("value"))
                        self.assertNotEqual("ok", outcome.get("value"))

    def test_index_monotonicity_and_resultset_separation(self) -> None:
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                keys = set()
                statements = []
                pipelines = []
                for observation in scenario["expected_observations"]:
                    statement = observation.get("statement_index")
                    resultset = observation.get("resultset_index")
                    pipeline = observation.get("pipeline_index")
                    if statement is not None:
                        self.assertIsInstance(statement, int)
                        self.assertGreaterEqual(statement, 1)
                        statements.append(statement)
                    if resultset is not None:
                        self.assertIsInstance(resultset, int)
                        self.assertGreaterEqual(resultset, 1)
                    if pipeline is not None:
                        self.assertIsInstance(pipeline, int)
                        self.assertGreaterEqual(pipeline, 1)
                        pipelines.append(pipeline)
                    self.assertIn(
                        observation["record_kind"],
                        {"session", "statement", "command", "result_set"},
                        scenario["case_id"],
                    )
                    key = (
                        observation["record_kind"],
                        statement,
                        resultset,
                        pipeline,
                    )
                    self.assertNotIn(key, keys, f"duplicate observation key {key} in {scenario['case_id']}")
                    keys.add(key)
                self.assertEqual(statements, sorted(statements), scenario["case_id"])
                self.assertEqual(pipelines, sorted(pipelines), scenario["case_id"])
                if pipelines:
                    self.assertEqual(list(range(1, len(pipelines) + 1)), pipelines, scenario["case_id"])

    def test_no_forbidden_sentinel_in_expected_sanitized_observations(self) -> None:
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                serialized = json.dumps(
                    [
                        {
                            "record_kind": obs["record_kind"],
                            "fields": obs["fields"],
                        }
                        for obs in scenario["expected_observations"]
                    ],
                    ensure_ascii=False,
                )
                for observation in scenario["expected_observations"]:
                    for token in observation.get("forbidden_tokens", []):
                        with self.subTest(protocol=protocol, case=scenario["case_id"], token=token[:24]):
                            self.assertNotIn(token, serialized)

    def _overlay_or_assert_strict_checker_fails_closed(self):
        overlay_path, overlay = load_overlay()
        if overlay is None:
            report = db_contract_check.run_check(REPO_ROOT)
            self.assertEqual("fail", report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in report["findings"]})
            return None, None
        if overlay_path.name == "db-five-protocol-fields-overlay-v0.3.4.json":
            import hashlib
            self.assertEqual(
                V0_3_4_JSON_SHA256,
                hashlib.sha256(overlay_path.read_bytes()).hexdigest(),
            )
        return overlay_path, overlay

    def test_expected_fields_are_registered_in_machine_overlay(self) -> None:
        overlay_path, overlay = self._overlay_or_assert_strict_checker_fails_closed()
        if overlay is None:
            return
        index = field_index(overlay)
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                for _, name, _ in _iter_cells(scenario):
                    with self.subTest(protocol=protocol, case=scenario["case_id"], field=name):
                        self.assertIn(name, index, f"{name} not in machine overlay {overlay_path}")

    def test_enum_values_are_in_machine_overlay_when_enum_is_frozen(self) -> None:
        overlay_path, overlay = self._overlay_or_assert_strict_checker_fails_closed()
        if overlay is None:
            return
        index = field_index(overlay)
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                for _, name, cell in _iter_cells(scenario):
                    if cell["state"] != "present":
                        continue
                    spec = index.get(name)
                    if not spec:
                        continue
                    enum_values = spec.get("enum")
                    if isinstance(enum_values, list) and enum_values:
                        with self.subTest(protocol=protocol, case=scenario["case_id"], field=name):
                            self.assertIn(cell["value"], enum_values, f"present enum value not frozen in {overlay_path}")

    def test_observations_pass_machine_catalog_validation_and_encryption_whitelist(self) -> None:
        overlay_path, overlay = load_overlay()
        if overlay is None:
            # Without PR-1/advisory overlay, still validate the hard v0.3.4
            # encrypted whitelist boundary locally.
            self._assert_encrypted_whitelist_only()
            report = db_contract_check.run_check(REPO_ROOT)
            self.assertEqual("fail", report["status"])
            return
        index = field_index(overlay)
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                for idx, observation in enumerate(scenario["expected_observations"]):
                    record = {"protocol": protocol, "fields": observation["fields"]}
                    findings = validate_coverage.validate_observation_record(record, index)
                    with self.subTest(protocol=protocol, case=scenario["case_id"], obs=idx):
                        self.assertEqual([], findings)
                        self.assertNotIn(
                            "encrypted_inner_field_present",
                            {f["kind"] for f in findings},
                        )

    def _assert_encrypted_whitelist_only(self) -> None:
        whitelist = validate_coverage.REQUIRED_PRE_ENCRYPTION_FIELDS
        for protocol, doc in self.documents.items():
            for scenario in doc["scenarios"]:
                for observation in scenario["expected_observations"]:
                    fields = observation["fields"]
                    outcome = fields.get(f"{protocol}.connection_outcome", {})
                    if outcome.get("state") == "present" and outcome.get("value") == "encrypted":
                        allowed = set(whitelist[protocol]) | {"connection_outcome"}
                        for name, cell in fields.items():
                            if cell.get("state") == "present":
                                local = name.split(".", 1)[1]
                                self.assertIn(local, allowed, f"{scenario['case_id']} encrypted present {name}")


if __name__ == "__main__":
    unittest.main()
