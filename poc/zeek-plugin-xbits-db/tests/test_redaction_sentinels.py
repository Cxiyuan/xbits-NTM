from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib.artifacts import REPO_ROOT, TOOLS_DIR, field_index, load_overlay  # noqa: E402
from lib.normalization import (  # noqa: E402
    R_FIELD_DECODE_UNSUPPORTED,
    R_MALFORMED_RECORD,
    proc_id_unmapped,
    proc_name_from_utf16le,
    proc_name_v1,
    sha256_bytes,
    sha256_text,
    sql_template_fields,
)

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import db_contract_check  # noqa: E402
import secret_scan  # noqa: E402
import validate_coverage  # noqa: E402

SENTINEL_MATRIX = TESTS_DIR / "fixtures" / "sentinels" / "redaction_sentinels.json"
STATES = {"present", "absent", "not_observed", "not_applicable"}
ENCRYPTED_EVIDENCE_TOKENS = (
    "tls_server_hello",
    "ssl_reply_S",
    "ttc_native_encryption_accepted",
)
ENCRYPTED_BOOL_SUFFIXES = (
    "ssl_negotiated",
    "tls_detected",
    "tls_negotiated",
    "native_encryption",
)


def _find_key(obj: Any, target: str) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == target:
                hits.append(key)
            hits.extend(_find_key(value, target))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_find_key(item, target))
    return hits


class SentinelMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.matrix = json.loads(SENTINEL_MATRIX.read_text(encoding="utf-8"))
        cls.cases = cls.matrix["cases"]
        cls.by_protocol: dict[str, list[dict[str, Any]]] = {}
        for case in cls.cases:
            cls.by_protocol.setdefault(case["protocol"], []).append(case)

    def test_matrix_metadata_and_narrow_allowlist(self) -> None:
        self.assertEqual("xbits.db-redaction-sentinel-matrix/v1", self.matrix["schema"])
        self.assertIn("test-only", self.matrix["notice"].lower())
        self.assertEqual(
            "poc/zeek-plugin-xbits-db/tests/fixtures/sentinels/",
            self.matrix["allowlist"]["path_prefix"],
        )
        self.assertEqual("db.encrypted", self.matrix["forbidden_field_names"][0])
        self.assertIn("test_only_synthetic_sentinel", json.dumps(self.cases)[:2000] + json.dumps(self.cases)[:2000])
        for protocol in ("postgresql", "mysql", "redis", "mssql", "oracle"):
            self.assertGreaterEqual(len(self.by_protocol.get(protocol, [])), 3, protocol)

    def test_raw_input_contains_each_sentinel_token(self) -> None:
        for case in self.cases:
            raw_input = case["raw_input"]
            blob = json.dumps(raw_input, ensure_ascii=False)
            blob += "\n" + "\n".join(str(value) for value in raw_input.values())
            for key, value in raw_input.items():
                if key.endswith("_hex") and isinstance(value, str):
                    try:
                        decoded = bytes.fromhex(value).decode("latin1")
                    except ValueError:
                        continue
                    blob += decoded
            for token in case["forbidden_sentinel_tokens"]:
                with self.subTest(case=case["case_id"], token=token[:32]):
                    self.assertIn(token, blob, "negative test must actually include the sentinel in raw input")

    def test_safe_output_and_logs_have_zero_sentinel_hits(self) -> None:
        for case in self.cases:
            safe_blob = json.dumps(
                {
                    "fields": case["expected_safe_fields"],
                    "logs": case["expected_safe_logs"],
                },
                ensure_ascii=False,
            )
            self.assertFalse(_find_key(case["expected_safe_fields"], "db.encrypted"))
            self.assertFalse(_find_key(case["expected_safe_logs"], "db.encrypted"))
            self.assertNotIn("db.encrypted", safe_blob)
            for token in case["forbidden_sentinel_tokens"]:
                with self.subTest(case=case["case_id"], token=token[:32]):
                    self.assertNotIn(token, safe_blob)

    def test_expected_field_state_reason_invariants(self) -> None:
        for case in self.cases:
            protocol = case["protocol"]
            for name, cell in case["expected_safe_fields"].items():
                with self.subTest(case=case["case_id"], field=name):
                    self.assertTrue(name.startswith(protocol + "."), name)
                    self.assertNotEqual("db.encrypted", name)
                    state = cell["state"]
                    self.assertIn(state, STATES)
                    if state == "present":
                        self.assertIsNotNone(cell["value"])
                        self.assertIsNone(cell["reason_code"])
                        if name.endswith("error_phase"):
                            self.assertNotEqual("unknown", cell["value"])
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
                    if cell.get("reason_code") == "R_FIELD_DECODE_UNSUPPORTED":
                        self.assertEqual("not_observed", state)
                        self.assertIsNone(cell["value"])

    def test_analyzer_unavailable_only_for_not_deployed_disabled_crashed(self) -> None:
        for case in self.cases:
            unavailable_fields = {
                name: cell
                for name, cell in case["expected_safe_fields"].items()
                if cell.get("reason_code") == "R_ANALYZER_UNAVAILABLE"
            }
            if unavailable_fields:
                raw = case["raw_input"]
                self.assertTrue(
                    "analyzer_state" in raw or "analyzer_component" in raw,
                    f"{case['case_id']} uses R_ANALYZER_UNAVAILABLE without analyzer unavailable context",
                )
        # NTLM/Kerberos healthy-parser gap must use field-level decode-unsupported.
        for case_id in (
            "mssql_ntlm_kerberos_username_decode_unsupported",
            "mssql_kerberos_username_decode_unsupported",
        ):
            case = next(c for c in self.cases if c["case_id"] == case_id)
            username = case["expected_safe_fields"]["mssql.username"]
            self.assertEqual("not_observed", username["state"])
            self.assertEqual("R_FIELD_DECODE_UNSUPPORTED", username["reason_code"])
            self.assertEqual("present", case["expected_safe_fields"]["mssql.auth_mechanism"]["state"])
            self.assertEqual("present", case["expected_safe_fields"]["mssql.auth_success"]["state"])
            self.assertNotIn("R_ANALYZER_UNAVAILABLE", json.dumps(case["expected_safe_fields"]))

    def test_encrypted_requires_handshake_evidence_and_never_ok(self) -> None:
        for case in self.cases:
            fields = case["expected_safe_fields"]
            outcome = fields.get(f"{case['protocol']}.connection_outcome", {})
            encrypted_bool = [
                name
                for name, cell in fields.items()
                if cell.get("state") == "present"
                and (
                    (cell.get("value") is True and name.endswith(ENCRYPTED_BOOL_SUFFIXES))
                    or (name.endswith("session_encryption") and cell.get("value") in {"login_only", "full"})
                )
            ]
            encrypted_outcome = outcome.get("state") == "present" and outcome.get("value") == "encrypted"
            if encrypted_outcome or encrypted_bool:
                with self.subTest(case=case["case_id"]):
                    self.assertTrue(
                        any(
                            any(token in witness for token in ENCRYPTED_EVIDENCE_TOKENS)
                            for witness in case["safe_witnesses"]
                        ),
                        f"encrypted claims require real handshake witness: {case['safe_witnesses']}",
                    )
                    if encrypted_outcome:
                        self.assertNotEqual("ok", outcome.get("value"))
            for marker in ("requested_only", "port_only"):
                if marker in case["case_id"]:
                    with self.subTest(case=case["case_id"]):
                        self.assertNotEqual("encrypted", outcome.get("value"))
                        self.assertNotEqual("ok", outcome.get("value"))
                        for name in encrypted_bool:
                            self.fail(f"{case['case_id']} must not present encrypted field {name} without handshake")

    def test_encrypted_sessions_respect_pre_encryption_whitelist(self) -> None:
        whitelist = validate_coverage.REQUIRED_PRE_ENCRYPTION_FIELDS
        for case in self.cases:
            fields = case["expected_safe_fields"]
            protocol = case["protocol"]
            outcome = fields.get(f"{protocol}.connection_outcome", {})
            if outcome.get("state") == "present" and outcome.get("value") == "encrypted":
                allowed = set(whitelist[protocol]) | {"connection_outcome"}
                for name, cell in fields.items():
                    if cell.get("state") == "present":
                        with self.subTest(case=case["case_id"], field=name):
                            self.assertIn(name.split(".", 1)[1], allowed)

    def test_never_emits_db_encrypted(self) -> None:
        for case in self.cases:
            self.assertFalse(_find_key(case["expected_safe_fields"], "db.encrypted"))
            self.assertFalse(_find_key(case["expected_safe_logs"], "db.encrypted"))
        self.assertFalse(_find_key(self.matrix, "db.encrypted"))
        self.assertNotIn("db.encrypted", json.dumps(self.cases))

    def test_sql_template_v1_reference_cross_check(self) -> None:
        for case in self.cases:
            raw = case["raw_input"]
            sql_text = raw.get("raw_sql_text", raw.get("raw_sql"))
            if not isinstance(sql_text, str):
                continue
            if "raw_sql_utf16le_hex" in raw:
                self.assertEqual(sql_text.encode("utf-16-le").hex(), raw["raw_sql_utf16le_hex"])
            protocol = case["protocol"]
            template_name = f"{protocol}.sql_template"
            sha_name = f"{protocol}.sql_sha256"
            if template_name not in case["expected_safe_fields"]:
                continue
            expected_template = case["expected_safe_fields"][template_name]
            expected_sha = case["expected_safe_fields"].get(sha_name)
            computed = sql_template_fields(sql_text)
            with self.subTest(case=case["case_id"]):
                if expected_template["state"] == "present":
                    self.assertEqual(expected_template["value"], computed["sql_template"].value)
                    self.assertIsNotNone(expected_sha)
                    self.assertEqual(expected_sha["state"], "present")
                    self.assertEqual(expected_sha["value"], computed["sql_sha256"].value)
                    self.assertEqual(sha256_text(expected_template["value"]), expected_sha["value"])
                elif expected_template["reason_code"] in {R_MALFORMED_RECORD, R_FIELD_DECODE_UNSUPPORTED}:
                    self.assertEqual("not_observed", expected_template["state"])
                    self.assertEqual(expected_template["reason_code"], computed["sql_template"].reason_code)
                    self.assertIsNotNone(expected_sha)
                    self.assertEqual("not_observed", expected_sha["state"])
                    self.assertEqual(expected_template["reason_code"], expected_sha["reason_code"])
                    self.assertIsNone(expected_sha["value"])

    def test_proc_name_v1_reference_cross_check(self) -> None:
        for case in self.cases:
            raw = case["raw_input"]
            fields = case["expected_safe_fields"]
            proc_name_present = "mssql.rpc_proc_name" in fields
            proc_sha_present = "mssql.rpc_proc_name_sha256" in fields
            if proc_name_present or proc_sha_present:
                self.assertEqual(proc_name_present, proc_sha_present, case["case_id"])
                a = fields["mssql.rpc_proc_name"]
                b = fields["mssql.rpc_proc_name_sha256"]
                self.assertEqual(a["state"], b["state"], case["case_id"])
                self.assertEqual(a["reason_code"], b["reason_code"], case["case_id"])
                if a["state"] == "present":
                    self.assertEqual(sha256_text(a["value"]), b["value"])
            if "raw_proc_name" in raw:
                computed = proc_name_v1(raw["raw_proc_name"])
                self.assertEqual("present", fields["mssql.rpc_proc_name"]["state"])
                self.assertEqual(computed.value, fields["mssql.rpc_proc_name"]["value"])
                self.assertEqual(sha256_text(computed.value), fields["mssql.rpc_proc_name_sha256"]["value"])
                self.assertLessEqual(len(fields["mssql.rpc_proc_name"]["value"]), 256)
            if "raw_proc_name_utf16le_hex" in raw:
                raw_utf16 = bytes.fromhex(raw["raw_proc_name_utf16le_hex"])
                computed_utf16 = proc_name_from_utf16le(raw_utf16)
                if len(raw_utf16) % 2:
                    self.assertEqual(R_MALFORMED_RECORD, computed_utf16["proc_name"].reason_code)
                    self.assertEqual(R_MALFORMED_RECORD, computed_utf16["proc_name_sha256"].reason_code)
                else:
                    self.assertEqual(
                        computed_utf16["proc_name"].value,
                        fields["mssql.rpc_proc_name"]["value"],
                    )
            if "surrogate_hex" in raw:
                surrogate = proc_name_from_utf16le(bytes.fromhex(raw["surrogate_hex"]))
                self.assertEqual(R_MALFORMED_RECORD, surrogate["proc_name"].reason_code)
            if "proc_id" in raw:
                unmapped = proc_id_unmapped()
                self.assertEqual(
                    R_FIELD_DECODE_UNSUPPORTED, unmapped["proc_name"].reason_code
                )
                self.assertEqual(
                    R_FIELD_DECODE_UNSUPPORTED,
                    fields["mssql.rpc_proc_name"]["reason_code"],
                )

    def test_redis_raw_byte_hashes_cross_check(self) -> None:
        for case in self.cases:
            if case["protocol"] != "redis":
                continue
            raw = case["raw_input"]
            fields = case["expected_safe_fields"]
            if "raw_key_bytes_hex" in raw:
                key_bytes = bytes.fromhex(raw["raw_key_bytes_hex"])
                if f"redis.key_sha256" in fields and fields["redis.key_sha256"]["state"] == "present":
                    self.assertEqual(sha256_bytes(key_bytes), fields["redis.key_sha256"]["value"])
                    self.assertEqual(len(key_bytes), fields["redis.key_bytes"]["value"])
                if "redis.key_redacted" in fields and fields["redis.key_redacted"]["state"] == "present":
                    self.assertNotIn(
                        key_bytes.decode("latin1"), fields["redis.key_redacted"]["value"]
                    )
                    self.assertLessEqual(len(fields["redis.key_redacted"]["value"]), 128)
            if "eval_script" in raw and "redis.eval_script_sha256" in fields:
                self.assertEqual(
                    sha256_bytes(raw["eval_script"].encode("utf-8")),
                    fields["redis.eval_script_sha256"]["value"],
                )
            if "raw_error" in raw and "redis.error_message_sha256" in fields:
                self.assertEqual(
                    sha256_bytes(raw["raw_error"].encode("utf-8")),
                    fields["redis.error_message_sha256"]["value"],
                )

    def test_sql_error_message_hash_domain_cross_check(self) -> None:
        for case in self.cases:
            raw = case["raw_input"]
            if "raw_error" not in raw:
                continue
            fields = case["expected_safe_fields"]
            name = f"{case['protocol']}.error_message_sha256"
            if name not in fields or fields[name]["state"] != "present":
                continue
            if case["protocol"] == "mssql":
                expected = sha256_bytes(raw["raw_error"].encode("utf-16-le"))
            else:
                expected = sha256_text(raw["raw_error"])
            with self.subTest(case=case["case_id"]):
                self.assertEqual(expected, fields[name]["value"])

    def test_expected_fields_registered_and_record_validated_against_machine_overlay(self) -> None:
        overlay_path, overlay = load_overlay()
        if overlay is None:
            report = db_contract_check.run_check(REPO_ROOT)
            self.assertEqual("fail", report["status"])
            self.assertIn("pr1_artifact_missing", {f["kind"] for f in report["findings"]})
            return
        index = field_index(overlay)
        for case in self.cases:
            for name, cell in case["expected_safe_fields"].items():
                with self.subTest(case=case["case_id"], field=name):
                    self.assertIn(name, index, f"{name} not in machine overlay {overlay_path}")
                    enum_values = index[name].get("enum")
                    if cell["state"] == "present" and isinstance(enum_values, list) and enum_values:
                        self.assertIn(cell["value"], enum_values)
            record = {"protocol": case["protocol"], "fields": case["expected_safe_fields"]}
            findings = validate_coverage.validate_observation_record(record, index)
            with self.subTest(case=case["case_id"], check="catalog_validation"):
                self.assertEqual([], findings)
                self.assertNotIn(
                    "encrypted_inner_field_present",
                    {f["kind"] for f in findings},
                )

    def test_safe_logs_and_events_pass_secret_scanner_and_leak_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            logs.mkdir()
            for case in self.cases:
                for idx, item in enumerate(case["expected_safe_logs"]):
                    path = logs / f"{case['protocol']}_{case['case_id']}_{idx}.jsonl"
                    path.write_text(
                        json.dumps(item, ensure_ascii=False) + "\n",
                        encoding="utf-8",
                    )
            clean_report = secret_scan.scan_paths(root, ["logs"])
            self.assertEqual("pass", clean_report["status"], clean_report["findings"])
            self.assertEqual([], clean_report["findings"])

            # Negative control: writing raw sensitive input as a log must trip the gate.
            leak_dir = root / "leak_logs"
            leak_dir.mkdir()
            leak_path = leak_dir / "raw_input_leak.json"
            leak_path.write_text(
                json.dumps(self.cases[0]["raw_input"], ensure_ascii=False),
                encoding="utf-8",
            )
            leak_report = secret_scan.scan_paths(root, ["leak_logs"])
            self.assertEqual("fail", leak_report["status"])
            self.assertTrue(leak_report["findings"])

    def test_repo_fixture_and_tool_paths_scan_clean(self) -> None:
        report = secret_scan.scan_paths(REPO_ROOT, ["poc/zeek-plugin-xbits-db/tests"])
        self.assertEqual("pass", report["status"], report["findings"])
        self.assertGreater(report["scanned_files"], 0)
        self.assertTrue(
            all(path.startswith("poc/zeek-plugin-xbits-db/tests/") for path in report["scanned_paths"])
        )


if __name__ == "__main__":
    unittest.main()
