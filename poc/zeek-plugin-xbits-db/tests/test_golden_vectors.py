from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from lib import normalization as norm  # noqa: E402
from lib.artifacts import TOOLS_DIR  # noqa: E402

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import validate_coverage  # noqa: E402

# Frozen v0.3.1 section 6.2 golden vectors (literal constants; never generated
# from the implementation under test).
SQL_GOLDEN = (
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
        "SELECT $$hello 'x'$$, $tag$body$tag$, \"col\" FROM t;",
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
)
SQL_FAIL_GOLDEN = (
    "SELECT 'unterminated",
    "SELECT 1 /* nested /* x */ */",
    "SELECT 1 # comment",
    "   ;  ",
)
PROC_GOLDEN = (
    ("dbo.sp_GetUser", None, "28e46086592d18bcbfe96d3ee5dd9d10ef8a86376244877c748ff47ec8628df9"),
    ("sp_ü", None, "5f1e6d70e1ada6fbc1163373d5eebbbdf767ea50c1d508997045b6f4fa929fc0"),
    ("a" * 257, "a" * 256, "02d7160d77e18c6447be80c2e355c7ed4388545271702c50253b0914c65ce5fe"),
)
REDIS_KEY_GOLDEN = (
    (b"abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"\x00\xff", 2, "06eb7d6a69ee19e5fbdf749018d3d2abfa04bcbd1365db312eb86dc7169389b8"),
    ("中文".encode("utf-8"), 6, "72726d8818f693066ceb69afa364218b692e62ea92b385782363780f47529c21"),
)
REDIS_SCRIPT_GOLDEN = (
    (b"return 1", "486d9affb60dbb0063b03d8e23a6ccf6364ce203dc3a9f56f20e750eb41ecade"),
    (
        b'redis.call("GET", KEYS[1])\n\x00\xff',
        "e0506a33b2b9310d4014364db90f0606926502f4a524ed0524379a14e2c1ec7b",
    ),
)
ERROR_MESSAGE_GOLDEN = (
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (
        b'password authentication failed for user "alice"',
        "620bac3660f38a98e1f82fd8c142a0281d206fff5a15c4dc7b4ed59e086d3226",
    ),
    (
        "错误: 语法错误".encode("utf-8"),
        "0e8c1ad643d42c02c829b2adbcea0b0c8881f3349687acac6fa03d35bb133130",
    ),
    (
        "Login failed for user alice.".encode("utf-16-le"),
        "47a41c70bfc704f60675fcf3598ed546817a144077a520c9b9de61a09e513bdf",
    ),
)
SESSION_KEY_UID_ARGS = [
    "dbk-v1",
    "uid",
    "zeek-probe01",
    "xbits/db/postgresql",
    "cap-20261217-a",
    "C1234567890abcdef",
]
SESSION_KEY_UID = "dbk1:ffa2d3dd8a047caf9c64abe4d3dcbad81ecebd1ef58f91b4f46d6351736891d0"
SESSION_KEY_TUPLE_ARGS = [
    "dbk-v1",
    "tuple",
    "zeek-probe01",
    "xbits/db/postgresql",
    "cap-20261217-a",
    "tcp",
    "10.0.0.1",
    54321,
    "10.0.0.2",
    5432,
    1765950000000000000,
]
SESSION_KEY_TUPLE = "dbk1:c0c74e014c0b04335adf70027b9ec7c128773eb4696ebb9f9771d607b2820b49"


class GoldenVectorTests(unittest.TestCase):
    def test_sql_template_v1_frozen_success_vectors_byte_exact(self) -> None:
        for sql, expected_template, expected_sha in SQL_GOLDEN:
            with self.subTest(sql=sql[:32]):
                fields = norm.sql_template_fields(sql)
                self.assertEqual("present", fields["sql_template"].state)
                self.assertEqual(expected_template, fields["sql_template"].value)
                self.assertEqual(expected_template, fields["sql_template"].value, "trailing/leading bytes must match")
                self.assertEqual(expected_sha, fields["sql_sha256"].value)

    def test_sql_template_v1_frozen_failure_vectors(self) -> None:
        for sql in SQL_FAIL_GOLDEN:
            with self.subTest(sql=sql):
                fields = norm.sql_template_fields(sql)
                self.assertEqual("not_observed", fields["sql_template"].state)
                self.assertEqual(norm.R_MALFORMED_RECORD, fields["sql_template"].reason_code)
                self.assertIsNone(fields["sql_template"].value)
                self.assertEqual("not_observed", fields["sql_sha256"].state)
                self.assertEqual(norm.R_MALFORMED_RECORD, fields["sql_sha256"].reason_code)
                self.assertIsNone(fields["sql_sha256"].value)

    def test_sql_template_v1_ascii_boundaries_and_reviewer_negatives(self) -> None:
        nbsp = norm.sql_template_fields("SELECT\u00a01")
        self.assertEqual("present", nbsp["sql_template"].state)
        self.assertEqual("SELECT\u00a0?", nbsp["sql_template"].value)
        self.assertNotEqual("SELECT ?", nbsp["sql_template"].value)

        arabic = norm.sql_template_fields("SELECT \u0661")
        self.assertEqual("SELECT \u0661", arabic["sql_template"].value)
        self.assertNotIn("?", arabic["sql_template"].value)

        accented = norm.sql_template_fields("éE'foo'")
        self.assertEqual("é?", accented["sql_template"].value)
        self.assertNotEqual("éE?", accented["sql_template"].value)

        cjk = norm.sql_template_fields("表1")
        self.assertEqual("表?", cjk["sql_template"].value)

        # 4096/4097 Unicode scalar boundary.
        at_limit = "SELECT " + ("a" * 4089)
        self.assertEqual(4096, len(at_limit))
        ok = norm.sql_template_fields(at_limit)
        self.assertEqual("present", ok["sql_template"].state)
        self.assertEqual(at_limit, ok["sql_template"].value)
        over = "SELECT " + ("a" * 4090)
        self.assertEqual(4097, len(over))
        failed = norm.sql_template_fields(over)
        self.assertEqual("not_observed", failed["sql_template"].state)
        self.assertEqual(norm.R_FIELD_DECODE_UNSUPPORTED, failed["sql_template"].reason_code)
        self.assertIsNone(failed["sql_sha256"].value)

    def test_proc_name_v1_frozen_vectors(self) -> None:
        for text, expected_emitted, expected_sha in PROC_GOLDEN:
            with self.subTest(text=text[:24]):
                result = norm.proc_name_v1(text)
                self.assertEqual("present", result.state)
                emitted = result.value
                if expected_emitted is not None:
                    self.assertEqual(expected_emitted, emitted)
                    self.assertEqual(256, len(emitted))
                self.assertEqual(expected_sha, norm.sha256_text(emitted))
        odd = norm.proc_name_from_utf16le(b"\x73\x00\x00")
        self.assertEqual(norm.R_MALFORMED_RECORD, odd["proc_name"].reason_code)
        self.assertEqual(norm.R_MALFORMED_RECORD, odd["proc_name_sha256"].reason_code)
        surrogate = norm.proc_name_from_utf16le(b"\x00\xd8\x41\x00")
        self.assertEqual(norm.R_MALFORMED_RECORD, surrogate["proc_name"].reason_code)

    def test_redis_key_v1_frozen_vectors(self) -> None:
        for raw, expected_bytes, expected_sha in REDIS_KEY_GOLDEN:
            with self.subTest(raw=raw):
                result = norm.redis_key_v1(raw)
                self.assertEqual(expected_bytes, result["key_bytes"].value)
                self.assertEqual(expected_sha, result["key_sha256"].value)

    def test_redis_script_v1_frozen_vectors(self) -> None:
        for raw, expected_sha in REDIS_SCRIPT_GOLDEN:
            with self.subTest(raw=raw):
                result = norm.redis_eval_script_sha256(raw)
                self.assertEqual("present", result.state)
                self.assertEqual(expected_sha, result.value)

    def test_error_message_v1_frozen_vectors(self) -> None:
        for raw, expected_sha in ERROR_MESSAGE_GOLDEN:
            with self.subTest(raw=raw[:20]):
                result = norm.error_message_v1(raw)
                self.assertEqual("present", result.state)
                self.assertEqual(expected_sha, result.value)
                self.assertEqual(expected_sha, norm.sha256_bytes(raw))

    def test_session_key_frozen_vectors(self) -> None:
        self.assertEqual(SESSION_KEY_UID, norm.session_key_from_args(SESSION_KEY_UID_ARGS))
        self.assertEqual(SESSION_KEY_TUPLE, norm.session_key_from_args(SESSION_KEY_TUPLE_ARGS))
        self.assertEqual(
            SESSION_KEY_UID,
            norm.session_key_uid(
                "zeek-probe01",
                "xbits/db/postgresql",
                "cap-20261217-a",
                "C1234567890abcdef",
            ),
        )
        self.assertEqual(
            SESSION_KEY_TUPLE,
            norm.session_key_tuple(
                "zeek-probe01",
                "xbits/db/postgresql",
                "cap-20261217-a",
                "tcp",
                "10.0.0.1",
                54321,
                "10.0.0.2",
                5432,
                1765950000000000000,
            ),
        )

    def _algorithm_payload(self):
        return {
            "algorithms": {
                "sql-template-v1": {
                    "golden_vectors": [
                        {"input": sql, "template": template, "sha256": sha}
                        for sql, template, sha in SQL_GOLDEN
                    ]
                    + [{"input": sql, "expected_fail": True, "reason_code": norm.R_MALFORMED_RECORD} for sql in SQL_FAIL_GOLDEN]
                },
                "proc-name-v1": {
                    "golden_vectors": [
                        {
                            "input": text,
                            "proc_name": emitted if emitted is not None else text,
                            "sha256": sha,
                        }
                        for text, emitted, sha in PROC_GOLDEN
                    ]
                },
                "redis-key-v1": {
                    "golden_vectors": [
                        {"key_bytes_hex": raw.hex(), "key_bytes": length, "sha256": sha}
                        for raw, length, sha in REDIS_KEY_GOLDEN
                    ]
                },
                "redis-script-v1": {
                    "golden_vectors": [
                        {"script_bytes_hex": raw.hex(), "sha256": sha}
                        for raw, sha in REDIS_SCRIPT_GOLDEN
                    ]
                },
                "error-message-v1": {
                    "golden_vectors": [
                        {"raw_bytes_hex": raw.hex(), "sha256": sha}
                        for raw, sha in ERROR_MESSAGE_GOLDEN
                    ]
                },
                "session-key": {
                    "golden_vectors": [
                        {"args": SESSION_KEY_UID_ARGS, "session_key": SESSION_KEY_UID},
                        {"args": SESSION_KEY_TUPLE_ARGS, "session_key": SESSION_KEY_TUPLE},
                    ]
                },
            }
        }

    def test_algorithm_verifier_recomputes_all_golden_vectors(self) -> None:
        payload = self._algorithm_payload()
        self.assertEqual([], validate_coverage.verify_algorithms_vectors(payload))
        mutated = copy.deepcopy(payload)
        mutated["algorithms"]["sql-template-v1"]["golden_vectors"][0]["sha256"] = "0" * 64
        findings = validate_coverage.verify_algorithms_vectors(mutated)
        self.assertIn("algorithm_vector_mismatch", {f["kind"] for f in findings})
        missing = copy.deepcopy(payload)
        del missing["algorithms"]["redis-key-v1"]
        findings_missing = validate_coverage.verify_algorithms_vectors(missing)
        self.assertIn("algorithm_vectors_missing", {f["kind"] for f in findings_missing})
        forged = {"algorithms": {name: {"note": name} for name in validate_coverage.ALGORITHM_NAMES}, "golden": True}
        self.assertIn(
            "algorithm_vectors_missing",
            {f["kind"] for f in validate_coverage.verify_algorithms_vectors(forged)},
        )


if __name__ == "__main__":
    unittest.main()
