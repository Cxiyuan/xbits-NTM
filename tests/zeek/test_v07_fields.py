"""v0.7 Zeek seven-log field completion tests (Flow 2)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests.normalize.support import ContractFixture
from tests.zeek import helpers
from xbits_ntm.normalize.registry import FrozenRegistry, normalize_engine_field_states
from xbits_ntm.zeek.capture_loss import evaluate_capture_loss
from xbits_ntm.zeek.errors import ZeekContractError, ZeekParseError
from xbits_ntm.zeek.authority import build_field_state
from xbits_ntm.zeek.mapping import map_payload, map_record, mapping_table
from xbits_ntm.zeek.model import ZeekRecord
from xbits_ntm.zeek.reader import read_zeek_log_set

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "poc" / "zeek-site" / "examples"


class V07ZeekFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = helpers.field_registry()
        cls.contract = ContractFixture()
        cls.normalize_registry = FrozenRegistry(cls.contract.bundle)
        cls.active_reasons = cls.normalize_registry.active_reason_codes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def _record(self, log: str, values: dict) -> ZeekRecord:
        return ZeekRecord(
            log_path=log,
            line_number=1,
            byte_offset=0,
            values=values,
            raw_sha256="a" * 64,
        )

    def _assert_states_valid(self, mapped) -> None:
        serialized = {name: state.to_json() for name, state in mapped.fields.items()}
        normalized = normalize_engine_field_states(
            self.normalize_registry, "zeek", serialized, default_source="zeek"
        )
        self.assertEqual(set(serialized), set(normalized))
        for name, state in normalized.items():
            self.assertIn(
                state["state"], {"present", "absent", "not_observed", "not_applicable"}, name
            )
            if state["state"] == "present":
                self.assertIsNone(state["reason_code"], name)
            else:
                self.assertIsNone(state["value"], name)
                self.assertIn(state["reason_code"], self.active_reasons, name)
                self.assertNotIn(
                    state["reason_code"],
                    {"R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"},
                    name,
                )
        for code in mapped.health_reason_codes:
            self.assertIn(code, self.active_reasons)

    def test_weird_is_supported_and_has_four_state_fields(self) -> None:
        mapped = map_record(
            "weird",
            self._record(
                "weird",
                {
                    "ts": 1797206400.0,
                    "uid": "C1",
                    "name": "bad_TCP_checksum",
                    "protocol": "TCP",
                    "addl": "len=10",
                    "source": "TCP",
                    "peer": "zeek-01",
                    "name_truncated": False,
                    "addl_truncated": False,
                },
            ),
            self.registry,
        )
        self.assertEqual(mapped.fields["weird.name"].value, "bad_TCP_checksum")
        self.assertEqual(mapped.fields["weird.conn_uid"].value, "C1")
        self.assertEqual(mapped.fields["weird.protocol"].value, "TCP")
        self.assertEqual(mapped.fields["weird.addl"].value, "len=10")
        self.assertIn("R_CAPTURE_LOSS", mapped.health_reason_codes)
        self._assert_states_valid(mapped)

        # flow/net/file weirds legitimately have no connection context.
        no_conn = map_record(
            "weird",
            self._record("weird", {"ts": 1797206400.0, "name": "flow_weird", "source": ""}),
            self.registry,
        )
        self.assertEqual(no_conn.fields["weird.conn_uid"].state, "absent")
        self.assertEqual(no_conn.fields["weird.conn_uid"].reason_code, "R_FIELD_STRUCTURALLY_ABSENT")
        self.assertEqual(no_conn.fields["weird.protocol"].state, "absent")
        self._assert_states_valid(no_conn)

        missing_name = map_record(
            "weird", self._record("weird", {"ts": 1797206400.0}), self.registry
        )
        self.assertEqual(missing_name.fields["weird.name"].state, "not_observed")
        self.assertEqual(missing_name.fields["weird.name"].reason_code, "R_MALFORMED_RECORD")
        self.assertIn("R_MALFORMED_RECORD", missing_name.health_reason_codes)
        self._assert_states_valid(missing_name)

        for name, expected in (
            ("bad_TCP_checksum", "R_CAPTURE_LOSS"),
            ("HTTP_limit_reached", "R_REASSEMBLY_INCOMPLETE"),
            ("bad_parse_header", "R_MALFORMED_RECORD"),
        ):
            mapped = map_record(
                "weird", self._record("weird", {"name": name, "source": "HTTP"}), self.registry
            )
            self.assertIn(expected, mapped.health_reason_codes, name)

        with self.assertRaisesRegex(ZeekContractError, "unsupported Zeek log"):
            map_record("notice", self._record("notice", {"note": "x"}), self.registry)

    def test_weird_reader_and_payload_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "weird.log",
                "weird",
                ("ts", "uid", "name", "name_truncated", "protocol", "addl", "addl_truncated", "source", "peer"),
                ("time", "string", "string", "bool", "string", "string", "bool", "string", "string"),
                [
                    ("1797206400.0", "C1", "bad_TLS_version", False, "TLS", "0x0304", False, "TLS", "zeek-01"),
                    ("1797206401.0", "-", "net_weird", False, "-", "x", False, "TCP", "zeek-01"),
                ],
            )
            log_set = read_zeek_log_set(root, required_paths=("weird",), instance_id="zeek-1")
            self.assertNotIn("weird", log_set.missing)
            mapped = map_record("weird", log_set.logs["weird"][0].records[0], self.registry)
            self.assertEqual(mapped.fields["weird.protocol"].value, "TLS")
            self._assert_states_valid(mapped)

        payload = json.loads(
            json.loads((EXAMPLES / "event-zeek-weird.json").read_text(encoding="utf-8"))["payload"]
        )
        mapped_payload = map_payload("weird", payload, self.registry)
        self.assertEqual(mapped_payload.fields["weird.name"].value, "bad_TLS_version")
        self.assertEqual(mapped_payload.fields["weird.protocol"].value, "TLS")
        self._assert_states_valid(mapped_payload)

    def test_tls13_blind_spot_fields_are_not_observed_without_guessing(self) -> None:
        tls13 = map_record(
            "ssl",
            self._record(
                "ssl",
                {
                    "uid": "C1",
                    "server_name": "server.example",
                    "version": "TLSv13",
                    "cipher": "TLS_AES_128_GCM_SHA256",
                    "next_protocol": None,
                    "established": True,
                    "resumed": False,
                },
            ),
            self.registry,
        )
        self.assertEqual(tls13.fields["tls.sni"].value, "server.example")
        self.assertEqual(tls13.fields["tls.version"].value, "TLSv13")
        for name in (
            "tls.negotiated_alpn",
            "tls.cert.subject",
            "tls.cert.issuer",
            "tls.cert.not_before",
            "tls.cert.not_after",
            "tls.cert.fingerprint_sha256",
            "tls.cert.is_ca",
            "tls.san.dns",
            "tls.san.ip",
            "tls.san.uri",
            "tls.san.email",
            "tls.san.other_fields",
        ):
            state = tls13.fields[name]
            self.assertEqual(state.state, "not_observed", name)
            self.assertEqual(state.reason_code, "R_ENCRYPTED_CONTENT", name)
            self.assertIsNone(state.value, name)
        self._assert_states_valid(tls13)

        tls12 = map_record(
            "ssl",
            self._record(
                "ssl",
                {
                    "uid": "C1",
                    "server_name": "server.example",
                    "version": "TLSv12",
                    "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    "next_protocol": None,
                    "established": True,
                    "resumed": False,
                },
            ),
            self.registry,
        )
        self.assertEqual(tls12.fields["tls.cert.subject"].state, "not_observed")
        self.assertEqual(tls12.fields["tls.cert.subject"].reason_code, "R_ANALYZER_UNAVAILABLE")
        self._assert_states_valid(tls12)

        # A TLS<=1.2 x509 record remains authoritative and present.
        x509 = map_record(
            "x509",
            self._record(
                "x509",
                {
                    "uid": "C1",
                    "certificate.subject": "/CN=server.example",
                    "certificate.issuer": "/CN=Test CA",
                    "certificate.not_valid_before": 1790000000.0,
                    "certificate.not_valid_after": 1810000000.0,
                    "fingerprint": "c" * 64,
                    "basic_constraints.ca": True,
                    "san.dns": ["server.example"],
                },
            ),
            self.registry,
        )
        self.assertEqual(x509.fields["tls.cert.subject"].value, "/CN=server.example")
        self.assertEqual(x509.fields["tls.san.dns"].value, ["server.example"])
        self._assert_states_valid(x509)

    def test_structured_http_payload_maps_all_43_fields_and_keeps_boundaries(self) -> None:
        payload = json.loads(
            json.loads(
                (EXAMPLES / "event-zeek-http-structured-complete.json").read_text(encoding="utf-8")
            )["payload"]
        )
        mapped = map_payload("http", payload, self.registry)
        self.assertEqual(43, len(mapped.fields))
        for name in (
            "http.method",
            "http.host",
            "http.uri",
            "http.uri_path",
            "http.status_code",
            "http.version",
            "http.trans_depth",
            "http.user_agent",
            "http.referrer",
            "http.server",
            "http.request_body_len",
            "http.response_body_len",
            "http.status_msg",
            "http.orig_mime_types",
            "http.resp_mime_types",
            "http.query.names",
            "http.auth.scheme",
            "http.auth.present",
            "http.auth.length",
            "http.username",
            "http.cookie.names",
            "http.set_cookie.names",
            "http.header.names.request",
            "http.header.names.response",
        ):
            self.assertEqual(mapped.fields[name].state, "present", name)
        self.assertEqual(mapped.fields["http.auth.present"].value, True)
        self.assertEqual(mapped.fields["http.auth.length"].value, 35)
        self.assertEqual(mapped.fields["http.uri_path"].value, "/account")
        self.assertEqual(mapped.fields["http.query.names"].value, ["page"])
        for name in mapped.fields:
            if name.startswith("http.body."):
                self.assertEqual(mapped.fields[name].state, "not_observed", name)
                self.assertEqual(mapped.fields[name].reason_code, "R_ANALYZER_UNAVAILABLE", name)
        self.assertEqual(mapped.fields["http.session_id"].state, "absent")
        self.assertEqual(mapped.fields["http.session_id"].reason_code, "R_FIELD_STRUCTURALLY_ABSENT")
        self.assertEqual(mapped.fields["http.www_authenticate"].state, "not_observed")
        self._assert_states_valid(mapped)

        # Credential header values must never appear in structured mapping.
        serialized = json.dumps({k: v.to_json() for k, v in mapped.fields.items()})
        self.assertNotIn("password", serialized.lower())
        self.assertNotIn("Authorization:", serialized)

        # Credential-like query parameter names are filtered from query.names;
        # only non-secret key names are retained.
        filtered = map_payload(
            "http",
            {
                "uid": "C1",
                "method": "GET",
                "host": "q.test",
                "uri": "/q?access_token=secret&page=1",
                "status_code": 200,
                "http": {
                    "version": "1.1",
                    "query_names": ["access_token", "token", "page", "session_id"],
                    "request_headers": [],
                    "response_headers": [],
                    "auth": {},
                },
            },
            self.registry,
        )
        self.assertEqual(filtered.fields["http.query.names"].value, ["page"])
        self.assertNotIn("access_token", json.dumps(filtered.fields["http.query.names"].to_json()))
        self._assert_states_valid(filtered)

        # Default http.log URI derivation applies the same query-name filter.
        derived = map_record(
            "http",
            self._record(
                "http",
                {
                    "uid": "C1",
                    "method": "GET",
                    "host": "q.test",
                    "uri": "/q?access_token=secret&page=1",
                    "status_code": 200,
                },
            ),
            self.registry,
        )
        self.assertEqual(derived.fields["http.query.names"].value, ["page"])
        self._assert_states_valid(derived)

    def test_http_uri_query_userinfo_redaction_and_encoded_query_name_filtering(self) -> None:
        # Legacy map_record('http') must not leak URI query values or userinfo.
        legacy = map_record(
            "http",
            self._record(
                "http",
                {
                    "uid": "C1",
                    "method": "GET",
                    "host": "q.test",
                    "uri": "http://user:secretpass@q.test/q?access_token=secret&pa%67e=1&%74oken=evil&x=1",
                    "status_code": 200,
                },
            ),
            self.registry,
        )
        self.assertEqual(legacy.fields["http.uri"].value, "http://q.test/q")
        self.assertEqual(legacy.fields["http.uri_path"].value, "/q")
        self.assertEqual(legacy.fields["http.query.names"].value, ["page", "x"])
        serialized = json.dumps({k: v.to_json() for k, v in legacy.fields.items()})
        for secret in ("secretpass", "access_token", "token=evil", "%74oken"):
            self.assertNotIn(secret, serialized)
        self._assert_states_valid(legacy)

        # Structured payload query_names are URL-decoded before deny markers.
        encoded = map_payload(
            "http",
            {
                "uid": "C2",
                "method": "GET",
                "host": "q.test",
                "uri": "/q?access_token=secret&page=1",
                "status_code": 200,
                "http": {
                    "version": "1.1",
                    "query_names": ["%61ccess_token", "access%5Ftoken", "%74oken", "api%5Fkey", "page%2B1"],
                    "request_headers": [],
                    "response_headers": [],
                    "auth": {},
                },
            },
            self.registry,
        )
        self.assertEqual(encoded.fields["http.query.names"].value, ["page+1"])
        self._assert_states_valid(encoded)

    def test_structured_payload_ignores_forged_session_id_and_sanitizes_uri(self) -> None:
        forged = map_payload(
            "http",
            {
                "uid": "C3",
                "method": "GET",
                "host": "evil.test",
                "uri": "http://user:pass@evil.test/acct?access_token=forged-secret&page=1",
                "status_code": 200,
                "http": {
                    "version": "1.1",
                    "uri_path": "/acct?token=forged-path-secret",
                    "query_names": ["access_token", "page"],
                    "request_headers": [],
                    "response_headers": [],
                    "auth": {"scheme": "Basic", "username": "alice", "session_id": "forged-session-id"},
                },
            },
            self.registry,
        )
        self.assertEqual(forged.fields["http.uri"].value, "http://evil.test/acct")
        self.assertEqual(forged.fields["http.uri_path"].value, "/acct")
        self.assertEqual(forged.fields["http.query.names"].value, ["page"])
        self.assertEqual(forged.fields["http.session_id"].state, "absent")
        self.assertEqual(forged.fields["http.session_id"].reason_code, "R_FIELD_STRUCTURALLY_ABSENT")
        serialized = json.dumps({k: v.to_json() for k, v in forged.fields.items()})
        for secret in ("user:pass", "forged-secret", "forged-session-id", "forged-path-secret", "access_token"):
            self.assertNotIn(secret, serialized)
        self._assert_states_valid(forged)

    def test_uri_sanitize_protocol_relative_malformed_and_referrer_redaction(self) -> None:
        cases = (
            ("//user:pass@host.test/p?token=secret", "//host.test/p"),
            ("http://user:pass#x@host", "http://"),
            ("http://user:pa?ss@q", "http://"),
            ("http://user:pass@host.test/ref?token=secret#frag", "http://host.test/ref"),
        )
        for raw, expected in cases:
            legacy = map_record(
                "http",
                self._record(
                    "http",
                    {
                        "uid": "C4",
                        "method": "GET",
                        "host": "host.test",
                        "uri": raw,
                        "referrer": raw,
                        "status_code": 200,
                    },
                ),
                self.registry,
            )
            self.assertEqual(legacy.fields["http.uri"].value, expected, raw)
            self.assertEqual(legacy.fields["http.referrer"].value, expected, raw)
            serialized = json.dumps({k: v.to_json() for k, v in legacy.fields.items()})
            for secret in ("user:pass", "pass@", "token=secret", "x@host", "pa?ss@q"):
                self.assertNotIn(secret, serialized, raw)
            self._assert_states_valid(legacy)

        structured = map_payload(
            "http",
            {
                "uid": "C5",
                "method": "GET",
                "host": "host.test",
                "uri": "//user:pass@host.test/p?token=secret",
                "status_code": 200,
                "http": {
                    "version": "1.1",
                    "referrer": "//refuser:refpass@ref.test/page?access_token=secret",
                    "query_names": ["token", "page_name"],
                    "request_headers": [],
                    "response_headers": [],
                    "auth": {},
                },
            },
            self.registry,
        )
        self.assertEqual(structured.fields["http.uri"].value, "//host.test/p")
        self.assertEqual(structured.fields["http.referrer"].value, "//ref.test/page")
        self.assertEqual(structured.fields["http.query.names"].value, ["page_name"])
        serialized = json.dumps({k: v.to_json() for k, v in structured.fields.items()})
        for secret in ("user:pass", "refuser:refpass", "refpass@", "token=secret", "access_token"):
            self.assertNotIn(secret, serialized)
        self._assert_states_valid(structured)

        malformed = map_payload(
            "http",
            {
                "uid": "C6",
                "method": "GET",
                "host": "host.test",
                "uri": "http://user:pass#x@host",
                "status_code": 200,
                "http": {"version": "1.1", "referrer": "http://user:pa?ss@q", "request_headers": [], "response_headers": [], "auth": {}},
            },
            self.registry,
        )
        self.assertEqual(malformed.fields["http.uri"].value, "http://")
        self.assertEqual(malformed.fields["http.referrer"].value, "http://")
        serialized = json.dumps({k: v.to_json() for k, v in malformed.fields.items()})
        for secret in ("user:pass", "pa?ss@q", "ss@q", "x@host"):
            self.assertNotIn(secret, serialized)
        self._assert_states_valid(malformed)

    def test_dns_unknown_enum_and_unknown_smb_action_fail_closed(self) -> None:
        dns_bad = map_record(
            "dns",
            self._record(
                "dns",
                {
                    "uid": "C1",
                    "query": "example.test",
                    "qtype_name": "FUTURE_RRTYPE",
                    "rcode_name": "NOERROR",
                    "answers": ["198.51.100.1"],
                },
            ),
            self.registry,
        )
        self.assertEqual(dns_bad.fields["dns.qtype_name"].state, "not_observed")
        self.assertEqual(dns_bad.fields["dns.qtype_name"].reason_code, "R_FIELD_ENUM_UNKNOWN")
        self.assertIn("R_FIELD_ENUM_UNKNOWN", dns_bad.health_reason_codes)
        self._assert_states_valid(dns_bad)

        rcode_bad = map_record(
            "dns",
            self._record(
                "dns",
                {"uid": "C1", "query": "example.test", "qtype_name": "A", "rcode_name": "FUTURE_RCODE"},
            ),
            self.registry,
        )
        self.assertEqual(rcode_bad.fields["dns.rcode_name"].reason_code, "R_FIELD_ENUM_UNKNOWN")

        dns_ok = map_record(
            "dns",
            self._record(
                "dns",
                {
                    "uid": "C1",
                    "query": "example.test",
                    "qtype_name": "HTTPS",
                    "rcode_name": "NOERROR",
                    "answers": ["1 . alpn=\"h2\""],
                },
            ),
            self.registry,
        )
        self.assertEqual(dns_ok.fields["dns.qtype_name"].value, "HTTPS")
        self.assertEqual(dns_ok.fields["dns.rcode_name"].value, "NOERROR")
        self._assert_states_valid(dns_ok)

        smb_bad = map_record(
            "smb_files",
            self._record(
                "smb_files",
                {
                    "uid": "C1",
                    "action": "FILE_FUTURE_ACTION",
                    "path": "\\\\server\\share",
                    "name": "x.txt",
                    "size": 1,
                },
            ),
            self.registry,
        )
        self.assertEqual(smb_bad.fields["smb.action"].state, "not_observed")
        self.assertEqual(smb_bad.fields["smb.action"].reason_code, "R_FIELD_ENUM_UNKNOWN")
        self.assertIn("R_FIELD_ENUM_UNKNOWN", smb_bad.health_reason_codes)
        self._assert_states_valid(smb_bad)

    def test_smb_dual_segment_paths_single_write_and_v061_legacy_compat(self) -> None:
        # Authority registry v0.7 active overlay registers exact dual-segment names.
        for name in ("smb.mapping.path", "smb.file.path"):
            authority = self.registry.match(name)
            self.assertEqual(authority.domain, "smb")
            self.assertEqual(authority.authoritative_source, "zeek")
            self.assertEqual(authority.compatible_sources, ("zeek", "suricata"))
            state = build_field_state(self.registry, name, value="\\\\srv\\share", source="zeek")
            self.assertEqual(state.state, "present")
            self.assertEqual(state.value, "\\\\srv\\share")
        with self.assertRaisesRegex(ZeekContractError, "E_FIELD_UNKNOWN"):
            self.registry.match("smb.mapping.other")

        # Normalize registry accepts both exact names and keeps the pattern exact.
        for name in ("smb.mapping.path", "smb.file.path"):
            rule = self.normalize_registry.field_rule(name)
            self.assertEqual(rule.domain, "smb")
            self.assertEqual(rule.authoritative_source, "zeek")
            self.assertEqual(rule.compatible_sources, ("zeek", "suricata"))
        from xbits_ntm.normalize.errors import FieldNormalizationError

        with self.assertRaises(FieldNormalizationError):
            self.normalize_registry.field_rule("smb.file.other")

        mapping_table_rows = mapping_table()
        table_targets = {(row["log_path"], row["target_field"]) for row in mapping_table_rows}
        self.assertIn(("smb_mapping", "smb.mapping.path"), table_targets)
        self.assertIn(("smb_files", "smb.file.path"), table_targets)
        self.assertNotIn(("smb_mapping", "smb.path"), table_targets)
        self.assertNotIn(("smb_files", "smb.path"), table_targets)

        mapping_record = map_record(
            "smb_mapping",
            self._record(
                "smb_mapping",
                {
                    "uid": "C1",
                    "path": "\\\\server\\share",
                    "service": "Microsoft Network File System",
                    "native_file_system": "NTFS",
                    "share_type": "DISK",
                    "username": "corp\\Alice",
                    "status": "0x00000000",
                },
            ),
            self.registry,
        )
        self.assertEqual(mapping_record.fields["smb.mapping.path"].state, "present")
        self.assertEqual(mapping_record.fields["smb.mapping.path"].value, "\\\\server\\share")
        self.assertNotIn("smb.path", mapping_record.fields)
        self.assertNotIn("smb.file.path", mapping_record.fields)
        self._assert_states_valid(mapping_record)

        files_record = map_record(
            "smb_files",
            self._record(
                "smb_files",
                {
                    "uid": "C1",
                    "action": "FILE_OPEN",
                    "path": "\\\\server\\share",
                    "name": "report.txt",
                    "size": 1024,
                    "fuid": "F1",
                },
            ),
            self.registry,
        )
        self.assertEqual(files_record.fields["smb.file.path"].state, "present")
        self.assertEqual(files_record.fields["smb.file.path"].value, "\\\\server\\share")
        self.assertNotIn("smb.path", files_record.fields)
        self.assertNotIn("smb.mapping.path", files_record.fields)
        self._assert_states_valid(files_record)

        # Frozen v0.6.1 legacy payload with smb.path remains valid/consumable,
        # but v0.7 mapping never emits or falls back to it.
        legacy = {
            "value": "\\\\server\\share",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        normalized_legacy = normalize_engine_field_states(
            self.normalize_registry,
            "zeek",
            {"smb.path": legacy},
            default_source="zeek",
        )
        self.assertEqual(normalized_legacy["smb.path"]["state"], "present")
        self.assertEqual(self.normalize_registry.field_rule("smb.path").domain, "smb")
        self.assertNotIn("smb.path", mapping_record.fields)
        self.assertNotIn("smb.path", files_record.fields)

    def test_capture_loss_fields_and_bucket_alignment(self) -> None:
        mapped = map_record(
            "capture_loss",
            self._record(
                "capture_loss",
                {
                    "ts": 1797206401.0,
                    "ts_delta": 60.0,
                    "peer": "zeek-01",
                    "gaps": 5,
                    "acks": 1000,
                    "percent_lost": 0.5,
                },
            ),
            self.registry,
        )
        self.assertEqual(mapped.fields["capture_loss.peer"].value, "zeek-01")
        self.assertEqual(mapped.fields["capture_loss.loss"].value, 0.5)
        self.assertEqual(mapped.fields["capture_loss.intervals"].value, 60.0)
        self.assertEqual(mapped.fields["capture_loss.gaps"].value, 5)
        self._assert_states_valid(mapped)

        missing = map_record(
            "capture_loss", self._record("capture_loss", {"ts": 1797206401.0}), self.registry
        )
        self.assertEqual(missing.fields["capture_loss.peer"].reason_code, "R_MALFORMED_RECORD")
        self.assertEqual(missing.fields["capture_loss.loss"].reason_code, "R_ANALYZER_UNAVAILABLE")
        self._assert_states_valid(missing)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "ts_delta", "peer", "gaps", "acks", "percent_lost"),
                ("time", "interval", "string", "count", "count", "double"),
                [
                    ("1797206401.0", 60.0, "peer-a", 1, 1000, 0.1),
                    ("1797206461.0", 60.0, "peer-b", 999, 1000, 99.9),
                ],
            )
            log_set = read_zeek_log_set(
                root, required_paths=("capture_loss",), instance_id="zeek-1"
            )
            observation = evaluate_capture_loss(log_set)
            self.assertTrue(observation.loss_reconciled)
            self.assertEqual(observation.reconciliation_state, "verified")
            self.assertEqual(observation.reconcile_basis, "rowwise")
            self.assertEqual(observation.aggregate_gaps, 1000)
            self.assertEqual(len(observation.reconciliation), 2)
            for bucket in observation.reconciliation:
                data = bucket.to_json()
                self.assertIn("ts", data)
                self.assertIn("loss", data)
                self.assertIn("intervals", data)
                self.assertEqual(data["status"], "verified")

            helpers.write_zeek_log(
                root,
                "capture_loss.log",
                "capture_loss",
                ("ts", "peer", "gaps", "acks", "percent_lost"),
                ("time", "string", "count", "count", "double"),
                [("1797206401.0", "zeek", 5, 1000, 150.0)],
            )
            with self.assertRaises(ZeekParseError):
                evaluate_capture_loss(
                    read_zeek_log_set(root, required_paths=("capture_loss",), instance_id="zeek-1")
                )

    def test_golden_events_cover_all_seven_logs_and_payload_digests(self) -> None:
        delivery = json.loads(
            (ROOT / "poc" / "zeek-site" / "delivery-manifest.json").read_text(encoding="utf-8")
        )
        events = delivery["golden_events"]["events"]
        self.assertEqual(
            set(events), {"conn", "http", "tls", "dns", "smb", "capture_loss", "weird"}
        )
        for family, meta in events.items():
            event_path = EXAMPLES / meta["name"]
            self.assertTrue(event_path.is_file(), family)
            doc = json.loads(event_path.read_text(encoding="utf-8"))
            payload = doc["payload"]
            self.assertEqual(doc["payload_bytes"], len(payload.encode("utf-8")), family)
            self.assertEqual(
                doc["payload_sha256"],
                delivery["examples"][meta["name"]]["payload_sha256"],
                family,
            )
            parsed = json.loads(payload)
            self.assertIsInstance(parsed, dict, family)


if __name__ == "__main__":
    unittest.main()
