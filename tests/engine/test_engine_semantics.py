"""CI-runnable semantic contracts for the Zeek/nDPI PR #59 round-2 fixes.

The full container/Kafka/Kafka-gateway matrix in run_gateway_e2e.py still runs
on the dedicated 196.44 host (needs the frozen images, Kafka broker and root
socket-group setup). These tests cover the stable subset directly in CI:
- B2 structured script/plugin constraints (valid Basic username, 1xx
  isolation, real RawHttpTap line_range, session_id always null);
- B2 pcap generator and expected real raw line ranges;
- B4 gateway socket group mapping/source checks (runtime Go tests also run in
  the capture-gateway-p0 job);
- B5 compiled pure lifecycle/unclassified decision helpers plus serialization
  source invariants.
"""
from __future__ import annotations

import importlib.util
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "poc" / "zeek-site"
PLUGIN = ROOT / "poc" / "zeek-plugin-xbits-logwriter"
NDPI = ROOT / "poc" / "xbits-ndpi-exporter"
GATEWAY = ROOT / "poc" / "xbits-kafka-connector-gateway"


def load_e2e_module():
    path = ROOT / "tests" / "engine" / "run_gateway_e2e.py"
    spec = importlib.util.spec_from_file_location("run_gateway_e2e", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ZeekHttpStructuredContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.structured = (SITE / "site" / "xbits-http-structured.zeek").read_text(encoding="utf-8")
        cls.raw_tap_cc = (PLUGIN / "src" / "RawHttpTap.cc").read_text(encoding="utf-8")
        cls.raw_tap_h = (PLUGIN / "src" / "RawHttpTap.h").read_text(encoding="utf-8")
        cls.plugin_cc = (PLUGIN / "src" / "Plugin.cc").read_text(encoding="utf-8")

    def test_basic_username_only_from_valid_user_pass(self):
        self.assertIn("is_valid_base64_token", self.structured)
        self.assertIn("is_valid_basic_username", self.structured)
        self.assertIn("local colon = strstr(decoded, \":\");", self.structured)
        self.assertIn("if ( colon <= 1 || colon >= |decoded| )", self.structured)
        self.assertNotIn("else if ( |decoded| > 0 )", self.structured)
        self.assertNotIn("t$auth_username = decoded", self.structured)
        self.assertIn("if ( ! is_valid_base64_token(token) )", self.structured)

    def test_session_id_never_derived_from_cookie(self):
        self.assertIn("http.auth.session_id is intentionally always null", self.structured)
        # No assignment ever populates auth_session_id (declaration only), and
        # auth_json never reads Cookie content/hash into session_id.
        import re
        self.assertIsNone(re.search(r"auth_session_id\s*=", self.structured))
        auth_json = self.structured.split("function auth_json", 1)[1].split(
            "function raw_ref_object", 1
        )[0]
        session_line = [line for line in auth_json.splitlines() if "local session_id" in line]
        self.assertEqual(1, len(session_line))
        self.assertIn("t?$auth_session_id", session_line[0])
        self.assertNotIn("cookie", session_line[0].lower())
        self.assertNotIn("hash", auth_json.lower())

    def test_1xx_response_headers_isolated_from_final(self):
        self.assertIn("last_response_interim", self.structured)
        self.assertIn("if ( code >= 100 && code <= 199 )", self.structured)
        self.assertIn("t$resp_headers = vector();", self.structured)
        # Interim headers are discarded and do not alter status_code/reply_version.
        interim = self.structured.split("if ( code >= 100 && code <= 199 )", 1)[1].split("else", 1)[0]
        self.assertNotIn("t$status_code", interim)
        self.assertNotIn("headers_json", interim)
        # http_message_done skips interim and defers until raw line range arrives.
        done = self.structured.split("event http_message_done", 1)[1].split("event connection_state_remove", 1)[0]
        self.assertIn("t$last_response_interim", done)
        self.assertIn("compute_line_range", done)

    def test_raw_ref_line_range_comes_from_raw_tap_event(self):
        self.assertNotIn("|t$req_headers| + |t$resp_headers| + 2", self.structured)
        self.assertNotIn("line_count", self.structured)
        self.assertIn("xbits_http_raw_block", self.structured)
        self.assertIn("compute_line_range", self.structured)
        self.assertIn("XbitsHttpRaw::raw_enabled && has_raw", self.structured)
        self.assertIn("XbitsHttpStructured::xbits_http_raw_block", self.raw_tap_cc)
        self.assertIn("RawHttpTap(const zeek::Connection* conn)", self.raw_tap_h)
        self.assertIn("RawHttpTap>(conn)", self.plugin_cc)
        # Line accounting must be byte-derived including terminating blank line.
        self.assertIn("if (byte == '\\n')", self.raw_tap_cc)
        self.assertIn("raw_line_cursor_ + lines", self.raw_tap_cc)
        self.assertIn("EmitRawBlockEvent(is_orig, line_start, line_end)", self.raw_tap_cc)

    def test_contains_credentials_is_presence_based_not_hardcoded(self):
        self.assertNotIn("raw_ref_object(ref_id, raw_state, line_start, line_end, T,", self.structured)
        self.assertIn("contains_credentials: bool;", self.structured)
        self.assertIn("$contains_credentials=F,", self.structured)
        self.assertIn("t$contains_credentials = uri_contains_credentials(unescaped_URI);", self.structured)
        self.assertIn("t$contains_credentials = T;", self.structured)
        self.assertIn("t$contains_credentials, \"\")", self.structured)
        self.assertIn("function uri_contains_credentials", self.structured)
        self.assertIn("credential_query_markers", self.structured)
        # Frozen examples keep empty-block=false and credential-bearing=true.
        empty = json.loads((SITE / "examples" / "event-zeek-http-structured-empty-block.json").read_text(encoding="utf-8"))
        empty_payload = json.loads(empty["payload"])
        self.assertIs(empty_payload["http"]["raw_ref"]["contains_credentials"], False)
        for name in (
            "event-zeek-http-structured.json",
            "event-zeek-http-structured-folded.json",
            "event-zeek-http-structured-1xx.json",
            "event-zeek-http-structured-nocolon.json",
        ):
            doc = json.loads((SITE / "examples" / name).read_text(encoding="utf-8"))
            payload = json.loads(doc["payload"])
            self.assertIs(payload["http"]["raw_ref"]["contains_credentials"], True, name)

    def test_manifest_documents_round2_semantics(self):
        delivery = json.loads((SITE / "delivery-manifest.json").read_text(encoding="utf-8"))
        notes = json.dumps(delivery, sort_keys=True)
        self.assertIn("session_id", notes)
        self.assertIn("line_range", notes)
        self.assertIn("RawHttpTap", notes)
        inventory = json.loads((SITE / "inventory.json").read_text(encoding="utf-8"))
        text = json.dumps(inventory, sort_keys=True)
        self.assertIn("session_id", text)
        self.assertIn("raw_ref", text)


class E2EPcapGeneratorContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e2e = load_e2e_module()

    def test_http_pcap_line_ranges_match_real_raw_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "http.pcap"
            info = self.e2e.generate_http_pcap(pcap)
            self.assertGreater(pcap.stat().st_size, 0)
            tx = info["transactions"]
            self.assertTrue(info["req"].startswith(b"GET /acct"))
            self.assertIn(b"X-Fold: one\r\n\tcontinued\r\n  more\r\n", info["req"])
            self.assertIn(b"Authorization: Basic dXNlcjpwYXNzd29yZA==", info["req"])
            self.assertIn(b"Cookie: session=review-cookie; sid=abcd", info["req"])
            self.assertEqual([1, info["req"].count(b"\n") + sum(
                b.count(b"\n") for b in tx["/acct"]["resp_blocks"])], tx["/acct"]["line_range"])
            # 100 Continue block lines must be counted between request and final response.
            cont = tx["/continue"]
            self.assertEqual(len(cont["resp_blocks"]), 2)
            self.assertIn(b"HTTP/1.1 100 Continue", cont["resp_blocks"][0])
            self.assertEqual([1, 12], cont["line_range"])
            for uri, item in tx.items():
                expected_end = sum(b.count(b"\n") for b in item["raw_blocks"])
                self.assertEqual([1, expected_end], item["line_range"], uri)
                self.assertGreaterEqual(expected_end, 2, uri)
            self.assertEqual(len(info["raw_blocks"]), 17)
            self.assertIn("/empty", tx)
            self.assertEqual(tx["/empty"]["line_range"], [1, 5])
            self.assertIs(tx["/empty"]["contains_credentials"], False)
            self.assertIs(tx["/acct"]["contains_credentials"], True)
            self.assertIs(tx["/long"]["contains_credentials"], False)
            self.assertIs(tx["/querytoken"]["contains_credentials"], True)
            self.assertTrue(any("topsecretpassword123" in s for s in info["secrets"]))
            self.assertNotIn(b"hello not http", b"".join(info["raw_blocks"]))

    def test_ndpi_pcap_has_halfclose_positive_and_negative_flows(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "ndpi.pcap"
            self.e2e.generate_ndpi_pcap(pcap)
            self.assertGreater(pcap.stat().st_size, 0)


class GatewaySocketGroupSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.group_go = (GATEWAY / "internal" / "ingress" / "socket_group.go").read_text(encoding="utf-8")
        cls.listener_go = (GATEWAY / "internal" / "ingress" / "listener.go").read_text(encoding="utf-8")
        cls.main_go = (GATEWAY / "cmd" / "xbits-kafka-connector-gateway" / "main.go").read_text(encoding="utf-8")

    def test_engine_group_mapping_and_fail_closed(self):
        for group in ("xbits-io-zeek", "xbits-io-ndpi", "xbits", "xbits-io-suricata"):
            self.assertIn(group, self.group_go)
        self.assertIn("user.LookupGroup", self.group_go)
        self.assertIn("os.Chown", self.group_go)
        self.assertIn("os.Chmod", self.group_go)
        self.assertIn("required socket group", self.group_go)
        self.assertIn("ApplySocketGroupOwnership", self.listener_go)
        self.assertIn("validateSocketGroups", self.main_go)
        self.assertIn("SocketGroupForBinding(binding.Engine, binding.Stream)", self.main_go)
        self.assertNotIn("ingress.Listen(binding.SocketPath, 0o660)", self.main_go)
        self.assertNotIn("ingress.ListenDatagram(binding.SocketPath, 0o660)", self.main_go)


class NdpiLifecycleHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (NDPI / "xbits_ndpi_exporter.c").read_text(encoding="utf-8")
        cls.header = (NDPI / "xbits_flow_lifecycle.h").read_text(encoding="utf-8")

    def test_b5_single_fin_does_not_complete_and_rst_does(self):
        compiler = shutil.which("gcc") or shutil.which("cc")
        if compiler is None:
            self.skipTest("C compiler is required for flow lifecycle helper test")
        harness = r'''
#include <assert.h>
#include <string.h>
#include "xbits_flow_lifecycle.h"
int main(void) {
    struct xbits_tcp_lifecycle s;
    memset(&s, 0, sizeof(s));
    /* client-first FIN is half-close: keep processing server response */
    assert(xbits_tcp_lifecycle_note(&s, 1, 1, 0) == 0);
    assert(!s.closed && s.fin_src && !s.fin_dst);
    assert(xbits_tcp_lifecycle_note(&s, 0, 0, 0) == 0);
    /* server FIN completes bidirectionally once */
    assert(xbits_tcp_lifecycle_note(&s, 0, 1, 0) == 1);
    assert(s.closed);
    assert(xbits_tcp_lifecycle_note(&s, 0, 1, 0) == 0);

    memset(&s, 0, sizeof(s));
    assert(xbits_tcp_lifecycle_note(&s, 1, 1, 0) == 0);
    assert(xbits_tcp_lifecycle_note(&s, 0, 1, 0) == 1);

    memset(&s, 0, sizeof(s));
    /* terminal RST completes regardless of FIN direction */
    assert(xbits_tcp_lifecycle_note(&s, 1, 0, 1) == 1);
    assert(xbits_tcp_lifecycle_note(&s, 0, 1, 0) == 0);

    assert(xbits_classification_is_unknown(0, 1, 0) == 1);
    assert(xbits_classification_is_unknown(7, 0, 0) == 1);
    assert(xbits_classification_is_unknown(7, 1, 1) == 1);
    assert(xbits_classification_is_unknown(7, 1, 0) == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "harness.c"
            binary = Path(tmp) / "harness"
            src.write_text(harness, encoding="utf-8")
            cp = subprocess.run(
                [compiler, "-std=c11", "-Wall", "-Wextra", f"-I{NDPI}", str(src), "-o", str(binary)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)

    def test_b5_unknown_derived_fields_forced_consistent(self):
        # Giveup is the single finalization source; no fallback to stale detected.
        self.assertNotIn("final = finalized", self.source)
        self.assertNotIn("ndpi_protocol final = flow->detected", self.source)
        self.assertIn("xbits_tcp_lifecycle_note", self.source)
        self.assertIn("flow->ndpi_flow->detected_protocol_stack[0] == NDPI_PROTOCOL_UNKNOWN", self.source)
        # Unknown branch nulls derived fields and omits stale TLS/QUIC extensions.
        unknown_branch = self.source.split("if (classification_unknown)", 1)[1].split("const char *application", 1)[0]
        self.assertIn("proto_id = 0", unknown_branch)
        self.assertNotIn("final = flow->detected", self.source)
        self.assertNotIn("final = finalized", self.source)
        self.assertIn("classification_unknown ? 0 : final.proto.master_protocol", self.source)
        self.assertIn('"Unrated"', self.source)
        self.assertIn('? "Unspecified"', self.source)
        self.assertIn("!classification_unknown && proto_id != 0", self.source)
        self.assertIn("if (ok && !classification_unknown && !xbits_append_tls_quic_json", self.source)
        # Single-direction FIN must not emit/freeze before bidirectional close.
        self.assertNotIn("bool tcp_closed", self.source)
        self.assertNotIn("if (tcp_closed", self.source)
        self.assertIn("flow->tcp_lifecycle", self.source)


class NdpiNormalizationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (NDPI / "xbits_ndpi_exporter.c").read_text(encoding="utf-8")
        cls.header = (NDPI / "xbits_normalization.h").read_text(encoding="utf-8")

    def test_exporter_configures_and_reads_back_before_finalize(self):
        self.assertIn('#include "xbits_normalization.h"', self.source)
        configure = self.source.split(
            "static bool xbits_configure_ndpi_normalization", 1
        )[1].split("static bool xbits_remove_normalization_receipt", 1)[0]
        self.assertIn('"metadata.ja3s_fingerprint"', configure)
        self.assertIn('"metadata.ja4c_fingerprint"', configure)
        self.assertIn('"max_num_blocks_to_analyze"', configure)
        self.assertIn('ndpi_set_config(ndpi, "tls"', configure)
        self.assertIn('ndpi_get_config(ndpi, "tls"', configure)
        self.assertIn("xbits_norm_write_receipt(", self.source)
        configure_pos = self.source.index(
            "xbits_configure_ndpi_normalization(exporter.ndpi_str, &normalization"
        )
        finalize_pos = self.source.index("ndpi_finalize_initialization(exporter.ndpi_str)")
        receipt_pos = self.source.index("xbits_norm_write_receipt(")
        self.assertLess(configure_pos, finalize_pos)
        self.assertGreater(receipt_pos, self.source.index("pcap_open_offline("))
        self.assertGreater(receipt_pos, self.source.index("pcap_open_live("))

    def test_canonical_snapshot_and_receipt_contract_with_c_parser(self):
        compiler = shutil.which("gcc") or shutil.which("cc")
        if compiler is None:
            self.skipTest("C compiler is required for nDPI normalization contract test")

        def encode(ja3s: bool, ja4c: bool, blocks: int) -> tuple[bytes, str]:
            prefix = (
                "schema=xbits.ndpi.normalization.v1\n"
                f"ja3s_fingerprint_enabled={str(ja3s).lower()}\n"
                f"ja4c_fingerprint_enabled={str(ja4c).lower()}\n"
                f"tls_max_blocks={blocks}\n"
            ).encode("utf-8")
            digest = hashlib.sha256(prefix).hexdigest()
            return prefix + f"config_sha256={digest}\n".encode("utf-8"), digest

        default_raw, default_digest = encode(True, True, 0)
        changed_raw, changed_digest = encode(False, True, 32)
        out_of_range_raw, _ = encode(True, True, 257)
        self.assertEqual(
            default_digest,
            "b1556cad35b780414798d624ff1f5d4fa4765c16369d75f4f3a272ca227cea08",
        )
        self.assertEqual(
            changed_digest,
            "b69fc9190c353316c20111ff711b1e8598895cff9eead4c62ce92f39ca5e8ebf",
        )
        bad_hash_raw = changed_raw.replace(
            changed_digest.encode("ascii"), b"0" * 64
        )
        exporter_digest = "0123456789abcdef" * 4

        harness = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "xbits_normalization.h"

int main(int argc, char **argv) {
    assert(argc == 7);
    struct xbits_norm_config cfg;
    struct xbits_norm_config changed;
    char err[256];
    char normalized[65];

    assert(xbits_norm_load(argv[1], &cfg, err, sizeof(err)));
    assert(cfg.present && cfg.ja3s_fingerprint_enabled && cfg.ja4c_fingerprint_enabled);
    assert(cfg.tls_max_blocks == 0);
    assert(strcmp(cfg.config_sha256, "b1556cad35b780414798d624ff1f5d4fa4765c16369d75f4f3a272ca227cea08") == 0);

    assert(xbits_norm_load(argv[2], &changed, err, sizeof(err)));
    assert(changed.present && !changed.ja3s_fingerprint_enabled && changed.ja4c_fingerprint_enabled);
    assert(changed.tls_max_blocks == 32);
    assert(strcmp(changed.config_sha256, "b69fc9190c353316c20111ff711b1e8598895cff9eead4c62ce92f39ca5e8ebf") == 0);

    assert(!xbits_norm_load(argv[3], &cfg, err, sizeof(err)));
    assert(!xbits_norm_load(argv[4], &cfg, err, sizeof(err)));
    assert(!xbits_norm_load(argv[5], &cfg, err, sizeof(err)));

    assert(xbits_sha256_normalize(" sha256:ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 \n", normalized));
    assert(strcmp(normalized, "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") == 0);
    assert(!xbits_sha256_normalize("not-a-digest", normalized));

    assert(xbits_norm_write_receipt(argv[6], &changed, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", err, sizeof(err)));
    return 0;
}
'''

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            default_path = root / "default.conf"
            changed_path = root / "changed.conf"
            bad_hash_path = root / "bad-hash.conf"
            out_of_range_path = root / "out-of-range.conf"
            symlink_path = root / "symlink.conf"
            receipt_path = root / "normalization.receipt.json"
            default_path.write_bytes(default_raw)
            changed_path.write_bytes(changed_raw)
            bad_hash_path.write_bytes(bad_hash_raw)
            out_of_range_path.write_bytes(out_of_range_raw)
            symlink_path.symlink_to(changed_path)

            source_path = root / "harness.c"
            binary_path = root / "harness"
            source_path.write_text(harness, encoding="utf-8")
            compile_result = subprocess.run(
                [
                    compiler,
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror=implicit-function-declaration",
                    f"-I{NDPI}",
                    str(source_path),
                    "-o",
                    str(binary_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
            run_result = subprocess.run(
                [
                    str(binary_path),
                    str(default_path),
                    str(changed_path),
                    str(bad_hash_path),
                    str(out_of_range_path),
                    str(symlink_path),
                    str(receipt_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run_result.returncode, 0, run_result.stderr)
            self.assertEqual(
                json.loads(receipt_path.read_text(encoding="utf-8")),
                {
                    "schema": "xbits.ndpi.normalization.receipt.v1",
                    "ja3s_fingerprint_enabled": False,
                    "ja4c_fingerprint_enabled": True,
                    "tls_max_blocks": 32,
                    "config_sha256": changed_digest,
                    "exporter_config_sha256": exporter_digest,
                },
            )


if __name__ == "__main__":
    unittest.main()
