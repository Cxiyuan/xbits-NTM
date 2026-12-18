from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.zeek import helpers
from xbits_ntm.zeek.authority import build_field_state
from xbits_ntm.zeek.errors import ZeekContractError
from xbits_ntm.zeek.mapping import map_record, mapping_table, normalize_log_path
from xbits_ntm.zeek.reader import read_zeek_log_set


class AuthorityMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = helpers.field_registry()

    def _log_set(self, root: Path):
        helpers.build_full_log_set(root)
        return read_zeek_log_set(
            root,
            required_paths=("conn", "ssl", "x509", "smb", "smtp", "ftp", "kerberos", "capture_loss"),
            instance_id="zeek-1",
        )

    def test_certificate_and_server_alpn_are_zeek_authoritative(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            ssl_log = log_set.logs["ssl"][0]
            ssl = map_record("ssl", ssl_log.records[0], self.registry)
            self.assertEqual(ssl.fields["tls.sni"].value, "server.example")
            self.assertEqual(ssl.fields["tls.negotiated_alpn"].value, "h2")
            self.assertNotIn("tls.next_protocol", ssl.fields)
            self.assertEqual(ssl.fields["tls.established"].value, True)
            x509 = map_record("x509", log_set.logs["x509"][0].records[0], self.registry)
            self.assertEqual(x509.fields["tls.cert.subject"].value, "/CN=server.example")
            self.assertEqual(x509.fields["tls.cert.not_after"].value, 1810000000.0)
            self.assertEqual(x509.fields["tls.cert.is_ca"].value, True)
            self.assertEqual(x509.fields["tls.san.dns"].value, ["server.example"])
            self.assertEqual(x509.fields["tls.san.ip"].value, ["198.51.100.20"])
            self.assertNotIn("tls.san.email", x509.fields)

    def test_present_state_survives_unavailable_foreign_authority(self) -> None:
        state = build_field_state(
            self.registry,
            "feature.demo_projection",
            value="derived-value",
            source="zeek",
            authority_available=False,
        )
        self.assertEqual(state.state, "present")
        self.assertEqual(state.value, "derived-value")
        self.assertFalse(state.authority_available)
        self.assertNotIn("authority_available", state.to_json())

    def test_ja3_and_full_alpn_sets_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            mapped = map_record("ssl", log_set.logs["ssl"][0].records[0], self.registry)
            self.assertEqual(
                set(mapped.refused_fields),
                {"ja3", "ja3s", "client_alpns", "server_alpns"},
            )
            for name in ("tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns", "tls.server_alpns"):
                self.assertNotIn(name, mapped.fields)
            with self.assertRaisesRegex(ZeekContractError, "compatible"):
                build_field_state(self.registry, "tls.ja3", value="deadbeef", source="zeek")
            with self.assertRaisesRegex(ZeekContractError, "compatible"):
                build_field_state(self.registry, "tls.client_alpns", value=["h2"], source="zeek")

    def test_smb_identity_is_mapped_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            mapped = map_record("smb_mapping", log_set.logs["smb"][0].records[0], self.registry)
            self.assertEqual(mapped.fields["smb.username"].value, "corp\\Alice")
            self.assertEqual(mapped.fields["smb_domain"].value, "CORP")
            self.assertEqual(mapped.fields["smb_user"].value, "Alice")
            self.assertEqual(mapped.fields["smb.status_class"].value, "success")

    def test_unknown_fields_and_logs_are_rejected(self) -> None:
        with self.assertRaisesRegex(ZeekContractError, "E_FIELD_UNKNOWN"):
            self.registry.match("tls.bogus")
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            with self.assertRaisesRegex(ZeekContractError, "unsupported Zeek log"):
                map_record("notice", log_set.logs["conn"][0].records[0], self.registry)

    def test_mapping_table_and_path_normalization(self) -> None:
        rows = mapping_table()
        self.assertTrue(any(row["target_field"] == "tls.negotiated_alpn" for row in rows))
        self.assertTrue(any(row["target_field"] == "kerberos.client" for row in rows))
        targets = {row["target_field"] for row in rows}
        self.assertIn("smb.mapping.path", targets)
        self.assertIn("smb.file.path", targets)
        self.assertNotIn("smb.path", targets)
        self.assertEqual(normalize_log_path("/logs/conn.log"), "conn")

    def test_v07_smb_path_mapping_is_single_write(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            mapped = map_record("smb_mapping", log_set.logs["smb"][0].records[0], self.registry)
            self.assertEqual(mapped.fields["smb.mapping.path"].value, "\\\\server\\share")
            self.assertNotIn("smb.path", mapped.fields)


if __name__ == "__main__":
    unittest.main()
