"""D4: Zeek field mapping shares the active four-state/reason registry."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xbits_ntm.normalize.registry import normalize_engine_field_states
from xbits_ntm.zeek.mapping import map_record, mapping_table, normalize_log_path
from xbits_ntm.zeek.reader import read_zeek_log_set

from tests.normalize.support import ContractFixture
from tests.zeek import helpers


class D4ZeekMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def _log_set(self, root: Path):
        helpers.build_full_log_set(root)
        return read_zeek_log_set(
            root,
            required_paths=("conn", "ssl", "x509", "smb", "smtp", "ftp", "kerberos", "capture_loss"),
            instance_id="zeek-1",
        )

    def test_zeek_fields_validate_through_unified_active_registry(self) -> None:
        from xbits_ntm.normalize.registry import FrozenRegistry

        normalize_registry = FrozenRegistry(self.contract.bundle)
        field_registry = helpers.field_registry()
        with tempfile.TemporaryDirectory() as temporary:
            log_set = self._log_set(Path(temporary))
            mapped = {
                "conn": map_record("conn", log_set.logs["conn"][0].records[0], field_registry),
                "ssl": map_record("ssl", log_set.logs["ssl"][0].records[0], field_registry),
                "x509": map_record("x509", log_set.logs["x509"][0].records[0], field_registry),
            }
        active_reasons = normalize_registry.active_reason_codes()
        for log_path, result in mapped.items():
            with self.subTest(log_path=log_path):
                fields = {
                    name: state.to_json() for name, state in result.fields.items()
                }
                normalized = normalize_engine_field_states(
                    normalize_registry, "zeek", fields, default_source="zeek"
                )
                self.assertEqual(set(fields), set(normalized))
                for name, state in normalized.items():
                    self.assertIn(
                        state["state"],
                        {"present", "absent", "not_observed", "not_applicable"},
                        name,
                    )
                    if state["state"] == "present":
                        self.assertIsNotNone(state["value"], name)
                        self.assertIsNone(state["reason_code"], name)
                    else:
                        self.assertIsNone(state["value"], name)
                        self.assertIn(state["reason_code"], active_reasons, name)
        for retired in ("R_HEADER_REDACTION_FAILED", "R_FILE_CONTENT_DECISION_PENDING"):
            self.assertNotIn(retired, active_reasons)

    def test_log_path_normalizes_double_slashes(self) -> None:
        self.assertEqual("conn", normalize_log_path("/logs//conn.log"))
        self.assertEqual("conn", normalize_log_path("//logs///conn.log"))
        self.assertEqual("conn", normalize_log_path("logs/./conn.log"))

    def test_v07_smb_dual_segment_paths_validate_through_active_registry(self) -> None:
        from xbits_ntm.normalize.registry import FrozenRegistry, normalize_engine_field_states
        from xbits_ntm.zeek.authority import build_field_state

        normalize_registry = FrozenRegistry(self.contract.bundle)
        field_registry = helpers.field_registry()
        for name in ("smb.mapping.path", "smb.file.path"):
            state = build_field_state(
                field_registry, name, value="\\\\server\\share", source="zeek"
            ).to_json()
            normalized = normalize_engine_field_states(
                normalize_registry, "zeek", {name: state}, default_source="zeek"
            )
            self.assertEqual(normalized[name]["state"], "present", name)
        # Legacy frozen v0.6.1 field name remains valid for old payloads.
        legacy = {
            "value": "\\\\server\\share",
            "state": "present",
            "source": "zeek",
            "derived": False,
            "reason_code": None,
            "loss_window_pct": None,
        }
        normalized = normalize_engine_field_states(
            normalize_registry, "zeek", {"smb.path": legacy}, default_source="zeek"
        )
        self.assertEqual(normalized["smb.path"]["state"], "present")

    def test_mapping_table_keeps_canonical_names_and_no_legacy_aliases(self) -> None:
        rows = mapping_table()
        targets = {row["target_field"] for row in rows}
        for canonical in (
            "conn.ts",
            "conn.community_id",
            "tls.sni",
            "tls.version",
            "tls.cert.subject",
            "tls.cert.not_after",
            "http.host",
            "dns.query",
        ):
            self.assertIn(canonical, targets)
        legacy = {
            "ndpi.proto_app",
            "ndpi.proto_master",
            "ndpi.proto_app_by_port",
            "ndpi.model_version",
        }
        self.assertFalse(legacy & targets)


if __name__ == "__main__":
    unittest.main()
