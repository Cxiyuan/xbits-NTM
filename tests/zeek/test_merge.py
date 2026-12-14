from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tests.zeek import helpers
from xbits_ntm.zeek.inventory import ZeekInventory
from xbits_ntm.zeek.merge import merge_log_set
from xbits_ntm.zeek.reader import read_zeek_log_set

REQUIRED_LOGS = ("conn", "ssl", "x509", "smb", "smtp", "ftp", "kerberos", "capture_loss")


class MergeGoldenTests(unittest.TestCase):
    def _merge(self, root: Path, *, inventory_value=None, manifest=None, **kwargs):
        helpers.build_full_log_set(root, **kwargs)
        log_set = read_zeek_log_set(root, required_paths=REQUIRED_LOGS, instance_id="zeek-1")
        registry = helpers.field_registry()
        inventory = ZeekInventory.from_json(inventory_value or helpers.zeek_inventory())
        return merge_log_set(
            log_set,
            registry,
            inventory,
            manifest or helpers.run_manifest("offline"),
            sampled_at="2026-12-14T00:00:01.000000Z",
            sample_interval_ms=1000,
            epoch=1,
        )

    def test_full_log_set_merges_into_one_session(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(Path(temporary))
            self.assertEqual(len(result.sessions), 1)
            session = result.sessions[0]
            self.assertEqual(session.uid, "C1")
            self.assertTrue(session.complete)
            self.assertEqual(session.community_id, "1:testcid")
            self.assertEqual(session.community_id_source, "zeek_policy")
            self.assertEqual(session.community_id_state, "present")
            self.assertEqual(
                set(session.protocols),
                {"ssl", "x509", "smb_mapping", "smtp", "ftp", "kerberos"},
            )
            self.assertEqual(session.fields["tls.cert.subject"].value, "/CN=server.example")
            self.assertEqual(session.fields["tls.san.dns"].value, ["server.example"])
            self.assertEqual(session.fields["smb_domain"].value, "CORP")
            self.assertEqual(session.fields["smb_user"].value, "Alice")
            self.assertEqual(session.fields["smtp.mailfrom"].value, "alice@example.test")
            self.assertEqual(session.fields["ftp.command"].value, "USER")
            self.assertEqual(session.fields["kerberos.client"].value, "alice@EXAMPLE.TEST")
            self.assertAlmostEqual(session.capture_loss.app_loss_pct, 0.5)
            self.assertEqual(session.capture_loss.loss_domain, "app")
            self.assertIsNotNone(result.inventory_digest)
            self.assertEqual(result.conflicts, ())

            event = helpers.build_event(session, inventory_value=helpers.zeek_inventory())
            helpers.assert_valid_event(event)

    def test_policy_not_loaded_downgrades_without_external_cid(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(
                Path(temporary),
                inventory_value=helpers.zeek_inventory(policy_loaded=False),
                conn_rows=[helpers.conn_row(community_id=None)],
            )
            self.assertFalse(result.community_id_policy.loaded)
            session = result.sessions[0]
            self.assertIsNone(session.community_id)
            self.assertEqual(session.community_id_state, "not_observed")
            self.assertIn("R_ENGINE_UNAVAILABLE", session.health_reason_codes)
            event = helpers.build_event(
                session,
                inventory_value=helpers.zeek_inventory(policy_loaded=False),
                conclusion="UNDETERMINED",
                reason_code="R_ENGINE_UNAVAILABLE",
            )
            self.assertEqual(event["correlation"]["level"], "L2")
            self.assertIsNone(event["correlation"]["community_id"])
            helpers.assert_valid_event(event)

    def test_policy_not_loaded_but_log_cid_is_never_promoted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(
                Path(temporary),
                inventory_value=helpers.zeek_inventory(policy_loaded=False),
            )
            session = result.sessions[0]
            self.assertIsNone(session.community_id)
            self.assertEqual(session.community_id_state, session.fields["conn.community_id"].state)
            self.assertEqual(session.community_id_state, "not_observed")
            self.assertEqual(session.fields["conn.community_id"].state, "not_observed")
            self.assertEqual(session.fields["conn.community_id"].value, None)
            self.assertTrue(any("community_id without loaded policy" in item for item in result.conflicts))

    def test_incomplete_conn_cannot_become_true(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(Path(temporary), conn_close=False)
            session = result.sessions[0]
            self.assertFalse(session.complete)
            self.assertIn("R_CAPTURE_STARTED_MIDWAY", session.health_reason_codes)
            event = helpers.build_event(
                session,
                conclusion="UNDETERMINED",
                reason_code="R_CAPTURE_STARTED_MIDWAY",
                present_fields_only=False,
            )
            helpers.assert_valid_event(event)

    def test_no_domain_smb_event_validates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(Path(temporary), smb_username="Alice")
            session = result.sessions[0]
            self.assertEqual(session.fields["smb_domain"].state, "absent")
            self.assertEqual(session.fields["smb_domain"].reason_code, "R_SMB_DOMAIN_ABSENT")
            event = helpers.build_event(
                session,
                conclusion="UNDETERMINED",
                reason_code="R_DERIVED_UNAVAILABLE",
                present_fields_only=False,
            )
            helpers.assert_valid_event(event)

    def test_duplicate_conn_uid_with_different_bytes_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            duplicate = list(helpers.conn_row())
            duplicate[9] = 9999
            rows = [helpers.conn_row(), tuple(duplicate)]
            result = self._merge(Path(temporary), conn_rows=rows)
            self.assertEqual(len(result.sessions), 1)
            self.assertTrue(any("duplicate conn uid" in item for item in result.conflicts))

    def test_invalid_community_id_is_a_mapping_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            row = list(helpers.conn_row())
            row[20] = "definitely-not-a-cid"
            result = self._merge(Path(temporary), conn_rows=[tuple(row)])
            self.assertEqual(result.sessions, ())
            self.assertEqual(len(result.mapping_failures), 1)
            self.assertIn("canonical Community ID v1", result.mapping_failures[0].mapping_error or "")
            self.assertTrue(any("canonical Community ID v1" in item for item in result.conflicts))

    def test_missing_orig_ip_is_a_mapping_failure_before_adapter_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            row = list(helpers.conn_row())
            row[2] = "-"
            result = self._merge(Path(temporary), conn_rows=[tuple(row)])
            self.assertEqual(result.sessions, ())
            self.assertEqual(len(result.mapping_failures), 1)
            self.assertIn("complete five-tuple", result.mapping_failures[0].mapping_error or "")
            self.assertTrue(any("complete five-tuple" in item for item in result.conflicts))

    def test_health_and_parse_groups_are_emitted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self._merge(Path(temporary))
            group = result.parse_health.group
            self.assertEqual(group["source"], "zeek")
            self.assertEqual(group["run_marker"], "offline-m1-20261214")
            self.assertEqual(group["epoch"], 1)
            self.assertEqual(group["sampled_at"], "2026-12-14T00:00:01.000000Z")
            self.assertEqual(group["sample_interval_ms"], 1000)
            self.assertEqual(group["observed_state"], "complete")
            self.assertEqual(group["reason_codes"], [])
            self.assertTrue(group["parsers"])


if __name__ == "__main__":
    unittest.main()
