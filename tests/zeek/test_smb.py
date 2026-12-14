from __future__ import annotations

import unittest

from tests.zeek import helpers
from xbits_ntm.zeek.errors import ZeekContractError
from xbits_ntm.zeek.smb import build_smb_status_fields, classify_smb_status, split_smb_username


class SmbTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = helpers.field_registry()

    def test_domain_is_uppercased_user_is_preserved(self) -> None:
        fields = split_smb_username("corp\\Alice", self.registry)
        self.assertEqual(fields["smb.username"].value, "corp\\Alice")
        self.assertEqual(fields["smb.username"].state, "present")
        self.assertEqual(fields["smb_domain"].value, "CORP")
        self.assertEqual(fields["smb_domain"].state, "present")
        self.assertEqual(fields["smb_user"].value, "Alice")
        self.assertEqual(fields["smb_user"].state, "present")
        self.assertTrue(fields["smb_user"].derived)
        self.assertTrue(fields["smb_user"].derivation_ref.startswith("zeek:smb.username@"))

    def test_first_backslash_only(self) -> None:
        fields = split_smb_username("corp\\a\\b", self.registry)
        self.assertEqual(fields["smb_domain"].value, "CORP")
        self.assertEqual(fields["smb_user"].value, "a\\b")

    def test_no_domain_is_absent_with_reason(self) -> None:
        fields = split_smb_username("alice", self.registry)
        self.assertEqual(fields["smb_domain"].state, "absent")
        self.assertIsNone(fields["smb_domain"].value)
        self.assertEqual(fields["smb_domain"].reason_code, "R_SMB_DOMAIN_ABSENT")
        self.assertIsNone(fields["smb_domain"].loss_window_pct)
        self.assertEqual(fields["smb_user"].value, "alice")
        self.assertEqual(fields["smb_user"].state, "present")

    def test_malformed_username_is_rejected(self) -> None:
        for value in ("DOMAIN\\", "\\user", ""):
            with self.subTest(value=value):
                with self.assertRaises(ZeekContractError):
                    split_smb_username(value, self.registry)

    def test_unknown_status_is_not_success(self) -> None:
        self.assertEqual(classify_smb_status("0xffffffff"), "unknown")
        fields = build_smb_status_fields(self.registry, "0xffffffff")
        self.assertNotIn("smb.success", fields)
        self.assertEqual(fields["smb.status_class"].state, "not_observed")
        self.assertEqual(fields["smb.status_class"].reason_code, "R_SMB_UNKNOWN_STATUS")
        self.assertNotEqual(fields["smb.status_class"].value, "success")

    def test_known_status_classes(self) -> None:
        success = build_smb_status_fields(self.registry, "0x00000000")
        self.assertEqual(success["smb.status_class"].state, "present")
        self.assertEqual(success["smb.status_class"].value, "success")
        failure = build_smb_status_fields(self.registry, "0xc000006d")
        self.assertEqual(failure["smb.status_class"].value, "failure")

    def test_status_classification_is_case_symmetric(self) -> None:
        for status in ("STATUS_SUCCESS", "status_success", "0X00000000"):
            with self.subTest(status=status):
                fields = build_smb_status_fields(self.registry, status)
                self.assertEqual(fields["smb.status_class"].value, "success")
        for status in ("STATUS_ACCESS_DENIED", "status_access_denied", "0XC000006D"):
            with self.subTest(status=status):
                fields = build_smb_status_fields(self.registry, status)
                self.assertEqual(fields["smb.status_class"].value, "failure")


if __name__ == "__main__":
    unittest.main()
