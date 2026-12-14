from __future__ import annotations

import unittest

from xbits_ntm.delivery.errors import ReceiptValidationError
from xbits_ntm.delivery.receipt import make_receipt, receipt_is_semantic_pass, validate_receipt
from .support import AdvancingClock, ContractFixture


class ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def receipt(self) -> dict:
        return make_receipt(
            event_id="00000000-0000-4000-8000-000000000001",
            sink="file-spool",
            accepted_at=AdvancingClock().now_utc(),
            status="accepted",
            retry_count=0,
            content_sha256="a" * 64,
        )

    def test_receipt_matches_frozen_module_schema(self) -> None:
        receipt = self.receipt()
        validate_receipt(receipt, schema=self.contract.bundle.schemas["module_objects"])
        self.contract.module_validator.validate(receipt)
        self.assertEqual(
            {"event_id", "sink", "accepted_at", "status", "retry_count", "content_sha256"}, set(receipt)
        )

    def test_receipt_has_no_semantic_fields(self) -> None:
        receipt = self.receipt()
        self.assertNotIn("finding", receipt)
        self.assertNotIn("conclusion", receipt)
        self.assertNotIn("observed_at", receipt)
        self.assertFalse(receipt_is_semantic_pass(receipt))

    def test_missing_and_extra_fields_are_rejected(self) -> None:
        receipt = self.receipt()
        missing = dict(receipt)
        del missing["sink"]
        with self.assertRaisesRegex(ReceiptValidationError, "receipt fields differ"):
            validate_receipt(missing)
        extra = dict(receipt, conclusion="PASS")
        with self.assertRaisesRegex(ReceiptValidationError, "receipt fields differ"):
            validate_receipt(extra)

    def test_invalid_status_time_and_digest_are_rejected(self) -> None:
        for field, value in (
            ("status", "delivered"),
            ("accepted_at", "2026-12-14T00:00:00Z"),
            ("content_sha256", "0" * 64),
            ("retry_count", -1),
        ):
            with self.subTest(field=field):
                receipt = dict(self.receipt(), **{field: value})
                with self.assertRaises(ReceiptValidationError):
                    validate_receipt(receipt)
