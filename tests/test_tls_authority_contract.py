"""Freeze the v0.6.2 TLS authority boundary after second EVE removal."""

from __future__ import annotations

import re
import tarfile
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, load_contract_bundle

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "tests" / "fixtures" / "item63-contracts-v0.6.2.tar.gz"
ARCHIVE_ROOT = "item63-contracts-v0.6.2"


class TlsAuthorityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="xbits-tls-contract-")
        root = Path(cls._temporary.name)
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(root, filter="data")
        cls.bundle = load_contract_bundle(
            root / ARCHIVE_ROOT, run_self_test=False, expected_pin=DEFAULT_CONTRACT_PIN_PATH
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _rule(self, name: str) -> dict:
        field = self.bundle.registries["field"]
        for entry in field["fields"]:
            if re.match(entry["name_pattern"], name):
                return entry
        raise AssertionError(f"no field rule for {name}")

    def test_contract_version_is_v062_and_server_alpns_is_removed(self) -> None:
        self.assertEqual("v0.6.2", self.bundle.contract_version["package_version"])
        self.assertEqual("v1.2.0", self.bundle.registries["field"]["registry_version"])
        patterns = [entry["name_pattern"] for entry in self.bundle.registries["field"]["fields"]]
        self.assertFalse(any("server_alpns" in pattern for pattern in patterns))
        with self.assertRaises(AssertionError):
            self._rule("tls.server_alpns")

    def test_canonical_tls_authority_is_ndpi(self) -> None:
        for name in ("tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns", "tls.negotiated_alpn"):
            rule = self._rule(name)
            self.assertEqual("ndpi", rule["authoritative_source"], name)
            self.assertIn("ndpi", rule["compatible_sources"], name)
        self.assertEqual(["scalar"], self._rule("tls.negotiated_alpn")["value_kinds"])
        self.assertIn("scalar_array", self._rule("tls.client_alpns")["value_kinds"])
        # Zeek must not become a canonical fingerprint authority.
        for name in ("tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns"):
            self.assertNotIn("zeek", self._rule(name)["compatible_sources"], name)


if __name__ == "__main__":
    unittest.main()
