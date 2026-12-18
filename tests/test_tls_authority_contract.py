"""Freeze the v0.6.3 TLS authority boundary after second EVE removal."""

from __future__ import annotations

import re
import tarfile
import tempfile
import unittest
from pathlib import Path

from xbits_ntm.contracts import DEFAULT_CONTRACT_PIN_PATH, load_contract_bundle
from xbits_ntm.ndpi.mapping import validate_non_alerting
from xbits_ntm.suricata.fields import assert_tls_fingerprint_authority
from xbits_ntm.suricata.errors import FieldAuthorityError
from xbits_ntm.zeek.mapping import _NON_ZEEK_AUTHORITY

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "tests" / "fixtures" / "item63-contracts-v0.6.3.tar.gz"
ARCHIVE_ROOT = "item63-contracts-v0.6.3"


class TlsAuthorityContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="xbits-tls-contract-")
        root = Path(cls._temporary.name)
        with tarfile.open(ARCHIVE, mode="r:gz") as archive:
            archive.extractall(root, filter="data")
        cls.root = root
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
        self.assertEqual("v0.6.3", self.bundle.contract_version["package_version"])
        self.assertEqual("v1.2.1", self.bundle.registries["field"]["registry_version"])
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
        # tls.ja3 is a permanent gap: nDPI state only, no Suricata/Zeek fallback.
        self.assertEqual(["ndpi"], self._rule("tls.ja3")["compatible_sources"])
        # Zeek must not become a canonical fingerprint authority.
        for name in ("tls.ja3", "tls.ja3s", "tls.ja4", "tls.client_alpns"):
            self.assertNotIn("zeek", self._rule(name)["compatible_sources"], name)

    def test_machine_readable_authority_matches_registry(self) -> None:
        import json
        architecture = (self.root / "item63-engine-data-architecture-v0.6.md").read_text(encoding="utf-8")
        readme = (self.root / ARCHIVE_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("tls-authority-v1.json", architecture)
        self.assertIn("v1.2.1 field-registry migration", readme)
        authority = json.loads((self.root / ARCHIVE_ROOT / "tls-authority-v1.json").read_text(encoding="utf-8"))
        self.assertEqual("xbits.tls-authority/v1", authority["schema"])
        registry = list(self.bundle.registries["field"]["fields"])
        for name, expected in authority["fields"].items():
            matches = [entry for entry in registry if re.fullmatch(entry["name_pattern"], name)]
            self.assertEqual(1, len(matches), name)
            actual = matches[0]
            self.assertEqual(expected["authoritative_source"], actual["authoritative_source"], name)
            self.assertEqual(expected["compatible_sources"], actual["compatible_sources"], name)
            self.assertEqual(expected["value_kinds"], actual["value_kinds"], name)
            self.assertEqual(expected.get("permanent_gap", False), actual.get("permanent_gap", False), name)
            if name == "tls.ja3":
                self.assertEqual("tls.ja3_has_no_authoritative_producer", actual["authority_gap"])
                self.assertNotIn("tls.ja3", authority.get("coverage_denominator", []))

    def test_hardcoded_authority_layers_match_registry(self) -> None:
        # Suricata helper: ja3 is a permanent gap (nDPI not_observed only),
        # ja3s/ja4/client_alpns allow Suricata as compatible evidence.
        with self.assertRaises(FieldAuthorityError):
            assert_tls_fingerprint_authority("tls.ja3", "suricata")
        with self.assertRaises(FieldAuthorityError):
            assert_tls_fingerprint_authority("tls.ja3", "zeek")
        assert_tls_fingerprint_authority("tls.ja3", "ndpi")
        assert_tls_fingerprint_authority("tls.ja3s", "suricata")
        assert_tls_fingerprint_authority("tls.negotiated_alpn", "zeek")
        with self.assertRaises(FieldAuthorityError):
            assert_tls_fingerprint_authority("tls.server_alpns", "zeek")
        # Zeek refusal set: Zeek may not claim canonical fingerprints.
        self.assertEqual(
            {"ja3", "ja3s", "ja4", "client_alpns", "server_alpns", "client_alpn", "server_alpn"},
            set(_NON_ZEEK_AUTHORITY["ssl"]),
        )
        # nDPI validator only rejects non-canonical TLS authority fields.
        event = {
            "producer": {"engine": "ndpi"},
            "event_kind": "flow_classification",
            "finding": {"conclusion": "NOT_APPLICABLE"},
            "fields": {
                "tls.ja3": {}, "tls.ja3s": {}, "tls.ja4": {},
                "tls.client_alpns": {}, "tls.negotiated_alpn": {},
            },
        }
        validate_non_alerting(event)
        event["fields"]["tls.sni"] = {}
        with self.assertRaises(Exception):
            validate_non_alerting(event)


if __name__ == "__main__":
    unittest.main()
