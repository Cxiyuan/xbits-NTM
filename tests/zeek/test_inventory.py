from __future__ import annotations

import unittest

from tests.zeek import helpers
from xbits_ntm.zeek.errors import ZeekContractError
from xbits_ntm.zeek.inventory import ZeekInventory, policy_matches_manifest, resolve_community_id_policy


class ZeekInventoryTests(unittest.TestCase):
    def test_loaded_policy_binds_to_manifest(self) -> None:
        inventory = ZeekInventory.from_json(helpers.zeek_inventory(policy_loaded=True))
        manifest = helpers.run_manifest("offline")
        policy = resolve_community_id_policy(inventory, manifest)
        self.assertTrue(policy.loaded)
        self.assertEqual(policy.state, "present")
        self.assertEqual(policy.source, "zeek_policy")
        self.assertEqual(policy.seed, 0)
        self.assertEqual(policy.policy_path, manifest["community_id"]["zeek_policy_path"])
        self.assertEqual(policy.script_sha256, "1" * 64)
        self.assertTrue(policy_matches_manifest(policy, manifest))

    def test_online_manifest_seed_is_preserved(self) -> None:
        inventory = ZeekInventory.from_json(helpers.zeek_inventory(policy_loaded=True))
        policy = resolve_community_id_policy(inventory, helpers.run_manifest("online"))
        self.assertEqual(policy.seed, 4919)
        self.assertTrue(policy.usable)

    def test_missing_policy_is_not_observed(self) -> None:
        inventory = ZeekInventory.from_json(helpers.zeek_inventory(policy_loaded=False))
        policy = resolve_community_id_policy(inventory, helpers.run_manifest("offline"))
        self.assertFalse(policy.loaded)
        self.assertFalse(policy.usable)
        self.assertEqual(policy.state, "not_observed")
        self.assertEqual(policy.reason_code, "R_ENGINE_UNAVAILABLE")
        self.assertIsNone(policy.script_sha256)

    def test_policy_path_conflict_is_rejected(self) -> None:
        inventory = ZeekInventory.from_json(
            helpers.zeek_inventory(policy_loaded=True, policy_path="policy/protocols/conn/other")
        )
        with self.assertRaisesRegex(ZeekContractError, "differs from manifest"):
            resolve_community_id_policy(inventory, helpers.run_manifest("offline"))

    def test_wrong_source_mapping_is_rejected(self) -> None:
        inventory = ZeekInventory.from_json(helpers.zeek_inventory())
        manifest = helpers.run_manifest("offline")
        manifest["community_id"]["sources"]["zeek"] = "suricata_native"
        with self.assertRaisesRegex(ZeekContractError, "community_id_source=zeek_policy"):
            resolve_community_id_policy(inventory, manifest)

    def test_zero_hash_inventory_is_rejected(self) -> None:
        value = helpers.zeek_inventory()
        value["scripts"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ZeekContractError, "non-zero SHA-256"):
            ZeekInventory.from_json(value)


if __name__ == "__main__":
    unittest.main()
