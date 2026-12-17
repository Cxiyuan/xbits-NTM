from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = ROOT / "scripts" / "ci" / "verify_db_v07_r4.py"
ARTIFACT_PATHS = {
    "base": Path("src/xbits_ntm/db/field_catalog_v0.7.json"),
    "overlay": Path("src/xbits_ntm/db/field_overlay_v0.7_r4.json"),
    "algorithms": Path("src/xbits_ntm/db/db_algorithms_v1.json"),
    "schema": Path("src/xbits_ntm/db/db_observation_v1.schema.json"),
    "coverage": Path("poc/zeek-site/field-coverage-db-v0.7-r4.json"),
}


def load_verifier():
    spec = importlib.util.spec_from_file_location("verify_db_v07_r4_test", VERIFIER_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("cannot load DB v0.7-r4 verifier")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dump(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class DbOverlayV07R4VerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = load_verifier()

    def _copy_root(self, parent: Path) -> Path:
        root = parent / "repo"
        for relative in ARTIFACT_PATHS.values():
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
        return root

    def _load_docs(self, root: Path) -> dict[str, dict[str, Any]]:
        docs: dict[str, dict[str, Any]] = {}
        for name, relative in ARTIFACT_PATHS.items():
            docs[name] = json.loads((root / relative).read_text(encoding="utf-8"))
        return docs

    def _write_synced(self, root: Path, docs: dict[str, dict[str, Any]]) -> None:
        algorithms_text = dump(docs["algorithms"])
        schema_text = dump(docs["schema"])
        algorithms_sha = digest_text(algorithms_text)
        schema_sha = digest_text(schema_text)

        docs["overlay"]["normalization_algorithms"]["sha256"] = algorithms_sha
        docs["overlay"]["observation_schema"]["sha256"] = schema_sha
        docs["coverage"]["algorithms"]["sha256"] = algorithms_sha
        docs["coverage"]["observation_schema"]["sha256"] = schema_sha

        overlay_text = dump(docs["overlay"])
        docs["coverage"]["overlay"]["sha256"] = digest_text(overlay_text)

        (root / ARTIFACT_PATHS["overlay"]).write_text(overlay_text, encoding="utf-8")
        (root / ARTIFACT_PATHS["algorithms"]).write_text(algorithms_text, encoding="utf-8")
        (root / ARTIFACT_PATHS["schema"]).write_text(schema_text, encoding="utf-8")
        (root / ARTIFACT_PATHS["coverage"]).write_text(dump(docs["coverage"]), encoding="utf-8")

    def _assert_mutation_rejected(
        self,
        mutator: Callable[[dict[str, dict[str, Any]]], None],
        *,
        base_mutator: Callable[[Path], None] | None = None,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_root(Path(tmp))
            docs = self._load_docs(root)
            mutator(docs)
            self._write_synced(root, docs)
            if base_mutator is not None:
                base_mutator(root / ARTIFACT_PATHS["base"])
            with self.assertRaises(self.verifier.VerificationError):
                self.verifier.verify(root)

    @staticmethod
    def _coverage_field(docs: dict[str, dict[str, Any]], name: str) -> dict[str, Any]:
        return next(
            field
            for field in docs["coverage"]["fields"]
            if field["canonical_name"] == name
        )

    def test_positive_verifier_and_cli(self) -> None:
        summary = self.verifier.verify(ROOT)
        self.assertEqual("pass", summary["status"])
        self.assertEqual((130, 90, 40), (summary["fields"], summary["must_fields"], summary["should_fields"]))

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_root(Path(tmp))
            result = subprocess.run(
                [sys.executable, "-B", str(VERIFIER_PATH), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("pass", json.loads(result.stdout)["status"])

    def test_baseline_binding_and_counts_are_hard_gates(self) -> None:
        self._assert_mutation_rejected(
            lambda _docs: None,
            base_mutator=lambda path: path.write_bytes(path.read_bytes() + b"\n"),
        )

        def total_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["totals"]["fields"] = 129
            docs["coverage"]["totals"]["fields"] = 129

        self._assert_mutation_rejected(total_drift)

        def protocol_count_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["protocols"]["mssql"]["field_count"] = 29

        self._assert_mutation_rejected(protocol_count_drift)

        def source_binding_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["sources"]["advisor_overlay_v0_3_4_md"]["sha256"] = "0" * 64
            docs["coverage"]["sources"] = copy.deepcopy(docs["overlay"]["sources"])

        self._assert_mutation_rejected(source_binding_drift)

    def test_sources_are_host_path_free_and_digest_bound(self) -> None:
        sources = json.loads(
            (ROOT / ARTIFACT_PATHS["overlay"]).read_text(encoding="utf-8")
        )["sources"]
        self.assertNotIn("/root/", json.dumps(sources, sort_keys=True))
        self.assertTrue(all("path" not in entry for entry in sources.values()))

        def host_path_reintroduced(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["sources"]["tds_error_ownership_0f_pm_decision"][
                "path"
            ] = "/root/xbits-notes/should-not-enter-contract.md"
            docs["coverage"]["sources"] = copy.deepcopy(docs["overlay"]["sources"])

        self._assert_mutation_rejected(host_path_reintroduced)

    def test_field_set_structure_role_and_states_fail_closed(self) -> None:
        def duplicate_field(docs: dict[str, dict[str, Any]]) -> None:
            docs["coverage"]["fields"].append(copy.deepcopy(docs["coverage"]["fields"][0]))

        self._assert_mutation_rejected(duplicate_field)

        def add_forbidden_field(docs: dict[str, dict[str, Any]]) -> None:
            field = copy.deepcopy(docs["coverage"]["fields"][0])
            field["canonical_name"] = "db.encrypted"
            docs["coverage"]["fields"].append(field)

        self._assert_mutation_rejected(add_forbidden_field)

        def missing_column(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version").pop("applicability_predicate")

        self._assert_mutation_rejected(missing_column)

        def wrong_role(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["field_role"] = "verdict"

        self._assert_mutation_rejected(wrong_role)

        def nullable(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["nullable"] = True

        self._assert_mutation_rejected(nullable)

        def bad_state(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["allowed_states"].append("guessed")

        self._assert_mutation_rejected(bad_state)

        def bad_reason(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "postgresql.protocol_version")
            field["allowed_reason_codes_per_state"]["not_observed"].pop()

        self._assert_mutation_rejected(bad_reason)

        def bad_enum(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "postgresql.connection_outcome")
            field["type"]["enum"].append("mystery")

        self._assert_mutation_rejected(bad_enum)

    def test_predicate_whitelist_dag_depth_nodes_and_constants(self) -> None:
        def forbidden_op(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "regex",
                "field": "postgresql.protocol_version",
                "value": ".*",
            }

        self._assert_mutation_rejected(forbidden_op)

        def cross_protocol(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "present",
                "field": "mysql.server_version",
            }

        self._assert_mutation_rejected(cross_protocol)

        def self_reference(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "present",
                "field": "postgresql.protocol_version",
            }

        self._assert_mutation_rejected(self_reference)

        def cycle(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "present",
                "field": "postgresql.database",
            }
            self._coverage_field(docs, "postgresql.database")["applicability_predicate"] = {
                "op": "present",
                "field": "postgresql.protocol_version",
            }

        self._assert_mutation_rejected(cycle)

        def too_deep(docs: dict[str, dict[str, Any]]) -> None:
            predicate: dict[str, Any] = {"op": "present", "field": "postgresql.database"}
            for _ in range(8):
                predicate = {"op": "not", "arg": predicate}
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = predicate

        self._assert_mutation_rejected(too_deep)

        def too_many_nodes(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "and",
                "args": [{"op": "always"} for _ in range(32)],
            }

        self._assert_mutation_rejected(too_many_nodes)

        def long_constant(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["applicability_predicate"] = {
                "op": "eq",
                "field": "postgresql.connection_outcome",
                "value": "x" * 129,
            }

        self._assert_mutation_rejected(long_constant)

    def test_whitelist_reason_b7_and_special_semantics(self) -> None:
        def whitelist_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["pre_encryption_preserved_fields"]["oracle"].pop()

        self._assert_mutation_rejected(whitelist_drift)

        def command_code_included(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["pre_encryption_preserved_fields"]["oracle"].append("oracle.command_code")

        self._assert_mutation_rejected(command_code_included)

        def parse_blind_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["parse_blind_B"].remove("R_FIELD_ENUM_UNKNOWN")
            docs["coverage"]["parse_blind_B"] = copy.deepcopy(docs["overlay"]["parse_blind_B"])

        self._assert_mutation_rejected(parse_blind_drift)

        def decode_not_in_health(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["reason_code_delta"]["full_effective_registry"][8]["applicable_scopes"] = ["field"]

        self._assert_mutation_rejected(decode_not_in_health)

        def b7_missing(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.connection_outcome")["derivation"].pop(
                "incomplete_reason_codes"
            )

        self._assert_mutation_rejected(b7_missing)

        def rpc_predicate_drift(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "mssql.rpc_proc_name")["applicability_predicate"] = {"op": "always"}

        self._assert_mutation_rejected(rpc_predicate_drift)

        def resultset_conditional(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["policy"]["resultset_index"]["mode"] = "conditional"
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(resultset_conditional)

        def raw_sql_ref_enabled(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["policy"]["raw_sql_ref"]["enabled"] = True
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(raw_sql_ref_enabled)

        def appendix_pin_missing(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["policy"]["appendix_a_implementation_pins"]["mssql"]["done_rowcount"] = "last DONE token"
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(appendix_pin_missing)

        def planned_verified(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "postgresql.protocol_version")["verification_state"] = "verified"

        self._assert_mutation_rejected(planned_verified)

    def test_tds_error_ownership_and_0x0f_are_fail_closed(self) -> None:
        def decision_binding_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["approval"]["tds_error_ownership_0f_decision_sha256"] = "0" * 64
            docs["coverage"]["approval"] = copy.deepcopy(docs["overlay"]["approval"])

        self._assert_mutation_rejected(decision_binding_drift)

        def packet_0x0f_guessed(docs: dict[str, dict[str, Any]]) -> None:
            proc = next(
                item
                for item in docs["algorithms"]["algorithms"]
                if item["id"] == "proc-name-v1"
            )
            proc["interface_precondition"]["ambiguous_packet_types"]["0x0f"][
                "parse_as_rpc_batch"
            ] = True

        self._assert_mutation_rejected(packet_0x0f_guessed)

        def token_owner_drift(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "mssql.error_severity")
            field["derivation"]["record_attachment"]["session_auth"]["record_kind"] = "statement"

        self._assert_mutation_rejected(token_owner_drift)

        def rpc_batch_predicate_reopened(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "mssql.rpc_proc_name")
            field["applicability_predicate"] = {
                "op": "in",
                "field": "mssql.tds_packet_type",
                "values": ["rpc", "rpc_batch"],
            }

        self._assert_mutation_rejected(rpc_batch_predicate_reopened)

        def auth_error_placed_on_resultset(docs: dict[str, dict[str, Any]]) -> None:
            schema_relation = next(
                item
                for item in docs["schema"]["x-xbits-relations"]
                if item["id"] == "tds-error-token-owner-and-0x0f"
            )
            policy = docs["overlay"]["policy"]["tds_error_ownership_and_0x0f"]
            schema_relation["ownership_branches"]["auth_error"]["record_kind"] = "result_set"
            policy["ownership_branches"]["auth_error"]["record_kind"] = "result_set"
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(auth_error_placed_on_resultset)

        def resultset_error_missing_index(docs: dict[str, dict[str, Any]]) -> None:
            schema_relation = next(
                item
                for item in docs["schema"]["x-xbits-relations"]
                if item["id"] == "tds-error-token-owner-and-0x0f"
            )
            policy = docs["overlay"]["policy"]["tds_error_ownership_and_0x0f"]
            schema_relation["ownership_branches"]["resultset_error"][
                "required_record_keys"
            ].remove("resultset_index")
            policy["ownership_branches"]["resultset_error"][
                "required_record_keys"
            ].remove("resultset_index")
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(resultset_error_missing_index)

        def error_phase_mismatch(docs: dict[str, dict[str, Any]]) -> None:
            schema_relation = next(
                item
                for item in docs["schema"]["x-xbits-relations"]
                if item["id"] == "tds-error-token-owner-and-0x0f"
            )
            policy = docs["overlay"]["policy"]["tds_error_ownership_and_0x0f"]
            schema_relation["ownership_branches"]["resultset_error"]["error_phase"] = "auth"
            policy["ownership_branches"]["resultset_error"]["error_phase"] = "auth"
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(error_phase_mismatch)

        def reserved_0x0f_enum_made_emittable(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "mssql.tds_packet_type")
            field["derivation"]["reserved_unemitted_enum_values"]["rpc_batch"][
                "status"
            ] = "emittable"

        self._assert_mutation_rejected(reserved_0x0f_enum_made_emittable)

        def golden_fixture_drift(docs: dict[str, dict[str, Any]]) -> None:
            policy = docs["overlay"]["policy"]["tds_error_ownership_and_0x0f"]
            fixture = next(
                item
                for item in policy["golden_fixtures"]
                if item["id"] == "tds-packet-type-0x0f-ambiguous"
            )
            fixture["parse_as_rpc_batch"] = True
            docs["coverage"]["policy"] = copy.deepcopy(docs["overlay"]["policy"])

        self._assert_mutation_rejected(golden_fixture_drift)

        def relation_removed(docs: dict[str, dict[str, Any]]) -> None:
            relations = docs["schema"]["x-xbits-relations"]
            relations[:] = [
                item
                for item in relations
                if item["id"] != "tds-error-token-owner-and-0x0f"
            ]

        self._assert_mutation_rejected(relation_removed)

    def test_oracle_error_code_multi_error_rule_is_fail_closed(self) -> None:
        def field_rule_removed(docs: dict[str, dict[str, Any]]) -> None:
            self._coverage_field(docs, "oracle.error_code").pop("multi_error_rule")

        self._assert_mutation_rejected(field_rule_removed)

        def first_error_selection_reopened(docs: dict[str, dict[str, Any]]) -> None:
            relation = next(
                item
                for item in docs["schema"]["x-xbits-relations"]
                if item["id"] == "oracle-error-code-multi-error"
            )
            relation["behavior"] = "emit the first ORA code when multiple errors differ"

        self._assert_mutation_rejected(first_error_selection_reopened)

        def relation_removed(docs: dict[str, dict[str, Any]]) -> None:
            relations = docs["schema"]["x-xbits-relations"]
            relations[:] = [
                item
                for item in relations
                if item["id"] != "oracle-error-code-multi-error"
            ]

        self._assert_mutation_rejected(relation_removed)

    def test_oracle_fault_encryption_and_multi_error_decision_is_bound(self) -> None:
        def decision_binding_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["approval"][
                "oracle_fault_encryption_multi_error_decision_sha256"
            ] = "0" * 64
            docs["coverage"]["approval"] = copy.deepcopy(
                docs["overlay"]["approval"]
            )

        self._assert_mutation_rejected(decision_binding_drift)

        def fault_does_not_win(docs: dict[str, dict[str, Any]]) -> None:
            policy = docs["overlay"]["policy"][
                "oracle_fault_encryption_and_multi_error"
            ]
            policy["fault_encryption_precedence"][
                "fault_wins_over_encrypted_outcome"
            ] = False

        self._assert_mutation_rejected(fault_does_not_win)

        def clienthello_marked_encrypted(docs: dict[str, dict[str, Any]]) -> None:
            policy = docs["overlay"]["policy"][
                "oracle_fault_encryption_and_multi_error"
            ]
            policy["fault_encryption_precedence"][
                "incomplete_encryption_evidence_rule"
            ] = "ClientHello-only may emit R_ENCRYPTED_CONTENT"

        self._assert_mutation_rejected(clienthello_marked_encrypted)

        def error_phase_last_wins(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "oracle.error_phase")
            field["multi_error_rule"] = "present the last observed error phase"

        self._assert_mutation_rejected(error_phase_last_wins)

        def message_rule_coupled_to_code(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "oracle.error_message_sha256")
            field["derivation"]["per_field_independence"] = (
                "different error_code changes the message hash outcome"
            )

        self._assert_mutation_rejected(message_rule_coupled_to_code)

        def parser_gap_heuristic_reopened(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "oracle.statement_kind")
            field["derivation"]["keyword_heuristics_forbidden"] = False

        self._assert_mutation_rejected(parser_gap_heuristic_reopened)

        def parser_gap_pre_delivery_reason_drift(
            docs: dict[str, dict[str, Any]],
        ) -> None:
            field = self._coverage_field(docs, "oracle.sql_class")
            field["pre_delivery_reason"] = "R_ANALYZER_UNAVAILABLE"

        self._assert_mutation_rejected(parser_gap_pre_delivery_reason_drift)

        def nne_command_code_reopened(docs: dict[str, dict[str, Any]]) -> None:
            relation = next(
                item
                for item in docs["schema"]["x-xbits-relations"]
                if item["id"] == "oracle-fault-encryption-multi-error"
            )
            relation["nne_descriptor_only"]["command_code_excluded"] = False

        self._assert_mutation_rejected(nne_command_code_reopened)

        def golden_fixture_drift(docs: dict[str, dict[str, Any]]) -> None:
            policy = docs["overlay"]["policy"][
                "oracle_fault_encryption_and_multi_error"
            ]
            fixture = next(
                item
                for item in policy["golden_fixtures"]
                if item["id"] == "oracle-clienthello-only-fault"
            )
            fixture["r_encrypted_content_forbidden"] = False

        self._assert_mutation_rejected(golden_fixture_drift)

        def relation_removed(docs: dict[str, dict[str, Any]]) -> None:
            relations = docs["schema"]["x-xbits-relations"]
            relations[:] = [
                item
                for item in relations
                if item["id"] != "oracle-fault-encryption-multi-error"
            ]

        self._assert_mutation_rejected(relation_removed)

    def test_protocol_decode_failure_can_never_default_to_ok(self) -> None:
        def decision_binding_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["approval"][
                "protocol_decode_failure_outcome_decision_sha256"
            ] = "0" * 64
            docs["coverage"]["approval"] = copy.deepcopy(
                docs["overlay"]["approval"]
            )

        self._assert_mutation_rejected(decision_binding_drift)

        def ambiguous_packet_defaults_to_ok(
            docs: dict[str, dict[str, Any]],
        ) -> None:
            policy = docs["overlay"]["policy"][
                "protocol_decode_failure_outcome"
            ]
            policy["outcome_rules"]["protocol_fault"] = (
                "connection_outcome=present ok"
            )
            docs["coverage"]["policy"] = copy.deepcopy(
                docs["overlay"]["policy"]
            )

        self._assert_mutation_rejected(ambiguous_packet_defaults_to_ok)

        def golden_fixture_allows_ok(docs: dict[str, dict[str, Any]]) -> None:
            policy = docs["overlay"]["policy"][
                "protocol_decode_failure_outcome"
            ]
            fixture = next(
                item
                for item in policy["golden_fixtures"]
                if item["id"] == "tds-0x0f-ambiguous-outcome"
            )
            fixture["connection_outcome"]["value"] = "ok"
            docs["coverage"]["policy"] = copy.deepcopy(
                docs["overlay"]["policy"]
            )

        self._assert_mutation_rejected(golden_fixture_allows_ok)

        def outcome_derivation_rule_removed(
            docs: dict[str, dict[str, Any]],
        ) -> None:
            field = self._coverage_field(docs, "postgresql.connection_outcome")
            field["derivation"].pop("protocol_decode_failure_rule")

        self._assert_mutation_rejected(outcome_derivation_rule_removed)

        def error_phase_rule_removed(docs: dict[str, dict[str, Any]]) -> None:
            field = self._coverage_field(docs, "postgresql.error_phase")
            field["derivation"].pop("protocol_decode_failure_rule")

        self._assert_mutation_rejected(error_phase_rule_removed)

        def relation_removed(docs: dict[str, dict[str, Any]]) -> None:
            relations = docs["schema"]["x-xbits-relations"]
            relations[:] = [
                item
                for item in relations
                if item["id"] != "protocol-decode-failure-outcome"
            ]

        self._assert_mutation_rejected(relation_removed)

    def test_schema_cells_branches_session_key_health_and_relations(self) -> None:
        def missing_cell(docs: dict[str, dict[str, Any]]) -> None:
            docs["schema"]["$defs"]["field_cells"].pop("postgresql.protocol_version")

        self._assert_mutation_rejected(missing_cell)

        def wrong_db_session_path(docs: dict[str, dict[str, Any]]) -> None:
            docs["schema"]["properties"]["db_session"]["$ref"] = "#/$defs/broken"

        self._assert_mutation_rejected(wrong_db_session_path)

        def wrong_method_branch(docs: dict[str, dict[str, Any]]) -> None:
            branch = next(
                item
                for item in docs["schema"]["$defs"]["db_session"]["oneOf"]
                if item["properties"]["method"]["const"] == "tuple"
            )
            branch["properties"]["zeek_uid"] = {"type": "string"}

        self._assert_mutation_rejected(wrong_method_branch)

        def missing_resultset_index(docs: dict[str, dict[str, Any]]) -> None:
            branch = next(
                item
                for item in docs["schema"]["oneOf"]
                if item["properties"]["protocol"]["const"] == "mysql"
                and item["properties"]["record_kind"]["const"] == "db.result_set"
            )
            branch["properties"]["fields"]["allOf"].pop()

        self._assert_mutation_rejected(missing_resultset_index)

        def health_absent_reason(docs: dict[str, dict[str, Any]]) -> None:
            docs["schema"]["$defs"]["health"]["properties"]["reason_codes"]["items"]["enum"].append(
                "R_FIELD_STRUCTURALLY_ABSENT"
            )

        self._assert_mutation_rejected(health_absent_reason)

        def b7_relation_missing(docs: dict[str, dict[str, Any]]) -> None:
            relations = docs["schema"]["x-xbits-relations"]
            relations[:] = [item for item in relations if item["id"] != "connection-outcome-incomplete-b7"]

        self._assert_mutation_rejected(b7_relation_missing)

    def test_algorithm_vectors_and_bindings_are_independently_recomputed(self) -> None:
        def sql_golden_tamper(docs: dict[str, dict[str, Any]]) -> None:
            sql = next(item for item in docs["algorithms"]["algorithms"] if item["id"] == "sql-template-v1")
            sql["golden_vectors"][0]["expected_sha256"] = "0" * 64

        self._assert_mutation_rejected(sql_golden_tamper)

        def session_key_tamper(docs: dict[str, dict[str, Any]]) -> None:
            session = next(item for item in docs["algorithms"]["algorithms"] if item["id"] == "session-key-v1")
            session["golden_vectors"][0]["expected"] = "dbk1:" + "0" * 64

        self._assert_mutation_rejected(session_key_tamper)

        def normalization_index_tamper(docs: dict[str, dict[str, Any]]) -> None:
            docs["algorithms"]["normalization_version_index"]["redis.key_sha256"] = "utf8-v1"

        self._assert_mutation_rejected(normalization_index_tamper)

        def approval_drift(docs: dict[str, dict[str, Any]]) -> None:
            docs["overlay"]["approval"]["v0_3_4_approval_record_sha256"] = "0" * 64
            docs["coverage"]["approval"] = copy.deepcopy(docs["overlay"]["approval"])

        self._assert_mutation_rejected(approval_drift)


if __name__ == "__main__":
    unittest.main()
