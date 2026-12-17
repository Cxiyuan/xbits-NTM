from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from tests.db.test_observation import (
    missing,
    observation,
    present,
    with_index,
)
from tests.normalize.support import (
    CID_SEED,
    RUN_MARKER,
    ContractFixture,
)
from xbits_ntm.db.adapter import (
    DBAdapter,
    DBAdapterContext,
    DBAdapterError,
    compute_blind_metrics,
    decode_typed_log_line,
    protocol_for_log_path,
    read_typed_log_bytes,
    read_typed_log_file,
)
from xbits_ntm.db.common import ANALYZER_COMPONENTS
from xbits_ntm.db.observation import (
    finalize_observation,
    observation_to_json,
)
from xbits_ntm.db.session import build_tuple_session, build_uid_session
from xbits_ntm.normalize import NormalizationBatch


def _ok_observation(protocol: str = "postgresql") -> dict[str, Any]:
    name = f"{protocol}.connection_outcome"
    return observation(protocol, fields={name: present(name, "ok")})


def _with_binding(
    protocol: str,
    binding: Mapping[str, Any],
    *,
    record_kind: str = "db.session",
    fields: Mapping[str, Mapping[str, Any]] | None = None,
    visibility: str = "clear",
) -> dict[str, Any]:
    if fields is None:
        name = f"{protocol}.connection_outcome"
        fields = {name: present(name, "ok")}
    value = observation(
        protocol,
        record_kind,
        fields,
        visibility=visibility,
        finalize=False,
    )
    value["db_session"] = copy.deepcopy(dict(binding))
    return finalize_observation(value)


class _MutatingNormalizer:
    """Wrap the real Normalizer and mutate only the normalized event shape."""

    def __init__(
        self,
        inner: Any,
        mutate: Callable[[Sequence[Mapping[str, Any]]], Sequence[Mapping[str, Any]]],
    ) -> None:
        self.inner = inner
        self.mutate = mutate

    def assign_event_id(self, draft: Mapping[str, Any]) -> str:
        return self.inner.assign_event_id(draft)

    def normalize_batch(self, drafts: Any, **kwargs: Any) -> NormalizationBatch:
        batch = self.inner.normalize_batch(drafts, **kwargs)
        return NormalizationBatch(
            events=tuple(self.mutate(batch.events)),
            failures=batch.failures,
            conflicts=batch.conflicts,
            field_views=batch.field_views,
            missing_fields_by_event=batch.missing_fields_by_event,
        )


class DBAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = ContractFixture()
        cls.adapter = DBAdapter(
            cls.contract.bundle,
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            engine_version="9.0.2",
            binary_sha256="1" * 64,
            config_sha256="2" * 64,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.contract.close()

    def _adapter(self, **overrides: Any) -> DBAdapter:
        values = {
            "run_marker": RUN_MARKER,
            "cid_seed": CID_SEED,
            "engine_version": "9.0.2",
            "binary_sha256": "1" * 64,
            "config_sha256": "2" * 64,
        }
        values.update(overrides)
        return DBAdapter(self.contract.bundle, **values)

    def test_typed_log_reader_strict_framing_and_offsets(self) -> None:
        first = observation_to_json(_ok_observation())
        second = observation_to_json(
            observation(
                "postgresql",
                fields={
                    "postgresql.connection_outcome": present(
                        "postgresql.connection_outcome", "error"
                    )
                },
            )
        )
        wrapped = json.dumps({"json": first}, separators=(",", ":"))
        first_line = (wrapped + "\r\n").encode("utf-8")
        blank_line = b"\n"
        second_line = (second + "\n").encode("utf-8")
        result = read_typed_log_bytes(
            first_line + blank_line + second_line,
            source_path="/sensitive/host/xbits_db_postgresql.log",
        )
        self.assertEqual(3, result.total_lines)
        self.assertEqual(2, len(result.lines))
        self.assertEqual((), result.failures)
        self.assertEqual("xbits_db_postgresql.log", result.source_path)
        self.assertEqual(1, result.lines[0].record_line)
        self.assertEqual(0, result.lines[0].byte_offset)
        self.assertEqual(wrapped, result.lines[0].raw_text)
        self.assertEqual(3, result.lines[1].record_line)
        self.assertEqual(
            len(first_line) + len(blank_line), result.lines[1].byte_offset
        )

        # Only LF terminates a typed-log record.  Vertical tab is invalid JSON
        # whitespace and must not split one physical line into two records.
        vertical_tab = read_typed_log_bytes(b'{"x":1}\x0b{"y":2}\n')
        self.assertEqual(1, vertical_tab.total_lines)
        self.assertEqual(0, len(vertical_tab.lines))
        self.assertEqual(1, len(vertical_tab.failures))
        self.assertEqual("E_MALFORMED_RECORD", vertical_tab.failures[0].code)

        invalid_utf8 = read_typed_log_bytes(b"\xff\n", source_path="bad.log")
        self.assertEqual("E_MALFORMED_RECORD", invalid_utf8.failures[0].code)
        self.assertEqual("bad.log", invalid_utf8.failures[0].source_path)

    def test_strict_json_decoder_rejects_ambiguous_or_non_scalar_input(self) -> None:
        inner = observation_to_json(_ok_observation())
        self.assertEqual(
            json.loads(inner),
            decode_typed_log_line(json.dumps({"json": inner}, separators=(",", ":"))),
        )

        cases: list[bytes | str] = [
            b"\xef\xbb\xbf{}",
            '{"json":"{}","extra":1}',
            '{"json":{}}',
            '{"a":1,"a":2}',
            '{"outer":{"a":1,"a":2}}',
            '{"a":NaN}',
            '{"a":Infinity}',
            '{"a":-Infinity}',
            '{"a":1e400}',
            '{"a":"\\ud800"}',
            '"\ud800"',
        ]
        for raw in cases:
            with self.subTest(raw=repr(raw)):
                with self.assertRaises(DBAdapterError) as raised:
                    decode_typed_log_line(raw)
                self.assertEqual("E_MALFORMED_RECORD", raised.exception.code)

    def test_canary_checks_raw_decoded_nested_and_emitted_values(self) -> None:
        sentinel = "canary-中"
        escaped_observation = observation(
            "postgresql",
            fields={
                "postgresql.database": present("postgresql.database", sentinel),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                ),
            },
        )
        escaped = json.dumps(
            escaped_observation,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertNotIn(sentinel.encode("utf-8"), escaped)
        decoded_hit = read_typed_log_bytes(
            escaped + b"\n", canary_sentinels=(sentinel,)
        )
        self.assertEqual(0, len(decoded_hit.lines))
        self.assertEqual(1, decoded_hit.canary_hit_count)
        self.assertEqual("E_CANARY_LEAK", decoded_hit.failures[0].code)

        nested_key = json.dumps({"canary-中": 1}, ensure_ascii=False).encode("utf-8")
        key_hit = read_typed_log_bytes(
            nested_key + b"\n", canary_sentinels=(sentinel,)
        )
        self.assertEqual("E_CANARY_LEAK", key_hit.failures[0].code)

        context = DBAdapterContext(
            run_marker=RUN_MARKER,
            cid_seed=CID_SEED,
            engine_version="9.0.2",
            binary_sha256="1" * 64,
            config_sha256="2" * 64,
            canary_sentinels=(sentinel,),
        )
        canary_adapter = DBAdapter(self.contract.bundle, context)
        with self.assertRaises(DBAdapterError) as raw_hit:
            canary_adapter.process_observation(
                _ok_observation(), raw_bytes=b"prefix " + sentinel.encode("utf-8")
            )
        self.assertEqual("E_CANARY_LEAK", raw_hit.exception.code)

        def inject(sentinel_value: str) -> Callable[[Sequence[Mapping[str, Any]]], Sequence[Mapping[str, Any]]]:
            def mutate(events: Sequence[Mapping[str, Any]]) -> Sequence[Mapping[str, Any]]:
                changed: list[Mapping[str, Any]] = []
                for event in events:
                    value = copy.deepcopy(dict(event))
                    value["fields"]["postgresql.connection_outcome"][
                        "value"
                    ] = sentinel_value
                    changed.append(value)
                return changed

            return mutate

        base_normalizer = self._adapter().normalizer
        injected_adapter = DBAdapter(
            self.contract.bundle,
            context=context,
            normalizer=_MutatingNormalizer(base_normalizer, inject(sentinel)),
        )
        emitted = injected_adapter.process_observations([_ok_observation()])
        self.assertEqual((), emitted.events)
        self.assertEqual(1, emitted.canary_hit_count)
        self.assertEqual("E_CANARY_LEAK", emitted.failures[0].code)

    def test_protocol_and_binding_errors_are_separated(self) -> None:
        base = _ok_observation()
        for label, protocol in (("missing", None), ("unknown", "sqlite")):
            with self.subTest(label=label):
                malformed = copy.deepcopy(base)
                if protocol is None:
                    malformed.pop("protocol")
                else:
                    malformed["protocol"] = protocol
                batch = self.adapter.process_observations([malformed])
                failure = batch.failures[0]
                self.assertEqual("E_CONTRACT_INVALID", failure.code)
                self.assertFalse(failure.identity_invalid)
                self.assertEqual(0, batch.accepted_records)
                self.assertEqual(1, batch.metrics["U"])

        log_mismatch = self.adapter.process_observations(
            [base], log_protocol="mysql"
        )
        failure = log_mismatch.failures[0]
        self.assertEqual("E_AUTHORITY_CONFLICT", failure.code)
        self.assertFalse(failure.identity_invalid)

        bad_key = copy.deepcopy(base)
        bad_key["db_session"]["session_key"] = "dbk1:" + "0" * 64
        rejected = self.adapter.process_observations([bad_key])
        failure = rejected.failures[0]
        self.assertEqual("E_MALFORMED_RECORD", failure.code)
        self.assertTrue(failure.identity_invalid)
        self.assertEqual(1, rejected.identity_invalid_count)
        self.assertEqual(1, rejected.metrics["U"])
        self.assertEqual(0, rejected.metrics["S_p"])
        self.assertEqual(0, rejected.accepted_records)

        other_engine = self._adapter(expected_engine_instance_id="other-engine")
        authority = other_engine.process_observations([base])
        self.assertEqual("E_AUTHORITY_CONFLICT", authority.failures[0].code)
        self.assertTrue(authority.failures[0].identity_invalid)

    def test_one_natural_identity_cannot_map_to_two_session_keys(self) -> None:
        component = ANALYZER_COMPONENTS["postgresql"]
        uid_bindings = [
            build_uid_session(
                engine_id="engine-1",
                capture_scope_id=scope,
                analyzer_component=component,
                analyzer_version="test-1",
                zeek_uid="C1234567890abcdef",
                session_start_ts_ns=100,
            )
            for scope in ("scope-1", "scope-2")
        ]
        self.assertNotEqual(
            uid_bindings[0]["session_key"], uid_bindings[1]["session_key"]
        )
        uid_batch = self.adapter.process_observations(
            [_with_binding("postgresql", binding) for binding in uid_bindings]
        )
        self.assertEqual(0, uid_batch.accepted_records)
        self.assertEqual(2, len(uid_batch.failures))
        self.assertTrue(
            all(
                failure.code == "E_AUTHORITY_CONFLICT"
                and failure.identity_invalid
                for failure in uid_batch.failures
            )
        )
        self.assertEqual(2, uid_batch.identity_invalid_count)
        self.assertEqual(2, uid_batch.metrics["U"])

        tuple_bindings = [
            build_tuple_session(
                engine_id="engine-1",
                capture_scope_id=scope,
                analyzer_component=component,
                analyzer_version="test-1",
                transport="tcp",
                orig_h="10.0.0.1",
                orig_p=50000,
                resp_h="10.0.0.2",
                resp_p=5432,
                first_packet_ts_ns=100,
            )
            for scope in ("scope-1", "scope-2")
        ]
        tuple_batch = self.adapter.process_observations(
            [_with_binding("postgresql", binding) for binding in tuple_bindings]
        )
        self.assertEqual(0, tuple_batch.accepted_records)
        self.assertEqual(2, len(tuple_batch.failures))
        self.assertTrue(all(failure.identity_invalid for failure in tuple_batch.failures))

        distinct = self.adapter.process_observations(
            [
                _ok_observation(),
                _with_binding(
                    "postgresql",
                    build_uid_session(
                        engine_id="engine-1",
                        capture_scope_id="scope-1",
                        analyzer_component=component,
                        analyzer_version="test-1",
                        zeek_uid="C909090909090909",
                        session_start_ts_ns=100,
                    ),
                ),
            ]
        )
        self.assertEqual(2, distinct.accepted_records)
        self.assertEqual(2, distinct.metrics["S_p"])

    def test_unknown_session_metric_is_disjoint_from_accepted_sessions(self) -> None:
        component = ANALYZER_COMPONENTS["postgresql"]
        binding = build_uid_session(
            engine_id="engine-1",
            capture_scope_id="scope-1",
            analyzer_component=component,
            analyzer_version="test-1",
            zeek_uid="C1234567890abcdef",
            session_start_ts_ns=100,
        )
        session_record = _with_binding("postgresql", binding)

        conflicting_binding = copy.deepcopy(binding)
        conflicting_binding["analyzer_version"] = "test-2"
        child_fields = with_index(
            "postgresql",
            "db.statement",
            {"postgresql.command_tag": present("postgresql.command_tag", "SELECT")},
        )
        conflicting_child = _with_binding(
            "postgresql",
            conflicting_binding,
            record_kind="db.statement",
            fields=child_fields,
        )
        batch = self.adapter.process_observations(
            [session_record, conflicting_child]
        )
        self.assertEqual(1, batch.accepted_records)
        self.assertEqual(1, batch.identity_invalid_count)
        self.assertEqual(1, batch.metrics["S_p"])
        self.assertEqual(0, batch.metrics["U"])
        self.assertEqual(1, batch.metrics["C"])
        self.assertEqual(1, len(batch.failures))
        self.assertTrue(batch.failures[0].identity_invalid)

        # Multiple rejected records claiming one uncovered session identity
        # contribute one entry to U even though identity_invalid_count counts
        # each rejected record.
        second_binding = copy.deepcopy(binding)
        second_binding["analyzer_version"] = "test-3"
        children = [
            _with_binding(
                "postgresql",
                candidate_binding,
                record_kind="db.statement",
                fields=child_fields,
            )
            for candidate_binding in (conflicting_binding, second_binding)
        ]
        uncovered = self.adapter.process_observations(children)
        self.assertEqual(0, uncovered.accepted_records)
        self.assertEqual(2, uncovered.identity_invalid_count)
        self.assertEqual(0, uncovered.metrics["S_p"])
        self.assertEqual(1, uncovered.metrics["U"])
        self.assertEqual(1, uncovered.metrics["C"])
        self.assertTrue(all(failure.identity_invalid for failure in uncovered.failures))

    def test_event_time_uses_record_capture_time_while_window_uses_session_start(self) -> None:
        component = ANALYZER_COMPONENTS["postgresql"]
        session_start_ns = 1_000_000_000
        capture_ts_ns = 2_600_000_000
        binding = build_uid_session(
            engine_id="engine-1",
            capture_scope_id="scope-1",
            analyzer_component=component,
            analyzer_version="test-1",
            zeek_uid="C1234567890abcdef",
            session_start_ts_ns=session_start_ns,
        )
        value = _with_binding("postgresql", binding)
        value["capture_ts_ns"] = capture_ts_ns
        batch = self.adapter.process_observations(
            [value], window=(session_start_ns, session_start_ns + 1)
        )
        self.assertEqual(1, batch.accepted_records)
        self.assertEqual(0, batch.skipped_outside_window)
        event = batch.events[0]
        expected_utc = "1970-01-01T00:00:02.600000Z"
        self.assertEqual(expected_utc, event["observed_at"]["start"])
        self.assertEqual(expected_utc, event["observed_at"]["end"])
        self.assertEqual(expected_utc, event["observed_at"]["utc"])
        self.assertEqual(
            {"start": expected_utc, "end": expected_utc},
            event["evidence_key"]["flow_time"],
        )
        self.assertEqual(
            session_start_ns, event["db_session"]["session_start_ts_ns"]
        )

    def test_conflicting_session_and_duplicate_record_keys_fail_whole_group(self) -> None:
        first = copy.deepcopy(_ok_observation())
        second = copy.deepcopy(first)
        second["fields"]["postgresql.connection_outcome"] = present(
            "postgresql.connection_outcome", "error"
        )
        second = finalize_observation(second)
        child = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.command_tag": present(
                        "postgresql.command_tag", "SELECT"
                    )
                },
            ),
        )
        rejected = self.adapter.process_observations([first, child, second])
        self.assertEqual(0, rejected.accepted_records)
        self.assertEqual(0, rejected.metrics["S_p"])
        self.assertEqual(3, len(rejected.failures))
        self.assertTrue(
            all(failure.code == "E_AUTHORITY_CONFLICT" for failure in rejected.failures)
        )

        duplicate_a = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.command_tag": present(
                        "postgresql.command_tag", "SELECT"
                    )
                },
            ),
        )
        duplicate_b = copy.deepcopy(duplicate_a)
        duplicate_b["fields"]["postgresql.command_tag"] = present(
            "postgresql.command_tag", "INSERT"
        )
        duplicate_b = finalize_observation(duplicate_b)
        collision = self.adapter.process_observations(
            [_ok_observation(), duplicate_a, duplicate_b]
        )
        self.assertEqual(1, collision.accepted_records)
        self.assertEqual(2, len(collision.failures))
        self.assertTrue(
            all(failure.code == "E_AUTHORITY_CONFLICT" for failure in collision.failures)
        )

        identical = self.adapter.process_observations([duplicate_a, copy.deepcopy(duplicate_a)])
        self.assertEqual(1, identical.accepted_records)
        self.assertEqual(1, identical.deduplicated_records)
        self.assertEqual((), identical.failures)

    def test_encrypted_sessions_reject_clear_children_except_login_only(self) -> None:
        encrypted = observation(
            "postgresql",
            fields={
                "postgresql.ssl_requested": present("postgresql.ssl_requested", True),
                "postgresql.ssl_negotiated": present(
                    "postgresql.ssl_negotiated", True
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "encrypted"
                ),
            },
            visibility="encrypted",
        )
        clear_child = observation(
            "postgresql",
            "db.statement",
            with_index(
                "postgresql",
                "db.statement",
                {
                    "postgresql.command_tag": present(
                        "postgresql.command_tag", "SELECT"
                    )
                },
            ),
        )
        rejected = self.adapter.process_observations([clear_child, encrypted])
        self.assertEqual(1, rejected.accepted_records)
        self.assertEqual(1, len(rejected.failures))
        self.assertEqual("E_AUTHORITY_CONFLICT", rejected.failures[0].code)
        self.assertEqual("db.statement", clear_child["record_kind"])
        self.assertEqual(1, rejected.metrics["encrypted_session_count"])

        login_only = observation(
            "mssql",
            fields={
                "mssql.prelogin_encryption": present(
                    "mssql.prelogin_encryption", "ENCRYPT_ON"
                ),
                "mssql.tls_negotiated": present("mssql.tls_negotiated", True),
                "mssql.session_encryption": present(
                    "mssql.session_encryption", "login_only"
                ),
                "mssql.connection_outcome": present(
                    "mssql.connection_outcome", "ok"
                ),
            },
        )
        post_login = observation(
            "mssql",
            "db.result_set",
            with_index(
                "mssql",
                "db.result_set",
                {"mssql.done_rowcount": present("mssql.done_rowcount", 3)},
            ),
        )
        accepted = self.adapter.process_observations([login_only, post_login])
        self.assertEqual(2, accepted.accepted_records)
        self.assertEqual((), accepted.failures)
        self.assertEqual(1, accepted.metrics["encrypted_session_count"])

    def test_window_raw_digest_source_and_argument_validation(self) -> None:
        base = _ok_observation()
        inside = self.adapter.process_observations([base], window=(100, 101))
        self.assertEqual(1, inside.accepted_records)
        self.assertEqual(0, inside.skipped_outside_window)

        before = self.adapter.process_observations([base], window=(99, 100))
        after = self.adapter.process_observations([base], window=(101, 102))
        self.assertEqual(0, before.accepted_records)
        self.assertEqual(1, before.skipped_outside_window)
        self.assertEqual(0, after.accepted_records)
        self.assertEqual(1, after.skipped_outside_window)

        for invalid_window in [(100, 100), (0, -1), (True, 2), ("0", "1")]:
            with self.subTest(window=invalid_window):
                with self.assertRaises(DBAdapterError) as raised:
                    self.adapter.process_observations(
                        [base], window=invalid_window  # type: ignore[arg-type]
                    )
                self.assertEqual("E_CONTRACT_INVALID", raised.exception.code)

        raw_bytes = b"{\"raw\":1}"
        digest = hashlib.sha256(raw_bytes).hexdigest()
        event = self.adapter.process_observation(
            base,
            source_path="/private/host/xbits_db_postgresql.log",
            record_line=7,
            byte_offset=11,
            raw_bytes=raw_bytes,
            raw_sha256=digest,
        )
        self.assertEqual("xbits_db_postgresql.log", event["raw_ref"]["source_path"])
        self.assertEqual(7, event["raw_ref"]["record_line"])
        self.assertEqual(11, event["raw_ref"]["byte_offset"])
        self.assertEqual(digest, event["raw_ref"]["raw_sha256"])

        with self.assertRaises(DBAdapterError) as mismatch:
            self.adapter.process_observation(
                base, raw_bytes=raw_bytes, raw_sha256="f" * 64
            )
        self.assertEqual("E_CONTRACT_INVALID", mismatch.exception.code)
        with self.assertRaises(DBAdapterError) as digest_only:
            self.adapter.process_observation(base, raw_sha256=digest)
        self.assertEqual("E_CONTRACT_INVALID", digest_only.exception.code)
        for kwargs in (
            {"record_line": -1},
            {"record_line": True},
            {"byte_offset": -1},
            {"byte_offset": False},
            {"raw_sha256": "0" * 64},
            {"log_protocol": "sqlite"},
            {"source_path": 123},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(DBAdapterError) as raised:
                    self.adapter.process_observation(base, **kwargs)
                self.assertEqual("E_CONTRACT_INVALID", raised.exception.code)

        with tempfile.TemporaryDirectory(prefix="xbits-db-adapter-") as temporary:
            path = Path(temporary) / "xbits_db_postgresql.log"
            line = observation_to_json(base) + "\n"
            path.write_text(line, encoding="utf-8")
            read = read_typed_log_file(path)
            self.assertEqual(path.name, read.source_path)
            self.assertEqual(1, len(read.lines))
            from_file = self.adapter.process_file(path)
            self.assertEqual(1, from_file.accepted_records)
            self.assertEqual(
                path.name,
                from_file.events[0]["raw_ref"]["source_path"],
            )

        with tempfile.TemporaryDirectory(prefix="xbits-db-adapter-") as temporary:
            missing_path = Path(temporary) / "missing.log"
            with self.assertRaises(DBAdapterError) as absent:
                read_typed_log_file(missing_path)
            self.assertEqual("E_ENVELOPE_INCOMPLETE", absent.exception.code)
        with self.assertRaises(DBAdapterError) as invalid_path:
            read_typed_log_file(123)  # type: ignore[arg-type]
        self.assertEqual("E_CONTRACT_INVALID", invalid_path.exception.code)

        self.assertEqual("postgresql", protocol_for_log_path("/x/xbits_db_postgresql.log"))
        self.assertIsNone(protocol_for_log_path("xbits_db_unknown.log"))
        with self.assertRaises(DBAdapterError):
            protocol_for_log_path(123)  # type: ignore[arg-type]

    def test_adapter_context_does_not_coerce_invalid_keyword_types(self) -> None:
        invalid = (
            {"run_marker": 123},
            {"cid_seed": "4919"},
            {"cid_seed": True},
            {"engine_version": b"9.0.2"},
            {"binary_sha256": "1" * 63},
            {"config_sha256": "z" * 64},
        )
        for overrides in invalid:
            with self.subTest(overrides=overrides):
                with self.assertRaises(DBAdapterError) as raised:
                    self._adapter(**overrides)
                self.assertEqual("E_CONTRACT_INVALID", raised.exception.code)

    def test_blind_metrics_empty_overlap_and_post_normalization_fields(self) -> None:
        empty = compute_blind_metrics([], analyzer_available=True)
        self.assertEqual(0, empty["C"])
        self.assertEqual(0, empty["S_p"])
        self.assertEqual("not_observed", empty["parse_blind_ratio"]["state"])
        self.assertEqual(
            "R_ANALYZER_RECORD_MISSING",
            empty["parse_blind_ratio"]["reason_code"],
        )
        unavailable = compute_blind_metrics([], analyzer_available=False)
        self.assertEqual(
            "R_ANALYZER_UNAVAILABLE",
            unavailable["parse_blind_ratio"]["reason_code"],
        )

        overlap_observation = observation(
            "postgresql",
            fields={
                "postgresql.ssl_requested": missing(
                    "postgresql.ssl_requested", "R_FIELD_DECODE_UNSUPPORTED"
                ),
                "postgresql.ssl_negotiated": present(
                    "postgresql.ssl_negotiated", True
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "encrypted"
                ),
            },
            visibility="encrypted",
        )
        overlap = self.adapter.process_observations([overlap_observation])
        self.assertEqual((), overlap.failures)
        self.assertEqual(1, overlap.metrics["encrypted_session_count"])
        self.assertEqual(1, overlap.metrics["parse_blind_session_count"])
        self.assertEqual(1, overlap.metrics["blind_overlap_count"])

        raw_observation = observation(
            "postgresql",
            fields={
                "postgresql.protocol_version": present(
                    "postgresql.protocol_version", "3.0"
                ),
                "postgresql.connection_outcome": present(
                    "postgresql.connection_outcome", "ok"
                ),
            },
        )
        baseline = self.adapter.process_observations([raw_observation])
        self.assertEqual(
            1,
            baseline.metrics["per_protocol"]["postgresql"][
                "required_field_breakdown"
            ]["postgresql.protocol_version"]["numerator"],
        )

        def hide_protocol_version(
            events: Sequence[Mapping[str, Any]],
        ) -> Sequence[Mapping[str, Any]]:
            changed: list[Mapping[str, Any]] = []
            for event in events:
                value = copy.deepcopy(dict(event))
                cell = value["fields"]["postgresql.protocol_version"]
                cell["state"] = "not_observed"
                cell["value"] = None
                cell["reason_code"] = "R_FIELD_DECODE_UNSUPPORTED"
                changed.append(value)
            return changed

        mutated = DBAdapter(
            self.contract.bundle,
            context=DBAdapterContext(
                run_marker=RUN_MARKER,
                cid_seed=CID_SEED,
                engine_version="9.0.2",
                binary_sha256="1" * 64,
                config_sha256="2" * 64,
            ),
            normalizer=_MutatingNormalizer(
                self._adapter().normalizer, hide_protocol_version
            ),
        ).process_observations([raw_observation])
        self.assertEqual(
            0,
            mutated.metrics["per_protocol"]["postgresql"][
                "required_field_breakdown"
            ]["postgresql.protocol_version"]["numerator"],
        )
        self.assertEqual(1, mutated.metrics["parse_blind_session_count"])

        children = [
            observation(
                "postgresql",
                "db.statement",
                with_index(
                    "postgresql",
                    "db.statement",
                    {
                        "postgresql.command_tag": present(
                            "postgresql.command_tag", "SELECT"
                        )
                    },
                ),
            )
            for _ in range(2)
        ]
        children[1]["fields"]["postgresql.statement_index"] = present(
            "postgresql.statement_index", 2
        )
        children[1] = finalize_observation(children[1])
        combined = self.adapter.process_observations([raw_observation, *children])
        self.assertEqual((), combined.failures)
        breakdown = combined.metrics["per_protocol"]["postgresql"][
            "required_field_breakdown"
        ]
        self.assertEqual(
            {"numerator": 1, "denominator": 1},
            breakdown["postgresql.connection_outcome"],
        )
        self.assertEqual(
            {"numerator": 1, "denominator": 1},
            breakdown["postgresql.command_tag"],
        )
        self.assertEqual(1, combined.metrics["S_p"])

    def test_redis_pipeline_index_is_one_based(self) -> None:
        valid = observation(
            "redis",
            "db.command",
            with_index(
                "redis",
                "db.command",
                {"redis.command": present("redis.command", "GET")},
            ),
        )
        accepted = self.adapter.process_observations([valid])
        self.assertEqual(1, accepted.accepted_records)
        self.assertEqual((), accepted.failures)

        zero_index = copy.deepcopy(valid)
        zero_index["fields"]["redis.pipeline_index"] = present(
            "redis.pipeline_index", 0
        )
        zero_index = finalize_observation(zero_index)
        rejected = self.adapter.process_observations([zero_index])
        self.assertEqual(0, rejected.accepted_records)
        self.assertEqual("E_CONTRACT_INVALID", rejected.failures[0].code)
        self.assertIn("pipeline_index", rejected.failures[0].message)

    def test_failure_diagnostics_never_echo_observation_contents(self) -> None:
        sentinels = (
            "sql-secret-a71e",
            "password-b92f",
            "row-secret-c13d",
            "error-original-d54c",
        )
        secret_sql = "SELECT '" + sentinels[0] + "'"
        secret_user = sentinels[1]
        secret_row = sentinels[2]
        secret_error = sentinels[3]

        invalid = _ok_observation()
        invalid["fields"]["postgresql.connection_outcome"] = present(
            "postgresql.connection_outcome", "invalid-" + sentinels[1]
        )
        invalid["fields"]["postgresql.database"] = present(
            "postgresql.database", secret_row
        )
        invalid["fields"]["postgresql.username"] = present(
            "postgresql.username", secret_user
        )
        invalid["fields"]["postgresql.sql_template"] = present(
            "postgresql.sql_template", secret_sql
        )
        invalid["fields"]["postgresql.sql_sha256"] = present(
            "postgresql.sql_sha256",
            hashlib.sha256(secret_sql.encode("utf-8")).hexdigest(),
        )
        invalid["fields"]["postgresql.command_tag"] = present(
            "postgresql.command_tag", secret_error
        )
        invalid = finalize_observation(invalid)

        batch = self.adapter.process_observations([invalid])
        self.assertEqual(1, len(batch.failures))
        failure = batch.failures[0]
        self.assertEqual("E_CONTRACT_INVALID", failure.code)
        rendered = json.dumps(failure.as_dict(), ensure_ascii=False)
        for sentinel in sentinels:
            self.assertNotIn(sentinel, rendered)

        with self.assertRaises(DBAdapterError) as raised:
            self.adapter.process_observation(invalid)
        self.assertEqual("E_CONTRACT_INVALID", raised.exception.code)
        for sentinel in sentinels:
            self.assertNotIn(sentinel, str(raised.exception))

        unknown_key = _ok_observation()
        unknown_key["fields"][secret_user] = {
            "state": "present",
            "value": secret_sql,
            "reason_code": None,
            "witness_type": "wire_field",
        }
        unknown_failure = self.adapter.process_observations([unknown_key]).failures[0]
        self.assertEqual("E_CONTRACT_INVALID", unknown_failure.code)
        self.assertNotIn(secret_user, json.dumps(unknown_failure.as_dict(), ensure_ascii=False))

        unsupported = _ok_observation()
        unsupported["protocol"] = secret_user
        unsupported_failure = self.adapter.process_observations([unsupported]).failures[0]
        self.assertEqual("E_CONTRACT_INVALID", unsupported_failure.code)
        self.assertIsNone(unsupported_failure.protocol)
        self.assertNotIn(
            secret_user,
            json.dumps(unsupported_failure.as_dict(), ensure_ascii=False),
        )

        encrypted_unknown = _ok_observation()
        encrypted_unknown["fields"]["encrypted-" + secret_user] = {
            "state": "not_observed",
            "value": None,
            "reason_code": "R_ENCRYPTED_CONTENT",
            "witness_type": "wire_field",
        }
        encrypted_failure = self.adapter.process_observations(
            [encrypted_unknown]
        ).failures[0]
        self.assertEqual("E_CONTRACT_INVALID", encrypted_failure.code)
        self.assertIn("fields/<redacted>", encrypted_failure.message)
        self.assertNotIn(
            secret_user,
            json.dumps(encrypted_failure.as_dict(), ensure_ascii=False),
        )

        with self.assertRaises(DBAdapterError) as log_protocol_failure:
            self.adapter.process_observations(
                [_ok_observation()], log_protocol=secret_user
            )
        self.assertEqual("E_CONTRACT_INVALID", log_protocol_failure.exception.code)
        self.assertNotIn(secret_user, str(log_protocol_failure.exception))

        for raw in (
            '{"' + secret_user + '":1,"' + secret_user + '":2}',
            '{"token":"' + secret_sql + '"',
            '{"token":"' + secret_error + '","bad":NaN}',
        ):
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(DBAdapterError) as decode_failure:
                    decode_typed_log_line(raw)
                for sentinel in sentinels:
                    self.assertNotIn(sentinel, str(decode_failure.exception))

        with self.assertRaises(DBAdapterError) as utf8_failure:
            decode_typed_log_line(
                b'{"token":"' + secret_error.encode("utf-8") + b'","x":\xff}'
            )
        self.assertNotIn(secret_error, str(utf8_failure.exception))

        read = read_typed_log_bytes(
            ('{"' + secret_user + '":1,"' + secret_user + '":2}\n').encode("utf-8")
        )
        self.assertEqual(1, len(read.failures))
        self.assertNotIn(secret_user, read.failures[0].message)


if __name__ == "__main__":
    unittest.main()
