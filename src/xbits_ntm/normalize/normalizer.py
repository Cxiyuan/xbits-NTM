"""M1-04 envelope, field normalization, authority, and identity pipeline."""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from jsonschema import Draft202012Validator, FormatChecker

from xbits_ntm.contracts import ContractBundle
from xbits_ntm.db.common import DB_FIELD_SPECS, NOT_OBSERVED_REASON_PRIORITY
from xbits_ntm.db.observation import OBSERVATION_SCHEMA
from xbits_ntm.db.session import SessionBindingError, validate_session_binding
from xbits_ntm.ndpi.risk import Z8_REASON_CODES
from xbits_ntm.evidence import EvidenceResolution, validate_projection, validate_true_evidence

from .envelope import (
    FLOW_EVENT_KINDS,
    build_signature_finding,
    canonical_json_bytes,
    normalize_finding,
    normalize_health,
    normalize_observed_at,
    normalize_producer,
    normalize_provenance,
    normalize_raw_ref,
    parse_utc,
    schema_error_message,
    stable_event_id,
)
from .errors import (
    E_AUTHORITY_CONFLICT,
    E_CID_CONFLICT,
    E_CID_UNRESOLVED,
    E_CONTRACT_INVALID,
    E_ENVELOPE_INCOMPLETE,
    E_EVIDENCE_NOT_RESOLVED,
    E_EVIDENCE_PROJECTION,
    NormalizationError,
)
from .identity import (
    IdentityResult,
    cid_conflict_message,
    finite_delta,
    normalize_correlation,
    normalize_evidence_key,
    temporal_gap_ms,
    tuple_key,
)
from .registry import (
    ConfigSnapshot,
    FieldRule,
    FrozenRegistry,
    apply_config_snapshot_to_event_provenance,
    missing_fields,
    resolve_config_snapshot,
)

NORMALIZE_NAMESPACE = uuid.UUID("5049e30b-2ef8-5c6c-a172-6fe05a722470")
CONTROL_EVENT_KINDS = frozenset({"engine_health", "evaluation_meta"})
ENGINE_EVENT_KINDS = {
    "suricata": frozenset({"signature_hit", "protocol_observation", "engine_health"}),
    "zeek": frozenset(
        {"session", "protocol_observation", "derived_finding", "engine_health"}
    ),
    "ndpi": frozenset({"flow_classification", "engine_health"}),
    "platform": frozenset({"evaluation_meta", "engine_health"}),
    "recorder": frozenset({"engine_health"}),
}


def _observation_finding(
    event_kind: str, fields: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Return the explicit non-rule marker required by SecurityEvent v1.

    The frozen schema's TRUE conditional also matches a null finding, so a
    plain fact must carry a non-TRUE marker.  This is a structural
    ``NOT_APPLICABLE`` marker, not a rule evaluation result.
    """

    return {
        "rule_id": f"fact:{event_kind}",
        "sid": None,
        "rev": None,
        "conclusion": "NOT_APPLICABLE",
        "reason_code": "R_NO_SIGNATURE",
        "missing_fields": list(missing_fields(fields)),
        "confidence": None,
        "granularity": "flow",
        "track": "flow",
        "granule_id": None,
        "suppressed_by": None,
    }


@dataclass(frozen=True)
class NormalizationFailure:
    code: str
    message: str
    draft_id: str | None
    engine: str | None
    raw_ref: Mapping[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "draft_id": self.draft_id,
            "engine": self.engine,
            "raw_ref": dict(self.raw_ref) if self.raw_ref is not None else None,
        }


@dataclass(frozen=True)
class FieldCandidate:
    event_id: str
    engine: str
    state: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "engine": self.engine, "state": dict(self.state)}


@dataclass(frozen=True)
class MergedFieldView:
    group_id: str
    field_name: str
    domain: str
    authoritative_source: str
    selected: Mapping[str, Any] | None
    candidates: tuple[FieldCandidate, ...]
    conflict: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "field_name": self.field_name,
            "domain": self.domain,
            "authoritative_source": self.authoritative_source,
            "selected": dict(self.selected) if self.selected is not None else None,
            "candidates": [candidate.as_dict() for candidate in self.candidates],
            "conflict": self.conflict,
        }


@dataclass(frozen=True)
class NormalizationBatch:
    events: tuple[Mapping[str, Any], ...]
    failures: tuple[NormalizationFailure, ...]
    conflicts: tuple[str, ...]
    field_views: tuple[MergedFieldView, ...]
    missing_fields_by_event: Mapping[str, tuple[str, ...]]

    @property
    def issues(self) -> tuple[str, ...]:
        return self.conflicts


@dataclass
class _NormalizationInput:
    draft: Mapping[str, Any]
    finding: Mapping[str, Any] | None
    evidence: EvidenceResolution | None


@dataclass
class _Prepared:
    draft: Mapping[str, Any]
    draft_id: str
    event_id: str
    event_kind: str
    producer: Mapping[str, Any]
    engine: str
    observed_at: Mapping[str, Any]
    raw_ref: Mapping[str, Any]
    fields: Mapping[str, Mapping[str, Any]]
    provenance: Mapping[str, Any]
    health: Mapping[str, Any]
    identity: IdentityResult | None
    finding: Mapping[str, Any] | None
    evidence: EvidenceResolution | None
    db_session: Mapping[str, Any] | None = None
    issues: list[str] = field(default_factory=list)
    final_correlation: Mapping[str, Any] | None = None
    final_evidence_key: Mapping[str, Any] | None = None
    identity_edges: tuple[int, ...] = ()


def _health_input_with_field_reasons(
    raw: Any, fields: Mapping[str, Mapping[str, Any]]
) -> Any:
    """Union emitted DB field reasons into health in contract precedence order."""

    if not isinstance(raw, Mapping):
        return raw
    emitted = {
        state.get("reason_code")
        for name, state in fields.items()
        if name in DB_FIELD_SPECS
        and isinstance(state, Mapping)
        and state.get("state") == "not_observed"
        and state.get("reason_code") in NOT_OBSERVED_REASON_PRIORITY
    }
    if not emitted:
        return raw
    updated = dict(raw)
    reasons = raw.get("reason_codes")
    if isinstance(reasons, list):
        existing = [code for code in reasons if isinstance(code, str)]
        merged = set(existing) | emitted
        ordered = [
            code for code in NOT_OBSERVED_REASON_PRIORITY if code in merged
        ]
        ordered.extend(code for code in existing if code not in ordered)
        updated["reason_codes"] = ordered
    return updated


def _evidence_resolution(raw: Any) -> EvidenceResolution | None:
    if raw is None:
        return None
    if isinstance(raw, EvidenceResolution):
        return raw
    if isinstance(raw, Mapping):
        result = raw.get("result")
        if isinstance(result, Mapping):
            return EvidenceResolution(
                result=dict(result),
                evidence_ref=dict(raw["evidence_ref"]) if isinstance(raw.get("evidence_ref"), Mapping) else None,
                detail=str(raw.get("detail", "")),
                matched_flow=dict(raw["matched_flow"]) if isinstance(raw.get("matched_flow"), Mapping) else None,
            )
    raise NormalizationError(E_EVIDENCE_PROJECTION, "evidence must be an EvidenceResolution")


class Normalizer:
    """Normalize three-engine FactDrafts against one frozen run context."""

    def __init__(
        self,
        bundle: ContractBundle,
        *,
        run_marker: str,
        cid_seed: int,
        config_snapshot_provider: Any | None = None,
    ) -> None:
        if not isinstance(run_marker, str) or not run_marker:
            raise NormalizationError(E_CONTRACT_INVALID, "run_marker is required")
        if not isinstance(cid_seed, int) or isinstance(cid_seed, bool) or not 0 <= cid_seed <= 65535:
            raise NormalizationError(E_CONTRACT_INVALID, "cid_seed is outside 0..65535")
        if "event" not in bundle.schemas or "module_objects" not in bundle.schemas:
            raise NormalizationError(E_CONTRACT_INVALID, "frozen event/module-objects schemas are required")
        self.bundle = bundle
        self.run_marker = run_marker
        self.cid_seed = cid_seed
        # Injectable D3 configuration snapshot provider; None means D3 is not
        # wired yet and current normalization semantics stay unchanged.
        self.config_snapshot_provider = config_snapshot_provider
        self.registry = FrozenRegistry(bundle)
        event_schema = copy.deepcopy(bundle.schemas["event"])
        self._apply_z8_schema_overlay(event_schema)
        self._apply_db_session_schema_overlay(event_schema, fact_draft=False)
        self.event_validator = Draft202012Validator(
            event_schema, format_checker=FormatChecker()
        )
        draft_schema = copy.deepcopy(bundle.schemas["module_objects"])
        self._apply_db_session_schema_overlay(draft_schema, fact_draft=True)
        self.draft_validator = Draft202012Validator(
            draft_schema, format_checker=FormatChecker()
        )

    @staticmethod
    def _apply_z8_schema_overlay(schema: dict[str, Any]) -> None:
        """Extend the in-memory event schema for v0.7 Z8 review-draft fields.

        The frozen v0.6.1 fixture is not modified.  Only the normalizer's copy
        accepts the new reason codes, object-valued risk details and present
        empty arrays/derived reason required by the Z8 contract delta.
        """

        defs = schema.get("$defs")
        if not isinstance(defs, dict):
            return
        reason_code = defs.get("reasonCode")
        if isinstance(reason_code, dict) and isinstance(reason_code.get("enum"), list):
            for code in sorted(Z8_REASON_CODES):
                if code not in reason_code["enum"]:
                    reason_code["enum"].append(code)
        present = defs.get("presentValue")
        if isinstance(present, dict) and isinstance(present.get("oneOf"), list):
            present["oneOf"].append({"type": "object", "additionalProperties": True})
            for branch in present["oneOf"]:
                if isinstance(branch, dict) and branch.get("type") == "array":
                    branch["minItems"] = 0
        field_state = defs.get("fieldState")
        if isinstance(field_state, dict):
            for branch in field_state.get("allOf", []) or []:
                if not isinstance(branch, dict):
                    continue
                then = branch.get("then")
                if not isinstance(then, dict):
                    continue
                props = then.get("properties")
                if not isinstance(props, dict):
                    continue
                reason_prop = props.get("reason_code")
                if isinstance(reason_prop, dict) and reason_prop.get("type") == "null":
                    reason_prop["type"] = ["string", "null"]

    @staticmethod
    def _apply_db_session_schema_overlay(
        schema: dict[str, Any], *, fact_draft: bool
    ) -> None:
        """Add optional ``db_session`` to in-memory draft/event schemas.

        The frozen module/event schemas are never mutated on disk.  The
        definition is copied from ``xbits.db-observation/v1`` under a private
        prefix so its local ``$ref`` values cannot collide with frozen schema
        definitions.
        """

        source_defs = OBSERVATION_SCHEMA.get("$defs")
        if not isinstance(source_defs, Mapping):
            raise NormalizationError(E_CONTRACT_INVALID, "DB observation schema $defs missing")
        target_defs = schema.setdefault("$defs", {})
        if not isinstance(target_defs, dict):
            raise NormalizationError(E_CONTRACT_INVALID, "schema $defs must be an object")
        needed = ("event_id", "timestamp_ns", "ip_text", "fallback", "db_session")
        prefix = "xbits_db_"

        def rewrite_refs(value: Any) -> Any:
            if isinstance(value, dict):
                return {key: rewrite_refs(item) for key, item in value.items()}
            if isinstance(value, list):
                return [rewrite_refs(item) for item in value]
            if isinstance(value, str) and value.startswith("#/$defs/"):
                name = value[len("#/$defs/") :]
                if name in needed:
                    return "#/$defs/" + prefix + name
            return value

        for name in needed:
            definition = source_defs.get(name)
            if not isinstance(definition, Mapping):
                raise NormalizationError(
                    E_CONTRACT_INVALID, f"DB observation schema $defs/{name} missing"
                )
            target_defs[prefix + name] = rewrite_refs(copy.deepcopy(dict(definition)))

        if fact_draft:
            draft_def = target_defs.get("factDraft")
            properties = (
                draft_def.get("properties") if isinstance(draft_def, dict) else None
            )
            if not isinstance(properties, dict):
                raise NormalizationError(
                    E_CONTRACT_INVALID, "module_objects factDraft.properties missing"
                )
        else:
            properties = schema.get("properties")
            if not isinstance(properties, dict):
                raise NormalizationError(E_CONTRACT_INVALID, "event schema properties missing")
        properties["db_session"] = {"$ref": "#/$defs/" + prefix + "db_session"}

    @classmethod
    def from_contract_bundle(
        cls, bundle: ContractBundle, *, run_marker: str, cid_seed: int
    ) -> "Normalizer":
        return cls(bundle, run_marker=run_marker, cid_seed=cid_seed)

    def assign_event_id(self, draft: Mapping[str, Any]) -> str:
        """Return the stable event id needed before recorder evidence resolution."""

        if not isinstance(draft, Mapping):
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "draft must be an object")
        producer = normalize_producer(draft.get("producer"))
        raw_ref = normalize_raw_ref(draft.get("raw_ref"))
        event_kind = draft.get("event_kind")
        if not isinstance(event_kind, str) or not event_kind:
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "draft event_kind is missing")
        return stable_event_id(draft, run_marker=self.run_marker, raw_ref=raw_ref, event_kind=event_kind)

    def build_signature_finding(
        self, draft: Mapping[str, Any], *, confidence: str = "A"
    ) -> dict[str, Any]:
        return build_signature_finding(draft, confidence=confidence)

    def normalize_draft(
        self,
        draft: Mapping[str, Any],
        *,
        finding: Mapping[str, Any] | None = None,
        evidence: EvidenceResolution | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        batch = self.normalize_batch([draft], findings={draft.get("draft_id"): finding}, evidence={draft.get("draft_id"): evidence})
        if batch.failures:
            failure = batch.failures[0]
            raise NormalizationError(failure.code, failure.message)
        if not batch.events:
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "draft did not produce an event")
        return dict(batch.events[0])

    def normalize_batch(
        self,
        drafts: Iterable[Mapping[str, Any]],
        *,
        findings: Mapping[str, Mapping[str, Any] | None] | None = None,
        evidence: Mapping[str, EvidenceResolution | Mapping[str, Any] | None] | None = None,
    ) -> NormalizationBatch:
        findings = findings or {}
        evidence = evidence or {}
        inputs: list[_NormalizationInput] = []
        failures: list[NormalizationFailure] = []
        conflicts: list[str] = []
        for draft in drafts:
            if not isinstance(draft, Mapping):
                failures.append(
                    NormalizationFailure(E_ENVELOPE_INCOMPLETE, "draft must be an object", None, None)
                )
                continue
            draft_id = draft.get("draft_id") if isinstance(draft.get("draft_id"), str) else None
            try:
                resolution = _evidence_resolution(evidence.get(draft_id))
                inputs.append(
                    _NormalizationInput(
                        draft=draft,
                        finding=findings.get(draft_id),
                        evidence=resolution,
                    )
                )
            except NormalizationError as exc:
                producer = draft.get("producer")
                engine = producer.get("engine") if isinstance(producer, Mapping) else None
                raw_ref = draft.get("raw_ref") if isinstance(draft.get("raw_ref"), Mapping) else None
                failures.append(
                    NormalizationFailure(exc.code, exc.message, draft_id, engine, raw_ref)
                )

        prepared: list[_Prepared] = []
        seen_draft_ids: set[str] = set()
        for item in inputs:
            draft_id = item.draft.get("draft_id") if isinstance(item.draft.get("draft_id"), str) else None
            if draft_id is not None and draft_id in seen_draft_ids:
                failures.append(
                    NormalizationFailure(
                        E_ENVELOPE_INCOMPLETE,
                        f"duplicate draft_id {draft_id} cannot be normalized twice",
                        draft_id,
                        None,
                        item.draft.get("raw_ref") if isinstance(item.draft.get("raw_ref"), Mapping) else None,
                    )
                )
                continue
            if draft_id is not None:
                seen_draft_ids.add(draft_id)
            try:
                prepared.append(self._prepare(item))
            except NormalizationError as exc:
                producer = item.draft.get("producer")
                engine = producer.get("engine") if isinstance(producer, Mapping) else None
                raw_ref = item.draft.get("raw_ref") if isinstance(item.draft.get("raw_ref"), Mapping) else None
                failures.append(
                    NormalizationFailure(exc.code, exc.message, draft_id, engine, raw_ref)
                )

        if prepared:
            self._enforce_db_session_batch_consistency(prepared, failures)
        if prepared:
            self._recompute_identity(prepared, conflicts)
            groups = self._identity_groups(prepared)
            field_views = self._merge_authority(groups, conflicts, prepared)
        else:
            field_views = ()

        events: list[Mapping[str, Any]] = []
        missing_by_event: dict[str, tuple[str, ...]] = {}
        for item in prepared:
            try:
                event = self._finalize(item)
                events.append(event)
                missing_by_event[item.event_id] = tuple(event["finding"]["missing_fields"]) if event.get("finding") else tuple(missing_fields(event["fields"]))
            except NormalizationError as exc:
                failures.append(
                    NormalizationFailure(
                        exc.code,
                        exc.message,
                        item.draft_id,
                        item.engine,
                        item.raw_ref,
                    )
                )

        return NormalizationBatch(
            events=tuple(events),
            failures=tuple(failures),
            conflicts=tuple(dict.fromkeys(conflicts)),
            field_views=tuple(field_views),
            missing_fields_by_event=missing_by_event,
        )

    def _prepare(self, item: _NormalizationInput) -> _Prepared:
        draft = item.draft
        draft_id = draft.get("draft_id")
        event_kind = draft.get("event_kind")
        if not isinstance(draft_id, str) or not isinstance(event_kind, str):
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "draft_id and event_kind are required")
        producer = normalize_producer(draft.get("producer"))
        engine = str(producer["engine"])
        allowed_kinds = ENGINE_EVENT_KINDS.get(engine)
        if allowed_kinds is not None and event_kind not in allowed_kinds:
            raise NormalizationError(
                E_AUTHORITY_CONFLICT, f"{engine} cannot emit event kind {event_kind}"
            )
        if event_kind not in CONTROL_EVENT_KINDS:
            schema_errors = sorted(
                self.draft_validator.iter_errors(draft), key=lambda error: list(error.path)
            )
            if schema_errors:
                first = schema_errors[0]
                location = "/".join(str(part) for part in first.path) or "<root>"
                raise NormalizationError(
                    E_ENVELOPE_INCOMPLETE,
                    "FactDraft violates the frozen module-objects schema at "
                    f"{location}: {first.message}",
                )
        observed_at = normalize_observed_at(draft.get("observed_at"))
        raw_ref = normalize_raw_ref(draft.get("raw_ref"))
        fields_raw = draft.get("fields")
        if not isinstance(fields_raw, Mapping):
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "fields must be an object")
        if any(not isinstance(name, str) for name in fields_raw):
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, "field names must be strings")
        fields: dict[str, Mapping[str, Any]] = {}
        for name in sorted(fields_raw):
            fields[name] = self.registry.validate_field_state(name, fields_raw[name])
        db_session = self._prepare_db_session(
            draft=draft,
            fields=fields,
            producer=producer,
            engine=engine,
        )
        provenance = normalize_provenance(
            draft.get("provenance"),
            self.bundle,
            event_kind=event_kind,
            engine=engine,
        )
        if engine == "ndpi" and event_kind in FLOW_EVENT_KINDS:
            if self.config_snapshot_provider is not None:
                snapshot = resolve_config_snapshot(self.config_snapshot_provider)
                if snapshot is not None:
                    provenance = self._apply_ndpi_config_snapshot(
                        provenance,
                        snapshot,
                        producer=producer,
                        fields=fields,
                        raw_producer=draft.get("producer"),
                    )
            self._validate_ndpi_required_baseline(provenance, fields)
        if event_kind in CONTROL_EVENT_KINDS:
            return self._prepare_control(
                item,
                draft_id=draft_id,
                event_kind=event_kind,
                producer=producer,
                engine=engine,
                observed_at=observed_at,
                raw_ref=raw_ref,
                fields=fields,
                provenance=provenance,
            )
        correlation_raw = draft.get("correlation")
        original_cid = correlation_raw.get("community_id") if isinstance(correlation_raw, Mapping) else None
        correlation, identity_issues = normalize_correlation(
            correlation_raw,
            engine=engine,
            producer_instance_id=str(producer["instance_id"]),
            run_seed=self.cid_seed,
        )
        evidence_key, flow_start, flow_end = normalize_evidence_key(
            draft.get("evidence_key"),
            correlation=correlation,
            run_marker=self.run_marker,
            original_community_id=original_cid,
        )
        observed_start = parse_utc(observed_at["start"])
        observed_end = parse_utc(observed_at["end"])
        if not observed_start <= flow_start <= flow_end <= observed_end:
            raise NormalizationError(
                E_EVIDENCE_PROJECTION, "evidence_key flow_time is outside observed_at"
            )
        evidence_status, evidence_ref = self._resolution_status(item.evidence)
        health = normalize_health(
            _health_input_with_field_reasons(draft.get("health"), fields),
            self.registry,
            event_kind=event_kind,
            evidence_status=evidence_status,
            require_evidence_reason=False,
        )
        if evidence_status == "resolved" and evidence_ref is None:
            raise NormalizationError(E_EVIDENCE_NOT_RESOLVED, "resolved evidence has no evidence_ref")
        if correlation["cid_split"] == "cross_domain" and evidence_ref is None:
            raise NormalizationError(
                E_CID_UNRESOLVED,
                "cid_split=cross_domain requires a resolved recorder evidence_ref",
            )
        finding: Mapping[str, Any] | None = None
        if event_kind in {"signature_hit", "derived_finding", "evaluation_meta"} and item.finding is None:
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, f"{event_kind} requires a normalized finding")
        finding_input = item.finding
        if finding_input is None and event_kind in {"session", "protocol_observation", "flow_classification"}:
            finding_input = _observation_finding(event_kind, fields)
        if finding_input is not None:
            finding = normalize_finding(
                finding_input,
                self.registry,
                fields=fields,
                event_kind=event_kind,
                level=correlation["level"],
                engine=engine,
                enforce_level=False,
            )
        event_id = stable_event_id(
            draft,
            run_marker=self.run_marker,
            raw_ref=raw_ref,
            event_kind=event_kind,
        )
        if item.evidence is not None:
            self._validate_resolution_identity(item.evidence, event_id=event_id)
            if finding is not None and finding["conclusion"] == "TRUE" and not item.evidence.supports_true:
                raise NormalizationError(
                    E_EVIDENCE_NOT_RESOLVED,
                    "TRUE finding requires resolved, replayable, hash-bound recorder evidence with an offset",
                )
        elif finding is not None and finding["conclusion"] == "TRUE":
            raise NormalizationError(
                E_EVIDENCE_NOT_RESOLVED, "TRUE finding requires an EvidenceResolution"
            )
        return _Prepared(
            draft=draft,
            draft_id=draft_id,
            event_id=event_id,
            event_kind=event_kind,
            producer=producer,
            engine=engine,
            observed_at=observed_at,
            raw_ref=raw_ref,
            fields=fields,
            provenance=provenance,
            health=health,
            identity=IdentityResult(
                correlation=correlation,
                evidence_key=evidence_key,
                issues=identity_issues,
                tuple_value=correlation["tuple"],
                flow_start=flow_start,
                flow_end=flow_end,
            ),
            finding=finding,
            evidence=item.evidence,
            db_session=db_session,
            issues=list(identity_issues),
        )

    @staticmethod
    def _prepare_db_session(
        *,
        draft: Mapping[str, Any],
        fields: Mapping[str, Mapping[str, Any]],
        producer: Mapping[str, Any],
        engine: str,
    ) -> Mapping[str, Any] | None:
        """Validate the DB session binding for DB observation drafts."""

        protocols = sorted(
            {name.split(".", 1)[0] for name in fields if name in DB_FIELD_SPECS}
        )
        has_binding = "db_session" in draft
        if not protocols:
            if has_binding:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    "db_session is only allowed on events carrying DB protocol fields",
                )
            return None
        if len(protocols) != 1:
            raise NormalizationError(
                E_AUTHORITY_CONFLICT,
                "one event cannot mix DB protocol fields from multiple protocols",
            )
        if not has_binding or draft.get("db_session") is None:
            raise NormalizationError(
                E_ENVELOPE_INCOMPLETE,
                "DB observation events require db_session",
            )
        if engine != "zeek":
            raise NormalizationError(
                E_AUTHORITY_CONFLICT,
                "DB observation events must be produced by the Zeek engine",
            )
        if draft.get("event_kind") in CONTROL_EVENT_KINDS:
            raise NormalizationError(
                E_AUTHORITY_CONFLICT,
                "DB protocol fields are forbidden on control/health events",
            )
        raw_binding = draft.get("db_session")
        try:
            binding = validate_session_binding(
                raw_binding,  # type: ignore[arg-type]
                protocol=protocols[0],
                require_session_key=True,
            )
        except SessionBindingError as exc:
            raise NormalizationError(E_AUTHORITY_CONFLICT, str(exc)) from exc
        if binding["engine_id"] != producer.get("instance_id"):
            raise NormalizationError(
                E_AUTHORITY_CONFLICT,
                "db_session/engine_id must equal producer.instance_id",
            )
        # validator normalizes UID fallback to None and tuple zeek_uid to None
        if raw_binding.get("fallback") != binding.get("fallback") or raw_binding.get(
            "zeek_uid"
        ) != binding.get("zeek_uid"):
            raise NormalizationError(
                E_AUTHORITY_CONFLICT,
                "db_session carries non-canonical method-specific identity fields",
            )
        return binding

    @staticmethod
    def _enforce_db_session_batch_consistency(
        prepared: list[_Prepared], failures: list[NormalizationFailure]
    ) -> None:
        """Reject one key with different bindings or one identity with two keys."""

        def natural_identities(
            binding: Mapping[str, Any],
        ) -> tuple[tuple[Any, ...], ...]:
            if binding.get("method") == "uid" and isinstance(binding.get("zeek_uid"), str):
                return (("uid", binding["zeek_uid"]),)
            fallback = binding.get("fallback")
            if binding.get("method") == "tuple" and isinstance(fallback, Mapping):
                return (
                    (
                        "tuple",
                        fallback.get("transport"),
                        fallback.get("orig_h"),
                        fallback.get("orig_p"),
                        fallback.get("resp_h"),
                        fallback.get("resp_p"),
                        fallback.get("first_packet_ts_ns"),
                    ),
                )
            return ()

        by_key: dict[str, list[_Prepared]] = {}
        identity_keys: dict[tuple[Any, ...], set[str]] = {}
        for item in prepared:
            if item.db_session is None:
                continue
            key = str(item.db_session["session_key"])
            by_key.setdefault(key, []).append(item)
            for identity in natural_identities(item.db_session):
                identity_keys.setdefault(identity, set()).add(key)
        conflicting: set[str] = set()
        for key, items in by_key.items():
            bindings = {canonical_json_bytes(item.db_session) for item in items}
            if len(bindings) > 1:
                conflicting.add(key)
        conflicting_identities = {
            identity for identity, keys in identity_keys.items() if len(keys) > 1
        }
        if not conflicting and not conflicting_identities:
            return
        retained: list[_Prepared] = []
        for item in prepared:
            key = (
                str(item.db_session["session_key"])
                if item.db_session is not None
                else None
            )
            identity_conflict = False
            if item.db_session is not None:
                identity_conflict = any(
                    identity in conflicting_identities
                    for identity in natural_identities(item.db_session)
                )
            if key in conflicting or identity_conflict:
                message = (
                    f"db_session binding for session_key {key} conflicts within the batch"
                    if key in conflicting
                    else "one natural session identity maps to multiple session_keys within the batch"
                )
                failures.append(
                    NormalizationFailure(
                        E_AUTHORITY_CONFLICT,
                        message,
                        item.draft_id,
                        item.engine,
                        item.raw_ref,
                    )
                )
            else:
                retained.append(item)
        prepared[:] = retained

    @staticmethod
    def _validate_ndpi_required_baseline(
        provenance: Mapping[str, Any],
        fields: Mapping[str, Mapping[str, Any]],
    ) -> None:
        """Fail-closed nDPI required identity fields and provenance consistency.

        This runs on the default path (no config snapshot provider) as well as
        after provider baseline injection, so a missing D3 wiring can never
        skip version/binary/license/risk baseline checks.
        """

        required_fields = (
            "ndpi.engine.version",
            "ndpi.engine.binary_sha256",
            "ndpi.config.sha256",
            "ndpi.exporter.version",
            "ndpi.exporter.binary_sha256",
            "ndpi.exporter.config_sha256",
            "ndpi.license.mode",
            "ndpi.license.sha256",
            "ndpi.risk.bitmap_version",
            "ndpi.risk.model_version",
        )
        for name in required_fields:
            state = fields.get(name)
            if state is None:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} is required for nDPI flow events",
                )
            if state.get("state") != "present":
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} state {state.get('state')!r} is not present; nDPI flow events require present",
                )
            value = state.get("value")
            if not isinstance(value, str) or not value.strip():
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} requires a non-empty present value",
                )
        for field_name, provenance_key in (
            ("ndpi.risk.bitmap_version", "risk_bitmap_version"),
            ("ndpi.risk.model_version", "model_version"),
        ):
            field_value = fields[field_name]["value"]
            provenance_value = provenance.get(provenance_key)
            if not isinstance(provenance_value, str) or not provenance_value.strip():
                raise NormalizationError(
                    E_ENVELOPE_INCOMPLETE,
                    f"provenance.{provenance_key} is required for nDPI flow events",
                )
            if provenance_value != field_value:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"provenance.{provenance_key} {provenance_value!r} conflicts with {field_name} {field_value!r}",
                )

    @staticmethod
    def _apply_ndpi_config_snapshot(
        provenance: Mapping[str, Any],
        snapshot: ConfigSnapshot,
        *,
        producer: Mapping[str, Any],
        fields: Mapping[str, Mapping[str, Any]],
        raw_producer: Any | None = None,
    ) -> dict[str, Any]:
        """Fail-closed D4 baseline injection; D3 provider wiring pending."""

        producer_identity = raw_producer if isinstance(raw_producer, Mapping) else producer
        expected_producer = {
            "engine_version": snapshot.ndpi_version,
            "binary_sha256": snapshot.binary_sha256,
            "config_sha256": snapshot.config_sha256,
            "exporter_version": snapshot.exporter_version,
            "exporter_binary_sha256": snapshot.exporter_binary_sha256,
            "exporter_config_sha256": snapshot.exporter_config_sha256,
            "license_mode": snapshot.license_mode,
            "license_sha256": snapshot.license_sha256,
        }
        for key, expected in expected_producer.items():
            actual = producer_identity.get(key)
            if not isinstance(actual, str) or not actual:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"producer.{key} is required to match config snapshot {expected!r}",
                )
            if actual != expected:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"producer.{key} {actual!r} conflicts with config snapshot {expected!r}",
                )
        for key in ("engine_version", "binary_sha256", "config_sha256"):
            if producer.get(key) != producer_identity.get(key):
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"normalized producer.{key} differs from draft producer",
                )
        updated = apply_config_snapshot_to_event_provenance(provenance, snapshot)
        expected_fields = {
            "ndpi.engine.version": snapshot.ndpi_version,
            "ndpi.engine.binary_sha256": snapshot.binary_sha256,
            "ndpi.config.sha256": snapshot.config_sha256,
            "ndpi.exporter.version": snapshot.exporter_version,
            "ndpi.exporter.binary_sha256": snapshot.exporter_binary_sha256,
            "ndpi.exporter.config_sha256": snapshot.exporter_config_sha256,
            "ndpi.license.mode": snapshot.license_mode,
            "ndpi.license.sha256": snapshot.license_sha256,
            "ndpi.risk.bitmap_version": snapshot.risk_bitmap_version,
            "ndpi.risk.model_version": snapshot.model_version,
        }
        for name, expected in expected_fields.items():
            state = fields.get(name)
            if state is None:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} is missing from draft fields; config snapshot requires present",
                )
            if state.get("state") != "present":
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} state {state.get('state')!r} is not present; config snapshot requires present",
                )
            if state.get("value") != expected:
                raise NormalizationError(
                    E_AUTHORITY_CONFLICT,
                    f"{name} {state.get('value')!r} conflicts with config snapshot {expected!r}",
                )
        return updated

    def _prepare_control(
        self,
        item: _NormalizationInput,
        *,
        draft_id: str,
        event_kind: str,
        producer: Mapping[str, Any],
        engine: str,
        observed_at: Mapping[str, Any],
        raw_ref: Mapping[str, Any],
        fields: Mapping[str, Mapping[str, Any]],
        provenance: Mapping[str, Any],
    ) -> _Prepared:
        """Build the non-flow envelope variants used by health and evaluation."""

        draft = item.draft
        if draft.get("correlation") is not None:
            raise NormalizationError(
                E_ENVELOPE_INCOMPLETE, f"{event_kind} requires correlation=null"
            )
        if draft.get("evidence_key") is not None:
            raise NormalizationError(
                E_ENVELOPE_INCOMPLETE, f"{event_kind} requires evidence_key=null"
            )
        if item.evidence is not None:
            raise NormalizationError(
                E_EVIDENCE_NOT_RESOLVED, f"{event_kind} cannot consume recorder evidence"
            )

        if event_kind == "engine_health":
            if item.finding is not None:
                raise NormalizationError(
                    E_ENVELOPE_INCOMPLETE, "engine_health requires finding=null"
                )
            finding = None
        else:
            if item.finding is None:
                raise NormalizationError(
                    E_ENVELOPE_INCOMPLETE, "evaluation_meta requires a normalized finding"
                )
            finding = normalize_finding(
                item.finding,
                self.registry,
                fields=fields,
                event_kind=event_kind,
                level="L1",
                engine=engine,
            )

        health = normalize_health(
            _health_input_with_field_reasons(draft.get("health"), fields),
            self.registry,
            event_kind=event_kind,
            evidence_status="not_applicable",
            require_evidence_reason=False,
        )
        event_id = stable_event_id(
            draft,
            run_marker=self.run_marker,
            raw_ref=raw_ref,
            event_kind=event_kind,
        )
        return _Prepared(
            draft=draft,
            draft_id=draft_id,
            event_id=event_id,
            event_kind=event_kind,
            producer=producer,
            engine=engine,
            observed_at=observed_at,
            raw_ref=raw_ref,
            fields=fields,
            provenance=provenance,
            health=health,
            identity=None,
            finding=finding,
            evidence=None,
            db_session=None,
        )

    @staticmethod
    def _resolution_status(
        resolution: EvidenceResolution | None,
    ) -> tuple[str | None, Mapping[str, Any] | None]:
        if resolution is None:
            return None, None
        result = resolution.result
        if not isinstance(result, Mapping):
            raise NormalizationError(E_EVIDENCE_PROJECTION, "evidence result must be an object")
        status = result.get("evidence_status")
        if status not in {"resolved", "pending", "unresolved", "not_applicable"}:
            raise NormalizationError(E_EVIDENCE_PROJECTION, "evidence status is invalid")
        evidence_ref = resolution.evidence_ref if status == "resolved" else None
        if status == "resolved" and evidence_ref is None:
            raise NormalizationError(E_EVIDENCE_NOT_RESOLVED, "resolved evidence has no reference")
        if status != "resolved" and resolution.evidence_ref is not None and resolution.supports_true:
            raise NormalizationError(
                E_EVIDENCE_PROJECTION, "non-resolved evidence cannot carry a replayable reference"
            )
        return status, evidence_ref

    def _validate_resolution_identity(self, resolution: EvidenceResolution, *, event_id: str) -> None:
        result = resolution.result
        if result.get("event_id") != event_id:
            raise NormalizationError(
                E_EVIDENCE_PROJECTION, "EvidenceResolution event_id differs from the stable event id"
            )
        if result.get("run_marker") != self.run_marker:
            raise NormalizationError(
                E_EVIDENCE_PROJECTION, "EvidenceResolution run_marker differs from the run"
            )

    def _recompute_identity(self, prepared: list[_Prepared], conflicts: list[str]) -> None:
        for item in prepared:
            if item.identity is not None:
                conflicts.extend(item.issues)
        cid_conflicted: set[int] = set()
        l2_edges: dict[int, list[tuple[int, float]]] = {index: [] for index in range(len(prepared))}
        cid_edges: list[tuple[int, int]] = []
        for left_index in range(len(prepared)):
            left = prepared[left_index]
            if left.identity is None:
                continue
            left_key = tuple_key(left.identity.tuple_value, left.identity.correlation["direction"])
            ledger = left.identity.correlation
            for right_index in range(left_index + 1, len(prepared)):
                right = prepared[right_index]
                if right.identity is None:
                    continue
                right_key = tuple_key(right.identity.tuple_value, right.identity.correlation["direction"])
                right_ledger = right.identity.correlation
                same_tuple = left_key is not None and left_key == right_key
                delta = temporal_gap_ms(
                    left.identity.flow_start,
                    left.identity.flow_end,
                    right.identity.flow_start,
                    right.identity.flow_end,
                )
                if same_tuple and delta <= 2000:
                    actual = finite_delta(delta)
                    l2_edges[left_index].append((right_index, actual))
                    l2_edges[right_index].append((left_index, actual))
                if same_tuple and ledger["community_id"] and right_ledger["community_id"]:
                    if ledger["community_id"] != right_ledger["community_id"]:
                        cid_conflicted.update({left_index, right_index})
                        conflicts.append(cid_conflict_message(left.engine, right.engine))
                if (
                    same_tuple
                    and ledger["community_id"] is not None
                    and ledger["community_id"] == right_ledger["community_id"]
                ):
                    cid_edges.append((left_index, right_index))

        for index, item in enumerate(prepared):
            if item.identity is None:
                item.final_correlation = None
                item.final_evidence_key = None
                continue
            ledger = dict(item.identity.correlation)
            evidence_key = dict(item.identity.evidence_key)
            if (
                ledger["community_id"] is not None
                and ledger["tuple"] is not None
                and ledger["direction"] != "unknown"
                and index not in cid_conflicted
            ):
                ledger["level"] = "L1"
                ledger["level_reason"] = "community_id_match"
                ledger["time_delta_ms"] = None
            elif l2_edges[index]:
                delta = min(value for _, value in l2_edges[index])
                ledger["level"] = "L2"
                ledger["level_reason"] = "tuple_time_overlap"
                ledger["time_delta_ms"] = delta
            else:
                ledger["level"] = "L3"
                ledger["level_reason"] = "asset_bucket_only"
                ledger["time_delta_ms"] = None
            item.final_correlation = ledger
            item.final_evidence_key = evidence_key

        for left, right in cid_edges:
            prepared[left].identity_edges = tuple(set(prepared[left].identity_edges) | {right})
            prepared[right].identity_edges = tuple(set(prepared[right].identity_edges) | {left})
        for left, values in l2_edges.items():
            if prepared[left].identity is None:
                continue
            current = set(prepared[left].identity_edges)
            current.update(right for right, _ in values)
            prepared[left].identity_edges = tuple(current)

    def _identity_groups(self, prepared: list[_Prepared]) -> list[list[int]]:
        parent = list(range(len(prepared)))

        def find(value: int) -> int:
            while parent[value] != value:
                parent[value] = parent[parent[value]]
                value = parent[value]
            return value

        def union(left: int, right: int) -> None:
            left_root = find(left)
            right_root = find(right)
            if left_root != right_root:
                parent[right_root] = left_root

        for index, item in enumerate(prepared):
            for other in item.identity_edges:
                union(index, int(other))
        groups: dict[int, list[int]] = {}
        for index in range(len(prepared)):
            groups.setdefault(find(index), []).append(index)
        return sorted((sorted(group) for group in groups.values()), key=lambda group: group[0])

    def _merge_authority(
        self,
        groups: list[list[int]],
        conflicts: list[str],
        prepared: list[_Prepared],
    ) -> list[MergedFieldView]:
        views: list[MergedFieldView] = []
        for group in groups:
            members = [prepared[index] for index in group]
            group_id = str(
                uuid.uuid5(
                    NORMALIZE_NAMESPACE,
                    canonical_json_bytes(sorted(item.event_id for item in members)).decode("utf-8"),
                )
            )
            names = sorted({name for item in members for name in item.fields})
            for name in names:
                rule = self.registry.field_rule(name)
                candidates = tuple(
                    FieldCandidate(item.event_id, item.engine, dict(item.fields[name]))
                    for item in sorted(members, key=lambda value: value.event_id)
                    if name in item.fields
                )
                selected, conflict = self._select_field(rule, candidates)
                if conflict and selected is None:
                    selected = {
                        "value": None,
                        "state": "not_observed",
                        "source": "unknown",
                        "derived": False,
                        "reason_code": E_AUTHORITY_CONFLICT,
                        "loss_window_pct": None,
                    }
                if conflict and selected is not None and selected.get("state") == "present":
                    conflicts.append(
                        f"{E_AUTHORITY_CONFLICT}: {name} selected {rule.authoritative_source} "
                        "and retained all conflicting candidates"
                    )
                elif conflict:
                    conflicts.append(
                        f"{E_AUTHORITY_CONFLICT}: {name} has no unambiguous selected value; "
                        "degraded to not_observed and all candidates retained"
                    )
                views.append(
                    MergedFieldView(
                        group_id=group_id,
                        field_name=name,
                        domain=rule.domain,
                        authoritative_source=rule.authoritative_source,
                        selected=dict(selected) if selected is not None else None,
                        candidates=candidates,
                        conflict=conflict,
                    )
                )
        return views

    @staticmethod
    def _select_field(
        rule: FieldRule, candidates: tuple[FieldCandidate, ...]
    ) -> tuple[Mapping[str, Any] | None, bool]:
        authoritative_present = [
            item
            for item in candidates
            if item.state.get("state") == "present"
            and item.state.get("source") == rule.authoritative_source
        ]
        compatible_present = [
            item
            for item in candidates
            if item.state.get("state") == "present"
            and item.state.get("source") in rule.compatible_sources
        ]
        if authoritative_present:
            values = {
                canonical_json_bytes(item.state.get("value")) for item in authoritative_present
            }
            if len(values) > 1:
                return None, True
            selected = authoritative_present[0]
            differing_compatible = any(
                item.state.get("value") != selected.state.get("value")
                for item in compatible_present
                if item.event_id != selected.event_id
            )
            return selected.state, differing_compatible
        if compatible_present:
            values = {canonical_json_bytes(item.state.get("value")) for item in compatible_present}
            if len(values) > 1:
                return None, True
            return compatible_present[0].state, False
        if not candidates:
            return None, False
        precedence = {"not_applicable": 0, "absent": 1, "not_observed": 2, "present": 3}
        selected = sorted(
            candidates,
            key=lambda item: (
                precedence.get(str(item.state.get("state")), 9),
                item.state.get("source") != rule.authoritative_source,
                item.event_id,
            ),
        )[0]
        return selected.state, False

    def _finalize(self, item: _Prepared) -> Mapping[str, Any]:
        correlation = (
            item.final_correlation
            or (item.identity.correlation if item.identity is not None else None)
        )
        evidence_key = (
            item.final_evidence_key
            or (item.identity.evidence_key if item.identity is not None else None)
        )
        fields = {name: dict(state) for name, state in item.fields.items()}
        asset_scope = fields.get("asset_scope")
        health_reasons = list(item.health["reason_codes"])
        if (
            asset_scope is not None
            and asset_scope.get("state") == "present"
            and asset_scope.get("value") == "unknown"
            and "R_ASSET_SCOPE_UNKNOWN" not in health_reasons
        ):
            health_reasons.append("R_ASSET_SCOPE_UNKNOWN")
        health = dict(item.health)
        health["reason_codes"] = list(self.registry.validate_health_reasons(health_reasons))
        evidence_status, evidence_ref = self._resolution_status(item.evidence)
        if evidence_status is not None:
            health["evidence_status"] = evidence_status
        health = normalize_health(
            health,
            self.registry,
            event_kind=item.event_kind,
            evidence_status=health["evidence_status"],
        )
        finding = item.finding
        if finding is not None:
            finding = normalize_finding(
                finding,
                self.registry,
                fields=fields,
                event_kind=item.event_kind,
                level=str(correlation["level"]) if isinstance(correlation, Mapping) else "L1",
                engine=item.engine,
            )
        event = {
            "schema": "xbits.security.event/v1",
            "event_id": item.event_id,
            "event_kind": item.event_kind,
            "producer": dict(item.producer),
            "observed_at": dict(item.observed_at),
            "correlation": dict(correlation) if isinstance(correlation, Mapping) else None,
            "fields": fields,
            "finding": dict(finding) if finding is not None else None,
            "evidence_key": dict(evidence_key) if isinstance(evidence_key, Mapping) else None,
            "evidence_ref": dict(evidence_ref) if evidence_ref is not None else None,
            "provenance": dict(item.provenance),
            "health": health,
            "raw_ref": dict(item.raw_ref),
        }
        if item.db_session is not None:
            event["db_session"] = dict(item.db_session)
        errors = sorted(self.event_validator.iter_errors(event), key=lambda error: list(error.path))
        if errors:
            raise NormalizationError(E_ENVELOPE_INCOMPLETE, schema_error_message(errors[0]))
        projection_errors = validate_projection(event)
        if projection_errors:
            first = projection_errors[0]
            raise NormalizationError(first.code, first.message)
        true_errors = validate_true_evidence(event)
        if true_errors:
            first = true_errors[0]
            raise NormalizationError(first.code, first.message)
        return event
