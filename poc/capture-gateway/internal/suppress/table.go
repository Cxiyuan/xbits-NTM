package suppress

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Outcome is the binary fail-open classification result. Field names follow
// the fail-open-classification-vectors.json expectations.
type Outcome struct {
	Category                string `json:"category"`
	TableState              string `json:"table_state"`
	ExistingActivePreserved bool   `json:"existing_active_preserved,omitempty"`
	AuditEvent              string `json:"audit_event"`
	AuditReason             string `json:"audit_reason,omitempty"`
	OutcomeCode             string `json:"outcome_code,omitempty"`
	Counter                 string `json:"counter"`
	HTTPStatus              int    `json:"http_status,omitempty"`
	PlatformMustReissue     bool   `json:"platform_must_reissue,omitempty"`
}

const (
	CategoryBusinessRejection = "business_rejection"
	CategorySecurityFailure   = "control_plane_security_failure"
	TableStateUnchanged       = "unchanged"
	TableStateCleared         = "cleared"
)

// AuditEvent is the draft append-only audit record shape. Production must
// persist these to the external append-only audit store and only apply a
// command after obtaining audit_receipt (TODO r3).
type AuditEvent struct {
	AuditID        string   `json:"audit_id"`
	Event          string   `json:"event"`
	Reason         string   `json:"reason,omitempty"`
	RequestID      string   `json:"request_id,omitempty"`
	SuppressionID  string   `json:"suppression_id,omitempty"`
	SuppressionIDs []string `json:"suppression_ids,omitempty"`
	Epoch          int64    `json:"epoch,omitempty"`
	Seq            int64    `json:"seq,omitempty"`
	Outcome        string   `json:"outcome,omitempty"`
	At             string   `json:"at,omitempty"`
}

// RuleDef is a (sid, rev) pair in the ruleset snapshot.
type RuleDef struct {
	SID   uint32 `json:"sid"`
	Rev   uint32 `json:"rev"`
	Label string `json:"label,omitempty"`
}

// RuleGroup binds a registered group id/sha to its member rules.
type RuleGroup struct {
	RuleGroupID     string    `json:"rule_group_id"`
	RuleGroupSHA256 string    `json:"rule_group_sha256"`
	Members         []RuleDef `json:"members"`
}

// Ruleset is the loaded ruleset/protected-rules ledger snapshot.
type Ruleset struct {
	Schema         string      `json:"schema"`
	Status         string      `json:"status,omitempty"`
	RulesetVersion string      `json:"ruleset_version"`
	RulesetSHA256  string      `json:"ruleset_sha256"`
	ProtectedRules []RuleDef   `json:"protected_rules"`
	Rules          []RuleDef   `json:"rules"`
	RuleGroups     []RuleGroup `json:"rule_groups"`

	ruleSet      map[RuleDef]struct{}
	protectedSet map[RuleDef]struct{}
	groupsByID   map[string]RuleGroup
}

// LoadRulesetSnapshot parses a ruleset-snapshot.json fixture.
func LoadRulesetSnapshot(data []byte) (*Ruleset, error) {
	var ruleset Ruleset
	if err := json.Unmarshal(data, &ruleset); err != nil {
		return nil, err
	}
	if ruleset.RulesetVersion == "" || ruleset.RulesetSHA256 == "" {
		return nil, errors.New("ruleset snapshot must include ruleset_version and ruleset_sha256")
	}
	ruleset.index()
	return &ruleset, nil
}

func (r *Ruleset) index() {
	r.ruleSet = make(map[RuleDef]struct{}, len(r.Rules))
	for _, rule := range r.Rules {
		r.ruleSet[RuleDef{SID: rule.SID, Rev: rule.Rev}] = struct{}{}
	}
	r.protectedSet = make(map[RuleDef]struct{}, len(r.ProtectedRules))
	for _, rule := range r.ProtectedRules {
		r.protectedSet[RuleDef{SID: rule.SID, Rev: rule.Rev}] = struct{}{}
	}
	r.groupsByID = make(map[string]RuleGroup, len(r.RuleGroups))
	for _, group := range r.RuleGroups {
		r.groupsByID[group.RuleGroupID] = group
	}
}

// HasRule reports whether (sid,rev) exists in the loaded rule ledger.
func (r *Ruleset) HasRule(sid, rev uint32) bool {
	if r == nil {
		return false
	}
	if r.ruleSet == nil {
		r.index()
	}
	_, ok := r.ruleSet[RuleDef{SID: sid, Rev: rev}]
	return ok
}

// IsProtected reports whether (sid,rev) is on the protected list.
func (r *Ruleset) IsProtected(sid, rev uint32) bool {
	if r == nil {
		return false
	}
	if r.protectedSet == nil {
		r.index()
	}
	_, ok := r.protectedSet[RuleDef{SID: sid, Rev: rev}]
	return ok
}

// FindGroup returns a registered rule group only when both id and sha match.
func (r *Ruleset) FindGroup(id, sha string) (RuleGroup, bool) {
	if r == nil {
		return RuleGroup{}, false
	}
	if r.groupsByID == nil {
		r.index()
	}
	group, ok := r.groupsByID[id]
	if !ok || group.RuleGroupSHA256 != sha {
		return RuleGroup{}, false
	}
	return group, true
}

// FlowKey is the directional suppression key: (sid,rev) x directional tuple.
type FlowKey struct {
	SID   uint32
	Rev   uint32
	Tuple Tuple
}

// Entry is one active suppression entry (rule-group already expanded to
// concrete sid/rev entries at apply time).
type Entry struct {
	SuppressionID   string
	Unit            RuleUnit
	SID             uint32
	Rev             uint32
	RuleGroupID     string
	RuleGroupSHA256 string
	Tuple           Tuple
	State           string
	ReasonCode      string
	Epoch           int64
	Seq             int64
	MonoDeadline    int64
}

// ActiveEntry is the public active-table snapshot shape used by the fixtures.
type ActiveEntry struct {
	SuppressionID   string   `json:"suppression_id"`
	Unit            RuleUnit `json:"unit"`
	SID             uint32   `json:"sid,omitempty"`
	Rev             uint32   `json:"rev,omitempty"`
	RuleGroupID     string   `json:"rule_group_id,omitempty"`
	RuleGroupSHA256 string   `json:"rule_group_sha256,omitempty"`
	Tuple           Tuple    `json:"tuple"`
	State           string   `json:"state"`
	ReasonCode      string   `json:"reason_code,omitempty"`
	Epoch           int64    `json:"epoch,omitempty"`
	Seq             int64    `json:"seq,omitempty"`
}

// Options configures a Table skeleton.
type Options struct {
	Scope        Scope
	MaxEntries   int
	Ruleset      *Ruleset
	Verifier     *Verifier
	CurrentEpoch int64
	ClockSkew    time.Duration
}

// Table is the memory-only suppression table plus the binary fail-open
// classification state machine.
type Table struct {
	mu      sync.Mutex
	scope   Scope
	ruleset *Ruleset

	maxEntries int
	clockSkew  time.Duration
	verifier   *Verifier
	guard      *ReplayGuard

	entries map[string][]*Entry
	byFlow  map[FlowKey]string

	audit         []AuditEvent
	auditSequence int
	counters      map[string]int64

	captureAllOverride bool
}

// NewTable creates an empty memory-only suppression table.
func NewTable(opts Options) *Table {
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxExpandedEntries
	}
	skew := opts.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	}
	return &Table{
		scope:      opts.Scope,
		ruleset:    opts.Ruleset,
		maxEntries: maxEntries,
		clockSkew:  skew,
		verifier:   opts.Verifier,
		guard:      NewReplayGuard(opts.CurrentEpoch),
		entries:    make(map[string][]*Entry),
		byFlow:     make(map[FlowKey]string),
		counters:   make(map[string]int64),
	}
}

// ReplayGuard returns the control-epoch/seq guard for state seeding/status.
func (t *Table) ReplayGuard() *ReplayGuard { return t.guard }

// Verifier returns the signature verifier configured on the table.
func (t *Table) Verifier() *Verifier { return t.verifier }

// SetCaptureAllOverride turns the local capture-all emergency switch on/off.
// Turning it on clears entries with override_cleared semantics; turning it off
// does not restore old entries.
func (t *Table) SetCaptureAllOverride(enabled bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if enabled == t.captureAllOverride {
		return
	}
	t.captureAllOverride = enabled
	if enabled {
		t.clearEntriesLocked()
		t.recordAuditLocked("capture_all_override_on", "", "", "", nil, 0, 0, "override_cleared")
	} else {
		t.recordAuditLocked("capture_all_override_off", "", "", "", nil, 0, 0, "capture_normal")
	}
}

// SeedActive loads baseline active entries directly. Skeleton/test helper only.
func (t *Table) SeedActive(entries []Entry) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for index := range entries {
		entry := entries[index]
		if entry.State == "" {
			entry.State = "active"
		}
		key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
		if owner, exists := t.byFlow[key]; exists && owner != entry.SuppressionID {
			return fmt.Errorf("seed conflict for flow %+v: %s vs %s", key, owner, entry.SuppressionID)
		}
		copyEntry := entry
		t.entries[entry.SuppressionID] = append(t.entries[entry.SuppressionID], &copyEntry)
		t.byFlow[key] = entry.SuppressionID
	}
	return nil
}

// ActiveEntries returns a sorted snapshot of active entries.
func (t *Table) ActiveEntries() []ActiveEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	result := make([]ActiveEntry, 0, len(t.byFlow))
	for _, list := range t.entries {
		for _, entry := range list {
			result = append(result, ActiveEntry{
				SuppressionID:   entry.SuppressionID,
				Unit:            entry.Unit,
				SID:             entry.SID,
				Rev:             entry.Rev,
				RuleGroupID:     entry.RuleGroupID,
				RuleGroupSHA256: entry.RuleGroupSHA256,
				Tuple:           entry.Tuple,
				State:           entry.State,
				ReasonCode:      entry.ReasonCode,
				Epoch:           entry.Epoch,
				Seq:             entry.Seq,
			})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].SuppressionID != result[j].SuppressionID {
			return result[i].SuppressionID < result[j].SuppressionID
		}
		if result[i].SID != result[j].SID {
			return result[i].SID < result[j].SID
		}
		if result[i].Rev != result[j].Rev {
			return result[i].Rev < result[j].Rev
		}
		return fmt.Sprintf("%+v", result[i].Tuple) < fmt.Sprintf("%+v", result[j].Tuple)
	})
	return result
}

// ActiveCount returns the number of active expanded entries.
func (t *Table) ActiveCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.activeCountLocked()
}

func (t *Table) activeCountLocked() int {
	total := 0
	for _, list := range t.entries {
		total += len(list)
	}
	return total
}

// AuditEvents returns a copy of the in-memory audit trail.
func (t *Table) AuditEvents() []AuditEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	result := make([]AuditEvent, len(t.audit))
	copy(result, t.audit)
	return result
}

// LastAuditEvent returns the most recent audit event, if any.
func (t *Table) LastAuditEvent() (AuditEvent, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.audit) == 0 {
		return AuditEvent{}, false
	}
	return t.audit[len(t.audit)-1], true
}

// Counter reads one named counter.
func (t *Table) Counter(name string) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.counters[name]
}

// Counters returns a copy of all named counters.
func (t *Table) Counters() map[string]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	result := make(map[string]int64, len(t.counters))
	for key, value := range t.counters {
		result[key] = value
	}
	return result
}

// BusinessOutcome classifies a business-rejection event name from the review
// vectors.
func BusinessOutcome(event string) (Outcome, bool) {
	switch event {
	case "unknown_rule":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_UNKNOWN_RULE", Counter: "unknown_rule_rejected_total", HTTPStatus: 409,
		}, true
	case "protected_rule":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_PROTECTED_RULE", Counter: "protected_reject_total", HTTPStatus: 409,
		}, true
	case "table_full_capacity":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_CAPACITY_FULL", Counter: "capacity_rejected", HTTPStatus: 429,
		}, true
	case "suppression_id_conflict":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_CONFLICT", Counter: "conflict_rejected_total", HTTPStatus: 409,
		}, true
	case "not_before_in_future":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_TIME_ORDER_INVALID", Counter: "not_before_rejected_total", HTTPStatus: 422,
		}, true
	case "bad_ttl":
		return Outcome{
			Category: CategoryBusinessRejection, TableState: TableStateUnchanged,
			ExistingActivePreserved: true, AuditEvent: "rejected",
			OutcomeCode: "SUP_TTL_WINDOW_MISMATCH", Counter: "bad_ttl_rejected_total", HTTPStatus: 422,
		}, true
	default:
		return Outcome{}, false
	}
}

// SecurityOutcome classifies a control-plane security-failure event name from
// the review vectors. Every such failure clears the table and audits
// fail_open_cleared.
func SecurityOutcome(event string) (Outcome, bool) {
	base := Outcome{
		Category:            CategorySecurityFailure,
		TableState:          TableStateCleared,
		AuditEvent:          "fail_open_cleared",
		PlatformMustReissue: true,
	}
	switch event {
	case "invalid_signature_or_unknown_key_id":
		base.AuditReason = "signature_invalid"
		base.OutcomeCode = "SUP_SIGNATURE_INVALID"
		base.Counter = "signature_rejected_total"
	case "mtls_or_scope_identity_mismatch":
		base.AuditReason = "auth_or_scope_mismatch"
		base.OutcomeCode = "SUP_AUTH_OR_SCOPE_MISMATCH"
		base.Counter = "auth_failed_total"
	case "epoch_mismatch_or_regression":
		base.AuditReason = "epoch_mismatch"
		base.OutcomeCode = "SUP_EPOCH_MISMATCH"
		base.Counter = "replay_rejected_total"
	case "seq_replay_or_out_of_order":
		base.AuditReason = "seq_replay"
		base.OutcomeCode = "SUP_SEQ_REPLAY"
		base.Counter = "replay_rejected_total"
	case "control_disconnect_or_auth_session_lost":
		base.AuditReason = "control_disconnect"
		base.OutcomeCode = "SUP_CONTROL_DISCONNECT"
		base.Counter = "control_disconnect_total"
	case "illegal_frame":
		base.AuditReason = "illegal_frame"
		base.OutcomeCode = "SUP_ILLEGAL_FRAME"
		base.Counter = "illegal_frame_total"
	case "ruleset_reload_success_or_failure":
		base.AuditReason = "ruleset_reload_failed"
		base.OutcomeCode = "SUP_RULESET_RELOAD_FAIL_OPEN"
		base.Counter = "ruleset_reload_fail_open"
	case "ledger_verification_failure":
		base.AuditReason = "ledger_unavailable"
		base.OutcomeCode = "SUP_LEDGER_UNAVAILABLE"
		base.Counter = "ledger_unavailable_fail_open"
	default:
		return Outcome{}, false
	}
	base.HTTPStatus = 403
	return base, true
}

func validationOutcome() Outcome {
	return Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              TableStateUnchanged,
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             "SUP_VALIDATION_REJECTED",
		Counter:                 "validation_rejected_total",
		HTTPStatus:              400,
	}
}

func timeOrderOutcome() Outcome {
	return Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              TableStateUnchanged,
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             "SUP_TIME_ORDER_INVALID",
		Counter:                 "bad_ttl_rejected_total",
		HTTPStatus:              422,
	}
}

func rulesetMismatchOutcome() Outcome {
	return Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              TableStateUnchanged,
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             "SUP_RULESET_MISMATCH",
		Counter:                 "validation_rejected_total",
		HTTPStatus:              409,
	}
}

// ApplyBusinessRejection applies a business-rejection event from the fail-open
// classification vectors: existing active entries stay unchanged, audit is
// rejected and the named counter increments.
func (t *Table) ApplyBusinessRejection(event string) Outcome {
	outcome, ok := BusinessOutcome(event)
	if !ok {
		outcome = validationOutcome()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.applyBusinessOutcomeLocked(outcome, "", 0, 0, event)
	return outcome
}

// ApplySecurityFailure applies a control-plane security-failure event:
// all entries are cleared, fail_open_cleared is audited with the reason, and
// the named counter increments.
func (t *Table) ApplySecurityFailure(event string) Outcome {
	outcome, ok := SecurityOutcome(event)
	if !ok {
		outcome = validationOutcome()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.applySecurityFailureLocked(outcome, "", 0, 0, event)
}

// ApplyControlDisconnect models control channel disconnect / auth session loss.
func (t *Table) ApplyControlDisconnect() Outcome {
	return t.ApplySecurityFailure("control_disconnect_or_auth_session_lost")
}

// ApplyRulesetReload models a ruleset reload (success or failure) fail-open.
func (t *Table) ApplyRulesetReload() Outcome {
	return t.ApplySecurityFailure("ruleset_reload_success_or_failure")
}

// ApplyLedgerFailure models unavailable/invalid ruleset or protected ledger.
func (t *Table) ApplyLedgerFailure() Outcome {
	return t.ApplySecurityFailure("ledger_verification_failure")
}

func (t *Table) applyBusinessOutcomeLocked(outcome Outcome, requestID string, epoch, seq int64, reason string) string {
	t.counters[outcome.Counter]++
	return t.recordAuditLocked(outcome.AuditEvent, reason, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
}

func (t *Table) applySecurityFailureLocked(outcome Outcome, requestID string, epoch, seq int64, _ string) Outcome {
	t.clearEntriesLocked()
	t.counters[outcome.Counter]++
	t.recordAuditLocked(outcome.AuditEvent, outcome.AuditReason, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
	return outcome
}

func (t *Table) clearEntriesLocked() {
	t.entries = make(map[string][]*Entry)
	t.byFlow = make(map[FlowKey]string)
}

func (t *Table) recordAuditLocked(event, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcome string) string {
	t.auditSequence++
	auditID := fmt.Sprintf("audit:draft:%06d", t.auditSequence)
	receipt := fmt.Sprintf("audit:append-only:draft:%06d", t.auditSequence)
	t.audit = append(t.audit, AuditEvent{
		AuditID:        auditID,
		Event:          event,
		Reason:         reason,
		RequestID:      requestID,
		SuppressionID:  suppressionID,
		SuppressionIDs: append([]string(nil), suppressionIDs...),
		Epoch:          epoch,
		Seq:            seq,
		Outcome:        outcome,
		At:             time.Now().UTC().Format(time.RFC3339),
	})
	return receipt
}

// ProcessOptions carries request-time inputs for ProcessCommand.
type ProcessOptions struct {
	// Now is the UTC wall clock used for command acceptance window checks.
	// Zero uses time.Now().UTC().
	Now time.Time
	// MonoNow is the local monotonic clock reading in nanoseconds used for
	// TTL deadlines. Wall clock jumps never extend suppression.
	MonoNow int64
	// PrincipalScope, when non-nil, is the mTLS/control-session identity scope
	// and must exactly match cmd.Scope.
	PrincipalScope *Scope
	// ClockSkew is the allowed not_before future skew; zero uses 5s.
	ClockSkew time.Duration
}

func (t *Table) scopeMatchesLocked(cmdScope Scope) bool {
	if cmdScope.Engine != "recorder" {
		return false
	}
	if t.scope.Engine != "" && cmdScope.Engine != t.scope.Engine {
		return false
	}
	if t.scope.ProbeID != "" && cmdScope.ProbeID != t.scope.ProbeID {
		return false
	}
	if t.scope.Iface != "" && cmdScope.Iface != t.scope.Iface {
		return false
	}
	return true
}

// ProcessCommand runs the full draft S1 command pipeline:
// strict wire parse -> schema -> Ed25519 -> scope -> epoch/seq replay ->
// TTL/time window -> op/ruleset/protected/capacity/conflict -> apply/audit/ACK.
func (t *Table) ProcessCommand(raw []byte, opts ProcessOptions) Ack {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	} else {
		opts.Now = opts.Now.UTC()
	}
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = t.clockSkew
	}

	cmd, err := ParseCommand(raw)
	if err != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		var illegal *IllegalFrameError
		var schemaErr *SchemaError
		if errors.As(err, &illegal) {
			outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("illegal_frame"), "", 0, 0, "illegal_frame")
			return t.rejectedAckLocked("", 0, 0, outcome, err.Error(), opts.Now)
		}
		var outcome Outcome
		if errors.As(err, &schemaErr) {
			// A malformed sig/sig_alg field is a signature failure rather than
			// a table-preserving business rejection.
			if schemaErr.Path == "/sig" || schemaErr.Path == "/sig_alg" {
				sec := SecurityOutcomeMust("invalid_signature_or_unknown_key_id")
				sec = t.applySecurityFailureLocked(sec, "", 0, 0, "signature_invalid")
				return t.rejectedAckLocked("", 0, 0, sec, err.Error(), opts.Now)
			}
			outcome = schemaErr.outcome()
		} else {
			outcome = validationOutcome()
		}
		t.applyBusinessOutcomeLocked(outcome, "", 0, 0, err.Error())
		return t.rejectedAckLocked("", 0, 0, outcome, err.Error(), opts.Now)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Signature verification (control-plane security failure on any error).
	if t.verifier == nil {
		outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("invalid_signature_or_unknown_key_id"), cmd.RequestID, cmd.Epoch, cmd.Seq, "signature_invalid")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, "signature verifier not configured", opts.Now)
	}
	if err := t.verifier.Verify(cmd); err != nil {
		outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("invalid_signature_or_unknown_key_id"), cmd.RequestID, cmd.Epoch, cmd.Seq, "signature_invalid")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, err.Error(), opts.Now)
	}

	// Scope identity (mTLS principal / probe / iface / engine mismatch).
	if !t.scopeMatchesLocked(cmd.Scope) || (opts.PrincipalScope != nil && *opts.PrincipalScope != cmd.Scope) {
		outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("mtls_or_scope_identity_mismatch"), cmd.RequestID, cmd.Epoch, cmd.Seq, "auth_or_scope_mismatch")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, "scope identity mismatch", opts.Now)
	}

	// Strict epoch/seq and idempotent retry.
	replay := t.guard.EvaluateWithWire(cmd.Epoch, cmd.Seq, cmd.RequestID, cmd.DigestSHA256, cmd.WireDigestSHA256)
	switch replay.Status {
	case ReplayEpochMismatch:
		outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("epoch_mismatch_or_regression"), cmd.RequestID, cmd.Epoch, cmd.Seq, "epoch_mismatch")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, replay.Reason, opts.Now)
	case ReplaySeqReplay:
		outcome := t.applySecurityFailureLocked(SecurityOutcomeMust("seq_replay_or_out_of_order"), cmd.RequestID, cmd.Epoch, cmd.Seq, "seq_replay")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, replay.Reason, opts.Now)
	case ReplayDuplicate:
		ack := *replay.ExistingAck
		ack.Schema = SchemaAckV1
		ack.RequestID = cmd.RequestID
		ack.Disposition = "duplicate"
		ack.OutcomeCode = "SUP_DUPLICATE_ACK"
		ack.Epoch = cmd.Epoch
		ack.Seq = cmd.Seq
		ack.ActiveEntries = t.activeCountLocked()
		ack.RejectionReason = nil
		t.counters["duplicate_ack"]++
		return ack
	}

	// Time window and TTL checks (business rejection; existing entries stay).
	if outcome, ok := t.validateTimeWindowLocked(cmd, opts); !ok {
		t.applyBusinessOutcomeLocked(outcome, cmd.RequestID, cmd.Epoch, cmd.Seq, outcome.OutcomeCode)
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, outcome.OutcomeCode, opts.Now)
	}

	switch cmd.Op {
	case OpSuppress:
		if t.captureAllOverride {
			outcome := t.applyBusinessOutcomeLockedForOverride(cmd, opts.Now)
			return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, "capture_all_override active", opts.Now)
		}
		candidates, outcome, ok := t.prepareSuppressLocked(cmd, opts)
		if !ok {
			t.applyBusinessOutcomeLocked(outcome, cmd.RequestID, cmd.Epoch, cmd.Seq, outcome.OutcomeCode)
			return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, outcome.OutcomeCode, opts.Now)
		}
		for _, entry := range candidates {
			key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
			t.entries[entry.SuppressionID] = append(t.entries[entry.SuppressionID], entry)
			t.byFlow[key] = entry.SuppressionID
		}
		ids := uniqueSuppressionIDs(cmd.Rules)
		receipt := t.recordAuditLocked("applied", "", cmd.RequestID, firstID(ids), ids, cmd.Epoch, cmd.Seq, "SUP_APPLIED")
		ack := Ack{
			Schema:        SchemaAckV1,
			RequestID:     cmd.RequestID,
			Disposition:   "applied",
			OutcomeCode:   "SUP_APPLIED",
			Epoch:         cmd.Epoch,
			Seq:           cmd.Seq,
			ActiveEntries: t.activeCountLocked(),
			AppliedAt:     formatAppliedAt(opts.Now),
			AuditReceipt:  receipt,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack, cmd.WireDigestSHA256)
		return ack

	case OpRelease:
		for _, id := range cmd.SuppressionIDs {
			t.releaseSuppressionIDLocked(id)
		}
		receipt := t.recordAuditLocked("released", "", cmd.RequestID, "", cmd.SuppressionIDs, cmd.Epoch, cmd.Seq, "SUP_RELEASED")
		ack := Ack{
			Schema:        SchemaAckV1,
			RequestID:     cmd.RequestID,
			Disposition:   "released",
			OutcomeCode:   "SUP_RELEASED",
			Epoch:         cmd.Epoch,
			Seq:           cmd.Seq,
			ActiveEntries: t.activeCountLocked(),
			AppliedAt:     formatAppliedAt(opts.Now),
			AuditReceipt:  receipt,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack, cmd.WireDigestSHA256)
		return ack

	case OpResumeAll:
		t.clearEntriesLocked()
		receipt := t.recordAuditLocked("resumed", "", cmd.RequestID, "", nil, cmd.Epoch, cmd.Seq, "SUP_RESUMED")
		ack := Ack{
			Schema:        SchemaAckV1,
			RequestID:     cmd.RequestID,
			Disposition:   "resumed",
			OutcomeCode:   "SUP_RESUMED",
			Epoch:         cmd.Epoch,
			Seq:           cmd.Seq,
			ActiveEntries: 0,
			AppliedAt:     formatAppliedAt(opts.Now),
			AuditReceipt:  receipt,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack, cmd.WireDigestSHA256)
		return ack
	default:
		outcome := validationOutcome()
		t.applyBusinessOutcomeLocked(outcome, cmd.RequestID, cmd.Epoch, cmd.Seq, "unsupported op")
		return t.rejectedAckLocked(cmd.RequestID, cmd.Epoch, cmd.Seq, outcome, "unsupported op", opts.Now)
	}
}

func SecurityOutcomeMust(event string) Outcome {
	outcome, ok := SecurityOutcome(event)
	if !ok {
		panic("unknown security event " + event)
	}
	return outcome
}

func (t *Table) applyBusinessOutcomeLockedForOverride(cmd *Command, now time.Time) Outcome {
	outcome := Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              TableStateUnchanged,
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             "SUP_CAPTURE_ALL_OVERRIDE_ACTIVE",
		Counter:                 "validation_rejected_total",
		HTTPStatus:              409,
	}
	return outcome
}

func (t *Table) rejectedAckLocked(requestID string, epoch, seq int64, outcome Outcome, reason string, now time.Time) Ack {
	reasonCopy := reason
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       requestID,
		Disposition:     "rejected",
		OutcomeCode:     outcome.OutcomeCode,
		Epoch:           epoch,
		Seq:             seq,
		ActiveEntries:   t.activeCountLocked(),
		AppliedAt:       formatAppliedAt(now),
		AuditReceipt:    "",
		RejectionReason: &reasonCopy,
	}
}

func formatAppliedAt(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05Z")
}

func (t *Table) validateTimeWindowLocked(cmd *Command, opts ProcessOptions) (Outcome, bool) {
	issued, err := time.Parse("2006-01-02T15:04:05Z", cmd.IssuedAt)
	if err != nil {
		return validationOutcome(), false
	}
	notBefore, err := time.Parse("2006-01-02T15:04:05Z", cmd.NotBefore)
	if err != nil {
		return validationOutcome(), false
	}
	expires, err := time.Parse("2006-01-02T15:04:05Z", cmd.ExpiresAt)
	if err != nil {
		return validationOutcome(), false
	}
	if expires.Sub(notBefore) != time.Duration(cmd.TTLSeconds)*time.Second {
		outcome, _ := BusinessOutcome("bad_ttl")
		return outcome, false
	}
	if issued.After(notBefore) {
		return timeOrderOutcome(), false
	}
	if !opts.Now.Before(expires) {
		return timeOrderOutcome(), false
	}
	if notBefore.After(opts.Now.Add(opts.ClockSkew)) {
		outcome, _ := BusinessOutcome("not_before_in_future")
		return outcome, false
	}
	return Outcome{}, true
}

func (t *Table) prepareSuppressLocked(cmd *Command, opts ProcessOptions) ([]*Entry, Outcome, bool) {
	if t.ruleset == nil || cmd.RulesetVersion != t.ruleset.RulesetVersion || cmd.RulesetSHA256 != t.ruleset.RulesetSHA256 {
		return nil, rulesetMismatchOutcome(), false
	}

	issued, _ := time.Parse("2006-01-02T15:04:05Z", cmd.IssuedAt)
	_ = issued
	notBefore, _ := time.Parse("2006-01-02T15:04:05Z", cmd.NotBefore)
	expires, _ := time.Parse("2006-01-02T15:04:05Z", cmd.ExpiresAt)
	ttlNanos := int64(cmd.TTLSeconds) * int64(time.Second)
	wallRemain := expires.Sub(opts.Now).Nanoseconds()
	if wallRemain < 0 {
		wallRemain = 0
	}
	if wallRemain < ttlNanos {
		ttlNanos = wallRemain
	}
	deadline := opts.MonoNow + ttlNanos
	_ = notBefore

	candidates := make([]*Entry, 0)
	candidateByFlow := make(map[FlowKey]*Entry)
	seenSuppression := make(map[FlowKey]string)

	for _, rule := range cmd.Rules {
		members, outcome, ok := t.expandRuleLocked(rule)
		if !ok {
			return nil, outcome, false
		}
		for _, member := range members {
			key := FlowKey{SID: member.SID, Rev: member.Rev, Tuple: rule.Tuple}
			if owner, exists := t.byFlow[key]; exists {
				if owner == rule.SuppressionID {
					// Overlapping same-suppression_id entry is idempotent.
					continue
				}
				outcome, _ := BusinessOutcome("suppression_id_conflict")
				return nil, outcome, false
			}
			if existingOwner, exists := seenSuppression[key]; exists {
				if existingOwner == rule.SuppressionID {
					continue
				}
				outcome, _ := BusinessOutcome("suppression_id_conflict")
				return nil, outcome, false
			}
			if _, exists := candidateByFlow[key]; exists {
				continue
			}
			entry := &Entry{
				SuppressionID:   rule.SuppressionID,
				Unit:            rule.Unit,
				SID:             member.SID,
				Rev:             member.Rev,
				RuleGroupID:     rule.RuleGroupID,
				RuleGroupSHA256: rule.RuleGroupSHA256,
				Tuple:           rule.Tuple,
				State:           "active",
				ReasonCode:      cmd.ReasonCode,
				Epoch:           cmd.Epoch,
				Seq:             cmd.Seq,
				MonoDeadline:    deadline,
			}
			seenSuppression[key] = rule.SuppressionID
			candidateByFlow[key] = entry
			candidates = append(candidates, entry)
		}
	}

	if t.activeCountLocked()+len(candidates) > t.maxEntries {
		outcome, _ := BusinessOutcome("table_full_capacity")
		return nil, outcome, false
	}
	return candidates, Outcome{}, true
}

func (t *Table) expandRuleLocked(rule Rule) ([]RuleDef, Outcome, bool) {
	switch rule.Unit {
	case UnitRuleTuple:
		if rule.SID == nil || rule.Rev == nil {
			return nil, validationOutcome(), false
		}
		member := RuleDef{SID: *rule.SID, Rev: *rule.Rev}
		if t.ruleset.IsProtected(member.SID, member.Rev) {
			outcome, _ := BusinessOutcome("protected_rule")
			return nil, outcome, false
		}
		if !t.ruleset.HasRule(member.SID, member.Rev) {
			outcome, _ := BusinessOutcome("unknown_rule")
			return nil, outcome, false
		}
		return []RuleDef{member}, Outcome{}, true
	case UnitRuleGroup:
		group, ok := t.ruleset.FindGroup(rule.RuleGroupID, rule.RuleGroupSHA256)
		if !ok || len(group.Members) == 0 {
			outcome, _ := BusinessOutcome("unknown_rule")
			return nil, outcome, false
		}
		members := make([]RuleDef, 0, len(group.Members))
		for _, member := range group.Members {
			if t.ruleset.IsProtected(member.SID, member.Rev) {
				outcome, _ := BusinessOutcome("protected_rule")
				return nil, outcome, false
			}
			if !t.ruleset.HasRule(member.SID, member.Rev) {
				outcome, _ := BusinessOutcome("unknown_rule")
				return nil, outcome, false
			}
			members = append(members, RuleDef{SID: member.SID, Rev: member.Rev})
		}
		return members, Outcome{}, true
	default:
		return nil, validationOutcome(), false
	}
}

func (t *Table) releaseSuppressionIDLocked(id string) {
	list := t.entries[id]
	if len(list) == 0 {
		return
	}
	for _, entry := range list {
		key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
		if t.byFlow[key] == id {
			delete(t.byFlow, key)
		}
	}
	delete(t.entries, id)
}

func uniqueSuppressionIDs(rules []Rule) []string {
	seen := make(map[string]struct{}, len(rules))
	result := make([]string, 0, len(rules))
	for _, rule := range rules {
		if _, ok := seen[rule.SuppressionID]; ok {
			continue
		}
		seen[rule.SuppressionID] = struct{}{}
		result = append(result, rule.SuppressionID)
	}
	sort.Strings(result)
	return result
}

func firstID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

// Offer is one alert-triggered evidence offer input to the decision gate.
type Offer struct {
	OfferID         string
	SID             uint32
	Rev             uint32
	Tuple           Tuple
	State           string
	ErrorReasonCode string
}

// CaptureBlock mirrors the xbits.event.v1 optional capture block shape.
type CaptureBlock struct {
	PcapState     string `json:"pcap_state"`
	SuppressionID string `json:"suppression_id,omitempty"`
	ReasonCode    string `json:"reason_code,omitempty"`
}

// Decision is the evidence decision for one offer.
type Decision struct {
	OfferID        string
	Capture        *CaptureBlock
	CaptureAbsent  bool
	NewPcap        bool
	AlertForwarded bool
	EvidenceBucket string
	AuditEvent     string
	PcapProducer   string
	DuplicatePcap  bool
}

// DecideOffer implements the linearised decision gate skeleton: lazy expiry
// first, then protected-rule pass-through, writer failure, and directional
// (sid,rev) x tuple match against the active table.
func (t *Table) DecideOffer(offer Offer, monoNow int64, now time.Time) Decision {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	t.lazyExpireLocked(monoNow, now)

	result := Decision{
		OfferID:        offer.OfferID,
		AlertForwarded: true,
		PcapProducer:   "capture-gateway/recorder",
		DuplicatePcap:  false,
	}

	if offer.State == "no_capture_block" {
		result.CaptureAbsent = true
		result.NewPcap = false
		result.EvidenceBucket = "unresolved"
		return result
	}
	if offer.State == "protected_rule" || t.ruleset.IsProtected(offer.SID, offer.Rev) {
		result.Capture = &CaptureBlock{PcapState: "captured"}
		result.NewPcap = true
		result.EvidenceBucket = "evidence_captured"
		return result
	}
	if offer.State == "writer_error" {
		result.Capture = &CaptureBlock{PcapState: "capture_failed", ReasonCode: offer.ErrorReasonCode}
		result.NewPcap = false
		result.EvidenceBucket = "evidence_failed"
		return result
	}
	if offer.State == "expired_lazy_on_offer" {
		result.AuditEvent = "expired"
		if entry, ok := t.matchingEntryLocked(offer.SID, offer.Rev, offer.Tuple); ok {
			t.expireEntryLocked(entry, now)
		}
	}

	if entry, ok := t.matchingEntryLocked(offer.SID, offer.Rev, offer.Tuple); ok && !t.captureAllOverride {
		result.Capture = &CaptureBlock{
			PcapState:     "pcap_suppressed",
			SuppressionID: entry.SuppressionID,
			ReasonCode:    entry.ReasonCode,
		}
		result.NewPcap = false
		result.EvidenceBucket = "evidence_suppressed"
		return result
	}

	result.Capture = &CaptureBlock{PcapState: "captured"}
	result.NewPcap = true
	result.EvidenceBucket = "evidence_captured"
	return result
}

func (t *Table) matchingEntryLocked(sid, rev uint32, tuple Tuple) (*Entry, bool) {
	key := FlowKey{SID: sid, Rev: rev, Tuple: tuple}
	owner, ok := t.byFlow[key]
	if !ok {
		return nil, false
	}
	for _, entry := range t.entries[owner] {
		if entry.SID == sid && entry.Rev == rev && entry.Tuple == tuple && entry.State == "active" {
			return entry, true
		}
	}
	return nil, false
}

func (t *Table) lazyExpireLocked(monoNow int64, now time.Time) {
	var expired []*Entry
	for _, list := range t.entries {
		for _, entry := range list {
			if entry.State == "active" && entry.MonoDeadline > 0 && monoNow >= entry.MonoDeadline {
				expired = append(expired, entry)
			}
		}
	}
	if len(expired) == 0 {
		return
	}
	for _, entry := range expired {
		t.expireEntryLocked(entry, now)
	}
}

func (t *Table) expireEntryLocked(entry *Entry, now time.Time) {
	key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
	if t.byFlow[key] == entry.SuppressionID {
		delete(t.byFlow, key)
	}
	list := t.entries[entry.SuppressionID]
	filtered := list[:0]
	removed := false
	for _, candidate := range list {
		if candidate == entry {
			removed = true
			continue
		}
		filtered = append(filtered, candidate)
	}
	if len(filtered) == 0 {
		delete(t.entries, entry.SuppressionID)
	} else {
		t.entries[entry.SuppressionID] = filtered
	}
	if removed {
		entry.State = "expired"
		t.recordAuditLocked("expired", "", "", entry.SuppressionID, nil, entry.Epoch, entry.Seq, "expired")
	}
}

// DescribeActiveTable returns a deterministic string for test diagnostics.
func (t *Table) DescribeActiveTable() string {
	entries := t.ActiveEntries()
	parts := make([]string, 0, len(entries))
	for _, entry := range entries {
		parts = append(parts, fmt.Sprintf("%s:%d:%d:%s", entry.SuppressionID, entry.SID, entry.Rev, entry.State))
	}
	return strings.Join(parts, ",")
}
