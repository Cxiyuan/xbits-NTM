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
// command after obtaining audit_receipt (production audit sink TODO(impl)).
type AuditEvent struct {
	Schema         string   `json:"schema,omitempty"`
	AuditID        string   `json:"audit_id"`
	Action         string   `json:"action,omitempty"`
	Event          string   `json:"event"`
	Reason         string   `json:"reason,omitempty"`
	FailureClass   string   `json:"failure_class,omitempty"`
	RequestID      string   `json:"request_id,omitempty"`
	SuppressionID  string   `json:"suppression_id,omitempty"`
	SuppressionIDs []string `json:"suppression_ids,omitempty"`
	Epoch          int64    `json:"epoch,omitempty"`
	Seq            int64    `json:"seq,omitempty"`
	Outcome        string   `json:"outcome,omitempty"`
	OutcomeCode    string   `json:"outcome_code,omitempty"`
	AuditReceipt   string   `json:"audit_receipt,omitempty"`
	At             string   `json:"at,omitempty"`
	Timestamp      string   `json:"timestamp,omitempty"`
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
	ReasonCodes  *ReasonRegistry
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
	reasons    *ReasonRegistry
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
		reasons:    opts.ReasonCodes,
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

// BusinessOutcome maps legacy classification event names to r3 business
// rejection outcomes. r3 outcome codes are authoritative.
func BusinessOutcome(event string) (Outcome, bool) {
	codes := map[string]string{
		"unknown_rule":            "SUP_UNKNOWN_RULE",
		"protected_rule":          "SUP_PROTECTED_RULE",
		"table_full_capacity":     "SUP_CAPACITY_FULL",
		"suppression_id_conflict": "SUP_ENTRY_CONFLICT",
		"not_before_in_future":    "SUP_NOT_YET_VALID",
		"bad_ttl":                 "SUP_TTL_WINDOW_MISMATCH",
	}
	code, ok := codes[event]
	if !ok {
		if strings.HasPrefix(event, "SUP_") {
			code = event
		} else {
			return Outcome{}, false
		}
	}
	return makeBusinessOutcome(code), true
}

// SecurityOutcome maps legacy security event names to r3 security outcomes.
func SecurityOutcome(event string) (Outcome, bool) {
	mapping := map[string][2]string{
		"invalid_signature_or_unknown_key_id":     {"SUP_SIGNATURE_INVALID", "signature_invalid"},
		"mtls_or_scope_identity_mismatch":         {"SUP_SCOPE_MISMATCH", "scope_mismatch"},
		"epoch_mismatch_or_regression":            {"SUP_EPOCH_MISMATCH", "epoch_mismatch"},
		"seq_replay_or_out_of_order":              {"SUP_SEQ_REPLAY", "seq_replay"},
		"control_disconnect_or_auth_session_lost": {"SUP_DISCONNECTED", "disconnect"},
		"illegal_frame":                           {"SUP_MALFORMED_FRAME", "malformed_frame"},
		"ruleset_reload_success_or_failure":       {"SUP_RULESET_RELOAD_FAILED", "ruleset_reload"},
		"ledger_verification_failure":             {"SUP_LEDGER_UNAVAILABLE", "ledger_unavailable"},
	}
	entry, ok := mapping[event]
	if !ok {
		if strings.HasPrefix(event, "SUP_") {
			return makeSecurityOutcome(event, "control_plane_security_failure"), true
		}
		return Outcome{}, false
	}
	return makeSecurityOutcome(entry[0], entry[1]), true
}

func businessCounter(code string) string {
	switch code {
	case "SUP_UNKNOWN_RULE":
		return "unknown_rule_rejected_total"
	case "SUP_PROTECTED_RULE":
		return "protected_reject_total"
	case "SUP_CAPACITY_FULL":
		return "capacity_rejected"
	case "SUP_ENTRY_CONFLICT":
		return "entry_conflict_rejected_total"
	case "SUP_DUPLICATE_ENTRY":
		return "duplicate_entry_rejected_total"
	case "SUP_NOT_YET_VALID":
		return "not_before_rejected_total"
	case "SUP_EXPIRED":
		return "expired_rejected_total"
	case "SUP_TTL_WINDOW_MISMATCH":
		return "bad_ttl_rejected_total"
	case "SUP_TIME_ORDER_INVALID":
		return "time_order_rejected_total"
	case "SUP_REASON_CODE_UNKNOWN", "SUP_REASON_CODE_RETIRED":
		return "reason_code_rejected_total"
	case "SUP_RULESET_MISMATCH":
		return "ruleset_mismatch_rejected_total"
	default:
		return "validation_rejected_total"
	}
}

func businessStatus(code string) int {
	switch code {
	case "SUP_CAPACITY_FULL":
		return 429
	case "SUP_UNKNOWN_RULE", "SUP_PROTECTED_RULE", "SUP_ENTRY_CONFLICT", "SUP_DUPLICATE_ENTRY", "SUP_RULESET_MISMATCH", "SUP_UNIT_INVALID", "SUP_OP_INVALID":
		return 409
	case "SUP_TTL_WINDOW_MISMATCH", "SUP_TIME_ORDER_INVALID", "SUP_NOT_YET_VALID", "SUP_EXPIRED", "SUP_REASON_CODE_UNKNOWN", "SUP_REASON_CODE_RETIRED", "SUP_TIME_PARSE_INVALID":
		return 422
	default:
		return 400
	}
}

func makeBusinessOutcome(code string) Outcome {
	return Outcome{
		Category:                CategoryBusinessRejection,
		TableState:              TableStateUnchanged,
		ExistingActivePreserved: true,
		AuditEvent:              "rejected",
		OutcomeCode:             code,
		Counter:                 businessCounter(code),
		HTTPStatus:              businessStatus(code),
	}
}

func makeSecurityOutcome(code, failureClass string) Outcome {
	status := 403
	if code == "SUP_MALFORMED_FRAME" {
		status = 400
	}
	return Outcome{
		Category:            CategorySecurityFailure,
		TableState:          TableStateCleared,
		AuditEvent:          "fail_open_cleared",
		AuditReason:         failureClass,
		OutcomeCode:         code,
		Counter:             "fail_open_cleared",
		HTTPStatus:          status,
		PlatformMustReissue: true,
	}
}

func validationOutcome() Outcome { return makeBusinessOutcome("SUP_MALFORMED_FRAME") }

// ApplyBusinessRejection is retained as a test/classification helper.
func (t *Table) ApplyBusinessRejection(event string) Outcome {
	outcome, ok := BusinessOutcome(event)
	if !ok {
		outcome = makeBusinessOutcome("SUP_MALFORMED_FRAME")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.applyBusinessOutcomeLocked(outcome, "", 0, 0, event)
	return outcome
}

// ApplySecurityFailure applies a control-plane security failure: clear entries
// and applied-request ledger, preserve epoch/last_seq, audit fail_open_cleared.
func (t *Table) ApplySecurityFailure(event string) Outcome {
	outcome, ok := SecurityOutcome(event)
	if !ok {
		outcome = makeSecurityOutcome("SUP_MALFORMED_FRAME", "malformed_frame")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	outcome, _, _, _ = t.applySecurityFailureLocked(outcome, "", 0, 0, event)
	return outcome
}

func (t *Table) ApplyControlDisconnect() Outcome {
	return t.ApplySecurityFailure("control_disconnect_or_auth_session_lost")
}

func (t *Table) ApplyRulesetReload() Outcome {
	return t.ApplySecurityFailure("ruleset_reload_success_or_failure")
}

func (t *Table) ApplyLedgerFailure() Outcome {
	return t.ApplySecurityFailure("ledger_verification_failure")
}

func (t *Table) applyBusinessOutcomeLocked(outcome Outcome, requestID string, epoch, seq int64, reason string) string {
	t.counters[outcome.Counter]++
	return t.recordAuditLocked(outcome.AuditEvent, reason, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
}

func (t *Table) applySecurityFailureLocked(outcome Outcome, requestID string, epoch, seq int64, detail string) (Outcome, int, int, string) {
	clearedEntries := t.activeCountLocked()
	clearedRequests := 0
	if t.guard != nil {
		clearedRequests = t.guard.ClearAppliedState()
	}
	t.clearEntriesLocked()
	t.counters[outcome.Counter]++
	receipt := t.recordAuditLocked(outcome.AuditEvent, detail, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
	// Attach failure class for structured audit consumers.
	if n := len(t.audit); n > 0 {
		t.audit[n-1].FailureClass = outcome.AuditReason
	}
	return outcome, clearedEntries, clearedRequests, receipt
}

func (t *Table) clearEntriesLocked() {
	t.entries = make(map[string][]*Entry)
	t.byFlow = make(map[FlowKey]string)
}

func (t *Table) recordAuditLocked(event, reason, requestID, suppressionID string, suppressionIDs []string, epoch, seq int64, outcomeCode string) string {
	t.auditSequence++
	auditID := fmt.Sprintf("s1-audit-%06d", t.auditSequence)
	receipt := fmt.Sprintf("audit:s1:%s", auditID)
	now := time.Now().UTC().Format(time.RFC3339)
	t.audit = append(t.audit, AuditEvent{
		Schema:         "xbits.suppress_audit.v1",
		AuditID:        auditID,
		Action:         event,
		Event:          event,
		Reason:         reason,
		RequestID:      requestID,
		SuppressionID:  suppressionID,
		SuppressionIDs: append([]string(nil), suppressionIDs...),
		Epoch:          epoch,
		Seq:            seq,
		Outcome:        outcomeCode,
		OutcomeCode:    outcomeCode,
		AuditReceipt:   receipt,
		At:             now,
		Timestamp:      now,
	})
	return receipt
}

// ProcessOptions carries request-time inputs for ProcessCommand.
type ProcessOptions struct {
	Now            time.Time
	MonoNow        int64
	PrincipalScope *Scope
	ClockSkew      time.Duration
	// r3 context fail-open controls (s1-review-scenarios context_fail_open_cases).
	MalformedFrame      bool
	Disconnect          bool
	AuthValid           *bool
	MTLSIdentityMatches *bool
	RulesetReloadOK     *bool
	LedgerValid         *bool
	AuditAvailable      *bool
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

func (t *Table) ensureNow(opts ProcessOptions) time.Time {
	if opts.Now.IsZero() {
		return time.Now().UTC()
	}
	return opts.Now.UTC()
}

func (t *Table) processSecurityFailureLocked(outcome Outcome, requestID string, epoch, seq int64, detail string, now time.Time) Ack {
	outcome, clearedEntries, clearedRequests, receipt := t.applySecurityFailureLocked(outcome, requestID, epoch, seq, detail)
	if epoch < 1 {
		epoch = t.guard.CurrentEpoch()
		if epoch < 1 {
			epoch = 1
		}
	}
	if seq < 1 {
		seq = t.guard.LastAppliedSeq()
		if seq < 1 {
			seq = 1
		}
	}
	if requestID == "" {
		requestID = "00000000-0000-4000-8000-000000000000"
	}
	reasonCopy := detail
	if reasonCopy == "" {
		reasonCopy = outcome.OutcomeCode
	}
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       requestID,
		Disposition:     "rejected",
		OutcomeCode:     outcome.OutcomeCode,
		Epoch:           epoch,
		Seq:             seq,
		ActiveEntries:   t.activeCountLocked(),
		AppliedAt:       formatAppliedAt(now),
		AuditReceipt:    receipt,
		RejectionReason: &reasonCopy,
		FailOpenCleared: true,
		ClearedEntries:  clearedEntries,
		ClearedRequests: clearedRequests,
	}
}

func (t *Table) processBusinessFailureLocked(outcome Outcome, requestID string, epoch, seq int64, detail string, now time.Time) Ack {
	if detail == "" {
		detail = outcome.OutcomeCode
	}
	receipt := t.applyBusinessOutcomeLocked(outcome, requestID, epoch, seq, detail)
	reasonCopy := detail
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       requestID,
		Disposition:     "rejected",
		OutcomeCode:     outcome.OutcomeCode,
		Epoch:           epoch,
		Seq:             seq,
		ActiveEntries:   t.activeCountLocked(),
		AppliedAt:       formatAppliedAt(now),
		AuditReceipt:    receipt,
		RejectionReason: &reasonCopy,
		FailOpenCleared: false,
	}
}

// ProcessCommand runs the r3 S1 pipeline exactly matching s1_process:
// schema entry gate (schema failure -> SUP_MALFORMED_FRAME fail-open) ->
// context security checks -> key registry lookup -> signature verify ->
// time/TTL business checks -> scope/epoch security checks -> JCS canonical
// idempotency/replay rules -> reason-code registry -> op/ledger/capacity.
func (t *Table) ProcessCommand(raw []byte, opts ProcessOptions) Ack {
	opts.Now = t.ensureNow(opts)
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = t.clockSkew
	}

	cmd, err := ParseCommand(raw)
	if err != nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		failureClass := "malformed_frame"
		var schemaErr *SchemaError
		if errors.As(err, &schemaErr) {
			failureClass = "schema_invalid"
		}
		outcome := makeSecurityOutcome("SUP_MALFORMED_FRAME", failureClass)
		return t.processSecurityFailureLocked(outcome, "", 0, 0, err.Error(), opts.Now)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	fail := func(code, failureClass, detail string) Ack {
		outcome := makeSecurityOutcome(code, failureClass)
		return t.processSecurityFailureLocked(outcome, cmd.RequestID, cmd.Epoch, cmd.Seq, detail, opts.Now)
	}
	business := func(code, detail string) Ack {
		return t.processBusinessFailureLocked(makeBusinessOutcome(code), cmd.RequestID, cmd.Epoch, cmd.Seq, detail, opts.Now)
	}

	// r3 context fail-open controls, in verify_draft order after schema.
	if opts.MalformedFrame {
		return fail("SUP_MALFORMED_FRAME", "malformed_frame", "malformed control frame")
	}
	if opts.Disconnect {
		return fail("SUP_DISCONNECTED", "disconnect", "control connection disconnected")
	}
	if opts.AuthValid != nil && !*opts.AuthValid {
		return fail("SUP_AUTH_INVALID", "auth_invalid", "mTLS authentication invalid")
	}
	if opts.MTLSIdentityMatches != nil && !*opts.MTLSIdentityMatches {
		return fail("SUP_IDENTITY_MISMATCH", "identity_mismatch", "mTLS identity does not match scope")
	}
	if opts.RulesetReloadOK != nil && !*opts.RulesetReloadOK {
		return fail("SUP_RULESET_RELOAD_FAILED", "ruleset_reload", "ruleset reload failed")
	}
	if opts.LedgerValid != nil && !*opts.LedgerValid {
		return fail("SUP_LEDGER_UNAVAILABLE", "ledger_unavailable", "applied-request ledger validation failed")
	}
	if opts.AuditAvailable != nil && !*opts.AuditAvailable {
		return fail("SUP_AUDIT_UNAVAILABLE", "audit_unavailable", "audit sink unavailable")
	}

	// Key registry lookup is deliberately before signature verification.
	if t.verifier == nil {
		return fail("SUP_KEY_UNKNOWN", "key_unknown", "no key registry configured")
	}
	keyStatus, keyErr := t.verifier.LookupKey(cmd.KeyID)
	if keyStatus == KeyRevoked {
		return fail("SUP_KEY_REVOKED", "key_revoked", keyErr.Error())
	}
	if keyErr != nil {
		return fail("SUP_KEY_UNKNOWN", "key_unknown", keyErr.Error())
	}
	if err := t.verifier.Verify(cmd); err != nil {
		return fail("SUP_SIGNATURE_INVALID", "signature_invalid", err.Error())
	}

	// Time window / TTL business checks (schema-valid command).
	issued, err1 := time.Parse("2006-01-02T15:04:05Z", cmd.IssuedAt)
	notBefore, err2 := time.Parse("2006-01-02T15:04:05Z", cmd.NotBefore)
	expires, err3 := time.Parse("2006-01-02T15:04:05Z", cmd.ExpiresAt)
	if err1 != nil || err2 != nil || err3 != nil {
		return business("SUP_TIME_PARSE_INVALID", "command timestamp parse failed")
	}
	if expires.Sub(notBefore) != time.Duration(cmd.TTLSeconds)*time.Second {
		return business("SUP_TTL_WINDOW_MISMATCH", "expires_at != not_before + ttl_s")
	}
	if issued.After(notBefore) {
		return business("SUP_TIME_ORDER_INVALID", "issued_at > not_before")
	}
	if notBefore.Sub(opts.Now) > opts.ClockSkew {
		return business("SUP_NOT_YET_VALID", "not_before beyond clock skew")
	}
	if !opts.Now.Before(expires) {
		return business("SUP_EXPIRED", "command already expired")
	}

	// Scope and epoch identity security checks.
	if !t.scopeMatchesLocked(cmd.Scope) || (opts.PrincipalScope != nil && *opts.PrincipalScope != cmd.Scope) {
		return fail("SUP_SCOPE_MISMATCH", "scope_mismatch", "scope identity mismatch")
	}
	if cmd.Epoch != t.guard.CurrentEpoch() {
		return fail("SUP_EPOCH_MISMATCH", "epoch_mismatch", "epoch mismatch")
	}

	// JCS canonical (including sig) idempotency and strict seq rules.
	replay := t.guard.Evaluate(cmd.Epoch, cmd.Seq, cmd.RequestID, cmd.DigestSHA256)
	switch replay.Status {
	case ReplayEpochMismatch:
		return fail("SUP_EPOCH_MISMATCH", "epoch_mismatch", replay.Reason)
	case ReplayRequestDigestConflict:
		return fail("SUP_REQUEST_DIGEST_CONFLICT", "digest_conflict", replay.Reason)
	case ReplayRequestIDReuse:
		return fail("SUP_REQUEST_ID_REUSE", "request_id_reuse", replay.Reason)
	case ReplaySeqReplay:
		return fail("SUP_SEQ_REPLAY", "seq_replay", replay.Reason)
	case ReplaySeqOutOfOrder:
		return fail("SUP_SEQ_OUT_OF_ORDER", "seq_out_of_order", replay.Reason)
	case ReplayDuplicate:
		t.counters["duplicate_ack"]++
		receipt := t.recordAuditLocked("duplicate_ack", "byte-identical canonical retry", cmd.RequestID, "", nil, cmd.Epoch, cmd.Seq, "SUP_DUPLICATE_ACK")
		return Ack{
			Schema:          SchemaAckV1,
			RequestID:       cmd.RequestID,
			Disposition:     "duplicate",
			OutcomeCode:     "SUP_DUPLICATE_ACK",
			Epoch:           cmd.Epoch,
			Seq:             cmd.Seq,
			ActiveEntries:   t.activeCountLocked(),
			AppliedAt:       formatAppliedAt(opts.Now),
			AuditReceipt:    receipt,
			RejectionReason: nil,
			FailOpenCleared: false,
		}
	}

	// Reason-code registry check (business rejections).
	registry := t.reasons
	if registry == nil {
		registry = DefaultReasonRegistry()
	}
	switch registry.Check(cmd.ReasonCode) {
	case ReasonRetired:
		return business("SUP_REASON_CODE_RETIRED", "retired reason_code "+cmd.ReasonCode)
	case ReasonUnknown:
		return business("SUP_REASON_CODE_UNKNOWN", "unknown reason_code "+cmd.ReasonCode)
	}

	// Successful operations advance last_applied_seq and append the ledger.
	recordSuccess := func(disposition, outcomeCode string, ids []string) string {
		return t.recordAuditLocked(disposition, "", cmd.RequestID, firstID(ids), ids, cmd.Epoch, cmd.Seq, outcomeCode)
	}

	switch cmd.Op {
	case OpResumeAll:
		t.clearEntriesLocked()
		receipt := recordSuccess("resumed", "S1_RESUMED", nil)
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "resumed",
			OutcomeCode: "S1_RESUMED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: 0, AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		return ack

	case OpRelease:
		for _, id := range cmd.SuppressionIDs {
			t.releaseSuppressionIDLocked(id)
		}
		receipt := recordSuccess("released", "S1_RELEASED", cmd.SuppressionIDs)
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "released",
			OutcomeCode: "S1_RELEASED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: t.activeCountLocked(), AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		return ack

	case OpSuppress:
		if t.captureAllOverride {
			return business("SUP_CAPTURE_ALL_OVERRIDE_ACTIVE", "capture_all_override active")
		}
		candidates, outcome, ok := t.prepareSuppressLocked(cmd, opts)
		if !ok {
			return business(outcome.OutcomeCode, outcome.OutcomeCode)
		}
		for _, entry := range candidates {
			key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
			t.entries[entry.SuppressionID] = append(t.entries[entry.SuppressionID], entry)
			t.byFlow[key] = entry.SuppressionID
		}
		ids := uniqueSuppressionIDs(cmd.Rules)
		receipt := recordSuccess("applied", "S1_APPLIED", ids)
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "applied",
			OutcomeCode: "S1_APPLIED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: t.activeCountLocked(), AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		return ack

	default:
		return business("SUP_OP_INVALID", "unsupported op")
	}
}

func SecurityOutcomeMust(event string) Outcome {
	outcome, ok := SecurityOutcome(event)
	if !ok {
		panic("unknown security event " + event)
	}
	return outcome
}

func (t *Table) rejectedAckLocked(requestID string, epoch, seq int64, outcome Outcome, reason string, now time.Time) Ack {
	if requestID == "" {
		requestID = "00000000-0000-4000-8000-000000000000"
	}
	if epoch < 1 {
		epoch = 1
	}
	if seq < 1 {
		seq = 1
	}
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
		FailOpenCleared: outcome.Category == CategorySecurityFailure,
	}
}

func formatAppliedAt(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05Z")
}

// validateTimeWindowLocked retained for compatibility; ProcessCommand inlines
// the r3 time-window ordering.
func (t *Table) validateTimeWindowLocked(cmd *Command, opts ProcessOptions) (Outcome, bool) {
	issued, err := time.Parse("2006-01-02T15:04:05Z", cmd.IssuedAt)
	if err != nil {
		return makeBusinessOutcome("SUP_TIME_PARSE_INVALID"), false
	}
	notBefore, err := time.Parse("2006-01-02T15:04:05Z", cmd.NotBefore)
	if err != nil {
		return makeBusinessOutcome("SUP_TIME_PARSE_INVALID"), false
	}
	expires, err := time.Parse("2006-01-02T15:04:05Z", cmd.ExpiresAt)
	if err != nil {
		return makeBusinessOutcome("SUP_TIME_PARSE_INVALID"), false
	}
	if expires.Sub(notBefore) != time.Duration(cmd.TTLSeconds)*time.Second {
		return makeBusinessOutcome("SUP_TTL_WINDOW_MISMATCH"), false
	}
	if issued.After(notBefore) {
		return makeBusinessOutcome("SUP_TIME_ORDER_INVALID"), false
	}
	if notBefore.Sub(opts.Now) > opts.ClockSkew {
		return makeBusinessOutcome("SUP_NOT_YET_VALID"), false
	}
	if !opts.Now.Before(expires) {
		return makeBusinessOutcome("SUP_EXPIRED"), false
	}
	return Outcome{}, true
}

func (t *Table) prepareSuppressLocked(cmd *Command, opts ProcessOptions) ([]*Entry, Outcome, bool) {
	if t.ruleset == nil || cmd.RulesetVersion != t.ruleset.RulesetVersion || cmd.RulesetSHA256 != t.ruleset.RulesetSHA256 {
		return nil, makeBusinessOutcome("SUP_RULESET_MISMATCH"), false
	}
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

	// r3 semantics: duplicate keys within the SAME command -> SUP_DUPLICATE_ENTRY;
	// existing same key/same suppression_id is idempotent skip; existing same key
	// different suppression_id -> SUP_ENTRY_CONFLICT.
	seenKeys := make(map[FlowKey]struct{})
	candidates := make([]*Entry, 0)
	for _, rule := range cmd.Rules {
		members, outcome, ok := t.expandRuleLocked(rule)
		if !ok {
			return nil, outcome, false
		}
		for _, member := range members {
			key := FlowKey{SID: member.SID, Rev: member.Rev, Tuple: rule.Tuple}
			if _, exists := seenKeys[key]; exists {
				return nil, makeBusinessOutcome("SUP_DUPLICATE_ENTRY"), false
			}
			seenKeys[key] = struct{}{}
			if owner, exists := t.byFlow[key]; exists {
				if owner == rule.SuppressionID {
					continue
				}
				return nil, makeBusinessOutcome("SUP_ENTRY_CONFLICT"), false
			}
			candidates = append(candidates, &Entry{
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
			})
		}
	}
	if t.activeCountLocked()+len(candidates) > t.maxEntries {
		return nil, makeBusinessOutcome("SUP_CAPACITY_FULL"), false
	}
	return candidates, Outcome{}, true
}

func (t *Table) expandRuleLocked(rule Rule) ([]RuleDef, Outcome, bool) {
	switch rule.Unit {
	case UnitRuleTuple:
		if rule.SID == nil || rule.Rev == nil {
			return nil, makeBusinessOutcome("SUP_UNIT_INVALID"), false
		}
		member := RuleDef{SID: *rule.SID, Rev: *rule.Rev}
		if t.ruleset.IsProtected(member.SID, member.Rev) {
			return nil, makeBusinessOutcome("SUP_PROTECTED_RULE"), false
		}
		if !t.ruleset.HasRule(member.SID, member.Rev) {
			return nil, makeBusinessOutcome("SUP_UNKNOWN_RULE"), false
		}
		return []RuleDef{member}, Outcome{}, true
	case UnitRuleGroup:
		group, ok := t.ruleset.FindGroup(rule.RuleGroupID, rule.RuleGroupSHA256)
		if !ok || len(group.Members) == 0 {
			return nil, makeBusinessOutcome("SUP_UNKNOWN_RULE"), false
		}
		members := make([]RuleDef, 0, len(group.Members))
		for _, member := range group.Members {
			if t.ruleset.IsProtected(member.SID, member.Rev) {
				return nil, makeBusinessOutcome("SUP_PROTECTED_RULE"), false
			}
			if !t.ruleset.HasRule(member.SID, member.Rev) {
				return nil, makeBusinessOutcome("SUP_UNKNOWN_RULE"), false
			}
			members = append(members, RuleDef{SID: member.SID, Rev: member.Rev})
		}
		return members, Outcome{}, true
	default:
		return nil, makeBusinessOutcome("SUP_UNIT_INVALID"), false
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
