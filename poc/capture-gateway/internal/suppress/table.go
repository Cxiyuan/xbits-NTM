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

	// Command context copied into §7 audit fields for non-command events such
	// as TTL expiry so every expired entry keeps its full audit provenance.
	ProbeID               string
	Iface                 string
	RequestID             string
	AnalysisConclusionRef string
	TTLSeconds            int
	KeyID                 string
	RulesetSHA256         string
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

	// AuditLedger is the synchronous append-only local control-plane audit
	// ledger. Nil selects MemoryAuditLedger for unit tests only; production
	// RuntimeFromConfig always wires FileAuditLedger.
	AuditLedger AuditLedger

	// Injected clocks and command rate limits (r3 defaults 20/s, burst 100).
	Now                         func() time.Time
	MonoNow                     func() int64
	CommandRatePerSecond        int
	CommandRateBurst            int
	AlertConsecutiveThreshold   int
	AlertNearCapacityPercent    int
	ControlDisconnectAlertAfter time.Duration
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

	ledger            AuditLedger
	pendingAudit      []AuditEvent
	ledgerErr         error
	ledgerUnavailable bool
	nowFn             func() time.Time

	alerts        []Alert
	alertSequence int

	suppressCountsByHost        map[string]int64
	consecutiveSignatureFails   int
	consecutiveReplayFails      int
	alertConsecutiveThreshold   int
	alertNearCapacityPercent    int
	controlDisconnectAlertAfter time.Duration
	controlDisconnectedSince    time.Time
	controlDisconnectAlerted    bool

	ratePerSecond float64
	rateBurst     float64
	rateBuckets   map[string]*rateBucket

	captureAllOverride bool
	overrideStartedAt  time.Time
	overrideReason     string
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
	ledger := opts.AuditLedger
	if ledger == nil {
		// Unit-test default only; production wires FileAuditLedger explicitly.
		ledger = NewMemoryAuditLedger()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	ratePerSecond := opts.CommandRatePerSecond
	if ratePerSecond <= 0 {
		ratePerSecond = DefaultCommandRatePerSecond
	}
	rateBurst := opts.CommandRateBurst
	if rateBurst <= 0 {
		rateBurst = DefaultCommandRateBurst
	}
	alertThreshold := opts.AlertConsecutiveThreshold
	if alertThreshold <= 0 {
		alertThreshold = DefaultAlertConsecutiveThreshold
	}
	nearCapacity := opts.AlertNearCapacityPercent
	if nearCapacity <= 0 || nearCapacity > 100 {
		nearCapacity = DefaultAlertNearCapacityPercent
	}
	disconnectAfter := opts.ControlDisconnectAlertAfter
	if disconnectAfter <= 0 {
		disconnectAfter = DefaultControlDisconnectAlertAfter
	}
	return &Table{
		scope:                       opts.Scope,
		ruleset:                     opts.Ruleset,
		maxEntries:                  maxEntries,
		clockSkew:                   skew,
		verifier:                    opts.Verifier,
		reasons:                     opts.ReasonCodes,
		guard:                       NewReplayGuard(opts.CurrentEpoch),
		entries:                     make(map[string][]*Entry),
		byFlow:                      make(map[FlowKey]string),
		counters:                    make(map[string]int64),
		ledger:                      ledger,
		nowFn:                       nowFn,
		suppressCountsByHost:        make(map[string]int64),
		alertConsecutiveThreshold:   alertThreshold,
		alertNearCapacityPercent:    nearCapacity,
		controlDisconnectAlertAfter: disconnectAfter,
		ratePerSecond:               float64(ratePerSecond),
		rateBurst:                   float64(rateBurst),
		rateBuckets:                 make(map[string]*rateBucket),
	}
}

// SetClock injects wall/monotonic clocks used by non-command runtime paths
// (expiry, override switch, server handshake failures).
func (t *Table) SetClock(now func() time.Time, mono func() int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now != nil {
		t.nowFn = now
	}
	_ = mono
}

func (t *Table) nowLocked() time.Time {
	if t.nowFn != nil {
		return t.nowFn().UTC()
	}
	return time.Now().UTC()
}

// MarkLedgerUnavailable records a ledger verification/open failure as a
// runtime fail-open condition (r3 B4 ledger_unavailable_fail_open).
func (t *Table) MarkLedgerUnavailable(reason error) Outcome {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ledgerErr = reason
	t.ledgerUnavailable = true
	outcome := makeSecurityOutcome("SUP_LEDGER_UNAVAILABLE", "ledger_unavailable")
	outcome.Counter = "ledger_unavailable_fail_open"
	clearedEntries := t.activeCountLocked()
	clearedRequests := 0
	if t.guard != nil {
		clearedRequests = t.guard.ClearAppliedState()
	}
	t.clearEntriesLocked()
	t.counters["fail_open_cleared"]++
	t.counters["ledger_unavailable_fail_open"]++
	now := t.nowLocked()
	ev := t.makeAuditEventLocked(nil, now, "fail_open_cleared", reasonString(reason), "", "", nil, 0, 0, outcome.OutcomeCode)
	ev.FailureClass = "ledger_unavailable"
	_, _ = t.persistAuditOrEmergencyLocked(&ev, now)
	t.emitAlertLocked("ledger_unavailable_fail_open", "critical", "ledger unavailable: "+reasonString(reason), now)
	_ = clearedEntries
	_ = clearedRequests
	return outcome
}

func reasonString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ReplayGuard returns the control-epoch/seq guard for state seeding/status.
func (t *Table) ReplayGuard() *ReplayGuard { return t.guard }

// Verifier returns the signature verifier configured on the table.
func (t *Table) Verifier() *Verifier { return t.verifier }

// SetCaptureAllOverride turns the local capture-all emergency switch on/off.
// Turning it on clears entries + applied_requests with override_cleared
// semantics, records the override reason/interval and increments
// capture_all_override; turning it off does not restore old entries. A ledger
// write failure applies the same fail-open clear/counters as command paths and
// returns the error to the caller (never a successful audit semantic).
func (t *Table) SetCaptureAllOverride(enabled bool) error {
	return t.SetCaptureAllOverrideAt(enabled, t.nowLocked(), "local_capture_all_override_switch")
}

// SetCaptureAllOverrideAt is the clock/reason-injected override switch entry
// used by the local override file poller.
func (t *Table) SetCaptureAllOverrideAt(enabled bool, now time.Time, reason string) error {
	if now.IsZero() {
		now = t.nowLocked()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if enabled == t.captureAllOverride {
		return nil
	}
	if reason == "" {
		reason = "local_capture_all_override_switch"
	}
	t.captureAllOverride = enabled
	if enabled {
		t.clearEntriesLocked()
		if t.guard != nil {
			t.guard.ClearAppliedState()
		}
		t.overrideStartedAt = now
		t.overrideReason = reason
		t.counters["capture_all_override"]++
		interval := fmt.Sprintf("start=%s;end=open", now.UTC().Format(time.RFC3339))
		action := "capture_all_override_on"
		outcome := "override_cleared"
		ev := t.makeAuditEventLocked(nil, now, action, reason, "", "", nil, t.overrideEpochLocked(), t.overrideSeqLocked(), outcome)
		t.fillOverrideAuditFieldsLocked(&ev, reason)
		ev.OverrideInterval = interval
		if _, err := t.persistNonControlAuditLocked(&ev, now); err != nil {
			t.emitAlertLocked("capture_all_override_on", "high", "capture-all override enabled", now)
			return err
		}
		t.emitAlertLocked("capture_all_override_on", "high", "capture-all override enabled", now)
	} else {
		interval := fmt.Sprintf("start=%s;end=%s", t.overrideStartedAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		action := "capture_all_override_off"
		outcome := "capture_normal"
		ev := t.makeAuditEventLocked(nil, now, action, reason, "", "", nil, t.overrideEpochLocked(), t.overrideSeqLocked(), outcome)
		t.fillOverrideAuditFieldsLocked(&ev, reason)
		ev.OverrideInterval = interval
		if _, err := t.persistNonControlAuditLocked(&ev, now); err != nil {
			return err
		}
	}
	return nil
}

func (t *Table) overrideEpochLocked() int64 {
	if t.guard != nil && t.guard.CurrentEpoch() > 0 {
		return t.guard.CurrentEpoch()
	}
	return 1
}

func (t *Table) overrideSeqLocked() int64 {
	if t.guard != nil && t.guard.LastAppliedSeq() > 0 {
		return t.guard.LastAppliedSeq()
	}
	return 1
}

func (t *Table) fillOverrideAuditFieldsLocked(event *AuditEvent, reason string) {
	event.ProbeID = t.scope.ProbeID
	event.Iface = t.scope.Iface
	if t.ruleset != nil {
		event.RulesetSHA256 = t.ruleset.RulesetSHA256
	}
	// Override is a local switch, not a command with a reason_code registry
	// entry; carry the active R_* "not applicable" code so the §7 validator
	// accepts the field while override_reason preserves the exact switch reason.
	event.ReasonCode = ReasonFieldNotApplicable
	event.markUnavailable("reason_code")
	event.markUnavailable("ttl_s")
	event.markUnavailable("sid")
	event.markUnavailable("rev")
	event.markUnavailable("tuple")
	event.markUnavailable("rule_group_id")
	event.markUnavailable("rule_group_sha256")
	event.KeyID = "system:capture_all_override"
	event.OverrideReason = reason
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
	case "SUP_RATE_LIMITED":
		return "rate_limited_total"
	default:
		return "validation_rejected_total"
	}
}

func businessStatus(code string) int {
	switch code {
	case "SUP_CAPACITY_FULL", "SUP_RATE_LIMITED":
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

func securityTriggerCounter(failureClass string) string {
	switch failureClass {
	case "signature_invalid", "key_unknown", "key_revoked", "scope_mismatch", "identity_mismatch", "auth_invalid":
		return "signature_rejected_total"
	case "seq_replay", "seq_out_of_order", "epoch_mismatch", "malformed_frame", "schema_invalid", "digest_conflict", "request_id_reuse", "illegal_frame":
		return "replay_rejected_total"
	case "disconnect":
		return "control_disconnect_total"
	case "ruleset_reload":
		return "ruleset_reload_fail_open"
	case "ledger_unavailable":
		return "ledger_unavailable_fail_open"
	case "audit_unavailable":
		return "audit_unavailable_fail_open"
	default:
		return "fail_open_cleared"
	}
}

func makeSecurityOutcome(code, failureClass string) Outcome {
	status := 403
	if code == "SUP_MALFORMED_FRAME" {
		status = 400
	}
	if code == "SUP_AUDIT_UNAVAILABLE" || code == "SUP_LEDGER_UNAVAILABLE" {
		status = 503
	}
	return Outcome{
		Category:            CategorySecurityFailure,
		TableState:          TableStateCleared,
		AuditEvent:          "fail_open_cleared",
		AuditReason:         failureClass,
		OutcomeCode:         code,
		Counter:             securityTriggerCounter(failureClass),
		HTTPStatus:          status,
		PlatformMustReissue: true,
	}
}

// ApplyBusinessRejection is retained as a test/classification helper.
func (t *Table) ApplyBusinessRejection(event string) Outcome {
	outcome, ok := BusinessOutcome(event)
	if !ok {
		outcome = makeBusinessOutcome("SUP_MALFORMED_FRAME")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.applyBusinessOutcomeLocked(outcome, "", 0, 0, event)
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
	t.mu.Lock()
	if t.controlDisconnectedSince.IsZero() {
		t.controlDisconnectedSince = t.nowLocked()
	}
	t.mu.Unlock()
	return t.ApplySecurityFailure("control_disconnect_or_auth_session_lost")
}

func (t *Table) ApplyRulesetReload() Outcome {
	return t.ApplySecurityFailure("ruleset_reload_success_or_failure")
}

func (t *Table) ApplyLedgerFailure() Outcome {
	return t.ApplySecurityFailure("ledger_verification_failure")
}

func (t *Table) applyBusinessOutcomeLocked(outcome Outcome, requestID string, epoch, seq int64, reason string) (string, error) {
	t.counters[outcome.Counter]++
	if outcome.OutcomeCode == "SUP_CAPACITY_FULL" {
		t.emitAlertLocked("capacity_rejected", "high", "suppression table capacity rejected a command", t.nowLocked())
	}
	event := t.makeAuditEventLocked(nil, t.nowLocked(), outcome.AuditEvent, reason, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
	return t.persistNonControlAuditLocked(&event, t.nowLocked())
}

func (t *Table) recordSecurityCountersLocked(outcome Outcome) {
	t.counters[outcome.Counter]++
	t.counters["fail_open_cleared"]++
	switch outcome.AuditReason {
	case "auth_invalid", "identity_mismatch", "scope_mismatch":
		t.counters["auth_invalid_total"]++
		t.counters["signature_rejected_total"]++
	case "malformed_frame", "schema_invalid":
		t.counters["illegal_frame_total"]++
		t.counters["replay_rejected_total"]++
	case "signature_invalid", "key_unknown", "key_revoked":
		t.consecutiveSignatureFails++
		if t.consecutiveSignatureFails == t.alertConsecutiveThreshold {
			t.emitAlertLocked("consecutive_signature_failures", "critical", "consecutive signature/key failures reached threshold", t.nowLocked())
		}
	case "seq_replay", "seq_out_of_order", "epoch_mismatch", "digest_conflict", "request_id_reuse":
		t.consecutiveReplayFails++
		if t.consecutiveReplayFails == t.alertConsecutiveThreshold {
			t.emitAlertLocked("consecutive_replay_failures", "high", "consecutive replay/epoch failures reached threshold", t.nowLocked())
		}
	case "disconnect":
		if t.controlDisconnectedSince.IsZero() {
			t.controlDisconnectedSince = t.nowLocked()
		}
	case "ruleset_reload":
		t.emitAlertLocked("ruleset_reload_fail_open", "high", "ruleset reload triggered suppression fail-open clear", t.nowLocked())
	case "ledger_unavailable":
		t.emitAlertLocked("ledger_unavailable_fail_open", "critical", "ruleset/protected ledger unavailable fail-open clear", t.nowLocked())
	case "audit_unavailable":
		t.emitAlertLocked("audit_unavailable", "critical", "audit unavailable fail-open clear", t.nowLocked())
	}
}

func (t *Table) applySecurityFailureLocked(outcome Outcome, requestID string, epoch, seq int64, detail string) (Outcome, int, int, string) {
	clearedEntries := t.activeCountLocked()
	clearedRequests := 0
	if t.guard != nil {
		clearedRequests = t.guard.ClearAppliedState()
	}
	t.clearEntriesLocked()
	t.recordSecurityCountersLocked(outcome)
	now := t.nowLocked()
	event := t.makeAuditEventLocked(nil, now, outcome.AuditEvent, detail, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
	event.FailureClass = outcome.AuditReason
	receipt, _ := t.persistAuditOrEmergencyLocked(&event, now)
	return outcome, clearedEntries, clearedRequests, receipt
}

func (t *Table) applySecurityFailureWithCommandLocked(cmd *Command, outcome Outcome, detail string, now time.Time) (Outcome, int, int, string) {
	clearedEntries := t.activeCountLocked()
	clearedRequests := 0
	if t.guard != nil {
		clearedRequests = t.guard.ClearAppliedState()
	}
	t.clearEntriesLocked()
	t.recordSecurityCountersLocked(outcome)
	var requestID string
	var epoch, seq int64
	if cmd != nil {
		requestID = cmd.RequestID
		epoch = cmd.Epoch
		seq = cmd.Seq
	}
	events := t.makeCommandAuditEventsLocked(cmd, now, outcome.AuditEvent, detail, requestID, "", nil, epoch, seq, outcome.OutcomeCode)
	receipt := ""
	for index := range events {
		events[index].FailureClass = outcome.AuditReason
		eventReceipt, _ := t.persistAuditOrEmergencyLocked(&events[index], now)
		if eventReceipt != "" {
			receipt = eventReceipt
		}
	}
	return outcome, clearedEntries, clearedRequests, receipt
}

func (t *Table) clearEntriesLocked() {
	t.entries = make(map[string][]*Entry)
	t.byFlow = make(map[FlowKey]string)
}

// ProcessOptions carries request-time inputs for ProcessCommand.
type ProcessOptions struct {
	Now            time.Time
	MonoNow        int64
	PrincipalScope *Scope
	ClockSkew      time.Duration
	// r3 context fail-open controls (s1-review-scenarios context_fail_open_cases).
	MalformedFrame           bool
	Disconnect               bool
	AuthValid                *bool
	TransportIdentityMatches *bool
	RulesetReloadOK          *bool
	LedgerValid              *bool
	AuditAvailable           *bool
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

func (t *Table) ensureNowLocked(opts ProcessOptions) time.Time {
	if opts.Now.IsZero() {
		return t.nowLocked()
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

func (t *Table) processSecurityFailureForCommandLocked(cmd *Command, outcome Outcome, detail string, now time.Time) Ack {
	outcome, clearedEntries, clearedRequests, receipt := t.applySecurityFailureWithCommandLocked(cmd, outcome, detail, now)
	epoch := cmd.Epoch
	if epoch < 1 {
		epoch = t.guard.CurrentEpoch()
		if epoch < 1 {
			epoch = 1
		}
	}
	seq := cmd.Seq
	if seq < 1 {
		seq = t.guard.LastAppliedSeq()
		if seq < 1 {
			seq = 1
		}
	}
	reasonCopy := detail
	if reasonCopy == "" {
		reasonCopy = outcome.OutcomeCode
	}
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       cmd.RequestID,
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

func (t *Table) processBusinessFailureForCommandLocked(cmd *Command, outcome Outcome, detail string, now time.Time) Ack {
	if detail == "" {
		detail = outcome.OutcomeCode
	}
	t.counters[outcome.Counter]++
	if outcome.OutcomeCode == "SUP_CAPACITY_FULL" {
		t.emitAlertLocked("capacity_rejected", "high", "suppression table capacity rejected a command", now)
	}
	events := t.makeCommandAuditEventsLocked(cmd, now, outcome.AuditEvent, detail, cmd.RequestID, "", nil, cmd.Epoch, cmd.Seq, outcome.OutcomeCode)
	receipt := ""
	for index := range events {
		eventReceipt, err := t.appendLedgerOnlyLocked(&events[index])
		if err != nil {
			return t.handleAuditUnavailableLocked(cmd, now, err, "rejected "+outcome.OutcomeCode)
		}
		receipt = eventReceipt
	}
	reasonCopy := detail
	return Ack{
		Schema:          SchemaAckV1,
		RequestID:       cmd.RequestID,
		Disposition:     "rejected",
		OutcomeCode:     outcome.OutcomeCode,
		Epoch:           cmd.Epoch,
		Seq:             cmd.Seq,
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
	cmd, err := ParseCommand(raw)
	t.mu.Lock()
	defer t.mu.Unlock()
	opts.Now = t.ensureNowLocked(opts)
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = t.clockSkew
	}
	if err != nil {
		failureClass := "malformed_frame"
		var schemaErr *SchemaError
		if errors.As(err, &schemaErr) {
			failureClass = "schema_invalid"
		}
		outcome := makeSecurityOutcome("SUP_MALFORMED_FRAME", failureClass)
		return t.processSecurityFailureLocked(outcome, "", 0, 0, err.Error(), opts.Now)
	}

	if t.ledgerUnavailable {
		outcome := makeSecurityOutcome("SUP_LEDGER_UNAVAILABLE", "ledger_unavailable")
		return t.processSecurityFailureForCommandLocked(cmd, outcome, reasonString(t.ledgerErr), opts.Now)
	}

	fail := func(code, failureClass, detail string) Ack {
		outcome := makeSecurityOutcome(code, failureClass)
		return t.processSecurityFailureForCommandLocked(cmd, outcome, detail, opts.Now)
	}
	business := func(code, detail string) Ack {
		return t.processBusinessFailureForCommandLocked(cmd, makeBusinessOutcome(code), detail, opts.Now)
	}

	// r3 context fail-open controls, in verify_draft order after schema.
	if opts.MalformedFrame {
		return fail("SUP_MALFORMED_FRAME", "malformed_frame", "malformed control frame")
	}
	if opts.Disconnect {
		return fail("SUP_DISCONNECTED", "disconnect", "control connection disconnected")
	}
	if opts.AuthValid != nil && !*opts.AuthValid {
		return fail("SUP_AUTH_INVALID", "auth_invalid", "control authentication invalid")
	}
	if opts.TransportIdentityMatches != nil && !*opts.TransportIdentityMatches {
		return fail("SUP_IDENTITY_MISMATCH", "identity_mismatch", "transport identity does not match scope")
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

	// Rate limiting runs only after authentication + signature verification, in
	// a bucket scoped to the verified subject (key_id), so invalid-signature
	// floods never consume a legitimate subject's command budget.
	if !t.allowRateLocked(cmd.KeyID, opts.Now) {
		return t.processBusinessFailureForCommandLocked(cmd, makeBusinessOutcome("SUP_RATE_LIMITED"), "command rate limit exceeded", opts.Now)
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
		t.counters["duplicate_ack_total"]++
		var ack Ack
		if replay.ExistingAck != nil {
			ack = *replay.ExistingAck
		}
		ack.Schema = SchemaAckV1
		ack.RequestID = cmd.RequestID
		ack.Disposition = "duplicate"
		ack.OutcomeCode = "SUP_DUPLICATE_ACK"
		ack.Epoch = cmd.Epoch
		ack.Seq = cmd.Seq
		ack.ActiveEntries = t.activeCountLocked()
		ack.RejectionReason = nil
		ack.FailOpenCleared = false
		ack.ClearedEntries = 0
		ack.ClearedRequests = 0
		if ack.AuditReceipt == "" {
			ack.AuditReceipt = "audit:ledger:seeded"
		}
		if ack.AppliedAt == "" {
			ack.AppliedAt = formatAppliedAt(opts.Now)
		}
		return ack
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

	recordSuccess := func(cmd *Command, disposition, outcomeCode string, ids []string, now time.Time) (string, error) {
		events := t.makeCommandAuditEventsLocked(cmd, now, disposition, "", cmd.RequestID, firstID(ids), ids, cmd.Epoch, cmd.Seq, outcomeCode)
		receipt := ""
		for index := range events {
			eventReceipt, err := t.appendLedgerOnlyLocked(&events[index])
			if err != nil {
				return "", err
			}
			receipt = eventReceipt
		}
		return receipt, nil
	}

	switch cmd.Op {
	case OpResumeAll:
		receipt, err := recordSuccess(cmd, "resumed", "S1_RESUMED", nil, opts.Now)
		if err != nil {
			return t.handleAuditUnavailableLocked(cmd, opts.Now, err, "resume_all")
		}
		t.clearEntriesLocked()
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "resumed",
			OutcomeCode: "S1_RESUMED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: 0, AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		t.markSuccessfulApplyLocked(cmd, opts.Now)
		return ack

	case OpRelease:
		receipt, err := recordSuccess(cmd, "released", "S1_RELEASED", cmd.SuppressionIDs, opts.Now)
		if err != nil {
			return t.handleAuditUnavailableLocked(cmd, opts.Now, err, "release")
		}
		for _, id := range cmd.SuppressionIDs {
			t.releaseSuppressionIDLocked(id)
		}
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "released",
			OutcomeCode: "S1_RELEASED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: t.activeCountLocked(), AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		t.markSuccessfulApplyLocked(cmd, opts.Now)
		return ack

	case OpSuppress:
		if t.captureAllOverride {
			return business("SUP_CAPTURE_ALL_OVERRIDE_ACTIVE", "capture_all_override active")
		}
		candidates, outcome, ok := t.prepareSuppressLocked(cmd, opts)
		if !ok {
			return business(outcome.OutcomeCode, outcome.OutcomeCode)
		}
		ids := uniqueSuppressionIDs(cmd.Rules)
		if cmd.TTLSeconds > HighRiskTTLSeconds {
			t.counters["high_risk_ttl_total"]++
			hrEvents := t.makeCommandAuditEventsLocked(cmd, opts.Now, "high_risk_ttl", "ttl_s exceeds 86400s high-risk threshold", cmd.RequestID, firstID(ids), ids, cmd.Epoch, cmd.Seq, "HIGH_RISK_TTL")
			for index := range hrEvents {
				hrEvents[index].HighRiskTTL = true
				if _, err := t.appendLedgerOnlyLocked(&hrEvents[index]); err != nil {
					return t.handleAuditUnavailableLocked(cmd, opts.Now, err, "high_risk_ttl audit")
				}
			}
			t.emitAlertLocked("high_risk_ttl", "high", "high-risk suppression TTL exceeds 86400s", opts.Now)
		}
		receipt, err := recordSuccess(cmd, "applied", "S1_APPLIED", ids, opts.Now)
		if err != nil {
			return t.handleAuditUnavailableLocked(cmd, opts.Now, err, "suppress")
		}
		for _, entry := range candidates {
			key := FlowKey{SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple}
			t.entries[entry.SuppressionID] = append(t.entries[entry.SuppressionID], entry)
			t.byFlow[key] = entry.SuppressionID
		}
		ack := Ack{
			Schema: SchemaAckV1, RequestID: cmd.RequestID, Disposition: "applied",
			OutcomeCode: "S1_APPLIED", Epoch: cmd.Epoch, Seq: cmd.Seq,
			ActiveEntries: t.activeCountLocked(), AppliedAt: formatAppliedAt(opts.Now), AuditReceipt: receipt,
			RejectionReason: nil, FailOpenCleared: false,
		}
		t.guard.RecordApplied(cmd.RequestID, cmd.Epoch, cmd.Seq, cmd.DigestSHA256, ack)
		t.markSuccessfulApplyLocked(cmd, opts.Now)
		t.checkSuppressAlertsLocked(cmd, opts.Now)
		return ack

	default:
		return business("SUP_OP_INVALID", "unsupported op")
	}
}

func (t *Table) markSuccessfulApplyLocked(_ *Command, _ time.Time) {
	t.consecutiveSignatureFails = 0
	t.consecutiveReplayFails = 0
	if !t.controlDisconnectedSince.IsZero() {
		t.controlDisconnectedSince = time.Time{}
		t.controlDisconnectAlerted = false
	}
}

func (t *Table) checkSuppressAlertsLocked(cmd *Command, now time.Time) {
	if cmd != nil && len(cmd.Rules) > 0 {
		host := cmd.Rules[0].Tuple.SrcIP
		if host != "" {
			t.suppressCountsByHost[host]++
			if t.suppressCountsByHost[host] == 3 {
				t.emitAlertLocked("repeated_suppression", "high", "repeated suppression commands from host "+host, now)
			}
		}
	}
	if t.maxEntries > 0 {
		active := t.activeCountLocked()
		if active*100 >= t.maxEntries*t.alertNearCapacityPercent {
			// Emit at the crossing point so one alert marks the watermark entry.
			previousBelow := active - 1
			if previousBelow < 0 || previousBelow*100 < t.maxEntries*t.alertNearCapacityPercent {
				t.emitAlertLocked("table_near_capacity", "high", fmt.Sprintf("suppression table near capacity: %d/%d", active, t.maxEntries), now)
			}
		}
	}
}

func SecurityOutcomeMust(event string) Outcome {
	outcome, ok := SecurityOutcome(event)
	if !ok {
		panic("unknown security event " + event)
	}
	return outcome
}

func formatAppliedAt(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05Z")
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
			probeID := cmd.Scope.ProbeID
			if probeID == "" {
				probeID = t.scope.ProbeID
			}
			iface := cmd.Scope.Iface
			if iface == "" {
				iface = t.scope.Iface
			}
			candidates = append(candidates, &Entry{
				SuppressionID:         rule.SuppressionID,
				Unit:                  rule.Unit,
				SID:                   member.SID,
				Rev:                   member.Rev,
				RuleGroupID:           rule.RuleGroupID,
				RuleGroupSHA256:       rule.RuleGroupSHA256,
				Tuple:                 rule.Tuple,
				State:                 "active",
				ReasonCode:            cmd.ReasonCode,
				Epoch:                 cmd.Epoch,
				Seq:                   cmd.Seq,
				MonoDeadline:          deadline,
				ProbeID:               probeID,
				Iface:                 iface,
				RequestID:             cmd.RequestID,
				AnalysisConclusionRef: cmd.AnalysisConclusionRef,
				TTLSeconds:            cmd.TTLSeconds,
				KeyID:                 cmd.KeyID,
				RulesetSHA256:         cmd.RulesetSHA256,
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
	EventTime       string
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
		now = t.nowLocked()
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
	if offer.State == "writer_error" {
		result.Capture = &CaptureBlock{PcapState: "capture_failed", ReasonCode: offer.ErrorReasonCode}
		result.NewPcap = false
		result.EvidenceBucket = "evidence_failed"
		return result
	}
	if offer.State == "protected_rule" || t.ruleset.IsProtected(offer.SID, offer.Rev) {
		result.Capture = &CaptureBlock{PcapState: "captured"}
		result.NewPcap = true
		result.EvidenceBucket = "evidence_captured"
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
	if t.hasOtherSuppressedRuleLocked(offer.SID, offer.Rev, offer.Tuple) {
		t.emitAlertLocked("other_rule_on_suppressed_tuple", "high",
			"high-risk other rule alert on a tuple with an active suppression entry", now)
	}
	return result
}

func (t *Table) hasOtherSuppressedRuleLocked(sid, rev uint32, tuple Tuple) bool {
	for _, list := range t.entries {
		for _, entry := range list {
			if entry.State != "active" || entry.Tuple != tuple {
				continue
			}
			if entry.SID != sid || entry.Rev != rev {
				return true
			}
		}
	}
	return false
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

func (t *Table) lazyExpireLocked(monoNow int64, now time.Time) int {
	var expired []*Entry
	for _, list := range t.entries {
		for _, entry := range list {
			if entry.State == "active" && entry.MonoDeadline > 0 && monoNow >= entry.MonoDeadline {
				expired = append(expired, entry)
			}
		}
	}
	for _, entry := range expired {
		t.expireEntryLocked(entry, now)
	}
	return len(expired)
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
		event := t.makeEntryAuditEventLocked(entry, now, "expired", "expired")
		if _, err := t.persistNonControlAuditLocked(&event, now); err != nil {
			// persistNonControlAuditLocked already applied the non-command
			// fail-open contract (clear + counters + alert).
			return
		}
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
