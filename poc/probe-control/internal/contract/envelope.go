package contract

import (
	"sort"
	"time"
)

type DesiredState struct {
	Schema              string
	ProbeID             string
	StateRevision       int64
	GeneratedAt         time.Time
	Actor               Actor
	ChangeReasonCode    string
	Records             []Command
	RecordCount         int64
	RecordsDigestSHA256 string
	RecordsChangeMD5    string
	Signature           Signature
	raw                 Value
}

func (d DesiredState) Value() Value { return d.raw.Clone() }

func (d DesiredState) WithoutSignature() Value {
	return d.raw.WithoutKeys("signature")
}

func (d DesiredState) VerifySignature(keys Keyring, now time.Time) *ValidationError {
	return keys.VerifySignature(d.Signature, DOMAIN_ENVELOPE_SIGN, d.WithoutSignature(), d.GeneratedAt, now, true)
}

func extractEnvelopeSignature(v Value) (Signature, time.Time, *ValidationError) {
	if v.Kind() != KindObject {
		return Signature{}, time.Time{}, fail(ERR_SCHEMA, "envelope")
	}
	sigVal, ok := v.Lookup("signature")
	if !ok {
		return Signature{}, time.Time{}, fail(ERR_SCHEMA, "envelope.signature")
	}
	sig, err := parseSignatureValue(sigVal, "envelope.signature")
	if err != nil {
		return Signature{}, time.Time{}, err
	}
	genVal, ok := v.Lookup("generated_at")
	if !ok {
		return Signature{}, time.Time{}, fail(ERR_SCHEMA, "envelope.generated_at")
	}
	genText, ok := genVal.String()
	if !ok {
		return Signature{}, time.Time{}, fail(ERR_SCHEMA, "envelope.generated_at")
	}
	generated, err := parseUTC(genText, "envelope.generated_at")
	if err != nil {
		return Signature{}, time.Time{}, err
	}
	return sig, generated, nil
}

func ParseDesiredStateValue(v Value) (DesiredState, *ValidationError) {
	fields, err := exactObject(v, "envelope", []string{
		"schema", "probe_id", "state_revision", "generated_at", "actor", "change_reason_code",
		"records", "record_count", "records_digest_sha256", "records_change_md5", "signature",
	})
	if err != nil {
		return DesiredState{}, err
	}
	if err := requireSchema(fields, SchemaEnvelope, "envelope"); err != nil {
		return DesiredState{}, err
	}
	probeID, err := stringField(fields, "probe_id", "envelope")
	if err != nil || !isProbeID(probeID) {
		return DesiredState{}, fail(ERR_SCHEMA, "envelope.probe_id")
	}
	stateRevision, err := intField(fields, "state_revision", "envelope")
	if err != nil || stateRevision < 0 {
		return DesiredState{}, fail(ERR_SCHEMA, "envelope.state_revision")
	}
	generatedText, err := stringField(fields, "generated_at", "envelope")
	if err != nil {
		return DesiredState{}, err
	}
	generated, err := parseUTC(generatedText, "envelope.generated_at")
	if err != nil {
		return DesiredState{}, err
	}
	actor, err := parseActorValue(fields["actor"], "envelope.actor")
	if err != nil {
		return DesiredState{}, err
	}
	reason, err := stringField(fields, "change_reason_code", "envelope")
	if err != nil {
		return DesiredState{}, err
	}
	if _, ok := envelopeReasonCodes[reason]; !ok {
		return DesiredState{}, fail(ERR_REASON_INVALID, "envelope.change_reason_code")
	}
	recordVals, err := arrayField(fields, "records", "envelope")
	if err != nil {
		return DesiredState{}, err
	}
	if len(recordVals) > 1024 {
		return DesiredState{}, fail(ERR_LIMIT, "envelope.records")
	}
	records := make([]Command, 0, len(recordVals))
	seenIDs := make(map[string]struct{}, len(recordVals))
	for i, raw := range recordVals {
		c, err := ParseCommandValue(raw)
		if err != nil {
			return DesiredState{}, err
		}
		if i > 0 && records[i-1].Revision >= c.Revision {
			return DesiredState{}, fail(ERR_SCHEMA, "envelope.records")
		}
		if _, dup := seenIDs[c.CommandID]; dup {
			return DesiredState{}, fail(ERR_DUPLICATE_CONFLICT, "envelope.records.command_id")
		}
		seenIDs[c.CommandID] = struct{}{}
		if c.Revision > stateRevision {
			return DesiredState{}, fail(ERR_SCHEMA, "envelope.state_revision")
		}
		records = append(records, c)
	}
	recordCount, err := intField(fields, "record_count", "envelope")
	if err != nil || recordCount != int64(len(records)) {
		return DesiredState{}, fail(ERR_SCHEMA, "envelope.record_count")
	}
	sha, md5Text, _, hashErr := ComputeRecordsDigest(records)
	if hashErr != nil {
		return DesiredState{}, hashErr
	}
	wantSHA, err := stringField(fields, "records_digest_sha256", "envelope")
	if err != nil {
		return DesiredState{}, err
	}
	if !constantHexEqual(wantSHA, sha) {
		return DesiredState{}, fail(ERR_CONTENT_SHA256_MISMATCH, "envelope.records_digest_sha256")
	}
	wantMD5, err := stringField(fields, "records_change_md5", "envelope")
	if err != nil {
		return DesiredState{}, err
	}
	if !constantHexEqual(wantMD5, md5Text) {
		return DesiredState{}, fail(ERR_CONTENT_MD5_MISMATCH, "envelope.records_change_md5")
	}
	sig, err := parseSignatureValue(fields["signature"], "envelope.signature")
	if err != nil {
		return DesiredState{}, err
	}
	return DesiredState{
		Schema: SchemaEnvelope, ProbeID: probeID, StateRevision: stateRevision,
		GeneratedAt: generated, Actor: actor, ChangeReasonCode: reason,
		Records: records, RecordCount: recordCount,
		RecordsDigestSHA256: wantSHA, RecordsChangeMD5: wantMD5,
		Signature: sig, raw: v.Clone(),
	}, nil
}

type SnapshotAction string

const (
	SnapshotAccepted          SnapshotAction = "ACCEPT"
	SnapshotRetrySameRevision SnapshotAction = "ACCEPT_RETRY_SAME_REVISION"
	SnapshotDuplicateNoop     SnapshotAction = "DUPLICATE_NOOP"
	SnapshotExplicitClear     SnapshotAction = "EXPLICIT_CLEAR"
)

// RecordSignatureMode identifies which frozen v1.5 signature path admitted a
// record. New records and higher revisions must use an active/retiring key;
// only an exactly unchanged carry-forward may be re-verified with a retained
// historical public key after that key has been retired or revoked.
type RecordSignatureMode string

const (
	RecordSignatureNew          RecordSignatureMode = "new_record"
	RecordSignatureCarryForward RecordSignatureMode = "historical_carry_forward"
)

// ValidateRecordSignaturePolicy applies only the frozen key and carry-forward
// policy. Callers that accept a new or updated record must also call
// Command.CheckNewAcceptanceWindow (ValidateRecordAcceptance does both).
//
// Schema, canonical hashes, and the envelope signature are prerequisites. The
// function deliberately does not inspect prior type/params or snapshot scope;
// those business checks happen in EvaluateDesiredStateValue after signature
// classification, in the order required by the contract.
func ValidateRecordSignaturePolicy(c Command, history History, localStateRevision int64, keys Keyring, now time.Time) (RecordSignatureMode, *ValidationError) {
	hist, known := history.Lookup(c.CommandID)
	if !known {
		if err := c.VerifyNewRecordSignature(keys, now); err != nil {
			return "", err
		}
		if c.Revision <= localStateRevision {
			return "", fail(ERR_REVISION_ROLLBACK, "record.revision")
		}
		return RecordSignatureNew, nil
	}

	switch {
	case c.Revision < hist.HighestRevision:
		return "", fail(ERR_REVISION_ROLLBACK, "record.revision")
	case c.Revision == hist.HighestRevision:
		recordSHA, err := c.RecordSHA256()
		if err != nil {
			return "", err
		}
		if !constantHexEqual(recordSHA, hist.RecordSHA256) ||
			!constantHexEqual(c.SignatureSHA256(), hist.SignatureSHA256) ||
			!constantHexEqual(c.ContentSHA256, hist.ContentSHA256) ||
			!constantHexEqual(c.NonceSHA256(), hist.NonceSHA256) {
			return "", fail(ERR_REVISION_SAME_DIFF_CONTENT, "record")
		}
		if err := c.VerifyHistoricalSignature(keys); err != nil {
			if err.Code == ERR_UNKNOWN_KEY_ID {
				return "", fail(ERR_HISTORY_MISMATCH, "record.signature.key_id")
			}
			return "", err
		}
		return RecordSignatureCarryForward, nil
	default:
		if err := c.VerifyNewRecordSignature(keys, now); err != nil {
			return "", err
		}
		if c.Revision <= localStateRevision {
			return "", fail(ERR_REVISION_ROLLBACK, "record.revision")
		}
		if hist.TerminalStatus == TerminalTombstoned {
			return "", fail(ERR_TOMBSTONE_RESURRECTION, "record.tombstone")
		}
		if hist.TerminalStatus == TerminalCleared {
			return "", fail(ERR_COMMAND_ID_REUSE, "record.command_id")
		}
		return RecordSignatureNew, nil
	}
}

// ValidateRecordAcceptance applies both the dual-path signature policy and
// the acceptance time window for new/updated records. Unchanged
// carry-forward records intentionally skip the current time window.
func ValidateRecordAcceptance(c Command, history History, localStateRevision int64, keys Keyring, now time.Time) (RecordSignatureMode, *ValidationError) {
	mode, err := ValidateRecordSignaturePolicy(c, history, localStateRevision, keys, now)
	if err != nil {
		return "", err
	}
	if mode == RecordSignatureNew {
		if err := c.CheckNewAcceptanceWindow(now); err != nil {
			return "", err
		}
	}
	return mode, nil
}

type SnapshotContext struct {
	ProbeID                  string
	Iface                    string
	IdentityEpoch            string
	Keyring                  Keyring
	History                  History
	PriorRecords             map[string]Command
	LocalStateRevision       int64
	LocalRecordsDigestSHA256 string
	Applied                  bool
	Now                      time.Time
}

type RuleEvent struct {
	Type            string
	CommandID       string
	TargetCommandID string
	SuppressionID   string
	ReasonCode      string
}

type SnapshotResult struct {
	Action              SnapshotAction
	StateRevision       int64
	RecordsDigestSHA256 string
	RecordsChangeMD5    string
	RecordCount         int
	NewHistory          History
	ActiveStops         []Command
	ActiveRuleCount     int
	RuleEvents          []RuleEvent
	ExplicitClear       bool
}

func EvaluateDesiredState(raw []byte, ctx SnapshotContext) (DesiredState, SnapshotResult, *ValidationError) {
	v, err := ParseStrictJSON(raw, DefaultParseLimits)
	if err != nil {
		return DesiredState{}, SnapshotResult{}, err
	}
	// Network signature is checked before business semantics and before record parsing.
	sig, generated, err := extractEnvelopeSignature(v)
	if err != nil {
		return DesiredState{}, SnapshotResult{}, err
	}
	if err := ctx.Keyring.VerifySignature(sig, DOMAIN_ENVELOPE_SIGN, v.WithoutKeys("signature"), generated, ctx.Now, true); err != nil {
		return DesiredState{}, SnapshotResult{}, err
	}
	env, err := ParseDesiredStateValue(v)
	if err != nil {
		return DesiredState{}, SnapshotResult{}, err
	}
	result, err := EvaluateDesiredStateValue(env, ctx)
	if err != nil {
		return DesiredState{}, SnapshotResult{}, err
	}
	return env, result, nil
}

// EvaluateDesiredStateValue replays an already-parsed envelope against the
// local snapshot. DANGER: it does NOT verify the envelope signature and must
// never be used as an acceptance gate on its own. Production callers must use
// EvaluateDesiredState (raw bytes, which verifies DOMAIN_ENVELOPE_SIGN first)
// or they must call DesiredState.VerifySignature before this function. The
// value-level split exists only so already-verified envelopes can be replayed
// in tests and in post-verification code paths.
func EvaluateDesiredStateValue(env DesiredState, ctx SnapshotContext) (SnapshotResult, *ValidationError) {
	if ctx.ProbeID != "" && env.ProbeID != ctx.ProbeID {
		return SnapshotResult{}, fail(ERR_PROBE_MISMATCH, "envelope.probe_id")
	}
	if ctx.ProbeID != "" && ctx.History.ProbeID != "" && ctx.History.ProbeID != ctx.ProbeID {
		return SnapshotResult{}, fail(ERR_PROBE_MISMATCH, "history.probe_id")
	}
	if ctx.IdentityEpoch != "" && ctx.History.IdentityEpoch != "" && ctx.History.IdentityEpoch != ctx.IdentityEpoch {
		return SnapshotResult{}, fail(ERR_PROBE_MISMATCH, "history.identity_epoch")
	}
	if env.StateRevision < ctx.LocalStateRevision {
		return SnapshotResult{}, fail(ERR_REVISION_ROLLBACK, "envelope.state_revision")
	}
	historyEntries := make(map[string]HistoryEntry, len(ctx.History.Entries))
	for _, e := range ctx.History.Entries {
		historyEntries[e.CommandID] = e
	}
	priorRecords := make(map[string]Command, len(ctx.PriorRecords))
	for id, c := range ctx.PriorRecords {
		priorRecords[id] = c
		if _, known := historyEntries[id]; !known {
			return SnapshotResult{}, fail(ERR_HISTORY_MISMATCH, "prior_records.command_id")
		}
	}

	// Limits are checked before record signature work. A full records array may
	// still carry higher revisions of known ids or perform a legal explicit
	// clear; only introducing a new command_id is forbidden.
	newIDs := make(map[string]struct{})
	for _, c := range env.Records {
		if _, known := historyEntries[c.CommandID]; !known {
			newIDs[c.CommandID] = struct{}{}
		}
	}
	if len(historyEntries)+len(newIDs) > 8192 {
		return SnapshotResult{}, fail(ERR_HISTORY_FULL, "history.entries")
	}
	if len(env.Records) == 1024 && len(newIDs) != 0 {
		return SnapshotResult{}, fail(ERR_LIMIT, "envelope.records")
	}

	// Signature classification is completed before scope and history business
	// semantics. This preserves the contract's key-error precedence and lets a
	// retired/revoked key prove only an exactly unchanged carry-forward.
	modes := make(map[string]RecordSignatureMode, len(env.Records))
	for _, c := range env.Records {
		mode, err := ValidateRecordAcceptance(c, ctx.History, ctx.LocalStateRevision, ctx.Keyring, ctx.Now)
		if err != nil {
			return SnapshotResult{}, err
		}
		modes[c.CommandID] = mode
	}

	recordsByID := make(map[string]Command, len(env.Records))
	inputSeen := make(map[string]struct{}, len(env.Records))
	nonceSeen := make(map[string]string, len(historyEntries)+len(env.Records))
	for id, e := range historyEntries {
		nonceSeen[e.NonceSHA256] = id
	}
	for _, c := range env.Records {
		if ctx.ProbeID != "" && c.ProbeID != ctx.ProbeID {
			return SnapshotResult{}, fail(ERR_PROBE_MISMATCH, "record.probe_id")
		}
		if ctx.Iface != "" && c.Iface != ctx.Iface {
			return SnapshotResult{}, fail(ERR_IFACE_MISMATCH, "record.iface")
		}
		if _, dup := inputSeen[c.CommandID]; dup {
			return SnapshotResult{}, fail(ERR_DUPLICATE_CONFLICT, "record.command_id")
		}
		inputSeen[c.CommandID] = struct{}{}
		nonceSHA := c.NonceSHA256()
		if owner, exists := nonceSeen[nonceSHA]; exists && owner != c.CommandID {
			return SnapshotResult{}, fail(ERR_NONCE_REPLAY, "record.nonce")
		}
		nonceSeen[nonceSHA] = c.CommandID
		recordsByID[c.CommandID] = c
	}

	hasNonClearedHistory := false
	for _, e := range historyEntries {
		if e.TerminalStatus != TerminalCleared {
			hasNonClearedHistory = true
			break
		}
	}
	explicitClear := len(env.Records) == 0 && hasNonClearedHistory
	if explicitClear && env.ChangeReasonCode != R_S1_ADMIN_CLEAR {
		return SnapshotResult{}, fail(ERR_REASON_INVALID, "envelope.change_reason_code")
	}
	if !explicitClear {
		for _, e := range historyEntries {
			if e.TerminalStatus == TerminalCleared {
				continue
			}
			if _, ok := inputSeen[e.CommandID]; !ok {
				return SnapshotResult{}, fail(ERR_RECORD_DISAPPEARED, "envelope.records")
			}
		}
	}

	// A suppression_id identifies one stop record. Reusing it on a different
	// command_id is an immutable identity conflict.
	stopOwner := make(map[string]string)
	for id, c := range recordsByID {
		if c.Type == StopRecording && c.Params.Stop != nil {
			s := c.Params.Stop.SuppressionID
			if owner, ok := stopOwner[s]; ok && owner != id {
				return SnapshotResult{}, fail(ERR_DUPLICATE_CONFLICT, "record.params.suppression_id")
			}
			stopOwner[s] = id
		}
	}

	// Higher revisions must remain the same logical record. The prior full
	// record is only allowed to serve that proof after matching the anchored
	// history digest; otherwise fail closed instead of accepting a guessed
	// replacement.
	for _, c := range env.Records {
		hist, known := historyEntries[c.CommandID]
		if !known || c.Revision == hist.HighestRevision {
			continue
		}
		prior, ok := priorRecords[c.CommandID]
		if !ok {
			return SnapshotResult{}, fail(ERR_HISTORY_MISMATCH, "prior_record")
		}
		priorSHA, err := prior.RecordSHA256()
		if err != nil {
			return SnapshotResult{}, err
		}
		if prior.CommandID != c.CommandID || prior.Revision != hist.HighestRevision ||
			!constantHexEqual(priorSHA, hist.RecordSHA256) ||
			!constantHexEqual(prior.SignatureSHA256(), hist.SignatureSHA256) ||
			!constantHexEqual(prior.ContentSHA256, hist.ContentSHA256) ||
			!constantHexEqual(prior.NonceSHA256(), hist.NonceSHA256) {
			return SnapshotResult{}, fail(ERR_HISTORY_MISMATCH, "prior_record")
		}
		if prior.Type != c.Type {
			return SnapshotResult{}, fail(ERR_SCHEMA, "record.type")
		}
		if prior.Tombstone {
			return SnapshotResult{}, fail(ERR_TOMBSTONE_RESURRECTION, "record.tombstone")
		}
		if c.Tombstone && !c.ParamsEqual(prior) {
			return SnapshotResult{}, fail(ERR_TOMBSTONE_RESURRECTION, "record.params")
		}
		if hist.TerminalStatus == TerminalReleased && (!c.Tombstone || !c.ParamsEqual(prior)) {
			return SnapshotResult{}, fail(ERR_TOMBSTONE_RESURRECTION, "record.tombstone")
		}
		if c.Type == StopRecording && !c.ParamsEqual(prior) {
			return SnapshotResult{}, fail(ERR_SCHEMA, "record.params")
		}
	}

	sameRevision := env.StateRevision == ctx.LocalStateRevision

	if sameRevision {
		if ctx.LocalRecordsDigestSHA256 == "" || env.RecordsDigestSHA256 != ctx.LocalRecordsDigestSHA256 {
			return SnapshotResult{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "envelope.records_digest_sha256")
		}
		if ctx.Applied {
			return SnapshotResult{
				Action: SnapshotDuplicateNoop, StateRevision: env.StateRevision,
				RecordsDigestSHA256: env.RecordsDigestSHA256, RecordsChangeMD5: env.RecordsChangeMD5,
				RecordCount: len(env.Records),
			}, nil
		}
	}

	if explicitClear {
		if env.StateRevision <= ctx.LocalStateRevision {
			return SnapshotResult{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "envelope.state_revision")
		}
		for id := range historyEntries {
			historyEntries[id] = withHistoryTerminalStatus(historyEntries[id], TerminalCleared)
		}
		newEntries := make([]HistoryEntry, 0, len(historyEntries))
		for _, e := range historyEntries {
			newEntries = append(newEntries, e)
		}
		sortHistoryEntries(newEntries)
		newHistory := History{
			Schema: SchemaHistory, ProbeID: ctx.History.ProbeID, IdentityEpoch: ctx.History.IdentityEpoch,
			UpdatedAt: env.GeneratedAt, Entries: newEntries,
		}
		return SnapshotResult{
			Action: SnapshotExplicitClear, StateRevision: env.StateRevision,
			RecordsDigestSHA256: env.RecordsDigestSHA256, RecordsChangeMD5: env.RecordsChangeMD5,
			RecordCount: 0, NewHistory: newHistory, ExplicitClear: true,
			RuleEvents: []RuleEvent{{Type: "EXPLICIT_CLEAR", ReasonCode: R_S1_ADMIN_CLEAR}},
		}, nil
	}

	// Validate release targets before replaying lifecycle events. A target
	// known only in history may have been cleared; that is an idempotent no-op.
	// A target present in the snapshot must be a matching stop.
	for _, c := range env.Records {
		if c.Type != ReleaseRecording || c.Tombstone || c.Params.Release == nil {
			continue
		}
		targetID := c.Params.Release.TargetCommandID
		if target, present := recordsByID[targetID]; present {
			if target.Type != StopRecording || target.Params.Stop == nil {
				return SnapshotResult{}, fail(ERR_RELEASE_TARGET_MISMATCH, "record.params.target_command_id")
			}
			if target.Params.Stop.SuppressionID != c.Params.Release.SuppressionID {
				return SnapshotResult{}, fail(ERR_RELEASE_TARGET_MISMATCH, "record.params.suppression_id")
			}
		}
	}

	statuses := make(map[string]TerminalStatus, len(historyEntries)+len(env.Records))
	for id, e := range historyEntries {
		statuses[id] = e.TerminalStatus
	}
	var events []RuleEvent
	for _, c := range env.Records {
		if modes[c.CommandID] == RecordSignatureCarryForward {
			continue
		}
		status := TerminalActive
		if c.Tombstone {
			status = TerminalTombstoned
		}
		historyEntries[c.CommandID] = HistoryEntryForCommand(c, status)
		statuses[c.CommandID] = status

		if c.Tombstone {
			if c.Type == StopRecording && c.Params.Stop != nil {
				events = append(events, RuleEvent{
					Type: "RULE_TOMBSTONED", CommandID: c.CommandID,
					SuppressionID: c.Params.Stop.SuppressionID,
				})
			}
			continue
		}
		if c.Type != ReleaseRecording || c.Params.Release == nil {
			continue
		}

		targetID := c.Params.Release.TargetCommandID
		_, targetInSnapshot := recordsByID[targetID]
		targetHist, targetKnown := historyEntries[targetID]
		if !targetInSnapshot && !targetKnown {
			events = append(events, RuleEvent{
				Type: "RELEASE_UNKNOWN_TARGET_NOOP", CommandID: c.CommandID,
				TargetCommandID: targetID, SuppressionID: c.Params.Release.SuppressionID,
				ReasonCode: c.ReasonCode,
			})
			continue
		}
		if !targetInSnapshot && targetKnown && targetHist.TerminalStatus == TerminalCleared {
			events = append(events, RuleEvent{
				Type: "RELEASE_NOOP", CommandID: c.CommandID, TargetCommandID: targetID,
				SuppressionID: c.Params.Release.SuppressionID, ReasonCode: c.ReasonCode,
			})
			continue
		}
		if statuses[targetID] == TerminalActive {
			statuses[targetID] = TerminalReleased
			historyEntries[targetID] = withHistoryTerminalStatus(historyEntries[targetID], TerminalReleased)
			events = append(events, RuleEvent{
				Type: "RULE_RELEASED", CommandID: c.CommandID, TargetCommandID: targetID,
				SuppressionID: c.Params.Release.SuppressionID, ReasonCode: c.ReasonCode,
			})
		} else {
			events = append(events, RuleEvent{
				Type: "RELEASE_NOOP", CommandID: c.CommandID, TargetCommandID: targetID,
				SuppressionID: c.Params.Release.SuppressionID, ReasonCode: c.ReasonCode,
			})
		}
	}

	newEntries := make([]HistoryEntry, 0, len(historyEntries))
	for _, e := range historyEntries {
		newEntries = append(newEntries, e)
	}
	sortHistoryEntries(newEntries)
	newHistory := History{
		Schema: SchemaHistory, ProbeID: ctx.History.ProbeID, IdentityEpoch: ctx.History.IdentityEpoch,
		UpdatedAt: env.GeneratedAt, Entries: newEntries,
	}

	var active []Command
	for _, c := range env.Records {
		if c.Type != StopRecording || c.Tombstone || c.Params.Stop == nil {
			continue
		}
		if statuses[c.CommandID] != TerminalActive {
			continue
		}
		if c.IsActiveAt(ctx.Now) {
			active = append(active, c)
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Params.Stop.SuppressionID == active[j].Params.Stop.SuppressionID {
			return active[i].CommandID < active[j].CommandID
		}
		return active[i].Params.Stop.SuppressionID < active[j].Params.Stop.SuppressionID
	})
	action := SnapshotAccepted
	if sameRevision {
		action = SnapshotRetrySameRevision
	}
	return SnapshotResult{
		Action: action, StateRevision: env.StateRevision,
		RecordsDigestSHA256: env.RecordsDigestSHA256, RecordsChangeMD5: env.RecordsChangeMD5,
		RecordCount: len(env.Records), NewHistory: newHistory, ActiveStops: active,
		ActiveRuleCount: len(active), RuleEvents: events,
	}, nil
}

func withHistoryTerminalStatus(e HistoryEntry, status TerminalStatus) HistoryEntry {
	e.TerminalStatus = status
	e.raw = withTerminalStatus(e.raw, status)
	return e
}

func withTerminalStatus(v Value, status TerminalStatus) Value {
	if v.Kind() != KindObject {
		return v
	}
	return v.WithField("terminal_status", StringValue(string(status)))
}

func sortHistoryEntries(entries []HistoryEntry) {
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].CommandID < entries[j].CommandID })
}
