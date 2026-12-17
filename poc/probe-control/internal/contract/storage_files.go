package contract

import "time"

// StateFile is the protected, authoritative desired-state wrapper. The
// embedded platform-signed envelope is inert until the caller verifies its
// signature with the matching retained keyring entry.
type StateFile struct {
	Schema                       string
	ProbeID                      string
	IdentityEpoch                string
	ResetGeneration              int64
	AcceptedAt                   time.Time
	PlatformKeyID                string
	PlatformKeyFingerprintSHA256 string
	Envelope                     DesiredState
	PersistedAt                  time.Time
	AnchorMAC                    string
	raw                          Value
}

func (s StateFile) Value() Value            { return s.raw.Clone() }
func (s StateFile) WithoutAnchorMAC() Value { return s.raw.WithoutKeys("anchor_mac") }

func ParseStateFileValue(v Value, integrityKey []byte) (StateFile, *ValidationError) {
	fields, err := exactObject(v, "state_file", []string{
		"schema", "probe_id", "identity_epoch", "reset_generation", "accepted_at",
		"platform_key_id", "platform_key_fingerprint_sha256", "envelope",
		"persisted_at", "anchor_mac",
	})
	if err != nil {
		return StateFile{}, err
	}
	if err := requireSchema(fields, SchemaStateFile, "state_file"); err != nil {
		return StateFile{}, err
	}
	probeID, err := stringField(fields, "probe_id", "state_file")
	if err != nil || !isProbeID(probeID) {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "state_file")
	if err != nil || !isUUIDv4(epoch) {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.identity_epoch")
	}
	resetGeneration, err := intField(fields, "reset_generation", "state_file")
	if err != nil || resetGeneration < 0 {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.reset_generation")
	}
	acceptedText, err := stringField(fields, "accepted_at", "state_file")
	if err != nil {
		return StateFile{}, err
	}
	acceptedAt, err := parseUTC(acceptedText, "state_file.accepted_at")
	if err != nil {
		return StateFile{}, err
	}
	keyID, err := stringField(fields, "platform_key_id", "state_file")
	if err != nil || !isKeyID(keyID) {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.platform_key_id")
	}
	keyFingerprint, err := stringField(fields, "platform_key_fingerprint_sha256", "state_file")
	if err != nil || !isHex64(keyFingerprint) {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.platform_key_fingerprint_sha256")
	}
	envelope, err := ParseDesiredStateValue(fields["envelope"])
	if err != nil {
		return StateFile{}, err
	}
	if envelope.ProbeID != probeID {
		return StateFile{}, fail(ERR_PROBE_MISMATCH, "state_file.envelope.probe_id")
	}
	if envelope.Signature.KeyID != keyID {
		return StateFile{}, fail(ERR_SCHEMA, "state_file.platform_key_id")
	}
	persistedText, err := stringField(fields, "persisted_at", "state_file")
	if err != nil {
		return StateFile{}, err
	}
	persistedAt, err := parseUTC(persistedText, "state_file.persisted_at")
	if err != nil {
		return StateFile{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "state_file")
	if err != nil {
		return StateFile{}, err
	}
	return StateFile{
		Schema: SchemaStateFile, ProbeID: probeID, IdentityEpoch: epoch,
		ResetGeneration: resetGeneration, AcceptedAt: acceptedAt,
		PlatformKeyID: keyID, PlatformKeyFingerprintSHA256: keyFingerprint,
		Envelope: envelope, PersistedAt: persistedAt, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func ParseStateFile(data []byte, integrityKey []byte) (StateFile, *ValidationError) {
	if len(data) > 4*1024*1024 {
		return StateFile{}, fail(ERR_LIMIT, "state_file")
	}
	v, err := ParseStrictJSON(data, DefaultParseLimits)
	if err != nil {
		return StateFile{}, err
	}
	return ParseStateFileValue(v, integrityKey)
}

// BuildStateFileValue constructs and seals the authoritative wrapper. It
// rejects a probe/key-id mismatch rather than persisting a self-inconsistent
// file.
func BuildStateFileValue(s StateFile, integrityKey []byte) (StateFile, Value, *ValidationError) {
	if s.Envelope.Schema != SchemaEnvelope {
		return StateFile{}, Value{}, fail(ERR_SCHEMA, "state_file.envelope")
	}
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                          StringValue(SchemaStateFile),
		"probe_id":                        StringValue(s.ProbeID),
		"identity_epoch":                  StringValue(s.IdentityEpoch),
		"reset_generation":                IntValue(s.ResetGeneration),
		"accepted_at":                     StringValue(formatUTC(s.AcceptedAt)),
		"platform_key_id":                 StringValue(s.PlatformKeyID),
		"platform_key_fingerprint_sha256": StringValue(s.PlatformKeyFingerprintSHA256),
		"envelope":                        s.Envelope.Value(),
		"persisted_at":                    StringValue(formatUTC(s.PersistedAt)),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return StateFile{}, Value{}, err
	}
	parsed, err := ParseStateFileValue(raw, integrityKey)
	if err != nil {
		return StateFile{}, Value{}, err
	}
	return parsed, raw, nil
}

type AppliedFile struct {
	Schema              string
	ApplyID             string
	StateRevision       int64
	RecordsDigestSHA256 string
	RecordCount         int64
	ActiveRuleCount     int64
	AppliedAt           time.Time
	Component           string
	Result              string
	AnchorMAC           string
	raw                 Value
}

func (a AppliedFile) Value() Value            { return a.raw.Clone() }
func (a AppliedFile) WithoutAnchorMAC() Value { return a.raw.WithoutKeys("anchor_mac") }

func ParseAppliedFileValue(v Value, integrityKey []byte) (AppliedFile, *ValidationError) {
	fields, err := exactObject(v, "applied", []string{
		"schema", "apply_id", "state_revision", "records_digest_sha256", "record_count",
		"active_rule_count", "applied_at", "component", "result", "anchor_mac",
	})
	if err != nil {
		return AppliedFile{}, err
	}
	if err := requireSchema(fields, SchemaApplied, "applied"); err != nil {
		return AppliedFile{}, err
	}
	applyID, err := stringField(fields, "apply_id", "applied")
	if err != nil || !isUUIDv4(applyID) {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.apply_id")
	}
	revision, err := intField(fields, "state_revision", "applied")
	if err != nil || revision < 0 {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.state_revision")
	}
	digest, err := stringField(fields, "records_digest_sha256", "applied")
	if err != nil || !isHex64(digest) {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.records_digest_sha256")
	}
	recordCount, err := intField(fields, "record_count", "applied")
	if err != nil || recordCount < 0 || recordCount > 1024 {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.record_count")
	}
	activeRuleCount, err := intField(fields, "active_rule_count", "applied")
	if err != nil || activeRuleCount < 0 || activeRuleCount > recordCount {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.active_rule_count")
	}
	appliedText, err := stringField(fields, "applied_at", "applied")
	if err != nil {
		return AppliedFile{}, err
	}
	appliedAt, err := parseUTC(appliedText, "applied.applied_at")
	if err != nil {
		return AppliedFile{}, err
	}
	component, err := stringField(fields, "component", "applied")
	if err != nil || !isComponentName(component) {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.component")
	}
	result, err := stringField(fields, "result", "applied")
	if err != nil || result != ApplyResultApplied {
		return AppliedFile{}, fail(ERR_SCHEMA, "applied.result")
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "applied")
	if err != nil {
		return AppliedFile{}, err
	}
	return AppliedFile{
		Schema: SchemaApplied, ApplyID: applyID, StateRevision: revision,
		RecordsDigestSHA256: digest, RecordCount: recordCount,
		ActiveRuleCount: activeRuleCount, AppliedAt: appliedAt,
		Component: component, Result: result, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

const ApplyResultApplied = "APPLIED"

func BuildAppliedFileValue(a AppliedFile, integrityKey []byte) (AppliedFile, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                StringValue(SchemaApplied),
		"apply_id":              StringValue(a.ApplyID),
		"state_revision":        IntValue(a.StateRevision),
		"records_digest_sha256": StringValue(a.RecordsDigestSHA256),
		"record_count":          IntValue(a.RecordCount),
		"active_rule_count":     IntValue(a.ActiveRuleCount),
		"applied_at":            StringValue(formatUTC(a.AppliedAt)),
		"component":             StringValue(a.Component),
		"result":                StringValue(a.Result),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return AppliedFile{}, Value{}, err
	}
	parsed, err := ParseAppliedFileValue(raw, integrityKey)
	if err != nil {
		return AppliedFile{}, Value{}, err
	}
	return parsed, raw, nil
}

// OutboxFile binds the single current audit batch and retry metadata. Its
// batch fields are the same ones exported in audit-batch.v1 so a retry cannot
// silently change what the platform already accepted.
type OutboxFile struct {
	Schema                     string
	ProbeID                    string
	IdentityEpoch              string
	BatchID                    string
	FirstSeq                   int64
	LastSeq                    int64
	BatchDigestSHA256          string
	AppliedStateRevision       int64
	AppliedRecordsDigestSHA256 string
	AttemptCount               int64
	FirstAttemptAt             *time.Time
	LastAttemptAt              *time.Time
	NextAttemptAt              *time.Time
	LastErrorCode              *string
	AnchorMAC                  string
	raw                        Value
}

func (o OutboxFile) Value() Value            { return o.raw.Clone() }
func (o OutboxFile) WithoutAnchorMAC() Value { return o.raw.WithoutKeys("anchor_mac") }

func ParseOutboxFileValue(v Value, integrityKey []byte) (OutboxFile, *ValidationError) {
	fields, err := exactObject(v, "outbox", []string{
		"schema", "probe_id", "identity_epoch", "batch_id", "first_seq", "last_seq",
		"batch_digest_sha256", "applied_state_revision", "applied_records_digest_sha256",
		"attempt_count", "first_attempt_at", "last_attempt_at", "next_attempt_at",
		"last_error_code", "anchor_mac",
	})
	if err != nil {
		return OutboxFile{}, err
	}
	if err := requireSchema(fields, SchemaOutbox, "outbox"); err != nil {
		return OutboxFile{}, err
	}
	probeID, err := stringField(fields, "probe_id", "outbox")
	if err != nil || !isProbeID(probeID) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "outbox")
	if err != nil || !isUUIDv4(epoch) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.identity_epoch")
	}
	batchID, err := stringField(fields, "batch_id", "outbox")
	if err != nil || !isUUIDv4(batchID) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.batch_id")
	}
	first, err := intField(fields, "first_seq", "outbox")
	if err != nil || first < 1 {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.first_seq")
	}
	last, err := intField(fields, "last_seq", "outbox")
	if err != nil || last < first || last-first+1 > 256 {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.last_seq")
	}
	digest, err := stringField(fields, "batch_digest_sha256", "outbox")
	if err != nil || !isHex64(digest) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.batch_digest_sha256")
	}
	appliedRev, err := intField(fields, "applied_state_revision", "outbox")
	if err != nil || appliedRev < 0 {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.applied_state_revision")
	}
	appliedDigest, err := stringField(fields, "applied_records_digest_sha256", "outbox")
	if err != nil || !isHex64(appliedDigest) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.applied_records_digest_sha256")
	}
	attempts, err := intField(fields, "attempt_count", "outbox")
	if err != nil || attempts < 0 {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.attempt_count")
	}
	firstAttempt, err := nullableUTCField(fields, "first_attempt_at", "outbox")
	if err != nil {
		return OutboxFile{}, err
	}
	lastAttempt, err := nullableUTCField(fields, "last_attempt_at", "outbox")
	if err != nil {
		return OutboxFile{}, err
	}
	nextAttempt, err := nullableUTCField(fields, "next_attempt_at", "outbox")
	if err != nil {
		return OutboxFile{}, err
	}
	if attempts == 0 {
		if firstAttempt != nil || lastAttempt != nil || nextAttempt != nil {
			return OutboxFile{}, fail(ERR_SCHEMA, "outbox.attempts")
		}
	} else if firstAttempt == nil || lastAttempt == nil {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.attempts")
	} else if lastAttempt.Before(*firstAttempt) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.last_attempt_at")
	}
	lastError, err := nullableStringField(fields, "last_error_code", "outbox")
	if err != nil || (lastError != nil && !isFrozenErrorCode(*lastError)) {
		return OutboxFile{}, fail(ERR_SCHEMA, "outbox.last_error_code")
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "outbox")
	if err != nil {
		return OutboxFile{}, err
	}
	return OutboxFile{
		Schema: SchemaOutbox, ProbeID: probeID, IdentityEpoch: epoch, BatchID: batchID,
		FirstSeq: first, LastSeq: last, BatchDigestSHA256: digest,
		AppliedStateRevision: appliedRev, AppliedRecordsDigestSHA256: appliedDigest,
		AttemptCount: attempts, FirstAttemptAt: firstAttempt, LastAttemptAt: lastAttempt,
		NextAttemptAt: nextAttempt, LastErrorCode: lastError, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func BuildOutboxFileValue(o OutboxFile, integrityKey []byte) (OutboxFile, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                        StringValue(SchemaOutbox),
		"probe_id":                      StringValue(o.ProbeID),
		"identity_epoch":                StringValue(o.IdentityEpoch),
		"batch_id":                      StringValue(o.BatchID),
		"first_seq":                     IntValue(o.FirstSeq),
		"last_seq":                      IntValue(o.LastSeq),
		"batch_digest_sha256":           StringValue(o.BatchDigestSHA256),
		"applied_state_revision":        IntValue(o.AppliedStateRevision),
		"applied_records_digest_sha256": StringValue(o.AppliedRecordsDigestSHA256),
		"attempt_count":                 IntValue(o.AttemptCount),
		"first_attempt_at":              nullableTimeValue(o.FirstAttemptAt),
		"last_attempt_at":               nullableTimeValue(o.LastAttemptAt),
		"next_attempt_at":               nullableTimeValue(o.NextAttemptAt),
		"last_error_code":               nullableStringValue(o.LastErrorCode),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return OutboxFile{}, Value{}, err
	}
	parsed, err := ParseOutboxFileValue(raw, integrityKey)
	if err != nil {
		return OutboxFile{}, Value{}, err
	}
	return parsed, raw, nil
}

type QuarantineFile struct {
	Schema                string
	ProbeID               string
	IdentityEpoch         string
	BatchID               string
	BatchDigestSHA256     string
	FirstSeq              int64
	LastSeq               int64
	ReasonCode            string
	AckSeq                int64
	AckFieldsDigestSHA256 string
	QuarantinedAt         time.Time
	AnchorMAC             string
	raw                   Value
}

func (q QuarantineFile) Value() Value            { return q.raw.Clone() }
func (q QuarantineFile) WithoutAnchorMAC() Value { return q.raw.WithoutKeys("anchor_mac") }

func ParseQuarantineFileValue(v Value, integrityKey []byte) (QuarantineFile, *ValidationError) {
	fields, err := exactObject(v, "quarantine", []string{
		"schema", "probe_id", "identity_epoch", "batch_id", "batch_digest_sha256",
		"first_seq", "last_seq", "reason_code", "ack_seq", "ack_fields_digest_sha256",
		"quarantined_at", "anchor_mac",
	})
	if err != nil {
		return QuarantineFile{}, err
	}
	if err := requireSchema(fields, SchemaQuarantine, "quarantine"); err != nil {
		return QuarantineFile{}, err
	}
	probeID, err := stringField(fields, "probe_id", "quarantine")
	if err != nil || !isProbeID(probeID) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "quarantine")
	if err != nil || !isUUIDv4(epoch) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.identity_epoch")
	}
	batchID, err := stringField(fields, "batch_id", "quarantine")
	if err != nil || !isUUIDv4(batchID) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.batch_id")
	}
	batchDigest, err := stringField(fields, "batch_digest_sha256", "quarantine")
	if err != nil || !isHex64(batchDigest) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.batch_digest_sha256")
	}
	first, err := intField(fields, "first_seq", "quarantine")
	if err != nil || first < 1 {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.first_seq")
	}
	last, err := intField(fields, "last_seq", "quarantine")
	if err != nil || last < first || last-first+1 > 256 {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.last_seq")
	}
	reason, err := stringField(fields, "reason_code", "quarantine")
	if err != nil || !isFrozenErrorCode(reason) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.reason_code")
	}
	ackSeq, err := intField(fields, "ack_seq", "quarantine")
	if err != nil || ackSeq < 1 {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.ack_seq")
	}
	ackDigest, err := stringField(fields, "ack_fields_digest_sha256", "quarantine")
	if err != nil || !isHex64(ackDigest) {
		return QuarantineFile{}, fail(ERR_SCHEMA, "quarantine.ack_fields_digest_sha256")
	}
	quarantinedText, err := stringField(fields, "quarantined_at", "quarantine")
	if err != nil {
		return QuarantineFile{}, err
	}
	quarantinedAt, err := parseUTC(quarantinedText, "quarantine.quarantined_at")
	if err != nil {
		return QuarantineFile{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "quarantine")
	if err != nil {
		return QuarantineFile{}, err
	}
	return QuarantineFile{
		Schema: SchemaQuarantine, ProbeID: probeID, IdentityEpoch: epoch,
		BatchID: batchID, BatchDigestSHA256: batchDigest, FirstSeq: first, LastSeq: last,
		ReasonCode: reason, AckSeq: ackSeq, AckFieldsDigestSHA256: ackDigest,
		QuarantinedAt: quarantinedAt, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func BuildQuarantineFileValue(q QuarantineFile, integrityKey []byte) (QuarantineFile, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                   StringValue(SchemaQuarantine),
		"probe_id":                 StringValue(q.ProbeID),
		"identity_epoch":           StringValue(q.IdentityEpoch),
		"batch_id":                 StringValue(q.BatchID),
		"batch_digest_sha256":      StringValue(q.BatchDigestSHA256),
		"first_seq":                IntValue(q.FirstSeq),
		"last_seq":                 IntValue(q.LastSeq),
		"reason_code":              StringValue(q.ReasonCode),
		"ack_seq":                  IntValue(q.AckSeq),
		"ack_fields_digest_sha256": StringValue(q.AckFieldsDigestSHA256),
		"quarantined_at":           StringValue(formatUTC(q.QuarantinedAt)),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return QuarantineFile{}, Value{}, err
	}
	parsed, err := ParseQuarantineFileValue(raw, integrityKey)
	if err != nil {
		return QuarantineFile{}, Value{}, err
	}
	return parsed, raw, nil
}

type Alert struct {
	Code        string
	Severity    string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	Count       int64
	Resolved    bool
	ResolvedAt  *time.Time
	DetailCode  *string
	raw         Value
}

func (a Alert) Value() Value { return a.raw.Clone() }

func parseAlertValue(v Value, field string) (Alert, *ValidationError) {
	fields, err := exactObject(v, field, []string{
		"code", "severity", "first_seen_at", "last_seen_at", "count",
		"resolved", "resolved_at", "detail_code",
	})
	if err != nil {
		return Alert{}, err
	}
	code, err := stringField(fields, "code", field)
	if err != nil {
		return Alert{}, err
	}
	if _, ok := alertCodes[code]; !ok {
		return Alert{}, fail(ERR_SCHEMA, field+".code")
	}
	severity, err := stringField(fields, "severity", field)
	if err != nil || (severity != "warning" && severity != "critical") {
		return Alert{}, fail(ERR_SCHEMA, field+".severity")
	}
	firstText, err := stringField(fields, "first_seen_at", field)
	if err != nil {
		return Alert{}, err
	}
	first, err := parseUTC(firstText, field+".first_seen_at")
	if err != nil {
		return Alert{}, err
	}
	lastText, err := stringField(fields, "last_seen_at", field)
	if err != nil {
		return Alert{}, err
	}
	last, err := parseUTC(lastText, field+".last_seen_at")
	if err != nil {
		return Alert{}, err
	}
	if last.Before(first) {
		return Alert{}, fail(ERR_SCHEMA, field+".last_seen_at")
	}
	count, err := intField(fields, "count", field)
	if err != nil || count < 1 {
		return Alert{}, fail(ERR_SCHEMA, field+".count")
	}
	resolved, err := boolField(fields, "resolved", field)
	if err != nil {
		return Alert{}, err
	}
	resolvedAt, err := nullableUTCField(fields, "resolved_at", field)
	if err != nil {
		return Alert{}, err
	}
	if resolved != (resolvedAt != nil) {
		return Alert{}, fail(ERR_SCHEMA, field+".resolved_at")
	}
	if resolvedAt != nil && resolvedAt.Before(first) {
		return Alert{}, fail(ERR_SCHEMA, field+".resolved_at")
	}
	detail, err := nullableStringField(fields, "detail_code", field)
	if err != nil {
		return Alert{}, fail(ERR_SCHEMA, field+".detail_code")
	}
	if err := validateDetailCode(detail, field+".detail_code"); err != nil {
		return Alert{}, err
	}
	return Alert{
		Code: code, Severity: severity, FirstSeenAt: first, LastSeenAt: last,
		Count: count, Resolved: resolved, ResolvedAt: resolvedAt,
		DetailCode: detail, raw: v.Clone(),
	}, nil
}

func alertValue(a Alert) Value {
	return ObjectValue(map[string]Value{
		"code":          StringValue(a.Code),
		"severity":      StringValue(a.Severity),
		"first_seen_at": StringValue(formatUTC(a.FirstSeenAt)),
		"last_seen_at":  StringValue(formatUTC(a.LastSeenAt)),
		"count":         IntValue(a.Count),
		"resolved":      BoolValue(a.Resolved),
		"resolved_at":   nullableTimeValue(a.ResolvedAt),
		"detail_code":   nullableStringValue(a.DetailCode),
	})
}

type AlertsFile struct {
	Schema    string
	Alerts    []Alert
	AnchorMAC string
	raw       Value
}

func (a AlertsFile) Value() Value            { return a.raw.Clone() }
func (a AlertsFile) WithoutAnchorMAC() Value { return a.raw.WithoutKeys("anchor_mac") }

func ParseAlertsFileValue(v Value, integrityKey []byte) (AlertsFile, *ValidationError) {
	fields, err := exactObject(v, "alerts", []string{"schema", "alerts", "anchor_mac"})
	if err != nil {
		return AlertsFile{}, err
	}
	if err := requireSchema(fields, SchemaAlerts, "alerts"); err != nil {
		return AlertsFile{}, err
	}
	vals, err := arrayField(fields, "alerts", "alerts")
	if err != nil {
		return AlertsFile{}, err
	}
	if len(vals) > 256 {
		return AlertsFile{}, fail(ERR_LIMIT, "alerts.alerts")
	}
	alerts := make([]Alert, 0, len(vals))
	for i, raw := range vals {
		alert, err := parseAlertValue(raw, "alerts.alerts["+itoa(i)+"]")
		if err != nil {
			return AlertsFile{}, err
		}
		if i > 0 && alerts[i-1].Code >= alert.Code {
			return AlertsFile{}, fail(ERR_SCHEMA, "alerts.alerts")
		}
		alerts = append(alerts, alert)
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "alerts")
	if err != nil {
		return AlertsFile{}, err
	}
	return AlertsFile{Schema: SchemaAlerts, Alerts: alerts, AnchorMAC: mac, raw: v.Clone()}, nil
}

func BuildAlertsFileValue(a AlertsFile, integrityKey []byte) (AlertsFile, Value, *ValidationError) {
	vals := make([]Value, 0, len(a.Alerts))
	for _, alert := range a.Alerts {
		vals = append(vals, alertValue(alert))
	}
	withoutMAC := ObjectValue(map[string]Value{
		"schema": StringValue(SchemaAlerts),
		"alerts": ArrayValue(vals),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return AlertsFile{}, Value{}, err
	}
	parsed, err := ParseAlertsFileValue(raw, integrityKey)
	if err != nil {
		return AlertsFile{}, Value{}, err
	}
	return parsed, raw, nil
}

// StateTxn is the MAC-protected state commit transaction. The temporary state
// path is derived from apply_id by the store, so no arbitrary filesystem path
// is accepted here.
type StateTxn struct {
	Schema                 string
	ProbeID                string
	IdentityEpoch          string
	ApplyID                string
	Phase                  string
	OldStateRevision       *int64
	OldRecordsDigestSHA256 *string
	NewStateRevision       int64
	NewRecordsDigestSHA256 string
	NewRecordCount         int64
	StartedAt              time.Time
	AnchorMAC              string
	raw                    Value
}

func (t StateTxn) Value() Value            { return t.raw.Clone() }
func (t StateTxn) WithoutAnchorMAC() Value { return t.raw.WithoutKeys("anchor_mac") }

func ParseStateTxnValue(v Value, integrityKey []byte) (StateTxn, *ValidationError) {
	fields, err := exactObject(v, "txn", []string{
		"schema", "probe_id", "identity_epoch", "apply_id", "phase",
		"old_state_revision", "old_records_digest_sha256", "new_state_revision",
		"new_records_digest_sha256", "new_record_count", "started_at", "anchor_mac",
	})
	if err != nil {
		return StateTxn{}, err
	}
	if err := requireSchema(fields, SchemaTxn, "txn"); err != nil {
		return StateTxn{}, err
	}
	probeID, err := stringField(fields, "probe_id", "txn")
	if err != nil || !isProbeID(probeID) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "txn")
	if err != nil || !isUUIDv4(epoch) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.identity_epoch")
	}
	applyID, err := stringField(fields, "apply_id", "txn")
	if err != nil || !isUUIDv4(applyID) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.apply_id")
	}
	phase, err := stringField(fields, "phase", "txn")
	if err != nil || (phase != "PREPARE" && phase != "APPLIED_PENDING" && phase != "AUDIT_DURABLE") {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.phase")
	}
	oldRev, err := nullableIntField(fields, "old_state_revision", "txn")
	if err != nil || (oldRev != nil && *oldRev < 0) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.old_state_revision")
	}
	oldDigest, err := nullableStringField(fields, "old_records_digest_sha256", "txn")
	if err != nil || (oldDigest != nil && !isHex64(*oldDigest)) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.old_records_digest_sha256")
	}
	if (oldRev == nil) != (oldDigest == nil) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.old")
	}
	newRev, err := intField(fields, "new_state_revision", "txn")
	if err != nil || newRev < 0 || (oldRev != nil && newRev <= *oldRev) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.new_state_revision")
	}
	newDigest, err := stringField(fields, "new_records_digest_sha256", "txn")
	if err != nil || !isHex64(newDigest) {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.new_records_digest_sha256")
	}
	count, err := intField(fields, "new_record_count", "txn")
	if err != nil || count < 0 || count > 1024 {
		return StateTxn{}, fail(ERR_SCHEMA, "txn.new_record_count")
	}
	startedText, err := stringField(fields, "started_at", "txn")
	if err != nil {
		return StateTxn{}, err
	}
	started, err := parseUTC(startedText, "txn.started_at")
	if err != nil {
		return StateTxn{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "txn")
	if err != nil {
		return StateTxn{}, err
	}
	return StateTxn{
		Schema: SchemaTxn, ProbeID: probeID, IdentityEpoch: epoch, ApplyID: applyID,
		Phase: phase, OldStateRevision: oldRev, OldRecordsDigestSHA256: oldDigest,
		NewStateRevision: newRev, NewRecordsDigestSHA256: newDigest,
		NewRecordCount: count, StartedAt: started, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func BuildStateTxnValue(t StateTxn, integrityKey []byte) (StateTxn, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                    StringValue(SchemaTxn),
		"probe_id":                  StringValue(t.ProbeID),
		"identity_epoch":            StringValue(t.IdentityEpoch),
		"apply_id":                  StringValue(t.ApplyID),
		"phase":                     StringValue(t.Phase),
		"old_state_revision":        nullableIntValue(t.OldStateRevision),
		"old_records_digest_sha256": nullableStringValue(t.OldRecordsDigestSHA256),
		"new_state_revision":        IntValue(t.NewStateRevision),
		"new_records_digest_sha256": StringValue(t.NewRecordsDigestSHA256),
		"new_record_count":          IntValue(t.NewRecordCount),
		"started_at":                StringValue(formatUTC(t.StartedAt)),
	})
	raw, err := SealLocalFile(withoutMAC, integrityKey)
	if err != nil {
		return StateTxn{}, Value{}, err
	}
	parsed, err := ParseStateTxnValue(raw, integrityKey)
	if err != nil {
		return StateTxn{}, Value{}, err
	}
	return parsed, raw, nil
}

func nullableTimeValue(t *time.Time) Value {
	if t == nil {
		return NullValue()
	}
	return StringValue(formatUTC(*t))
}

func nullableStringValue(s *string) Value {
	if s == nil {
		return NullValue()
	}
	return StringValue(*s)
}

func nullableIntValue(i *int64) Value {
	if i == nil {
		return NullValue()
	}
	return IntValue(*i)
}

func nullableUTCField(fields map[string]Value, key, field string) (*time.Time, *ValidationError) {
	text, err := nullableStringField(fields, key, field)
	if err != nil {
		return nil, err
	}
	if text == nil {
		return nil, nil
	}
	t, err := parseUTC(*text, field+"."+key)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func isComponentName(s string) bool {
	return keyIDRe.MatchString(s)
}
