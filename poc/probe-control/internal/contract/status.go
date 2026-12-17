package contract

import (
	"time"
)

const maxStatusBytes = 64 * 1024

type StatusState string

const (
	StatusUninitialized StatusState = "UNINITIALIZED"
	StatusInitialized   StatusState = "INITIALIZED"
	StatusRegistered    StatusState = "REGISTERED"
	StatusActive        StatusState = "ACTIVE"
	StatusDegraded      StatusState = "DEGRADED"
	StatusResetRequired StatusState = "RESET_REQUIRED"
)

type StateSyncPhase string

const (
	PhaseNotPersisted StateSyncPhase = "NOT_PERSISTED"
	PhasePersisted    StateSyncPhase = "PERSISTED"
	PhaseApplied      StateSyncPhase = "APPLIED"
	PhaseApplyFailed  StateSyncPhase = "APPLY_FAILED"
)

type KeyringStatusState string

const (
	KeyringReady           KeyringStatusState = "READY"
	KeyringRestoreRequired KeyringStatusState = "RESTORE_REQUIRED"
)

var degradedReasonSet = map[string]struct{}{
	"PLATFORM_UNREACHABLE": {},
	"REDIS_UNAVAILABLE":    {},
	"APPLY_FAILED":         {},
	"AUDIT_QUARANTINE":     {},
	"STORAGE_DEGRADED":     {},
	"CLOCK_ROLLBACK":       {},
	"KEY_RETIRED":          {},
	"KEY_REVOKED":          {},
}

// Status is the read-only xbits.probe-control.status.v1 local management
// view. Its cross-field constraints are frozen by contract section 5.6.
type Status struct {
	Schema          string
	ProbeID         *string
	IdentityEpoch   *string
	GeneratedAt     time.Time
	State           StatusState
	RecoveryPending bool
	DegradedReasons []string
	Identity        *StatusIdentity
	Keyring         *StatusKeyring
	StateSync       StatusStateSync
	Audit           *StatusAudit
	Platform        StatusPlatform
	Alerts          []Alert
	LastError       StatusLastError
	raw             Value
}

func (s Status) Value() Value {
	if s.raw.Kind() == KindObject {
		return s.raw.Clone()
	}
	return statusValue(s)
}

type StatusIdentity struct {
	Initialized                      bool
	ResetGeneration                  int64
	ResetID                          *string
	ResetCleanupComplete             bool
	KeyGeneration                    int64
	ClientPublicKeyFingerprintSHA256 string
	CertFingerprintSHA256            *string
	CertNotAfter                     *time.Time
	Registered                       bool
	RegistrationStatus               *RegistrationStatusValue
}

type StatusKeyring struct {
	State           KeyringStatusState
	UsableKeyIDs    []string
	KeyringRevision *int64
	KeyringSHA256   *string
	UpdatedAt       *time.Time
}

type StatusStateSync struct {
	Phase                  StateSyncPhase
	LocalStateRevision     *int64
	PersistedStateRevision *int64
	AppliedStateRevision   *int64
	RecordsDigestSHA256    *string
	RecordsChangeMD5       *string
	RecordCount            int64
	ActiveRuleCount        int64
	LastSummaryAt          *time.Time
	LastFullAt             *time.Time
}

type StatusAudit struct {
	LastSeq           int64
	LastEventHash     string
	PublishedCursor   int64
	UnpublishedEvents int64
	LastAckSeq        int64
	Quarantine        *StatusAuditQuarantine
}

type StatusAuditQuarantine struct {
	BatchID       string
	FirstSeq      int64
	LastSeq       int64
	ReasonCode    string
	AckSeq        int64
	QuarantinedAt time.Time
}

type StatusPlatform struct {
	LastErrorCode       *string
	ConsecutiveFailures int64
	NextBackoffSeconds  int64
	LastContactAt       *time.Time
}

type StatusLastError struct {
	Code       *string
	At         *time.Time
	DetailCode *string
}

// ParseStatus strictly parses one local status document. The wire limit is
// 64 KiB and all unknown, duplicate, or non-canonical-type fields are rejected.
func ParseStatus(data []byte) (Status, *ValidationError) {
	limits := SmallParseLimits
	limits.MaxBytes = maxStatusBytes
	v, err := ParseStrictJSON(data, limits)
	if err != nil {
		return Status{}, err
	}
	return ParseStatusValue(v)
}

func ParseStatusValue(v Value) (Status, *ValidationError) {
	fields, err := exactObject(v, "status", []string{
		"schema", "probe_id", "identity_epoch", "generated_at", "state",
		"recovery_pending", "degraded_reasons", "identity", "keyring",
		"state_sync", "audit", "platform", "alerts", "last_error",
	})
	if err != nil {
		return Status{}, err
	}
	if err := requireSchema(fields, SchemaStatus, "status"); err != nil {
		return Status{}, err
	}

	probeID, err := nullableStringField(fields, "probe_id", "status")
	if err != nil || (probeID != nil && !isProbeID(*probeID)) {
		return Status{}, fail(ERR_SCHEMA, "status.probe_id")
	}
	identityEpoch, err := nullableStringField(fields, "identity_epoch", "status")
	if err != nil || (identityEpoch != nil && !isUUIDv4(*identityEpoch)) {
		return Status{}, fail(ERR_SCHEMA, "status.identity_epoch")
	}
	generatedText, err := stringField(fields, "generated_at", "status")
	if err != nil {
		return Status{}, err
	}
	generatedAt, err := parseUTC(generatedText, "status.generated_at")
	if err != nil {
		return Status{}, err
	}
	state, err := parseStatusState(fields["state"], "status.state")
	if err != nil {
		return Status{}, err
	}
	recoveryPending, err := boolField(fields, "recovery_pending", "status")
	if err != nil {
		return Status{}, err
	}
	if recoveryPending && state != StatusUninitialized {
		return Status{}, fail(ERR_SCHEMA, "status.recovery_pending")
	}

	degradedReasons, err := parseDegradedReasons(fields["degraded_reasons"])
	if err != nil {
		return Status{}, err
	}
	if state == StatusDegraded {
		if len(degradedReasons) == 0 {
			return Status{}, fail(ERR_SCHEMA, "status.degraded_reasons")
		}
	} else if len(degradedReasons) != 0 {
		return Status{}, fail(ERR_SCHEMA, "status.degraded_reasons")
	}

	var identity *StatusIdentity
	if !fields["identity"].IsNull() {
		parsed, identityErr := ParseStatusIdentityValue(fields["identity"])
		if identityErr != nil {
			return Status{}, identityErr
		}
		identity = &parsed
	}
	var keyring *StatusKeyring
	if !fields["keyring"].IsNull() {
		parsed, keyringErr := ParseStatusKeyringValue(fields["keyring"])
		if keyringErr != nil {
			return Status{}, keyringErr
		}
		keyring = &parsed
	}
	stateSync, err := ParseStatusStateSyncValue(fields["state_sync"])
	if err != nil {
		return Status{}, err
	}
	var audit *StatusAudit
	if !fields["audit"].IsNull() {
		parsed, auditErr := ParseStatusAuditValue(fields["audit"])
		if auditErr != nil {
			return Status{}, auditErr
		}
		audit = &parsed
	}
	platform, err := ParseStatusPlatformValue(fields["platform"])
	if err != nil {
		return Status{}, err
	}
	alerts, err := parseStatusAlerts(fields["alerts"])
	if err != nil {
		return Status{}, err
	}
	lastError, err := ParseStatusLastErrorValue(fields["last_error"])
	if err != nil {
		return Status{}, err
	}

	s := Status{
		Schema: SchemaStatus, ProbeID: cloneStringPtr(probeID),
		IdentityEpoch: cloneStringPtr(identityEpoch), GeneratedAt: generatedAt,
		State: state, RecoveryPending: recoveryPending,
		DegradedReasons: degradedReasons, Identity: identity, Keyring: keyring,
		StateSync: stateSync, Audit: audit, Platform: platform, Alerts: alerts,
		LastError: lastError, raw: v.Clone(),
	}
	if err := validateStatusCrossFields(s); err != nil {
		return Status{}, err
	}
	return s, nil
}

// BuildStatusValue constructs and then re-parses the exact status document so
// callers cannot emit a schema that differs from the frozen parser.
func BuildStatusValue(s Status) (Status, Value, *ValidationError) {
	raw := statusValue(s)
	parsed, err := ParseStatusValue(raw)
	if err != nil {
		return Status{}, Value{}, err
	}
	return parsed, raw, nil
}

func parseStatusState(v Value, field string) (StatusState, *ValidationError) {
	s, ok := v.String()
	if !ok {
		return "", fail(ERR_SCHEMA, field)
	}
	state := StatusState(s)
	switch state {
	case StatusUninitialized, StatusInitialized, StatusRegistered,
		StatusActive, StatusDegraded, StatusResetRequired:
		return state, nil
	default:
		return "", fail(ERR_SCHEMA, field)
	}
}

func parseDegradedReasons(v Value) ([]string, *ValidationError) {
	arr, ok := v.Array()
	if !ok {
		return nil, fail(ERR_SCHEMA, "status.degraded_reasons")
	}
	if len(arr) > len(degradedReasonSet) {
		return nil, fail(ERR_LIMIT, "status.degraded_reasons")
	}
	out := make([]string, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		s, ok := item.String()
		if !ok {
			return nil, fail(ERR_SCHEMA, "status.degraded_reasons")
		}
		if _, ok := degradedReasonSet[s]; !ok {
			return nil, fail(ERR_SCHEMA, "status.degraded_reasons")
		}
		if _, dup := seen[s]; dup {
			return nil, fail(ERR_SCHEMA, "status.degraded_reasons")
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

func ParseStatusIdentityValue(v Value) (StatusIdentity, *ValidationError) {
	fields, err := exactObject(v, "status.identity", []string{
		"initialized", "reset_generation", "reset_id", "reset_cleanup_complete",
		"key_generation", "client_public_key_fingerprint_sha256",
		"cert_fingerprint_sha256", "cert_not_after", "registered",
		"registration_status",
	})
	if err != nil {
		return StatusIdentity{}, err
	}
	initialized, err := boolField(fields, "initialized", "status.identity")
	if err != nil || !initialized {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.initialized")
	}
	resetGen, err := intField(fields, "reset_generation", "status.identity")
	if err != nil || resetGen < 0 {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.reset_generation")
	}
	resetID, err := nullableStringField(fields, "reset_id", "status.identity")
	if err != nil || (resetID != nil && !isUUIDv4(*resetID)) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.reset_id")
	}
	if (resetGen == 0) != (resetID == nil) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.reset_id")
	}
	cleanupComplete, err := boolField(fields, "reset_cleanup_complete", "status.identity")
	if err != nil {
		return StatusIdentity{}, err
	}
	if resetGen == 0 && !cleanupComplete {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.reset_cleanup_complete")
	}
	keyGen, err := intField(fields, "key_generation", "status.identity")
	if err != nil || keyGen < 1 {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.key_generation")
	}
	clientFP, err := stringField(fields, "client_public_key_fingerprint_sha256", "status.identity")
	if err != nil || !isHex64(clientFP) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.client_public_key_fingerprint_sha256")
	}
	certFP, err := nullableStringField(fields, "cert_fingerprint_sha256", "status.identity")
	if err != nil || (certFP != nil && !isHex64(*certFP)) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.cert_fingerprint_sha256")
	}
	certNotAfter, err := nullableRFC3339Field(fields, "cert_not_after", "status.identity")
	if err != nil {
		return StatusIdentity{}, err
	}
	if (certFP == nil) != (certNotAfter == nil) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.cert_not_after")
	}
	registered, err := boolField(fields, "registered", "status.identity")
	if err != nil {
		return StatusIdentity{}, err
	}
	var registrationStatus *RegistrationStatusValue
	if !fields["registration_status"].IsNull() {
		text, ok := fields["registration_status"].String()
		if !ok {
			return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.registration_status")
		}
		status := RegistrationStatusValue(text)
		switch status {
		case RegistrationPending, RegistrationRegistered, RegistrationRevoked, RegistrationRejected:
		default:
			return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.registration_status")
		}
		registrationStatus = &status
	}
	if certFP == nil {
		if certNotAfter != nil || registered || registrationStatus != nil {
			return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.certificate")
		}
	} else if registrationStatus == nil || registered != (*registrationStatus == RegistrationRegistered) {
		return StatusIdentity{}, fail(ERR_SCHEMA, "status.identity.registration_status")
	}
	return StatusIdentity{
		Initialized: true, ResetGeneration: resetGen, ResetID: cloneStringPtr(resetID),
		ResetCleanupComplete: cleanupComplete, KeyGeneration: keyGen,
		ClientPublicKeyFingerprintSHA256: clientFP, CertFingerprintSHA256: cloneStringPtr(certFP),
		CertNotAfter: certNotAfter, Registered: registered,
		RegistrationStatus: registrationStatus,
	}, nil
}

func ParseStatusKeyringValue(v Value) (StatusKeyring, *ValidationError) {
	fields, err := exactObject(v, "status.keyring", []string{
		"state", "usable_key_ids", "keyring_revision", "keyring_sha256", "updated_at",
	})
	if err != nil {
		return StatusKeyring{}, err
	}
	stateText, err := stringField(fields, "state", "status.keyring")
	if err != nil {
		return StatusKeyring{}, err
	}
	state := KeyringStatusState(stateText)
	if state != KeyringReady && state != KeyringRestoreRequired {
		return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.state")
	}
	idsVal, err := arrayField(fields, "usable_key_ids", "status.keyring")
	if err != nil {
		return StatusKeyring{}, err
	}
	if len(idsVal) > 64 {
		return StatusKeyring{}, fail(ERR_LIMIT, "status.keyring.usable_key_ids")
	}
	ids := make([]string, 0, len(idsVal))
	seen := make(map[string]struct{}, len(idsVal))
	for _, item := range idsVal {
		id, ok := item.String()
		if !ok || !isKeyID(id) {
			return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.usable_key_ids")
		}
		if _, dup := seen[id]; dup {
			return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.usable_key_ids")
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	revision, err := nullableIntField(fields, "keyring_revision", "status.keyring")
	if err != nil || (revision != nil && *revision < 1) {
		return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.keyring_revision")
	}
	sha, err := nullableStringField(fields, "keyring_sha256", "status.keyring")
	if err != nil || (sha != nil && !isHex64(*sha)) {
		return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.keyring_sha256")
	}
	if (revision == nil) != (sha == nil) {
		return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.anchor")
	}
	updatedAt, err := nullableRFC3339Field(fields, "updated_at", "status.keyring")
	if err != nil {
		return StatusKeyring{}, err
	}
	if state == KeyringReady {
		if len(ids) == 0 || revision == nil {
			return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring")
		}
	} else if len(ids) != 0 {
		return StatusKeyring{}, fail(ERR_SCHEMA, "status.keyring.usable_key_ids")
	}
	return StatusKeyring{
		State: state, UsableKeyIDs: ids, KeyringRevision: revision,
		KeyringSHA256: sha, UpdatedAt: updatedAt,
	}, nil
}

func ParseStatusStateSyncValue(v Value) (StatusStateSync, *ValidationError) {
	fields, err := exactObject(v, "status.state_sync", []string{
		"phase", "local_state_revision", "persisted_state_revision",
		"applied_state_revision", "records_digest_sha256", "records_change_md5",
		"record_count", "active_rule_count", "last_summary_at", "last_full_at",
	})
	if err != nil {
		return StatusStateSync{}, err
	}
	phaseText, err := stringField(fields, "phase", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	phase := StateSyncPhase(phaseText)
	switch phase {
	case PhaseNotPersisted, PhasePersisted, PhaseApplied, PhaseApplyFailed:
	default:
		return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.phase")
	}
	localRev, err := nullableNonnegativeRevisionField(fields, "local_state_revision", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	persistedRev, err := nullableNonnegativeRevisionField(fields, "persisted_state_revision", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	appliedRev, err := nullableNonnegativeRevisionField(fields, "applied_state_revision", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	recordsDigest, err := nullableStringField(fields, "records_digest_sha256", "status.state_sync")
	if err != nil || (recordsDigest != nil && !isHex64(*recordsDigest)) {
		return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.records_digest_sha256")
	}
	recordsMD5, err := nullableStringField(fields, "records_change_md5", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	if recordsMD5 != nil && !isHex32(*recordsMD5) {
		return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.records_change_md5")
	}
	recordCount, err := intField(fields, "record_count", "status.state_sync")
	if err != nil || recordCount < 0 || recordCount > 1024 {
		return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.record_count")
	}
	activeRuleCount, err := intField(fields, "active_rule_count", "status.state_sync")
	if err != nil || activeRuleCount < 0 || activeRuleCount > recordCount {
		return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.active_rule_count")
	}
	lastSummaryAt, err := nullableRFC3339Field(fields, "last_summary_at", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	lastFullAt, err := nullableRFC3339Field(fields, "last_full_at", "status.state_sync")
	if err != nil {
		return StatusStateSync{}, err
	}
	if phase == PhaseNotPersisted {
		if localRev != nil || persistedRev != nil || appliedRev != nil ||
			recordsDigest != nil || recordsMD5 != nil || recordCount != 0 || activeRuleCount != 0 {
			return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync")
		}
	} else {
		if localRev == nil || persistedRev == nil || *localRev != *persistedRev ||
			recordsDigest == nil || recordsMD5 == nil {
			return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync")
		}
		if appliedRev != nil && *appliedRev > *persistedRev {
			return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.applied_state_revision")
		}
		switch phase {
		case PhasePersisted:
		case PhaseApplyFailed:
			if appliedRev == nil || *appliedRev >= *persistedRev {
				return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.applied_state_revision")
			}
		case PhaseApplied:
			if appliedRev == nil || *appliedRev != *localRev {
				return StatusStateSync{}, fail(ERR_SCHEMA, "status.state_sync.applied_state_revision")
			}
		}
	}
	return StatusStateSync{
		Phase: phase, LocalStateRevision: localRev,
		PersistedStateRevision: persistedRev, AppliedStateRevision: appliedRev,
		RecordsDigestSHA256: recordsDigest, RecordsChangeMD5: recordsMD5,
		RecordCount: recordCount, ActiveRuleCount: activeRuleCount,
		LastSummaryAt: lastSummaryAt, LastFullAt: lastFullAt,
	}, nil
}

func ParseStatusAuditValue(v Value) (StatusAudit, *ValidationError) {
	fields, err := exactObject(v, "status.audit", []string{
		"last_seq", "last_event_hash", "published_cursor", "unpublished_events",
		"last_ack_seq", "quarantine",
	})
	if err != nil {
		return StatusAudit{}, err
	}
	lastSeq, err := intField(fields, "last_seq", "status.audit")
	if err != nil || lastSeq < 1 {
		return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.last_seq")
	}
	lastHash, err := stringField(fields, "last_event_hash", "status.audit")
	if err != nil || !isHex64(lastHash) {
		return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.last_event_hash")
	}
	publishedCursor, err := intField(fields, "published_cursor", "status.audit")
	if err != nil || publishedCursor < 0 || publishedCursor > lastSeq {
		return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.published_cursor")
	}
	unpublishedEvents, err := intField(fields, "unpublished_events", "status.audit")
	if err != nil || unpublishedEvents != lastSeq-publishedCursor {
		return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.unpublished_events")
	}
	lastAckSeq, err := intField(fields, "last_ack_seq", "status.audit")
	if err != nil || lastAckSeq < 0 {
		return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.last_ack_seq")
	}
	var quarantine *StatusAuditQuarantine
	if !fields["quarantine"].IsNull() {
		parsed, quarantineErr := ParseStatusAuditQuarantineValue(fields["quarantine"])
		if quarantineErr != nil {
			return StatusAudit{}, quarantineErr
		}
		if publishedCursor >= parsed.FirstSeq || parsed.LastSeq > lastSeq {
			return StatusAudit{}, fail(ERR_SCHEMA, "status.audit.quarantine")
		}
		quarantine = &parsed
	}
	return StatusAudit{
		LastSeq: lastSeq, LastEventHash: lastHash, PublishedCursor: publishedCursor,
		UnpublishedEvents: unpublishedEvents, LastAckSeq: lastAckSeq,
		Quarantine: quarantine,
	}, nil
}

func ParseStatusAuditQuarantineValue(v Value) (StatusAuditQuarantine, *ValidationError) {
	fields, err := exactObject(v, "status.audit.quarantine", []string{
		"batch_id", "first_seq", "last_seq", "reason_code", "ack_seq", "quarantined_at",
	})
	if err != nil {
		return StatusAuditQuarantine{}, err
	}
	batchID, err := stringField(fields, "batch_id", "status.audit.quarantine")
	if err != nil || !isUUIDv4(batchID) {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.batch_id")
	}
	firstSeq, err := intField(fields, "first_seq", "status.audit.quarantine")
	if err != nil || firstSeq < 1 {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.first_seq")
	}
	lastSeq, err := intField(fields, "last_seq", "status.audit.quarantine")
	if err != nil || lastSeq < firstSeq || lastSeq-firstSeq+1 > 256 {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.last_seq")
	}
	reason, err := stringField(fields, "reason_code", "status.audit.quarantine")
	if err != nil || !isFrozenErrorCode(reason) {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.reason_code")
	}
	ackSeq, err := intField(fields, "ack_seq", "status.audit.quarantine")
	if err != nil || ackSeq < 1 {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.ack_seq")
	}
	quarantinedAt, err := nullableRFC3339Field(fields, "quarantined_at", "status.audit.quarantine")
	if err != nil || quarantinedAt == nil {
		return StatusAuditQuarantine{}, fail(ERR_SCHEMA, "status.audit.quarantine.quarantined_at")
	}
	return StatusAuditQuarantine{
		BatchID: batchID, FirstSeq: firstSeq, LastSeq: lastSeq,
		ReasonCode: reason, AckSeq: ackSeq, QuarantinedAt: *quarantinedAt,
	}, nil
}

func ParseStatusPlatformValue(v Value) (StatusPlatform, *ValidationError) {
	fields, err := exactObject(v, "status.platform", []string{
		"last_error_code", "consecutive_failures", "next_backoff_seconds", "last_contact_at",
	})
	if err != nil {
		return StatusPlatform{}, err
	}
	lastErrorCode, err := nullableStringField(fields, "last_error_code", "status.platform")
	if err != nil || (lastErrorCode != nil && !isFrozenErrorCode(*lastErrorCode)) {
		return StatusPlatform{}, fail(ERR_SCHEMA, "status.platform.last_error_code")
	}
	consecutiveFailures, err := intField(fields, "consecutive_failures", "status.platform")
	if err != nil || consecutiveFailures < 0 {
		return StatusPlatform{}, fail(ERR_SCHEMA, "status.platform.consecutive_failures")
	}
	nextBackoffSeconds, err := intField(fields, "next_backoff_seconds", "status.platform")
	if err != nil || nextBackoffSeconds < 0 {
		return StatusPlatform{}, fail(ERR_SCHEMA, "status.platform.next_backoff_seconds")
	}
	lastContactAt, err := nullableRFC3339Field(fields, "last_contact_at", "status.platform")
	if err != nil {
		return StatusPlatform{}, err
	}
	return StatusPlatform{
		LastErrorCode: lastErrorCode, ConsecutiveFailures: consecutiveFailures,
		NextBackoffSeconds: nextBackoffSeconds, LastContactAt: lastContactAt,
	}, nil
}

func ParseStatusLastErrorValue(v Value) (StatusLastError, *ValidationError) {
	fields, err := exactObject(v, "status.last_error", []string{"code", "at", "detail_code"})
	if err != nil {
		return StatusLastError{}, err
	}
	code, err := nullableStringField(fields, "code", "status.last_error")
	if err != nil || (code != nil && !isFrozenErrorCode(*code)) {
		return StatusLastError{}, fail(ERR_SCHEMA, "status.last_error.code")
	}
	at, err := nullableRFC3339Field(fields, "at", "status.last_error")
	if err != nil {
		return StatusLastError{}, err
	}
	detailCode, err := nullableStringField(fields, "detail_code", "status.last_error")
	if err != nil {
		return StatusLastError{}, fail(ERR_SCHEMA, "status.last_error.detail_code")
	}
	if err := validateDetailCode(detailCode, "status.last_error.detail_code"); err != nil {
		return StatusLastError{}, err
	}
	if code == nil && (at != nil || detailCode != nil) {
		return StatusLastError{}, fail(ERR_SCHEMA, "status.last_error")
	}
	if code != nil && at == nil {
		return StatusLastError{}, fail(ERR_SCHEMA, "status.last_error.at")
	}
	return StatusLastError{Code: code, At: at, DetailCode: detailCode}, nil
}

func parseStatusAlerts(v Value) ([]Alert, *ValidationError) {
	arr, ok := v.Array()
	if !ok {
		return nil, fail(ERR_SCHEMA, "status.alerts")
	}
	if len(arr) > 256 {
		return nil, fail(ERR_LIMIT, "status.alerts")
	}
	alerts := make([]Alert, 0, len(arr))
	lastCode := ""
	for i, item := range arr {
		a, err := parseAlertValue(item, "status.alerts["+itoa(i)+"]")
		if err != nil {
			return nil, err
		}
		if i > 0 && a.Code <= lastCode {
			return nil, fail(ERR_SCHEMA, "status.alerts")
		}
		lastCode = a.Code
		alerts = append(alerts, a)
	}
	return alerts, nil
}

func validateStatusCrossFields(s Status) *ValidationError {
	hasIdentityGroup := s.ProbeID != nil && s.IdentityEpoch != nil && s.Identity != nil && s.Keyring != nil
	nilIdentityGroup := s.ProbeID == nil && s.IdentityEpoch == nil && s.Identity == nil && s.Keyring == nil
	if hasIdentityGroup == nilIdentityGroup {
		return fail(ERR_SCHEMA, "status.identity")
	}

	switch s.State {
	case StatusUninitialized:
		if !nilIdentityGroup || s.Audit != nil || s.StateSync.Phase != PhaseNotPersisted {
			return fail(ERR_SCHEMA, "status")
		}
	case StatusResetRequired:
		if nilIdentityGroup && s.Audit != nil {
			return fail(ERR_SCHEMA, "status.audit")
		}
	case StatusInitialized, StatusRegistered, StatusActive, StatusDegraded:
		if !hasIdentityGroup || s.Audit == nil {
			return fail(ERR_SCHEMA, "status.identity")
		}
	default:
		return fail(ERR_SCHEMA, "status.state")
	}

	if hasIdentityGroup {
		identity := s.Identity
		if s.State != StatusResetRequired && !identity.ResetCleanupComplete {
			return fail(ERR_SCHEMA, "status.identity.reset_cleanup_complete")
		}
		switch s.State {
		case StatusInitialized:
			if identity.RegistrationStatus != nil && *identity.RegistrationStatus != RegistrationPending {
				return fail(ERR_SCHEMA, "status.identity.registration_status")
			}
		case StatusRegistered, StatusActive, StatusDegraded:
			if identity.RegistrationStatus == nil || *identity.RegistrationStatus != RegistrationRegistered || !identity.Registered {
				return fail(ERR_SCHEMA, "status.identity.registration_status")
			}
		}
		if s.Keyring.State == KeyringRestoreRequired && s.State != StatusResetRequired {
			return fail(ERR_SCHEMA, "status.keyring.state")
		}
	}

	switch s.State {
	case StatusUninitialized, StatusInitialized, StatusRegistered, StatusResetRequired:
		if s.StateSync.Phase != PhaseNotPersisted {
			return fail(ERR_SCHEMA, "status.state_sync.phase")
		}
	case StatusActive:
		if s.StateSync.Phase != PhaseApplied {
			return fail(ERR_SCHEMA, "status.state_sync.phase")
		}
	case StatusDegraded:
		if s.StateSync.Phase == PhaseNotPersisted {
			return fail(ERR_SCHEMA, "status.state_sync.phase")
		}
	default:
		return fail(ERR_SCHEMA, "status.state")
	}
	return nil
}

func nullableNonnegativeRevisionField(fields map[string]Value, key, field string) (*int64, *ValidationError) {
	n, err := nullableIntField(fields, key, field)
	if err != nil {
		return nil, err
	}
	if n != nil && *n < 0 {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	return n, nil
}

func nullableRFC3339Field(fields map[string]Value, key, field string) (*time.Time, *ValidationError) {
	text, err := nullableStringField(fields, key, field)
	if err != nil {
		return nil, err
	}
	if text == nil {
		return nil, nil
	}
	t, parseErr := parseUTC(*text, field+"."+key)
	if parseErr != nil {
		return nil, parseErr
	}
	return &t, nil
}

func statusValue(s Status) Value {
	degraded := make([]Value, 0, len(s.DegradedReasons))
	for _, reason := range s.DegradedReasons {
		degraded = append(degraded, StringValue(reason))
	}
	alertVals := make([]Value, 0, len(s.Alerts))
	for _, alert := range s.Alerts {
		alertVals = append(alertVals, alert.Value())
	}
	var identity Value = NullValue()
	if s.Identity != nil {
		identity = statusIdentityValue(*s.Identity)
	}
	var keyring Value = NullValue()
	if s.Keyring != nil {
		keyring = statusKeyringValue(*s.Keyring)
	}
	var audit Value = NullValue()
	if s.Audit != nil {
		audit = statusAuditValue(*s.Audit)
	}
	return ObjectValue(map[string]Value{
		"schema":           StringValue(SchemaStatus),
		"probe_id":         nullableStringValue(s.ProbeID),
		"identity_epoch":   nullableStringValue(s.IdentityEpoch),
		"generated_at":     StringValue(formatUTC(s.GeneratedAt)),
		"state":            StringValue(string(s.State)),
		"recovery_pending": BoolValue(s.RecoveryPending),
		"degraded_reasons": ArrayValue(degraded),
		"identity":         identity,
		"keyring":          keyring,
		"state_sync":       statusStateSyncValue(s.StateSync),
		"audit":            audit,
		"platform":         statusPlatformValue(s.Platform),
		"alerts":           ArrayValue(alertVals),
		"last_error":       statusLastErrorValue(s.LastError),
	})
}

func statusIdentityValue(i StatusIdentity) Value {
	var registrationStatus Value = NullValue()
	if i.RegistrationStatus != nil {
		registrationStatus = StringValue(string(*i.RegistrationStatus))
	}
	return ObjectValue(map[string]Value{
		"initialized":                          BoolValue(i.Initialized),
		"reset_generation":                     IntValue(i.ResetGeneration),
		"reset_id":                             nullableStringValue(i.ResetID),
		"reset_cleanup_complete":               BoolValue(i.ResetCleanupComplete),
		"key_generation":                       IntValue(i.KeyGeneration),
		"client_public_key_fingerprint_sha256": StringValue(i.ClientPublicKeyFingerprintSHA256),
		"cert_fingerprint_sha256":              nullableStringValue(i.CertFingerprintSHA256),
		"cert_not_after":                       nullableTimeValue(i.CertNotAfter),
		"registered":                           BoolValue(i.Registered),
		"registration_status":                  registrationStatus,
	})
}

func statusKeyringValue(k StatusKeyring) Value {
	ids := make([]Value, 0, len(k.UsableKeyIDs))
	for _, id := range k.UsableKeyIDs {
		ids = append(ids, StringValue(id))
	}
	return ObjectValue(map[string]Value{
		"state":            StringValue(string(k.State)),
		"usable_key_ids":   ArrayValue(ids),
		"keyring_revision": nullableIntValue(k.KeyringRevision),
		"keyring_sha256":   nullableStringValue(k.KeyringSHA256),
		"updated_at":       nullableTimeValue(k.UpdatedAt),
	})
}

func statusStateSyncValue(s StatusStateSync) Value {
	return ObjectValue(map[string]Value{
		"phase":                    StringValue(string(s.Phase)),
		"local_state_revision":     nullableIntValue(s.LocalStateRevision),
		"persisted_state_revision": nullableIntValue(s.PersistedStateRevision),
		"applied_state_revision":   nullableIntValue(s.AppliedStateRevision),
		"records_digest_sha256":    nullableStringValue(s.RecordsDigestSHA256),
		"records_change_md5":       nullableStringValue(s.RecordsChangeMD5),
		"record_count":             IntValue(s.RecordCount),
		"active_rule_count":        IntValue(s.ActiveRuleCount),
		"last_summary_at":          nullableTimeValue(s.LastSummaryAt),
		"last_full_at":             nullableTimeValue(s.LastFullAt),
	})
}

func statusAuditValue(a StatusAudit) Value {
	var quarantine Value = NullValue()
	if a.Quarantine != nil {
		quarantine = ObjectValue(map[string]Value{
			"batch_id":       StringValue(a.Quarantine.BatchID),
			"first_seq":      IntValue(a.Quarantine.FirstSeq),
			"last_seq":       IntValue(a.Quarantine.LastSeq),
			"reason_code":    StringValue(a.Quarantine.ReasonCode),
			"ack_seq":        IntValue(a.Quarantine.AckSeq),
			"quarantined_at": StringValue(formatUTC(a.Quarantine.QuarantinedAt)),
		})
	}
	return ObjectValue(map[string]Value{
		"last_seq":           IntValue(a.LastSeq),
		"last_event_hash":    StringValue(a.LastEventHash),
		"published_cursor":   IntValue(a.PublishedCursor),
		"unpublished_events": IntValue(a.UnpublishedEvents),
		"last_ack_seq":       IntValue(a.LastAckSeq),
		"quarantine":         quarantine,
	})
}

func statusPlatformValue(p StatusPlatform) Value {
	return ObjectValue(map[string]Value{
		"last_error_code":      nullableStringValue(p.LastErrorCode),
		"consecutive_failures": IntValue(p.ConsecutiveFailures),
		"next_backoff_seconds": IntValue(p.NextBackoffSeconds),
		"last_contact_at":      nullableTimeValue(p.LastContactAt),
	})
}

func statusLastErrorValue(e StatusLastError) Value {
	return ObjectValue(map[string]Value{
		"code":        nullableStringValue(e.Code),
		"at":          nullableTimeValue(e.At),
		"detail_code": nullableStringValue(e.DetailCode),
	})
}
