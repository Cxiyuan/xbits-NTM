package contract

import "time"

func validateWrappedMAC(v Value, integrityKey []byte, domain, field string) (string, *ValidationError) {
	fields, ok := v.Fields()
	if !ok {
		return "", fail(ERR_SCHEMA, field)
	}
	mac, err := stringField(fields, "anchor_mac", field)
	if err != nil || !isHex64(mac) {
		return "", fail(ERR_SCHEMA, field+".anchor_mac")
	}
	want, macErr := DomainHMACHex(integrityKey, domain, v.WithoutKeys("anchor_mac"))
	if macErr != nil {
		return "", macErr
	}
	if !constantHexEqual(mac, want) {
		return "", fail(ERR_DISK_INTEGRITY, field+".anchor_mac")
	}
	return mac, nil
}

// SealMacFile computes and adds anchor_mac with a frozen MAC domain.
func SealMacFile(withoutMAC Value, integrityKey []byte, domain string) (Value, *ValidationError) {
	if withoutMAC.Kind() != KindObject {
		return Value{}, fail(ERR_SCHEMA, "local_file")
	}
	withoutMAC = withoutMAC.WithoutKeys("anchor_mac")
	mac, err := DomainHMACHex(integrityKey, domain, withoutMAC)
	if err != nil {
		return Value{}, err
	}
	return withoutMAC.WithField("anchor_mac", StringValue(mac)), nil
}

// SealLocalFile adds anchor_mac using DOMAIN_LOCAL_FILE_MAC.
func SealLocalFile(withoutMAC Value, integrityKey []byte) (Value, *ValidationError) {
	return SealMacFile(withoutMAC, integrityKey, DOMAIN_LOCAL_FILE_MAC)
}

type Identity struct {
	Schema                           string
	ProbeID                          string
	IdentityEpoch                    string
	Iface                            string
	Initialized                      bool
	FirstInitializedAt               time.Time
	ResetGeneration                  int64
	ResetID                          *string
	ResetCleanupComplete             bool
	KeyGeneration                    int64
	ClientPublicKeyFingerprintSHA256 string
	CertFingerprintSHA256            *string
	CertNotAfter                     *time.Time
	AnchorMAC                        string
	raw                              Value
}

func (i Identity) Value() Value            { return i.raw.Clone() }
func (i Identity) WithoutAnchorMAC() Value { return i.raw.WithoutKeys("anchor_mac") }

func ParseIdentityValue(v Value, integrityKey []byte) (Identity, *ValidationError) {
	fields, err := exactObject(v, "identity", []string{
		"schema", "probe_id", "identity_epoch", "iface", "initialized",
		"first_initialized_at", "reset_generation", "reset_id", "reset_cleanup_complete",
		"key_generation", "client_public_key_fingerprint_sha256",
		"cert_fingerprint_sha256", "cert_not_after", "anchor_mac",
	})
	if err != nil {
		return Identity{}, err
	}
	if err := requireSchema(fields, SchemaIdentity, "identity"); err != nil {
		return Identity{}, err
	}
	probeID, err := stringField(fields, "probe_id", "identity")
	if err != nil || !isProbeID(probeID) {
		return Identity{}, fail(ERR_SCHEMA, "identity.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "identity")
	if err != nil || !isUUIDv4(epoch) {
		return Identity{}, fail(ERR_SCHEMA, "identity.identity_epoch")
	}
	iface, err := stringField(fields, "iface", "identity")
	if err != nil || !isIface(iface) {
		return Identity{}, fail(ERR_SCHEMA, "identity.iface")
	}
	initialized, err := boolField(fields, "initialized", "identity")
	if err != nil || !initialized {
		return Identity{}, fail(ERR_SCHEMA, "identity.initialized")
	}
	firstText, err := stringField(fields, "first_initialized_at", "identity")
	if err != nil {
		return Identity{}, err
	}
	firstAt, err := parseUTC(firstText, "identity.first_initialized_at")
	if err != nil {
		return Identity{}, err
	}
	resetGen, err := intField(fields, "reset_generation", "identity")
	if err != nil || resetGen < 0 {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_generation")
	}
	resetID, err := nullableStringField(fields, "reset_id", "identity")
	if err != nil {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_id")
	}
	if resetID != nil && !isUUIDv4(*resetID) {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_id")
	}
	if resetGen == 0 && resetID != nil {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_id")
	}
	if resetGen > 0 && resetID == nil {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_id")
	}
	clean, err := boolField(fields, "reset_cleanup_complete", "identity")
	if err != nil {
		return Identity{}, err
	}
	if resetGen == 0 && !clean {
		return Identity{}, fail(ERR_SCHEMA, "identity.reset_cleanup_complete")
	}
	keyGen, err := intField(fields, "key_generation", "identity")
	if err != nil || keyGen < 1 {
		return Identity{}, fail(ERR_SCHEMA, "identity.key_generation")
	}
	clientFP, err := stringField(fields, "client_public_key_fingerprint_sha256", "identity")
	if err != nil || !isHex64(clientFP) {
		return Identity{}, fail(ERR_SCHEMA, "identity.client_public_key_fingerprint_sha256")
	}
	certFP, err := nullableStringField(fields, "cert_fingerprint_sha256", "identity")
	if err != nil {
		return Identity{}, fail(ERR_SCHEMA, "identity.cert_fingerprint_sha256")
	}
	if certFP != nil && !isHex64(*certFP) {
		return Identity{}, fail(ERR_SCHEMA, "identity.cert_fingerprint_sha256")
	}
	certText, err := nullableStringField(fields, "cert_not_after", "identity")
	if err != nil {
		return Identity{}, fail(ERR_SCHEMA, "identity.cert_not_after")
	}
	var certNotAfter *time.Time
	if certText != nil {
		t, err := parseUTC(*certText, "identity.cert_not_after")
		if err != nil {
			return Identity{}, err
		}
		certNotAfter = &t
	}
	if (certFP == nil) != (certNotAfter == nil) {
		return Identity{}, fail(ERR_SCHEMA, "identity.cert_not_after")
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_IDENTITY_MAC, "identity")
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		Schema: SchemaIdentity, ProbeID: probeID, IdentityEpoch: epoch, Iface: iface,
		Initialized: initialized, FirstInitializedAt: firstAt, ResetGeneration: resetGen,
		ResetID: resetID, ResetCleanupComplete: clean, KeyGeneration: keyGen,
		ClientPublicKeyFingerprintSHA256: clientFP, CertFingerprintSHA256: certFP,
		CertNotAfter: certNotAfter, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func ParseIdentity(data []byte, integrityKey []byte) (Identity, *ValidationError) {
	v, err := ParseStrictJSON(data, SmallParseLimits)
	if err != nil {
		return Identity{}, err
	}
	return ParseIdentityValue(v, integrityKey)
}

type Progress struct {
	Schema                             string
	ProbeID                            string
	IdentityEpoch                      string
	ResetGeneration                    int64
	ResetID                            *string
	ResetCleanupComplete               bool
	KeyGeneration                      int64
	CommittedStateRevision             *int64
	CommittedRecordsDigestSHA256       *string
	AppliedStateRevision               *int64
	AppliedRecordsDigestSHA256         *string
	AppliedAt                          *time.Time
	StateRevisionFloor                 int64
	AuditLastSeq                       int64
	AuditLastEventHash                 string
	PublishedCursor                    int64
	PublishedBatchID                   *string
	PublishedBatchDigestSHA256         *string
	PublishedLastSeq                   *int64
	LastAckSeq                         int64
	LastAckFieldsDigestSHA256          *string
	LastAckBatchID                     *string
	LastAckBatchDigestSHA256           *string
	LastAckAccepted                    *bool
	LastAckRetryable                   *bool
	LastAckReasonCode                  *string
	LastAckLastSeq                     *int64
	LastAckAt                          *time.Time
	LastAckPlatformStateRevision       *int64
	LastAckPlatformRecordsDigestSHA256 *string
	HistorySHA256                      string
	KeyringRevision                    int64
	KeyringSHA256                      string
	LastWallClockAt                    time.Time
	AnchorMAC                          string
	raw                                Value
}

func (p Progress) Value() Value            { return p.raw.Clone() }
func (p Progress) WithoutAnchorMAC() Value { return p.raw.WithoutKeys("anchor_mac") }

func ParseProgressValue(v Value, integrityKey []byte) (Progress, *ValidationError) {
	fields, err := exactObject(v, "progress", []string{
		"schema", "probe_id", "identity_epoch", "reset_generation", "reset_id",
		"reset_cleanup_complete", "key_generation", "committed_state_revision",
		"committed_records_digest_sha256", "applied_state_revision",
		"applied_records_digest_sha256", "applied_at", "state_revision_floor",
		"audit_last_seq", "audit_last_event_hash", "published_cursor",
		"published_batch_id", "published_batch_digest_sha256", "published_last_seq",
		"last_ack_seq", "last_ack_fields_digest_sha256", "last_ack_batch_id",
		"last_ack_batch_digest_sha256", "last_ack_accepted", "last_ack_retryable",
		"last_ack_reason_code", "last_ack_last_seq", "last_ack_at",
		"last_ack_platform_state_revision", "last_ack_platform_records_digest_sha256",
		"history_sha256", "keyring_revision", "keyring_sha256", "last_wall_clock_at",
		"anchor_mac",
	})
	if err != nil {
		return Progress{}, err
	}
	if err := requireSchema(fields, SchemaProgress, "progress"); err != nil {
		return Progress{}, err
	}
	probeID, err := stringField(fields, "probe_id", "progress")
	if err != nil || !isProbeID(probeID) {
		return Progress{}, fail(ERR_SCHEMA, "progress.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "progress")
	if err != nil || !isUUIDv4(epoch) {
		return Progress{}, fail(ERR_SCHEMA, "progress.identity_epoch")
	}
	resetGen, err := intField(fields, "reset_generation", "progress")
	if err != nil || resetGen < 0 {
		return Progress{}, fail(ERR_SCHEMA, "progress.reset_generation")
	}
	resetID, err := nullableStringField(fields, "reset_id", "progress")
	if err != nil || (resetID != nil && !isUUIDv4(*resetID)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.reset_id")
	}
	if (resetGen == 0) != (resetID == nil) {
		return Progress{}, fail(ERR_SCHEMA, "progress.reset_id")
	}
	clean, err := boolField(fields, "reset_cleanup_complete", "progress")
	if err != nil {
		return Progress{}, err
	}
	if resetGen == 0 && !clean {
		return Progress{}, fail(ERR_SCHEMA, "progress.reset_cleanup_complete")
	}
	keyGen, err := intField(fields, "key_generation", "progress")
	if err != nil || keyGen < 1 {
		return Progress{}, fail(ERR_SCHEMA, "progress.key_generation")
	}
	committedRev, err := nullableIntField(fields, "committed_state_revision", "progress")
	if err != nil || (committedRev != nil && *committedRev < 0) {
		return Progress{}, fail(ERR_SCHEMA, "progress.committed_state_revision")
	}
	committedDigest, err := nullableStringField(fields, "committed_records_digest_sha256", "progress")
	if err != nil || (committedDigest != nil && !isHex64(*committedDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.committed_records_digest_sha256")
	}
	if (committedRev == nil) != (committedDigest == nil) {
		return Progress{}, fail(ERR_SCHEMA, "progress.committed")
	}
	appliedRev, err := nullableIntField(fields, "applied_state_revision", "progress")
	if err != nil || (appliedRev != nil && *appliedRev < 0) {
		return Progress{}, fail(ERR_SCHEMA, "progress.applied_state_revision")
	}
	appliedDigest, err := nullableStringField(fields, "applied_records_digest_sha256", "progress")
	if err != nil || (appliedDigest != nil && !isHex64(*appliedDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.applied_records_digest_sha256")
	}
	appliedAtText, err := nullableStringField(fields, "applied_at", "progress")
	if err != nil {
		return Progress{}, fail(ERR_SCHEMA, "progress.applied_at")
	}
	var appliedAt *time.Time
	if appliedAtText != nil {
		t, err := parseUTC(*appliedAtText, "progress.applied_at")
		if err != nil {
			return Progress{}, err
		}
		appliedAt = &t
	}
	if (appliedRev == nil) != (appliedDigest == nil) || (appliedRev == nil) != (appliedAt == nil) {
		return Progress{}, fail(ERR_SCHEMA, "progress.applied")
	}
	floor, err := intField(fields, "state_revision_floor", "progress")
	if err != nil || floor < -1 {
		return Progress{}, fail(ERR_SCHEMA, "progress.state_revision_floor")
	}
	auditSeq, err := intField(fields, "audit_last_seq", "progress")
	if err != nil || auditSeq < 1 {
		return Progress{}, fail(ERR_SCHEMA, "progress.audit_last_seq")
	}
	auditHash, err := stringField(fields, "audit_last_event_hash", "progress")
	if err != nil || !isHex64(auditHash) {
		return Progress{}, fail(ERR_SCHEMA, "progress.audit_last_event_hash")
	}
	pubCursor, err := intField(fields, "published_cursor", "progress")
	if err != nil || pubCursor < 0 {
		return Progress{}, fail(ERR_SCHEMA, "progress.published_cursor")
	}
	pubBatchID, err := nullableStringField(fields, "published_batch_id", "progress")
	if err != nil || (pubBatchID != nil && !isUUIDv4(*pubBatchID)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.published_batch_id")
	}
	pubBatchDigest, err := nullableStringField(fields, "published_batch_digest_sha256", "progress")
	if err != nil || (pubBatchDigest != nil && !isHex64(*pubBatchDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.published_batch_digest_sha256")
	}
	pubLastSeq, err := nullableIntField(fields, "published_last_seq", "progress")
	if err != nil || (pubLastSeq != nil && (*pubLastSeq < 0 || *pubLastSeq != pubCursor)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.published_last_seq")
	}
	if pubCursor == 0 {
		if pubBatchID != nil || pubBatchDigest != nil || pubLastSeq != nil {
			return Progress{}, fail(ERR_SCHEMA, "progress.published")
		}
	} else if pubBatchID == nil || pubBatchDigest == nil || pubLastSeq == nil {
		return Progress{}, fail(ERR_SCHEMA, "progress.published")
	}
	lastAckSeq, err := intField(fields, "last_ack_seq", "progress")
	if err != nil || lastAckSeq < 0 {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_seq")
	}
	lastAckDigest, err := nullableStringField(fields, "last_ack_fields_digest_sha256", "progress")
	if err != nil || (lastAckDigest != nil && !isHex64(*lastAckDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_fields_digest_sha256")
	}
	lastAckBatchID, err := nullableStringField(fields, "last_ack_batch_id", "progress")
	if err != nil || (lastAckBatchID != nil && !isUUIDv4(*lastAckBatchID)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_batch_id")
	}
	lastAckBatchDigest, err := nullableStringField(fields, "last_ack_batch_digest_sha256", "progress")
	if err != nil || (lastAckBatchDigest != nil && !isHex64(*lastAckBatchDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_batch_digest_sha256")
	}
	lastAckAccepted, err := nullableBoolField(fields, "last_ack_accepted", "progress")
	if err != nil {
		return Progress{}, err
	}
	lastAckRetryable, err := nullableBoolField(fields, "last_ack_retryable", "progress")
	if err != nil {
		return Progress{}, err
	}
	lastAckReason, err := nullableStringField(fields, "last_ack_reason_code", "progress")
	if err != nil || (lastAckReason != nil && !isFrozenErrorCode(*lastAckReason)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_reason_code")
	}
	lastAckLastSeq, err := nullableIntField(fields, "last_ack_last_seq", "progress")
	if err != nil || (lastAckLastSeq != nil && *lastAckLastSeq < 0) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_last_seq")
	}
	lastAckAtText, err := nullableStringField(fields, "last_ack_at", "progress")
	if err != nil {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_at")
	}
	var lastAckAt *time.Time
	if lastAckAtText != nil {
		t, err := parseUTC(*lastAckAtText, "progress.last_ack_at")
		if err != nil {
			return Progress{}, err
		}
		lastAckAt = &t
	}
	lastAckPlatformRev, err := nullableIntField(fields, "last_ack_platform_state_revision", "progress")
	if err != nil || (lastAckPlatformRev != nil && *lastAckPlatformRev < 0) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_platform_state_revision")
	}
	lastAckPlatformDigest, err := nullableStringField(fields, "last_ack_platform_records_digest_sha256", "progress")
	if err != nil || (lastAckPlatformDigest != nil && !isHex64(*lastAckPlatformDigest)) {
		return Progress{}, fail(ERR_SCHEMA, "progress.last_ack_platform_records_digest_sha256")
	}
	if lastAckSeq == 0 {
		if lastAckDigest != nil || lastAckBatchID != nil || lastAckBatchDigest != nil ||
			lastAckAccepted != nil || lastAckRetryable != nil || lastAckReason != nil ||
			lastAckLastSeq != nil || lastAckAt != nil || lastAckPlatformRev != nil || lastAckPlatformDigest != nil {
			return Progress{}, fail(ERR_SCHEMA, "progress.last_ack")
		}
	} else {
		if lastAckDigest == nil || lastAckBatchID == nil || lastAckBatchDigest == nil ||
			lastAckAccepted == nil || lastAckRetryable == nil || lastAckLastSeq == nil ||
			lastAckAt == nil || lastAckPlatformRev == nil || lastAckPlatformDigest == nil {
			return Progress{}, fail(ERR_SCHEMA, "progress.last_ack")
		}
		if *lastAckAccepted {
			if *lastAckRetryable || lastAckReason != nil {
				return Progress{}, fail(ERR_SCHEMA, "progress.last_ack")
			}
		} else if lastAckReason == nil {
			return Progress{}, fail(ERR_SCHEMA, "progress.last_ack")
		}
	}
	historySHA, err := stringField(fields, "history_sha256", "progress")
	if err != nil || !isHex64(historySHA) {
		return Progress{}, fail(ERR_SCHEMA, "progress.history_sha256")
	}
	keyringRev, err := intField(fields, "keyring_revision", "progress")
	if err != nil || keyringRev < 1 {
		return Progress{}, fail(ERR_SCHEMA, "progress.keyring_revision")
	}
	keyringSHA, err := stringField(fields, "keyring_sha256", "progress")
	if err != nil || !isHex64(keyringSHA) {
		return Progress{}, fail(ERR_SCHEMA, "progress.keyring_sha256")
	}
	lastWallText, err := stringField(fields, "last_wall_clock_at", "progress")
	if err != nil {
		return Progress{}, err
	}
	lastWall, err := parseUTC(lastWallText, "progress.last_wall_clock_at")
	if err != nil {
		return Progress{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_PROGRESS_MAC, "progress")
	if err != nil {
		return Progress{}, err
	}
	return Progress{
		Schema: SchemaProgress, ProbeID: probeID, IdentityEpoch: epoch,
		ResetGeneration: resetGen, ResetID: resetID, ResetCleanupComplete: clean,
		KeyGeneration: keyGen, CommittedStateRevision: committedRev,
		CommittedRecordsDigestSHA256: committedDigest, AppliedStateRevision: appliedRev,
		AppliedRecordsDigestSHA256: appliedDigest, AppliedAt: appliedAt,
		StateRevisionFloor: floor, AuditLastSeq: auditSeq, AuditLastEventHash: auditHash,
		PublishedCursor: pubCursor, PublishedBatchID: pubBatchID,
		PublishedBatchDigestSHA256: pubBatchDigest, PublishedLastSeq: pubLastSeq,
		LastAckSeq: lastAckSeq, LastAckFieldsDigestSHA256: lastAckDigest,
		LastAckBatchID: lastAckBatchID, LastAckBatchDigestSHA256: lastAckBatchDigest,
		LastAckAccepted: lastAckAccepted, LastAckRetryable: lastAckRetryable,
		LastAckReasonCode: lastAckReason, LastAckLastSeq: lastAckLastSeq,
		LastAckAt: lastAckAt, LastAckPlatformStateRevision: lastAckPlatformRev,
		LastAckPlatformRecordsDigestSHA256: lastAckPlatformDigest,
		HistorySHA256:                      historySHA, KeyringRevision: keyringRev, KeyringSHA256: keyringSHA,
		LastWallClockAt: lastWall, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func nullableBoolField(fields map[string]Value, key, field string) (*bool, *ValidationError) {
	v, ok := fields[key]
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	if v.IsNull() {
		return nil, nil
	}
	b, ok := v.Bool()
	if !ok {
		return nil, fail(ERR_SCHEMA, field+"."+key)
	}
	return &b, nil
}

type AckTxn struct {
	Schema                string
	ProbeID               string
	IdentityEpoch         string
	AckSeq                int64
	AckFieldsDigestSHA256 string
	BatchID               string
	BatchDigestSHA256     string
	AckedLastSeq          int64
	Accepted              bool
	Retryable             bool
	ReasonCode            *string
	PlatformStateRevision int64
	PlatformRecordsDigest string
	PublishedCursorTarget *int64
	EventType             string
	StartedAt             time.Time
	AnchorMAC             string
	raw                   Value
}

func (a AckTxn) Value() Value { return a.raw.Clone() }

func ParseAckTxnValue(v Value, integrityKey []byte) (AckTxn, *ValidationError) {
	fields, err := exactObject(v, "ack_txn", []string{
		"schema", "probe_id", "identity_epoch", "ack_seq", "ack_fields_digest_sha256",
		"batch_id", "batch_digest_sha256", "acked_last_seq", "accepted", "retryable",
		"reason_code", "platform_state_revision", "platform_records_digest_sha256",
		"published_cursor_target", "event_type", "started_at", "anchor_mac",
	})
	if err != nil {
		return AckTxn{}, err
	}
	if err := requireSchema(fields, SchemaAckTxn, "ack_txn"); err != nil {
		return AckTxn{}, err
	}
	probeID, err := stringField(fields, "probe_id", "ack_txn")
	if err != nil || !isProbeID(probeID) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "ack_txn")
	if err != nil || !isUUIDv4(epoch) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.identity_epoch")
	}
	ackSeq, err := intField(fields, "ack_seq", "ack_txn")
	if err != nil || ackSeq < 1 {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.ack_seq")
	}
	ackDigest, err := stringField(fields, "ack_fields_digest_sha256", "ack_txn")
	if err != nil || !isHex64(ackDigest) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.ack_fields_digest_sha256")
	}
	batchID, err := stringField(fields, "batch_id", "ack_txn")
	if err != nil || !isUUIDv4(batchID) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.batch_id")
	}
	batchDigest, err := stringField(fields, "batch_digest_sha256", "ack_txn")
	if err != nil || !isHex64(batchDigest) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.batch_digest_sha256")
	}
	ackedLast, err := intField(fields, "acked_last_seq", "ack_txn")
	if err != nil || ackedLast < 0 {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.acked_last_seq")
	}
	accepted, err := boolField(fields, "accepted", "ack_txn")
	if err != nil {
		return AckTxn{}, err
	}
	retryable, err := boolField(fields, "retryable", "ack_txn")
	if err != nil {
		return AckTxn{}, err
	}
	reason, err := nullableStringField(fields, "reason_code", "ack_txn")
	if err != nil || (reason != nil && !isFrozenErrorCode(*reason)) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.reason_code")
	}
	platformRev, err := intField(fields, "platform_state_revision", "ack_txn")
	if err != nil || platformRev < 0 {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.platform_state_revision")
	}
	platformDigest, err := stringField(fields, "platform_records_digest_sha256", "ack_txn")
	if err != nil || !isHex64(platformDigest) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.platform_records_digest_sha256")
	}
	cursorTarget, err := nullableIntField(fields, "published_cursor_target", "ack_txn")
	if err != nil || (cursorTarget != nil && *cursorTarget < 0) {
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.published_cursor_target")
	}
	eventType, err := stringField(fields, "event_type", "ack_txn")
	if err != nil {
		return AckTxn{}, err
	}
	switch eventType {
	case "AUDIT_BATCH_ACKED", "AUDIT_BATCH_NACK_RETRYABLE", "AUDIT_BATCH_QUARANTINED":
	default:
		return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.event_type")
	}
	if accepted {
		if retryable || reason != nil || eventType != "AUDIT_BATCH_ACKED" ||
			cursorTarget == nil || *cursorTarget != ackedLast {
			return AckTxn{}, fail(ERR_SCHEMA, "ack_txn")
		}
	} else {
		if reason == nil || cursorTarget != nil {
			return AckTxn{}, fail(ERR_SCHEMA, "ack_txn")
		}
		wantEvent := "AUDIT_BATCH_QUARANTINED"
		if retryable {
			wantEvent = "AUDIT_BATCH_NACK_RETRYABLE"
		}
		if eventType != wantEvent {
			return AckTxn{}, fail(ERR_SCHEMA, "ack_txn.event_type")
		}
	}
	startedText, err := stringField(fields, "started_at", "ack_txn")
	if err != nil {
		return AckTxn{}, err
	}
	started, err := parseUTC(startedText, "ack_txn.started_at")
	if err != nil {
		return AckTxn{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "ack_txn")
	if err != nil {
		return AckTxn{}, err
	}
	return AckTxn{
		Schema: SchemaAckTxn, ProbeID: probeID, IdentityEpoch: epoch, AckSeq: ackSeq,
		AckFieldsDigestSHA256: ackDigest, BatchID: batchID, BatchDigestSHA256: batchDigest,
		AckedLastSeq: ackedLast, Accepted: accepted, Retryable: retryable,
		ReasonCode: reason, PlatformStateRevision: platformRev,
		PlatformRecordsDigest: platformDigest, PublishedCursorTarget: cursorTarget,
		EventType: eventType, StartedAt: started, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

type ResetMarker struct {
	Schema                        string
	ProbeID                       string
	IdentityEpoch                 string
	ResetID                       string
	ResetGeneration               int64
	PreviousStateRevision         *int64
	PreviousRecordsDigestSHA256   *string
	PreviousCertFingerprintSHA256 *string
	Actor                         Actor
	Reason                        string
	StartedAt                     time.Time
	AnchorMAC                     string
	raw                           Value
}

func (r ResetMarker) Value() Value { return r.raw.Clone() }

func ParseResetMarkerValue(v Value, integrityKey []byte) (ResetMarker, *ValidationError) {
	fields, err := exactObject(v, "reset_marker", []string{
		"schema", "probe_id", "identity_epoch", "reset_id", "reset_generation",
		"previous_state_revision", "previous_records_digest_sha256",
		"previous_cert_fingerprint_sha256", "actor", "reason", "started_at", "anchor_mac",
	})
	if err != nil {
		return ResetMarker{}, err
	}
	if err := requireSchema(fields, SchemaResetMarker, "reset_marker"); err != nil {
		return ResetMarker{}, err
	}
	probeID, err := stringField(fields, "probe_id", "reset_marker")
	if err != nil || !isProbeID(probeID) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "reset_marker")
	if err != nil || !isUUIDv4(epoch) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.identity_epoch")
	}
	resetID, err := stringField(fields, "reset_id", "reset_marker")
	if err != nil || !isUUIDv4(resetID) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.reset_id")
	}
	resetGen, err := intField(fields, "reset_generation", "reset_marker")
	if err != nil || resetGen < 1 {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.reset_generation")
	}
	prevRev, err := nullableIntField(fields, "previous_state_revision", "reset_marker")
	if err != nil || (prevRev != nil && *prevRev < 0) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.previous_state_revision")
	}
	prevDigest, err := nullableStringField(fields, "previous_records_digest_sha256", "reset_marker")
	if err != nil || (prevDigest != nil && !isHex64(*prevDigest)) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.previous_records_digest_sha256")
	}
	prevCert, err := nullableStringField(fields, "previous_cert_fingerprint_sha256", "reset_marker")
	if err != nil || (prevCert != nil && !isHex64(*prevCert)) {
		return ResetMarker{}, fail(ERR_SCHEMA, "reset_marker.previous_cert_fingerprint_sha256")
	}
	actor, err := parseActorValue(fields["actor"], "reset_marker.actor")
	if err != nil {
		return ResetMarker{}, err
	}
	reason, err := stringField(fields, "reason", "reset_marker")
	if err != nil {
		return ResetMarker{}, err
	}
	if err := validateReasonText(reason, "reset_marker.reason"); err != nil {
		return ResetMarker{}, err
	}
	startedText, err := stringField(fields, "started_at", "reset_marker")
	if err != nil {
		return ResetMarker{}, err
	}
	started, err := parseUTC(startedText, "reset_marker.started_at")
	if err != nil {
		return ResetMarker{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "reset_marker")
	if err != nil {
		return ResetMarker{}, err
	}
	return ResetMarker{
		Schema: SchemaResetMarker, ProbeID: probeID, IdentityEpoch: epoch,
		ResetID: resetID, ResetGeneration: resetGen, PreviousStateRevision: prevRev,
		PreviousRecordsDigestSHA256: prevDigest, PreviousCertFingerprintSHA256: prevCert,
		Actor: actor, Reason: reason, StartedAt: started, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

type KeyringTxn struct {
	Schema           string
	ProbeID          string
	IdentityEpoch    string
	Mode             string
	PreviousRevision *int64
	PreviousSHA256   *string
	KeyringRevision  int64
	KeyringSHA256    string
	CandidateKeyring Keyring
	Actor            Actor
	Reason           string
	NextStep         string
	StartedAt        time.Time
	AnchorMAC        string
	raw              Value
}

func (k KeyringTxn) Value() Value { return k.raw.Clone() }

func ParseKeyringTxnValue(v Value, integrityKey []byte) (KeyringTxn, *ValidationError) {
	fields, err := exactObject(v, "keyring_txn", []string{
		"schema", "probe_id", "identity_epoch", "mode", "previous_revision",
		"previous_sha256", "keyring_revision", "keyring_sha256", "candidate_keyring",
		"actor", "reason", "next_step", "started_at", "anchor_mac",
	})
	if err != nil {
		return KeyringTxn{}, err
	}
	if err := requireSchema(fields, SchemaKeyringTxn, "keyring_txn"); err != nil {
		return KeyringTxn{}, err
	}
	probeID, err := stringField(fields, "probe_id", "keyring_txn")
	if err != nil || !isProbeID(probeID) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "keyring_txn")
	if err != nil || !isUUIDv4(epoch) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.identity_epoch")
	}
	mode, err := stringField(fields, "mode", "keyring_txn")
	if err != nil || (mode != "update" && mode != "recover") {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.mode")
	}
	prevRev, err := nullableIntField(fields, "previous_revision", "keyring_txn")
	if err != nil || (prevRev != nil && *prevRev < 1) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.previous_revision")
	}
	prevSHA, err := nullableStringField(fields, "previous_sha256", "keyring_txn")
	if err != nil || (prevSHA != nil && !isHex64(*prevSHA)) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.previous_sha256")
	}
	if (prevRev == nil) != (prevSHA == nil) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.previous")
	}
	rev, err := intField(fields, "keyring_revision", "keyring_txn")
	if err != nil || rev < 1 || (prevRev != nil && rev <= *prevRev) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.keyring_revision")
	}
	keyringSHA, err := stringField(fields, "keyring_sha256", "keyring_txn")
	if err != nil || !isHex64(keyringSHA) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.keyring_sha256")
	}
	candidate, err := ParseKeyringValue(fields["candidate_keyring"], integrityKey)
	if err != nil {
		return KeyringTxn{}, err
	}
	candidateSHA, err := candidate.SHA256()
	if err != nil {
		return KeyringTxn{}, err
	}
	if candidate.ProbeID != probeID || candidate.IdentityEpoch != epoch ||
		candidate.KeyringRevision != rev || !constantHexEqual(candidateSHA, keyringSHA) {
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.candidate_keyring")
	}
	actor, err := parseActorValue(fields["actor"], "keyring_txn.actor")
	if err != nil {
		return KeyringTxn{}, err
	}
	reason, err := stringField(fields, "reason", "keyring_txn")
	if err != nil {
		return KeyringTxn{}, err
	}
	if err := validateReasonText(reason, "keyring_txn.reason"); err != nil {
		return KeyringTxn{}, err
	}
	next, err := stringField(fields, "next_step", "keyring_txn")
	if err != nil {
		return KeyringTxn{}, err
	}
	switch next {
	case "WRITE_KEYRING", "UPDATE_PROGRESS", "APPEND_AUDIT":
	default:
		return KeyringTxn{}, fail(ERR_SCHEMA, "keyring_txn.next_step")
	}
	startedText, err := stringField(fields, "started_at", "keyring_txn")
	if err != nil {
		return KeyringTxn{}, err
	}
	started, err := parseUTC(startedText, "keyring_txn.started_at")
	if err != nil {
		return KeyringTxn{}, err
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "keyring_txn")
	if err != nil {
		return KeyringTxn{}, err
	}
	return KeyringTxn{
		Schema: SchemaKeyringTxn, ProbeID: probeID, IdentityEpoch: epoch, Mode: mode,
		PreviousRevision: prevRev, PreviousSHA256: prevSHA, KeyringRevision: rev,
		KeyringSHA256: keyringSHA, CandidateKeyring: candidate, Actor: actor,
		Reason: reason, NextStep: next, StartedAt: started, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

type InitSwap struct {
	Schema           string
	SwapID           string
	StagingName      string
	PrevName         string
	ReceiptSHA256    string
	NewIdentityEpoch string
	AnchorMAC        string
	raw              Value
}

func (i InitSwap) Value() Value { return i.raw.Clone() }

func ParseInitSwapValue(v Value, integrityKey []byte) (InitSwap, *ValidationError) {
	fields, err := exactObject(v, "init_swap", []string{
		"schema", "swap_id", "staging_name", "prev_name", "receipt_sha256",
		"new_identity_epoch", "anchor_mac",
	})
	if err != nil {
		return InitSwap{}, err
	}
	if err := requireSchema(fields, SchemaInitSwap, "init_swap"); err != nil {
		return InitSwap{}, err
	}
	swapID, err := stringField(fields, "swap_id", "init_swap")
	if err != nil || !isUUIDv4(swapID) {
		return InitSwap{}, fail(ERR_SCHEMA, "init_swap.swap_id")
	}
	staging, err := stringField(fields, "staging_name", "init_swap")
	if err != nil || !validInitStagingName(staging) {
		return InitSwap{}, fail(ERR_SCHEMA, "init_swap.staging_name")
	}
	prev, err := stringField(fields, "prev_name", "init_swap")
	if err != nil || !validInitPrevName(prev) {
		return InitSwap{}, fail(ERR_SCHEMA, "init_swap.prev_name")
	}
	receiptSHA, err := stringField(fields, "receipt_sha256", "init_swap")
	if err != nil || !isHex64(receiptSHA) {
		return InitSwap{}, fail(ERR_SCHEMA, "init_swap.receipt_sha256")
	}
	epoch, err := stringField(fields, "new_identity_epoch", "init_swap")
	if err != nil || !isUUIDv4(epoch) {
		return InitSwap{}, fail(ERR_SCHEMA, "init_swap.new_identity_epoch")
	}
	mac, err := validateWrappedMAC(v, integrityKey, DOMAIN_LOCAL_FILE_MAC, "init_swap")
	if err != nil {
		return InitSwap{}, err
	}
	return InitSwap{
		Schema: SchemaInitSwap, SwapID: swapID, StagingName: staging, PrevName: prev,
		ReceiptSHA256: receiptSHA, NewIdentityEpoch: epoch, AnchorMAC: mac, raw: v.Clone(),
	}, nil
}

func validInitStagingName(s string) bool {
	if len(s) != len(InitStagingDirPrefix)+36 || s[:len(InitStagingDirPrefix)] != InitStagingDirPrefix {
		return false
	}
	return isUUIDv4(s[len(InitStagingDirPrefix):])
}

func validInitPrevName(s string) bool {
	if len(s) != len(InitPrevDirPrefix)+36 || s[:len(InitPrevDirPrefix)] != InitPrevDirPrefix {
		return false
	}
	return isUUIDv4(s[len(InitPrevDirPrefix):])
}
