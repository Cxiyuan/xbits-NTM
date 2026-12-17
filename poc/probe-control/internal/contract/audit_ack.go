package contract

import "time"

type AuditAck struct {
	Schema                string
	ProbeID               string
	IdentityEpoch         string
	BatchID               string
	BatchDigestSHA256     string
	Accepted              bool
	Retryable             bool
	AckSeq                int64
	LastSeq               int64
	ReasonCode            *string
	PlatformStateRevision int64
	PlatformRecordsDigest string
	GeneratedAt           time.Time
	ExpiresAt             time.Time
	Signature             Signature
	AckFieldsDigestSHA256 string
	raw                   Value
}

func (a AuditAck) Value() Value            { return a.raw.Clone() }
func (a AuditAck) WithoutSignature() Value { return a.raw.WithoutKeys("signature") }

func AckFieldsDigest(withoutSignature Value) (string, *ValidationError) {
	canon, err := Canonicalize(withoutSignature)
	if err != nil {
		return "", err
	}
	return sha256HexBytes(canon), nil
}

func ParseAuditAckValue(v Value) (AuditAck, *ValidationError) {
	fields, err := exactObject(v, "audit_ack", []string{
		"schema", "probe_id", "identity_epoch", "batch_id", "batch_digest_sha256",
		"accepted", "retryable", "ack_seq", "last_seq", "reason_code",
		"platform_state_revision", "platform_records_digest_sha256",
		"generated_at", "expires_at", "signature",
	})
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	if err := requireSchema(fields, SchemaAuditAck, "audit_ack"); err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	probeID, err := stringField(fields, "probe_id", "audit_ack")
	if err != nil || !isProbeID(probeID) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.probe_id")
	}
	epoch, err := stringField(fields, "identity_epoch", "audit_ack")
	if err != nil || !isUUIDv4(epoch) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.identity_epoch")
	}
	batchID, err := stringField(fields, "batch_id", "audit_ack")
	if err != nil || !isUUIDv4(batchID) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.batch_id")
	}
	batchDigest, err := stringField(fields, "batch_digest_sha256", "audit_ack")
	if err != nil || !isHex64(batchDigest) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.batch_digest_sha256")
	}
	accepted, err := boolField(fields, "accepted", "audit_ack")
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	retryable, err := boolField(fields, "retryable", "audit_ack")
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	ackSeq, err := intField(fields, "ack_seq", "audit_ack")
	if err != nil || ackSeq < 1 {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.ack_seq")
	}
	lastSeq, err := intField(fields, "last_seq", "audit_ack")
	if err != nil || lastSeq < 0 {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.last_seq")
	}
	reason, err := nullableStringField(fields, "reason_code", "audit_ack")
	if err != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.reason_code")
	}
	if reason != nil && !isFrozenErrorCode(*reason) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.reason_code")
	}
	platformRev, err := intField(fields, "platform_state_revision", "audit_ack")
	if err != nil || platformRev < 0 {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.platform_state_revision")
	}
	platformDigest, err := stringField(fields, "platform_records_digest_sha256", "audit_ack")
	if err != nil || !isHex64(platformDigest) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.platform_records_digest_sha256")
	}
	generatedText, err := stringField(fields, "generated_at", "audit_ack")
	if err != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.generated_at")
	}
	generated, err := parseUTC(generatedText, "audit_ack.generated_at")
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	expiresText, err := stringField(fields, "expires_at", "audit_ack")
	if err != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.expires_at")
	}
	expires, err := parseUTC(expiresText, "audit_ack.expires_at")
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	window := expires.Sub(generated)
	if window < time.Second || window > 300*time.Second {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.expires_at")
	}
	sig, err := parseSignatureValue(fields["signature"], "audit_ack.signature")
	if err != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.signature")
	}
	if accepted {
		if retryable || reason != nil {
			return AuditAck{}, fail(ERR_AUDIT_ACK_MISMATCH, "audit_ack.accepted")
		}
	} else if reason == nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_MISMATCH, "audit_ack.reason_code")
	}
	digest, hashErr := AckFieldsDigest(v.WithoutKeys("signature"))
	if hashErr != nil {
		return AuditAck{}, normalizeAuditAckError(hashErr)
	}
	return AuditAck{
		Schema: SchemaAuditAck, ProbeID: probeID, IdentityEpoch: epoch, BatchID: batchID,
		BatchDigestSHA256: batchDigest, Accepted: accepted, Retryable: retryable,
		AckSeq: ackSeq, LastSeq: lastSeq, ReasonCode: reason,
		PlatformStateRevision: platformRev, PlatformRecordsDigest: platformDigest,
		GeneratedAt: generated, ExpiresAt: expires, Signature: sig,
		AckFieldsDigestSHA256: digest, raw: v.Clone(),
	}, nil
}

func ValidateAuditAck(raw []byte, keys Keyring, now time.Time) (AuditAck, *ValidationError) {
	v, err := ParseStrictJSON(raw, SmallParseLimits)
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	sig, generated, sigErr := extractEnvelopeSignature(v)
	if sigErr != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.signature")
	}
	if err := keys.VerifySignature(sig, DOMAIN_AUDIT_ACK, v.WithoutKeys("signature"), generated, now, true); err != nil {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.signature")
	}
	ack, err := ParseAuditAckValue(v)
	if err != nil {
		return AuditAck{}, normalizeAuditAckError(err)
	}
	if ack.GeneratedAt.After(now.Add(5 * time.Second)) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.generated_at")
	}
	if ack.ExpiresAt.Before(now.Add(-5 * time.Second)) {
		return AuditAck{}, fail(ERR_AUDIT_ACK_SIGNATURE, "audit_ack.expires_at")
	}
	return ack, nil
}

// ParseAuditAckValue reports every request/format/authentication error as
// ERR_AUDIT_ACK_SIGNATURE. Resource-limit failures retain ERR_LIMIT, and
// semantically contradictory negative-ACK flags remain ERR_AUDIT_ACK_MISMATCH.
func normalizeAuditAckError(err *ValidationError) *ValidationError {
	if err == nil || err.Code == ERR_AUDIT_ACK_SIGNATURE || err.Code == ERR_AUDIT_ACK_MISMATCH || err.Code == ERR_LIMIT {
		return err
	}
	return fail(ERR_AUDIT_ACK_SIGNATURE, err.Field)
}

type AuditBatchRef struct {
	BatchID           string
	BatchDigestSHA256 string
	LastSeq           int64
}

type AuditQuarantineRef struct {
	BatchID           string
	BatchDigestSHA256 string
	Unquarantined     bool
}

type AuditAckState struct {
	LastAckSeq                int64
	LastAckFieldsDigestSHA256 *string
	Outbox                    *AuditBatchRef
	Quarantine                *AuditQuarantineRef
}

type AuditAckDecision struct {
	Outcome         string
	UpdateLastAck   bool
	AdvanceCursor   bool
	WriteQuarantine bool
	RunReconcile    bool
	PublishedTarget *int64
	EventType       string
}

func EvaluateAuditAck(ack AuditAck, state AuditAckState) (AuditAckDecision, *ValidationError) {
	if ack.AckSeq == state.LastAckSeq {
		if state.LastAckFieldsDigestSHA256 != nil &&
			constantHexEqual(*state.LastAckFieldsDigestSHA256, ack.AckFieldsDigestSHA256) {
			return AuditAckDecision{Outcome: "DUPLICATE_NOOP"}, nil
		}
		return AuditAckDecision{}, fail(ERR_AUDIT_ACK_MISMATCH, "ack_seq")
	}
	if ack.AckSeq < state.LastAckSeq {
		return AuditAckDecision{}, fail(ERR_AUDIT_ACK_REPLAY, "ack_seq")
	}
	if state.Outbox == nil ||
		state.Outbox.BatchID != ack.BatchID ||
		state.Outbox.BatchDigestSHA256 != ack.BatchDigestSHA256 ||
		state.Outbox.LastSeq != ack.LastSeq {
		return AuditAckDecision{}, fail(ERR_AUDIT_ACK_MISMATCH, "outbox")
	}
	if state.Quarantine != nil && !state.Quarantine.Unquarantined {
		return AuditAckDecision{}, fail(ERR_AUDIT_QUARANTINED, "quarantine")
	}
	decision := AuditAckDecision{UpdateLastAck: true}
	if ack.Accepted {
		target := ack.LastSeq
		decision.Outcome = "ACCEPTED"
		decision.AdvanceCursor = true
		decision.PublishedTarget = &target
		decision.EventType = "AUDIT_BATCH_ACKED"
		decision.RunReconcile = true
	} else if ack.Retryable {
		decision.Outcome = "NACK_RETRYABLE"
		decision.EventType = "AUDIT_BATCH_NACK_RETRYABLE"
	} else {
		decision.Outcome = "QUARANTINED"
		decision.WriteQuarantine = true
		decision.EventType = "AUDIT_BATCH_QUARANTINED"
	}
	return decision, nil
}
