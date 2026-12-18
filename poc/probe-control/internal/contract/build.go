package contract

// Minimal P2 export surface: builders for the ten local/recovery documents that
// P1 could only parse. Every builder emits exactly the frozen field set and
// re-parses its own output, so a caller can never persist a self-inconsistent
// document. No frozen schema, MAC domain or golden byte changes: the builders
// reuse SealMacFile/Parse*Value unchanged.
//
// MAC domains follow local_exact.go: identity uses DOMAIN_IDENTITY_MAC,
// progress uses DOMAIN_PROGRESS_MAC, and ack_txn/reset_marker/keyring_txn/
// init_swap use DOMAIN_LOCAL_FILE_MAC. audit_batch/recovery_receipt/
// recovery_txn/evidence_manifest are unkeyed.

func nullableBoolValue(b *bool) Value {
	if b == nil {
		return NullValue()
	}
	return BoolValue(*b)
}

// sealAndParse seals a local document with the given MAC domain and re-parses
// it, returning the parsed form and the sealed value.
func sealAndParse[T any](withoutMAC Value, integrityKey []byte, domain string, parse func(Value, []byte) (T, *ValidationError)) (T, Value, *ValidationError) {
	var zero T
	raw, err := SealMacFile(withoutMAC, integrityKey, domain)
	if err != nil {
		return zero, Value{}, err
	}
	parsed, err := parse(raw, integrityKey)
	if err != nil {
		return zero, Value{}, err
	}
	return parsed, raw, nil
}

// BuildIdentityValue constructs and seals the identity document with
// DOMAIN_IDENTITY_MAC.
func BuildIdentityValue(i Identity, integrityKey []byte) (Identity, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                               StringValue(SchemaIdentity),
		"probe_id":                             StringValue(i.ProbeID),
		"identity_epoch":                       StringValue(i.IdentityEpoch),
		"iface":                                StringValue(i.Iface),
		"initialized":                          BoolValue(i.Initialized),
		"first_initialized_at":                 StringValue(formatUTC(i.FirstInitializedAt)),
		"reset_generation":                     IntValue(i.ResetGeneration),
		"reset_id":                             nullableStringValue(i.ResetID),
		"reset_cleanup_complete":               BoolValue(i.ResetCleanupComplete),
		"key_generation":                       IntValue(i.KeyGeneration),
		"client_public_key_fingerprint_sha256": StringValue(i.ClientPublicKeyFingerprintSHA256),
		"cert_fingerprint_sha256":              nullableStringValue(i.CertFingerprintSHA256),
		"cert_not_after":                       nullableTimeValue(i.CertNotAfter),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_IDENTITY_MAC, ParseIdentityValue)
}

// BuildProgressValue constructs and seals the progress document with
// DOMAIN_PROGRESS_MAC.
func BuildProgressValue(p Progress, integrityKey []byte) (Progress, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                                  StringValue(SchemaProgress),
		"probe_id":                                StringValue(p.ProbeID),
		"identity_epoch":                          StringValue(p.IdentityEpoch),
		"reset_generation":                        IntValue(p.ResetGeneration),
		"reset_id":                                nullableStringValue(p.ResetID),
		"reset_cleanup_complete":                  BoolValue(p.ResetCleanupComplete),
		"key_generation":                          IntValue(p.KeyGeneration),
		"committed_state_revision":                nullableIntValue(p.CommittedStateRevision),
		"committed_records_digest_sha256":         nullableStringValue(p.CommittedRecordsDigestSHA256),
		"applied_state_revision":                  nullableIntValue(p.AppliedStateRevision),
		"applied_records_digest_sha256":           nullableStringValue(p.AppliedRecordsDigestSHA256),
		"applied_at":                              nullableTimeValue(p.AppliedAt),
		"state_revision_floor":                    IntValue(p.StateRevisionFloor),
		"audit_last_seq":                          IntValue(p.AuditLastSeq),
		"audit_last_event_hash":                   StringValue(p.AuditLastEventHash),
		"published_cursor":                        IntValue(p.PublishedCursor),
		"published_batch_id":                      nullableStringValue(p.PublishedBatchID),
		"published_batch_digest_sha256":           nullableStringValue(p.PublishedBatchDigestSHA256),
		"published_last_seq":                      nullableIntValue(p.PublishedLastSeq),
		"last_ack_seq":                            IntValue(p.LastAckSeq),
		"last_ack_fields_digest_sha256":           nullableStringValue(p.LastAckFieldsDigestSHA256),
		"last_ack_batch_id":                       nullableStringValue(p.LastAckBatchID),
		"last_ack_batch_digest_sha256":            nullableStringValue(p.LastAckBatchDigestSHA256),
		"last_ack_accepted":                       nullableBoolValue(p.LastAckAccepted),
		"last_ack_retryable":                      nullableBoolValue(p.LastAckRetryable),
		"last_ack_reason_code":                    nullableStringValue(p.LastAckReasonCode),
		"last_ack_last_seq":                       nullableIntValue(p.LastAckLastSeq),
		"last_ack_at":                             nullableTimeValue(p.LastAckAt),
		"last_ack_platform_state_revision":        nullableIntValue(p.LastAckPlatformStateRevision),
		"last_ack_platform_records_digest_sha256": nullableStringValue(p.LastAckPlatformRecordsDigestSHA256),
		"history_sha256":                          StringValue(p.HistorySHA256),
		"keyring_revision":                        IntValue(p.KeyringRevision),
		"keyring_sha256":                          StringValue(p.KeyringSHA256),
		"last_wall_clock_at":                      StringValue(formatUTC(p.LastWallClockAt)),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_PROGRESS_MAC, ParseProgressValue)
}

// BuildAckTxnValue constructs and seals the ACK transaction document with
// DOMAIN_LOCAL_FILE_MAC.
func BuildAckTxnValue(a AckTxn, integrityKey []byte) (AckTxn, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                         StringValue(SchemaAckTxn),
		"probe_id":                       StringValue(a.ProbeID),
		"identity_epoch":                 StringValue(a.IdentityEpoch),
		"ack_seq":                        IntValue(a.AckSeq),
		"ack_fields_digest_sha256":       StringValue(a.AckFieldsDigestSHA256),
		"batch_id":                       StringValue(a.BatchID),
		"batch_digest_sha256":            StringValue(a.BatchDigestSHA256),
		"acked_last_seq":                 IntValue(a.AckedLastSeq),
		"accepted":                       BoolValue(a.Accepted),
		"retryable":                      BoolValue(a.Retryable),
		"reason_code":                    nullableStringValue(a.ReasonCode),
		"platform_state_revision":        IntValue(a.PlatformStateRevision),
		"platform_records_digest_sha256": StringValue(a.PlatformRecordsDigest),
		"published_cursor_target":        nullableIntValue(a.PublishedCursorTarget),
		"event_type":                     StringValue(a.EventType),
		"started_at":                     StringValue(formatUTC(a.StartedAt)),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_LOCAL_FILE_MAC, ParseAckTxnValue)
}

// BuildResetMarkerValue constructs and seals the reset marker with
// DOMAIN_LOCAL_FILE_MAC.
func BuildResetMarkerValue(r ResetMarker, integrityKey []byte) (ResetMarker, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":                           StringValue(SchemaResetMarker),
		"probe_id":                         StringValue(r.ProbeID),
		"identity_epoch":                   StringValue(r.IdentityEpoch),
		"reset_id":                         StringValue(r.ResetID),
		"reset_generation":                 IntValue(r.ResetGeneration),
		"previous_state_revision":          nullableIntValue(r.PreviousStateRevision),
		"previous_records_digest_sha256":   nullableStringValue(r.PreviousRecordsDigestSHA256),
		"previous_cert_fingerprint_sha256": nullableStringValue(r.PreviousCertFingerprintSHA256),
		"actor":                            actorValue(r.Actor),
		"reason":                           StringValue(r.Reason),
		"started_at":                       StringValue(formatUTC(r.StartedAt)),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_LOCAL_FILE_MAC, ParseResetMarkerValue)
}

// BuildKeyringTxnValue constructs and seals the keyring transaction with
// DOMAIN_LOCAL_FILE_MAC. The candidate keyring must already be sealed; its
// digest is checked by ParseKeyringTxnValue against keyring_sha256.
func BuildKeyringTxnValue(k KeyringTxn, integrityKey []byte) (KeyringTxn, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":            StringValue(SchemaKeyringTxn),
		"probe_id":          StringValue(k.ProbeID),
		"identity_epoch":    StringValue(k.IdentityEpoch),
		"mode":              StringValue(k.Mode),
		"previous_revision": nullableIntValue(k.PreviousRevision),
		"previous_sha256":   nullableStringValue(k.PreviousSHA256),
		"keyring_revision":  IntValue(k.KeyringRevision),
		"keyring_sha256":    StringValue(k.KeyringSHA256),
		"candidate_keyring": k.CandidateKeyring.Value(),
		"actor":             actorValue(k.Actor),
		"reason":            StringValue(k.Reason),
		"next_step":         StringValue(k.NextStep),
		"started_at":        StringValue(formatUTC(k.StartedAt)),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_LOCAL_FILE_MAC, ParseKeyringTxnValue)
}

// BuildInitSwapValue constructs and seals the init directory swap record with
// DOMAIN_LOCAL_FILE_MAC.
func BuildInitSwapValue(s InitSwap, integrityKey []byte) (InitSwap, Value, *ValidationError) {
	withoutMAC := ObjectValue(map[string]Value{
		"schema":             StringValue(SchemaInitSwap),
		"swap_id":            StringValue(s.SwapID),
		"staging_name":       StringValue(s.StagingName),
		"prev_name":          StringValue(s.PrevName),
		"receipt_sha256":     StringValue(s.ReceiptSHA256),
		"new_identity_epoch": StringValue(s.NewIdentityEpoch),
	})
	return sealAndParse(withoutMAC, integrityKey, DOMAIN_LOCAL_FILE_MAC, ParseInitSwapValue)
}

// BuildAuditBatchValue constructs the audit batch and computes its frozen
// DOMAIN_AUDIT_BATCH digest over every field except batch_digest_sha256. Each
// event must be a parsed/built event value; a zero Value is rejected rather
// than serialized.
func BuildAuditBatchValue(b AuditBatch) (AuditBatch, Value, *ValidationError) {
	events := make([]Value, 0, len(b.Events))
	for _, e := range b.Events {
		if e.raw.Kind() != KindObject {
			return AuditBatch{}, Value{}, fail(ERR_SCHEMA, "audit_batch.events")
		}
		events = append(events, e.Value())
	}
	withoutDigest := ObjectValue(map[string]Value{
		"schema":                        StringValue(SchemaAuditBatch),
		"probe_id":                      StringValue(b.ProbeID),
		"identity_epoch":                StringValue(b.IdentityEpoch),
		"batch_id":                      StringValue(b.BatchID),
		"first_seq":                     IntValue(b.FirstSeq),
		"last_seq":                      IntValue(b.LastSeq),
		"applied_state_revision":        IntValue(b.AppliedStateRevision),
		"applied_records_digest_sha256": StringValue(b.AppliedRecordsDigest),
		"events":                        ArrayValue(events),
	})
	digest, err := DomainSHA256Hex(DOMAIN_AUDIT_BATCH, withoutDigest)
	if err != nil {
		return AuditBatch{}, Value{}, err
	}
	raw := withoutDigest.WithField("batch_digest_sha256", StringValue(digest))
	parsed, err := ParseAuditBatchValue(raw)
	if err != nil {
		return AuditBatch{}, Value{}, err
	}
	return parsed, raw, nil
}

// BuildRecoveryReceiptValue constructs the unkeyed recovery receipt. Invalid
// input yields the frozen recovery error (ERR_INCOMPLETE_INITIALIZATION).
func BuildRecoveryReceiptValue(r RecoveryReceipt) (RecoveryReceipt, Value, *ValidationError) {
	raw := ObjectValue(map[string]Value{
		"schema":                   StringValue(SchemaRecoveryReceipt),
		"reinit_txid":              StringValue(r.ReinitTxID),
		"previous_identity_epoch":  nullableStringValue(r.PreviousIdentityEpoch),
		"evidence_path":            nullableStringValue(r.EvidencePath),
		"evidence_manifest_sha256": nullableStringValue(r.EvidenceManifestSHA256),
		"integrity_verified":       BoolValue(r.IntegrityVerified),
		"created_at":               StringValue(formatUTC(r.CreatedAt)),
	})
	parsed, err := ParseRecoveryReceiptValue(raw)
	if err != nil {
		return RecoveryReceipt{}, Value{}, err
	}
	return parsed, raw, nil
}

// BuildEvidenceManifestValue constructs the unkeyed evidence manifest. The
// returned Value canonicalizes to the body of the frozen on-disk form; adding
// one trailing LF yields exactly the bytes ParseEvidenceManifestBytes accepts.
func BuildEvidenceManifestValue(m EvidenceManifest) (EvidenceManifest, Value, *ValidationError) {
	files := make([]Value, 0, len(m.Files))
	for _, f := range m.Files {
		files = append(files, ObjectValue(map[string]Value{
			"path":   StringValue(f.Path),
			"size":   IntValue(f.Size),
			"sha256": StringValue(f.SHA256),
		}))
	}
	raw := ObjectValue(map[string]Value{
		"schema":                  StringValue(SchemaEvidenceManifest),
		"reinit_txid":             StringValue(m.ReinitTxID),
		"previous_identity_epoch": nullableStringValue(m.PreviousIdentityEpoch),
		"archived_at":             StringValue(formatUTC(m.ArchivedAt)),
		"integrity_verified":      BoolValue(m.IntegrityVerified),
		"files":                   ArrayValue(files),
	})
	canon, err := Canonicalize(raw)
	if err != nil {
		return EvidenceManifest{}, Value{}, err
	}
	manifestRaw := append(append([]byte(nil), canon...), '\n')
	parsed, _, err := ParseEvidenceManifestBytes(manifestRaw)
	if err != nil {
		return EvidenceManifest{}, Value{}, err
	}
	return parsed, raw, nil
}

// BuildRecoveryTxnValue constructs the unkeyed external recovery transaction.
// original_state_path is fixed to FixedStateDir when unset; any other value is
// rejected by the frozen parser with ERR_INCOMPLETE_INITIALIZATION.
func BuildRecoveryTxnValue(t RecoveryTxn) (RecoveryTxn, Value, *ValidationError) {
	originalStatePath := t.OriginalStatePath
	if originalStatePath == "" {
		originalStatePath = FixedStateDir
	}
	raw := ObjectValue(map[string]Value{
		"schema":                  StringValue(SchemaRecoveryTxn),
		"reinit_txid":             StringValue(t.ReinitTxID),
		"previous_identity_epoch": nullableStringValue(t.PreviousIdentityEpoch),
		"original_state_path":     StringValue(originalStatePath),
		"evidence_path":           nullableStringValue(t.EvidencePath),
		"manifest_sha256":         nullableStringValue(t.ManifestSHA256),
		"phase":                   StringValue(t.Phase),
		"started_at":              StringValue(formatUTC(t.StartedAt)),
	})
	parsed, err := ParseRecoveryTxnValue(raw)
	if err != nil {
		return RecoveryTxn{}, Value{}, err
	}
	return parsed, raw, nil
}
