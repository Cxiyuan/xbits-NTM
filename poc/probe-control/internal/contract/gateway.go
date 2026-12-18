package contract

import "time"

const (
	GatewayPrepare  = "prepare"
	GatewaySwitch   = "switch"
	GatewayFinalize = "finalize"
	GatewayRollback = "rollback"
	GatewayRestore  = "restore"
	GatewayClear    = "clear"
)

func validGatewayOperation(s string) bool {
	switch s {
	case GatewayPrepare, GatewaySwitch, GatewayFinalize, GatewayRollback, GatewayRestore, GatewayClear:
		return true
	default:
		return false
	}
}

// GatewayKeyringSnapshot is the public, revision-monotonic keyring view sent
// over the protected gateway IPC. Its SHA-256 covers the protected-keyring
// body reconstructed with the request identity and envelope probe_id, without
// anchor_mac.
type GatewayKeyringSnapshot struct {
	KeyringRevision int64
	KeyringSHA256   string
	Keys            []KeyEntry
	raw             Value
}

func (s GatewayKeyringSnapshot) Value() Value {
	if s.raw.Kind() == KindObject {
		return s.raw.Clone()
	}
	keys := make([]Value, 0, len(s.Keys))
	for _, k := range s.Keys {
		keys = append(keys, k.Value())
	}
	return ObjectValue(map[string]Value{
		"keyring_revision": IntValue(s.KeyringRevision),
		"keyring_sha256":   StringValue(s.KeyringSHA256),
		"keys":             ArrayValue(keys),
	})
}

func parseGatewayKeyringSnapshot(v Value) (GatewayKeyringSnapshot, *ValidationError) {
	fields, err := exactObject(v, "gateway_request.keyring", []string{
		"keyring_revision", "keyring_sha256", "keys",
	})
	if err != nil {
		return GatewayKeyringSnapshot{}, err
	}
	rev, err := intField(fields, "keyring_revision", "gateway_request.keyring")
	if err != nil || rev < 1 {
		return GatewayKeyringSnapshot{}, fail(ERR_SCHEMA, "gateway_request.keyring.keyring_revision")
	}
	sha, err := stringField(fields, "keyring_sha256", "gateway_request.keyring")
	if err != nil || !isHex64(sha) {
		return GatewayKeyringSnapshot{}, fail(ERR_SCHEMA, "gateway_request.keyring.keyring_sha256")
	}
	keys, err := parseKeyEntries(fields["keys"], "gateway_request.keyring.keys")
	if err != nil {
		return GatewayKeyringSnapshot{}, err
	}
	return GatewayKeyringSnapshot{
		KeyringRevision: rev, KeyringSHA256: sha, Keys: keys, raw: v.Clone(),
	}, nil
}

type GatewayRequest struct {
	Schema              string
	RequestID           string
	Operation           string
	IdentityEpoch       string
	ResetGeneration     int64
	ApplyID             *string
	StateRevision       *int64
	RecordsDigestSHA256 *string
	StateFileSHA256     *string
	Keyring             *GatewayKeyringSnapshot
	Envelope            *DesiredState
	ReasonCode          *string
	raw                 Value
}

func (r GatewayRequest) Value() Value { return r.raw.Clone() }

func ParseGatewayRequest(data []byte) (GatewayRequest, *ValidationError) {
	if len(data) > 4*1024*1024 {
		return GatewayRequest{}, fail(ERR_LIMIT, "gateway_request")
	}
	v, err := ParseStrictJSON(data, DefaultParseLimits)
	if err != nil {
		return GatewayRequest{}, err
	}
	return ParseGatewayRequestValue(v)
}

func ParseGatewayRequestValue(v Value) (GatewayRequest, *ValidationError) {
	fields, err := exactObject(v, "gateway_request", []string{
		"schema", "request_id", "operation", "identity_epoch", "reset_generation",
		"apply_id", "state_revision", "records_digest_sha256", "state_file_sha256",
		"keyring", "envelope", "reason_code",
	})
	if err != nil {
		return GatewayRequest{}, err
	}
	if err := requireSchema(fields, SchemaGatewayRequest, "gateway_request"); err != nil {
		return GatewayRequest{}, err
	}
	requestID, err := stringField(fields, "request_id", "gateway_request")
	if err != nil || !isUUIDv4(requestID) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.request_id")
	}
	operation, err := stringField(fields, "operation", "gateway_request")
	if err != nil || !validGatewayOperation(operation) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.operation")
	}
	identityEpoch, err := stringField(fields, "identity_epoch", "gateway_request")
	if err != nil || !isUUIDv4(identityEpoch) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.identity_epoch")
	}
	resetGeneration, err := intField(fields, "reset_generation", "gateway_request")
	if err != nil || resetGeneration < 0 {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.reset_generation")
	}
	applyID, err := nullableStringField(fields, "apply_id", "gateway_request")
	if err != nil || (applyID != nil && !isUUIDv4(*applyID)) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.apply_id")
	}
	stateRevision, err := nullableIntField(fields, "state_revision", "gateway_request")
	if err != nil || (stateRevision != nil && *stateRevision < 0) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.state_revision")
	}
	recordsDigest, err := nullableStringField(fields, "records_digest_sha256", "gateway_request")
	if err != nil || (recordsDigest != nil && !isHex64(*recordsDigest)) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.records_digest_sha256")
	}
	stateFileSHA, err := nullableStringField(fields, "state_file_sha256", "gateway_request")
	if err != nil || (stateFileSHA != nil && !isHex64(*stateFileSHA)) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.state_file_sha256")
	}
	var keyring *GatewayKeyringSnapshot
	if !fields["keyring"].IsNull() {
		k, keyringErr := parseGatewayKeyringSnapshot(fields["keyring"])
		if keyringErr != nil {
			return GatewayRequest{}, keyringErr
		}
		keyring = &k
	}
	var envelope *DesiredState
	if !fields["envelope"].IsNull() {
		e, envelopeErr := ParseDesiredStateValue(fields["envelope"])
		if envelopeErr != nil {
			return GatewayRequest{}, envelopeErr
		}
		envelope = &e
	}
	reasonCode, err := nullableStringField(fields, "reason_code", "gateway_request")
	if err != nil {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.reason_code")
	}
	if reasonCode != nil {
		if _, ok := envelopeReasonCodes[*reasonCode]; !ok {
			return GatewayRequest{}, fail(ERR_REASON_INVALID, "gateway_request.reason_code")
		}
	}
	if keyring != nil && envelope == nil {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.keyring")
	}
	if envelope != nil && (keyring == nil || stateRevision == nil || recordsDigest == nil || stateFileSHA == nil) {
		return GatewayRequest{}, fail(ERR_SCHEMA, "gateway_request.envelope")
	}
	req := GatewayRequest{
		Schema: SchemaGatewayRequest, RequestID: requestID, Operation: operation,
		IdentityEpoch: identityEpoch, ResetGeneration: resetGeneration, ApplyID: applyID,
		StateRevision: stateRevision, RecordsDigestSHA256: recordsDigest,
		StateFileSHA256: stateFileSHA, Keyring: keyring, Envelope: envelope,
		ReasonCode: reasonCode, raw: v.Clone(),
	}
	if err := validateGatewayOperationMaterial(req); err != nil {
		return GatewayRequest{}, err
	}
	return req, nil
}

func validateGatewayOperationMaterial(r GatewayRequest) *ValidationError {
	if !validGatewayOperation(r.Operation) {
		return fail(ERR_SCHEMA, "gateway_request.operation")
	}
	switch r.Operation {
	case GatewayPrepare:
		if r.ApplyID == nil || r.StateRevision == nil || r.RecordsDigestSHA256 == nil ||
			r.StateFileSHA256 == nil || r.Keyring == nil || r.Envelope == nil {
			return fail(ERR_SCHEMA, "gateway_request.prepare")
		}
	case GatewaySwitch, GatewayFinalize, GatewayRollback:
		if r.ApplyID == nil || r.StateRevision == nil || r.RecordsDigestSHA256 == nil {
			return fail(ERR_SCHEMA, "gateway_request."+r.Operation)
		}
	case GatewayRestore:
		if r.StateRevision == nil || r.RecordsDigestSHA256 == nil || r.StateFileSHA256 == nil ||
			r.Keyring == nil || r.Envelope == nil {
			return fail(ERR_SCHEMA, "gateway_request.restore")
		}
	case GatewayClear:
		// clear is the fail-safe reset path and intentionally requires no
		// platform material; nullable fields remain permitted by the schema.
	}
	if r.Keyring != nil && r.Envelope == nil {
		return fail(ERR_SCHEMA, "gateway_request.keyring")
	}
	if r.Envelope != nil && (r.Keyring == nil || r.StateRevision == nil || r.RecordsDigestSHA256 == nil || r.StateFileSHA256 == nil) {
		return fail(ERR_SCHEMA, "gateway_request.envelope")
	}
	return nil
}

// AnchoredCarryForward is the exact per-record whitelist entry emitted by the
// agent from verified history/state.prev. It is never a trust credential: the
// gateway must recompute both digests and verify the original signature.
type AnchoredCarryForward struct {
	CommandID                    string
	Revision                     int64
	RecordSHA256                 string
	SignatureSHA256              string
	PlatformKeyID                string
	PlatformKeyFingerprintSHA256 string
	raw                          Value
}

func (a AnchoredCarryForward) Value() Value {
	if a.raw.Kind() == KindObject {
		return a.raw.Clone()
	}
	return ObjectValue(map[string]Value{
		"command_id":                      StringValue(a.CommandID),
		"revision":                        IntValue(a.Revision),
		"record_sha256":                   StringValue(a.RecordSHA256),
		"signature_sha256":                StringValue(a.SignatureSHA256),
		"platform_key_id":                 StringValue(a.PlatformKeyID),
		"platform_key_fingerprint_sha256": StringValue(a.PlatformKeyFingerprintSHA256),
	})
}

func ParseAnchoredCarryForwardValue(v Value, field string) (AnchoredCarryForward, *ValidationError) {
	if field == "" {
		field = "anchored_carry_forward"
	}
	fields, err := exactObject(v, field, []string{
		"command_id", "revision", "record_sha256", "signature_sha256",
		"platform_key_id", "platform_key_fingerprint_sha256",
	})
	if err != nil {
		return AnchoredCarryForward{}, err
	}
	commandID, err := stringField(fields, "command_id", field)
	if err != nil || !isCommandID(commandID) {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".command_id")
	}
	revision, err := intField(fields, "revision", field)
	if err != nil || revision < 1 {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".revision")
	}
	recordSHA, err := stringField(fields, "record_sha256", field)
	if err != nil || !isHex64(recordSHA) {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".record_sha256")
	}
	sigSHA, err := stringField(fields, "signature_sha256", field)
	if err != nil || !isHex64(sigSHA) {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".signature_sha256")
	}
	keyID, err := stringField(fields, "platform_key_id", field)
	if err != nil || !isKeyID(keyID) {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".platform_key_id")
	}
	fp, err := stringField(fields, "platform_key_fingerprint_sha256", field)
	if err != nil || !isHex64(fp) {
		return AnchoredCarryForward{}, fail(ERR_SCHEMA, field+".platform_key_fingerprint_sha256")
	}
	return AnchoredCarryForward{
		CommandID: commandID, Revision: revision, RecordSHA256: recordSHA,
		SignatureSHA256: sigSHA, PlatformKeyID: keyID,
		PlatformKeyFingerprintSHA256: fp, raw: v.Clone(),
	}, nil
}

type GatewayVerifyContext struct {
	Now                    time.Time
	HighestKeyringRevision int64
	HighestKeyringSHA256   string
	AnchoredCarryForward   []AnchoredCarryForward
	ExpectedProbeID        string
	ExpectedIface          string
}

type GatewayVerified struct {
	Keyring             Keyring
	StateRevision       *int64
	RecordsDigestSHA256 string
	RecordCount         int
}

// VerifyGatewayEnvelope independently validates keyring snapshot integrity,
// the current envelope signature, and every record's dual-path signature rule.
// Retired/revoked keys are accepted only for a record that exactly matches an
// anchored carry-forward entry and verifies under the retained public key.
func VerifyGatewayEnvelope(env DesiredState, snapshot GatewayKeyringSnapshot, identityEpoch, expectedProbeID, expectedIface string, anchored []AnchoredCarryForward, now time.Time) (GatewayVerified, *ValidationError) {
	if !isUUIDv4(identityEpoch) {
		return GatewayVerified{}, fail(ERR_SCHEMA, "gateway_request.identity_epoch")
	}
	parsedEnv, err := ParseDesiredStateValue(env.raw)
	if err != nil {
		return GatewayVerified{}, err
	}
	env = parsedEnv
	if expectedProbeID != "" && env.ProbeID != expectedProbeID {
		return GatewayVerified{}, fail(ERR_PROBE_MISMATCH, "envelope.probe_id")
	}

	if snapshot.KeyringRevision < 1 || !isHex64(snapshot.KeyringSHA256) {
		return GatewayVerified{}, fail(ERR_SCHEMA, "gateway_request.keyring")
	}
	keyValues := make([]Value, 0, len(snapshot.Keys))
	for _, k := range snapshot.Keys {
		if k.raw.Kind() != KindObject {
			return GatewayVerified{}, fail(ERR_KEYRING_INVALID, "gateway_request.keyring.keys")
		}
		keyValues = append(keyValues, k.raw.Clone())
	}
	parsedKeys, err := parseKeyEntries(ArrayValue(keyValues), "gateway_request.keyring.keys")
	if err != nil {
		return GatewayVerified{}, err
	}
	fullKeyringValue := ObjectValue(map[string]Value{
		"schema":           StringValue(SchemaKeyring),
		"probe_id":         StringValue(env.ProbeID),
		"identity_epoch":   StringValue(identityEpoch),
		"keyring_revision": IntValue(snapshot.KeyringRevision),
		"keys":             ArrayValue(keyValues),
	})
	keyringSHA, err := DomainSHA256Hex("", fullKeyringValue)
	if err != nil {
		return GatewayVerified{}, err
	}
	if !constantHexEqual(keyringSHA, snapshot.KeyringSHA256) {
		return GatewayVerified{}, fail(ERR_KEYRING_INTEGRITY_FAILURE, "gateway_request.keyring.keyring_sha256")
	}
	keys := Keyring{
		Schema: SchemaKeyring, ProbeID: env.ProbeID, IdentityEpoch: identityEpoch,
		KeyringRevision: snapshot.KeyringRevision, Keys: parsedKeys, raw: fullKeyringValue,
	}

	if err := env.VerifySignature(keys, now); err != nil {
		return GatewayVerified{}, err
	}
	if env.RecordCount != int64(len(env.Records)) {
		return GatewayVerified{}, fail(ERR_SCHEMA, "envelope.record_count")
	}
	wantDigest, wantMD5, _, err := ComputeRecordsDigest(env.Records)
	if err != nil {
		return GatewayVerified{}, err
	}
	if !constantHexEqual(wantDigest, env.RecordsDigestSHA256) {
		return GatewayVerified{}, fail(ERR_CONTENT_SHA256_MISMATCH, "envelope.records_digest_sha256")
	}
	if !constantHexEqual(wantMD5, env.RecordsChangeMD5) {
		return GatewayVerified{}, fail(ERR_CONTENT_MD5_MISMATCH, "envelope.records_change_md5")
	}

	observedIface := expectedIface
	for _, c := range env.Records {
		if c.ProbeID != env.ProbeID {
			return GatewayVerified{}, fail(ERR_PROBE_MISMATCH, "record.probe_id")
		}
		if observedIface == "" {
			observedIface = c.Iface
		} else if c.Iface != observedIface {
			return GatewayVerified{}, fail(ERR_IFACE_MISMATCH, "record.iface")
		}
	}

	type anchorKey struct {
		commandID string
		revision  int64
	}
	anchors := make(map[anchorKey]AnchoredCarryForward, len(anchored))
	maxRevision := make(map[string]int64, len(anchored))
	for i, a := range anchored {
		field := "anchored_carry_forward[" + itoa(i) + "]"
		if !isCommandID(a.CommandID) || a.Revision < 1 || !isHex64(a.RecordSHA256) ||
			!isHex64(a.SignatureSHA256) || !isKeyID(a.PlatformKeyID) || !isHex64(a.PlatformKeyFingerprintSHA256) {
			return GatewayVerified{}, fail(ERR_HISTORY_MISMATCH, field)
		}
		k := anchorKey{commandID: a.CommandID, revision: a.Revision}
		if _, dup := anchors[k]; dup {
			return GatewayVerified{}, fail(ERR_HISTORY_MISMATCH, field)
		}
		anchors[k] = a
		if a.Revision > maxRevision[a.CommandID] {
			maxRevision[a.CommandID] = a.Revision
		}
	}

	for _, c := range env.Records {
		recordSHA, err := c.RecordSHA256()
		if err != nil {
			return GatewayVerified{}, err
		}
		k := anchorKey{commandID: c.CommandID, revision: c.Revision}
		if a, ok := anchors[k]; ok {
			if !constantHexEqual(recordSHA, a.RecordSHA256) ||
				!constantHexEqual(c.SignatureSHA256(), a.SignatureSHA256) ||
				c.Signature.KeyID != a.PlatformKeyID {
				return GatewayVerified{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "record")
			}
			key, exists := keys.PublicKey(a.PlatformKeyID)
			if !exists {
				return GatewayVerified{}, fail(ERR_UNKNOWN_KEY_ID, "record.signature.key_id")
			}
			if !constantHexEqual(key.FingerprintSHA256, a.PlatformKeyFingerprintSHA256) {
				return GatewayVerified{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "anchored_carry_forward.platform_key_fingerprint_sha256")
			}
			if err := keys.VerifyHistoricalRecord(c.Signature, c.WithoutSignature()); err != nil {
				return GatewayVerified{}, err
			}
			continue
		}

		if maxRev, hasHistory := maxRevision[c.CommandID]; hasHistory {
			if c.Revision < maxRev {
				return GatewayVerified{}, fail(ERR_REVISION_ROLLBACK, "record.revision")
			}
			if c.Revision == maxRev {
				return GatewayVerified{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "record")
			}
		}
		if err := c.VerifyCurrentSignature(keys, now); err != nil {
			return GatewayVerified{}, err
		}
	}

	return GatewayVerified{
		Keyring: keys, RecordCount: len(env.Records),
		StateRevision: int64PtrCopy(env.StateRevision), RecordsDigestSHA256: env.RecordsDigestSHA256,
	}, nil
}

func VerifyGatewayRequest(req GatewayRequest, ctx GatewayVerifyContext) (GatewayVerified, *ValidationError) {
	if err := validateGatewayOperationMaterial(req); err != nil {
		return GatewayVerified{}, err
	}
	if req.ReasonCode != nil {
		if _, ok := envelopeReasonCodes[*req.ReasonCode]; !ok {
			return GatewayVerified{}, fail(ERR_REASON_INVALID, "gateway_request.reason_code")
		}
	}
	if req.Keyring == nil {
		return GatewayVerified{
			StateRevision: cloneInt64Ptr(req.StateRevision), RecordsDigestSHA256: derefString(req.RecordsDigestSHA256),
		}, nil
	}
	if err := ValidateKeyringRevisionFloor(req.Keyring.KeyringRevision, req.Keyring.KeyringSHA256, ctx.HighestKeyringRevision, ctx.HighestKeyringSHA256); err != nil {
		return GatewayVerified{}, err
	}
	if req.Envelope == nil || req.StateRevision == nil || req.RecordsDigestSHA256 == nil {
		return GatewayVerified{}, fail(ERR_SCHEMA, "gateway_request.envelope")
	}
	verified, err := VerifyGatewayEnvelope(*req.Envelope, *req.Keyring, req.IdentityEpoch, ctx.ExpectedProbeID, ctx.ExpectedIface, ctx.AnchoredCarryForward, ctx.Now)
	if err != nil {
		return GatewayVerified{}, err
	}
	if verified.StateRevision == nil || *verified.StateRevision != *req.StateRevision ||
		!constantHexEqual(verified.RecordsDigestSHA256, *req.RecordsDigestSHA256) {
		return GatewayVerified{}, fail(ERR_REVISION_SAME_DIFF_CONTENT, "gateway_request.envelope")
	}
	return verified, nil
}

type GatewayReply struct {
	Schema              string
	RequestID           string
	Operation           string
	Outcome             string
	StateRevision       *int64
	RecordsDigestSHA256 *string
	ActiveRuleCount     int64
	AppliedAt           *time.Time
	ErrorCode           *string
	raw                 Value
}

func (r GatewayReply) Value() Value { return r.raw.Clone() }

func ParseGatewayReply(data []byte) (GatewayReply, *ValidationError) {
	v, err := ParseStrictJSON(data, DefaultParseLimits)
	if err != nil {
		return GatewayReply{}, err
	}
	return ParseGatewayReplyValue(v)
}

func ParseGatewayReplyValue(v Value) (GatewayReply, *ValidationError) {
	fields, err := exactObject(v, "gateway_reply", []string{
		"schema", "request_id", "operation", "outcome", "state_revision",
		"records_digest_sha256", "active_rule_count", "applied_at", "error_code",
	})
	if err != nil {
		return GatewayReply{}, err
	}
	if err := requireSchema(fields, SchemaGatewayReply, "gateway_reply"); err != nil {
		return GatewayReply{}, err
	}
	requestID, err := stringField(fields, "request_id", "gateway_reply")
	if err != nil || !isUUIDv4(requestID) {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.request_id")
	}
	operation, err := stringField(fields, "operation", "gateway_reply")
	if err != nil || !validGatewayOperation(operation) {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.operation")
	}
	outcome, err := stringField(fields, "outcome", "gateway_reply")
	if err != nil || (outcome != "ok" && outcome != "rejected") {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.outcome")
	}
	stateRevision, err := nullableIntField(fields, "state_revision", "gateway_reply")
	if err != nil || (stateRevision != nil && *stateRevision < 0) {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.state_revision")
	}
	recordsDigest, err := nullableStringField(fields, "records_digest_sha256", "gateway_reply")
	if err != nil || (recordsDigest != nil && !isHex64(*recordsDigest)) {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.records_digest_sha256")
	}
	activeRuleCount, err := intField(fields, "active_rule_count", "gateway_reply")
	if err != nil || activeRuleCount < 0 || activeRuleCount > 1024 {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.active_rule_count")
	}
	appliedAt, err := nullableUTCField(fields, "applied_at", "gateway_reply")
	if err != nil {
		return GatewayReply{}, err
	}
	errorCode, err := nullableStringField(fields, "error_code", "gateway_reply")
	if err != nil || (errorCode != nil && !isFrozenErrorCode(*errorCode)) {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.error_code")
	}
	if outcome == "ok" && errorCode != nil {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.error_code")
	}
	if outcome == "rejected" && errorCode == nil {
		return GatewayReply{}, fail(ERR_SCHEMA, "gateway_reply.error_code")
	}
	return GatewayReply{
		Schema: SchemaGatewayReply, RequestID: requestID, Operation: operation,
		Outcome: outcome, StateRevision: stateRevision, RecordsDigestSHA256: recordsDigest,
		ActiveRuleCount: activeRuleCount, AppliedAt: appliedAt, ErrorCode: errorCode,
		raw: v.Clone(),
	}, nil
}

func int64PtrCopy(v int64) *int64 { return &v }

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
