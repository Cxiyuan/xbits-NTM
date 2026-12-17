package contract

import (
	"crypto/hmac"
	"encoding/base64"
	"time"
)

const maxAdminRequestBytes = 16 * 1024

var adminRequestParseLimits = ParseLimits{MaxBytes: maxAdminRequestBytes}

// AdminChallenge is the one-time confirmation value. Value is sensitive while
// in use: it must only live in agent memory and must never be logged, audited,
// persisted, or exposed through status.
type AdminChallenge struct {
	ID    string
	Value string
	Raw   []byte
}

// AdminRequest is the strict xbits.probe-control.admin-request.v1 wire object.
type AdminRequest struct {
	Schema       string
	RequestID    string
	Operation    string
	Reason       *string
	Target       Value
	TargetSHA256 *string
	Confirm      bool
	Challenge    *AdminChallenge
	raw          Value
}

func (r AdminRequest) Value() Value { return r.raw.Clone() }

// AdminChallengeState is the lifecycle state bound into a challenge. Pointer
// fields preserve the frozen nullable fields; ResetGeneration is always an
// integer (zero is used before an initialized identity exists).
type AdminChallengeState struct {
	ProbeID         *string
	IdentityEpoch   *string
	ResetGeneration int64
	StateRevision   *int64
	KeyringRevision *int64
	RequesterUID    int64
	RequesterGID    int64
}

// AdminChallengeBinding is the frozen 16-field binding document. The raw
// challenge value is deliberately not part of this object.
type AdminChallengeBinding struct {
	Schema          string
	RequestID       string
	Operation       string
	Reason          string
	TargetSHA256    string
	ProbeID         *string
	IdentityEpoch   *string
	ResetGeneration int64
	StateRevision   *int64
	KeyringRevision *int64
	RequesterUID    int64
	RequesterGID    int64
	IssuedAt        time.Time
	ExpiresAt       time.Time
	ChallengeID     string
	Nonce           string
	raw             Value
}

func (b AdminChallengeBinding) Value() Value { return b.raw.Clone() }

func (b AdminChallengeBinding) SHA256() (string, *ValidationError) {
	if b.raw.Kind() != KindObject {
		return "", fail(ERR_SCHEMA, "admin_challenge_binding")
	}
	return DomainSHA256Hex(DOMAIN_ADMIN_CHALLENGE, b.raw)
}

// IssuedAdminChallenge is the agent's in-memory challenge record. Consumed is
// set atomically by the caller before executing any submission so replays and
// failed executions cannot reuse the same challenge.
type IssuedAdminChallenge struct {
	Binding         AdminChallengeBinding
	BindingSHA256   string
	Challenge       AdminChallenge
	ConfirmRequired bool
	Consumed        bool
}

func ParseAdminRequest(data []byte) (AdminRequest, *ValidationError) {
	if len(data) > maxAdminRequestBytes {
		return AdminRequest{}, fail(ERR_LIMIT, "admin_request")
	}
	v, err := ParseStrictJSON(data, adminRequestParseLimits)
	if err != nil {
		return AdminRequest{}, err
	}
	return ParseAdminRequestValue(v)
}

func ParseAdminRequestValue(v Value) (AdminRequest, *ValidationError) {
	fields, err := exactObject(v, "admin_request", []string{
		"schema", "request_id", "operation", "reason", "target",
		"target_sha256", "confirm", "challenge",
	})
	if err != nil {
		return AdminRequest{}, err
	}
	if err := requireSchema(fields, SchemaAdminRequest, "admin_request"); err != nil {
		return AdminRequest{}, err
	}
	requestID, err := stringField(fields, "request_id", "admin_request")
	if err != nil || !isUUIDv4(requestID) {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.request_id")
	}
	operation, err := stringField(fields, "operation", "admin_request")
	if err != nil {
		return AdminRequest{}, err
	}
	if _, ok := adminOperations[operation]; !ok {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.operation")
	}
	reason, err := nullableStringField(fields, "reason", "admin_request")
	if err != nil {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.reason")
	}
	target := fields["target"]
	if target.Kind() != KindNull && target.Kind() != KindObject {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.target")
	}
	targetSHA, err := nullableStringField(fields, "target_sha256", "admin_request")
	if err != nil || (targetSHA != nil && !isHex64(*targetSHA)) {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.target_sha256")
	}
	confirm, err := boolField(fields, "confirm", "admin_request")
	if err != nil {
		return AdminRequest{}, err
	}
	var challenge *AdminChallenge
	if !fields["challenge"].IsNull() {
		c, challengeErr := parseAdminChallengeValue(fields["challenge"], "admin_request.challenge")
		if challengeErr != nil {
			return AdminRequest{}, challengeErr
		}
		challenge = &c
	}

	if operation == "status" {
		if reason != nil || !target.IsNull() || targetSHA != nil || confirm || challenge != nil {
			return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.status")
		}
		return AdminRequest{
			Schema: SchemaAdminRequest, RequestID: requestID, Operation: operation,
			Target: NullValue(), Confirm: false, raw: v.Clone(),
		}, nil
	}

	if reason == nil {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.reason")
	}
	if err := validateReasonText(*reason, "admin_request.reason"); err != nil {
		return AdminRequest{}, err
	}
	if target.IsNull() != (targetSHA == nil) {
		return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.target_sha256")
	}
	if !target.IsNull() {
		if err := validateAdminTarget(operation, target); err != nil {
			return AdminRequest{}, err
		}
		wantSHA, err := AdminTargetSHA256(target)
		if err != nil {
			return AdminRequest{}, err
		}
		if !constantHexEqual(wantSHA, *targetSHA) {
			return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.target_sha256")
		}
	}
	if challenge != nil {
		if target.IsNull() || targetSHA == nil {
			return AdminRequest{}, fail(ERR_SCHEMA, "admin_request.target")
		}
		if adminRequiresConfirm(operation) && !confirm {
			return AdminRequest{}, fail(ERR_ADMIN_CONFIRM_INVALID, "admin_request.confirm")
		}
	}

	return AdminRequest{
		Schema: SchemaAdminRequest, RequestID: requestID, Operation: operation,
		Reason: reason, Target: target.Clone(), TargetSHA256: targetSHA,
		Confirm: confirm, Challenge: challenge, raw: v.Clone(),
	}, nil
}

func adminRequiresConfirm(operation string) bool {
	switch operation {
	case "reset", "rekey", "audit-unquarantine":
		return true
	default:
		return false
	}
}

func parseAdminChallengeValue(v Value, field string) (AdminChallenge, *ValidationError) {
	fields, err := exactObject(v, field, []string{"id", "value"})
	if err != nil {
		return AdminChallenge{}, fail(ERR_ADMIN_CONFIRM_INVALID, field)
	}
	id, err := stringField(fields, "id", field)
	if err != nil || !isUUIDv4(id) {
		return AdminChallenge{}, fail(ERR_ADMIN_CONFIRM_INVALID, field+".id")
	}
	value, err := stringField(fields, "value", field)
	if err != nil {
		return AdminChallenge{}, fail(ERR_ADMIN_CONFIRM_INVALID, field+".value")
	}
	raw, ok := decodeAdminChallengeValue(value)
	if !ok {
		return AdminChallenge{}, fail(ERR_ADMIN_CONFIRM_INVALID, field+".value")
	}
	return AdminChallenge{ID: id, Value: value, Raw: raw}, nil
}

func decodeAdminChallengeValue(s string) ([]byte, bool) {
	var (
		raw []byte
		err error
	)
	switch len(s) {
	case 43:
		raw, err = base64.RawURLEncoding.DecodeString(s)
	case 44:
		if s[43] != '=' {
			return nil, false
		}
		raw, err = base64.URLEncoding.DecodeString(s)
	default:
		return nil, false
	}
	if err != nil || len(raw) != 32 {
		return nil, false
	}
	return raw, true
}

// AdminTargetSHA256 computes hex(SHA-256(JCS(target))) without a domain
// prefix, as fixed by the administrator target binding rule.
func AdminTargetSHA256(target Value) (string, *ValidationError) {
	if target.Kind() != KindObject {
		return "", fail(ERR_SCHEMA, "admin_target")
	}
	return DomainSHA256Hex("", target)
}

func validateAdminTarget(operation string, v Value) *ValidationError {
	switch operation {
	case "init":
		fields, err := exactObject(v, "admin_target", []string{
			"probe_id", "iface", "config_sha256", "bootstrap_keyring_sha256",
		})
		if err != nil {
			return err
		}
		probeID, err := stringField(fields, "probe_id", "admin_target")
		if err != nil || !isProbeID(probeID) {
			return fail(ERR_SCHEMA, "admin_target.probe_id")
		}
		iface, err := stringField(fields, "iface", "admin_target")
		if err != nil || !isIface(iface) {
			return fail(ERR_SCHEMA, "admin_target.iface")
		}
		if err := hashField(fields, "config_sha256", "admin_target"); err != nil {
			return err
		}
		return hashField(fields, "bootstrap_keyring_sha256", "admin_target")
	case "install-cert":
		fields, err := exactObject(v, "admin_target", []string{"identity_epoch", "cert_der_sha256"})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "identity_epoch", "admin_target"); err != nil {
			return err
		}
		return hashField(fields, "cert_der_sha256", "admin_target")
	case "reset":
		return validateAdminResetTarget(v, false)
	case "rekey":
		return validateAdminResetTarget(v, true)
	case "keyring-update", "keyring-recover":
		fields, err := exactObject(v, "admin_target", []string{
			"identity_epoch", "keyring_revision", "candidate_file_raw_sha256",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "identity_epoch", "admin_target"); err != nil {
			return err
		}
		if err := positiveIntField(fields, "keyring_revision", "admin_target"); err != nil {
			return err
		}
		return hashField(fields, "candidate_file_raw_sha256", "admin_target")
	case "audit-unquarantine":
		fields, err := exactObject(v, "admin_target", []string{
			"identity_epoch", "batch_id", "batch_digest_sha256",
		})
		if err != nil {
			return err
		}
		if err := uuidField(fields, "identity_epoch", "admin_target"); err != nil {
			return err
		}
		if err := uuidField(fields, "batch_id", "admin_target"); err != nil {
			return err
		}
		return hashField(fields, "batch_digest_sha256", "admin_target")
	default:
		return fail(ERR_SCHEMA, "admin_request.operation")
	}
}

func validateAdminResetTarget(v Value, rekey bool) *ValidationError {
	required := []string{"identity_epoch", "reset_generation", "observation_sha256"}
	if rekey {
		required = append(required, "replace_client_public_key_fingerprint_sha256")
	}
	fields, err := exactObject(v, "admin_target", required)
	if err != nil {
		return err
	}
	if err := uuidField(fields, "identity_epoch", "admin_target"); err != nil {
		return err
	}
	if err := nonnegativeIntField(fields, "reset_generation", "admin_target"); err != nil {
		return err
	}
	if err := hashField(fields, "observation_sha256", "admin_target"); err != nil {
		return err
	}
	if rekey {
		return hashField(fields, "replace_client_public_key_fingerprint_sha256", "admin_target")
	}
	return nil
}

func ParseAdminChallengeBindingValue(v Value) (AdminChallengeBinding, *ValidationError) {
	fields, err := exactObject(v, "admin_challenge_binding", []string{
		"schema", "request_id", "operation", "reason", "target_sha256",
		"probe_id", "identity_epoch", "reset_generation", "state_revision",
		"keyring_revision", "requester_uid", "requester_gid", "issued_at",
		"expires_at", "challenge_id", "nonce",
	})
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	if err := requireSchema(fields, SchemaAdminBinding, "admin_challenge_binding"); err != nil {
		return AdminChallengeBinding{}, err
	}
	requestID, err := stringField(fields, "request_id", "admin_challenge_binding")
	if err != nil || !isUUIDv4(requestID) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.request_id")
	}
	operation, err := stringField(fields, "operation", "admin_challenge_binding")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	if _, ok := adminOperations[operation]; !ok || operation == "status" {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.operation")
	}
	reason, err := stringField(fields, "reason", "admin_challenge_binding")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	if err := validateReasonText(reason, "admin_challenge_binding.reason"); err != nil {
		return AdminChallengeBinding{}, err
	}
	targetSHA, err := stringField(fields, "target_sha256", "admin_challenge_binding")
	if err != nil || !isHex64(targetSHA) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.target_sha256")
	}
	probeID, err := nullableStringField(fields, "probe_id", "admin_challenge_binding")
	if err != nil || (probeID != nil && !isProbeID(*probeID)) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.probe_id")
	}
	epoch, err := nullableStringField(fields, "identity_epoch", "admin_challenge_binding")
	if err != nil || (epoch != nil && !isUUIDv4(*epoch)) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.identity_epoch")
	}
	resetGeneration, err := intField(fields, "reset_generation", "admin_challenge_binding")
	if err != nil || resetGeneration < 0 {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.reset_generation")
	}
	stateRevision, err := nullableIntField(fields, "state_revision", "admin_challenge_binding")
	if err != nil || (stateRevision != nil && *stateRevision < 0) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.state_revision")
	}
	keyringRevision, err := nullableIntField(fields, "keyring_revision", "admin_challenge_binding")
	if err != nil || (keyringRevision != nil && *keyringRevision < 1) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.keyring_revision")
	}
	uid, err := intField(fields, "requester_uid", "admin_challenge_binding")
	if err != nil || uid < 0 {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.requester_uid")
	}
	gid, err := intField(fields, "requester_gid", "admin_challenge_binding")
	if err != nil || gid < 0 {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.requester_gid")
	}
	issuedText, err := stringField(fields, "issued_at", "admin_challenge_binding")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	issuedAt, err := parseUTC(issuedText, "admin_challenge_binding.issued_at")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	expiresText, err := stringField(fields, "expires_at", "admin_challenge_binding")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	expiresAt, err := parseUTC(expiresText, "admin_challenge_binding.expires_at")
	if err != nil {
		return AdminChallengeBinding{}, err
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > 60*time.Second {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.expires_at")
	}
	challengeID, err := stringField(fields, "challenge_id", "admin_challenge_binding")
	if err != nil || !isUUIDv4(challengeID) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.challenge_id")
	}
	nonce, err := stringField(fields, "nonce", "admin_challenge_binding")
	if err != nil || !isNonce(nonce) {
		return AdminChallengeBinding{}, fail(ERR_SCHEMA, "admin_challenge_binding.nonce")
	}
	return AdminChallengeBinding{
		Schema: SchemaAdminBinding, RequestID: requestID, Operation: operation,
		Reason: reason, TargetSHA256: targetSHA, ProbeID: cloneStringPtr(probeID),
		IdentityEpoch: cloneStringPtr(epoch), ResetGeneration: resetGeneration,
		StateRevision: cloneInt64Ptr(stateRevision), KeyringRevision: cloneInt64Ptr(keyringRevision),
		RequesterUID: uid, RequesterGID: gid, IssuedAt: issuedAt, ExpiresAt: expiresAt,
		ChallengeID: challengeID, Nonce: nonce, raw: v.Clone(),
	}, nil
}

func BuildAdminChallengeBinding(req AdminRequest, targetSHA256, challengeID, nonce string, issuedAt, expiresAt time.Time, state AdminChallengeState) (AdminChallengeBinding, string, *ValidationError) {
	if req.Challenge != nil || req.Operation == "status" || req.Reason == nil {
		return AdminChallengeBinding{}, "", fail(ERR_SCHEMA, "admin_request")
	}
	if req.TargetSHA256 == nil || !constantHexEqual(*req.TargetSHA256, targetSHA256) {
		return AdminChallengeBinding{}, "", fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_request.target_sha256")
	}
	issuedAt = issuedAt.UTC().Truncate(time.Second)
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	v := ObjectValue(map[string]Value{
		"schema":           StringValue(SchemaAdminBinding),
		"request_id":       StringValue(req.RequestID),
		"operation":        StringValue(req.Operation),
		"reason":           StringValue(*req.Reason),
		"target_sha256":    StringValue(targetSHA256),
		"probe_id":         nullableStringValue(state.ProbeID),
		"identity_epoch":   nullableStringValue(state.IdentityEpoch),
		"reset_generation": IntValue(state.ResetGeneration),
		"state_revision":   nullableIntValue(state.StateRevision),
		"keyring_revision": nullableIntValue(state.KeyringRevision),
		"requester_uid":    IntValue(state.RequesterUID),
		"requester_gid":    IntValue(state.RequesterGID),
		"issued_at":        StringValue(formatUTC(issuedAt)),
		"expires_at":       StringValue(formatUTC(expiresAt)),
		"challenge_id":     StringValue(challengeID),
		"nonce":            StringValue(nonce),
	})
	binding, err := ParseAdminChallengeBindingValue(v)
	if err != nil {
		return AdminChallengeBinding{}, "", err
	}
	sha, err := binding.SHA256()
	if err != nil {
		return AdminChallengeBinding{}, "", err
	}
	return binding, sha, nil
}

// BuildIssuedAdminChallenge assembles an in-memory challenge for a valid
// challenge-request call. The caller supplies CSPRNG bytes and IDs; P1 never
// generates or persists secrets.
func BuildIssuedAdminChallenge(req AdminRequest, target Value, state AdminChallengeState, challengeID, nonce string, challengeRaw []byte, issuedAt, expiresAt time.Time) (IssuedAdminChallenge, *ValidationError) {
	if req.Challenge != nil || req.Operation == "status" || req.Reason == nil {
		return IssuedAdminChallenge{}, fail(ERR_SCHEMA, "admin_request")
	}
	if target.IsNull() || req.TargetSHA256 == nil {
		return IssuedAdminChallenge{}, fail(ERR_SCHEMA, "admin_request.target")
	}
	if !req.Target.IsNull() {
		if err := validateAdminTarget(req.Operation, req.Target); err != nil {
			return IssuedAdminChallenge{}, err
		}
		if !constantBytes(req.Target, target) {
			return IssuedAdminChallenge{}, fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_request.target")
		}
	}
	if err := validateAdminTarget(req.Operation, target); err != nil {
		return IssuedAdminChallenge{}, err
	}
	targetSHA, err := AdminTargetSHA256(target)
	if err != nil {
		return IssuedAdminChallenge{}, err
	}
	if !constantHexEqual(*req.TargetSHA256, targetSHA) {
		return IssuedAdminChallenge{}, fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_request.target_sha256")
	}
	if len(challengeRaw) != 32 {
		return IssuedAdminChallenge{}, fail(ERR_ADMIN_CONFIRM_INVALID, "challenge")
	}
	if !isUUIDv4(challengeID) || !isNonce(nonce) {
		return IssuedAdminChallenge{}, fail(ERR_SCHEMA, "challenge")
	}
	binding, bindingSHA, err := BuildAdminChallengeBinding(req, targetSHA, challengeID, nonce, issuedAt, expiresAt, state)
	if err != nil {
		return IssuedAdminChallenge{}, err
	}
	raw := append([]byte(nil), challengeRaw...)
	return IssuedAdminChallenge{
		Binding: binding, BindingSHA256: bindingSHA,
		Challenge: AdminChallenge{
			ID: challengeID, Value: base64.RawURLEncoding.EncodeToString(raw), Raw: raw,
		},
		ConfirmRequired: adminRequiresConfirm(req.Operation),
	}, nil
}

func constantBytes(a, b Value) bool {
	ca, err := Canonicalize(a)
	if err != nil {
		return false
	}
	cb, err := Canonicalize(b)
	if err != nil {
		return false
	}
	return hmac.Equal(ca, cb)
}

// VerifyAdminChallengeState verifies a submission against an already-computed
// target digest. It enforces the frozen precedence: challenge validity,
// consumption/replay, expiry, explicit confirmation, then target/state binding.
func VerifyAdminChallengeState(issued IssuedAdminChallenge, req AdminRequest, targetSHA256 string, state AdminChallengeState, requesterUID, requesterGID int64, now time.Time) *ValidationError {
	return verifyAdminChallenge(issued, req, state, requesterUID, requesterGID, now, func() (string, *ValidationError) {
		if !isHex64(targetSHA256) {
			return "", fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "target_sha256")
		}
		return targetSHA256, nil
	})
}

// VerifyAdminChallengeSubmission recomputes the target digest from the actual
// current target after challenge, replay, expiry, and confirmation prechecks.
func VerifyAdminChallengeSubmission(issued IssuedAdminChallenge, req AdminRequest, actualTarget Value, state AdminChallengeState, requesterUID, requesterGID int64, now time.Time) *ValidationError {
	return verifyAdminChallenge(issued, req, state, requesterUID, requesterGID, now, func() (string, *ValidationError) {
		sha, err := AdminTargetSHA256(actualTarget)
		if err != nil {
			return "", fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "target")
		}
		return sha, nil
	})
}

func verifyAdminChallenge(issued IssuedAdminChallenge, req AdminRequest, state AdminChallengeState, requesterUID, requesterGID int64, now time.Time, targetSHA func() (string, *ValidationError)) *ValidationError {
	if req.Challenge == nil || !validIssuedChallenge(issued) ||
		req.Challenge.ID != issued.Challenge.ID || len(req.Challenge.Raw) != len(issued.Challenge.Raw) ||
		!hmac.Equal(req.Challenge.Raw, issued.Challenge.Raw) {
		return fail(ERR_ADMIN_CONFIRM_INVALID, "admin_request.challenge")
	}
	if issued.Consumed {
		return fail(ERR_ADMIN_CONFIRM_REPLAY, "challenge_id")
	}
	if now.After(issued.Binding.ExpiresAt) {
		return fail(ERR_ADMIN_CONFIRM_EXPIRED, "challenge_id")
	}
	if adminRequiresConfirm(issued.Binding.Operation) && !req.Confirm {
		return fail(ERR_ADMIN_CONFIRM_INVALID, "admin_request.confirm")
	}
	actualSHA, err := targetSHA()
	if err != nil {
		return err
	}
	b := issued.Binding
	if req.RequestID != b.RequestID || req.Operation != b.Operation || req.Reason == nil ||
		*req.Reason != b.Reason || req.TargetSHA256 == nil || !constantHexEqual(*req.TargetSHA256, b.TargetSHA256) ||
		!constantHexEqual(actualSHA, b.TargetSHA256) ||
		requesterUID != b.RequesterUID || requesterGID != b.RequesterGID ||
		state.RequesterUID != requesterUID || state.RequesterGID != requesterGID ||
		!equalStringPtr(state.ProbeID, b.ProbeID) || !equalStringPtr(state.IdentityEpoch, b.IdentityEpoch) ||
		state.ResetGeneration != b.ResetGeneration || !equalInt64Ptr(state.StateRevision, b.StateRevision) ||
		!equalInt64Ptr(state.KeyringRevision, b.KeyringRevision) {
		return fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_request")
	}
	buildReq := req
	buildReq.Challenge = nil
	expected, expectedSHA, err := BuildAdminChallengeBinding(buildReq, actualSHA, b.ChallengeID, b.Nonce, b.IssuedAt, b.ExpiresAt, state)
	if err != nil {
		return fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_request")
	}
	if !constantBytes(expected.raw, b.raw) || !constantHexEqual(expectedSHA, issued.BindingSHA256) {
		return fail(ERR_ADMIN_CONFIRM_TARGET_MISMATCH, "admin_challenge_binding")
	}
	return nil
}

func validIssuedChallenge(issued IssuedAdminChallenge) bool {
	if !isUUIDv4(issued.Challenge.ID) || len(issued.Challenge.Raw) != 32 || !isHex64(issued.BindingSHA256) {
		return false
	}
	if issued.Binding.ChallengeID != issued.Challenge.ID || issued.Binding.raw.Kind() != KindObject {
		return false
	}
	sha, err := issued.Binding.SHA256()
	return err == nil && constantHexEqual(sha, issued.BindingSHA256)
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func equalStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
