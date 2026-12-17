package contract_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func p1Ptr[T any](v T) *T { return &v }

func p1JSONValue(t *testing.T, v contract.Value) any {
	t.Helper()
	return decodeJSON(t, contract.MustCanonicalize(v))
}

func TestAdminChallengeGoldenBindingAndSubmissionPrecedence(t *testing.T) {
	g := loadGolden(t)
	target := valueAt(t, g, "admin_challenge", "target")
	state := contract.AdminChallengeState{
		ProbeID:         p1Ptr(stringAt(t, g, "admin_challenge", "binding_input", "probe_id")),
		IdentityEpoch:   p1Ptr(stringAt(t, g, "admin_challenge", "binding_input", "identity_epoch")),
		ResetGeneration: intAt(t, g, "admin_challenge", "binding_input", "reset_generation"),
		StateRevision:   p1Ptr(intAt(t, g, "admin_challenge", "binding_input", "state_revision")),
		KeyringRevision: p1Ptr(intAt(t, g, "admin_challenge", "binding_input", "keyring_revision")),
		RequesterUID:    intAt(t, g, "admin_challenge", "binding_input", "requester_uid"),
		RequesterGID:    intAt(t, g, "admin_challenge", "binding_input", "requester_gid"),
	}
	requestObject := map[string]any{
		"schema":        contract.SchemaAdminRequest,
		"request_id":    stringAt(t, g, "admin_challenge", "binding_input", "request_id"),
		"operation":     stringAt(t, g, "admin_challenge", "binding_input", "operation"),
		"reason":        stringAt(t, g, "admin_challenge", "binding_input", "reason"),
		"target":        at(t, g, "admin_challenge", "target"),
		"target_sha256": stringAt(t, g, "admin_challenge", "target_sha256"),
		"confirm":       false,
		"challenge":     nil,
	}
	req, err := contract.ParseAdminRequestValue(valueFromAny(t, requestObject))
	requireOK(t, err)
	issuedAt := time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC)
	expiresAt := time.Date(2026, 12, 16, 12, 2, 0, 0, time.UTC)
	issued, err := contract.BuildIssuedAdminChallenge(
		req,
		target,
		state,
		stringAt(t, g, "admin_challenge", "binding_input", "challenge_id"),
		stringAt(t, g, "admin_challenge", "binding_input", "nonce"),
		bytes.Repeat([]byte{0x42}, 32),
		issuedAt,
		expiresAt,
	)
	requireOK(t, err)
	if got, want := issued.BindingSHA256, stringAt(t, g, "admin_challenge", "binding_sha256"); got != want {
		t.Fatalf("binding SHA-256 = %s, want %s", got, want)
	}
	if got, want := contract.MustCanonicalize(issued.Binding.Value()), contract.MustCanonicalize(valueAt(t, g, "admin_challenge", "binding_input")); !bytes.Equal(got, want) {
		t.Fatalf("binding bytes differ from golden:\n got %s\nwant %s", got, want)
	}

	submissionObject := cloneMap(t, requestObject)
	submissionObject["confirm"] = true
	submissionObject["challenge"] = map[string]any{
		"id":    issued.Challenge.ID,
		"value": issued.Challenge.Value,
	}
	submission, err := contract.ParseAdminRequestValue(valueFromAny(t, submissionObject))
	requireOK(t, err)
	requireOK(t, contract.VerifyAdminChallengeSubmission(
		issued,
		submission,
		target,
		state,
		state.RequesterUID,
		state.RequesterGID,
		expiresAt,
	))

	tests := []struct {
		name   string
		mutate func(*contract.IssuedAdminChallenge, *contract.AdminRequest, *contract.AdminChallengeState, *time.Time)
		want   contract.ErrorCode
	}{
		{
			name: "challenge_mismatch_precedes_consumed",
			mutate: func(issued *contract.IssuedAdminChallenge, req *contract.AdminRequest, _ *contract.AdminChallengeState, _ *time.Time) {
				issued.Consumed = true
				req.Challenge = &contract.AdminChallenge{
					ID: issued.Challenge.ID, Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Raw: make([]byte, 32),
				}
			},
			want: contract.ERR_ADMIN_CONFIRM_INVALID,
		},
		{
			name: "consumed_precedes_expiry_and_confirmation",
			mutate: func(issued *contract.IssuedAdminChallenge, req *contract.AdminRequest, _ *contract.AdminChallengeState, now *time.Time) {
				issued.Consumed = true
				*now = expiresAt.Add(time.Second)
				req.Confirm = false
			},
			want: contract.ERR_ADMIN_CONFIRM_REPLAY,
		},
		{
			name: "expiry_precedes_confirmation",
			mutate: func(_ *contract.IssuedAdminChallenge, req *contract.AdminRequest, _ *contract.AdminChallengeState, now *time.Time) {
				*now = expiresAt.Add(time.Nanosecond)
				req.Confirm = false
			},
			want: contract.ERR_ADMIN_CONFIRM_EXPIRED,
		},
		{
			name: "confirmation_precedes_state_binding",
			mutate: func(_ *contract.IssuedAdminChallenge, req *contract.AdminRequest, state *contract.AdminChallengeState, _ *time.Time) {
				req.Confirm = false
				state.ResetGeneration++
			},
			want: contract.ERR_ADMIN_CONFIRM_INVALID,
		},
		{
			name: "state_mutation",
			mutate: func(_ *contract.IssuedAdminChallenge, _ *contract.AdminRequest, state *contract.AdminChallengeState, _ *time.Time) {
				state.ResetGeneration++
			},
			want: contract.ERR_ADMIN_CONFIRM_TARGET_MISMATCH,
		},
		{
			name: "request_mutation",
			mutate: func(_ *contract.IssuedAdminChallenge, req *contract.AdminRequest, _ *contract.AdminChallengeState, _ *time.Time) {
				req.RequestID = "abababab-abab-4bab-8bab-abababababab"
			},
			want: contract.ERR_ADMIN_CONFIRM_TARGET_MISMATCH,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := issued
			candidateReq := submission
			candidateState := state
			now := expiresAt
			tc.mutate(&candidate, &candidateReq, &candidateState, &now)
			err := contract.VerifyAdminChallengeSubmission(
				candidate,
				candidateReq,
				target,
				candidateState,
				candidateState.RequesterUID,
				candidateState.RequesterGID,
				now,
			)
			requireCode(t, err, tc.want)
		})
	}
}

func TestAdminStatusRequestShapeIsExact(t *testing.T) {
	base := map[string]any{
		"schema":        contract.SchemaAdminRequest,
		"request_id":    "abababab-abab-4bab-8bab-abababababab",
		"operation":     "status",
		"reason":        nil,
		"target":        nil,
		"target_sha256": nil,
		"confirm":       false,
		"challenge":     nil,
	}
	req, err := contract.ParseAdminRequestValue(valueFromAny(t, base))
	requireOK(t, err)
	if req.Operation != "status" || req.Reason != nil || !req.Target.IsNull() {
		t.Fatalf("unexpected status request: %+v", req)
	}
	for _, mutation := range []struct {
		name  string
		field string
		value any
	}{
		{"reason", "reason", "operator note"},
		{"target", "target", map[string]any{"identity_epoch": "33333333-3333-4333-8333-333333333333"}},
		{"target_sha256", "target_sha256", "a"},
		{"confirm", "confirm", true},
		{"challenge", "challenge", map[string]any{"id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "value": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			v := cloneMap(t, base)
			v[mutation.field] = mutation.value
			_, err := contract.ParseAdminRequestValue(valueFromAny(t, v))
			requireCode(t, err, contract.ERR_SCHEMA)
		})
	}
}

func p1GatewayFixture(t *testing.T) (contract.GatewayRequest, contract.GatewayVerifyContext) {
	t.Helper()
	now := time.Date(2026, 12, 16, 12, 10, 0, 0, time.UTC)
	publicKey, privateKey, cryptoErr := ed25519.GenerateKey(rand.Reader)
	if cryptoErr != nil {
		t.Fatalf("generate Ed25519 key: %v", cryptoErr)
	}
	keyID := "platform-s1-2026b"
	keyringObject := map[string]any{
		"schema":           "xbits.probe-control.signing-keyring-input.v1",
		"keyring_revision": 1,
		"keys": []any{map[string]any{
			"key_id":             keyID,
			"alg":                "ed25519",
			"public_key":         base64.StdEncoding.EncodeToString(publicKey),
			"status":             string(contract.KeyActive),
			"not_before":         "2026-12-16T12:00:00Z",
			"retire_after":       "2026-12-17T00:00:00Z",
			"fingerprint_sha256": sha256Hex(publicKey),
		}},
	}
	keyringInput, err := contract.ParseKeyringInputValue(valueFromAny(t, keyringObject))
	requireOK(t, err)
	keys, _, err := contract.WrapKeyring(
		keyringInput,
		"probe-19644-01",
		"33333333-3333-4333-8333-333333333333",
		contracttest.PublicTestOnlyIntegrityKey(),
	)
	requireOK(t, err)
	keyringSHA, err := keys.SHA256()
	requireOK(t, err)
	recordSHA, recordMD5, _, err := contract.ComputeRecordsDigest(nil)
	requireOK(t, err)
	envelopeObject := map[string]any{
		"schema":                contract.SchemaEnvelope,
		"probe_id":              "probe-19644-01",
		"state_revision":        0,
		"generated_at":          "2026-12-16T12:10:00Z",
		"actor":                 map[string]any{"role": "admin", "subject": "admin:alice"},
		"change_reason_code":    "R_S1_CONTROL_SYNC",
		"records":               []any{},
		"record_count":          0,
		"records_digest_sha256": recordSHA,
		"records_change_md5":    recordMD5,
	}
	unsignedEnvelope := valueFromAny(t, envelopeObject)
	preimage := append([]byte(contract.DOMAIN_ENVELOPE_SIGN), contract.MustCanonicalize(unsignedEnvelope)...)
	envelopeObject["signature"] = map[string]any{
		"alg": "ed25519", "key_id": keyID,
		"value": base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, preimage)),
	}
	envelope, err := contract.ParseDesiredStateValue(valueFromAny(t, envelopeObject))
	requireOK(t, err)
	requestObject := map[string]any{
		"schema":                contract.SchemaGatewayRequest,
		"request_id":            "edededed-eded-4ded-8ded-edededededed",
		"operation":             contract.GatewayPrepare,
		"identity_epoch":        keys.IdentityEpoch,
		"reset_generation":      1,
		"apply_id":              "acacacac-acac-4cac-8cac-acacacacacac",
		"state_revision":        envelope.StateRevision,
		"records_digest_sha256": envelope.RecordsDigestSHA256,
		"state_file_sha256":     sha256Hex([]byte("state-file")),
		"keyring": map[string]any{
			"keyring_revision": keys.KeyringRevision,
			"keyring_sha256":   keyringSHA,
			"keys":             keyringObject["keys"],
		},
		"envelope":    envelopeObject,
		"reason_code": nil,
	}
	req, err := contract.ParseGatewayRequestValue(valueFromAny(t, requestObject))
	requireOK(t, err)
	ctx := contract.GatewayVerifyContext{
		Now:                    now,
		HighestKeyringRevision: keys.KeyringRevision - 1,
		HighestKeyringSHA256:   "0",
		ExpectedProbeID:        envelope.ProbeID,
		ExpectedIface:          "poc1",
	}
	return req, ctx
}

func TestGatewayPrepareIndependentVerificationAndFloorChecks(t *testing.T) {
	req, ctx := p1GatewayFixture(t)
	verified, err := contract.VerifyGatewayRequest(req, ctx)
	requireOK(t, err)
	if verified.RecordCount != 0 || verified.StateRevision == nil || *verified.StateRevision != 0 {
		t.Fatalf("unexpected verified gateway result: %+v", verified)
	}

	stateMismatch := req
	stateMismatch.StateRevision = p1Ptr(int64(1))
	_, err = contract.VerifyGatewayRequest(stateMismatch, ctx)
	requireCode(t, err, contract.ERR_REVISION_SAME_DIFF_CONTENT)

	rollbackContext := ctx
	rollbackContext.HighestKeyringRevision = req.Keyring.KeyringRevision + 1
	_, err = contract.VerifyGatewayRequest(req, rollbackContext)
	requireCode(t, err, contract.ERR_KEYRING_ROLLBACK)

	integrityContext := ctx
	integrityContext.HighestKeyringRevision = req.Keyring.KeyringRevision
	integrityContext.HighestKeyringSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	_, err = contract.VerifyGatewayRequest(req, integrityContext)
	requireCode(t, err, contract.ERR_KEYRING_INTEGRITY_FAILURE)

	missingEnvelope := req
	missingEnvelope.Envelope = nil
	_, err = contract.VerifyGatewayRequest(missingEnvelope, ctx)
	requireCode(t, err, contract.ERR_SCHEMA)
}

func TestGatewayReplyCrossFields(t *testing.T) {
	base := map[string]any{
		"schema":                contract.SchemaGatewayReply,
		"request_id":            "edededed-eded-4ded-8ded-edededededed",
		"operation":             contract.GatewayPrepare,
		"outcome":               "rejected",
		"state_revision":        nil,
		"records_digest_sha256": nil,
		"active_rule_count":     0,
		"applied_at":            nil,
		"error_code":            string(contract.ERR_TIME_WINDOW),
	}
	_, err := contract.ParseGatewayReplyValue(valueFromAny(t, base))
	requireOK(t, err)

	invalid := cloneMap(t, base)
	invalid["outcome"] = "ok"
	_, err = contract.ParseGatewayReplyValue(valueFromAny(t, invalid))
	requireCode(t, err, contract.ERR_SCHEMA)
}

func TestStatusBuildParseAndCrossFieldFailures(t *testing.T) {
	uninitialized := contract.Status{
		GeneratedAt: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		State:       contract.StatusUninitialized,
		StateSync:   contract.StatusStateSync{Phase: contract.PhaseNotPersisted},
	}
	_, raw, err := contract.BuildStatusValue(uninitialized)
	requireOK(t, err)
	if _, err := contract.ParseStatus(contract.MustCanonicalize(raw)); err != nil {
		t.Fatalf("parse uninitialized status: %v", err)
	}

	certFingerprint := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	certNotAfter := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	registered := contract.RegistrationRegistered
	active := contract.Status{
		ProbeID:       p1Ptr("probe-19644-01"),
		IdentityEpoch: p1Ptr("33333333-3333-4333-8333-333333333333"),
		GeneratedAt:   time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		State:         contract.StatusActive,
		Identity: &contract.StatusIdentity{
			Initialized: true, ResetCleanupComplete: true, KeyGeneration: 1,
			ClientPublicKeyFingerprintSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			CertFingerprintSHA256:            p1Ptr(certFingerprint), CertNotAfter: p1Ptr(certNotAfter),
			Registered: true, RegistrationStatus: &registered,
		},
		Keyring: &contract.StatusKeyring{
			State: contract.KeyringReady, UsableKeyIDs: []string{"platform-s1-2026b"},
			KeyringRevision: p1Ptr(int64(1)), KeyringSHA256: p1Ptr("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"),
		},
		StateSync: contract.StatusStateSync{
			Phase: contract.PhaseApplied, LocalStateRevision: p1Ptr(int64(1)),
			PersistedStateRevision: p1Ptr(int64(1)), AppliedStateRevision: p1Ptr(int64(1)),
			RecordsDigestSHA256: p1Ptr("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
			RecordsChangeMD5:    p1Ptr("0123456789abcdef0123456789abcdef"), RecordCount: 1, ActiveRuleCount: 1,
		},
		Audit: &contract.StatusAudit{
			LastSeq: 1, LastEventHash: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
			PublishedCursor: 0, UnpublishedEvents: 1,
		},
	}
	parsedActive, _, err := contract.BuildStatusValue(active)
	requireOK(t, err)

	tests := []struct {
		name   string
		mutate func(*contract.Status)
	}{
		{"active_requires_applied", func(s *contract.Status) { s.StateSync.Phase = contract.PhasePersisted }},
		{"active_requires_complete_reset", func(s *contract.Status) { s.Identity.ResetCleanupComplete = false }},
		{"degraded_requires_reason", func(s *contract.Status) { s.State = contract.StatusDegraded }},
		{"recovery_pending_is_uninitialized_only", func(s *contract.Status) { s.RecoveryPending = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := parsedActive
			identity := *parsedActive.Identity
			keyring := *parsedActive.Keyring
			stateSync := parsedActive.StateSync
			audit := *parsedActive.Audit
			candidate.Identity = &identity
			candidate.Keyring = &keyring
			candidate.StateSync = stateSync
			candidate.Audit = &audit
			tc.mutate(&candidate)
			_, _, err := contract.BuildStatusValue(candidate)
			requireCode(t, err, contract.ERR_SCHEMA)
		})
	}

	invalidUninitialized := uninitialized
	invalidUninitialized.Identity = active.Identity
	invalidUninitialized.ProbeID = active.ProbeID
	invalidUninitialized.IdentityEpoch = active.IdentityEpoch
	invalidUninitialized.Keyring = active.Keyring
	_, _, err = contract.BuildStatusValue(invalidUninitialized)
	requireCode(t, err, contract.ERR_SCHEMA)
}

func p1InstallFixture() contract.InstallCertGateInput {
	resetID := "abababab-abab-4bab-8bab-abababababab"
	oldFingerprint := "1111111111111111111111111111111111111111111111111111111111111111"
	newFingerprint := "2222222222222222222222222222222222222222222222222222222222222222"
	identity := contract.Identity{
		ProbeID: "probe-19644-01", IdentityEpoch: "33333333-3333-4333-8333-333333333333",
		ResetGeneration: 1, ResetID: &resetID, ResetCleanupComplete: true,
		KeyGeneration: 2, ClientPublicKeyFingerprintSHA256: newFingerprint,
	}
	progress := contract.Progress{
		ProbeID: identity.ProbeID, IdentityEpoch: identity.IdentityEpoch,
		ResetGeneration: 1, ResetID: &resetID, ResetCleanupComplete: true, KeyGeneration: 2,
	}
	payload := contract.ObjectValue(map[string]contract.Value{
		"reset_generation":                         contract.IntValue(1),
		"old_client_public_key_fingerprint_sha256": contract.StringValue(oldFingerprint),
		"new_client_public_key_fingerprint_sha256": contract.StringValue(newFingerprint),
		"new_key_generation":                       contract.IntValue(2),
		"actor":                                    contract.StringValue("admin:alice"),
		"reason":                                   contract.StringValue("current-generation rekey"),
	})
	event := contract.AuditEvent{
		ProbeID: identity.ProbeID, IdentityEpoch: identity.IdentityEpoch,
		Seq: 7, Type: "ADMIN_REKEY", Payload: payload,
	}
	return contract.InstallCertGateInput{
		Identity: identity, Progress: progress, AuditEvents: []contract.AuditEvent{event},
		KeyringState:                    contract.KeyringReady,
		LivePrivateKeyFingerprintSHA256: &newFingerprint,
		CSRFingerprintSHA256:            &newFingerprint,
	}
}

func TestInstallCertGateCurrentGenerationAndSplitState(t *testing.T) {
	base := p1InstallFixture()
	requireOK(t, contract.ValidateInstallCertGate(base))
	if got := contract.NextKeyGeneration(base.Identity, base.Progress); got != 3 {
		t.Fatalf("next key generation = %d, want 3", got)
	}

	tests := []struct {
		name   string
		mutate func(*contract.InstallCertGateInput)
	}{
		{"missing_current_rekey", func(in *contract.InstallCertGateInput) { in.AuditEvents = nil }},
		{
			"prior_generation_rekey",
			func(in *contract.InstallCertGateInput) {
				in.AuditEvents[0].Payload = in.AuditEvents[0].Payload.WithField("reset_generation", contract.IntValue(0))
			},
		},
		{
			"new_fingerprint_mismatch",
			func(in *contract.InstallCertGateInput) {
				in.AuditEvents[0].Payload = in.AuditEvents[0].Payload.WithField("new_client_public_key_fingerprint_sha256", contract.StringValue("3333333333333333333333333333333333333333333333333333333333333333"))
			},
		},
		{
			"new_generation_mismatch",
			func(in *contract.InstallCertGateInput) {
				in.AuditEvents[0].Payload = in.AuditEvents[0].Payload.WithField("new_key_generation", contract.IntValue(3))
			},
		},
		{"identity_progress_generation_mismatch", func(in *contract.InstallCertGateInput) { in.Progress.KeyGeneration = 3 }},
		{"reset_cleanup_false", func(in *contract.InstallCertGateInput) { in.Identity.ResetCleanupComplete = false }},
		{"reset_generation_zero", func(in *contract.InstallCertGateInput) { in.Identity.ResetGeneration = 0 }},
		{"reset_marker_present", func(in *contract.InstallCertGateInput) { in.ResetMarkerPresent = true }},
		{"keyring_restore_required", func(in *contract.InstallCertGateInput) { in.KeyringState = contract.KeyringRestoreRequired }},
		{"private_key_only", func(in *contract.InstallCertGateInput) { in.CSRFingerprintSHA256 = nil }},
		{"csr_only", func(in *contract.InstallCertGateInput) { in.LivePrivateKeyFingerprintSHA256 = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := p1InstallFixture()
			tc.mutate(&candidate)
			requireCode(t, contract.ValidateInstallCertGate(candidate), contract.ERR_RESET_INCOMPLETE)
		})
	}
}

func TestAppliedAuditPresenceUsesCurrentResetSegment(t *testing.T) {
	resetID := "abababab-abab-4bab-8bab-abababababab"
	identity := contract.Identity{
		ProbeID: "probe-19644-01", IdentityEpoch: "33333333-3333-4333-8333-333333333333",
		ResetGeneration: 1, ResetID: &resetID, ResetCleanupComplete: true, KeyGeneration: 1,
	}
	events := []contract.AuditEvent{
		{
			ProbeID: identity.ProbeID, IdentityEpoch: identity.IdentityEpoch, Seq: 1, Type: "ADMIN_INIT",
			Payload: contract.ObjectValue(map[string]contract.Value{"reset_generation": contract.IntValue(1)}),
		},
		{
			ProbeID: identity.ProbeID, IdentityEpoch: identity.IdentityEpoch, Seq: 2, Type: "STATE_APPLIED",
			Payload: contract.ObjectValue(map[string]contract.Value{
				"apply_id":              contract.StringValue("acacacac-acac-4cac-8cac-acacacacacac"),
				"state_revision":        contract.IntValue(5),
				"records_digest_sha256": contract.StringValue("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
			}),
		},
	}
	base := contract.AppliedAuditPresenceInput{
		Identity: identity, Events: events, StateApplied: true,
		ApplyID: "acacacac-acac-4cac-8cac-acacacacacac", StateRevision: 5,
		RecordsDigestSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	requireOK(t, contract.ValidateAppliedAuditPresence(base))
	base.StateApplied = false
	base.Events = nil
	requireOK(t, contract.ValidateAppliedAuditPresence(base))

	tests := []struct {
		name   string
		mutate func(*contract.AppliedAuditPresenceInput)
	}{
		{"missing_event", func(in *contract.AppliedAuditPresenceInput) { in.Events = in.Events[:1] }},
		{"revision_mismatch", func(in *contract.AppliedAuditPresenceInput) { in.StateRevision = 6 }},
		{"digest_mismatch", func(in *contract.AppliedAuditPresenceInput) {
			in.RecordsDigestSHA256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		}},
		{"prior_segment_only", func(in *contract.AppliedAuditPresenceInput) {
			in.Events[0].Payload = contract.ObjectValue(map[string]contract.Value{"reset_generation": contract.IntValue(0)})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := base
			candidate.StateApplied = true
			candidate.Events = append([]contract.AuditEvent(nil), events...)
			tc.mutate(&candidate)
			requireCode(t, contract.ValidateAppliedAuditPresence(candidate), contract.ERR_APPLIED_AUDIT_MISSING)
		})
	}
}

func TestOwnerV11AcceptedStopUsesOnlyNotBeforeAtRuntime(t *testing.T) {
	g := loadGolden(t)
	commandObject := cloneMap(t, at(t, g, "commands", "stop_ipv4", "input"))
	commandObject["signature"] = p1JSONValue(t, dummySignature("platform-s1-2026a"))
	commandValue, err := contract.ParseCommandValue(valueFromAny(t, commandObject))
	requireOK(t, err)

	active := contract.AcceptedRule{Command: commandValue, TerminalStatus: contract.TerminalActive}
	if !contract.AcceptedRuleActiveAt(active, time.Date(2026, 12, 16, 13, 10, 0, 0, time.UTC)) {
		t.Fatal("accepted stop was dropped after expires_at")
	}
	if contract.AcceptedRuleActiveAt(active, time.Date(2026, 12, 16, 11, 59, 54, 0, time.UTC)) {
		t.Fatal("stop activated before the inclusive not_before boundary")
	}
	if !contract.AcceptedRuleActiveAt(active, time.Date(2026, 12, 16, 11, 59, 55, 0, time.UTC)) {
		t.Fatal("stop did not activate at the inclusive not_before boundary")
	}
	released := active
	released.TerminalStatus = contract.TerminalReleased
	if got := contract.CountActiveRules([]contract.AcceptedRule{active, released}, time.Date(2026, 12, 16, 13, 10, 0, 0, time.UTC)); got != 1 {
		t.Fatalf("active rule count = %d, want 1", got)
	}
}

func TestAuditPayloadCrossFieldInvariants(t *testing.T) {
	g := loadGolden(t)
	second := cloneMap(t, at(t, g, "audit_events", "second_applied", "input_without_hash_mac"))
	secondPayload := second["payload"].(map[string]any)
	secondPayload["active_rule_count"] = 2
	_, err := contract.ParseAuditEventValue(valueFromAny(t, second), false)
	requireCode(t, err, contract.ERR_SCHEMA)

	third := cloneMap(t, at(t, g, "audit_events", "third_ack", "input_without_hash_mac"))
	thirdPayload := third["payload"].(map[string]any)
	thirdPayload["acked_last_seq"] = 0
	_, err = contract.ParseAuditEventValue(valueFromAny(t, third), false)
	requireCode(t, err, contract.ERR_SCHEMA)
}

func TestAuditAckNormalizationAndDecisionOrdering(t *testing.T) {
	g := loadGolden(t)
	base := cloneMap(t, at(t, g, "audit_ack_policy", "base_ack_without_signature"))
	base["signature"] = p1JSONValue(t, dummySignature("platform-s1-2026a"))
	ack, err := contract.ParseAuditAckValue(valueFromAny(t, base))
	requireOK(t, err)
	if got, want := ack.AckFieldsDigestSHA256, stringAt(t, g, "audit_ack_policy", "base_ack_fields_digest_sha256"); got != want {
		t.Fatalf("ACK digest = %s, want %s", got, want)
	}
	state := contract.AuditAckState{
		Outbox: &contract.AuditBatchRef{
			BatchID: ack.BatchID, BatchDigestSHA256: ack.BatchDigestSHA256, LastSeq: ack.LastSeq,
		},
	}
	decision, err := contract.EvaluateAuditAck(ack, state)
	requireOK(t, err)
	if decision.Outcome != "ACCEPTED" || !decision.AdvanceCursor || decision.PublishedTarget == nil || *decision.PublishedTarget != 2 {
		t.Fatalf("unexpected accepted decision: %+v", decision)
	}

	duplicateState := state
	duplicateState.LastAckSeq = ack.AckSeq
	duplicateState.LastAckFieldsDigestSHA256 = &ack.AckFieldsDigestSHA256
	decision, err = contract.EvaluateAuditAck(ack, duplicateState)
	requireOK(t, err)
	if decision.Outcome != "DUPLICATE_NOOP" {
		t.Fatalf("duplicate outcome = %s", decision.Outcome)
	}

	badDigest := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	conflictState := duplicateState
	conflictState.LastAckFieldsDigestSHA256 = &badDigest
	_, err = contract.EvaluateAuditAck(ack, conflictState)
	requireCode(t, err, contract.ERR_AUDIT_ACK_MISMATCH)
	lower := ack
	lower.AckSeq = 1
	lowerState := state
	lowerState.LastAckSeq = 2
	_, err = contract.EvaluateAuditAck(lower, lowerState)
	requireCode(t, err, contract.ERR_AUDIT_ACK_REPLAY)
	quarantined := state
	quarantined.Quarantine = &contract.AuditQuarantineRef{BatchID: ack.BatchID, BatchDigestSHA256: ack.BatchDigestSHA256}
	_, err = contract.EvaluateAuditAck(ack, quarantined)
	requireCode(t, err, contract.ERR_AUDIT_QUARANTINED)

	invalidProbe := cloneMap(t, base)
	invalidProbe["probe_id"] = "not a probe id"
	_, err = contract.ParseAuditAckValue(valueFromAny(t, invalidProbe))
	requireCode(t, err, contract.ERR_AUDIT_ACK_SIGNATURE)
	contradictory := cloneMap(t, base)
	contradictory["retryable"] = true
	_, err = contract.ParseAuditAckValue(valueFromAny(t, contradictory))
	requireCode(t, err, contract.ERR_AUDIT_ACK_MISMATCH)
}

func TestRecordSignatureErrorPrecedesRollbackAndTerminalChecks(t *testing.T) {
	g := loadGolden(t)
	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)

	activeCase := at(t, g, "key_lifecycle", "cases", 9).(map[string]any)
	activeKeys := parseLifecycleKeyring(t, g, stringAt(t, activeCase, "keyring_ref"))
	activeRecord, err := contract.ParseCommandValue(valueAt(t, activeCase, "input_without_signature", "records", 0))
	requireOK(t, err)
	_, err = contract.ValidateRecordSignaturePolicy(activeRecord, contract.History{}, 999, activeKeys, now)
	requireCode(t, err, contract.ERR_REVISION_ROLLBACK)

	retiredCase := at(t, g, "key_lifecycle", "cases", 2).(map[string]any)
	if got := stringAt(t, retiredCase, "id"); got != "retired_key_new_revision_reject" {
		t.Fatalf("unexpected lifecycle case %q", got)
	}
	retiredKeys := parseLifecycleKeyring(t, g, stringAt(t, retiredCase, "keyring_ref"))
	retiredRecord, err := contract.ParseCommandValue(valueAt(t, retiredCase, "input_without_signature", "records", 0))
	requireOK(t, err)
	priorRecord, err := contract.ParseCommandValue(valueAt(t, retiredCase, "prior_history", "record"))
	requireOK(t, err)
	entry := contract.HistoryEntryForCommand(priorRecord, contract.TerminalTombstoned)
	history, _, err := contract.BuildHistory(
		priorRecord.ProbeID,
		"33333333-3333-4333-8333-333333333333",
		time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		[]contract.HistoryEntry{entry},
		contracttest.PublicTestOnlyIntegrityKey(),
	)
	requireOK(t, err)
	_, err = contract.ValidateRecordSignaturePolicy(retiredRecord, history, 999, retiredKeys, now)
	requireCode(t, err, contract.ERR_KEY_RETIRED)
}

func TestResetCleanupAndRecoveryBindingCorrections(t *testing.T) {
	g := loadGolden(t)
	key := contracttest.PublicTestOnlyIntegrityKey()
	for _, tc := range []struct {
		name  string
		parse func(contract.Value) *contract.ValidationError
	}{
		{"identity", func(v contract.Value) *contract.ValidationError {
			_, err := contract.ParseIdentityValue(v, key)
			return err
		}},
		{"progress", func(v contract.Value) *contract.ValidationError {
			_, err := contract.ParseProgressValue(v, key)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := cloneMap(t, at(t, g, "local_files", tc.name+"_input_without_anchor_mac"))
			obj["reset_cleanup_complete"] = false
			requireCode(t, tc.parse(valueFromAny(t, obj)), contract.ERR_SCHEMA)
		})
	}

	receipt, err := contract.ParseRecoveryReceiptValue(valueAt(t, g, "recovery", "receipt"))
	requireOK(t, err)
	manifest, rawSHA, err := contract.ParseEvidenceManifestBytes([]byte(stringAt(t, g, "recovery", "manifest_raw_jcs_lf")))
	requireOK(t, err)
	requireOK(t, contract.ValidateRecoveryReceiptBinding(receipt, &manifest, rawSHA))

	missingEvidence := receipt
	missingEvidence.EvidencePath = nil
	missingEvidence.EvidenceManifestSHA256 = nil
	requireCode(t, contract.ValidateRecoveryReceiptBinding(missingEvidence, nil, ""), contract.ERR_INCOMPLETE_INITIALIZATION)

	unboundVerification := receipt
	unboundVerification.PreviousIdentityEpoch = nil
	unboundVerification.IntegrityVerified = true
	requireCode(t, contract.ValidateRecoveryReceiptBinding(unboundVerification, &manifest, rawSHA), contract.ERR_INCOMPLETE_INITIALIZATION)

	integrityMismatch := receipt
	integrityMismatch.IntegrityVerified = true
	requireCode(t, contract.ValidateRecoveryReceiptBinding(integrityMismatch, &manifest, rawSHA), contract.ERR_INCOMPLETE_INITIALIZATION)
}

func TestOutboxAttemptTimesMustBeMonotonic(t *testing.T) {
	earlier := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	later := earlier.Add(time.Minute)
	valid := contract.OutboxFile{
		ProbeID: "probe-19644-01", IdentityEpoch: "33333333-3333-4333-8333-333333333333",
		BatchID: "99999999-9999-4999-8999-999999999999", FirstSeq: 1, LastSeq: 1,
		BatchDigestSHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AppliedStateRevision:       1,
		AppliedRecordsDigestSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		AttemptCount:               1, FirstAttemptAt: &earlier, LastAttemptAt: &later,
	}
	_, _, err := contract.BuildOutboxFileValue(valid, contracttest.PublicTestOnlyIntegrityKey())
	requireOK(t, err)
	invalid := valid
	invalid.FirstAttemptAt = &later
	invalid.LastAttemptAt = &earlier
	_, _, err = contract.BuildOutboxFileValue(invalid, contracttest.PublicTestOnlyIntegrityKey())
	requireCode(t, err, contract.ERR_SCHEMA)
}
