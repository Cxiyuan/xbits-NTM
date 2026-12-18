package contract

import "time"

// ValidateRekeyGate checks the RESET_REQUIRED -> rekey prerequisite. The two
// reset documents must describe the same completed reset; a key-generation
// mismatch is intentionally allowed so an interrupted rekey can converge by
// retry. All failures use the single frozen ERR_RESET_INCOMPLETE code.
func ValidateRekeyGate(identity Identity, progress Progress, resetMarkerPresent bool) *ValidationError {
	if resetMarkerPresent {
		return fail(ERR_RESET_INCOMPLETE, "reset_marker")
	}
	if !isProbeID(identity.ProbeID) || identity.ProbeID != progress.ProbeID {
		return fail(ERR_RESET_INCOMPLETE, "identity.probe_id")
	}
	if !isUUIDv4(identity.IdentityEpoch) || identity.IdentityEpoch != progress.IdentityEpoch {
		return fail(ERR_RESET_INCOMPLETE, "identity.identity_epoch")
	}
	if identity.ResetGeneration < 1 || identity.ResetGeneration != progress.ResetGeneration {
		return fail(ERR_RESET_INCOMPLETE, "identity.reset_generation")
	}
	if identity.ResetID == nil || progress.ResetID == nil || !isUUIDv4(*identity.ResetID) ||
		*identity.ResetID != *progress.ResetID {
		return fail(ERR_RESET_INCOMPLETE, "identity.reset_id")
	}
	if !identity.ResetCleanupComplete || !progress.ResetCleanupComplete {
		return fail(ERR_RESET_INCOMPLETE, "reset_cleanup_complete")
	}
	if identity.KeyGeneration < 1 || progress.KeyGeneration < 1 {
		return fail(ERR_RESET_INCOMPLETE, "key_generation")
	}
	return nil
}

// NextKeyGeneration is the frozen max+1 convergence rule for retried rekey.
func NextKeyGeneration(identity Identity, progress Progress) int64 {
	if identity.KeyGeneration >= progress.KeyGeneration {
		return identity.KeyGeneration + 1
	}
	return progress.KeyGeneration + 1
}

// InstallCertGateInput carries the already-verified local evidence required by
// the RESET_REQUIRED install-cert gate. AuditEvents must come from the
// integrity-verified, seq-ordered chain; this function re-checks the required
// ADMIN_REKEY semantics but does not replace P2's chain/MAC verification.
type InstallCertGateInput struct {
	Identity                        Identity
	Progress                        Progress
	AuditEvents                     []AuditEvent
	KeyringState                    KeyringStatusState
	LivePrivateKeyFingerprintSHA256 *string
	CSRFingerprintSHA256            *string
	ResetMarkerPresent              bool
}

// ValidateInstallCertGate closes the reset -> rekey -> install-cert loop. A
// current-generation ADMIN_REKEY, identity, progress and both live key
// materials must all agree; a retryable partial rekey never opens the gate.
func ValidateInstallCertGate(in InstallCertGateInput) *ValidationError {
	if err := ValidateRekeyGate(in.Identity, in.Progress, in.ResetMarkerPresent); err != nil {
		return err
	}
	if in.KeyringState != KeyringReady {
		return fail(ERR_RESET_INCOMPLETE, "keyring.state")
	}
	if in.Identity.KeyGeneration != in.Progress.KeyGeneration {
		return fail(ERR_RESET_INCOMPLETE, "identity.key_generation")
	}
	if !isHex64(in.Identity.ClientPublicKeyFingerprintSHA256) {
		return fail(ERR_RESET_INCOMPLETE, "identity.client_public_key_fingerprint_sha256")
	}

	latest, found, err := latestCurrentRekeyEvent(in.Identity, in.AuditEvents)
	if err != nil {
		return err
	}
	if !found {
		return fail(ERR_RESET_INCOMPLETE, "audit.admin_rekey")
	}
	fields, ok := latest.Payload.Fields()
	if !ok {
		return fail(ERR_RESET_INCOMPLETE, "audit.admin_rekey.payload")
	}
	newFP, fpErr := stringField(fields, "new_client_public_key_fingerprint_sha256", "audit.admin_rekey.payload")
	if fpErr != nil || !isHex64(newFP) || !constantHexEqual(newFP, in.Identity.ClientPublicKeyFingerprintSHA256) {
		return fail(ERR_RESET_INCOMPLETE, "audit.admin_rekey.new_client_public_key_fingerprint_sha256")
	}
	newKeyGen, genErr := intField(fields, "new_key_generation", "audit.admin_rekey.payload")
	if genErr != nil || newKeyGen < 1 || newKeyGen != in.Identity.KeyGeneration ||
		newKeyGen != in.Progress.KeyGeneration {
		return fail(ERR_RESET_INCOMPLETE, "audit.admin_rekey.new_key_generation")
	}

	if in.LivePrivateKeyFingerprintSHA256 == nil || !isHex64(*in.LivePrivateKeyFingerprintSHA256) ||
		!constantHexEqual(*in.LivePrivateKeyFingerprintSHA256, in.Identity.ClientPublicKeyFingerprintSHA256) {
		return fail(ERR_RESET_INCOMPLETE, "live_private_key_fingerprint_sha256")
	}
	if in.CSRFingerprintSHA256 == nil || !isHex64(*in.CSRFingerprintSHA256) ||
		!constantHexEqual(*in.CSRFingerprintSHA256, in.Identity.ClientPublicKeyFingerprintSHA256) {
		return fail(ERR_RESET_INCOMPLETE, "csr_fingerprint_sha256")
	}
	return nil
}

func latestCurrentRekeyEvent(identity Identity, events []AuditEvent) (AuditEvent, bool, *ValidationError) {
	var latest AuditEvent
	found := false
	for _, event := range events {
		if event.ProbeID != identity.ProbeID || event.IdentityEpoch != identity.IdentityEpoch ||
			event.Type != "ADMIN_REKEY" {
			continue
		}
		fields, ok := event.Payload.Fields()
		if !ok {
			return AuditEvent{}, false, fail(ERR_RESET_INCOMPLETE, "audit.admin_rekey.payload")
		}
		resetGen, err := intField(fields, "reset_generation", "audit.admin_rekey.payload")
		if err != nil || resetGen != identity.ResetGeneration {
			continue
		}
		if !found || event.Seq > latest.Seq {
			latest = event
			found = true
		}
	}
	return latest, found, nil
}

// AppliedAuditPresenceInput checks the startup invariant that an applied.json
// has a matching durable STATE_APPLIED event in the current reset segment.
type AppliedAuditPresenceInput struct {
	Identity            Identity
	Events              []AuditEvent
	StateApplied        bool
	ApplyID             string
	StateRevision       int64
	RecordsDigestSHA256 string
}

// ValidateAppliedAuditPresence forbids synthesizing STATE_APPLIED from
// applied.json. The matching event is scoped by identity_epoch and the
// reset_generation established by the preceding ADMIN_INIT or ADMIN_RESET.
func ValidateAppliedAuditPresence(in AppliedAuditPresenceInput) *ValidationError {
	if !in.StateApplied {
		return nil
	}
	missing := func(field string) *ValidationError {
		return failDetail(ERR_APPLIED_AUDIT_MISSING, field, string(ERR_APPLIED_AUDIT_MISSING))
	}
	if !isUUIDv4(in.Identity.IdentityEpoch) || !isProbeID(in.Identity.ProbeID) ||
		!isUUIDv4(in.ApplyID) || in.StateRevision < 0 || !isHex64(in.RecordsDigestSHA256) {
		return missing("audit.state_applied")
	}

	segmentGeneration := int64(-1)
	for _, event := range in.Events {
		if event.ProbeID != in.Identity.ProbeID || event.IdentityEpoch != in.Identity.IdentityEpoch {
			continue
		}
		switch event.Type {
		case "ADMIN_INIT", "ADMIN_RESET":
			fields, ok := event.Payload.Fields()
			if !ok {
				return missing("audit.segment")
			}
			gen, err := intField(fields, "reset_generation", "audit.segment")
			if err != nil {
				return missing("audit.segment")
			}
			segmentGeneration = gen
		case "STATE_APPLIED":
			if segmentGeneration != in.Identity.ResetGeneration {
				continue
			}
			fields, ok := event.Payload.Fields()
			if !ok {
				continue
			}
			applyID, idErr := stringField(fields, "apply_id", "audit.state_applied.payload")
			revision, revErr := intField(fields, "state_revision", "audit.state_applied.payload")
			digest, digestErr := stringField(fields, "records_digest_sha256", "audit.state_applied.payload")
			if idErr == nil && revErr == nil && digestErr == nil &&
				applyID == in.ApplyID && revision == in.StateRevision &&
				constantHexEqual(digest, in.RecordsDigestSHA256) {
				return nil
			}
		}
	}
	return missing("audit.state_applied")
}

// AcceptedRule is a record whose immutable signed revision has already been
// accepted and whose current terminal status is tracked by durable history.
type AcceptedRule struct {
	Command        Command
	TerminalStatus TerminalStatus
}

// AcceptedRuleActiveAt applies owner v11 TTL semantics: expires_at limits
// only acceptance of a new or updated signed record and is deliberately never
// consulted at runtime. Accepted stop_recording rules activate by not_before
// and remain active until a terminal release, tombstone, or explicit clear.
func AcceptedRuleActiveAt(rule AcceptedRule, now time.Time) bool {
	if rule.TerminalStatus != TerminalActive {
		return false
	}
	if rule.Command.Type != StopRecording || rule.Command.Tombstone || rule.Command.Params.Stop == nil {
		return false
	}
	return rule.Command.IsActiveAt(now)
}

// CountActiveRules counts effective accepted stop rules for status and
// component tables using the owner v11 runtime semantics.
func CountActiveRules(rules []AcceptedRule, now time.Time) int {
	count := 0
	for _, rule := range rules {
		if AcceptedRuleActiveAt(rule, now) {
			count++
		}
	}
	return count
}
