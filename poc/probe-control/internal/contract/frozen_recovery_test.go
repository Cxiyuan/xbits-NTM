package contract_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func TestFrozenRekeyInstallGate(t *testing.T) {
	g := loadGolden(t)
	if err := consumeRekeyInstallGate(g); err != nil {
		t.Fatal(err)
	}
}

func consumeRekeyInstallGate(g map[string]any) error {
	gate, err := goldenObject(g, "rekey_install_gate")
	if err != nil {
		return err
	}
	errorCode, err := goldenString(gate, "error_code")
	if err != nil {
		return err
	}
	if errorCode != string(contract.ERR_RESET_INCOMPLETE) {
		return fmt.Errorf("rekey_install_gate.error_code = %q", errorCode)
	}
	payloadFields, err := goldenStringList(gate, "admin_rekey_payload_fields")
	if err != nil {
		return err
	}
	base := p1InstallFixture()
	payloadKeys, err := canonicalMapOfValue(base.AuditEvents[0].Payload)
	if err != nil {
		return err
	}
	if !equalStringSets(sortedKeys(payloadKeys), payloadFields) {
		return fmt.Errorf("admin_rekey_payload_fields = %v, fixture payload has %v", payloadFields, sortedKeys(payloadKeys))
	}
	requiredMatches, err := goldenObject(gate, "required_matches")
	if err != nil {
		return err
	}
	if len(requiredMatches) != 10 {
		return fmt.Errorf("required_matches = %d entries, want 10", len(requiredMatches))
	}
	if eventType, err := goldenString(requiredMatches, "audit_event.type"); err != nil {
		return err
	} else if eventType != "ADMIN_REKEY" {
		return fmt.Errorf("required_matches.audit_event.type = %q", eventType)
	}
	for key, raw := range requiredMatches {
		target, ok := raw.(string)
		if !ok || target == "" {
			return fmt.Errorf("required_matches.%s is not a populated target", key)
		}
	}

	cases, err := goldenArray(gate, "cases")
	if err != nil {
		return err
	}
	if len(cases) < 4 {
		return fmt.Errorf("rekey_install_gate.cases = %d, want at least 4", len(cases))
	}
	seen := make(map[string]bool, len(cases))
	for index, raw := range cases {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("rekey_install_gate.cases[%d] is not an object", index)
		}
		id, err := goldenString(tc, "id")
		if err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("rekey_install_gate.cases: duplicate id %q", id)
		}
		seen[id] = true
		expected, err := goldenObject(tc, "expected")
		if err != nil {
			return err
		}
		wantOutcome, err := goldenString(expected, "outcome")
		if err != nil {
			return err
		}
		wantCode := ""
		if rawCode, err := goldenGet(expected, "error_code"); err == nil && rawCode != nil {
			code, ok := rawCode.(string)
			if !ok {
				return fmt.Errorf("%s: expected.error_code is not a string", id)
			}
			wantCode = code
		}

		candidate := p1InstallFixture()
		switch id {
		case "current_generation_match_accept":
		case "missing_current_generation_admin_rekey_reject":
			candidate.AuditEvents = nil
		case "prior_reset_generation_reject":
			candidate.AuditEvents[0].Payload = candidate.AuditEvents[0].Payload.WithField("reset_generation", contract.IntValue(0))
		case "fingerprint_mismatch_reject":
			candidate.AuditEvents[0].Payload = candidate.AuditEvents[0].Payload.WithField(
				"new_client_public_key_fingerprint_sha256",
				contract.StringValue("3333333333333333333333333333333333333333333333333333333333333333"),
			)
		case "key_generation_mismatch_reject":
			candidate.AuditEvents[0].Payload = candidate.AuditEvents[0].Payload.WithField("new_key_generation", contract.IntValue(3))
		case "identity_progress_key_generation_mismatch_reject":
			candidate.Progress.KeyGeneration = 3
		default:
			return fmt.Errorf("rekey_install_gate.cases[%d]: unhandled id %q", index, id)
		}
		verr := contract.ValidateInstallCertGate(candidate)
		outcome := "ACCEPT"
		if verr != nil {
			outcome = "REJECT"
		}
		if outcome != wantOutcome {
			return fmt.Errorf("%s: outcome = %s (%v), want %s", id, outcome, verr, wantOutcome)
		}
		gotCode := string(codeOf(verr))
		if gotCode != wantCode {
			return fmt.Errorf("%s: error = %q, want %q", id, gotCode, wantCode)
		}
	}

	// Split-state and marker preconditions are part of the same gate even
	// though the frozen case list names them indirectly.
	marker := p1InstallFixture()
	marker.ResetMarkerPresent = true
	if got := string(codeOf(contract.ValidateInstallCertGate(marker))); got != errorCode {
		return fmt.Errorf("reset marker gate = %q, want %q", got, errorCode)
	}
	if got, want := contract.NextKeyGeneration(p1InstallFixture().Identity, p1InstallFixture().Progress), int64(3); got != want {
		return fmt.Errorf("NextKeyGeneration = %d, want %d", got, want)
	}
	return nil
}

var frozenRecoveryVectorIDs = []string{
	"reset_allowed_in_reset_required",
	"pending_after_install_cert",
	"registered_after_platform_confirm",
	"platform_unknown_epoch_or_cert",
	"reinit_new_epoch",
	"registration_403_keeps_initialized",
	"signed_registration_revoked_enters_reset_required",
	"receipt_only_init_success",
	"bad_receipt_fail_closed",
	"rekey_before_reset_cleanup_complete",
	"install_cert_without_keyring_ready",
	"install_cert_before_rekey",
	"install_cert_reusing_old_key_after_reset",
	"install_cert_after_rekey_success",
	"rekey_partial_commit_then_retry_converges",
	"progress_corrupt_rebuild_with_floor",
}

func TestFrozenRecoveryVectors(t *testing.T) {
	g := loadGolden(t)
	if err := consumeRecoveryVectors(g); err != nil {
		t.Fatal(err)
	}
	if err := consumeRecoveryCrashWindows(g); err != nil {
		t.Fatal(err)
	}
}

func consumeRecoveryVectors(g map[string]any) error {
	key := contracttest.PublicTestOnlyIntegrityKey()
	vectors, err := goldenArray(g, "recovery_vectors")
	if err != nil {
		return err
	}
	if len(vectors) != len(frozenRecoveryVectorIDs) {
		return fmt.Errorf("recovery_vectors = %d, want %d", len(vectors), len(frozenRecoveryVectorIDs))
	}
	seen := make(map[string]bool, len(vectors))
	identity, err := goldenIdentity(g, key)
	if err != nil {
		return err
	}
	signer, err := newTestSigner()
	if err != nil {
		return err
	}
	newEpoch, err := goldenString(g, "recovery", "init_swap", "input_without_anchor_mac", "new_identity_epoch")
	if err != nil {
		return err
	}
	receipt, err := parseGoldenRecoveryReceipt(g)
	if err != nil {
		return err
	}
	manifest, manifestRawSHA, err := parseGoldenManifest(g)
	if err != nil {
		return err
	}
	if verr := contract.ValidateRecoveryReceiptBinding(receipt, &manifest, manifestRawSHA); verr != nil {
		return verr
	}

	for index, raw := range vectors {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("recovery_vectors[%d] is not an object", index)
		}
		id, err := goldenString(tc, "id")
		if err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("recovery_vectors: duplicate id %q", id)
		}
		seen[id] = true
		expected, err := goldenObject(tc, "expected")
		if err != nil {
			return err
		}
		switch id {
		case "reset_allowed_in_reset_required":
			if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			increment, err := goldenInt64(expected, "reset_generation_increment")
			if err != nil {
				return err
			}
			if increment != 1 {
				return fmt.Errorf("%s: reset_generation_increment = %d, want 1", id, increment)
			}
			resetID, err := goldenString(g, "local_files", "reset_marker_input_without_anchor_mac", "reset_id")
			if err != nil {
				return err
			}
			resetIdentity := identity
			resetIdentity.ResetGeneration = identity.ResetGeneration + increment
			resetIdentity.ResetID = &resetID
			resetIdentity.ResetCleanupComplete = true
			resetProgress := contract.Progress{
				ProbeID: identity.ProbeID, IdentityEpoch: identity.IdentityEpoch,
				ResetGeneration: resetIdentity.ResetGeneration, ResetID: &resetID,
				ResetCleanupComplete: true, KeyGeneration: identity.KeyGeneration,
			}
			if verr := contract.ValidateRekeyGate(resetIdentity, resetProgress, false); verr != nil {
				return fmt.Errorf("%s: post-reset rekey gate rejected: %v", id, verr)
			}
			if rekeyRequired, err := goldenBool(expected, "rekey_required"); err != nil || !rekeyRequired {
				return fmt.Errorf("%s: expected rekey_required=true", id)
			}
		case "pending_after_install_cert", "install_cert_after_rekey_success":
			if err := recoveryStateIs(expected, contract.StatusInitialized); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			if verr := contract.ValidateInstallCertGate(p1InstallFixture()); verr != nil {
				return fmt.Errorf("%s: accept case rejected: %v", id, verr)
			}
			status, err := goldenString(expected, "registration_status")
			if err != nil {
				return err
			}
			if status != "pending" {
				return fmt.Errorf("%s: registration_status = %q", id, status)
			}
			if sync, err := goldenBool(expected, "network_desired_sync"); err != nil || sync {
				return fmt.Errorf("%s: expected network_desired_sync=false", id)
			}
			if id == "install_cert_after_rekey_success" {
				if verified, err := goldenBool(expected, "current_generation_rekey_verified"); err != nil || !verified {
					return fmt.Errorf("%s: expected current_generation_rekey_verified=true", id)
				}
			}
		case "registered_after_platform_confirm":
			if err := recoveryStateIs(expected, contract.StatusRegistered); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			status, err := goldenString(g, "registration_status", "input_without_signature", "status")
			if err != nil {
				return err
			}
			if status != "registered" {
				return fmt.Errorf("%s: registration fixture status = %q", id, status)
			}
		case "platform_unknown_epoch_or_cert":
			if autoBind, err := goldenBool(expected, "auto_bind"); err != nil || autoBind {
				return fmt.Errorf("%s: expected auto_bind=false", id)
			}
			if alert, err := goldenBool(expected, "critical_alert"); err != nil || !alert {
				return fmt.Errorf("%s: expected critical_alert=true", id)
			}
			if outcome, err := goldenString(expected, "platform_outcome"); err != nil || outcome != "replacement_pending" {
				return fmt.Errorf("%s: platform_outcome = %q", id, outcome)
			}
		case "reinit_new_epoch":
			if err := recoveryStartupBinding(expected, newEpoch); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			if seq, err := goldenInt64(expected, "post_init_admin_init_seq"); err != nil || seq != 1 {
				return fmt.Errorf("%s: post_init_admin_init_seq = %d, want 1", id, seq)
			}
			if readOnly, err := goldenBool(expected, "old_evidence_read_only"); err != nil || !readOnly {
				return fmt.Errorf("%s: expected old_evidence_read_only=true", id)
			}
		case "receipt_only_init_success":
			if err := recoveryStartupBinding(expected, newEpoch); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			previous, err := goldenString(expected, "admin_init_previous_epoch")
			if err != nil {
				return err
			}
			if receipt.PreviousIdentityEpoch == nil || *receipt.PreviousIdentityEpoch != previous {
				return fmt.Errorf("%s: previous epoch not bound to the receipt", id)
			}
			evidence, err := goldenString(expected, "admin_init_recovery_evidence_sha256")
			if err != nil {
				return err
			}
			if receipt.EvidenceManifestSHA256 == nil || *receipt.EvidenceManifestSHA256 != evidence {
				return fmt.Errorf("%s: evidence hash not bound to the receipt", id)
			}
			for _, flag := range []string{"receipt_consumed_into_admin_init", "receipt_retained"} {
				if value, err := goldenBool(expected, flag); err != nil || !value {
					return fmt.Errorf("%s: expected %s=true", id, flag)
				}
			}
		case "registration_403_keeps_initialized":
			if err := recoveryStateIs(expected, contract.StatusInitialized); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			for _, flag := range []string{"alert_recorded"} {
				if value, err := goldenBool(expected, flag); err != nil || !value {
					return fmt.Errorf("%s: expected %s=true", id, flag)
				}
			}
			for _, flag := range []string{"audit_publish_allowed", "full_allowed", "summary_allowed", "local_certificate_revoked"} {
				if value, err := goldenBool(expected, flag); err != nil || value {
					return fmt.Errorf("%s: expected %s=false", id, flag)
				}
			}
			if status, err := goldenString(expected, "registration_status"); err != nil || status != "pending" {
				return fmt.Errorf("%s: registration_status = %q", id, status)
			}
		case "signed_registration_revoked_enters_reset_required":
			if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			for _, flag := range []string{"alert_recorded"} {
				if value, err := goldenBool(expected, flag); err != nil || !value {
					return fmt.Errorf("%s: expected %s=true", id, flag)
				}
			}
			for _, flag := range []string{"local_certificate_usable", "summary_allowed"} {
				if value, err := goldenBool(expected, flag); err != nil || value {
					return fmt.Errorf("%s: expected %s=false", id, flag)
				}
			}
			if path, err := goldenString(expected, "recovery_path"); err != nil || path == "" {
				return fmt.Errorf("%s: recovery_path is empty", id)
			}
		case "bad_receipt_fail_closed":
			if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			if verr := consumeBadReceiptMutations(g); verr != nil {
				return verr
			}
			for _, flag := range []string{"init_allowed"} {
				if value, err := goldenBool(expected, flag); err != nil || value {
					return fmt.Errorf("%s: expected %s=false", id, flag)
				}
			}
			if required, err := goldenBool(expected, "root_reinit_required"); err != nil || !required {
				return fmt.Errorf("%s: expected root_reinit_required=true", id)
			}
		case "rekey_before_reset_cleanup_complete":
			if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) { in.ResetMarkerPresent = true }, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) { in.Identity.ResetCleanupComplete = false }, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if promoted, err := goldenBool(expected, "new_private_key_promoted"); err != nil || promoted {
				return fmt.Errorf("%s: expected new_private_key_promoted=false", id)
			}
		case "install_cert_without_keyring_ready":
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) { in.KeyringState = contract.KeyringRestoreRequired }, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if outcome, err := goldenString(expected, "outcome"); err != nil || outcome != "REJECT" {
				return fmt.Errorf("%s: outcome = %q", id, outcome)
			}
			if first, err := goldenString(expected, "must_run_first"); err != nil || first != "keyring recover" {
				return fmt.Errorf("%s: must_run_first = %q", id, first)
			}
		case "install_cert_before_rekey":
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) { in.AuditEvents = nil }, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if err := recoveryExpectedError(tc, expected, contract.ERR_RESET_INCOMPLETE); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		case "install_cert_reusing_old_key_after_reset":
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) {
				in.AuditEvents[0].Payload = in.AuditEvents[0].Payload.WithField("reset_generation", contract.IntValue(0))
			}, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) {
				in.AuditEvents[0].Payload = in.AuditEvents[0].Payload.WithField(
					"new_client_public_key_fingerprint_sha256",
					contract.StringValue("4444444444444444444444444444444444444444444444444444444444444444"),
				)
			}, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			if err := recoveryExpectedError(tc, expected, contract.ERR_RESET_INCOMPLETE); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		case "rekey_partial_commit_then_retry_converges":
			if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			partial := p1InstallFixture()
			partial.Progress.KeyGeneration = partial.Identity.KeyGeneration + 1
			if got := string(codeOf(contract.ValidateInstallCertGate(partial))); got != "ERR_RESET_INCOMPLETE" {
				return fmt.Errorf("%s: partial rekey install gate = %q", id, got)
			}
			if err := installGateExpect(id, func(in *contract.InstallCertGateInput) { in.Progress.KeyGeneration = 3 }, "ERR_RESET_INCOMPLETE"); err != nil {
				return err
			}
			rule, err := goldenString(expected, "new_key_generation_rule")
			if err != nil {
				return err
			}
			if rule != "max(identity.key_generation, progress.key_generation) + 1" {
				return fmt.Errorf("%s: new_key_generation_rule = %q", id, rule)
			}
			converged := p1InstallFixture()
			if got := contract.NextKeyGeneration(converged.Identity, converged.Progress); got != 3 {
				return fmt.Errorf("%s: NextKeyGeneration = %d, want 3", id, got)
			}
			if got := contract.ValidateInstallCertGate(converged); got != nil {
				return fmt.Errorf("%s: converged retry rejected: %v", id, got)
			}
			if allowed, err := goldenBool(expected, "install_allowed_after_complete_rekey"); err != nil || !allowed {
				return fmt.Errorf("%s: expected install_allowed_after_complete_rekey=true", id)
			}
			if before, err := goldenBool(expected, "install_allowed_before_complete_rekey"); err != nil || before {
				return fmt.Errorf("%s: expected install_allowed_before_complete_rekey=false", id)
			}
		case "progress_corrupt_rebuild_with_floor":
			floor, err := goldenInt64(expected, "floor")
			if err != nil {
				return err
			}
			clearObject, err := goldenObject(g, "envelopes", "empty_clear", "input_without_signature")
			if err != nil {
				return err
			}
			clearObject, err = cloneGolden(clearObject)
			if err != nil {
				return err
			}
			clearObject["state_revision"] = json.Number(fmt.Sprint(floor - 1))
			clearObject, err = signer.signEnvelope(clearObject)
			if err != nil {
				return err
			}
			env, err := parseEnvelopeObject(clearObject)
			if err != nil {
				return err
			}
			stop, stopErr := commandAt(g, "commands", "stop_ipv4", "input")
			if stopErr != nil {
				return stopErr
			}
			history, verr := historyFor(stop, contract.TerminalActive)
			if verr != nil {
				return verr
			}
			_, verr = contract.EvaluateDesiredStateValue(env, contract.SnapshotContext{
				ProbeID: stop.ProbeID, Iface: stop.Iface,
				IdentityEpoch: "33333333-3333-4333-8333-333333333333",
				History:       history, LocalStateRevision: floor,
				Now: time.Date(2026, 12, 16, 13, 20, 0, 0, time.UTC),
			})
			if want, err := goldenString(expected, "snapshot_result"); err != nil {
				return err
			} else if got := string(codeOf(verr)); got != want {
				return fmt.Errorf("%s: snapshot result = %q, want %q", id, got, want)
			}
			if err := goldenNull(g, "local_files", "progress_input_without_anchor_mac", "last_ack_fields_digest_sha256"); err != nil {
				return fmt.Errorf("%s: unverifiable ACK digest must be null", id)
			}
		default:
			return fmt.Errorf("recovery_vectors[%d]: unhandled id %q", index, id)
		}
	}
	for _, id := range frozenRecoveryVectorIDs {
		if !seen[id] {
			return fmt.Errorf("recovery_vectors: missing id %q", id)
		}
	}
	return nil
}

func installGateExpect(id string, mutate func(*contract.InstallCertGateInput), want string) error {
	candidate := p1InstallFixture()
	mutate(&candidate)
	if got := string(codeOf(contract.ValidateInstallCertGate(candidate))); got != want {
		return fmt.Errorf("%s: install gate error = %q, want %q", id, got, want)
	}
	return nil
}

func recoveryExpectedError(tc map[string]any, expected map[string]any, want contract.ErrorCode) error {
	raw, err := goldenGet(tc, "expected_error")
	if err != nil {
		return err
	}
	text, ok := raw.(string)
	if !ok {
		return fmt.Errorf("expected_error is not a string")
	}
	if text != string(want) {
		return fmt.Errorf("expected_error = %q, want %q", text, want)
	}
	if value, err := goldenGet(expected, "error_code"); err == nil {
		expectedText, ok := value.(string)
		if !ok || expectedText != string(want) {
			return fmt.Errorf("expected.error_code = %v, want %q", value, want)
		}
	}
	return nil
}

func recoveryStateIs(expected map[string]any, want contract.StatusState) error {
	state, err := goldenString(expected, "state")
	if err != nil {
		return err
	}
	if state != string(want) {
		return fmt.Errorf("state = %q, want %q", state, want)
	}
	return nil
}

func recoveryStartupBinding(expected map[string]any, newEpoch string) error {
	startupState, err := goldenString(expected, "startup_state")
	if err != nil {
		return err
	}
	if startupState != string(contract.StatusUninitialized) {
		return fmt.Errorf("startup_state = %q", startupState)
	}
	if err := goldenNull(expected, "startup_identity_epoch"); err != nil {
		return err
	}
	if pending, err := goldenBool(expected, "startup_recovery_pending"); err != nil || !pending {
		return fmt.Errorf("expected startup_recovery_pending=true")
	}
	postState, err := goldenString(expected, "post_init_state")
	if err != nil {
		return err
	}
	if postState != string(contract.StatusInitialized) {
		return fmt.Errorf("post_init_state = %q", postState)
	}
	epoch, err := goldenString(expected, "post_init_identity_epoch")
	if err != nil {
		return err
	}
	if epoch != newEpoch {
		return fmt.Errorf("post_init_identity_epoch = %q, want %q", epoch, newEpoch)
	}
	if pending, err := goldenBool(expected, "post_init_recovery_pending"); err != nil || pending {
		return fmt.Errorf("expected post_init_recovery_pending=false")
	}
	return nil
}

func parseGoldenRecoveryReceipt(g map[string]any) (contract.RecoveryReceipt, error) {
	obj, err := goldenObject(g, "recovery", "receipt")
	if err != nil {
		return contract.RecoveryReceipt{}, err
	}
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		return contract.RecoveryReceipt{}, err
	}
	receipt, verr := contract.ParseRecoveryReceiptValue(value)
	if verr != nil {
		return contract.RecoveryReceipt{}, verr
	}
	return receipt, nil
}

func parseGoldenManifest(g map[string]any) (contract.EvidenceManifest, string, error) {
	raw, err := goldenString(g, "recovery", "manifest_raw_jcs_lf")
	if err != nil {
		return contract.EvidenceManifest{}, "", err
	}
	manifest, rawSHA, verr := contract.ParseEvidenceManifestBytes([]byte(raw))
	if verr != nil {
		return contract.EvidenceManifest{}, "", verr
	}
	return manifest, rawSHA, nil
}

func consumeBadReceiptMutations(g map[string]any) error {
	mutations, err := goldenArray(g, "recovery", "bad_receipt_mutations")
	if err != nil {
		return err
	}
	if len(mutations) == 0 {
		return fmt.Errorf("recovery.bad_receipt_mutations is empty")
	}
	receiptObject, err := goldenObject(g, "recovery", "receipt")
	if err != nil {
		return err
	}
	manifest, rawSHA, err := parseGoldenManifest(g)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(mutations))
	for index, raw := range mutations {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("bad_receipt_mutations[%d] is not an object", index)
		}
		id, err := goldenString(tc, "id")
		if err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("bad_receipt_mutations: duplicate id %q", id)
		}
		seen[id] = true
		expected, err := goldenObject(tc, "expected")
		if err != nil {
			return err
		}
		wantCode, err := goldenString(expected, "error_code")
		if err != nil {
			return err
		}
		mutation, err := goldenObject(tc, "mutation")
		if err != nil {
			return err
		}
		candidate, err := cloneGolden(receiptObject)
		if err != nil {
			return err
		}
		for field, value := range mutation {
			candidate[field] = value
		}
		value, err := parseGoldenObjectValue(candidate)
		if err != nil {
			return err
		}
		var got contract.ErrorCode
		if receipt, verr := contract.ParseRecoveryReceiptValue(value); verr != nil {
			got = codeOf(verr)
		} else if verr := contract.ValidateRecoveryReceiptBinding(receipt, &manifest, rawSHA); verr != nil {
			got = codeOf(verr)
		}
		if string(got) != wantCode {
			return fmt.Errorf("bad_receipt_mutations %q: error = %q, want %q", id, got, wantCode)
		}
		if allowed, err := goldenBool(expected, "init_allowed"); err != nil || allowed {
			return fmt.Errorf("bad_receipt_mutations %q: expected init_allowed=false", id)
		}
		if err := recoveryStateIs(expected, contract.StatusResetRequired); err != nil {
			return fmt.Errorf("bad_receipt_mutations %q: %w", id, err)
		}
	}
	return nil
}

func consumeRecoveryCrashWindows(g map[string]any) error {
	// Archive-transaction crash windows: every observation has an action that
	// never auto-initializes, and phases advance monotonically.
	txnCases, err := goldenArray(g, "recovery", "txn_phase_recovery")
	if err != nil {
		return err
	}
	if len(txnCases) == 0 {
		return fmt.Errorf("recovery.txn_phase_recovery is empty")
	}
	phases := []contract.StateSyncPhase{}
	observations := make(map[string]bool, len(txnCases))
	for index, raw := range txnCases {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("txn_phase_recovery[%d] is not an object", index)
		}
		phase, err := goldenString(tc, "phase")
		if err != nil {
			return err
		}
		observation, err := goldenString(tc, "observation")
		if err != nil {
			return err
		}
		if observations[observation] {
			return fmt.Errorf("txn_phase_recovery: duplicate observation %q", observation)
		}
		observations[observation] = true
		action, err := goldenString(tc, "action")
		if err != nil {
			return err
		}
		switch phase {
		case "ARCHIVING", "ARCHIVED", "NEW_DIR_READY", "COMMITTED":
		default:
			return fmt.Errorf("txn_phase_recovery[%d]: unknown phase %q", index, phase)
		}
		lowered := action
		for _, forbidden := range []string{"auto init", "auto-init"} {
			if containsFold(lowered, forbidden) {
				return fmt.Errorf("txn_phase_recovery[%d]: action may auto-init: %q", index, action)
			}
		}
		if phase != "COMMITTED" && !containsFold(action, "never init") &&
			!containsFold(action, "never create fake") && !containsFold(action, "never overwrite") {
			return fmt.Errorf("txn_phase_recovery[%d]: action is not fail-closed: %q", index, action)
		}
		if phase == "COMMITTED" && !containsFold(action, "delete txn only") {
			return fmt.Errorf("txn_phase_recovery[%d]: committed action must only delete the txn: %q", index, action)
		}
		phases = append(phases, contract.StateSyncPhase(phase))
	}
	order := map[contract.StateSyncPhase]int{"ARCHIVING": 0, "ARCHIVED": 1, "NEW_DIR_READY": 2, "COMMITTED": 3}
	for i := 1; i < len(phases); i++ {
		if order[phases[i]] < order[phases[i-1]] {
			return fmt.Errorf("txn_phase_recovery phases are not monotonic: %v", phases)
		}
	}
	txn, err := goldenObject(g, "recovery", "recovery_txn")
	if err != nil {
		return err
	}
	if phase, err := goldenString(txn, "phase"); err != nil {
		return err
	} else if order[contract.StateSyncPhase(phase)] != order["ARCHIVED"] {
		return fmt.Errorf("recovery.recovery_txn.phase = %q, want ARCHIVED", phase)
	}

	// Init-swap crash windows: each phase has a deterministic recovery
	// outcome and no automatic initialization/adoption.
	swap, err := goldenObject(g, "recovery", "init_swap")
	if err != nil {
		return err
	}
	phaseRecovery, err := goldenArray(swap, "phase_recovery")
	if err != nil {
		return err
	}
	if len(phaseRecovery) != 4 {
		return fmt.Errorf("init_swap.phase_recovery = %d, want 4", len(phaseRecovery))
	}
	seenPhases := make(map[string]bool, len(phaseRecovery))
	for index, raw := range phaseRecovery {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("init_swap.phase_recovery[%d] is not an object", index)
		}
		phase, err := goldenString(tc, "phase")
		if err != nil {
			return err
		}
		switch phase {
		case "before_first_rename", "between_renames", "after_second_rename", "invalid_crosscheck":
		default:
			return fmt.Errorf("init_swap.phase_recovery[%d]: unknown phase %q", index, phase)
		}
		if seenPhases[phase] {
			return fmt.Errorf("init_swap.phase_recovery: duplicate phase %q", phase)
		}
		seenPhases[phase] = true
		expected, err := goldenObject(tc, "expected")
		if err != nil {
			return err
		}
		if rawAuto, err := goldenGet(expected, "auto_init"); err == nil && rawAuto != nil {
			if auto, ok := rawAuto.(bool); !ok || auto {
				return fmt.Errorf("%s: expected auto_init=false", phase)
			}
		}
		if rawAdopt, err := goldenGet(expected, "auto_adopt"); err == nil && rawAdopt != nil {
			if adopt, ok := rawAdopt.(bool); !ok || adopt {
				return fmt.Errorf("%s: expected auto_adopt=false", phase)
			}
		}
		switch phase {
		case "before_first_rename", "between_renames":
			if state, err := goldenString(expected, "state"); err != nil || state != string(contract.StatusUninitialized) {
				return fmt.Errorf("%s: state = %q, want %q", phase, state, contract.StatusUninitialized)
			}
		case "after_second_rename":
			if state, err := goldenString(expected, "state"); err != nil || state != string(contract.StatusInitialized) {
				return fmt.Errorf("%s: state = %q, want %q", phase, state, contract.StatusInitialized)
			}
			if reinit, err := goldenBool(expected, "reinit_required"); err != nil || reinit {
				return fmt.Errorf("%s: expected reinit_required=false", phase)
			}
		case "invalid_crosscheck":
			if code, err := goldenString(expected, "error_code"); err != nil || code != string(contract.ERR_INCOMPLETE_INITIALIZATION) {
				return fmt.Errorf("%s: error_code = %q", phase, code)
			}
			if required, err := goldenBool(expected, "root_reinit_required"); err != nil || !required {
				return fmt.Errorf("%s: expected root_reinit_required=true", phase)
			}
		}
		if outcome, err := goldenString(expected, "outcome"); err != nil || outcome == "" {
			return fmt.Errorf("%s: outcome is empty", phase)
		}
	}
	for _, phase := range []string{"before_first_rename", "between_renames", "after_second_rename", "invalid_crosscheck"} {
		if !seenPhases[phase] {
			return fmt.Errorf("init_swap.phase_recovery: missing phase %q", phase)
		}
	}
	for _, field := range []string{"before_first_rename_key", "between_renames_key", "after_second_rename_key"} {
		if value, err := goldenString(swap, field); err != nil || value == "" {
			return fmt.Errorf("init_swap.%s is empty", field)
		}
	}
	domain, err := goldenString(swap, "mac_domain")
	if err != nil {
		return err
	}
	if domain != contract.DOMAIN_LOCAL_FILE_MAC {
		return fmt.Errorf("init_swap.mac_domain = %q", domain)
	}

	// init_binding cross-checks the ADMIN_INIT that consumes the receipt.
	binding, err := goldenObject(g, "recovery", "init_binding")
	if err != nil {
		return err
	}
	if prev, err := goldenString(binding, "admin_init_prev_hash"); err != nil || prev != "0000000000000000000000000000000000000000000000000000000000000000" {
		return fmt.Errorf("init_binding.admin_init_prev_hash = %q", prev)
	}
	if seq, err := goldenInt64(binding, "admin_init_seq"); err != nil || seq != 1 {
		return fmt.Errorf("init_binding.admin_init_seq = %d, want 1", seq)
	}
	genesisSeq, err := goldenInt64(g, "audit_events", "genesis_admin_init", "input_without_hash_mac", "seq")
	if err != nil {
		return err
	}
	if genesisSeq != 1 {
		return fmt.Errorf("genesis ADMIN_INIT seq = %d, want 1", genesisSeq)
	}
	if eventType, err := goldenString(binding, "admin_init_type"); err != nil || eventType != "ADMIN_INIT" {
		return fmt.Errorf("init_binding.admin_init_type = %q", eventType)
	}
	if newEpoch, err := goldenString(binding, "new_identity_epoch"); err != nil || newEpoch != newEpochFromGolden(g) {
		return fmt.Errorf("init_binding.new_identity_epoch mismatch")
	}
	if previous, err := goldenString(binding, "previous_identity_epoch"); err != nil || previous != identityEpochFromGolden(g) {
		return fmt.Errorf("init_binding.previous_identity_epoch mismatch")
	}
	evidence, err := goldenString(binding, "recovery_evidence_sha256")
	if err != nil {
		return err
	}
	receipt, err := parseGoldenRecoveryReceipt(g)
	if err != nil {
		return err
	}
	if receipt.EvidenceManifestSHA256 == nil || *receipt.EvidenceManifestSHA256 != evidence {
		return fmt.Errorf("init_binding.recovery_evidence_sha256 is not the receipt manifest hash")
	}
	manifest, rawSHA, err := parseGoldenManifest(g)
	if err != nil {
		return err
	}
	if rawSHA != evidence {
		return fmt.Errorf("init_binding.recovery_evidence_sha256 is not the manifest raw hash")
	}
	if verr := contract.ValidateRecoveryReceiptBinding(receipt, &manifest, rawSHA); verr != nil {
		return verr
	}
	for _, flag := range []string{"receipt_consumed_into_admin_init", "receipt_retained_as_inert_metadata"} {
		if value, err := goldenBool(binding, flag); err != nil || !value {
			return fmt.Errorf("init_binding.%s must be true", flag)
		}
	}
	return nil
}

func containsFold(haystack, needle string) bool {
	lowerHaystack := make([]byte, len(haystack))
	copy(lowerHaystack, haystack)
	for i := 0; i < len(lowerHaystack); i++ {
		if lowerHaystack[i] >= 'A' && lowerHaystack[i] <= 'Z' {
			lowerHaystack[i] += 'a' - 'A'
		}
	}
	lowerNeedle := make([]byte, len(needle))
	copy(lowerNeedle, needle)
	for i := 0; i < len(lowerNeedle); i++ {
		if lowerNeedle[i] >= 'A' && lowerNeedle[i] <= 'Z' {
			lowerNeedle[i] += 'a' - 'A'
		}
	}
	return len(lowerNeedle) == 0 || indexOf(string(lowerHaystack), string(lowerNeedle)) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func newEpochFromGolden(g map[string]any) string {
	value, _ := goldenString(g, "recovery", "init_swap", "input_without_anchor_mac", "new_identity_epoch")
	return value
}

func identityEpochFromGolden(g map[string]any) string {
	value, _ := goldenString(g, "local_files", "identity_input_without_anchor_mac", "identity_epoch")
	return value
}
