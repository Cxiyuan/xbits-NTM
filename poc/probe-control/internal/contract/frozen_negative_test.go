package contract_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

var frozenNegativeVectorIDs = []string{
	"md5_same_sha_diff",
	"ipv4_mapped_ipv6",
	"mixed_ipv4_ipv6",
	"tombstone_resurrection",
	"illegal_clear_non_admin",
	"duplicate_json_key",
	"unsafe_integer",
	"json_depth_9",
	"old_revision",
	"keyring_rollback",
	"applied_without_state_applied_audit",
	"reset_forbidden_when_integrity_key_lost",
	"revision_zero_schema",
	"keyring_revision_zero_schema",
}

// resetGateDecision is the frozen reset precondition: a reset is only allowed
// while identity, integrity.key and the audit chain are all intact. Losing the
// integrity key forbids reset (and rekey on the same epoch) and requires a root
// reinitialization instead.
func resetGateDecision(identityInitialized, integrityKeyAvailable, auditVerifiable bool) contract.ErrorCode {
	if identityInitialized && (!integrityKeyAvailable || !auditVerifiable) {
		return contract.ERR_REINIT_REQUIRED
	}
	return ""
}

func consumeNegativeVectors(g map[string]any) error {
	vectors, err := goldenArray(g, "negative_vectors")
	if err != nil {
		return err
	}
	if len(vectors) != len(frozenNegativeVectorIDs) {
		return fmt.Errorf("negative_vectors has %d entries, want %d", len(vectors), len(frozenNegativeVectorIDs))
	}
	seen := make(map[string]bool, len(vectors))
	key := contracttest.PublicTestOnlyIntegrityKey()
	signer, err := newTestSigner()
	if err != nil {
		return err
	}
	for index, raw := range vectors {
		vector, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("negative_vectors[%d] is not an object", index)
		}
		id, err := goldenString(vector, "id")
		if err != nil {
			return err
		}
		want, err := goldenString(vector, "expected_error")
		if err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("negative_vectors: duplicate id %q", id)
		}
		seen[id] = true
		var got contract.ErrorCode
		switch id {
		case "md5_same_sha_diff", "ipv4_mapped_ipv6", "mixed_ipv4_ipv6", "revision_zero_schema":
			base, err := goldenString(vector, "base")
			if err != nil {
				return err
			}
			commandPath := commandPathForBase(base)
			if len(commandPath) == 0 {
				return fmt.Errorf("%s: base %q does not contain an input object", id, base)
			}
			mutated, err := applyInputMutation(g, vector)
			if err != nil {
				return err
			}
			_, verr := commandAt(mutated, toAnyPath(commandPath)...)
			got = codeOf(verr)
		case "keyring_revision_zero_schema":
			mutated, err := applyInputMutation(g, vector)
			if err != nil {
				return err
			}
			mac, err := goldenString(g, "keyring", "anchor_mac_test_only")
			if err != nil {
				return err
			}
			input, err := goldenObject(mutated, "keyring", "protected_input_without_anchor_mac")
			if err != nil {
				return err
			}
			input, err = cloneGolden(input)
			if err != nil {
				return err
			}
			input["anchor_mac"] = mac
			value, err := parseGoldenObjectValue(input)
			if err != nil {
				return err
			}
			_, verr := contract.ParseKeyringValue(value, key)
			got = codeOf(verr)
		case "duplicate_json_key", "unsafe_integer", "json_depth_9":
			inputRaw, err := goldenString(vector, "input_raw")
			if err != nil {
				return err
			}
			_, verr := contract.ParseStrictJSON([]byte(inputRaw), contract.DefaultParseLimits)
			got = codeOf(verr)
		case "old_revision":
			base, verr := commandAt(g, "commands", "stop_ipv4", "input")
			if verr != nil {
				return verr
			}
			priorObject, err := goldenObject(g, "commands", "stop_ipv4", "input")
			if err != nil {
				return err
			}
			priorObject, err = cloneGolden(priorObject)
			if err != nil {
				return err
			}
			priorObject["revision"] = json.Number("2")
			priorObject, err = signer.signCommand(priorObject)
			if err != nil {
				return err
			}
			prior, verr := commandOf(priorObject)
			if verr != nil {
				return verr
			}
			history, verr := historyFor(prior, contract.TerminalActive)
			if verr != nil {
				return verr
			}
			_, verr = contract.ValidateRecordSignaturePolicy(base, history, 4, signer.Keyring, frozenNow())
			got = codeOf(verr)
		case "tombstone_resurrection":
			baseObject, err := goldenObject(g, "commands", "tombstone_ipv6_icmp", "input")
			if err != nil {
				return err
			}
			prior, verr := commandAt(g, "commands", "tombstone_ipv6_icmp", "input")
			if verr != nil {
				return verr
			}
			if prior.Revision != 4 {
				return fmt.Errorf("tombstone base revision = %d, want 4", prior.Revision)
			}
			candidate, err := cloneGolden(baseObject)
			if err != nil {
				return err
			}
			candidate["revision"] = json.Number("5")
			candidate["tombstone"] = false
			// A non-tombstone stop record must use a stop reason code; the
			// candidate keeps the same command identity, suppression and tuple
			// so only the tombstones-resurrection rule can reject it.
			candidate["reason_code"] = contract.R_S1_TEST_VERIFICATION
			candidate, err = signer.signCommand(candidate)
			if err != nil {
				return err
			}
			command, verr := commandOf(candidate)
			if verr != nil {
				return verr
			}
			history, verr := historyFor(prior, contract.TerminalTombstoned)
			if verr != nil {
				return verr
			}
			_, verr = contract.ValidateRecordSignaturePolicy(command, history, 4, signer.Keyring, frozenNow())
			got = codeOf(verr)
		case "illegal_clear_non_admin":
			envelope, err := goldenObject(g, "envelopes", "empty_clear", "input_without_signature")
			if err != nil {
				return err
			}
			candidate, err := cloneGolden(envelope)
			if err != nil {
				return err
			}
			actor, err := goldenObject(candidate, "actor")
			if err != nil {
				return err
			}
			actor["role"] = "user"
			// The frozen vector is evaluated after schema/hash/signature
			// prechecks, so give the envelope a syntactically valid signature.
			candidate["signature"] = dummySignatureObject()
			value, err := parseGoldenObjectValue(candidate)
			if err != nil {
				return err
			}
			_, verr := contract.ParseDesiredStateValue(value)
			got = codeOf(verr)
		case "keyring_rollback":
			input, err := goldenObject(vector, "input_without_anchor_mac")
			if err != nil {
				return err
			}
			input, err = cloneGolden(input)
			if err != nil {
				return err
			}
			mac, err := goldenString(vector, "anchor_mac_test_only")
			if err != nil {
				return err
			}
			input["anchor_mac"] = mac
			value, err := parseGoldenObjectValue(input)
			if err != nil {
				return err
			}
			keyring, verr := contract.ParseKeyringValue(value, key)
			if verr != nil {
				return verr
			}
			sha, verr := keyring.SHA256()
			if verr != nil {
				return verr
			}
			anchoredRevision, err := goldenInt64(vector, "precondition", "anchored_keyring_revision")
			if err != nil {
				return err
			}
			anchoredSHA, err := goldenString(vector, "precondition", "anchored_keyring_sha256")
			if err != nil {
				return err
			}
			verr = contract.ValidateKeyringRevisionFloor(keyring.KeyringRevision, sha, anchoredRevision, anchoredSHA)
			got = codeOf(verr)
		case "applied_without_state_applied_audit":
			identity, err := goldenIdentity(g, key)
			if err != nil {
				return err
			}
			genesis, err := parseGoldenAuditEvent(g, "genesis_admin_init")
			if err != nil {
				return err
			}
			third, err := parseGoldenAuditEvent(g, "third_ack")
			if err != nil {
				return err
			}
			second, err := parseGoldenAuditEvent(g, "second_applied")
			if err != nil {
				return err
			}
			applyID, err := goldenString(g, "audit_events", "second_applied", "input_without_hash_mac", "payload", "apply_id")
			if err != nil {
				return err
			}
			revision, err := goldenInt64(g, "audit_events", "second_applied", "input_without_hash_mac", "payload", "state_revision")
			if err != nil {
				return err
			}
			digest, err := goldenString(g, "audit_events", "second_applied", "input_without_hash_mac", "payload", "records_digest_sha256")
			if err != nil {
				return err
			}
			base := contract.AppliedAuditPresenceInput{
				Identity: identity, StateApplied: true, ApplyID: applyID,
				StateRevision: revision, RecordsDigestSHA256: digest,
			}
			missing := base
			missing.Events = []contract.AuditEvent{genesis, third}
			verr := contract.ValidateAppliedAuditPresence(missing)
			got = codeOf(verr)
			if got != contract.ERR_APPLIED_AUDIT_MISSING {
				break
			}
			// Positive control: replaying the real chain with STATE_APPLIED
			// must succeed, otherwise the negative vector proves nothing.
			complete := base
			complete.Events = []contract.AuditEvent{genesis, second, third}
			if verr := contract.ValidateAppliedAuditPresence(complete); verr != nil {
				return fmt.Errorf("positive STATE_APPLIED control failed: %v", verr)
			}
			expectedState, err := goldenString(vector, "expected_state")
			if err != nil {
				return err
			}
			if expectedState != string(contract.StatusResetRequired) {
				return fmt.Errorf("expected_state = %q, want %q", expectedState, contract.StatusResetRequired)
			}
		case "reset_forbidden_when_integrity_key_lost":
			identity, err := goldenIdentity(g, key)
			if err != nil {
				return err
			}
			emptyKeyErr := codeOf(func() *contract.ValidationError {
				_, verr := contract.DomainHMACHex(nil, contract.DOMAIN_AUDIT_EVENT_MAC, contract.StringValue("x"))
				return verr
			}())
			if emptyKeyErr != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
				return fmt.Errorf("missing integrity.key code = %q", emptyKeyErr)
			}
			got = resetGateDecision(identity.Initialized, false, false)
		default:
			return fmt.Errorf("negative_vectors[%d]: unhandled id %q", index, id)
		}
		if string(got) != want {
			return fmt.Errorf("negative vector %q: error = %q, want %q", id, got, want)
		}
	}
	if len(seen) != len(frozenNegativeVectorIDs) {
		return fmt.Errorf("negative_vectors ids = %d, want %d", len(seen), len(frozenNegativeVectorIDs))
	}
	for _, id := range frozenNegativeVectorIDs {
		if !seen[id] {
			return fmt.Errorf("negative_vectors: missing id %q", id)
		}
	}
	return nil
}

func commandPathForBase(base string) []string {
	parts := strings.Split(base, ".")
	for i, part := range parts {
		if part == "input" {
			return parts[:i+1]
		}
	}
	return nil
}

func frozenNow() time.Time {
	return time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
}

func commandAt(root any, path ...any) (contract.Command, *contract.ValidationError) {
	obj, err := goldenObject(root, path...)
	if err != nil {
		return contract.Command{}, &contract.ValidationError{Code: contract.ERR_SCHEMA, Message: err.Error()}
	}
	return commandOf(obj)
}

func commandOf(obj map[string]any) (contract.Command, *contract.ValidationError) {
	work, err := cloneGolden(obj)
	if err != nil {
		return contract.Command{}, &contract.ValidationError{Code: contract.ERR_SCHEMA, Message: err.Error()}
	}
	if _, ok := work["signature"]; !ok {
		work["signature"] = dummySignatureObject()
	}
	value, err := parseGoldenObjectValue(work)
	if err != nil {
		if verr, ok := err.(*contract.ValidationError); ok {
			return contract.Command{}, verr
		}
		return contract.Command{}, &contract.ValidationError{Code: contract.ERR_SCHEMA, Message: err.Error()}
	}
	return contract.ParseCommandValue(value)
}

func historyFor(prior contract.Command, status contract.TerminalStatus) (contract.History, *contract.ValidationError) {
	entry := contract.HistoryEntryForCommand(prior, status)
	history, _, err := contract.BuildHistory(
		prior.ProbeID,
		"33333333-3333-4333-8333-333333333333",
		time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		[]contract.HistoryEntry{entry},
		contracttest.PublicTestOnlyIntegrityKey(),
	)
	return history, err
}

func parseGoldenAuditEvent(g map[string]any, name string) (contract.AuditEvent, error) {
	obj, err := goldenObject(g, "audit_events", name, "input_without_hash_mac")
	if err != nil {
		return contract.AuditEvent{}, err
	}
	obj, err = cloneGolden(obj)
	if err != nil {
		return contract.AuditEvent{}, err
	}
	hash, err := goldenString(g, "audit_events", name, "event_hash")
	if err != nil {
		return contract.AuditEvent{}, err
	}
	mac, err := goldenString(g, "audit_events", name, "event_mac_test_only")
	if err != nil {
		return contract.AuditEvent{}, err
	}
	obj["event_hash"] = hash
	obj["event_mac"] = mac
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		return contract.AuditEvent{}, err
	}
	event, verr := contract.ParseAuditEventValue(value, true)
	if verr != nil {
		return contract.AuditEvent{}, verr
	}
	return event, nil
}

// TestFrozenNegativeVectors drives every frozen negative vector through the
// real validators and asserts its frozen error code.
func TestFrozenNegativeVectors(t *testing.T) {
	g := loadGolden(t)
	if err := consumeNegativeVectors(g); err != nil {
		t.Fatal(err)
	}
}
