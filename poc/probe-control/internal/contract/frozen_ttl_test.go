package contract_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

var frozenTTLCaseIDs = []string{
	"accepted_stop_survives_original_expires_at_during_platform_loss",
	"unaccepted_new_record_after_expires_at_rejected",
	"accepted_persisted_stop_still_applies_after_restart_past_expiry",
	"signed_release_after_original_expiry_removes_stop",
	"signed_tombstone_after_original_expiry_removes_stop",
	"signed_explicit_clear_after_original_expiry_removes_all_stops",
}

func timeAt(root any, path ...any) (time.Time, error) {
	text, err := goldenString(root, path...)
	if err != nil {
		return time.Time{}, err
	}
	parsed, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func buildSignedEnvelope(signer *testSigner, records []map[string]any, stateRevision int64, generatedAt, reasonCode string) (map[string]any, error) {
	rawRecords := make([]any, 0, len(records))
	for _, record := range records {
		rawRecords = append(rawRecords, record)
	}
	env := map[string]any{
		"schema":                contract.SchemaEnvelope,
		"probe_id":              "probe-19644-01",
		"state_revision":        json.Number(fmt.Sprint(stateRevision)),
		"generated_at":          generatedAt,
		"actor":                 map[string]any{"role": "admin", "subject": "admin:alice"},
		"change_reason_code":    reasonCode,
		"records":               rawRecords,
		"record_count":          json.Number("0"),
		"records_digest_sha256": "",
		"records_change_md5":    "",
	}
	return signer.signEnvelope(env)
}

func parseEnvelopeObject(obj map[string]any) (contract.DesiredState, error) {
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		return contract.DesiredState{}, err
	}
	env, verr := contract.ParseDesiredStateValue(value)
	if verr != nil {
		return contract.DesiredState{}, verr
	}
	return env, nil
}

// TestFrozenTTLPolicy drives all six frozen TTL cases through the runtime
// rule evaluator and the snapshot state machine.
func TestFrozenTTLPolicy(t *testing.T) {
	g := loadGolden(t)
	if err := consumeTTLPolicy(g); err != nil {
		t.Fatal(err)
	}
}

func consumeTTLPolicy(g map[string]any) error {
	schema, err := goldenString(g, "ttl_policy", "schema")
	if err != nil {
		return err
	}
	if schema != contract.SchemaTTLPolicy {
		return fmt.Errorf("ttl_policy.schema = %q", schema)
	}
	terminal, err := goldenStringList(g, "ttl_policy", "terminal_status_enum")
	if err != nil {
		return err
	}
	if !equalStringSets(terminal, []string{"active", "released", "tombstoned", "cleared"}) {
		return fmt.Errorf("ttl_policy.terminal_status_enum = %v", terminal)
	}
	removedAudit, err := goldenString(g, "ttl_policy", "removed_audit_event_type")
	if err != nil {
		return err
	}
	if contract.HasAuditTypeValue(removedAudit) {
		return fmt.Errorf("ttl_policy.removed_audit_event_type %q is still accepted", removedAudit)
	}
	for _, eventType := range []string{"EXPLICIT_CLEAR", "RULE_RELEASED", "RULE_TOMBSTONED"} {
		if !contract.HasAuditTypeValue(eventType) {
			return fmt.Errorf("audit event type %q is missing", eventType)
		}
	}
	removedStatus, err := goldenString(g, "ttl_policy", "removed_terminal_status")
	if err != nil {
		return err
	}
	if removedStatus != "expired" {
		return fmt.Errorf("ttl_policy.removed_terminal_status = %q", removedStatus)
	}

	cases, err := goldenArray(g, "ttl_policy", "cases")
	if err != nil {
		return err
	}
	if len(cases) != len(frozenTTLCaseIDs) {
		return fmt.Errorf("ttl_policy.cases = %d, want %d", len(cases), len(frozenTTLCaseIDs))
	}
	seen := make(map[string]bool, len(cases))
	signer, err := newTestSigner()
	if err != nil {
		return err
	}
	stopObject, err := goldenObject(g, "commands", "stop_ipv4", "input")
	if err != nil {
		return err
	}
	stopObject, err = cloneGolden(stopObject)
	if err != nil {
		return err
	}
	signedStop, err := signer.signCommand(stopObject)
	if err != nil {
		return err
	}
	stop, stopErr := commandOf(signedStop)
	if stopErr != nil {
		return stopErr
	}

	for index, raw := range cases {
		tc, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("ttl_policy.cases[%d] is not an object", index)
		}
		id, err := goldenString(tc, "id")
		if err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("ttl_policy.cases: duplicate id %q", id)
		}
		seen[id] = true
		expected, err := goldenObject(tc, "expected")
		if err != nil {
			return err
		}
		evaluatedAt, err := timeAt(tc, "precondition", "evaluated_at")
		if err != nil {
			return err
		}
		switch id {
		case "accepted_stop_survives_original_expires_at_during_platform_loss",
			"accepted_persisted_stop_still_applies_after_restart_past_expiry":
			rule := contract.AcceptedRule{Command: stop, TerminalStatus: contract.TerminalActive}
			if !contract.AcceptedRuleActiveAt(rule, evaluatedAt) {
				return fmt.Errorf("%s: accepted stop was dropped after expires_at", id)
			}
			wantCount, err := goldenInt64(expected, "active_rule_count")
			if err != nil {
				return err
			}
			if got := int64(contract.CountActiveRules([]contract.AcceptedRule{rule}, evaluatedAt)); got != wantCount {
				return fmt.Errorf("%s: active rules = %d, want %d", id, got, wantCount)
			}
			if autoRelease, err := goldenBool(expected, "auto_release"); err == nil && autoRelease {
				return fmt.Errorf("%s: expected auto_release=false", id)
			}
			state, err := goldenString(expected, "state")
			if err != nil {
				return err
			}
			if state != string(contract.StatusDegraded) {
				return fmt.Errorf("%s: expected state %q, want %q", id, state, contract.StatusDegraded)
			}
			degraded, err := goldenString(expected, "degraded_reason")
			if err != nil {
				return err
			}
			if degraded != "PLATFORM_UNREACHABLE" {
				return fmt.Errorf("%s: degraded reason = %q", id, degraded)
			}
			if continues, err := goldenBool(expected, "rule_suppression_continues"); err != nil || !continues {
				return fmt.Errorf("%s: expected rule_suppression_continues=true", id)
			}
			if id == "accepted_stop_survives_original_expires_at_during_platform_loss" {
				if err := goldenNull(expected, "audit_event"); err != nil {
					return fmt.Errorf("%s: %v", id, err)
				}
			} else {
				if checked, err := goldenBool(expected, "expires_at_checked_at_runtime"); err != nil || checked {
					return fmt.Errorf("%s: expected expires_at_checked_at_runtime=false", id)
				}
				if dropped, err := goldenBool(expected, "rule_dropped_as_expired"); err != nil || dropped {
					return fmt.Errorf("%s: expected rule_dropped_as_expired=false", id)
				}
			}
		case "unaccepted_new_record_after_expires_at_rejected":
			expiresAt, err := goldenString(tc, "precondition", "fixture_override", "value")
			if err != nil {
				return err
			}
			candidate, err := cloneGolden(stopObject)
			if err != nil {
				return err
			}
			candidate["expires_at"] = expiresAt
			candidate, err = signer.signCommand(candidate)
			if err != nil {
				return err
			}
			record, recordErr := commandOf(candidate)
			if recordErr != nil {
				return recordErr
			}
			_, verr := contract.ValidateRecordAcceptance(record, contract.History{}, 0, signer.Keyring, evaluatedAt)
			if want, err := goldenString(expected, "error_code"); err != nil {
				return err
			} else if code := string(codeOf(verr)); code != want {
				return fmt.Errorf("%s: acceptance code = %q (%v), want %q", id, code, verr, want)
			}
			// ±5s boundary with distinguishing power.
			expires, err := timeAt(tc, "precondition", "fixture_override", "value")
			if err != nil {
				return err
			}
			if verr := record.CheckNewAcceptanceWindow(expires.Add(5 * time.Second)); verr != nil {
				return fmt.Errorf("%s: +5s boundary rejected: %v", id, verr)
			}
			if code := string(codeOf(record.CheckNewAcceptanceWindow(expires.Add(5*time.Second + time.Second)))); code != "ERR_TIME_WINDOW" {
				return fmt.Errorf("%s: +5s+1s boundary = %q, want ERR_TIME_WINDOW", id, code)
			}
			// Clock skew has priority over the time window: an issued_at more
			// than +5s in the future is ERR_CLOCK_SKEW, never ERR_TIME_WINDOW.
			skewed, err := cloneGolden(stopObject)
			if err != nil {
				return err
			}
			skewed["issued_at"] = "2026-12-16T12:10:00Z"
			skewed["not_before"] = "2026-12-16T12:10:00Z"
			skewed["expires_at"] = "2026-12-16T14:00:00Z"
			skewed, err = signer.signCommand(skewed)
			if err != nil {
				return err
			}
			skewedRecord, skewedErr := commandOf(skewed)
			if skewedErr != nil {
				return skewedErr
			}
			if code := string(codeOf(skewedRecord.CheckNewAcceptanceWindow(evaluatedAt))); code != "ERR_CLOCK_SKEW" {
				return fmt.Errorf("%s: clock-skew precedence = %q, want ERR_CLOCK_SKEW", id, code)
			}
			wantCount, err := goldenInt64(expected, "active_rule_count")
			if err != nil {
				return err
			}
			if wantCount != 0 {
				return fmt.Errorf("%s: rejected record must leave zero active rules", id)
			}
			if persisted, err := goldenBool(expected, "record_persisted"); err != nil || persisted {
				return fmt.Errorf("%s: expected record_persisted=false", id)
			}
		case "signed_release_after_original_expiry_removes_stop":
			releaseObject, err := goldenObject(g, "commands", "release_unicode_null", "input")
			if err != nil {
				return err
			}
			releaseObject, err = cloneGolden(releaseObject)
			if err != nil {
				return err
			}
			signedRelease, err := signer.signCommand(releaseObject)
			if err != nil {
				return err
			}
			history, verr := historyFor(stop, contract.TerminalActive)
			if verr != nil {
				return verr
			}
			envelope, err := buildSignedEnvelope(signer, []map[string]any{signedStop, signedRelease}, 6, "2026-12-16T13:20:00Z", contract.R_S1_CONTROL_SYNC)
			if err != nil {
				return err
			}
			ctx := contract.SnapshotContext{
				ProbeID: stop.ProbeID, Iface: stop.Iface,
				IdentityEpoch: "33333333-3333-4333-8333-333333333333",
				Keyring:       signer.Keyring, History: history,
				PriorRecords:       map[string]contract.Command{stop.CommandID: stop},
				LocalStateRevision: 1,
				Now:                evaluatedAt,
			}
			env, err := parseEnvelopeObject(envelope)
			if err != nil {
				return err
			}
			result, verr := contract.EvaluateDesiredStateValue(env, ctx)
			if verr != nil {
				return fmt.Errorf("%s: %v", id, verr)
			}
			if verr := verifySnapshotTTLResult(id, expected, result, stop.CommandID); verr != nil {
				return verr
			}
		case "signed_tombstone_after_original_expiry_removes_stop":
			priorV6, verr := commandAt(g, "commands", "stop_ipv6_icmp", "input")
			if verr != nil {
				return verr
			}
			tombstoneObject, err := goldenObject(g, "commands", "tombstone_ipv6_icmp", "input")
			if err != nil {
				return err
			}
			tombstoneObject, err = cloneGolden(tombstoneObject)
			if err != nil {
				return err
			}
			signedTombstone, err := signer.signCommand(tombstoneObject)
			if err != nil {
				return err
			}
			history, verr := historyFor(priorV6, contract.TerminalActive)
			if verr != nil {
				return verr
			}
			envelope, err := buildSignedEnvelope(signer, []map[string]any{signedTombstone}, 6, "2026-12-16T13:20:00Z", contract.R_S1_TOMBSTONE_SYNC)
			if err != nil {
				return err
			}
			ctx := contract.SnapshotContext{
				ProbeID: priorV6.ProbeID, Iface: priorV6.Iface,
				IdentityEpoch: "33333333-3333-4333-8333-333333333333",
				Keyring:       signer.Keyring, History: history,
				PriorRecords:       map[string]contract.Command{priorV6.CommandID: priorV6},
				LocalStateRevision: 1,
				Now:                evaluatedAt,
			}
			env, err := parseEnvelopeObject(envelope)
			if err != nil {
				return err
			}
			result, verr := contract.EvaluateDesiredStateValue(env, ctx)
			if verr != nil {
				return fmt.Errorf("%s: %v", id, verr)
			}
			if verr := verifySnapshotTTLResult(id, expected, result, priorV6.CommandID); verr != nil {
				return verr
			}
		case "signed_explicit_clear_after_original_expiry_removes_all_stops":
			clearObject, err := goldenObject(g, "envelopes", "empty_clear", "input_without_signature")
			if err != nil {
				return err
			}
			clearObject, err = cloneGolden(clearObject)
			if err != nil {
				return err
			}
			clearObject["state_revision"] = json.Number("5")
			clearObject["generated_at"] = "2026-12-16T13:20:00Z"
			clearObject, err = signer.signEnvelope(clearObject)
			if err != nil {
				return err
			}
			history, verr := historyFor(stop, contract.TerminalActive)
			if verr != nil {
				return verr
			}
			ctx := contract.SnapshotContext{
				ProbeID: stop.ProbeID, Iface: stop.Iface,
				IdentityEpoch: "33333333-3333-4333-8333-333333333333",
				Keyring:       signer.Keyring, History: history,
				LocalStateRevision: 1,
				Now:                evaluatedAt,
			}
			env, err := parseEnvelopeObject(clearObject)
			if err != nil {
				return err
			}
			result, verr := contract.EvaluateDesiredStateValue(env, ctx)
			if verr != nil {
				return fmt.Errorf("%s: %v", id, verr)
			}
			if result.Action != contract.SnapshotExplicitClear {
				return fmt.Errorf("%s: action = %q, want %q", id, result.Action, contract.SnapshotExplicitClear)
			}
			if verr := verifySnapshotTTLResult(id, expected, result, stop.CommandID); verr != nil {
				return verr
			}
			if want, err := goldenString(expected, "all_stop_terminal_status"); err == nil {
				entry, ok := result.NewHistory.Lookup(stop.CommandID)
				if !ok {
					return fmt.Errorf("%s: cleared stop missing from history", id)
				}
				if string(entry.TerminalStatus) != want {
					return fmt.Errorf("%s: terminal status = %q, want %q", id, entry.TerminalStatus, want)
				}
			}
		default:
			return fmt.Errorf("ttl_policy.cases[%d]: unhandled id %q", index, id)
		}
	}
	for _, id := range frozenTTLCaseIDs {
		if !seen[id] {
			return fmt.Errorf("ttl_policy.cases: missing id %q", id)
		}
	}
	// The removed terminal status must stay rejected by the history schema.
	historyObject, err := goldenObject(g, "local_files", "history_after_apply_input_without_anchor_mac")
	if err != nil {
		return err
	}
	entryList, err := goldenArray(historyObject, "entries")
	if err != nil {
		return err
	}
	if len(entryList) != 1 {
		return fmt.Errorf("history_after_apply fixture must have exactly one entry")
	}
	entry, ok := entryList[0].(map[string]any)
	if !ok {
		return fmt.Errorf("history entry is not an object")
	}
	forged, err := cloneGolden(historyObject)
	if err != nil {
		return err
	}
	forgedEntries, err := goldenArray(forged, "entries")
	if err != nil {
		return err
	}
	forgedEntry, ok := forgedEntries[0].(map[string]any)
	if !ok {
		return fmt.Errorf("forged history entry is not an object")
	}
	forgedEntry["terminal_status"] = removedStatus
	mac, err := goldenString(g, "local_files", "history_after_apply_mac_test_only")
	if err != nil {
		return err
	}
	forged["anchor_mac"] = mac
	forgedValue, err := parseGoldenObjectValue(forged)
	if err != nil {
		return err
	}
	if code := string(codeOf(func() *contract.ValidationError {
		_, verr := contract.ParseHistoryValue(forgedValue, contracttest.PublicTestOnlyIntegrityKey())
		return verr
	}())); code != string(contract.ERR_SCHEMA) {
		return fmt.Errorf("terminal status %q was accepted (%s)", removedStatus, code)
	}
	_ = entry
	return nil
}

func verifySnapshotTTLResult(id string, expected map[string]any, result contract.SnapshotResult, stopID string) error {
	wantCount, err := goldenInt64(expected, "active_rule_count")
	if err != nil {
		return err
	}
	if int64(result.ActiveRuleCount) != wantCount {
		return fmt.Errorf("%s: active rules = %d, want %d", id, result.ActiveRuleCount, wantCount)
	}
	if want, err := goldenString(expected, "audit_event"); err == nil {
		found := false
		for _, event := range result.RuleEvents {
			if event.Type == want {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s: rule event %q missing from %v", id, want, result.RuleEvents)
		}
	}
	if want, err := goldenString(expected, "stop_terminal_status"); err == nil {
		entry, ok := result.NewHistory.Lookup(stopID)
		if !ok {
			return fmt.Errorf("%s: stop %q missing from new history", id, stopID)
		}
		if string(entry.TerminalStatus) != want {
			return fmt.Errorf("%s: stop terminal status = %q, want %q", id, entry.TerminalStatus, want)
		}
	}
	if capture, err := goldenBool(expected, "capture_resumes"); err == nil {
		if want := result.ActiveRuleCount == 0; capture != want {
			return fmt.Errorf("%s: capture_resumes = %v but active rules = %d", id, capture, result.ActiveRuleCount)
		}
	}
	return nil
}
