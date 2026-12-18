package contract_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func coreNow() time.Time { return time.Date(2026, 12, 16, 12, 50, 0, 0, time.UTC) }

func signStop(t *testing.T, signer *testSigner, mutate func(map[string]any)) map[string]any {
	t.Helper()
	g := loadGolden(t)
	obj, err := goldenObject(g, "commands", "stop_ipv4", "input")
	if err != nil {
		t.Fatal(err)
	}
	obj, err = cloneGolden(obj)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(obj)
	}
	if _, ok := obj["signature"]; !ok {
		obj, err = signer.signCommand(obj)
		if err != nil {
			t.Fatal(err)
		}
	}
	return obj
}

func signRelease(t *testing.T, signer *testSigner, mutate func(map[string]any)) map[string]any {
	t.Helper()
	g := loadGolden(t)
	obj, err := goldenObject(g, "commands", "release_unicode_null", "input")
	if err != nil {
		t.Fatal(err)
	}
	obj, err = cloneGolden(obj)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(obj)
	}
	obj, err = signer.signCommand(obj)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func coreEvaluate(t *testing.T, signer *testSigner, records []map[string]any, stateRevision int64, now time.Time, reason string, ctx contract.SnapshotContext) (contract.SnapshotResult, *contract.ValidationError) {
	t.Helper()
	envelope, err := buildSignedEnvelope(signer, records, stateRevision, utcText(now), reason)
	if err != nil {
		t.Fatal(err)
	}
	env, err := parseEnvelopeObject(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Now.IsZero() {
		ctx.Now = now
	}
	return contract.EvaluateDesiredStateValue(env, ctx)
}

func coreContext(t *testing.T, signer *testSigner, history contract.History, localRevision int64) contract.SnapshotContext {
	t.Helper()
	return contract.SnapshotContext{
		ProbeID:            "probe-19644-01",
		Iface:              "poc1",
		IdentityEpoch:      "33333333-3333-4333-8333-333333333333",
		Keyring:            signer.Keyring,
		History:            history,
		LocalStateRevision: localRevision,
		Now:                coreNow(),
	}
}

func TestEvaluateDesiredStateByteEntrySignaturePrecedence(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	stop := signStop(t, signer, nil)
	release := signRelease(t, signer, nil)
	envelope, err := buildSignedEnvelope(signer, []map[string]any{stop, release}, 6, utcText(coreNow()), contract.R_S1_CONTROL_SYNC)
	if err != nil {
		t.Fatal(err)
	}
	stopCommand, verr := commandOf(stop)
	if verr != nil {
		t.Fatal(verr)
	}
	history, verr := historyFor(stopCommand, contract.TerminalActive)
	if verr != nil {
		t.Fatal(verr)
	}
	ctx := contract.SnapshotContext{
		ProbeID: "probe-19644-01", Iface: "poc1",
		IdentityEpoch: "33333333-3333-4333-8333-333333333333",
		Keyring:       signer.Keyring, History: history,
		PriorRecords:       map[string]contract.Command{stopCommand.CommandID: stopCommand},
		LocalStateRevision: 1,
		Now:                coreNow(),
	}
	raw := contract.MustCanonicalize(mustValue(t, envelope))
	_, result, verr := contract.EvaluateDesiredState(raw, ctx)
	if verr != nil {
		t.Fatalf("signed byte envelope rejected: %v", verr)
	}
	if result.ActiveRuleCount != 0 {
		t.Fatalf("active rules = %d", result.ActiveRuleCount)
	}

	// Invalid signature must win over business errors (wrong probe_id).
	tampered, err := cloneGolden(envelope)
	if err != nil {
		t.Fatal(err)
	}
	tampered["probe_id"] = "probe-other-01"
	sig := tampered["signature"].(map[string]any)
	sig["value"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	if _, _, verr := contract.EvaluateDesiredState(contract.MustCanonicalize(mustValue(t, tampered)), ctx); codeOf(verr) != contract.ERR_SIGNATURE_INVALID {
		t.Fatalf("tampered envelope code = %q, want %s", codeOf(verr), contract.ERR_SIGNATURE_INVALID)
	}

	// Network key time window is checked before the signature.
	future, err := cloneGolden(envelope)
	if err != nil {
		t.Fatal(err)
	}
	future["generated_at"] = utcText(coreNow().Add(2 * time.Minute))
	if _, _, verr := contract.EvaluateDesiredState(contract.MustCanonicalize(mustValue(t, future)), ctx); codeOf(verr) != contract.ERR_TIME_WINDOW {
		t.Fatalf("future envelope code = %q, want %s", codeOf(verr), contract.ERR_TIME_WINDOW)
	}

	if _, _, verr := contract.EvaluateDesiredState([]byte(`[]`), ctx); verr == nil {
		t.Fatal("non-object envelope accepted")
	}
}

func TestEvaluateDesiredStateValueRejections(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	stopObject := signStop(t, signer, nil)
	stop, verr := commandOf(stopObject)
	if verr != nil {
		t.Fatal(verr)
	}
	activeHistory, verr := historyFor(stop, contract.TerminalActive)
	if verr != nil {
		t.Fatal(verr)
	}
	releaseObject := signRelease(t, signer, nil)

	emptyEnvelope := func(t *testing.T) map[string]any {
		g := loadGolden(t)
		obj, err := goldenObject(g, "envelopes", "empty_clear", "input_without_signature")
		if err != nil {
			t.Fatal(err)
		}
		obj, err = cloneGolden(obj)
		if err != nil {
			t.Fatal(err)
		}
		obj["generated_at"] = utcText(coreNow())
		obj, err = signer.signEnvelope(obj)
		if err != nil {
			t.Fatal(err)
		}
		return obj
	}

	base := coreContext(t, signer, activeHistory, 1)
	base.PriorRecords = map[string]contract.Command{stop.CommandID: stop}

	t.Run("probe_mismatch", func(t *testing.T) {
		ctx := base
		ctx.ProbeID = "probe-other-01"
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_PROBE_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("history_probe_mismatch", func(t *testing.T) {
		ctx := base
		history := activeHistory
		history.ProbeID = "probe-other-01"
		ctx.History = history
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_PROBE_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("history_epoch_mismatch", func(t *testing.T) {
		ctx := base
		ctx.IdentityEpoch = "44444444-4444-4444-8444-444444444444"
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_PROBE_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("revision_rollback", func(t *testing.T) {
		env := emptyEnvelope(t)
		env["state_revision"] = json.Number("0")
		parsed, err := parseEnvelopeObject(env)
		if err != nil {
			t.Fatal(err)
		}
		if _, verr := contract.EvaluateDesiredStateValue(parsed, base); codeOf(verr) != contract.ERR_REVISION_ROLLBACK {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("prior_records_unknown", func(t *testing.T) {
		ctx := base
		ctx.PriorRecords = map[string]contract.Command{
			stop.CommandID:                         stop,
			"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa": stop,
		}
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_HISTORY_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("history_full", func(t *testing.T) {
		entries := make([]contract.HistoryEntry, 0, 8192)
		for i := 0; i < 8192; i++ {
			entries = append(entries, contract.HistoryEntry{
				CommandID:       fmt.Sprintf("00000000-0000-4000-8000-%012x", i),
				HighestRevision: 1,
				TerminalStatus:  contract.TerminalActive,
				ContentSHA256:   strings.Repeat("a", 64),
				RecordSHA256:    strings.Repeat("b", 64),
				SignatureSHA256: strings.Repeat("c", 64),
				NonceSHA256:     strings.Repeat("d", 64),
			})
		}
		history := contract.History{
			Schema: contract.SchemaHistory, ProbeID: "probe-19644-01",
			IdentityEpoch: "33333333-3333-4333-8333-333333333333",
			UpdatedAt:     coreNow(), Entries: entries,
		}
		ctx := coreContext(t, signer, history, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_HISTORY_FULL {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("record_probe_mismatch", func(t *testing.T) {
		record := signStop(t, signer, func(obj map[string]any) { obj["probe_id"] = "probe-other-01" })
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{record}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_PROBE_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("record_iface_mismatch", func(t *testing.T) {
		record := signStop(t, signer, func(obj map[string]any) { obj["iface"] = "poc2" })
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{record}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_IFACE_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("nonce_replay", func(t *testing.T) {
		replayed := signStop(t, signer, func(obj map[string]any) {
			obj["command_id"] = "55555555-5555-4555-8555-555555555555"
			obj["revision"] = json.Number("2")
			obj["params"].(map[string]any)["suppression_id"] = "66666666-6666-4666-8666-666666666666"
		})
		ctx := base
		ctx.LocalStateRevision = 1
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject, replayed}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_NONCE_REPLAY {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("record_disappeared", func(t *testing.T) {
		second := signStop(t, signer, func(obj map[string]any) {
			obj["command_id"] = "55555555-5555-4555-8555-555555555555"
			obj["nonce"] = "ZZZZZZZZZZZZZZZZZZZZZZ"
			obj["params"].(map[string]any)["suppression_id"] = "66666666-6666-4666-8666-666666666666"
		})
		secondCommand, verr := commandOf(second)
		if verr != nil {
			t.Fatal(verr)
		}
		firstEntry := contract.HistoryEntryForCommand(stop, contract.TerminalActive)
		secondEntry := contract.HistoryEntryForCommand(secondCommand, contract.TerminalActive)
		history, _, verr := contract.BuildHistory("probe-19644-01", "33333333-3333-4333-8333-333333333333", coreNow(), []contract.HistoryEntry{firstEntry, secondEntry}, contracttest.PublicTestOnlyIntegrityKey())
		if verr != nil {
			t.Fatal(verr)
		}
		ctx := coreContext(t, signer, history, 1)
		ctx.PriorRecords = map[string]contract.Command{stop.CommandID: stop}
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_RECORD_DISAPPEARED {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("explicit_clear_reason", func(t *testing.T) {
		env := emptyEnvelope(t)
		env["change_reason_code"] = contract.R_S1_CONTROL_SYNC
		env, err := signer.signEnvelope(env)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseEnvelopeObject(env)
		if err != nil {
			t.Fatal(err)
		}
		if _, verr := contract.EvaluateDesiredStateValue(parsed, base); codeOf(verr) != contract.ERR_REASON_INVALID {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("bad_signature", func(t *testing.T) {
		record, err := cloneGolden(stopObject)
		if err != nil {
			t.Fatal(err)
		}
		sig := record["signature"].(map[string]any)
		sig["value"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{record}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_SIGNATURE_INVALID {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("unknown_key", func(t *testing.T) {
		record, err := cloneGolden(stopObject)
		if err != nil {
			t.Fatal(err)
		}
		sig := record["signature"].(map[string]any)
		sig["key_id"] = "unknown-key"
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{record}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_UNKNOWN_KEY_ID {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("same_revision_different_content", func(t *testing.T) {
		changed := signStop(t, signer, func(obj map[string]any) { obj["nonce"] = "YYYYYYYYYYYYYYYYYYYYYY" })
		ctx := coreContext(t, signer, activeHistory, 1)
		if _, verr := coreEvaluate(t, signer, []map[string]any{changed}, 1, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_REVISION_SAME_DIFF_CONTENT {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("same_revision_digest_missing", func(t *testing.T) {
		ctx := coreContext(t, signer, activeHistory, 1)
		ctx.LocalRecordsDigestSHA256 = ""
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject}, 1, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_REVISION_SAME_DIFF_CONTENT {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("same_revision_applied_noop", func(t *testing.T) {
		envelope, err := buildSignedEnvelope(signer, []map[string]any{stopObject}, 1, utcText(coreNow()), contract.R_S1_CONTROL_SYNC)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseEnvelopeObject(envelope)
		if err != nil {
			t.Fatal(err)
		}
		ctx := coreContext(t, signer, activeHistory, 1)
		ctx.LocalRecordsDigestSHA256 = parsed.RecordsDigestSHA256
		ctx.Applied = true
		result, verr := contract.EvaluateDesiredStateValue(parsed, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if result.Action != contract.SnapshotDuplicateNoop {
			t.Fatalf("action = %q, want %q", result.Action, contract.SnapshotDuplicateNoop)
		}
	})
	t.Run("release_target_mismatch", func(t *testing.T) {
		release := signRelease(t, signer, func(obj map[string]any) {
			obj["params"].(map[string]any)["suppression_id"] = "77777777-7777-4777-8777-777777777777"
		})
		ctx := base
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject, release}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_RELEASE_TARGET_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
	t.Run("release_unknown_target_noop", func(t *testing.T) {
		release := signRelease(t, signer, nil)
		ctx := coreContext(t, signer, contract.History{}, 0)
		result, verr := coreEvaluate(t, signer, []map[string]any{release}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if !hasRuleEvent(result.RuleEvents, "RELEASE_UNKNOWN_TARGET_NOOP") {
			t.Fatalf("events = %v", result.RuleEvents)
		}
	})
	t.Run("release_cleared_target_noop", func(t *testing.T) {
		clearedEntry := contract.HistoryEntryForCommand(stop, contract.TerminalCleared)
		history, _, verr := contract.BuildHistory("probe-19644-01", "33333333-3333-4333-8333-333333333333", coreNow(), []contract.HistoryEntry{clearedEntry}, contracttest.PublicTestOnlyIntegrityKey())
		if verr != nil {
			t.Fatal(verr)
		}
		ctx := coreContext(t, signer, history, 0)
		result, verr := coreEvaluate(t, signer, []map[string]any{releaseObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if !hasRuleEvent(result.RuleEvents, "RELEASE_NOOP") {
			t.Fatalf("events = %v", result.RuleEvents)
		}
	})
	t.Run("release_released_target_noop", func(t *testing.T) {
		releasedEntry := contract.HistoryEntryForCommand(stop, contract.TerminalReleased)
		history, _, verr := contract.BuildHistory("probe-19644-01", "33333333-3333-4333-8333-333333333333", coreNow(), []contract.HistoryEntry{releasedEntry}, contracttest.PublicTestOnlyIntegrityKey())
		if verr != nil {
			t.Fatal(verr)
		}
		ctx := coreContext(t, signer, history, 0)
		result, verr := coreEvaluate(t, signer, []map[string]any{stopObject, releaseObject}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if !hasRuleEvent(result.RuleEvents, "RELEASE_NOOP") {
			t.Fatalf("events = %v", result.RuleEvents)
		}
	})
	t.Run("duplicate_suppression", func(t *testing.T) {
		second := signStop(t, signer, func(obj map[string]any) {
			obj["command_id"] = "55555555-5555-4555-8555-555555555555"
			obj["revision"] = json.Number("2")
			obj["nonce"] = "ZZZZZZZZZZZZZZZZZZZZZZ"
		})
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{stopObject, second}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_DUPLICATE_CONFLICT {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
}

func hasRuleEvent(events []contract.RuleEvent, want string) bool {
	for _, event := range events {
		if event.Type == want {
			return true
		}
	}
	return false
}

func TestValidateRecordAcceptancePrecedence(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	stopObject := signStop(t, signer, nil)
	stop, verr := commandOf(stopObject)
	if verr != nil {
		t.Fatal(verr)
	}
	now := coreNow()
	if _, verr := contract.ValidateRecordAcceptance(stop, contract.History{}, 0, signer.Keyring, now); verr != nil {
		t.Fatalf("valid record rejected: %v", verr)
	}

	badSignature, err := cloneGolden(stopObject)
	if err != nil {
		t.Fatal(err)
	}
	badSig := badSignature["signature"].(map[string]any)
	badSig["value"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	badCommand, verr := commandOf(badSignature)
	if verr != nil {
		t.Fatal(verr)
	}
	if _, verr := contract.ValidateRecordAcceptance(badCommand, contract.History{}, 0, signer.Keyring, now); codeOf(verr) != contract.ERR_SIGNATURE_INVALID {
		t.Fatalf("bad signature code = %q", codeOf(verr))
	}

	if _, verr := contract.ValidateRecordAcceptance(stop, contract.History{}, 0, contract.Keyring{}, now); codeOf(verr) != contract.ERR_UNKNOWN_KEY_ID {
		t.Fatalf("unknown key code = %q", codeOf(verr))
	}
	retired := signer.Keyring
	retiredKey := retired.Keys[0]
	retiredKey.Status = contract.KeyRetired
	retireAfter := retiredKey.NotBefore.Add(24 * time.Hour)
	retiredKey.RetireAfter = &retireAfter
	retired.Keys = []contract.KeyEntry{retiredKey}
	if _, verr := contract.ValidateRecordAcceptance(stop, contract.History{}, 0, retired, now); codeOf(verr) != contract.ERR_KEY_RETIRED {
		t.Fatalf("retired key code = %q", codeOf(verr))
	}

	skewed := signStop(t, signer, func(obj map[string]any) {
		obj["issued_at"] = "2026-12-16T13:30:00Z"
		obj["not_before"] = "2026-12-16T13:30:00Z"
		obj["expires_at"] = "2026-12-16T14:00:00Z"
	})
	skewedCommand, verr := commandOf(skewed)
	if verr != nil {
		t.Fatal(verr)
	}
	if _, verr := contract.ValidateRecordAcceptance(skewedCommand, contract.History{}, 0, signer.Keyring, now); codeOf(verr) != contract.ERR_CLOCK_SKEW {
		t.Fatalf("clock skew code = %q", codeOf(verr))
	}

	expired := signStop(t, signer, func(obj map[string]any) {
		obj["issued_at"] = "2026-12-16T12:00:00Z"
		obj["not_before"] = "2026-12-16T12:00:00Z"
		obj["expires_at"] = "2026-12-16T13:00:00Z"
	})
	expiredCommand, verr := commandOf(expired)
	if verr != nil {
		t.Fatal(verr)
	}
	if _, verr := contract.ValidateRecordAcceptance(expiredCommand, contract.History{}, 0, signer.Keyring, now.Add(2*time.Hour)); codeOf(verr) != contract.ERR_TIME_WINDOW {
		t.Fatalf("time window code = %q", codeOf(verr))
	}

	if _, verr := contract.ValidateRecordAcceptance(stop, contract.History{}, 4, signer.Keyring, now); codeOf(verr) != contract.ERR_REVISION_ROLLBACK {
		t.Fatalf("rollback code = %q", codeOf(verr))
	}

	history, verr := historyFor(stop, contract.TerminalActive)
	if verr != nil {
		t.Fatal(verr)
	}
	mode, verr := contract.ValidateRecordAcceptance(stop, history, 1, signer.Keyring, now)
	if verr != nil {
		t.Fatalf("carry-forward rejected: %v", verr)
	}
	if mode != contract.RecordSignatureCarryForward {
		t.Fatalf("mode = %q, want carry-forward", mode)
	}
	changed := signStop(t, signer, func(obj map[string]any) { obj["nonce"] = "YYYYYYYYYYYYYYYYYYYYYY" })
	changedCommand, verr := commandOf(changed)
	if verr != nil {
		t.Fatal(verr)
	}
	if _, verr := contract.ValidateRecordAcceptance(changedCommand, history, 1, signer.Keyring, now); codeOf(verr) != contract.ERR_REVISION_SAME_DIFF_CONTENT {
		t.Fatalf("same revision code = %q", codeOf(verr))
	}
}

func TestCheckNewAcceptanceWindowBoundaries(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	base := signStop(t, signer, nil)
	command, verr := commandOf(base)
	if verr != nil {
		t.Fatal(verr)
	}
	lateNotBefore := signStop(t, signer, func(obj map[string]any) {
		obj["issued_at"] = "2026-12-16T11:59:00Z"
		obj["not_before"] = "2026-12-16T12:00:00Z"
	})
	lateCommand, verr := commandOf(lateNotBefore)
	if verr != nil {
		t.Fatal(verr)
	}
	issued := command.IssuedAt
	notBefore := lateCommand.NotBefore
	expires := command.ExpiresAt
	cases := []struct {
		name string
		now  time.Time
		want contract.ErrorCode
	}{
		{"issued_at_now_plus_5s", issued.Add(-5 * time.Second), ""},
		{"issued_at_now_plus_5s_plus_1s", issued.Add(-5*time.Second - time.Second), contract.ERR_CLOCK_SKEW},
		{"not_before_now_plus_5s", notBefore.Add(-5 * time.Second), ""},
		{"not_before_now_plus_5s_plus_1s", notBefore.Add(-5*time.Second - time.Second), contract.ERR_TIME_WINDOW},
		{"expires_now_minus_5s", expires.Add(5 * time.Second), ""},
		{"expires_now_minus_5s_minus_1s", expires.Add(5*time.Second + time.Second), contract.ERR_TIME_WINDOW},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := command
			if tc.name == "not_before_now_plus_5s" || tc.name == "not_before_now_plus_5s_plus_1s" {
				candidate = lateCommand
			}
			if got := codeOf(candidate.CheckNewAcceptanceWindow(tc.now)); got != tc.want {
				t.Fatalf("code = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateAuditAckSignatureAndWindow(t *testing.T) {
	g := loadGolden(t)
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	base, err := goldenObject(g, "audit_ack", "input_without_signature")
	if err != nil {
		t.Fatal(err)
	}
	base, err = cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.signAuditAck(base)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC)
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	ack, verr := contract.ValidateAuditAck(raw, signer.Keyring, now)
	if verr != nil {
		t.Fatalf("valid ACK rejected: %v", verr)
	}
	if ack.AckSeq != 1 {
		t.Fatalf("ack seq = %d", ack.AckSeq)
	}

	tampered, err := cloneGolden(signed)
	if err != nil {
		t.Fatal(err)
	}
	tampered["signature"] = dummySignatureObject()
	tamperedRaw, _ := json.Marshal(tampered)
	if _, verr := contract.ValidateAuditAck(tamperedRaw, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("bad signature code = %q", codeOf(verr))
	}

	future, err := cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	future["generated_at"] = "2026-12-16T12:10:00Z"
	future["expires_at"] = "2026-12-16T12:20:00Z"
	futureSigned, err := signer.signAuditAck(future)
	if err != nil {
		t.Fatal(err)
	}
	futureRaw, _ := json.Marshal(futureSigned)
	if _, verr := contract.ValidateAuditAck(futureRaw, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("future ACK code = %q", codeOf(verr))
	}

	expired, err := cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	expired["generated_at"] = "2026-12-16T11:59:00Z"
	expired["expires_at"] = "2026-12-16T11:59:59Z"
	expiredSigned, err := signer.signAuditAck(expired)
	if err != nil {
		t.Fatal(err)
	}
	expiredRaw, _ := json.Marshal(expiredSigned)
	if _, verr := contract.ValidateAuditAck(expiredRaw, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("expired ACK code = %q", codeOf(verr))
	}

	oversized := `{"x":"` + strings.Repeat("a", 40*1024) + `"}`
	if _, verr := contract.ValidateAuditAck([]byte(oversized), signer.Keyring, now); codeOf(verr) != contract.ERR_LIMIT {
		t.Fatalf("oversized ACK code = %q", codeOf(verr))
	}
	if _, verr := contract.ValidateAuditAck([]byte(`{"a":1,"a":2}`), signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("duplicate key ACK code = %q", codeOf(verr))
	}
}

func TestVerifyAdminChallengeState(t *testing.T) {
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
	if err != nil {
		t.Fatal(err)
	}
	issuedAt := time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC)
	expiresAt := time.Date(2026, 12, 16, 12, 2, 0, 0, time.UTC)
	issued, err := contract.BuildIssuedAdminChallenge(
		req, target, state,
		stringAt(t, g, "admin_challenge", "binding_input", "challenge_id"),
		stringAt(t, g, "admin_challenge", "binding_input", "nonce"),
		bytes.Repeat([]byte{0x42}, 32), issuedAt, expiresAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	submissionObject := cloneMap(t, requestObject)
	submissionObject["confirm"] = true
	submissionObject["challenge"] = map[string]any{"id": issued.Challenge.ID, "value": issued.Challenge.Value}
	submission, err := contract.ParseAdminRequestValue(valueFromAny(t, submissionObject))
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := contract.AdminTargetSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(issued contract.IssuedAdminChallenge, req contract.AdminRequest, state contract.AdminChallengeState, now time.Time, targetSHA string) contract.ErrorCode {
		return codeOf(contract.VerifyAdminChallengeState(issued, req, targetSHA, state, state.RequesterUID, state.RequesterGID, now))
	}
	if got := verify(issued, submission, state, expiresAt, targetSHA); got != "" {
		t.Fatalf("valid challenge code = %q", got)
	}
	consumed := issued
	consumed.Consumed = true
	if got := verify(consumed, submission, state, expiresAt, targetSHA); got != contract.ERR_ADMIN_CONFIRM_REPLAY {
		t.Fatalf("consumed code = %q", got)
	}
	if got := verify(issued, submission, state, expiresAt.Add(time.Second), targetSHA); got != contract.ERR_ADMIN_CONFIRM_EXPIRED {
		t.Fatalf("expired code = %q", got)
	}
	missingConfirm := submission
	missingConfirm.Confirm = false
	if got := verify(issued, missingConfirm, state, expiresAt, targetSHA); got != contract.ERR_ADMIN_CONFIRM_INVALID {
		t.Fatalf("confirm code = %q", got)
	}
	changedState := state
	changedState.ResetGeneration++
	if got := verify(issued, submission, changedState, expiresAt, targetSHA); got != contract.ERR_ADMIN_CONFIRM_TARGET_MISMATCH {
		t.Fatalf("state mutation code = %q", got)
	}
	changedRequest := submission
	changedRequest.RequestID = "abababab-abab-4bab-8bab-abababababab"
	if got := verify(issued, changedRequest, state, expiresAt, targetSHA); got != contract.ERR_ADMIN_CONFIRM_TARGET_MISMATCH {
		t.Fatalf("request mutation code = %q", got)
	}
	if got := verify(issued, submission, state, expiresAt, "short"); got != contract.ERR_ADMIN_CONFIRM_TARGET_MISMATCH {
		t.Fatalf("bad target sha code = %q", got)
	}
	wrongChallenge := submission
	wrongChallenge.Challenge = &contract.AdminChallenge{ID: issued.Challenge.ID, Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Raw: make([]byte, 32)}
	if got := verify(issued, wrongChallenge, state, expiresAt, targetSHA); got != contract.ERR_ADMIN_CONFIRM_INVALID {
		t.Fatalf("challenge mismatch code = %q", got)
	}
}

func rehashCommand(t *testing.T, obj map[string]any) map[string]any {
	t.Helper()
	work, err := cloneGolden(obj)
	if err != nil {
		t.Fatal(err)
	}
	delete(work, "signature")
	delete(work, "content_sha256")
	delete(work, "md5")
	body, err := parseGoldenObjectValue(work)
	if err != nil {
		t.Fatal(err)
	}
	sha, verr := contract.DomainSHA256Hex(contract.DOMAIN_CONTENT_SHA256, body)
	if verr != nil {
		t.Fatal(verr)
	}
	md5Text, verr := contract.DomainMD5Hex(contract.DOMAIN_CONTENT_MD5, body)
	if verr != nil {
		t.Fatal(verr)
	}
	work["content_sha256"] = sha
	work["md5"] = md5Text
	work["signature"] = dummySignatureObject()
	return work
}

func priorStop(t *testing.T, base map[string]any, revision int64, mutate func(map[string]any)) contract.Command {
	t.Helper()
	obj, err := cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	obj["revision"] = json.Number(fmt.Sprint(revision))
	if mutate != nil {
		mutate(obj)
	}
	obj = rehashCommand(t, obj)
	command, verr := commandOf(obj)
	if verr != nil {
		t.Fatal(verr)
	}
	return command
}

func TestEvaluateDesiredStateByteEntryAllReturnPaths(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	stop := signStop(t, signer, nil)
	envelope, err := buildSignedEnvelope(signer, []map[string]any{stop}, 6, utcText(coreNow()), contract.R_S1_CONTROL_SYNC)
	if err != nil {
		t.Fatal(err)
	}
	ctx := coreContext(t, signer, contract.History{}, 0)
	if _, _, verr := contract.EvaluateDesiredState([]byte(`{"a":`), ctx); verr == nil {
		t.Fatal("invalid JSON accepted")
	}

	missingActor, err := cloneGolden(envelope)
	if err != nil {
		t.Fatal(err)
	}
	delete(missingActor, "actor")
	missingActor, err = signer.signEnvelope(missingActor)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, verr := contract.EvaluateDesiredState(contract.MustCanonicalize(mustValue(t, missingActor)), ctx); codeOf(verr) != contract.ERR_SCHEMA {
		t.Fatalf("missing actor code = %q", codeOf(verr))
	}

	businessFailure, err := cloneGolden(envelope)
	if err != nil {
		t.Fatal(err)
	}
	businessFailure["state_revision"] = json.Number("0")
	businessFailure["records"] = []any{}
	businessFailure, err = signer.signEnvelope(businessFailure)
	if err != nil {
		t.Fatal(err)
	}
	rollbackCtx := coreContext(t, signer, contract.History{}, 1)
	if _, _, verr := contract.EvaluateDesiredState(contract.MustCanonicalize(mustValue(t, businessFailure)), rollbackCtx); codeOf(verr) != contract.ERR_REVISION_ROLLBACK {
		t.Fatalf("business failure code = %q", codeOf(verr))
	}
}

func TestEvaluateDesiredStateValueRemainingBranches(t *testing.T) {
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	g := loadGolden(t)
	stopBase, err := goldenObject(g, "commands", "stop_ipv4", "input")
	if err != nil {
		t.Fatal(err)
	}
	stopBase, err = cloneGolden(stopBase)
	if err != nil {
		t.Fatal(err)
	}
	stopObject := signStop(t, signer, nil)
	stop, verr := commandOf(stopObject)
	if verr != nil {
		t.Fatal(verr)
	}
	activeHistory, verr := historyFor(stop, contract.TerminalActive)
	if verr != nil {
		t.Fatal(verr)
	}

	priorScenarios := []struct {
		name        string
		priorStatus contract.TerminalStatus
		prior       func() contract.Command
		record      func() map[string]any
		priorInCtx  bool
		want        contract.ErrorCode
	}{
		{
			name: "prior_record_missing", priorStatus: contract.TerminalActive,
			prior: func() contract.Command { return priorStop(t, stopBase, 2, nil) },
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("3") })
			},
			want: contract.ERR_HISTORY_MISMATCH,
		},
		{
			name: "prior_revision_mismatch", priorStatus: contract.TerminalActive,
			prior: func() contract.Command { return priorStop(t, stopBase, 2, nil) },
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("3") })
			},
			priorInCtx: true,
			want:       contract.ERR_HISTORY_MISMATCH,
		},
		{
			name: "prior_type_mismatch", priorStatus: contract.TerminalActive,
			prior: func() contract.Command {
				releaseBase, err := goldenObject(g, "commands", "release_unicode_null", "input")
				if err != nil {
					t.Fatal(err)
				}
				releaseBase, err = cloneGolden(releaseBase)
				if err != nil {
					t.Fatal(err)
				}
				releaseBase["command_id"] = stop.CommandID
				releaseBase["revision"] = json.Number("2")
				releaseBase = rehashCommand(t, releaseBase)
				command, verr := commandOf(releaseBase)
				if verr != nil {
					t.Fatal(verr)
				}
				return command
			},
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("3") })
			},
			priorInCtx: true,
			want:       contract.ERR_SCHEMA,
		},
		{
			name: "prior_tombstone", priorStatus: contract.TerminalActive,
			prior: func() contract.Command {
				return priorStop(t, stopBase, 2, func(obj map[string]any) {
					obj["tombstone"] = true
					obj["reason_code"] = contract.R_S1_ADMIN_TOMBSTONE
				})
			},
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("3") })
			},
			priorInCtx: true,
			want:       contract.ERR_TOMBSTONE_RESURRECTION,
		},
		{
			name: "tombstone_params_differ", priorStatus: contract.TerminalActive,
			prior: func() contract.Command { return priorStop(t, stopBase, 2, nil) },
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) {
					obj["revision"] = json.Number("3")
					obj["tombstone"] = true
					obj["reason_code"] = contract.R_S1_ADMIN_TOMBSTONE
					obj["params"].(map[string]any)["sid"] = json.Number("2100999")
				})
			},
			priorInCtx: true,
			want:       contract.ERR_TOMBSTONE_RESURRECTION,
		},
		{
			name: "released_history_non_tombstone", priorStatus: contract.TerminalReleased,
			prior: func() contract.Command { return priorStop(t, stopBase, 2, nil) },
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("3") })
			},
			priorInCtx: true,
			want:       contract.ERR_TOMBSTONE_RESURRECTION,
		},
		{
			name: "stop_params_differ", priorStatus: contract.TerminalActive,
			prior: func() contract.Command { return priorStop(t, stopBase, 2, nil) },
			record: func() map[string]any {
				return signStop(t, signer, func(obj map[string]any) {
					obj["revision"] = json.Number("3")
					obj["params"].(map[string]any)["sid"] = json.Number("2100999")
				})
			},
			priorInCtx: true,
			want:       contract.ERR_SCHEMA,
		},
	}
	for _, tc := range priorScenarios {
		t.Run(tc.name, func(t *testing.T) {
			prior := tc.prior()
			history, verr := historyFor(prior, tc.priorStatus)
			if verr != nil {
				t.Fatal(verr)
			}
			ctx := coreContext(t, signer, history, 1)
			if tc.priorInCtx {
				ctx.PriorRecords = map[string]contract.Command{prior.CommandID: prior}
			}
			if tc.name == "prior_revision_mismatch" {
				ctx.PriorRecords = map[string]contract.Command{prior.CommandID: priorStop(t, stopBase, 1, nil)}
			}
			record := tc.record()
			if _, verr := coreEvaluate(t, signer, []map[string]any{record}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != tc.want {
				t.Fatalf("code = %q, want %q", codeOf(verr), tc.want)
			}
		})
	}

	t.Run("release_target_not_stop", func(t *testing.T) {
		releaseOne := signRelease(t, signer, nil)
		releaseOneCommand, verr := commandOf(releaseOne)
		if verr != nil {
			t.Fatal(verr)
		}
		releaseTwo := signRelease(t, signer, func(obj map[string]any) {
			obj["command_id"] = "77777777-7777-4777-8777-777777777777"
			obj["revision"] = json.Number("3")
			obj["nonce"] = "FFFFFFFFFFFFFFFFFFFFFF"
			obj["params"].(map[string]any)["target_command_id"] = releaseOneCommand.CommandID
		})
		ctx := coreContext(t, signer, contract.History{}, 0)
		if _, verr := coreEvaluate(t, signer, []map[string]any{releaseOne, releaseTwo}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx); codeOf(verr) != contract.ERR_RELEASE_TARGET_MISMATCH {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})

	t.Run("active_stops_sorted", func(t *testing.T) {
		second := signStop(t, signer, func(obj map[string]any) {
			obj["command_id"] = "55555555-5555-4555-8555-555555555555"
			obj["revision"] = json.Number("2")
			obj["nonce"] = "ZZZZZZZZZZZZZZZZZZZZZZ"
			obj["params"].(map[string]any)["suppression_id"] = "66666666-6666-4666-8666-666666666666"
			obj["params"].(map[string]any)["sid"] = json.Number("2100102")
		})
		ctx := coreContext(t, signer, contract.History{}, 0)
		result, verr := coreEvaluate(t, signer, []map[string]any{stopObject, second}, 6, coreNow(), contract.R_S1_CONTROL_SYNC, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if result.ActiveRuleCount != 2 {
			t.Fatalf("active rules = %d, want 2", result.ActiveRuleCount)
		}
	})

	t.Run("same_revision_retry_action", func(t *testing.T) {
		retryRecord := signStop(t, signer, func(obj map[string]any) { obj["revision"] = json.Number("6") })
		retryCommand, verr := commandOf(retryRecord)
		if verr != nil {
			t.Fatal(verr)
		}
		history, verr := historyFor(retryCommand, contract.TerminalActive)
		if verr != nil {
			t.Fatal(verr)
		}
		envelope, err := buildSignedEnvelope(signer, []map[string]any{retryRecord}, 6, utcText(coreNow()), contract.R_S1_CONTROL_SYNC)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseEnvelopeObject(envelope)
		if err != nil {
			t.Fatal(err)
		}
		ctx := coreContext(t, signer, history, 6)
		ctx.LocalRecordsDigestSHA256 = parsed.RecordsDigestSHA256
		result, verr := contract.EvaluateDesiredStateValue(parsed, ctx)
		if verr != nil {
			t.Fatal(verr)
		}
		if result.Action != contract.SnapshotRetrySameRevision {
			t.Fatalf("action = %q, want %q", result.Action, contract.SnapshotRetrySameRevision)
		}
	})

	t.Run("explicit_clear_same_revision_rejected", func(t *testing.T) {
		clearObject, err := goldenObject(g, "envelopes", "empty_clear", "input_without_signature")
		if err != nil {
			t.Fatal(err)
		}
		clearObject, err = cloneGolden(clearObject)
		if err != nil {
			t.Fatal(err)
		}
		clearObject["state_revision"] = json.Number("5")
		clearObject["generated_at"] = utcText(coreNow())
		clearObject, err = signer.signEnvelope(clearObject)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseEnvelopeObject(clearObject)
		if err != nil {
			t.Fatal(err)
		}
		ctx := coreContext(t, signer, activeHistory, 5)
		ctx.LocalRecordsDigestSHA256 = parsed.RecordsDigestSHA256
		if _, verr := contract.EvaluateDesiredStateValue(parsed, ctx); codeOf(verr) != contract.ERR_REVISION_SAME_DIFF_CONTENT {
			t.Fatalf("code = %q", codeOf(verr))
		}
	})
}

func TestValidateAuditAckRemainingBranches(t *testing.T) {
	g := loadGolden(t)
	signer, err := newTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC)
	base, err := goldenObject(g, "audit_ack", "input_without_signature")
	if err != nil {
		t.Fatal(err)
	}
	base, err = cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	missingSignature, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := contract.ValidateAuditAck(missingSignature, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("missing signature code = %q", codeOf(verr))
	}
	contradictory, err := cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	contradictory["retryable"] = true
	contradictorySigned, err := signer.signAuditAck(contradictory)
	if err != nil {
		t.Fatal(err)
	}
	contradictoryRaw, _ := json.Marshal(contradictorySigned)
	if _, verr := contract.ValidateAuditAck(contradictoryRaw, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_MISMATCH {
		t.Fatalf("contradictory ACK code = %q", codeOf(verr))
	}
	invalidProbe, err := cloneGolden(base)
	if err != nil {
		t.Fatal(err)
	}
	invalidProbe["probe_id"] = "not a probe id"
	invalidProbeSigned, err := signer.signAuditAck(invalidProbe)
	if err != nil {
		t.Fatal(err)
	}
	invalidProbeRaw, _ := json.Marshal(invalidProbeSigned)
	if _, verr := contract.ValidateAuditAck(invalidProbeRaw, signer.Keyring, now); codeOf(verr) != contract.ERR_AUDIT_ACK_SIGNATURE {
		t.Fatalf("invalid probe ACK code = %q", codeOf(verr))
	}
}
