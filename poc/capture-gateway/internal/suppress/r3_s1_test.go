package suppress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type r3StateEntry struct {
	SuppressionID string `json:"suppression_id"`
	SID           uint32 `json:"sid"`
	Rev           uint32 `json:"rev"`
	Tuple         Tuple  `json:"tuple"`
	ReasonCode    string `json:"reason_code,omitempty"`
}

type r3ReviewState struct {
	Schema          string               `json:"schema"`
	CurrentEpoch    int64                `json:"current_epoch"`
	LastAppliedSeq  int64                `json:"last_applied_seq"`
	MaxEntries      int                  `json:"max_entries"`
	ActiveEntries   int                  `json:"active_entries"`
	Entries         []r3StateEntry       `json:"entries"`
	AppliedRequests []AppliedStateRecord `json:"applied_requests"`
}

type r3KeyRegistryJSON struct {
	Keys []struct {
		KeyID         string `json:"key_id"`
		Status        string `json:"status"`
		PublicKeyPath string `json:"public_key_path"`
	} `json:"keys"`
}

type r3NegativeManifest struct {
	Cases []struct {
		ID               string         `json:"id"`
		Kind             string         `json:"kind"`
		File             string         `json:"file"`
		Schema           string         `json:"schema"`
		ExpectedCode     string         `json:"expected_code"`
		ExpectedFailOpen *bool          `json:"expected_fail_open"`
		State            *r3ReviewState `json:"state"`
	} `json:"cases"`
}

type r3Scenarios struct {
	NowUTC               string `json:"now_utc"`
	ExpectedScope        Scope  `json:"expected_scope"`
	ContextFailOpenCases []struct {
		ID           string         `json:"id"`
		Context      map[string]any `json:"context"`
		ExpectedCode string         `json:"expected_code"`
	} `json:"context_fail_open_cases"`
	MalformedFrameFile string `json:"malformed_frame_file"`
	ClearThenReissue   struct {
		InitialState               string `json:"initial_state"`
		FirstCommand               string `json:"first_command"`
		ExpectedFirstCode          string `json:"expected_first_code"`
		ExpectedClearedEntries     int    `json:"expected_cleared_entries"`
		ExpectedClearedAppliedReqs int    `json:"expected_cleared_applied_requests"`
		ReissueCommand             string `json:"reissue_command"`
		ExpectedReissueCode        string `json:"expected_reissue_code"`
		ExpectedReissueActive      int    `json:"expected_reissue_active_entries"`
	} `json:"clear_then_reissue"`
	RestartNewEpoch struct {
		InitialEpoch           int64  `json:"initial_epoch"`
		InitialLastSeq         int64  `json:"initial_last_seq"`
		Command                string `json:"command"`
		ExpectedApplyCode      string `json:"expected_apply_code"`
		StaleCommand           string `json:"stale_command"`
		ExpectedStaleCode      string `json:"expected_stale_code"`
		ExpectedEpochAfter     int64  `json:"expected_epoch_after"`
		ExpectedClearedEntries int    `json:"expected_cleared_entries"`
	} `json:"restart_new_epoch"`
}

func loadR3State(t *testing.T, path string) (r3ReviewState, []Entry) {
	t.Helper()
	var state r3ReviewState
	if err := json.Unmarshal(readBytes(t, path), &state); err != nil {
		t.Fatalf("decode state %s: %v", path, err)
	}
	entries := make([]Entry, 0, len(state.Entries))
	for _, entry := range state.Entries {
		entries = append(entries, Entry{
			SuppressionID: entry.SuppressionID,
			Unit:          UnitRuleTuple,
			SID:           entry.SID,
			Rev:           entry.Rev,
			Tuple:         entry.Tuple,
			State:         "active",
			ReasonCode:    entry.ReasonCode,
		})
	}
	return state, entries
}

func loadR3Verifier(t *testing.T, r3 string) *Verifier {
	t.Helper()
	registry := readJSON[r3KeyRegistryJSON](t, filepath.Join(r3, "fixtures", "policy", "suppress-key-registry.json"))
	verifier := NewVerifier()
	for _, key := range registry.Keys {
		pem := readBytes(t, filepath.Join(r3, filepath.FromSlash(key.PublicKeyPath)))
		// Parse PEM manually via temporary verifier active load, then copy status.
		publicKey := parseEd25519PublicKeyPEM(t, pem)
		status := KeyActive
		if key.Status == "revoked" {
			status = KeyRevoked
		}
		if err := verifier.AddKey(key.KeyID, status, publicKey); err != nil {
			t.Fatalf("add key %s: %v", key.KeyID, err)
		}
	}
	return verifier
}

func parseEd25519PublicKeyPEM(t *testing.T, pemBytes []byte) []byte {
	t.Helper()
	// Reuse Verifier's PEM loader through a throwaway verifier to avoid
	// duplicating x509 parsing in tests.
	temp := NewVerifier()
	if err := temp.LoadPublicKeyPEM("probe", pemBytes); err != nil {
		t.Fatalf("parse PEM: %v", err)
	}
	entry, ok := temp.keys["probe"]
	if !ok {
		t.Fatal("PEM key missing after load")
	}
	return entry.publicKey
}

func isolatedR3Table(t *testing.T, r3 string, verifier *Verifier, state r3ReviewState, entries []Entry) *Table {
	t.Helper()
	ruleset, err := LoadRulesetSnapshot(readBytes(t, filepath.Join(r3, "fixtures", "policy", "ruleset-snapshot.json")))
	if err != nil {
		t.Fatalf("load r3 ruleset: %v", err)
	}
	table := NewTable(Options{
		Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
		MaxEntries:   state.MaxEntries,
		Ruleset:      ruleset,
		Verifier:     verifier,
		ReasonCodes:  DefaultReasonRegistry(),
		CurrentEpoch: state.CurrentEpoch,
	})
	if err := table.SeedActive(entries); err != nil {
		t.Fatalf("seed entries: %v", err)
	}
	table.ReplayGuard().LoadAppliedState(state.CurrentEpoch, state.LastAppliedSeq, state.AppliedRequests)
	return table
}

func r3Now(t *testing.T, r3 string) time.Time {
	t.Helper()
	var scenarios r3Scenarios
	if err := json.Unmarshal(readBytes(t, filepath.Join(r3, "fixtures", "policy", "s1-review-scenarios.json")), &scenarios); err != nil {
		t.Fatalf("decode r3 scenarios: %v", err)
	}
	now, err := time.Parse("2006-01-02T15:04:05Z", scenarios.NowUTC)
	if err != nil {
		t.Fatalf("parse r3 now_utc: %v", err)
	}
	return now
}

func TestR3PositiveCommandsStateAndAckSchema(t *testing.T) {
	r3 := r3Dir(t)
	verifier := loadR3Verifier(t, r3)
	state := r3ReviewState{CurrentEpoch: 7, LastAppliedSeq: 100, MaxEntries: 4096}
	table := isolatedR3Table(t, r3, verifier, state, nil)
	now := r3Now(t, r3)

	expects := []struct {
		file        string
		disposition string
		code        string
		active      int
	}{
		{"suppress-rule-tuple.json", "applied", "S1_APPLIED", 1},
		{"suppress-rule-group.json", "applied", "S1_APPLIED", 3},
		{"suppress-idempotent-retry.json", "duplicate", "SUP_DUPLICATE_ACK", 3},
		{"release.json", "released", "S1_RELEASED", 2},
		{"resume-all.json", "resumed", "S1_RESUMED", 0},
	}
	digests := map[string]string{}
	for _, expect := range expects {
		raw := readBytes(t, filepath.Join(r3, "examples", expect.file))
		if cmd, parseErr := ParseCommand(raw); parseErr == nil {
			digests[cmd.RequestID] = cmd.DigestSHA256
		}
		ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0})
		if ack.Disposition != expect.disposition || ack.OutcomeCode != expect.code || ack.ActiveEntries != expect.active {
			t.Fatalf("%s ack=%+v want disposition=%s code=%s active=%d", expect.file, ack, expect.disposition, expect.code, expect.active)
		}
		if err := ValidateAck(ack); err != nil {
			t.Fatalf("%s ack schema invalid: %v ack=%+v", expect.file, err, ack)
		}
	}
	reviewState := readJSON[ReplayState](t, filepath.Join(r3, "fixtures", "policy", "s1-review-state.json"))
	if table.ReplayGuard().LastAppliedSeq() != reviewState.LastAppliedSeq {
		t.Fatalf("last_applied_seq=%d want %d", table.ReplayGuard().LastAppliedSeq(), reviewState.LastAppliedSeq)
	}
	if table.ReplayGuard().AppliedCount() != len(reviewState.AppliedRequests) {
		t.Fatalf("applied requests=%d want %d", table.ReplayGuard().AppliedCount(), len(reviewState.AppliedRequests))
	}
	for _, record := range reviewState.AppliedRequests {
		if digests[record.RequestID] != record.DigestSHA256 {
			t.Fatalf("digest %s=%s want %s", record.RequestID, digests[record.RequestID], record.DigestSHA256)
		}
	}
}

func TestR3NegativeManifestSuppressCases(t *testing.T) {
	r3 := r3Dir(t)
	verifier := loadR3Verifier(t, r3)
	now := r3Now(t, r3)
	var manifest r3NegativeManifest
	if err := json.Unmarshal(readBytes(t, filepath.Join(r3, "fixtures", "negative", "manifest.json")), &manifest); err != nil {
		t.Fatalf("decode negative manifest: %v", err)
	}
	popState, popEntries := loadR3State(t, filepath.Join(r3, "fixtures", "policy", "s1-populated-state.json"))
	checked := map[string]int{}

	for _, testCase := range manifest.Cases {
		if testCase.Schema != "xbits.suppress.v1.schema.json" {
			continue
		}
		raw := readBytes(t, filepath.Join(r3, filepath.FromSlash(testCase.File)))
		switch testCase.Kind {
		case "schema":
			checked["schema"]++
			if testCase.File == "fixtures/negative/suppress-malformed-frame.txt" || filepath.Ext(testCase.File) == ".txt" {
				if _, err := ParseCommand(raw); err == nil {
					t.Fatalf("%s malformed frame unexpectedly parsed", testCase.ID)
				}
			} else if _, err := ParseCommand(raw); err == nil {
				t.Fatalf("%s schema negative unexpectedly parsed/validated", testCase.ID)
			}
		case "s1_schema_fail_open":
			checked["s1_schema_fail_open"]++
			if testCase.ExpectedCode != "SUP_MALFORMED_FRAME" {
				t.Fatalf("%s unexpected expected_code %q", testCase.ID, testCase.ExpectedCode)
			}
			table := isolatedR3Table(t, r3, verifier, popState, popEntries)
			ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0})
			if ack.Disposition != "rejected" || ack.OutcomeCode != "SUP_MALFORMED_FRAME" {
				t.Fatalf("%s ack=%+v", testCase.ID, ack)
			}
			if !ack.FailOpenCleared || ack.ClearedEntries != len(popEntries) || ack.ClearedRequests != len(popState.AppliedRequests) {
				t.Fatalf("%s fail-open counts ack=%+v", testCase.ID, ack)
			}
			if err := ValidateAck(ack); err != nil {
				t.Fatalf("%s ack schema invalid: %v ack=%+v", testCase.ID, err, ack)
			}
			if table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 {
				t.Fatalf("%s did not clear entries+applied ledger: entries=%d applied=%d", testCase.ID, table.ActiveCount(), table.ReplayGuard().AppliedCount())
			}
			if table.ReplayGuard().CurrentEpoch() != popState.CurrentEpoch || table.ReplayGuard().LastAppliedSeq() != popState.LastAppliedSeq {
				t.Fatalf("%s did not preserve epoch/last_seq: epoch=%d last_seq=%d", testCase.ID, table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
			}
			audit, ok := table.LastAuditEvent()
			if !ok || audit.Action != "fail_open_cleared" || audit.OutcomeCode != "SUP_MALFORMED_FRAME" || audit.FailureClass != "schema_invalid" {
				t.Fatalf("%s audit=%+v", testCase.ID, audit)
			}
		case "semantic":
			checked["semantic"]++
			if testCase.State == nil {
				t.Fatalf("%s missing state", testCase.ID)
			}
			state := *testCase.State
			if state.MaxEntries <= 0 {
				state.MaxEntries = 4096
			}
			entries := make([]Entry, 0, len(state.Entries))
			for _, entry := range state.Entries {
				entries = append(entries, Entry{
					SuppressionID: entry.SuppressionID, Unit: UnitRuleTuple,
					SID: entry.SID, Rev: entry.Rev, Tuple: entry.Tuple, State: "active",
					ReasonCode: entry.ReasonCode,
				})
			}
			table := isolatedR3Table(t, r3, verifier, state, entries)
			before := sortedActive(table.ActiveEntries())
			appliedBefore := table.ReplayGuard().AppliedCount()
			ack := table.ProcessCommand(raw, ProcessOptions{Now: now, MonoNow: 0})
			if ack.Disposition != "rejected" || ack.OutcomeCode != testCase.ExpectedCode {
				t.Fatalf("%s ack=%+v want code %q", testCase.ID, ack, testCase.ExpectedCode)
			}
			if err := ValidateAck(ack); err != nil {
				t.Fatalf("%s ack schema invalid: %v ack=%+v", testCase.ID, err, ack)
			}
			failOpen := testCase.ExpectedFailOpen != nil && *testCase.ExpectedFailOpen
			if failOpen {
				if !ack.FailOpenCleared || table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 {
					t.Fatalf("%s expected fail-open clear: ack=%+v active=%d applied=%d", testCase.ID, ack, table.ActiveCount(), table.ReplayGuard().AppliedCount())
				}
				if table.ReplayGuard().CurrentEpoch() != state.CurrentEpoch || table.ReplayGuard().LastAppliedSeq() != state.LastAppliedSeq {
					t.Fatalf("%s fail-open changed epoch/last_seq", testCase.ID)
				}
				audit, ok := table.LastAuditEvent()
				if !ok || audit.Action != "fail_open_cleared" || audit.OutcomeCode != testCase.ExpectedCode {
					t.Fatalf("%s fail-open audit=%+v", testCase.ID, audit)
				}
			} else {
				if ack.FailOpenCleared || table.ReplayGuard().AppliedCount() != appliedBefore {
					t.Fatalf("%s business rejection changed applied ledger or fail_open flag: ack=%+v", testCase.ID, ack)
				}
				after := sortedActive(table.ActiveEntries())
				if !reflect.DeepEqual(before, after) {
					t.Fatalf("%s business rejection changed entries: before=%+v after=%+v", testCase.ID, before, after)
				}
				if table.ReplayGuard().CurrentEpoch() != state.CurrentEpoch || table.ReplayGuard().LastAppliedSeq() != state.LastAppliedSeq {
					t.Fatalf("%s business rejection changed epoch/last_seq", testCase.ID)
				}
				audit, ok := table.LastAuditEvent()
				if !ok || audit.Action != "rejected" || audit.OutcomeCode != testCase.ExpectedCode {
					t.Fatalf("%s business rejection audit=%+v", testCase.ID, audit)
				}
			}
		}
	}
	if checked["s1_schema_fail_open"] != 8 || checked["semantic"] != 21 || checked["schema"] < 20 {
		t.Fatalf("r3 suppress fixture coverage unexpected: %+v", checked)
	}
}

func TestR3ScenariosContextsClearReissueAndRestartEpoch(t *testing.T) {
	r3 := r3Dir(t)
	verifier := loadR3Verifier(t, r3)
	var scenarios r3Scenarios
	if err := json.Unmarshal(readBytes(t, filepath.Join(r3, "fixtures", "policy", "s1-review-scenarios.json")), &scenarios); err != nil {
		t.Fatal(err)
	}
	now := r3Now(t, r3)
	popState, popEntries := loadR3State(t, filepath.Join(r3, "fixtures", "policy", "s1-populated-state.json"))
	validCommand := readBytes(t, filepath.Join(r3, "examples", "suppress-rule-tuple.json"))

	for _, testCase := range scenarios.ContextFailOpenCases {
		table := isolatedR3Table(t, r3, verifier, popState, popEntries)
		opts := ProcessOptions{Now: now, MonoNow: 0}
		if value, ok := testCase.Context["malformed_frame"].(bool); ok && value {
			opts.MalformedFrame = true
		}
		if value, ok := testCase.Context["disconnect"].(bool); ok && value {
			opts.Disconnect = true
		}
		if value, ok := testCase.Context["auth_valid"].(bool); ok {
			v := value
			opts.AuthValid = &v
		}
		if value, ok := testCase.Context["mtls_identity_matches"].(bool); ok {
			v := value
			opts.TransportIdentityMatches = &v
		}
		if value, ok := testCase.Context["ruleset_reload_ok"].(bool); ok {
			v := value
			opts.RulesetReloadOK = &v
		}
		if value, ok := testCase.Context["ledger_valid"].(bool); ok {
			v := value
			opts.LedgerValid = &v
		}
		if value, ok := testCase.Context["audit_available"].(bool); ok {
			v := value
			opts.AuditAvailable = &v
		}
		ack := table.ProcessCommand(validCommand, opts)
		if ack.Disposition != "rejected" || ack.OutcomeCode != testCase.ExpectedCode || !ack.FailOpenCleared {
			t.Fatalf("context %s ack=%+v want %s", testCase.ID, ack, testCase.ExpectedCode)
		}
		if table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 || table.ReplayGuard().CurrentEpoch() != 7 || table.ReplayGuard().LastAppliedSeq() != 100 {
			t.Fatalf("context %s state: active=%d applied=%d epoch=%d last=%d",
				testCase.ID, table.ActiveCount(), table.ReplayGuard().AppliedCount(),
				table.ReplayGuard().CurrentEpoch(), table.ReplayGuard().LastAppliedSeq())
		}
	}

	// Malformed raw frame file directly enters parse/schema fail-open path.
	table := isolatedR3Table(t, r3, verifier, popState, popEntries)
	malformed := readBytes(t, filepath.Join(r3, filepath.FromSlash(scenarios.MalformedFrameFile)))
	ack := table.ProcessCommand(malformed, ProcessOptions{Now: now, MonoNow: 0})
	if ack.OutcomeCode != "SUP_MALFORMED_FRAME" || !ack.FailOpenCleared || table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 {
		t.Fatalf("malformed frame file ack=%+v active=%d applied=%d", ack, table.ActiveCount(), table.ReplayGuard().AppliedCount())
	}

	// clear_then_reissue.
	table = isolatedR3Table(t, r3, verifier, popState, popEntries)
	ack = table.ProcessCommand(readBytes(t, filepath.Join(r3, filepath.FromSlash(scenarios.ClearThenReissue.FirstCommand))), ProcessOptions{Now: now, MonoNow: 0})
	if ack.OutcomeCode != scenarios.ClearThenReissue.ExpectedFirstCode || ack.ClearedEntries != scenarios.ClearThenReissue.ExpectedClearedEntries || ack.ClearedRequests != scenarios.ClearThenReissue.ExpectedClearedAppliedReqs {
		t.Fatalf("clear_then_reissue first ack=%+v", ack)
	}
	if table.ActiveCount() != 0 || table.ReplayGuard().AppliedCount() != 0 || table.ReplayGuard().LastAppliedSeq() != popState.LastAppliedSeq {
		t.Fatalf("clear_then_reissue state not cleared/retained: active=%d applied=%d last=%d", table.ActiveCount(), table.ReplayGuard().AppliedCount(), table.ReplayGuard().LastAppliedSeq())
	}
	ack = table.ProcessCommand(readBytes(t, filepath.Join(r3, filepath.FromSlash(scenarios.ClearThenReissue.ReissueCommand))), ProcessOptions{Now: now, MonoNow: 0})
	if ack.OutcomeCode != scenarios.ClearThenReissue.ExpectedReissueCode || ack.ActiveEntries != scenarios.ClearThenReissue.ExpectedReissueActive {
		t.Fatalf("clear_then_reissue reissue ack=%+v", ack)
	}

	// restart_new_epoch.
	restartState := r3ReviewState{CurrentEpoch: scenarios.RestartNewEpoch.InitialEpoch, LastAppliedSeq: scenarios.RestartNewEpoch.InitialLastSeq, MaxEntries: 4096}
	table = isolatedR3Table(t, r3, verifier, restartState, nil)
	ack = table.ProcessCommand(readBytes(t, filepath.Join(r3, filepath.FromSlash(scenarios.RestartNewEpoch.Command))), ProcessOptions{Now: now, MonoNow: 0})
	if ack.OutcomeCode != scenarios.RestartNewEpoch.ExpectedApplyCode || ack.ActiveEntries != 1 {
		t.Fatalf("restart new epoch apply ack=%+v", ack)
	}
	ack = table.ProcessCommand(readBytes(t, filepath.Join(r3, filepath.FromSlash(scenarios.RestartNewEpoch.StaleCommand))), ProcessOptions{Now: now, MonoNow: 0})
	if ack.OutcomeCode != scenarios.RestartNewEpoch.ExpectedStaleCode || !ack.FailOpenCleared || ack.ClearedEntries != scenarios.RestartNewEpoch.ExpectedClearedEntries {
		t.Fatalf("restart new epoch stale ack=%+v", ack)
	}
	if table.ReplayGuard().CurrentEpoch() != scenarios.RestartNewEpoch.ExpectedEpochAfter {
		t.Fatalf("epoch after stale=%d want %d", table.ReplayGuard().CurrentEpoch(), scenarios.RestartNewEpoch.ExpectedEpochAfter)
	}
}

func TestR3AckExamplesAndNegativeFixtures(t *testing.T) {
	r3 := r3Dir(t)
	for _, name := range []string{"suppress-ack-applied.json", "suppress-ack-released.json", "suppress-ack-resumed.json", "suppress-ack-duplicate.json", "suppress-ack-rejected.json"} {
		var ack Ack
		if err := json.Unmarshal(readBytes(t, filepath.Join(r3, "examples", name)), &ack); err != nil {
			t.Fatalf("%s decode: %v", name, err)
		}
		if err := ValidateAck(ack); err != nil {
			t.Fatalf("%s schema invalid: %v (%+v)", name, err, ack)
		}
	}
	for _, name := range []string{
		"suppress-ack-applied-with-rejection.json", "suppress-ack-disposition-outcome-mismatch.json",
		"suppress-ack-invalid-disposition.json", "suppress-ack-missing-audit.json",
		"suppress-ack-rejected-empty-reason.json", "suppress-ack-rejected-missing-audit.json",
	} {
		var ack Ack
		if err := json.Unmarshal(readBytes(t, filepath.Join(r3, "fixtures", "negative", name)), &ack); err != nil {
			continue
		}
		if err := ValidateAck(ack); err == nil {
			t.Fatalf("%s must fail ack schema validation: %+v", name, ack)
		}
	}
}

func TestR3ReasonRegistryMatchesFrozenFiles(t *testing.T) {
	r3 := r3Dir(t)
	basePath := "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane/reason-codes-v0.7.json"
	base := readJSON[struct {
		Codes []struct {
			Code   string `json:"code"`
			Status string `json:"status"`
		} `json:"codes"`
	}](t, basePath)
	delta := readJSON[struct {
		Changes []struct {
			Code   string `json:"code"`
			Action string `json:"action"`
		} `json:"changes"`
		RetiredCodes         []string `json:"retired_codes"`
		CaptureFailedAllowed []string `json:"capture_failed_allowed_reason_codes"`
	}](t, filepath.Join(r3, "reason-codes-batch1-delta-v0.7.json"))
	expectedActive := map[string]struct{}{}
	expectedRetired := map[string]struct{}{}
	for _, code := range base.Codes {
		if code.Status == "retired" {
			expectedRetired[code.Code] = struct{}{}
		} else {
			expectedActive[code.Code] = struct{}{}
		}
	}
	for _, change := range delta.Changes {
		switch change.Action {
		case "add":
			expectedActive[change.Code] = struct{}{}
		case "retire":
			delete(expectedActive, change.Code)
			expectedRetired[change.Code] = struct{}{}
		}
	}
	for _, code := range delta.RetiredCodes {
		delete(expectedActive, code)
		expectedRetired[code] = struct{}{}
	}
	registry := DefaultReasonRegistry()
	if !reflect.DeepEqual(R3ActiveReasonCodes, expectedActive) {
		t.Fatalf("r3 active reason codes drift:\n got=%v\nwant=%v", R3ActiveReasonCodes, expectedActive)
	}
	expectedEffective := map[string]struct{}{}
	for code := range expectedActive {
		expectedEffective[code] = struct{}{}
	}
	for code := range V07R4AdditiveReasonCodes {
		expectedEffective[code] = struct{}{}
	}
	if !reflect.DeepEqual(registry.Active, expectedEffective) {
		t.Fatalf("effective active reason codes drift:\n got=%v\nwant=%v", registry.Active, expectedEffective)
	}
	if registry.Check("R_FIELD_DECODE_UNSUPPORTED") != ReasonActive {
		t.Fatal("v0.7-r4 additive reason code R_FIELD_DECODE_UNSUPPORTED must be active")
	}
	if !reflect.DeepEqual(registry.Retired, expectedRetired) {
		t.Fatalf("retired reason codes drift:\n got=%v\nwant=%v", registry.Retired, expectedRetired)
	}
	allowed := map[string]struct{}{}
	for _, code := range delta.CaptureFailedAllowed {
		allowed[code] = struct{}{}
	}
	if !reflect.DeepEqual(CaptureFailedAllowedReasonCodes, allowed) {
		t.Fatalf("capture_failed allowlist drift: got=%v want=%v", CaptureFailedAllowedReasonCodes, allowed)
	}
	_ = os.Getenv("XBITS_R3_PACKAGE")
}
