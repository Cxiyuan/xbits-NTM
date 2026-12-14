package suppress

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type commandsVectors struct {
	PositiveCommands []struct {
		File      string `json:"file"`
		Op        string `json:"op"`
		Epoch     int64  `json:"epoch"`
		Seq       int64  `json:"seq"`
		RequestID string `json:"request_id"`
		Expect    string `json:"expect"`
	} `json:"positive_commands"`
}

type reviewManifest struct {
	Cases []reviewCase `json:"cases"`
}

type reviewCase struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	File         string `json:"file"`
	Schema       string `json:"schema"`
	ExpectedCode string `json:"expected_code"`
	State        struct {
		CurrentEpoch    int64                `json:"current_epoch"`
		LastAppliedSeq  int64                `json:"last_applied_seq"`
		MaxEntries      int                  `json:"max_entries"`
		ActiveEntries   int                  `json:"active_entries"`
		AppliedRequests []AppliedStateRecord `json:"applied_requests"`
	} `json:"state"`
}

func testNow() time.Time {
	return time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
}

func TestCommandsVectorsPositiveSequence(t *testing.T) {
	dir := fixtureDir(t)
	vectors := readJSON[commandsVectors](t, filepath.Join(dir, "commands-vectors.json"))
	table := newTestTable(t, dir, DefaultMaxExpandedEntries, 7)
	state := readJSON[ReplayState](t, filepath.Join(dir, "s1-review-state.json"))

	appliedDigests := map[string]string{}
	for _, positive := range vectors.PositiveCommands {
		raw := readBytes(t, filepath.Join(dir, positive.File))
		ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
		if ack.Epoch != positive.Epoch || ack.Seq != positive.Seq {
			t.Fatalf("%s epoch/seq: got %d/%d want %d/%d", positive.File, ack.Epoch, ack.Seq, positive.Epoch, positive.Seq)
		}
		if ack.RequestID != positive.RequestID {
			t.Fatalf("%s request_id: got %q want %q", positive.File, ack.RequestID, positive.RequestID)
		}
		switch positive.Expect {
		case "SUP_APPLIED":
			if ack.Disposition != "applied" || ack.OutcomeCode != "SUP_APPLIED" {
				t.Fatalf("%s ack=%+v", positive.File, ack)
			}
			cmd, err := ParseCommand(raw)
			if err != nil {
				t.Fatalf("%s parse: %v", positive.File, err)
			}
			appliedDigests[cmd.RequestID] = cmd.DigestSHA256
		case "SUP_DUPLICATE_ACK":
			if ack.Disposition != "duplicate" || ack.OutcomeCode != "SUP_DUPLICATE_ACK" {
				t.Fatalf("%s ack=%+v", positive.File, ack)
			}
		case "SUP_RELEASED":
			if ack.Disposition != "released" || ack.OutcomeCode != "SUP_RELEASED" {
				t.Fatalf("%s ack=%+v", positive.File, ack)
			}
			cmd, _ := ParseCommand(raw)
			appliedDigests[cmd.RequestID] = cmd.DigestSHA256
		case "SUP_RESUMED":
			if ack.Disposition != "resumed" || ack.OutcomeCode != "SUP_RESUMED" {
				t.Fatalf("%s ack=%+v", positive.File, ack)
			}
			cmd, _ := ParseCommand(raw)
			appliedDigests[cmd.RequestID] = cmd.DigestSHA256
		default:
			t.Fatalf("%s unexpected expect %q", positive.File, positive.Expect)
		}
		if ack.Disposition != "duplicate" && ack.AuditReceipt == "" {
			t.Fatalf("%s missing audit_receipt", positive.File)
		}
		if ack.Disposition != "duplicate" && ack.RejectionReason != nil {
			t.Fatalf("%s unexpected rejection_reason", positive.File)
		}
	}

	if table.ReplayGuard().LastAppliedSeq() != state.LastAppliedSeq {
		t.Fatalf("last_applied_seq: got %d want %d", table.ReplayGuard().LastAppliedSeq(), state.LastAppliedSeq)
	}
	if table.ActiveCount() != state.ActiveEntries || table.ActiveCount() != 0 {
		t.Fatalf("active_entries: got %d want %d", table.ActiveCount(), state.ActiveEntries)
	}
	if len(state.AppliedRequests) != len(appliedDigests) {
		t.Fatalf("applied request count: got %d want %d", len(appliedDigests), len(state.AppliedRequests))
	}
	for _, record := range state.AppliedRequests {
		got, ok := appliedDigests[record.RequestID]
		if !ok {
			t.Fatalf("missing applied digest for %s", record.RequestID)
		}
		if got != record.DigestSHA256 {
			t.Fatalf("digest %s: got %s want %s", record.RequestID, got, record.DigestSHA256)
		}
	}

	// Duplicate retry must not add state audit events.
	auditCounts := map[string]int{}
	for _, event := range table.AuditEvents() {
		auditCounts[event.Event]++
	}
	if auditCounts["applied"] != 2 || auditCounts["released"] != 1 || auditCounts["resumed"] != 1 {
		t.Fatalf("unexpected audit counts: %+v", auditCounts)
	}
	if len(table.AuditEvents()) != 4 {
		t.Fatalf("duplicate retry added audit event: %+v", table.AuditEvents())
	}
	if table.Counter("duplicate_ack") != 1 {
		t.Fatalf("duplicate_ack counter=%d", table.Counter("duplicate_ack"))
	}
}

func TestSimulatorNegativeExamples(t *testing.T) {
	dir := fixtureDir(t)
	failOpen := readJSON[failOpenVectors](t, filepath.Join(dir, "fail-open-classification-vectors.json"))

	cases := []struct {
		file          string
		security      bool
		reason        string
		outcomePrefix string
	}{
		{file: "business-reject-bad-ttl.json", security: false},
		{file: "business-reject-protected-rule.json", security: false, outcomePrefix: "SUP_PROTECTED_RULE"},
		{file: "security-fail-bad-signature.json", security: true, reason: "signature_invalid"},
		{file: "security-fail-stale-epoch.json", security: true, reason: "epoch_mismatch", outcomePrefix: "SUP_EPOCH_MISMATCH"},
		{file: "security-fail-replayed-seq.json", security: true, reason: "seq_replay", outcomePrefix: "SUP_SEQ_REPLAY"},
	}

	for _, tc := range cases {
		table := newTestTable(t, dir, DefaultMaxExpandedEntries, 7)
		seedFromBaseline(t, table, failOpen.ActiveTableBaseline)
		// Seed a pre-existing applied request state for seq/epoch replay cases.
		if tc.file == "security-fail-replayed-seq.json" {
			state := readJSON[ReplayState](t, filepath.Join(dir, "s1-review-state.json"))
			table.ReplayGuard().LoadAppliedState(7, state.LastAppliedSeq, state.AppliedRequests)
		} else {
			table.ReplayGuard().LoadAppliedState(7, 100, nil)
		}
		before := sortedActive(table.ActiveEntries())
		raw := readBytes(t, filepath.Join(dir, "simulator", tc.file))
		ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
		if ack.Disposition != "rejected" {
			t.Fatalf("%s disposition=%q", tc.file, ack.Disposition)
		}
		if tc.outcomePrefix != "" && ack.OutcomeCode != tc.outcomePrefix {
			t.Fatalf("%s outcome=%q want %q", tc.file, ack.OutcomeCode, tc.outcomePrefix)
		}
		if tc.outcomePrefix == "" && !tc.security && tc.file == "business-reject-bad-ttl.json" {
			if ack.OutcomeCode != "SUP_TTL_WINDOW_MISMATCH" {
				t.Fatalf("%s outcome=%q", tc.file, ack.OutcomeCode)
			}
		}
		if tc.security {
			if table.ActiveCount() != 0 {
				t.Fatalf("%s did not clear table", tc.file)
			}
			audit := table.AuditEvents()
			if len(audit) == 0 || audit[len(audit)-1].Event != "fail_open_cleared" || audit[len(audit)-1].Reason != tc.reason {
				t.Fatalf("%s audit=%+v", tc.file, audit)
			}
		} else {
			after := sortedActive(table.ActiveEntries())
			if !reflect.DeepEqual(before, after) {
				t.Fatalf("%s business rejection changed active table", tc.file)
			}
			audit := table.AuditEvents()
			if len(audit) == 0 || audit[len(audit)-1].Event != "rejected" {
				t.Fatalf("%s audit=%+v", tc.file, audit)
			}
		}
		_ = tc.outcomePrefix
	}
}

func TestReviewPackageSuppressFixtures(t *testing.T) {
	dir := fixtureDir(t)
	review := reviewDir(t)
	manifest := readJSON[reviewManifest](t, filepath.Join(review, "fixtures", "negative", "manifest.json"))
	failOpen := readJSON[failOpenVectors](t, filepath.Join(dir, "fail-open-classification-vectors.json"))

	for _, testCase := range manifest.Cases {
		if testCase.Schema != "xbits.suppress.v1.schema.json" {
			continue
		}
		filePath := filepath.Join(review, filepath.FromSlash(testCase.File))
		raw := readBytes(t, filePath)
		switch testCase.Kind {
		case "schema":
			if _, err := ParseCommand(raw); err == nil {
				t.Fatalf("%s (%s) unexpectedly parsed/validated", testCase.ID, testCase.File)
			}
		case "semantic":
			maxEntries := testCase.State.MaxEntries
			if maxEntries <= 0 {
				maxEntries = DefaultMaxExpandedEntries
			}
			activeToSeed := testCase.State.ActiveEntries
			if activeToSeed >= maxEntries {
				// Keep the test bounded: model a full table with one slot.
				maxEntries = 1
				activeToSeed = 1
			}
			table := newTestTable(t, dir, maxEntries, testCase.State.CurrentEpoch)
			if activeToSeed > 0 {
				baseline := failOpen.ActiveTableBaseline[:min(activeToSeed, len(failOpen.ActiveTableBaseline))]
				seedFromBaseline(t, table, baseline)
				for len(table.ActiveEntries()) < activeToSeed {
					count := len(table.ActiveEntries())
					if err := table.SeedActive([]Entry{{
						SuppressionID: "00000000-0000-4000-8000-000000000001",
						Unit:          UnitRuleTuple,
						SID:           uint32(9000000 + count),
						Rev:           1,
						Tuple:         Tuple{SrcIP: "10.0.0.99", SrcPort: NullablePort{Set: true, Value: 1}, DstIP: "10.0.0.99", DstPort: NullablePort{Set: true, Value: 2}, Protocol: ProtoTCP},
						State:         "active",
					}}); err != nil {
						t.Fatal(err)
					}
				}
			}
			table.ReplayGuard().LoadAppliedState(testCase.State.CurrentEpoch, testCase.State.LastAppliedSeq, testCase.State.AppliedRequests)
			before := sortedActive(table.ActiveEntries())
			ack := table.ProcessCommand(raw, ProcessOptions{Now: testNow(), MonoNow: 0})
			if ack.Disposition != "rejected" {
				t.Fatalf("%s (%s) disposition=%q outcome=%q", testCase.ID, testCase.File, ack.Disposition, ack.OutcomeCode)
			}
			if testCase.ExpectedCode != "" && ack.OutcomeCode != testCase.ExpectedCode {
				t.Fatalf("%s (%s) outcome=%q want %q", testCase.ID, testCase.File, ack.OutcomeCode, testCase.ExpectedCode)
			}
			security := testCase.ExpectedCode == "SUP_EPOCH_MISMATCH" || testCase.ExpectedCode == "SUP_SEQ_REPLAY"
			if security {
				if table.ActiveCount() != 0 {
					t.Fatalf("%s (%s) should clear table", testCase.ID, testCase.File)
				}
				audit := table.AuditEvents()
				if len(audit) == 0 || audit[len(audit)-1].Event != "fail_open_cleared" {
					t.Fatalf("%s (%s) missing fail_open_cleared: %+v", testCase.ID, testCase.File, audit)
				}
			} else {
				after := sortedActive(table.ActiveEntries())
				if !reflect.DeepEqual(before, after) {
					t.Fatalf("%s (%s) business rejection changed table", testCase.ID, testCase.File)
				}
			}
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
