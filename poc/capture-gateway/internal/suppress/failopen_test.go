package suppress

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

type failOpenVectors struct {
	ActiveTableBaseline []ActiveEntry `json:"active_table_baseline"`
	BusinessRejections  []struct {
		ID       string         `json:"id"`
		Event    string         `json:"event"`
		Expected map[string]any `json:"expected"`
	} `json:"business_rejections"`
	SecurityFailures []struct {
		ID       string         `json:"id"`
		Event    string         `json:"event"`
		Expected map[string]any `json:"expected"`
	} `json:"security_failures"`
}

func seedFromBaseline(t *testing.T, table *Table, baseline []ActiveEntry) {
	t.Helper()
	entries := make([]Entry, 0, len(baseline))
	for _, active := range baseline {
		entries = append(entries, Entry{
			SuppressionID:   active.SuppressionID,
			Unit:            active.Unit,
			SID:             active.SID,
			Rev:             active.Rev,
			RuleGroupID:     active.RuleGroupID,
			RuleGroupSHA256: active.RuleGroupSHA256,
			Tuple:           active.Tuple,
			State:           active.State,
		})
	}
	if err := table.SeedActive(entries); err != nil {
		t.Fatalf("seed active table: %v", err)
	}
}

func sortedActive(entries []ActiveEntry) []ActiveEntry {
	copied := append([]ActiveEntry(nil), entries...)
	sort.Slice(copied, func(i, j int) bool {
		if copied[i].SuppressionID != copied[j].SuppressionID {
			return copied[i].SuppressionID < copied[j].SuppressionID
		}
		if copied[i].SID != copied[j].SID {
			return copied[i].SID < copied[j].SID
		}
		return copied[i].Rev < copied[j].Rev
	})
	return copied
}

func assertExpectedOutcome(t *testing.T, id string, outcome Outcome, expected map[string]any) {
	t.Helper()
	for key, raw := range expected {
		switch key {
		case "category":
			if outcome.Category != raw.(string) {
				t.Fatalf("%s category: got %q want %q", id, outcome.Category, raw)
			}
		case "table_state":
			if outcome.TableState != raw.(string) {
				t.Fatalf("%s table_state: got %q want %q", id, outcome.TableState, raw)
			}
		case "existing_active_preserved":
			if outcome.ExistingActivePreserved != raw.(bool) {
				t.Fatalf("%s existing_active_preserved: got %v want %v", id, outcome.ExistingActivePreserved, raw)
			}
		case "audit_event":
			if outcome.AuditEvent != raw.(string) {
				t.Fatalf("%s audit_event: got %q want %q", id, outcome.AuditEvent, raw)
			}
		case "audit_reason":
			if outcome.AuditReason != raw.(string) {
				t.Fatalf("%s audit_reason: got %q want %q", id, outcome.AuditReason, raw)
			}
		case "outcome_code":
			if outcome.OutcomeCode != raw.(string) {
				t.Fatalf("%s outcome_code: got %q want %q", id, outcome.OutcomeCode, raw)
			}
		case "counter":
			if outcome.Counter != raw.(string) {
				t.Fatalf("%s counter: got %q want %q", id, outcome.Counter, raw)
			}
		case "http_status":
			if float64(outcome.HTTPStatus) != raw.(float64) {
				t.Fatalf("%s http_status: got %d want %v", id, outcome.HTTPStatus, raw)
			}
		case "platform_must_reissue":
			if outcome.PlatformMustReissue != raw.(bool) {
				t.Fatalf("%s platform_must_reissue: got %v want %v", id, outcome.PlatformMustReissue, raw)
			}
		default:
			t.Fatalf("%s: unexpected expected key %q", id, key)
		}
	}
}

func TestFailOpenBinaryClassificationVectors(t *testing.T) {
	dir := fixtureDir(t)
	vectors := readJSON[failOpenVectors](t, filepath.Join(dir, "fail-open-classification-vectors.json"))
	if len(vectors.BusinessRejections) == 0 || len(vectors.SecurityFailures) == 0 || len(vectors.ActiveTableBaseline) == 0 {
		t.Fatalf("fail-open fixture is incomplete")
	}

	for _, vector := range vectors.BusinessRejections {
		table := NewTable(Options{
			Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
			MaxEntries:   DefaultMaxExpandedEntries,
			CurrentEpoch: 7,
		})
		seedFromBaseline(t, table, vectors.ActiveTableBaseline)
		before := sortedActive(table.ActiveEntries())

		outcome := table.ApplyBusinessRejection(vector.Event)
		assertExpectedOutcome(t, vector.ID, outcome, vector.Expected)
		if outcome.Category != CategoryBusinessRejection {
			t.Fatalf("%s must classify as business rejection", vector.ID)
		}
		after := sortedActive(table.ActiveEntries())
		if !reflect.DeepEqual(before, after) || len(after) != len(vectors.ActiveTableBaseline) {
			t.Fatalf("%s changed active table: before=%+v after=%+v", vector.ID, before, after)
		}
		audit := table.AuditEvents()
		if len(audit) != 1 || audit[0].Event != "rejected" {
			t.Fatalf("%s audit mismatch: %+v", vector.ID, audit)
		}
		if table.Counter(outcome.Counter) != 1 {
			t.Fatalf("%s counter %s = %d", vector.ID, outcome.Counter, table.Counter(outcome.Counter))
		}
	}

	for _, vector := range vectors.SecurityFailures {
		table := NewTable(Options{
			Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
			MaxEntries:   DefaultMaxExpandedEntries,
			CurrentEpoch: 7,
		})
		seedFromBaseline(t, table, vectors.ActiveTableBaseline)
		if table.ActiveCount() == 0 {
			t.Fatalf("%s baseline should be non-empty", vector.ID)
		}

		outcome := table.ApplySecurityFailure(vector.Event)
		assertExpectedOutcome(t, vector.ID, outcome, vector.Expected)
		if outcome.Category != CategorySecurityFailure {
			t.Fatalf("%s must classify as control-plane security failure", vector.ID)
		}
		if table.ActiveCount() != 0 || len(table.ActiveEntries()) != 0 {
			t.Fatalf("%s did not clear active table", vector.ID)
		}
		audit := table.AuditEvents()
		if len(audit) != 1 || audit[0].Event != "fail_open_cleared" {
			t.Fatalf("%s audit mismatch: %+v", vector.ID, audit)
		}
		if audit[0].Reason != outcome.AuditReason {
			t.Fatalf("%s audit reason %q != %q", vector.ID, audit[0].Reason, outcome.AuditReason)
		}
		if !outcome.PlatformMustReissue {
			t.Fatalf("%s must require platform reissue", vector.ID)
		}
		if table.Counter(outcome.Counter) != 1 {
			t.Fatalf("%s counter %s = %d", vector.ID, outcome.Counter, table.Counter(outcome.Counter))
		}
	}
}

func TestSecurityFailureAliasesClearTable(t *testing.T) {
	table := NewTable(Options{Scope: Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"}, CurrentEpoch: 7})
	if err := table.SeedActive([]Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222",
		Unit:          UnitRuleTuple,
		SID:           2100101,
		Rev:           1,
		Tuple:         Tuple{SrcIP: "10.0.0.10", SrcPort: NullablePort{Set: true, Value: 54321}, DstIP: "10.0.0.20", DstPort: NullablePort{Set: true, Value: 443}, Protocol: ProtoTCP},
		State:         "active",
	}}); err != nil {
		t.Fatal(err)
	}
	outcome := table.ApplyControlDisconnect()
	if outcome.AuditReason != "control_disconnect" || table.ActiveCount() != 0 {
		t.Fatalf("control disconnect outcome=%+v active=%d", outcome, table.ActiveCount())
	}
	if table.Counter("control_disconnect_total") != 1 {
		t.Fatalf("control_disconnect_total mismatch")
	}
}
