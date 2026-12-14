package suppress

import (
	"path/filepath"
	"reflect"
	"testing"
)

func countAuditEvent(table *Table, name string) int {
	count := 0
	for _, event := range table.AuditEvents() {
		if event.Event == name {
			count++
		}
	}
	return count
}

func reflectActiveEqual(a, b []ActiveEntry) bool {
	return reflect.DeepEqual(a, b)
}

func TestFailOpenMatrixTableAndAuditCounts(t *testing.T) {
	dir := fixtureDir(t)
	vectors := readJSON[failOpenVectors](t, filepath.Join(dir, "fail-open-classification-vectors.json"))
	baseline := sortedActiveFromFixture(vectors.ActiveTableBaseline)
	if len(baseline) != 2 {
		t.Fatalf("expected 2 baseline active entries, got %d", len(baseline))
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
		after := sortedActive(table.ActiveEntries())
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(after, baseline) {
			t.Fatalf("%s business rejection changed baseline active table: before=%+v after=%+v baseline=%+v",
				vector.ID, before, after, baseline)
		}
		if len(after) != len(vectors.ActiveTableBaseline) || table.ActiveCount() != len(vectors.ActiveTableBaseline) {
			t.Fatalf("%s business rejection active count=%d want %d", vector.ID, table.ActiveCount(), len(vectors.ActiveTableBaseline))
		}
		// Exactly one rejected audit event, no fail_open_cleared audit.
		audit := table.AuditEvents()
		if len(audit) != 1 || audit[0].Event != "rejected" {
			t.Fatalf("%s audit=%+v", vector.ID, audit)
		}
		if countAuditEvent(table, "fail_open_cleared") != 0 {
			t.Fatalf("%s business rejection emitted fail_open_cleared", vector.ID)
		}
		if table.Counter(outcome.Counter) != 1 {
			t.Fatalf("%s counter %s=%d", vector.ID, outcome.Counter, table.Counter(outcome.Counter))
		}
	}

	for _, vector := range vectors.SecurityFailures {
		table := NewTable(Options{
			Scope:        Scope{ProbeID: "probe-review-01", Iface: "eth0", Engine: "recorder"},
			MaxEntries:   DefaultMaxExpandedEntries,
			CurrentEpoch: 7,
		})
		seedFromBaseline(t, table, vectors.ActiveTableBaseline)
		if table.ActiveCount() != len(vectors.ActiveTableBaseline) {
			t.Fatalf("%s baseline not seeded", vector.ID)
		}

		outcome := table.ApplySecurityFailure(vector.Event)
		assertExpectedOutcome(t, vector.ID, outcome, vector.Expected)
		if table.ActiveCount() != 0 || len(table.ActiveEntries()) != 0 {
			t.Fatalf("%s security failure did not clear active table: count=%d", vector.ID, table.ActiveCount())
		}
		audit := table.AuditEvents()
		if len(audit) != 1 || audit[0].Event != "fail_open_cleared" {
			t.Fatalf("%s audit=%+v", vector.ID, audit)
		}
		if audit[0].Reason != outcome.AuditReason || audit[0].Reason != vector.Expected["audit_reason"] {
			t.Fatalf("%s audit reason=%q want %v", vector.ID, audit[0].Reason, vector.Expected["audit_reason"])
		}
		if countAuditEvent(table, "rejected") != 0 {
			t.Fatalf("%s security failure wrongly emitted rejected-only audit", vector.ID)
		}
		if outcome.PlatformMustReissue != true || !vector.Expected["platform_must_reissue"].(bool) {
			t.Fatalf("%s must require platform reissue", vector.ID)
		}
		if table.Counter(outcome.Counter) != 1 {
			t.Fatalf("%s counter %s=%d", vector.ID, outcome.Counter, table.Counter(outcome.Counter))
		}
	}
}

func sortedActiveFromFixture(entries []ActiveEntry) []ActiveEntry {
	return sortedActive(entries)
}
