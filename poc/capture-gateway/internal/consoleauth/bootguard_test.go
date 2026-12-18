package consoleauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readDocBytes(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return raw
}

func bootGuardEvents(t *testing.T, dir string) []AuditEvent {
	t.Helper()
	var events []AuditEvent
	for _, event := range readLedgerEvents(t, filepath.Join(dir, RootAuditFileName)) {
		if event.Action == "console.ssh_boot_guard" {
			events = append(events, event)
		}
	}
	return events
}

func dispatchBootGuard(server *HelperServer) Response {
	return server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHBootGuard}, 0)
}

// 1/2: a readable, active-window document whose binding does not match the hash
// must enforce the closed baseline (never open), answer non-OK (the unit exits
// non-zero), audit exactly one binding refusal, and leave both documents
// byte-identical; a rerun behaves the same.
func TestBootGuardMismatchActiveWindowForcesClosed(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	current := commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	mismatchPair(t, vault, current)
	stateBefore := readDocBytes(t, dir, StateFileName)
	hashBefore := readDocBytes(t, dir, AdminHashFileName)
	eventsBefore := len(bootGuardEvents(t, dir))

	for run := 1; run <= 2; run++ {
		host.sshCalls = nil
		host.locks = 0
		response := dispatchBootGuard(server)
		if response.OK {
			t.Fatalf("run %d: a binding mismatch must answer non-OK so the unit exits non-zero", run)
		}
		if response.Code != CodeAdminHashBindingMismatch {
			t.Fatalf("run %d: code = %q, want %q", run, response.Code, CodeAdminHashBindingMismatch)
		}
		for _, enabled := range host.sshCalls {
			if enabled {
				t.Fatalf("run %d: ApplySSHD(true) must never run on a mismatched pair: %v", run, host.sshCalls)
			}
		}
		if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
			t.Fatalf("run %d: the closed baseline must be applied exactly once: %v", run, host.sshCalls)
		}
		if host.locks != 1 {
			t.Fatalf("run %d: root must be locked exactly once: %d", run, host.locks)
		}
	}

	events := bootGuardEvents(t, dir)
	if len(events)-eventsBefore != 2 {
		t.Fatalf("each run must audit exactly one boot-guard event: before=%d after=%d", eventsBefore, len(events))
	}
	for _, event := range events[eventsBefore:] {
		if event.Outcome != "failed" {
			t.Fatalf("mismatch audit outcome = %q, want failed", event.Outcome)
		}
		if event.Details["trigger"] != "binding_mismatch" ||
			event.Details["reason_code"] != CodeAdminHashBindingMismatch ||
			event.Details["window"] != "closed" ||
			event.Details["root_locked"] != true {
			t.Fatalf("mismatch audit details = %+v", event.Details)
		}
	}
	if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) ||
		string(hashBefore) != string(readDocBytes(t, dir, AdminHashFileName)) {
		t.Fatal("a mismatched boot guard must not write or repair either document")
	}
}

// 3: the mismatch path must not settle the pending bootstrap token and must not
// touch the pending flag.
func TestBootGuardMismatchDoesNotSettleToken(t *testing.T) {
	server, vault, _, dir := newTestServer(t)
	seedAccount(t, vault, server)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a committed first change whose token settle is still owed.
	state.Account.Commissioned = true
	state.Account.MustChange = false
	state.Account.TokenSettlePending = true
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	current := DefaultPassword
	mismatchPair(t, vault, current)
	stateBefore := readDocBytes(t, dir, StateFileName)

	if response := dispatchBootGuard(server); response.OK || response.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("mismatch must fail closed: %+v", response)
	}
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil {
		t.Fatalf("load bootstrap token: %v", err)
	}
	if doc.Used {
		t.Fatal("the boot guard must never settle/consume the bootstrap token")
	}
	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !after.Account.TokenSettlePending {
		t.Fatal("the boot guard must not clear or rewrite TokenSettlePending")
	}
	if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) {
		t.Fatal("the mismatch path must not write state")
	}
}

// 4: a current-schema document whose binding is missing, empty or malformed is
// not proof: closed baseline with the generic state code.
func TestBootGuardUnboundDocumentForcesClosed(t *testing.T) {
	cases := []struct {
		name  string
		value *string
	}{
		{"missing", nil},
		{"empty", bootGuardStringPtr("")},
		{"short", bootGuardStringPtr("abc")},
		{"not hex", bootGuardStringPtr("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			server, vault, host, dir := newTestServer(t)
			_ = commissionAccount(t, vault, host)
			state, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			state.Account.AdminHashSHA256 = testCase.value
			if err := vault.Store.SaveState(state); err != nil {
				t.Fatal(err)
			}
			setSSHWindow(t, vault, true, time.Hour)
			stateBefore := readDocBytes(t, dir, StateFileName)

			response := dispatchBootGuard(server)
			if response.OK || response.Code != CodeState {
				t.Fatalf("unbound document must fail closed with the state code: %+v", response)
			}
			if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
				t.Fatalf("closed baseline = %v", host.sshCalls)
			}
			events := bootGuardEvents(t, dir)
			if len(events) != 1 || events[0].Details["reason_code"] != CodeState {
				t.Fatalf("unbound audit = %+v", events)
			}
			if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) {
				t.Fatal("an unbound document must not be migrated/repaired by the boot guard")
			}
		})
	}
}

// 5: a legacy (schema 1, no binding) document with an active window is not
// proof: closed, without a migration write.
func TestBootGuardLegacyDocumentForcesClosed(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	state.SchemaVersion = AccountSchemaVersionLegacy
	state.Account.AdminHashSHA256 = nil
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	stateBefore := readDocBytes(t, dir, StateFileName)

	response := dispatchBootGuard(server)
	if response.OK || response.Code != CodeState {
		t.Fatalf("legacy document must fail closed: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("closed baseline = %v", host.sshCalls)
	}
	if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) {
		t.Fatal("the boot guard must not migrate a legacy document into an open window")
	}
}

// 6: an unreadable state closes and answers non-OK.
func TestBootGuardUnreadableStateForcesClosed(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	response := dispatchBootGuard(server)
	if response.OK || response.Code != CodeState {
		t.Fatalf("unreadable state must fail closed: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("closed baseline = %v", host.sshCalls)
	}
	events := bootGuardEvents(t, dir)
	if len(events) != 1 || events[0].Details["trigger"] != "state_unreadable" {
		t.Fatalf("unreadable audit = %+v", events)
	}
}

// 7: the positive path — a proven pair with an active, non-rolled-back window is
// enforced open exactly once.
func TestBootGuardConsistentActiveWindowOpens(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	if response := dispatchBootGuard(server); !response.OK {
		t.Fatalf("active proven window: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != true {
		t.Fatalf("ApplySSHD calls = %v, want one true", host.sshCalls)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.SSH.Enabled || state.SSH.ExpiresAt == nil {
		t.Fatalf("the recorded window must be preserved: %+v", state.SSH)
	}
	requireBindingMatches(t, vault)
}

// 8: a proven pair with an expired window closes and persists the closed
// SSH fields while keeping the binding.
func TestBootGuardConsistentExpiredWindowCloses(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	setSSHWindow(t, vault, false, -time.Minute)
	if response := dispatchBootGuard(server); !response.OK {
		t.Fatalf("expired proven window: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("ApplySSHD calls = %v", host.sshCalls)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.Enabled || state.SSH.ExpiresAt != nil {
		t.Fatalf("the expired window must be closed on disk: %+v", state.SSH)
	}
	requireBindingMatches(t, vault)
}

// 9: a proven pair with a pending transition closes and clears the pending
// flags.
func TestBootGuardConsistentPendingCloses(t *testing.T) {
	for _, enable := range []bool{true, false} {
		t.Run(map[bool]string{true: "enable_pending", false: "disable_pending"}[enable], func(t *testing.T) {
			server, vault, host, _ := newTestServer(t)
			_ = commissionAccount(t, vault, host)
			setSSHWindow(t, vault, true, time.Hour)
			state, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			state.SSH.EnablePending = enable
			state.SSH.DisablePending = !enable
			if err := vault.Store.SaveState(state); err != nil {
				t.Fatal(err)
			}
			if response := dispatchBootGuard(server); !response.OK {
				t.Fatalf("pending proven pair: %+v", response)
			}
			if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
				t.Fatalf("pending must close, calls = %v", host.sshCalls)
			}
			closed, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			if closed.SSH.Pending() || closed.SSH.Enabled {
				t.Fatalf("pending state must be settled closed: %+v", closed.SSH)
			}
			requireBindingMatches(t, vault)
		})
	}
}

// 10: a window whose OpenedAt is in the future by more than 5 minutes is a
// clock rollback and closes.
func TestBootGuardClockRollbackCloses(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	opened := time.Now().UTC().Add(10 * time.Minute)
	expires := opened.Add(time.Hour)
	state.SSH = SSHMaintenanceState{Enabled: true, OpenedAt: &opened, ExpiresAt: &expires, OpenedBy: "admin"}
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if response := dispatchBootGuard(server); !response.OK {
		t.Fatalf("clock rollback: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("clock rollback must close, calls = %v", host.sshCalls)
	}
	closed, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if closed.SSH.Enabled {
		t.Fatalf("clock-rolled-back window must be closed on disk: %+v", closed.SSH)
	}
	requireBindingMatches(t, vault)
}

// 11: when the closed baseline cannot be applied, root is still locked, the
// answer is non-OK and the failure is audited.
func TestBootGuardCloseFailureIsNonZeroAndLocksRoot(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	current := commissionAccount(t, vault, host)
	mismatchPair(t, vault, current)
	host.failApply = errors.New("sshd drop-in write failed")
	response := dispatchBootGuard(server)
	if response.OK || response.Code != CodeSSH {
		t.Fatalf("a failed close must answer non-OK with the ssh code: %+v", response)
	}
	if host.locks == 0 {
		t.Fatal("root must still be locked when the drop-in write fails")
	}
	events := bootGuardEvents(t, dir)
	if len(events) != 1 || events[0].Outcome != "failed" ||
		events[0].Details["window"] != "close_failed" || events[0].Details["reason_code"] != CodeSSH {
		t.Fatalf("close-failure audit = %+v", events)
	}
}

func bootGuardStringPtr(value string) *string { return &value }

// A fresh-appliance (uninitialized) document must not carry a recorded window:
// that would open sshd for an account with no credential. It fails closed, never
// opens, never writes state and audits state_inconsistent.
func TestBootGuardUninitialisedDocumentWithWindowForcesClosed(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	now := time.Now().UTC()
	opened := now
	expires := now.Add(time.Hour)
	state := ConsoleState{
		SchemaVersion: AccountSchemaVersion,
		SSH:           SSHMaintenanceState{Enabled: true, OpenedAt: &opened, ExpiresAt: &expires, OpenedBy: "admin"},
	}
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	stateBefore := readDocBytes(t, dir, StateFileName)

	response := dispatchBootGuard(server)
	if response.OK || response.Code != CodeState {
		t.Fatalf("an uninitialised document with a window must fail closed: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("ApplySSHD calls = %v, want exactly one false (never true)", host.sshCalls)
	}
	if host.locks != 1 {
		t.Fatalf("root must be locked exactly once: %d", host.locks)
	}
	if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) {
		t.Fatal("the failure path must not write state")
	}
	if _, err := os.Stat(filepath.Join(dir, AdminHashFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the uninitialised path must not create admin.pbkdf2: %v", err)
	}
	events := bootGuardEvents(t, dir)
	if len(events) != 1 || events[0].Outcome != "failed" ||
		events[0].Details["trigger"] != "state_inconsistent" ||
		events[0].Details["reason_code"] != CodeState ||
		events[0].Details["window"] != "closed" {
		t.Fatalf("uninitialised-with-window audit = %+v", events)
	}
}

// An uninitialised document without a window is the normal fresh baseline: the
// guard enforces closed and exits 0 without evaluating or writing the window.
func TestBootGuardUninitialisedDocumentWithoutWindowClosesOnly(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	if err := vault.Store.SaveState(ConsoleState{SchemaVersion: AccountSchemaVersion}); err != nil {
		t.Fatal(err)
	}
	stateBefore := readDocBytes(t, dir, StateFileName)

	response := dispatchBootGuard(server)
	if !response.OK {
		t.Fatalf("the empty fresh baseline must exit 0 with the closed baseline: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false {
		t.Fatalf("ApplySSHD calls = %v, want exactly one false", host.sshCalls)
	}
	if host.locks != 1 {
		t.Fatalf("root must be locked exactly once: %d", host.locks)
	}
	if string(stateBefore) != string(readDocBytes(t, dir, StateFileName)) {
		t.Fatal("the closed-only path must not write state")
	}
	events := bootGuardEvents(t, dir)
	if len(events) != 1 || events[0].Outcome != "succeeded" ||
		events[0].Details["window"] != "closed" {
		t.Fatalf("uninitialised-without-window audit = %+v", events)
	}
}
