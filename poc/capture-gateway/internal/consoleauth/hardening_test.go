package consoleauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- Blocker 1: an audit failure aborts the privileged action -------------

func TestAuditFailureRefusesCredentialAndPrivilegedVerbs(t *testing.T) {
	vault, host, dir := newTestVault(t)
	// A no-op ledger is what production must never use: every audited verb has
	// to fail closed instead of only reaching journald.
	server := NewHelperServer(vault, host, NewNopLedger())
	console := filepath.Join(dir, "console.out")
	if err := os.WriteFile(console, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	server.ConsolePath = console
	if _, err := vault.Seed(PrincipalAdminID, DefaultPassword, "iso-firstboot", nil); err != nil {
		t.Fatalf("seed: %v", err)
	}
	verify := Request{Version: 1, Verb: VerbAuthVerify, Payload: mustJSON(VerifyPayload{Username: PrincipalAdminID, Password: DefaultPassword})}
	if response := server.dispatch(context.Background(), verify, 1000); response.OK || response.Code != CodeState {
		t.Fatalf("an unrecordable login must be refused, got %+v", response)
	}
	enable := Request{Version: 1, Verb: VerbSSHEnable, Payload: mustJSON(SSHEnablePayload{AdminPassword: DefaultPassword})}
	if response := server.dispatch(context.Background(), enable, 1000); response.OK {
		t.Fatalf("an unrecordable ssh-enable must be refused, got %+v", response)
	}
	if len(host.rotations) != 0 || len(host.sshCalls) != 0 {
		t.Fatalf("no privileged action may run without a record: rotations=%v sshd=%v", host.rotations, host.sshCalls)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.EnablePending || state.SSH.Enabled {
		t.Fatalf("a refused open must leave the window closed: %+v", state.SSH)
	}
}

func TestHelperServerRefusesMissingLedger(t *testing.T) {
	vault, host, _ := newTestVault(t)
	server := NewHelperServer(vault, host, nil)
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbAuthVerify, Payload: mustJSON(VerifyPayload{Username: PrincipalAdminID, Password: DefaultPassword})}, 1000)
	if response.OK || response.Code != CodeState {
		t.Fatalf("a nil ledger must not be treated as success: %+v", response)
	}
}

// --- Blocker 2: cross-process flock and chain verification ----------------

func TestLedgerChainIsVerifiedAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), RootAuditFileName)
	first, err := NewLedger(path)
	if err != nil {
		t.Fatalf("open first ledger: %v", err)
	}
	defer func() { _ = first.Close() }()
	// A second process-like instance on the same file: each append must re-read
	// the tail under the flock instead of reusing seq=1.
	second, err := NewLedger(path)
	if err != nil {
		t.Fatalf("open second ledger: %v", err)
	}
	defer func() { _ = second.Close() }()
	if _, err := first.Append(AuditEvent{Action: "console.login", Outcome: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Append(AuditEvent{Action: "console.logout", Outcome: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	third, err := NewLedger(path)
	if err != nil {
		t.Fatalf("re-open ledger: %v", err)
	}
	defer func() { _ = third.Close() }()
	if _, err := third.Append(AuditEvent{Action: "console.seed", Outcome: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	seq, last, err := scanLedger(path)
	if err != nil {
		t.Fatalf("chain must verify: %v", err)
	}
	if seq != 3 || last == "" {
		t.Fatalf("seq = %d, want 3", seq)
	}
	if strings.Count(string(raw), "\n") != 3 {
		t.Fatalf("ledger must hold 3 records, got %d", strings.Count(string(raw), "\n"))
	}
}

func TestLedgerRejectsTamperedAndGappedChains(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, RootAuditFileName)
	ledger, err := NewLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"console.login", "console.logout", "console.seed"} {
		if _, err := ledger.Append(AuditEvent{Action: action, Outcome: "succeeded"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = ledger.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	// Tamper: change the outcome of the first record without re-hashing.
	tampered := filepath.Join(dir, "tampered.jsonl")
	if err := os.WriteFile(tampered, []byte(strings.Replace(string(raw), `"outcome":"succeeded"`, `"outcome":"failed"`, 1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if seq, _, err := scanLedger(tampered); err == nil || seq != 0 {
		t.Fatalf("a tampered record must fail verification, got seq=%d err=%v", seq, err)
	}

	// Gap: drop the middle record, so ledger_seq jumps.
	gapped := filepath.Join(dir, "gapped.jsonl")
	if err := os.WriteFile(gapped, []byte(lines[0]+"\n"+lines[2]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scanLedger(gapped); err == nil || !strings.Contains(err.Error(), "sequence break") {
		t.Fatalf("a sequence gap must fail verification, got %v", err)
	}
	if _, err := NewLedger(tampered); err == nil {
		t.Fatal("opening a tampered ledger must fail closed")
	}
}

// --- Blocker 3: ssh-enable intent, crash window and rollback -------------

func TestSSHEnableRollbackFailureStaysPending(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	commission := Request{Version: 1, Verb: VerbChangePassword}
	commission.Payload = mustJSON(ChangePasswordPayload{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: readFallbackToken(t, server), RequestID: "req-commission",
	})
	if response := server.dispatch(context.Background(), commission, 1000); !response.OK {
		t.Fatalf("commission failed: %+v", response)
	}
	// The sshd drop-in is rejected *and* the rollback cannot lock root: the
	// persisted state must stay pending so the reconciler retries the close.
	host.failApply = errors.New("sshd -t rejected the drop-in")
	host.failLock = errors.New("passwd -l root failed")
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHEnable, Payload: mustJSON(SSHEnablePayload{AdminPassword: "correct-horse-battery"})}, 1000)
	if response.OK {
		t.Fatalf("a rejected sshd drop-in must fail: %+v", response)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.Enabled || state.SSH.EnablePending {
		t.Fatalf("the open must not commit: %+v", state.SSH)
	}
	if !state.SSH.DisablePending {
		t.Fatalf("an incomplete rollback must leave disable_pending set: %+v", state.SSH)
	}
	// The next reconcile settles it closed even though the timer moved on.
	host.failLock = nil
	host.failApply = nil
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbOfflineReconcile}, 0); !response.OK {
		t.Fatalf("reconcile must settle the pending close: %+v", response)
	}
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.DisablePending || state.SSH.Enabled {
		t.Fatalf("reconcile must clear the pending close: %+v", state.SSH)
	}
}

func TestInterruptedOpenIsClosedByReconcileAndBootGuard(t *testing.T) {
	for _, verb := range []string{VerbOfflineReconcile, VerbSSHBootGuard} {
		t.Run(verb, func(t *testing.T) {
			server, vault, host, _ := newTestServer(t)
			seedAccount(t, vault, server)
			// Simulate the crash window: ENABLING was persisted, root was
			// created, sshd was reloaded, then the process died before commit.
			state, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			opened := time.Now().UTC().Add(-time.Minute)
			expires := opened.Add(24 * time.Hour)
			state.SSH = SSHMaintenanceState{Enabled: false, EnablePending: true, OpenedAt: &opened, ExpiresAt: &expires, OpenedBy: "admin"}
			if err := vault.Store.SaveState(state); err != nil {
				t.Fatal(err)
			}
			if response := server.dispatch(context.Background(), Request{Version: 1, Verb: verb}, 0); !response.OK {
				t.Fatalf("%s failed: %+v", verb, response)
			}
			if !strings.Contains(strings.Join(hostNames(host.sshCalls), ","), "false") || host.locks == 0 {
				t.Fatalf("%s must close the window and lock root: sshd=%v locks=%d", verb, host.sshCalls, host.locks)
			}
			state, err = vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			if state.SSH.EnablePending || state.SSH.DisablePending || state.SSH.Enabled {
				t.Fatalf("%s must settle the interrupted open closed: %+v", verb, state.SSH)
			}
		})
	}
}

func hostNames(calls []bool) []string {
	names := make([]string, 0, len(calls))
	for _, call := range calls {
		if call {
			names = append(names, "true")
			continue
		}
		names = append(names, "false")
	}
	return names
}

func TestReconcileClosesCorruptStateAndKeepsEpoch(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	seedAccount(t, vault, server)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	state.Account.SessionEpoch = 99
	opened := time.Now().UTC().Add(-2 * time.Hour)
	expires := opened.Add(time.Hour)
	state.SSH = SSHMaintenanceState{Enabled: true, OpenedAt: &opened, ExpiresAt: &expires, OpenedBy: "admin", Revision: 7}
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbOfflineReconcile}, 0); !response.OK {
		t.Fatalf("reconcile: %+v", response)
	}
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	// The reconciler must not write back a pre-lock snapshot.
	if state.Account.SessionEpoch != 99 {
		t.Fatalf("reconcile clobbered session_epoch: %d", state.Account.SessionEpoch)
	}
	if state.SSH.Revision != 8 || state.SSH.Enabled {
		t.Fatalf("reconcile must close and bump once: %+v", state.SSH)
	}

	// Corrupt state: the only safe window is a closed one.
	if err := os.WriteFile(filepath.Join(dir, StateFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	host.locks = 0
	host.sshCalls = nil
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbOfflineReconcile}, 0)
	if response.OK || response.Code != CodeState {
		t.Fatalf("a corrupt state must be reported: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] || host.locks == 0 {
		t.Fatalf("a corrupt state must close the window: sshd=%v locks=%d", host.sshCalls, host.locks)
	}
}

// --- Blocker 5: a swallowed counter write fails closed --------------------

func TestFailedAttemptCounterWriteFailsClosed(t *testing.T) {
	vault, _, dir := newTestVault(t)
	if _, err := vault.Seed(PrincipalAdminID, DefaultPassword, "iso-firstboot", nil); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Block the atomic write by occupying its temp path.
	if err := os.Mkdir(filepath.Join(dir, StateFileName+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := vault.Verify(PrincipalAdminID, "wrong-password")
	if !errors.Is(err, ErrAccountStateUnwritable) {
		t.Fatalf("a failure counter that cannot be persisted must fail closed, got %v", err)
	}
	if result.Match {
		t.Fatal("an unpersisted failure must never match")
	}
	// Repeated attempts (the reported six failures) stay fail-closed, so the
	// default bootstrap password can never be used with lockout silently off.
	for attempt := 0; attempt < 6; attempt++ {
		if _, err := vault.Verify(PrincipalAdminID, DefaultPassword); err == nil {
			t.Fatalf("attempt %d must be refused while the state is unwritable", attempt)
		}
	}
}

func TestStatusHidesAttemptCountersFromGateway(t *testing.T) {
	server, vault, _, _ := newTestServer(t)
	seedAccount(t, vault, server)
	_, _ = vault.Verify(PrincipalAdminID, "wrong-password")
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbStatus}, 1000)
	if !response.OK {
		t.Fatalf("status: %+v", response)
	}
	payload := string(response.Data)
	for _, forbidden := range []string{"failed_attempts", "locked_until"} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("UID 1000 must not see %s: %s", forbidden, payload)
		}
	}
}

// --- Blocker 8: seed/reset deliver before they commit --------------------

func TestSeedDeliveryFailureLeavesNoAccount(t *testing.T) {
	vault, _, _ := newTestVault(t)
	_, err := vault.Seed(PrincipalAdminID, DefaultPassword, "iso-firstboot", func(string) error {
		return errors.New("console is not an active tty")
	})
	if err == nil {
		t.Fatal("a failed delivery must fail the seed")
	}
	if _, loadErr := vault.Store.LoadPassword(); !errors.Is(loadErr, ErrNotInitialized) {
		t.Fatalf("no account may exist after a failed delivery: %v", loadErr)
	}
	if _, loadErr := vault.Store.LoadBootstrapToken(); !errors.Is(loadErr, ErrNotInitialized) {
		t.Fatalf("no token document may exist after a failed delivery: %v", loadErr)
	}
	// A retry is a clean first seed, so nothing is stranded.
	if _, err := vault.Seed(PrincipalAdminID, DefaultPassword, "iso-firstboot", nil); err != nil {
		t.Fatalf("retry must succeed: %v", err)
	}
}

func TestAuthResetReturnsToUncommissionedWithFreshToken(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	firstToken := seedAccount(t, vault, server)
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: firstToken, RequestID: "req-1",
	}, host); err != nil {
		t.Fatalf("commission: %v", err)
	}
	var delivered string
	status, err := vault.ResetPassword(PrincipalAdminID, "reset-bootstrap-password", func(token string) error {
		delivered = token
		return nil
	})
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if status.Commissioned || !status.MustChange {
		t.Fatalf("a reset must return to UNCOMMISSIONED: %+v", status)
	}
	if delivered == "" || delivered == firstToken {
		t.Fatal("a reset must issue a fresh one-time token")
	}
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil || doc.Used || !doc.Active(time.Now().UTC()) {
		t.Fatalf("the new token must be unused and active: %+v err=%v", doc, err)
	}
	// The old token is gone: it was replaced, not reused.
	if constantTimeHashEqual(doc.TokenHash, HashToken(firstToken)) {
		t.Fatal("the reset must replace the previous token hash")
	}
	// A reset with an unconfirmed delivery keeps the account untouched.
	if _, err := vault.ResetPassword(PrincipalAdminID, "another-reset-password", func(string) error {
		return errors.New("no tty")
	}); err == nil {
		t.Fatal("a failed delivery must abort the reset")
	}
	if result, err := vault.Verify(PrincipalAdminID, "reset-bootstrap-password"); err != nil || !result.Match {
		t.Fatalf("the committed reset password must still work: %+v err=%v", result, err)
	}
}

func TestAuthResetVerbDeliversBeforeCommit(t *testing.T) {
	server, vault, _, _ := newTestServer(t)
	seedAccount(t, vault, server)
	before, err := os.ReadFile(server.ConsolePath)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustJSON(SeedPayload{Principal: PrincipalAdminID, Password: "reset-bootstrap-password", Source: "offline"})
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbAuthReset, Payload: raw}, 0); !response.OK {
		t.Fatalf("auth-reset: %+v", response)
	}
	after, err := os.ReadFile(server.ConsolePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) <= len(before) {
		t.Fatal("auth-reset must deliver a new one-time token to the console")
	}
	var status AccountStatus
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbStatus}, 0)
	if !response.OK {
		t.Fatalf("status: %+v", response)
	}
	if err := json.Unmarshal(response.Data, &status); err != nil {
		t.Fatal(err)
	}
	if status.Commissioned {
		t.Fatal("auth-reset must leave the account UNCOMMISSIONED")
	}
}

// --- B-1: dedicated error codes for form errors --------------------------

func TestChangePasswordInvalidCurrentPasswordCode(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	raw := mustJSON(ChangePasswordPayload{Username: PrincipalAdminID, CurrentPassword: "wrong-current-password", NewPassword: "another-strong-password"})
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbChangePassword, Payload: raw}, 1000)
	if response.OK || response.Code != CodeInvalidCurrentPassword {
		t.Fatalf("wrong current password must use the dedicated code: %+v", response)
	}
	mapped := ErrorFromResponse(response)
	if mapped.Status != http.StatusUnauthorized || mapped.Code != "invalid_current_password" {
		t.Fatalf("mapped error = %+v", mapped)
	}
	// A missing bootstrap token is the same form error, never a dead session.
	raw = mustJSON(ChangePasswordPayload{Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "another-strong-password"})
	response = server.dispatch(context.Background(), Request{Version: 1, Verb: VerbChangePassword, Payload: raw}, 1000)
	if response.Code != CodeInvalidCurrentPassword {
		t.Fatalf("missing token must use the dedicated code: %+v", response)
	}
	if len(host.rotations) != 0 {
		t.Fatalf("a rejected change must not touch root: %v", host.rotations)
	}
}

func TestSSHEnableInvalidAdminPasswordCode(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	commission := Request{Version: 1, Verb: VerbChangePassword}
	commission.Payload = mustJSON(ChangePasswordPayload{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: readFallbackToken(t, server), RequestID: "req-commission",
	})
	if response := server.dispatch(context.Background(), commission, 1000); !response.OK {
		t.Fatalf("commission failed: %+v", response)
	}
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHEnable, Payload: mustJSON(SSHEnablePayload{AdminPassword: "wrong-admin-password"})}, 1000)
	if response.OK || response.Code != CodeInvalidAdminPassword {
		t.Fatalf("a failed re-authentication must use the dedicated code: %+v", response)
	}
	mapped := ErrorFromResponse(response)
	if mapped.Status != http.StatusUnauthorized || mapped.Code != "invalid_admin_password" {
		t.Fatalf("mapped error = %+v", mapped)
	}
	if len(host.rotations) != 0 {
		t.Fatalf("a rejected open must not create root: %v", host.rotations)
	}
}

func TestLoginRejectionKeepsGenericCode(t *testing.T) {
	// A 401 invalid_credentials is the only code that may end the session.
	if mapped := ErrorFromResponse(Response{OK: false, Code: CodeAuth}); mapped.Code != "invalid_credentials" || mapped.Status != http.StatusUnauthorized {
		t.Fatalf("login rejection mapping = %+v", mapped)
	}
}

// --- Blocker 7: the expiry timer must be enabled *and* active ------------

func TestSystemHostTimerRequiresEnabledAndActive(t *testing.T) {
	cases := []struct {
		name   string
		states map[string]string
		want   bool
	}{
		{"enabled and active", map[string]string{"is-enabled": "enabled", "is-active": "active"}, true},
		{"active but disabled", map[string]string{"is-enabled": "disabled", "is-active": "active"}, false},
		{"enabled but inactive", map[string]string{"is-enabled": "enabled", "is-active": "inactive"}, false},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			host := NewSystemHost()
			host.Run = func(_ context.Context, _ []byte, _ string, args ...string) ([]byte, []byte, error) {
				return []byte(testCase.states[args[0]] + "\n"), nil, nil
			}
			got, err := host.SSHTimerActive(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got != testCase.want {
				t.Fatalf("SSHTimerActive = %v, want %v", got, testCase.want)
			}
		})
	}
}

// --- Blocker N17: a boot guard that runs Before=ssh.service must not reload a
// sshd that is not running yet ---------------------------------------------

func TestApplySSHDSkipsReloadWhenSSHDNotRunning(t *testing.T) {
	cases := []struct {
		name       string
		active     string
		wantReload bool
	}{
		{"first boot: sshd still activating", "activating", false},
		{"socket-activated sshd idle", "inactive", false},
		{"running sshd", "active", true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			host := NewSystemHost()
			host.DropInPath = filepath.Join(t.TempDir(), "00-xbits-maintenance.conf")
			reloads := 0
			host.Run = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, []byte, error) {
				switch {
				case name == host.SSHD && len(args) == 1 && args[0] == "-t":
					return nil, nil, nil
				case name == host.SSHD && len(args) > 0 && args[0] == "-T":
					return []byte("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nchallengeresponseauthentication no\n"), nil, nil
				case name == host.Systemctl && len(args) > 0 && args[0] == "is-active":
					return []byte(testCase.active + "\n"), nil, nil
				case name == host.Systemctl && len(args) > 0 && args[0] == "reload":
					reloads++
					return nil, nil, nil
				}
				return nil, nil, errors.New("unexpected command: " + name + " " + strings.Join(args, " "))
			}
			if err := host.ApplySSHD(context.Background(), false); err != nil {
				t.Fatalf("ApplySSHD: %v", err)
			}
			if got := reloads > 0; got != testCase.wantReload {
				t.Fatalf("reload issued = %v, want %v", got, testCase.wantReload)
			}
		})
	}
}

func TestConsoleTTYProbeRejectsRegularFiles(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-tty")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if isActiveTTY(file) {
		t.Fatal("a regular file must not be accepted as an active console tty")
	}
}

// --- Gateway-side fail-closed facade -------------------------------------

type stubBackend struct {
	status   HelperStatus
	statusFn func() (HelperStatus, error)
	verified bool
}

func (s *stubBackend) Status(context.Context) (HelperStatus, error) {
	if s.statusFn != nil {
		return s.statusFn()
	}
	return s.status, nil
}

func (s *stubBackend) Verify(context.Context, VerifyPayload) (VerifyOutcome, error) {
	s.verified = true
	return VerifyOutcome{Match: true, Status: s.status.Account}, nil
}

func (s *stubBackend) ChangePassword(context.Context, ChangePasswordPayload) (ChangeResult, error) {
	return ChangeResult{}, nil
}

func (s *stubBackend) SetSSH(context.Context, bool, any) (SSHStatus, error) {
	return SSHStatus{}, nil
}

func TestServiceLoginFailsClosedWithoutLedger(t *testing.T) {
	backend := &stubBackend{status: HelperStatus{Account: AccountStatus{Initialized: true, Principal: PrincipalAdminID}}}
	service := NewService(Options{Backend: backend, Audit: NewNopLedger()})
	result, consoleErr := service.Login(context.Background(), PrincipalAdminID, "x", "127.0.0.1")
	if consoleErr == nil || consoleErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("login without a durable ledger must be refused: %+v result=%+v", consoleErr, result)
	}
	if result.Session.Token != "" {
		t.Fatal("no session may be issued without an audit record")
	}
}

// TestLedgerConcurrentWritersKeepOneChain reproduces the Accept=yes topology:
// several independent "processes" (separate Ledger instances, i.e. separate file
// descriptors) append at the same time. Without the flock they would all write
// ledger_seq=1 with an empty prev_sha256.
func TestLedgerConcurrentWritersKeepOneChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), RootAuditFileName)
	const writers, perWriter = 8, 4
	done := make(chan error, writers)
	for writer := 0; writer < writers; writer++ {
		go func(index int) {
			ledger, err := NewLedger(path)
			if err != nil {
				done <- err
				return
			}
			defer func() { _ = ledger.Close() }()
			for record := 0; record < perWriter; record++ {
				if _, err := ledger.Append(AuditEvent{Action: "console.login", Outcome: "succeeded"}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}(writer)
	}
	for writer := 0; writer < writers; writer++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent append: %v", err)
		}
	}
	seq, last, err := scanLedger(path)
	if err != nil {
		t.Fatalf("the concurrent chain must verify: %v", err)
	}
	if seq != writers*perWriter || last == "" {
		t.Fatalf("seq = %d, want %d", seq, writers*perWriter)
	}
}

// TestFailedPasswordChangeIsNotIdempotentSuccess covers item 2 on the root side:
// a 503 root_password_rotation_failed must leave last_change_request_id unset so
// the retried request re-executes the transaction (root is already rolled back
// and the admin hash unchanged), instead of replaying the failure.
func TestFailedPasswordChangeIsNotIdempotentSuccess(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	host.rotations = nil
	host.failRotate = errors.New("chpasswd unavailable")

	request := ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current, NewPassword: "another-strong-password",
		RequestID: "req-retry-after-5xx",
	}
	if _, err := vault.ChangePassword(context.Background(), request, host); !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("first attempt must fail with the rotation error, got %v", err)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.LastChangeRequestID == "req-retry-after-5xx" {
		t.Fatal("a failed change must not be recorded as an idempotent success")
	}

	// The transient failure is gone: the same request id must re-execute.
	host.failRotate = nil
	if _, err := vault.ChangePassword(context.Background(), request, host); err != nil {
		t.Fatalf("retry after 5xx must succeed: %v", err)
	}
	if len(host.rotations) != 1 || host.rotations[0] != "another-strong-password"+RootPasswordSuffix {
		t.Fatalf("the retry must perform exactly one rotation: %v", host.rotations)
	}
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.LastChangeRequestID != "req-retry-after-5xx" {
		t.Fatalf("the committed change must be recorded: %q", state.Account.LastChangeRequestID)
	}
}
