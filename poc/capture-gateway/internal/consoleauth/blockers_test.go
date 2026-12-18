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

// probeBackend records privileged calls and lets a test act *between* the
// gateway intent record and the backend call (or before the result record).
type probeBackend struct {
	status      HelperStatus
	changeCalls int
	setSSHCalls int
	lastHours   int
	onChange    func()
	onSetSSH    func()
}

func (p *probeBackend) Status(context.Context) (HelperStatus, error) { return p.status, nil }

func (p *probeBackend) Verify(context.Context, VerifyPayload) (VerifyOutcome, error) {
	return VerifyOutcome{Match: true, Status: p.status.Account}, nil
}

func (p *probeBackend) ChangePassword(_ context.Context, _ ChangePasswordPayload) (ChangeResult, error) {
	p.changeCalls++
	if p.onChange != nil {
		p.onChange()
	}
	changed := time.Now().UTC()
	return ChangeResult{PasswordChangedAt: changed, PasswordRevision: 2, SessionEpoch: 2, TokenConsumed: true}, nil
}

func (p *probeBackend) SetSSH(_ context.Context, enabled bool, payload any) (SSHStatus, error) {
	p.setSSHCalls++
	if typed, ok := payload.(SSHEnablePayload); ok && typed.Hours != nil {
		p.lastHours = *typed.Hours
	}
	if p.onSetSSH != nil {
		p.onSetSSH()
	}
	return SSHStatus{Enabled: enabled, Revision: 1, ServerTime: time.Now().UTC()}, nil
}

func newProbeService(t *testing.T, backend *probeBackend, audit *Ledger) *Service {
	t.Helper()
	return NewService(Options{Backend: backend, Audit: audit})
}

func probeSession() Session {
	return Session{Token: "session-token", PrincipalID: PrincipalAdminID, Role: PrincipalAdminRole, SourceIP: "127.0.0.1"}
}

func probeStatus() HelperStatus {
	return HelperStatus{Account: AccountStatus{Initialized: true, Principal: PrincipalAdminID, Commissioned: true}}
}

func readLedgerEvents(t *testing.T, path string) []AuditEvent {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	events := []AuditEvent{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var record auditRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode ledger line: %v", err)
		}
		events = append(events, record.AuditEvent)
	}
	return events
}

// Blocker 1: without a durable gateway ledger the privileged action is refused
// before the backend is called, so the state is provably unchanged.
func TestGatewayRefusesActionWithoutDurableIntent(t *testing.T) {
	cases := []struct {
		name  string
		audit *Ledger
	}{
		{"nil ledger", nil},
		{"nop ledger", NewNopLedger()},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			backend := &probeBackend{status: probeStatus()}
			service := newProbeService(t, backend, testCase.audit)

			_, consoleErr := service.ChangePassword(context.Background(), probeSession(), "current", "another-strong-password", "", "req-intent")
			if consoleErr == nil || consoleErr.Code != "audit_unavailable" || consoleErr.Status != http.StatusServiceUnavailable {
				t.Fatalf("password change without a durable intent must be refused, got %+v", consoleErr)
			}
			if consoleErr.StateMayHaveChanged {
				t.Fatal("a refused intent must not claim the state may have changed")
			}
			if backend.changeCalls != 0 {
				t.Fatalf("the backend must not be called without an intent record: %d", backend.changeCalls)
			}

			_, consoleErr = service.SetSSH(context.Background(), PrincipalAdminID, "req-intent-ssh", true, "password", 24)
			if consoleErr == nil || consoleErr.Code != "audit_unavailable" {
				t.Fatalf("ssh change without a durable intent must be refused, got %+v", consoleErr)
			}
			if backend.setSSHCalls != 0 {
				t.Fatalf("the backend must not be called without an intent record: %d", backend.setSSHCalls)
			}
		})
	}
}

// Blocker 1: the intent record is already on disk when the privileged call
// starts, and the success record follows it.
func TestGatewayIntentPrecedesBackendCall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, GatewayAuditFileName)
	ledger, err := NewLedger(path)
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	defer func() { _ = ledger.Close() }()

	backend := &probeBackend{status: probeStatus()}
	service := newProbeService(t, backend, ledger)
	observed := false
	backend.onChange = func() {
		events := readLedgerEvents(t, path)
		if len(events) != 1 || events[0].Outcome != "intent" || events[0].Action != "console.password_change" {
			t.Errorf("the intent record must be durable before the backend call, got %+v", events)
			return
		}
		observed = true
	}
	if _, consoleErr := service.ChangePassword(context.Background(), probeSession(), "current", "another-strong-password", "", "req-order"); consoleErr != nil {
		t.Fatalf("change password: %+v", consoleErr)
	}
	if !observed {
		t.Fatal("the backend call was not observed")
	}
	events := readLedgerEvents(t, path)
	if len(events) != 2 || events[0].Outcome != "intent" || events[1].Outcome != "succeeded" {
		t.Fatalf("ledger must hold intent then succeeded: %+v", events)
	}

	// The same ordering holds for the ssh window.
	backendObserved := false
	backend.onSetSSH = func() {
		events := readLedgerEvents(t, path)
		last := events[len(events)-1]
		if last.Outcome != "intent" || last.Action != "console.ssh_enable" {
			t.Errorf("the ssh intent must be durable before the backend call, got %+v", last)
			return
		}
		backendObserved = true
	}
	if _, consoleErr := service.SetSSH(context.Background(), PrincipalAdminID, "req-order-ssh", true, "password", 12); consoleErr != nil {
		t.Fatalf("ssh enable: %+v", consoleErr)
	}
	if !backendObserved {
		t.Fatal("the ssh backend call was not observed")
	}
	if backend.lastHours != 12 {
		t.Fatalf("hours must be forwarded unchanged: %d", backend.lastHours)
	}
}

// Blocker 1: when only the result record fails the action may already be
// committed, so the answer is audit_indeterminate with the reconcile entry
// point, never a success and never "state unchanged".
func TestGatewayReportsIndeterminateWhenResultAuditFails(t *testing.T) {
	t.Run("password change", func(t *testing.T) {
		ledger, err := NewLedger(filepath.Join(t.TempDir(), GatewayAuditFileName))
		if err != nil {
			t.Fatalf("ledger: %v", err)
		}
		backend := &probeBackend{status: probeStatus()}
		service := newProbeService(t, backend, ledger)
		backend.onChange = func() { _ = ledger.Close() }

		result, consoleErr := service.ChangePassword(context.Background(), probeSession(), "current", "another-strong-password", "", "req-indeterminate")
		if consoleErr == nil || consoleErr.Code != "audit_indeterminate" || consoleErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("a committed change whose record failed must be indeterminate, got %+v result=%+v", consoleErr, result)
		}
		if !consoleErr.StateMayHaveChanged || consoleErr.Reconcile != PasswordChangeReconcile {
			t.Fatalf("indeterminate answer must carry the reconcile entry point: %+v", consoleErr)
		}
		if backend.changeCalls != 1 {
			t.Fatalf("the action ran once: %d", backend.changeCalls)
		}
	})

	t.Run("ssh maintenance", func(t *testing.T) {
		ledger, err := NewLedger(filepath.Join(t.TempDir(), GatewayAuditFileName))
		if err != nil {
			t.Fatalf("ledger: %v", err)
		}
		backend := &probeBackend{status: probeStatus()}
		service := newProbeService(t, backend, ledger)
		backend.onSetSSH = func() { _ = ledger.Close() }

		if _, consoleErr := service.SetSSH(context.Background(), PrincipalAdminID, "req-indeterminate-ssh", false, "", 0); consoleErr == nil ||
			consoleErr.Code != "audit_indeterminate" || !consoleErr.StateMayHaveChanged {
			t.Fatalf("a committed ssh change whose record failed must be indeterminate, got %+v", consoleErr)
		}
		if backend.setSSHCalls != 1 {
			t.Fatalf("the action ran once: %d", backend.setSSHCalls)
		}
	})
}

// Blocker 3: the commit already succeeded, so a failed single-use token settle
// must not be reported as a failed password change. The retry finishes it
// idempotently without rotating anything again.
func TestCommittedChangeSurvivesTokenSettleFailure(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	failures := 1
	vault.Store.fault = func(operation string) error {
		if operation != "bootstrap_token" || failures == 0 {
			return nil
		}
		failures--
		return errors.New("token document write failed")
	}

	request := ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-settle",
	}
	result, err := vault.ChangePassword(context.Background(), request, host)
	if err != nil {
		t.Fatalf("a committed change must not fail because the token settle did: %v", err)
	}
	if result.TokenConsumed {
		t.Fatal("the token was not marked used, so the result must not claim it was consumed")
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.Account.Commissioned {
		t.Fatal("the account must be committed")
	}
	if !state.Account.TokenSettlePending {
		t.Fatal("the pending settle must be recorded for the retry")
	}
	record, err := vault.Store.LoadPassword()
	if err != nil {
		t.Fatal(err)
	}
	if !record.Verify("correct-horse-battery") {
		t.Fatal("the new password must be committed")
	}
	revision := state.Account.PasswordRevision

	// Same request id + same new password: replay the committed result and
	// finish the settle, without a second change.
	replay, err := vault.ChangePassword(context.Background(), request, host)
	if err != nil {
		t.Fatalf("replay after a committed change: %v", err)
	}
	if !replay.TokenConsumed {
		t.Fatal("the retry must finish the settle and report the consumed token")
	}
	if replay.PasswordRevision != revision {
		t.Fatalf("the replay must not change the revision: %d vs %d", replay.PasswordRevision, revision)
	}
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.TokenSettlePending {
		t.Fatal("the settle must be cleared by the retry")
	}
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil || !doc.Used || doc.UsedAt == nil {
		t.Fatalf("the token must be marked used: %+v err=%v", doc, err)
	}
	if len(host.rotations) != 0 {
		t.Fatalf("no root rotation in a closed window: %v", host.rotations)
	}
}

// Blocker 3: the status verb heals a pending settle without another change.
func TestStatusHealsPendingTokenSettle(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	failed := false
	vault.Store.fault = func(operation string) error {
		if operation == "bootstrap_token" && !failed {
			failed = true
			return errors.New("token document write failed")
		}
		return nil
	}
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-status-settle",
	}, host); err != nil {
		t.Fatalf("committed change: %v", err)
	}
	vault.Store.fault = nil
	if err := vault.SettleBootstrapToken(); err != nil {
		t.Fatalf("settle: %v", err)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.TokenSettlePending {
		t.Fatal("the settle must be cleared")
	}
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil || !doc.Used {
		t.Fatalf("the token must be marked used: %+v err=%v", doc, err)
	}
}

// Blocker 3: a failed state commit is the only failure that may claim the
// password is unchanged, and it rolls both the hash and root back.
func TestStateCommitFailureLeavesPasswordUnchanged(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	expires := setSSHWindow(t, vault, true, time.Hour)
	host.rotations = nil
	failures := 1
	vault.Store.fault = func(operation string) error {
		if operation != "state" || failures == 0 {
			return nil
		}
		failures--
		return errors.New("state write failed")
	}
	request := ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current,
		NewPassword: "another-strong-password", RequestID: "req-state-fail",
	}
	if _, err := vault.ChangePassword(context.Background(), request, host); !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("a failed state commit must be root_password_rotation_failed, got %v", err)
	}
	record, err := vault.Store.LoadPassword()
	if err != nil {
		t.Fatal(err)
	}
	if !record.Verify(current) || record.Verify("another-strong-password") {
		t.Fatal("the admin password must be unchanged")
	}
	if len(host.rotations) != 2 || host.rotations[0] != "another-strong-password"+RootPasswordSuffix ||
		host.rotations[1] != current+RootPasswordSuffix {
		t.Fatalf("root must be rolled back to the still-current password: %v", host.rotations)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.ExpiresAt == nil || !state.SSH.ExpiresAt.Equal(expires) {
		t.Fatal("the window must stay untouched")
	}
	if state.Account.LastChangeRequestID == "req-state-fail" {
		t.Fatal("a failed commit must not be recorded as a success")
	}

	// The retry re-executes the transaction and commits once.
	host.rotations = nil
	committed, err := vault.ChangePassword(context.Background(), request, host)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if committed.PasswordRevision != 3 {
		// The commission left revision 2; the retried commit is the next one.
		t.Fatalf("retry revision = %d", committed.PasswordRevision)
	}
	if len(host.rotations) != 1 || host.rotations[0] != "another-strong-password"+RootPasswordSuffix {
		t.Fatalf("the retry must rotate root exactly once: %v", host.rotations)
	}
}

// Non-blocking: an unknown username must not short-circuit the PBKDF2 work.
func TestVerifyDerivesForUnknownUsername(t *testing.T) {
	dir := t.TempDir()
	store := NewStateStore(dir)
	// The real work factor so the timing gap of a skipped derivation is
	// unmistakable (600k PBKDF2 rounds vs a string comparison).
	vault := NewVault(store)
	if _, err := vault.Seed(PrincipalAdminID, DefaultPassword, "test", nil); err != nil {
		t.Fatalf("seed: %v", err)
	}

	start := time.Now()
	if _, err := vault.Verify(PrincipalAdminID, DefaultPassword); err != nil {
		t.Fatalf("matching verify: %v", err)
	}
	matched := time.Since(start)

	start = time.Now()
	if _, err := vault.Verify("unknown-user", DefaultPassword); err == nil {
		t.Fatal("an unknown username must fail")
	}
	unknown := time.Since(start)

	if unknown*4 < matched {
		t.Fatalf("an unknown username returned after %s, only %.2fx of the %.2fms derivation: the PBKDF2 work is skipped",
			unknown, float64(unknown)/float64(matched), float64(matched.Microseconds())/1000)
	}
}

// Blocker 5: the helper refuses an out-of-range window instead of silently
// replacing it with 24h, and an omitted value keeps the 24h default.
func TestSSHEnableRejectsOutOfRangeHours(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	commission := Request{Version: HelperProtocolVersion, Verb: VerbChangePassword}
	payload, _ := json.Marshal(ChangePasswordPayload{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: readFallbackToken(t, server), RequestID: "req-commission-hours",
	})
	commission.Payload = payload
	if response := server.dispatch(context.Background(), commission, 1000); !response.OK {
		t.Fatalf("commission failed: %+v", response)
	}

	enable := func(hours *int) Response {
		raw, _ := json.Marshal(SSHEnablePayload{AdminPassword: "correct-horse-battery", Hours: hours, Actor: "admin"})
		return server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHEnable, Payload: raw}, 1000)
	}
	for _, hours := range []int{25, 100, -1, 0} {
		value := hours
		if response := enable(&value); response.OK || response.Code != CodeInvalidHours {
			t.Fatalf("hours=%d must be refused with %s, got %+v", hours, CodeInvalidHours, response)
		}
	}
	if len(host.rotations) != 0 {
		t.Fatalf("a rejected window must not touch root: %v", host.rotations)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.SSH.Enabled {
		t.Fatal("a rejected window must not be persisted")
	}

	opened := enable(nil)
	if !opened.OK {
		t.Fatalf("an omitted hours field must use the 24h default: %+v", opened)
	}
	var status SSHStatus
	if err := json.Unmarshal(opened.Data, &status); err != nil || status.ExpiresAt == nil {
		t.Fatalf("decoded status: %+v err=%v", status, err)
	}
	remaining := time.Until(*status.ExpiresAt)
	if remaining < 23*time.Hour+50*time.Minute || remaining > 24*time.Hour {
		t.Fatalf("default window = %s, want about 24h", remaining)
	}
}
