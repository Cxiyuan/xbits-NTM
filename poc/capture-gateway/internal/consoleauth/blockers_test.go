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
	if len(host.rotations) != 1 || host.rotations[0] != "another-strong-password"+RootPasswordSuffix {
		t.Fatalf("the change must rotate root exactly once: %v", host.rotations)
	}
	if len(host.restores) != 1 || host.restores[0] != "shadow-root-initial" {
		t.Fatalf("root must be rolled back to the pre-change credential snapshot: %v", host.restores)
	}
	if restored, err := host.RootPasswordCredential(context.Background()); err != nil || restored != "shadow-root-initial" {
		t.Fatalf("root must be back on the pre-change credential: %q err=%v", restored, err)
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

// --- Final blocker: a rollback that cannot be proven is indeterminate ------

// activeWindowChangeFixture commissions an account and opens an active SSH
// window directly, so a password change re-derives root and can be rolled back.
func activeWindowChangeFixture(t *testing.T) (*Vault, *fakeHost, string) {
	t.Helper()
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	host.rotations = nil
	host.restores = nil
	return vault, host, current
}

func rollbackChangeRequest(current string) ChangeRequest {
	return ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current,
		NewPassword: "another-strong-password", RequestID: "req-rollback",
	}
}

// failWrites makes the state commit fail and the Nth admin hash write fail, so a
// rollback write can be lost without touching anything else.
func failWrites(stateFails bool, failPasswordSaveAt int) func(string) error {
	stateFailures, passwordSaves := 0, 0
	return func(operation string) error {
		switch operation {
		case "state":
			if stateFails && stateFailures == 0 {
				stateFailures++
				return errors.New("state write failed")
			}
		case "password":
			passwordSaves++
			if failPasswordSaveAt > 0 && passwordSaves == failPasswordSaveAt {
				return errors.New("admin hash write failed")
			}
		}
		return nil
	}
}

// A state commit that fails and then cannot restore admin.pbkdf2 must never be
// reported as root_password_rotation_failed: the new hash is still on disk.
func TestPasswordRollbackFailureIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	// Save #1 is the new hash, save #2 is the rollback.
	vault.Store.fault = failWrites(true, 2)

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("an unverified password rollback must be indeterminate, got %v", err)
	}
	if errors.Is(err, ErrRootRotationFailed) {
		t.Fatal("indeterminate must not reuse root_password_rotation_failed")
	}
	record, loadErr := vault.Store.LoadPassword()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !record.Verify("another-strong-password") {
		t.Fatal("counterexample: the new admin hash must still be in place after a lost rollback")
	}
	// Root is still rolled back and verified: only the hash part is unknown.
	if len(host.restores) != 1 {
		t.Fatalf("the root rollback must still be attempted and verified: %v", host.restores)
	}
}

// A state commit that fails while the root restore fails must not claim root was
// rolled back: root still carries the new derived password.
func TestRootRollbackFailureIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	vault.Store.fault = failWrites(true, 0)
	host.failRestore = errors.New("chpasswd -e failed")

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("an unverified root rollback must be indeterminate, got %v", err)
	}
	record, loadErr := vault.Store.LoadPassword()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !record.Verify(current) || record.Verify("another-strong-password") {
		t.Fatal("the admin hash was rolled back and verified")
	}
	credential, credErr := host.RootPasswordCredential(context.Background())
	if credErr != nil {
		t.Fatal(credErr)
	}
	if credential != "rotated:another-strong-password"+RootPasswordSuffix {
		t.Fatalf("counterexample: root must still carry the new derived password, got %q", credential)
	}
}

// Both rollbacks lost is still one explicit indeterminate answer, never a clean
// failure.
func TestBothRollbacksFailingIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	vault.Store.fault = failWrites(true, 2)
	host.failRestore = errors.New("chpasswd -e failed")

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("two lost rollbacks must be indeterminate, got %v", err)
	}
	record, loadErr := vault.Store.LoadPassword()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !record.Verify("another-strong-password") {
		t.Fatal("the new admin hash must still be in place")
	}
	if len(host.restores) != 0 {
		t.Fatalf("the failed restore must not be recorded as a restore: %v", host.restores)
	}
}

// The first hash write failing is the other rollback site: if root cannot be
// restored, the SSH window keeps the new derived password.
func TestFirstHashWriteFailureWithLostRootRollbackIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	vault.Store.fault = failWrites(false, 1)
	host.failRestore = errors.New("chpasswd -e failed")

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("a lost root rollback after a failed hash write must be indeterminate, got %v", err)
	}
	if len(host.rotations) != 1 {
		t.Fatalf("exactly one rotation must have been attempted: %v", host.rotations)
	}
	credential, credErr := host.RootPasswordCredential(context.Background())
	if credErr != nil {
		t.Fatal(credErr)
	}
	if credential != "rotated:another-strong-password"+RootPasswordSuffix {
		t.Fatalf("counterexample: root must still carry the new derived password, got %q", credential)
	}
}

// A rotation that reports an error after chpasswd already applied it is the
// third place the old code claimed root was unchanged: the credential is
// re-read and restored before root_password_rotation_failed is allowed.
func TestRotationErrorAfterApplyIsRolledBackAndVerified(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	host.failRotate = errors.New("passwd -S root failed")
	host.failRotateApplied = true

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("a rotation that was applied and restored must be root_password_rotation_failed, got %v", err)
	}
	credential, credErr := host.RootPasswordCredential(context.Background())
	if credErr != nil {
		t.Fatal(credErr)
	}
	if credential != "shadow-root-initial" {
		t.Fatalf("root must be back on the pre-change credential, got %q", credential)
	}
	record, loadErr := vault.Store.LoadPassword()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !record.Verify(current) || record.Verify("another-strong-password") {
		t.Fatal("the admin password must be unchanged")
	}
}

// The same rotation error with a failing restore cannot prove root's state and
// must be indeterminate, never root_password_rotation_failed.
func TestRotationErrorAfterApplyWithLostRollbackIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	host.failRotate = errors.New("passwd -S root failed")
	host.failRotateApplied = true
	host.failRestore = errors.New("chpasswd -e failed")

	_, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("a rotation whose restore failed must be indeterminate, got %v", err)
	}
	credential, credErr := host.RootPasswordCredential(context.Background())
	if credErr != nil {
		t.Fatal(credErr)
	}
	if credential != "rotated:another-strong-password"+RootPasswordSuffix {
		t.Fatalf("counterexample: root must still carry the new derived password, got %q", credential)
	}
}

// The helper must surface the new state as its own code and the gateway must
// map it to the independent 503 with the audit_indeterminate locator shape.
func TestHelperReportsIndeterminateRootRollbackCode(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	current := commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	vault.Store.fault = failWrites(true, 0)
	host.failRestore = errors.New("chpasswd -e failed")

	response := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbChangePassword, RequestID: "req-helper-indeterminate",
		Payload: mustJSON(ChangePasswordPayload{
			Username: PrincipalAdminID, CurrentPassword: current,
			NewPassword: "another-strong-password", RequestID: "req-helper-indeterminate",
		}),
	}, 1000)
	if response.OK || response.Code != CodeRootRotationIndeterminate {
		t.Fatalf("an unverified rollback must use the dedicated helper code: %+v", response)
	}
	mapped := ErrorFromResponse(response)
	if mapped.Status != http.StatusServiceUnavailable || mapped.Code != "root_rotation_indeterminate" {
		t.Fatalf("mapped error = %+v", mapped)
	}
	if !mapped.StateMayHaveChanged || mapped.Reconcile == "" {
		t.Fatalf("the indeterminate answer must carry state_may_have_changed and reconcile: %+v", mapped)
	}
	if mapped.Code == "root_password_rotation_failed" {
		t.Fatal("the indeterminate answer must never reuse root_password_rotation_failed")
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
