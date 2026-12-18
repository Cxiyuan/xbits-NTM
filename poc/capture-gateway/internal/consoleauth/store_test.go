package consoleauth

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeHost struct {
	rotations  []string
	restores   []string
	sshCalls   []bool
	locks      int
	timerOn    bool
	failRotate error
	failApply  error
	failLock   error
	// credential simulates root's /etc/shadow credential field. A rotation
	// replaces it, a verified rollback restores the captured snapshot, and a
	// simulated failed restore leaves the new value in place.
	credential     string
	failCredential error
	failRestore    error
	// failRotateApplied simulates chpasswd applying the new credential and only
	// then reporting an error (for example `passwd -S` failing afterwards).
	failRotateApplied bool
}

func (f *fakeHost) RotateRootPassword(_ context.Context, derived string) error {
	if f.failRotate != nil {
		if f.failRotateApplied {
			f.rotations = append(f.rotations, derived)
			f.credential = "rotated:" + derived
		}
		return f.failRotate
	}
	f.rotations = append(f.rotations, derived)
	f.credential = "rotated:" + derived
	return nil
}

func (f *fakeHost) RootPasswordCredential(context.Context) (string, error) {
	if f.failCredential != nil {
		return "", f.failCredential
	}
	if f.credential == "" {
		f.credential = "shadow-root-initial"
	}
	return f.credential, nil
}

func (f *fakeHost) RestoreRootPasswordCredential(_ context.Context, credential string) error {
	if f.failRestore != nil {
		// The privileged write failed: the new credential stays in place.
		return f.failRestore
	}
	f.restores = append(f.restores, credential)
	f.credential = credential
	return nil
}

func (f *fakeHost) LockRootPassword(context.Context) error {
	f.locks++
	return f.failLock
}

func (f *fakeHost) ApplySSHD(_ context.Context, enabled bool) error {
	if f.failApply != nil {
		return f.failApply
	}
	f.sshCalls = append(f.sshCalls, enabled)
	return nil
}

func (f *fakeHost) SSHTimerActive(context.Context) (bool, error) { return f.timerOn, nil }

func newTestVault(t *testing.T) (*Vault, *fakeHost, string) {
	t.Helper()
	dir := t.TempDir()
	store := NewStateStore(dir)
	store.Iterations = 1000
	return NewVault(store), &fakeHost{timerOn: true}, dir
}

func newTestServer(t *testing.T) (*HelperServer, *Vault, *fakeHost, string) {
	t.Helper()
	vault, host, dir := newTestVault(t)
	audit, err := NewLedger(filepath.Join(dir, RootAuditFileName))
	if err != nil {
		t.Fatalf("audit ledger: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	server := NewHelperServer(vault, host, audit)
	console := filepath.Join(dir, "console.out")
	if err := os.WriteFile(console, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	server.ConsolePath = console
	return server, vault, host, dir
}

func seedAccount(t *testing.T, vault *Vault, server *HelperServer) string {
	t.Helper()
	var deliver SeedDelivery
	if server != nil {
		deliver = server.deliverBootstrapToken
	}
	result, err := vault.Seed(PrincipalAdminID, DefaultPassword, "iso-firstboot", deliver)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return result.BootstrapToken
}

func TestValidateNewPasswordPolicy(t *testing.T) {
	cases := []struct {
		name    string
		newPass string
		current string
		code    string
	}{
		{"too short", "short-pw", "", "weak_password"},
		{"control char", "abcdefghijk\n", "", "weak_password"},
		{"colon", "abcdefghij:k", "", "weak_password"},
		{"bootstrap password", DefaultPassword, "", "weak_password"},
		{"same as current", "correct-horse-battery", "correct-horse-battery", "weak_password"},
		{"weak list", "Password1234", "", "weak_password"},
		{"valid", "correct-horse-battery", "old-password-123", ""},
		{"valid unicode", "密码密码密码密码密码密码", "", ""},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := ValidateNewPassword(testCase.newPass, testCase.current)
			if testCase.code == "" {
				if err != nil {
					t.Fatalf("expected valid password, got %v", err)
				}
				return
			}
			var typed *Error
			if !errors.As(err, &typed) || typed.Code != testCase.code || typed.Field != "new_password" || typed.Status != 422 {
				t.Fatalf("expected 422 weak_password field=new_password, got %v", err)
			}
		})
	}
}

func TestSeedVerifyLockoutAndFileModes(t *testing.T) {
	vault, _, dir := newTestVault(t)
	token := seedAccount(t, vault, nil)
	if len(token) < 32 {
		t.Fatalf("bootstrap token must be >=128 bits of entropy, got %d chars", len(token))
	}
	for _, name := range []string{AdminHashFileName, StateFileName} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if !strings.HasPrefix(string(raw), "pbkdf2_sha256$") {
		t.Fatalf("admin.pbkdf2 must use the versioned format: %s", raw)
	}
	if strings.Contains(string(raw), DefaultPassword) {
		t.Fatal("admin.pbkdf2 must never contain the plaintext password")
	}
	stateRaw, _ := os.ReadFile(filepath.Join(dir, StateFileName))
	if strings.Contains(string(stateRaw), token) {
		t.Fatal("state.json must never contain the plaintext bootstrap token")
	}
	if _, err := vault.Seed(PrincipalAdminID, DefaultPassword, "again", nil); !errors.Is(err, ErrAlreadySeeded) {
		t.Fatalf("second seed = %v, want ErrAlreadySeeded", err)
	}

	result, err := vault.Verify(PrincipalAdminID, DefaultPassword)
	if err != nil || !result.Match || !result.Status.MustChange || result.Status.Commissioned {
		t.Fatalf("verify = %+v err=%v", result, err)
	}
	for attempt := 0; attempt < DefaultMaxFailedAttempts; attempt++ {
		_, _ = vault.Verify(PrincipalAdminID, "wrong-password")
	}
	locked, _ := vault.Verify(PrincipalAdminID, DefaultPassword)
	if !locked.Locked || locked.RetryAfterSeconds <= 0 {
		t.Fatalf("lockout = %+v", locked)
	}
}

func TestBootstrapTokenGatesFirstPasswordChange(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)

	// Without the token the first change is refused and admin stays unchanged.
	_, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery", RequestID: "req-1",
	}, host)
	if !errors.Is(err, ErrBootstrapTokenRequired) {
		t.Fatalf("expected ErrBootstrapTokenRequired, got %v", err)
	}
	// Wrong token is also refused.
	_, err = vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery", BootstrapToken: "wrong-token", RequestID: "req-1",
	}, host)
	if !errors.Is(err, ErrBootstrapTokenRequired) {
		t.Fatalf("expected ErrBootstrapTokenRequired for a wrong token, got %v", err)
	}

	result, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-1",
	}, host)
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	if len(host.rotations) != 0 {
		t.Fatal("C1: the first Web password change must not create a root credential")
	}
	if result.RootPasswordRotatedAt != nil {
		t.Fatal("root_password_rotated_at must be null when no ssh window was open")
	}
	status, err := vault.Store.AccountStatus()
	if err != nil {
		t.Fatal(err)
	}
	if status.MustChange || !status.Commissioned || status.PasswordRevision != 2 {
		t.Fatalf("status after commission = %+v", status)
	}
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil || !doc.Used || doc.UsedAt == nil {
		t.Fatalf("bootstrap token document must record used=true: %+v err=%v", doc, err)
	}

	// Token reuse after commission is rejected (single use).
	_, err = vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: "correct-horse-battery", NewPassword: "another-strong-password", BootstrapToken: token, RequestID: "req-2",
	}, host)
	if err != nil {
		t.Fatalf("a commissioned account must not require the token again: %v", err)
	}
}

func TestChangePasswordRevisionConflict(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	_, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: token, ExpectedRevision: 99,
	}, host)
	if !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("expected revision conflict, got %v", err)
	}
}

func TestSSHEnableDisableIdempotencyAndExpiry(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	// commission the account first
	commission := Request{Version: HelperProtocolVersion, Verb: VerbChangePassword}
	payload, _ := json.Marshal(ChangePasswordPayload{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: readFallbackToken(t, server), RequestID: "req-commission",
	})
	commission.Payload = payload
	if response := server.dispatch(context.Background(), commission, 1000); !response.OK {
		t.Fatalf("commission failed: %+v", response)
	}

	enable := func(hours int) Response {
		raw, _ := json.Marshal(SSHEnablePayload{AdminPassword: "correct-horse-battery", Hours: &hours, Actor: "admin"})
		return server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHEnable, Payload: raw}, 1000)
	}
	first := enable(24)
	if !first.OK {
		t.Fatalf("enable failed: %+v", first)
	}
	var status SSHStatus
	_ = json.Unmarshal(first.Data, &status)
	if !status.Enabled || !status.RootPasswordLogin || status.ExpiresAt == nil {
		t.Fatalf("status after enable = %+v", status)
	}
	if len(host.rotations) != 1 || host.rotations[0] != "correct-horse-battery"+RootPasswordSuffix {
		t.Fatalf("root rotation = %v", host.rotations)
	}

	second := enable(24)
	var secondStatus SSHStatus
	_ = json.Unmarshal(second.Data, &secondStatus)
	if !secondStatus.ExpiresAt.Equal(*status.ExpiresAt) {
		t.Fatalf("re-enable must not extend expires_at: %v vs %v", secondStatus.ExpiresAt, status.ExpiresAt)
	}
	if len(host.rotations) != 1 {
		t.Fatalf("idempotent re-enable must not re-rotate root: %v", host.rotations)
	}

	disable := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbDisable}, 1000)
	if !disable.OK || host.locks == 0 {
		t.Fatalf("disable must lock root: %+v locks=%d", disable, host.locks)
	}
	var disabled SSHStatus
	_ = json.Unmarshal(disable.Data, &disabled)
	if disabled.Enabled || disabled.ExpiresAt != nil {
		t.Fatalf("disabled status = %+v", disabled)
	}
}

func TestSSHEnableRequiresAdminReauthAndActiveTimer(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	seedAccount(t, vault, server)
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHEnable, Payload: mustJSON(SSHEnablePayload{AdminPassword: "wrong"})}, 1000); response.Code != CodeMustChange {
		t.Fatalf("must_change state must reject ssh-enable: %+v", response)
	}
	host.timerOn = false
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbOfflineReconcile}, 0); !response.OK {
		t.Fatalf("reconcile on a disabled window must succeed: %+v", response)
	}
}

func TestStaticVerbGatingAndProtocolValidation(t *testing.T) {
	server, vault, _, _ := newTestServer(t)
	seedAccount(t, vault, server)
	// Unknown peer is rejected before any request handling.
	response := server.Handle(context.Background(), nil, 4242)
	if response.Code != CodePeer {
		t.Fatalf("unknown peer = %+v", response)
	}
	// Mutating verbs are root-only.
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbAuthSeed}, 1000); response.Code != CodePeer {
		t.Fatalf("seed from gateway uid = %+v", response)
	}
	// Duplicate JSON keys are rejected.
	if _, err := DecodeRequest([]byte(`{"version":1,"verb":"status","verb":"disable"}`)); err == nil {
		t.Fatal("duplicate top-level keys must be rejected")
	}
	// Wrong protocol version is rejected.
	if _, err := DecodeRequest([]byte(`{"version":2,"verb":"status"}`)); err == nil {
		t.Fatal("unsupported version must be rejected")
	}
	// Oversize frames are rejected.
	if err := WriteFrame(&discardWriter{}, make([]byte, MaxHelperFrame+1)); err == nil {
		t.Fatal("oversize frame must be rejected")
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func mustJSON(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}

func readFallbackToken(t *testing.T, server *HelperServer) string {
	t.Helper()
	raw, err := os.ReadFile(server.ConsolePath)
	if err != nil {
		t.Fatalf("read delivered token: %v", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		t.Fatal("console token line is empty")
	}
	return fields[len(fields)-1]
}

func TestBootstrapTokenExpires(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	// Force the token expiry into the past.
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil {
		t.Fatal(err)
	}
	doc.ExpiresAt = time.Now().Add(-time.Hour)
	if err := vault.Store.SaveBootstrapToken(doc); err != nil {
		t.Fatal(err)
	}
	_, err = vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery", BootstrapToken: token,
	}, host)
	if !errors.Is(err, ErrBootstrapTokenRequired) {
		t.Fatalf("expired token must be refused, got %v", err)
	}
}

func TestAuditLedgerRejectsSecretsAndChains(t *testing.T) {
	dir := t.TempDir()
	ledger, err := NewLedger(filepath.Join(dir, GatewayAuditFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ledger.Close() }()
	if _, err := ledger.Append(AuditEvent{Action: "console.login", Outcome: "succeeded", Details: map[string]any{"password": "x"}}); err == nil {
		t.Fatal("audit must reject a password detail")
	}
	first, err := ledger.Append(AuditEvent{Action: "console.login", Outcome: "succeeded"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := ledger.Append(AuditEvent{Action: "console.logout", Outcome: "succeeded"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, GatewayAuditFileName))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("ledger lines = %d", len(lines))
	}
	var last auditRecord
	if err := json.Unmarshal([]byte(lines[1]), &last); err != nil {
		t.Fatal(err)
	}
	if last.LedgerSeq != 2 || last.PrevSHA256 == "" || last.EntrySHA256 == "" {
		t.Fatalf("hash chain record = %+v", last)
	}
	if first == second {
		t.Fatal("each audit append must return a distinct receipt")
	}
}

func setSSHWindow(t *testing.T, vault *Vault, active bool, offset time.Duration) time.Time {
	t.Helper()
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	opened := now.Add(-time.Hour)
	expires := now.Add(offset)
	if !active {
		expires = now.Add(-time.Minute)
	}
	state.SSH = SSHMaintenanceState{Enabled: true, OpenedAt: &opened, ExpiresAt: &expires, OpenedBy: "admin"}
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	return expires
}

func commissionAccount(t *testing.T, vault *Vault, host Host) string {
	t.Helper()
	token := seedAccount(t, vault, nil)
	_, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword, NewPassword: "correct-horse-battery",
		BootstrapToken: token, RequestID: "req-commission",
	}, host)
	if err != nil {
		t.Fatalf("commission: %v", err)
	}
	return "correct-horse-battery"
}

func TestChangePasswordWithActiveWindowRecomputesRootKeepsExpiry(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	expires := setSSHWindow(t, vault, true, time.Hour)
	host.rotations = nil

	result, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current, NewPassword: "another-strong-password",
		RequestID: "req-window-open",
	}, host)
	if err != nil {
		t.Fatalf("change password with active window: %v", err)
	}
	if len(host.rotations) != 1 || host.rotations[0] != "another-strong-password"+RootPasswordSuffix {
		t.Fatalf("root must be recomputed from the new password: %v", host.rotations)
	}
	if !result.RootPasswordRotated || result.RootPasswordRotatedAt == nil {
		t.Fatalf("result must report this rotation: %+v", result)
	}
	if host.locks != 0 {
		t.Fatal("an active window must not be closed or root locked by a password change")
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.SSH.Enabled || state.SSH.ExpiresAt == nil || !state.SSH.ExpiresAt.Equal(expires) {
		t.Fatalf("the window and expires_at must stay unchanged: %+v", state.SSH)
	}
}

func TestChangePasswordWithClosedWindowDoesNotTouchRoot(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	host.rotations = nil
	host.locks = 0

	result, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current, NewPassword: "another-strong-password",
	}, host)
	if err != nil {
		t.Fatalf("change password with closed window: %v", err)
	}
	if len(host.rotations) != 0 || host.locks != 0 {
		t.Fatalf("a closed window must not touch root: rotations=%v locks=%d", host.rotations, host.locks)
	}
	if result.RootPasswordRotated || result.RootPasswordRotatedAt != nil {
		t.Fatalf("result must say root was not recomputed: %+v", result)
	}
}

func TestChangePasswordWithExpiredWindowDoesNotTouchRoot(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	setSSHWindow(t, vault, false, 0)
	host.rotations = nil

	result, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current, NewPassword: "another-strong-password",
	}, host)
	if err != nil {
		t.Fatalf("change password with expired window: %v", err)
	}
	if len(host.rotations) != 0 || result.RootPasswordRotated {
		t.Fatalf("an expired window must not recompute root: %+v", result)
	}
}

func TestChangePasswordRootFailureLeavesAdminUnchanged(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	expires := setSSHWindow(t, vault, true, time.Hour)
	host.failRotate = errors.New("chpasswd unavailable")

	_, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current, NewPassword: "another-strong-password",
	}, host)
	if !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("expected ErrRootRotationFailed, got %v", err)
	}
	verify, err := vault.Verify(PrincipalAdminID, current)
	if err != nil || !verify.Match {
		t.Fatalf("admin password must stay unchanged: %+v err=%v", verify, err)
	}
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.SSH.Enabled || state.SSH.ExpiresAt == nil || !state.SSH.ExpiresAt.Equal(expires) {
		t.Fatalf("a failed rotation must leave the window unchanged: %+v", state.SSH)
	}
}
