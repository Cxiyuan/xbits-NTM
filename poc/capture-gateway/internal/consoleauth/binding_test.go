package consoleauth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// postRenameFault makes one durable step of the atomic write fail *after* the
// rename already replaced the destination, so a test reaches the real commit
// window. persist=true keeps failing every attempt (the syscall really is
// broken); persist=false fires once (a transient failure).
func postRenameFault(t *testing.T, name, step string, persist bool) {
	t.Helper()
	fired := false
	atomicWriteFault = func(candidateStep, _ string, candidateName string) error {
		if candidateName != name || candidateStep != step {
			return nil
		}
		if fired && !persist {
			return nil
		}
		fired = true
		return &os.PathError{Op: step, Path: candidateName, Err: errors.New("injected post-rename failure")}
	}
	t.Cleanup(func() { atomicWriteFault = nil })
}

// useFallbackPath points the installer fallback at a temporary file and returns
// its path, so a test can prove the failed request never consumed it.
func useFallbackPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "installer", "web-admin-bootstrap-token.txt")
	previous := InstallerBootstrapFallbackPath
	InstallerBootstrapFallbackPath = path
	t.Cleanup(func() { InstallerBootstrapFallbackPath = previous })
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("installer-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type accountWindowView struct {
	Commissioned        bool
	MustChange          bool
	Revision            int64
	SessionEpoch        int64
	LastChangeRequestID string
	TokenSettlePending  bool
}

func windowView(state ConsoleState) accountWindowView {
	return accountWindowView{
		Commissioned:        state.Account.Commissioned,
		MustChange:          state.Account.MustChange,
		Revision:            state.Account.PasswordRevision,
		SessionEpoch:        state.Account.SessionEpoch,
		LastChangeRequestID: state.Account.LastChangeRequestID,
		TokenSettlePending:  state.Account.TokenSettlePending,
	}
}

func requireWindowView(t *testing.T, label string, got, want accountWindowView) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: account window = %+v, want %+v", label, got, want)
	}
}

func requireTokenUnused(t *testing.T, vault *Vault) BootstrapTokenState {
	t.Helper()
	doc, err := vault.Store.LoadBootstrapToken()
	if err != nil {
		t.Fatalf("load bootstrap token: %v", err)
	}
	if doc.Used {
		t.Fatal("the bootstrap token must not be consumed by a failed request")
	}
	return doc
}

func requireFallbackPresent(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the installer fallback must still be present: %v", err)
	}
	if string(raw) != "installer-token\n" {
		t.Fatalf("the installer fallback changed: %q", raw)
	}
}

func requireHashBytes(t *testing.T, vault *Vault, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(vault.Store.Dir, AdminHashFileName))
	if err != nil {
		t.Fatalf("read admin hash: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("admin hash bytes changed: got %q want %q", got, want)
	}
}

func requireBindingMatches(t *testing.T, vault *Vault) {
	t.Helper()
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := vault.Store.LoadPasswordBinding()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.AdminHashSHA256 == nil {
		t.Fatal("the state document has no admin hash binding")
	}
	if *state.Account.AdminHashSHA256 != digest {
		t.Fatalf("binding %q != actual hash digest %q", *state.Account.AdminHashSHA256, digest)
	}
}

// The typed post-rename error is the seam every commit window relies on: it
// reports that the destination was already replaced, and the document really is
// the new payload.
func TestWriteFileAtomicPostRenameFailureIsTyped(t *testing.T) {
	for _, step := range []string{"open_dir", "sync_dir"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			postRenameFault(t, "doc", step, false)
			err := writeFileAtomic(dir, "doc", []byte("new payload\n"), 0o600)
			var typed *AtomicWriteError
			if !errors.As(err, &typed) {
				t.Fatalf("a post-rename failure must be typed, got %v", err)
			}
			if typed.Step != step || !typed.Committed() || typed.Path != filepath.Join(dir, "doc") {
				t.Fatalf("typed error = %+v", typed)
			}
			raw, readErr := os.ReadFile(filepath.Join(dir, "doc"))
			if readErr != nil || string(raw) != "new payload\n" {
				t.Fatalf("the rename must already have replaced the destination: %q err=%v", raw, readErr)
			}
		})
	}
}

// A state commit that fails after the rename left the new document on disk: the
// hash and root are rolled back and verified, but the full state is not the
// pre-change document, so the answer must be indeterminate, never
// root_password_rotation_failed.
func TestStateCommitPostRenameIsIndeterminate(t *testing.T) {
	for _, step := range []string{"open_dir", "sync_dir"} {
		t.Run(step, func(t *testing.T) {
			vault, host, current := activeWindowChangeFixture(t)
			before, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			postRenameFault(t, StateFileName, step, true)

			if _, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host); !errors.Is(err, ErrRootRotationUnverified) {
				t.Fatalf("a post-rename state failure must be indeterminate, got %v", err)
			} else if errors.Is(err, ErrRootRotationFailed) {
				t.Fatal("indeterminate must not reuse root_password_rotation_failed")
			}

			// The hash and root are still rolled back and proven; only the full
			// state document cannot be.
			record, loadErr := vault.Store.LoadPassword()
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if !record.Verify(current) || record.Verify("another-strong-password") {
				t.Fatal("the admin hash must be the pre-change record again")
			}
			credential, credErr := host.RootPasswordCredential(context.Background())
			if credErr != nil || credential != "shadow-root-initial" {
				t.Fatalf("root must be back on the pre-change credential: %q err=%v", credential, credErr)
			}

			// Counterexample to a clean-failure claim: the document is new.
			after, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			requireWindowView(t, "committed state", windowView(after), accountWindowView{
				Commissioned:        true,
				MustChange:          false,
				Revision:            before.Account.PasswordRevision + 1,
				SessionEpoch:        before.Account.SessionEpoch + 1,
				LastChangeRequestID: "req-rollback",
				TokenSettlePending:  false,
			})

			// The half-committed pair must fail closed on every path.
			if _, err := vault.Store.Status(); !errors.Is(err, ErrAccountStateInconsistent) {
				t.Fatalf("status must fail closed on the mismatched pair, got %v", err)
			}
			if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
				t.Fatalf("verify must fail closed instead of authenticating the old hash, got %v", err)
			}
			if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
				t.Fatalf("settle must fail closed on the mismatched pair, got %v", err)
			}
		})
	}
}

// The first password change is the commissioned/must-change window: a
// post-rename state failure must be indeterminate, keep the token and the
// installer fallback, and never let a later status settle consume them.
func TestFirstChangePostRenameStateWindowKeepsToken(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	fallback := useFallbackPath(t)
	setSSHWindow(t, vault, true, time.Hour)
	before, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	postRenameFault(t, StateFileName, "sync_dir", true)

	_, err = vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-first-postrename",
	}, host)
	if !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("a post-rename first-change failure must be indeterminate, got %v", err)
	}

	// The state is actually new: commissioned, must_change cleared, revision and
	// epoch bumped, the request recorded.
	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	requireWindowView(t, "first change", windowView(after), accountWindowView{
		Commissioned:        true,
		MustChange:          false,
		Revision:            before.Account.PasswordRevision + 1,
		SessionEpoch:        before.Account.SessionEpoch + 1,
		LastChangeRequestID: "req-first-postrename",
		TokenSettlePending:  true,
	})

	// The hash and root are back on their pre-change values.
	record, loadErr := vault.Store.LoadPassword()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if !record.Verify(DefaultPassword) || record.Verify("correct-horse-battery") {
		t.Fatal("the admin hash must be the pre-change record again")
	}
	credential, credErr := host.RootPasswordCredential(context.Background())
	if credErr != nil || credential != "shadow-root-initial" {
		t.Fatalf("root must be back on the pre-change credential: %q err=%v", credential, credErr)
	}

	// Neither the token document nor the installer fallback is consumed, even
	// though the document still carries the (inert) pending-settle flag.
	requireTokenUnused(t, vault)
	requireFallbackPresent(t, fallback)
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("a later settle must fail closed instead of burning the token, got %v", err)
	}
	requireTokenUnused(t, vault)
	requireFallbackPresent(t, fallback)
}

// A state commit that fails before the rename is the only clean failure: the
// full state is proven unchanged, the old password still authenticates and the
// token/fallback are untouched.
func TestStateCommitBeforeRenameIsProvenUnchanged(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = seedAccount(t, vault, server)
	token := readFallbackToken(t, server)
	fallback := useFallbackPath(t)
	setSSHWindow(t, vault, true, time.Hour)
	before, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	failures := 1
	vault.Store.fault = func(operation string) error {
		if operation != "state" || failures == 0 {
			return nil
		}
		failures--
		return errors.New("state write failed")
	}

	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-first-clean",
	}, host); !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("a pre-rename state failure must be root_password_rotation_failed, got %v", err)
	}

	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	requireWindowView(t, "unchanged", windowView(after), windowView(before))

	// The old password still logs in; the rejected new one does not.
	if result, err := vault.Verify(PrincipalAdminID, DefaultPassword); err != nil || !result.Match {
		t.Fatalf("the old password must still authenticate: %+v err=%v", result, err)
	}
	if _, err := vault.Verify(PrincipalAdminID, "correct-horse-battery"); err == nil {
		t.Fatal("the rejected new password must not authenticate")
	}
	requireTokenUnused(t, vault)
	requireFallbackPresent(t, fallback)
	if err := vault.SettleBootstrapToken(); err != nil {
		t.Fatalf("nothing is pending after a clean failure: %v", err)
	}
	requireTokenUnused(t, vault)
	requireFallbackPresent(t, fallback)
}

// ResetPassword must never delete admin.pbkdf2 after a possibly-committed state
// write, and the half-committed pair must fail closed.
func TestResetPasswordPostRenameStateWindowKeepsHash(t *testing.T) {
	vault, host, _ := newTestVault(t)
	_ = commissionAccount(t, vault, host)
	beforeHash, err := os.ReadFile(filepath.Join(vault.Store.Dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}
	before, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	postRenameFault(t, StateFileName, "open_dir", true)

	if _, err := vault.ResetPassword(PrincipalAdminID, "reset-password-123", nil); !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("a post-rename reset failure must be indeterminate, got %v", err)
	}
	// The hash file still exists and is the pre-reset record.
	requireHashBytes(t, vault, beforeHash)
	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if after.Account.PasswordRevision != before.Account.PasswordRevision+1 || after.Account.Commissioned {
		t.Fatalf("counterexample: the reset state is actually on disk: %+v", after.Account)
	}
	if _, err := vault.Verify(PrincipalAdminID, "correct-horse-battery"); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("the mismatched pair must fail closed instead of logging in, got %v", err)
	}
}

// A legacy (schema 1) document is migrated exactly once, under the lock, with
// the binding taken from the bytes on disk and re-read to prove the migration
// changed nothing else.
func TestLegacyDocumentMigratesOnceUnderTheLock(t *testing.T) {
	vault, host, dir := newTestVault(t)
	current := commissionAccount(t, vault, host)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	before := windowView(state)
	state.SchemaVersion = AccountSchemaVersionLegacy
	state.Account.AdminHashSHA256 = nil
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}

	snapshot, err := vault.Store.LoadConsistentAccount()
	if err != nil {
		t.Fatalf("a legacy document must migrate on the first consistent load: %v", err)
	}
	if snapshot.State.SchemaVersion != AccountSchemaVersion {
		t.Fatalf("migrated schema = %d", snapshot.State.SchemaVersion)
	}
	requireWindowView(t, "migration preserved the account", windowView(snapshot.State), before)
	requireBindingMatches(t, vault)
	raw, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil || !strings.Contains(string(raw), "admin_hash_sha256") {
		t.Fatalf("the migrated document must persist the binding: %s err=%v", raw, err)
	}
	if result, err := vault.Verify(PrincipalAdminID, current); err != nil || !result.Match {
		t.Fatalf("authentication after the migration: %+v err=%v", result, err)
	}
}

// A legacy migration that cannot persist fails closed and blocks every account
// operation instead of changing the password on an unbound pair.
func TestLegacyMigrationFailureBlocksAccountOperations(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	state.SchemaVersion = AccountSchemaVersionLegacy
	state.Account.AdminHashSHA256 = nil
	state.Account.TokenSettlePending = true
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}
	beforeHash, err := os.ReadFile(filepath.Join(vault.Store.Dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}
	vault.Store.fault = func(operation string) error {
		if operation == "state" {
			return errors.New("state write failed")
		}
		return nil
	}

	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current,
		NewPassword: "another-strong-password", RequestID: "req-migration",
	}, host); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("a password change must not run before the legacy binding is migrated, got %v", err)
	}
	if len(host.rotations) != 0 {
		t.Fatalf("no root rotation may run before the migration: %v", host.rotations)
	}
	requireHashBytes(t, vault, beforeHash)
	if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("verify must fail closed while the migration is blocked, got %v", err)
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("settle must fail closed while the migration is blocked, got %v", err)
	}

	// Once the write path recovers, the same operations work again.
	vault.Store.fault = nil
	if result, err := vault.Verify(PrincipalAdminID, current); err != nil || !result.Match {
		t.Fatalf("verify after the migration: %+v err=%v", result, err)
	}
	requireBindingMatches(t, vault)
}

// A current-schema document without the binding is corrupt, not legacy.
func TestCurrentSchemaWithoutBindingFailsClosed(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	state.Account.AdminHashSHA256 = nil
	if err := vault.Store.SaveState(state); err != nil {
		t.Fatal(err)
	}

	if _, err := vault.Store.LoadConsistentAccount(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("a schema-2 document without a binding must fail closed, got %v", err)
	}
	if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("verify must fail closed, got %v", err)
	}
	if _, err := vault.Store.Status(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("status must fail closed, got %v", err)
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("settle must fail closed, got %v", err)
	}
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current,
		NewPassword: "another-strong-password", RequestID: "req-unbound",
	}, host); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("change-password must fail closed, got %v", err)
	}
}

// Every path that consumes both the state and the hash must fail closed on a
// mismatched pair: verify, status, settle, the change-password replay and the
// SSH re-authentication. The wire answer is the dedicated binding code, mapped
// to 503 console_auth_unavailable without the old "password is unchanged"
// wording, and the rejection is audited with the binding reason.
func TestBindingMismatchFailsClosedAcrossPaths(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	current := commissionAccount(t, vault, host)
	committed, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: current,
		NewPassword: "another-strong-password", RequestID: "req-replay",
	}, host)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	other, err := NewPasswordRecord("other-strong-password", vault.Store.Iterations, committed.PasswordRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Store.SavePassword(other); err != nil {
		t.Fatal(err)
	}
	rotations := len(host.rotations)

	if _, err := vault.Verify(PrincipalAdminID, "another-strong-password"); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("verify: %v", err)
	}
	if _, err := vault.Store.Status(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("status: %v", err)
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("settle: %v", err)
	}
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: "another-strong-password",
		NewPassword: "a-third-strong-password", RequestID: "req-replay",
	}, host); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("replay: %v", err)
	}
	if len(host.rotations) != rotations {
		t.Fatal("no rotation may run on a mismatched pair")
	}

	verify := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbAuthVerify, RequestID: "req-binding-verify",
		Payload: mustJSON(VerifyPayload{Username: PrincipalAdminID, Password: "another-strong-password"}),
	}, 1000)
	if verify.OK || verify.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("auth-verify wire code = %+v", verify)
	}
	mapped := ErrorFromResponse(verify)
	if mapped.Status != http.StatusServiceUnavailable || mapped.Code != "console_auth_unavailable" {
		t.Fatalf("mapped answer = %+v", mapped)
	}
	if strings.Contains(mapped.Message, "password is unchanged") {
		t.Fatalf("the binding answer must not claim the password is unchanged: %q", mapped.Message)
	}

	status := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbStatus}, 1000)
	if status.OK || status.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("status wire code = %+v", status)
	}
	enable := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbSSHEnable, RequestID: "req-binding-ssh",
		Payload: mustJSON(SSHEnablePayload{AdminPassword: "another-strong-password", Actor: "admin"}),
	}, 1000)
	if enable.OK || enable.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("ssh re-authentication wire code = %+v", enable)
	}
	if len(host.rotations) != rotations {
		t.Fatal("the SSH re-authentication must not rotate root on a mismatched pair")
	}

	events := readLedgerEvents(t, filepath.Join(dir, RootAuditFileName))
	found := false
	for _, event := range events {
		if event.Action == "console.login_failed" && event.Details["reason_code"] == CodeAdminHashBindingMismatch {
			found = true
		}
	}
	if !found {
		t.Fatalf("the binding rejection must be audited with %s", CodeAdminHashBindingMismatch)
	}
}

// A mismatch must not burn the pending bootstrap token through the status
// settle, and must not remove the installer fallback.
func TestBindingMismatchDoesNotBurnPendingToken(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = seedAccount(t, vault, server)
	fallback := useFallbackPath(t)
	failures := 1
	vault.Store.fault = func(operation string) error {
		if operation == "bootstrap_token" && failures > 0 {
			failures--
			return errors.New("token document write failed")
		}
		return nil
	}
	token := readFallbackToken(t, server)
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-pending",
	}, host); err != nil {
		t.Fatalf("commit: %v", err)
	}
	state, err := vault.Store.LoadState()
	if err != nil || !state.Account.TokenSettlePending {
		t.Fatalf("the pending settle must remain after the failed bookkeeping: %+v err=%v", state.Account, err)
	}
	// Replace the hash so the committed pair no longer matches.
	other, err := NewPasswordRecord("other-strong-password", vault.Store.Iterations, state.Account.PasswordRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Store.SavePassword(other); err != nil {
		t.Fatal(err)
	}

	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbStatus}, 1000)
	if response.OK || response.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("status must fail closed: %+v", response)
	}
	requireTokenUnused(t, vault)
	requireFallbackPresent(t, fallback)
}

// A truncated hash is unreadable and a deleted hash with recorded account
// metadata is inconsistent: both refuse authentication.
func TestHashFileTruncatedOrDeletedFailsClosed(t *testing.T) {
	vault, host, _ := newTestVault(t)
	current := commissionAccount(t, vault, host)
	if err := os.WriteFile(filepath.Join(vault.Store.Dir, AdminHashFileName), []byte("truncated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(PrincipalAdminID, current); err == nil {
		t.Fatal("a truncated hash must not authenticate")
	}
	if err := os.Remove(filepath.Join(vault.Store.Dir, AdminHashFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("a deleted hash with account metadata must be inconsistent, got %v", err)
	}
	if _, err := vault.Store.Status(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("status must fail closed on a deleted hash, got %v", err)
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("settle must fail closed on a deleted hash, got %v", err)
	}
}

// A binding that exists but is empty, short or not lowercase hex is corrupt.
func TestMalformedBindingFailsClosed(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("z", 64)} {
		t.Run(value, func(t *testing.T) {
			vault, host, _ := newTestVault(t)
			current := commissionAccount(t, vault, host)
			state, err := vault.Store.LoadState()
			if err != nil {
				t.Fatal(err)
			}
			corrupt := value
			state.Account.AdminHashSHA256 = &corrupt
			if err := vault.Store.SaveState(state); err != nil {
				t.Fatal(err)
			}
			if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
				t.Fatalf("binding %q must fail closed, got %v", value, err)
			}
			if _, err := vault.Store.Status(); !errors.Is(err, ErrAccountStateInconsistent) {
				t.Fatalf("status with binding %q must fail closed, got %v", value, err)
			}
		})
	}
}

// Ordinary SSH window writes keep the binding field and the pair consistent.
func TestSSHWindowWritesPreserveBinding(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	current := commissionAccount(t, vault, host)
	requireBindingMatches(t, vault)

	enable := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbSSHEnable, RequestID: "req-ssh-binding-enable",
		Payload: mustJSON(SSHEnablePayload{AdminPassword: current, Hours: intPointer(1), Actor: "admin"}),
	}, 1000)
	if !enable.OK {
		t.Fatalf("ssh enable: %+v", enable)
	}
	requireBindingMatches(t, vault)

	disable := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbDisable}, 1000)
	if !disable.OK {
		t.Fatalf("ssh disable: %+v", disable)
	}
	requireBindingMatches(t, vault)
}

func intPointer(value int) *int { return &value }

// The SSH window sweeps (disable, reconcile, boot guard) never authenticate and
// never settle a token, so a mismatched pair must still close the window while
// leaving the credential, the binding and the token untouched.
func TestSSHWindowSweepsCloseWithoutAuthenticatingOnMismatch(t *testing.T) {
	server, vault, host, _ := newTestServer(t)
	_ = commissionAccount(t, vault, host)
	setSSHWindow(t, vault, true, time.Hour)
	hashPath := filepath.Join(vault.Store.Dir, AdminHashFileName)
	beforeState, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewPasswordRecord("other-strong-password", vault.Store.Iterations, beforeState.Account.PasswordRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Store.SavePassword(other); err != nil {
		t.Fatal(err)
	}
	beforeHash, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatal(err)
	}

	disable := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbDisable, RequestID: "req-sweep-disable",
		Payload: mustJSON(map[string]any{"actor": "admin"}),
	}, 1000)
	if !disable.OK {
		t.Fatalf("disable must still close the window on a mismatched pair: %+v", disable)
	}
	swept, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if swept.SSH.Enabled {
		t.Fatal("the window must be closed by the sweep")
	}
	if len(host.rotations) != 0 {
		t.Fatalf("the sweep must not rotate root: %v", host.rotations)
	}
	requireHashBytes(t, vault, beforeHash)
	if !sameStringPointer(swept.Account.AdminHashSHA256, beforeState.Account.AdminHashSHA256) {
		t.Fatal("the sweep must not rewrite the hash binding")
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("the sweep must not settle the token on a mismatched pair, got %v", err)
	}

	// Reconcile still settles the expired window closed on a mismatched pair,
	// leaving the credential and binding untouched.
	setSSHWindow(t, vault, false, -time.Minute)
	if response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbOfflineReconcile}, 0); !response.OK {
		t.Fatalf("reconcile must still settle the expired window closed: %+v", response)
	}
	swept, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if swept.SSH.Enabled || swept.SSH.Pending() {
		t.Fatalf("reconcile must leave the window closed: %+v", swept.SSH)
	}
	requireHashBytes(t, vault, beforeHash)
	if !sameStringPointer(swept.Account.AdminHashSHA256, beforeState.Account.AdminHashSHA256) {
		t.Fatal("reconcile must not rewrite the hash binding")
	}

	// The boot guard refuses a mismatched pair with the binding code (non-zero
	// exit) while still forcing the closed host baseline; it writes no state.
	setSSHWindow(t, vault, true, time.Hour)
	host.sshCalls = nil
	host.locks = 0
	response := server.dispatch(context.Background(), Request{Version: 1, Verb: VerbSSHBootGuard}, 0)
	if response.OK || response.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("the boot guard must fail closed on a mismatched pair: %+v", response)
	}
	if len(host.sshCalls) != 1 || host.sshCalls[0] != false || host.locks != 1 {
		t.Fatalf("the boot guard must enforce the closed baseline: calls=%v locks=%d", host.sshCalls, host.locks)
	}
	unwritten, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !unwritten.SSH.Enabled {
		t.Fatal("a mismatched boot guard must not rewrite state")
	}
	requireHashBytes(t, vault, beforeHash)
	if !sameStringPointer(unwritten.Account.AdminHashSHA256, beforeState.Account.AdminHashSHA256) {
		t.Fatal("the boot guard must not rewrite the hash binding")
	}
	if err := vault.SettleBootstrapToken(); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("the sweeps must not settle the token, got %v", err)
	}
}

// The other commit window: the admin hash write itself fails after its rename,
// and the rollback write fails the same way. The old hash bytes are not provably
// back, so the answer is indeterminate and the mismatched pair fails closed.
func TestPasswordCommitPostRenameIsIndeterminate(t *testing.T) {
	vault, host, current := activeWindowChangeFixture(t)
	before, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	postRenameFault(t, AdminHashFileName, "sync_dir", true)

	if _, err := vault.ChangePassword(context.Background(), rollbackChangeRequest(current), host); !errors.Is(err, ErrRootRotationUnverified) {
		t.Fatalf("a post-rename hash failure must be indeterminate, got %v", err)
	}
	// The state never committed, so its semantics and binding are the snapshot.
	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	requireWindowView(t, "state after the hash window", windowView(after), windowView(before))
	if !sameStringPointer(after.Account.AdminHashSHA256, before.Account.AdminHashSHA256) {
		t.Fatal("a failed password request must not rewrite the state binding")
	}
	// The directory sync failed on both the new-hash write and the rollback, so
	// durability is unproven even when the re-read shows the old bytes: the
	// answer stays indeterminate and the rejected new password never logs in.
	if _, err := vault.Verify(PrincipalAdminID, "another-strong-password"); err == nil {
		t.Fatal("the rejected new password must never authenticate")
	}
	if result, err := vault.Verify(PrincipalAdminID, current); err == nil {
		if !result.Match {
			t.Fatal("a successful verify must match the old password")
		}
		requireBindingMatches(t, vault)
	} else if !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("the old password may only work on a provably bound pair; got %v", err)
	}
	if err := vault.SettleBootstrapToken(); err != nil && !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("settle must not burn the token on an unproven pair: %v", err)
	}
}

// Every writer that replaces admin.pbkdf2 must persist the binding of the bytes
// it actually wrote in the same state write: seed, committed change, the
// rollback restore and reset.
func TestEveryHashWriterPersistsTheBinding(t *testing.T) {
	vault, host, _ := newTestVault(t)
	token := seedAccount(t, vault, nil)
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Account.AdminHashSHA256 == nil {
		t.Fatal("seed must persist the binding in its state write")
	}
	requireBindingMatches(t, vault)

	// Committed password change (first change / commission).
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: DefaultPassword,
		NewPassword: "correct-horse-battery", BootstrapToken: token, RequestID: "req-writer-change",
	}, host); err != nil {
		t.Fatalf("change: %v", err)
	}
	requireBindingMatches(t, vault)

	// Rollback restore: the new hash write fails before its rename, so the
	// previous bytes are written back by the rollback writer. The state must not
	// commit and the restored pair must still be bound.
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	before := windowView(state)
	failPassword := 1
	vault.Store.fault = func(operation string) error {
		if operation == "password" && failPassword > 0 {
			failPassword--
			return errors.New("admin hash write failed")
		}
		return nil
	}
	if _, err := vault.ChangePassword(context.Background(), ChangeRequest{
		Username: PrincipalAdminID, CurrentPassword: "correct-horse-battery",
		NewPassword: "another-strong-password", RequestID: "req-writer-rollback",
	}, host); !errors.Is(err, ErrRootRotationFailed) {
		t.Fatalf("a pre-rename hash failure must roll back cleanly, got %v", err)
	}
	vault.Store.fault = nil
	requireBindingMatches(t, vault)
	after, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	requireWindowView(t, "a failed hash write must not commit the state", windowView(after), before)

	// Committed reset.
	if _, err := vault.ResetPassword(PrincipalAdminID, "reset-password-123", nil); err != nil {
		t.Fatalf("reset: %v", err)
	}
	requireBindingMatches(t, vault)
	state, err = vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if !state.Account.MustChange || state.Account.Commissioned {
		t.Fatalf("the reset must return the account to UNCOMMISSIONED: %+v", state.Account)
	}
}
