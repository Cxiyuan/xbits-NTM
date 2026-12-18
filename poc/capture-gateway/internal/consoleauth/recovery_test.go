package consoleauth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mismatchPair makes the stored admin hash no longer the one the state document
// was committed with and proves the pair fails closed.
func mismatchPair(t *testing.T, vault *Vault, current string) {
	t.Helper()
	state, err := vault.Store.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewPasswordRecord("other-strong-password", vault.Store.Iterations, state.Account.PasswordRevision)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Store.SavePassword(other); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Verify(PrincipalAdminID, current); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("setup mismatch: %v", err)
	}
}

// The review reproduction: an offline auth-reset on a binding mismatch must
// answer the dedicated binding code (503 console_auth_unavailable), never
// E_INTERNAL, and must not change the pair.
func TestRecoveryReproMismatchReset(t *testing.T) {
	server, vault, host, dir := newTestServer(t)
	current := commissionAccount(t, vault, host)
	mismatchPair(t, vault, current)
	stateBefore, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	hashBefore, err := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}

	response := server.dispatch(context.Background(), Request{
		Version: 1, Verb: VerbAuthReset, RequestID: "recovery-reset",
		Payload: mustJSON(SeedPayload{Principal: PrincipalAdminID, Password: "reset-password-123", Source: "recovery"}),
	}, 0)
	if response.OK {
		t.Fatalf("an offline reset must not succeed on a mismatched pair: %+v", response)
	}
	if response.Code != CodeAdminHashBindingMismatch {
		t.Fatalf("auth-reset mismatch code = %q, want %q (never E_INTERNAL)", response.Code, CodeAdminHashBindingMismatch)
	}
	mapped := ErrorFromResponse(response)
	if mapped.Status != http.StatusServiceUnavailable || mapped.Code != "console_auth_unavailable" {
		t.Fatalf("mapped answer = %+v", mapped)
	}
	// The reset must not touch either document nor force a new binding.
	stateAfter, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	hashAfter, err := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}
	if string(stateBefore) != string(stateAfter) || string(hashBefore) != string(hashAfter) {
		t.Fatal("a refused reset must leave the state and the hash untouched")
	}
	events := readLedgerEvents(t, filepath.Join(dir, RootAuditFileName))
	found := false
	for _, event := range events {
		if event.Action == "console.auth_reset" && event.Outcome == "failed" &&
			event.Details["reason_code"] == CodeAdminHashBindingMismatch {
			found = true
		}
	}
	if !found {
		t.Fatalf("the refused reset must be audited with %s", CodeAdminHashBindingMismatch)
	}
}

// The ordinary (non-offline) reset path runs through the same consistent loader
// and must stay fail-closed; it is not widened into a force-rebind.
func TestResetPasswordFailsClosedOnBindingMismatch(t *testing.T) {
	vault, host, dir := newTestVault(t)
	current := commissionAccount(t, vault, host)
	mismatchPair(t, vault, current)
	stateBefore, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	hashBefore, err := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.ResetPassword(PrincipalAdminID, "reset-password-123", nil); !errors.Is(err, ErrAccountStateInconsistent) {
		t.Fatalf("ResetPassword must fail closed on a mismatch, got %v", err)
	}
	stateAfter, _ := os.ReadFile(filepath.Join(dir, StateFileName))
	hashAfter, _ := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if string(stateBefore) != string(stateAfter) || string(hashBefore) != string(hashAfter) {
		t.Fatal("a refused reset must leave both documents untouched")
	}
}

// Documented recovery 1: restore state.json AND admin.pbkdf2 from the same
// backup timestamp. The pair becomes consistent again and the old password
// keeps working.
func TestDocumentedRecoveryRestoreBackupPair(t *testing.T) {
	vault, host, dir := newTestVault(t)
	current := commissionAccount(t, vault, host)
	stateBackup, err := os.ReadFile(filepath.Join(dir, StateFileName))
	if err != nil {
		t.Fatal(err)
	}
	hashBackup, err := os.ReadFile(filepath.Join(dir, AdminHashFileName))
	if err != nil {
		t.Fatal(err)
	}
	mismatchPair(t, vault, current)

	// The documented restore copies both files back together with no helper
	// running; the vault lock is the test's stand-in for "no helper".
	if err := os.WriteFile(filepath.Join(dir, StateFileName), stateBackup, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, AdminHashFileName), hashBackup, 0o600); err != nil {
		t.Fatal(err)
	}
	requireBindingMatches(t, vault)
	if result, err := vault.Verify(PrincipalAdminID, current); err != nil || !result.Match {
		t.Fatalf("the restored pair must authenticate the backed-up password: %+v err=%v", result, err)
	}
	status, err := vault.Store.Status()
	if err != nil || !status.Account.Initialized || !status.Account.Commissioned {
		t.Fatalf("restored status = %+v err=%v", status, err)
	}
}

// Documented recovery 2: move BOTH account documents (and the token documents)
// away, then auth-seed. The account is re-initialized and bound again.
func TestDocumentedRecoveryReseedAfterMovingBothFiles(t *testing.T) {
	vault, host, dir := newTestVault(t)
	current := commissionAccount(t, vault, host)
	mismatchPair(t, vault, current)
	backup := t.TempDir()
	for _, name := range []string{StateFileName, AdminHashFileName, BootstrapTokenFileName} {
		source := filepath.Join(dir, name)
		if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(source, filepath.Join(backup, name)); err != nil {
			t.Fatal(err)
		}
	}

	result, err := vault.Seed(PrincipalAdminID, "recovery-bootstrap-123", "recovery", nil)
	if err != nil {
		t.Fatalf("auth-seed after moving both files: %v", err)
	}
	if result.Status.PasswordRevision != 1 || result.Status.Commissioned || !result.Status.MustChange {
		t.Fatalf("seeded status = %+v", result.Status)
	}
	requireBindingMatches(t, vault)
	if result, err := vault.Verify(PrincipalAdminID, "recovery-bootstrap-123"); err != nil || !result.Match {
		t.Fatalf("the seed password must authenticate: %+v err=%v", result, err)
	}
	if _, err := vault.Verify(PrincipalAdminID, current); err == nil {
		t.Fatal("the pre-recovery password must no longer authenticate")
	}
}

// The operationally documented recovery wording must stay executable and must
// not drift back to the claim that an offline reset repairs a binding mismatch.
func TestDeploymentDocumentsTheTwoStepRecovery(t *testing.T) {
	deployment, err := os.ReadFile("../../deploy/DEPLOYMENT.txt")
	if err != nil {
		t.Fatalf("read DEPLOYMENT.txt: %v", err)
	}
	text := string(deployment)
	for _, required := range []string{
		"Recovery is exactly one of two procedures",
		"systemctl stop capture-gateway xbits-console-helper.socket xbits-console-ssh-expiry.timer",
		"console-helper --offline ssh-boot-guard",
		"ssh-boot-guard proves the credential/state pair first",
		"non-zero exit from this command on an unproven",
		"restore /etc/shadow",
		"Copy state.json AND",
		"Restoring the files does not itself",
		"mv state.json admin.pbkdf2 bootstrap-token.json",
		"--offline auth-seed",
		"cannot repair a binding",
		"Never restore or remove only one of",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("DEPLOYMENT.txt is missing %q", required)
		}
	}
	// Step 0 must stop every writer and force the SSH baseline before the
	// backup copy; path 1 must restore the pair, re-run the boot guard, then
	// start the units; path 2 must start the timer and helper socket before the
	// gateway.
	step0 := text[:strings.Index(text, "Recovery is exactly one of two procedures")]
	requireOrder(t, "step 0", step0,
		"systemctl stop capture-gateway xbits-console-helper.socket xbits-console-ssh-expiry.timer",
		"--offline ssh-boot-guard",
		"cp -a /var/lib/xbits-ntm/console")
	path1 := text[strings.Index(text, "1) Restore a backup pair"):strings.Index(text, "2) If no consistent backup pair")]
	requireOrder(t, "path 1", path1,
		"Copy state.json AND",
		"--offline ssh-boot-guard",
		"systemctl start xbits-console-helper.socket",
		"systemctl start xbits-console-ssh-expiry.timer",
		"systemctl start capture-gateway")
	path2 := text[strings.Index(text, "2) If no consistent backup pair"):]
	requireOrder(t, "path 2", path2,
		"mv state.json admin.pbkdf2 bootstrap-token.json",
		"--offline auth-seed",
		"systemctl start xbits-console-helper.socket",
		"systemctl start xbits-console-ssh-expiry.timer",
		"systemctl start capture-gateway")
	for _, stale := range []string{
		"Without such a pair, reset offline (supported path)",
		"Manual repair, only when you have positively decided",
		"keep the credential that the live admin.pbkdf2 currently holds",
	} {
		if strings.Contains(text, stale) {
			t.Fatalf("DEPLOYMENT.txt still contains the stale recovery claim %q", stale)
		}
	}
	known, err := os.ReadFile("../../deploy/known-deviations.txt")
	if err != nil {
		t.Fatalf("read known-deviations.txt: %v", err)
	}
	if !strings.Contains(string(known), "cannot repair a mismatch") {
		t.Fatal("known-deviations.txt must state that auth-reset cannot repair a mismatch")
	}
}

// requireOrder fails unless every token appears once in order inside the
// documented section.
func requireOrder(t *testing.T, section string, text string, tokens ...string) {
	t.Helper()
	position := 0
	for _, token := range tokens {
		index := strings.Index(text[position:], token)
		if index < 0 {
			t.Fatalf("%s: %q is missing or out of order", section, token)
		}
		position += index + len(token)
	}
}
