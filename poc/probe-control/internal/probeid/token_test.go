package probeid

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestEnrollmentTokenShapeAndTTL(t *testing.T) {
	token, rec, err := GenerateEnrollmentToken(testNow, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 43 {
		t.Fatalf("token length = %d, want 43", len(token))
	}
	if rec.ExpiresAt != formatTimestamp(testNow.Add(900*time.Second)) {
		t.Fatalf("expires = %s", rec.ExpiresAt)
	}
	if rec.SHA256 == token || bytes.Contains([]byte(rec.SHA256), []byte(token)) {
		t.Fatal("record contains plaintext token")
	}
	if err := rec.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentTokenSingleUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	token, rec, _ := GenerateEnrollmentToken(testNow, 1)
	if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(token)) {
		t.Fatal("plaintext token persisted")
	}
	if _, err := ConsumeEnrollmentToken(path, token, 1, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeEnrollmentToken(path, token, 1, testNow); CodeOf(err) != CodeTokenUsed {
		t.Fatalf("reuse code = %q", CodeOf(err))
	}
}

func TestEnrollmentTokenExpiryAndEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	token, rec, _ := GenerateEnrollmentToken(testNow, 2)
	if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeEnrollmentToken(path, token, 1, testNow); CodeOf(err) != CodeBindingEpoch {
		t.Fatalf("epoch code = %q", CodeOf(err))
	}
	if _, err := ConsumeEnrollmentToken(path, token, 2, testNow.Add(901*time.Second)); CodeOf(err) != CodeTokenExpired {
		t.Fatalf("expiry code = %q", CodeOf(err))
	}
}

func TestReissuedTokenInvalidatesPrevious(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	oldToken, oldRec, _ := GenerateEnrollmentToken(testNow, 1)
	if err := SaveEnrollmentTokenRecord(path, oldRec); err != nil {
		t.Fatal(err)
	}
	newToken, newRec, _ := GenerateEnrollmentToken(testNow.Add(time.Second), 1)
	if err := SaveEnrollmentTokenRecord(path, newRec); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeEnrollmentToken(path, oldToken, 1, testNow); CodeOf(err) != CodeTokenInvalid {
		t.Fatalf("old token code = %q", CodeOf(err))
	}
	if _, err := ConsumeEnrollmentToken(path, newToken, 1, testNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestTokenDeliveryOrderAndFallback(t *testing.T) {
	var console, tty bytes.Buffer
	token, _, _ := GenerateEnrollmentToken(testNow, 1)
	where, err := DeliverEnrollmentToken(token, TokenSinks{Console: &console, ConsoleTTY: true, TTY1: &tty, TTY1TTY: true, FallbackPath: filepath.Join(t.TempDir(), "fallback.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if where != "/dev/console" || console.String() != token+"\n" || tty.Len() != 0 {
		t.Fatalf("console delivery wrong: where=%s tty=%q", where, tty.String())
	}
	fallback := filepath.Join(t.TempDir(), "fallback.txt")
	where, err = DeliverEnrollmentToken(token, TokenSinks{FallbackPath: fallback})
	if err != nil {
		t.Fatal(err)
	}
	if where != fallback {
		t.Fatalf("fallback where = %s", where)
	}
	info, err := os.Stat(fallback)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("fallback mode = %o", info.Mode().Perm())
	}
}

func TestConsumeEnrollmentTokenConcurrentDoubleSpend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrollment-token.json")
	token, rec, _ := GenerateEnrollmentToken(testNow, 1)
	if err := SaveEnrollmentTokenRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ConsumeEnrollmentToken(path, token, 1, testNow)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	var success, used int
	for err := range results {
		switch CodeOf(err) {
		case "":
			success++
		case CodeTokenUsed:
			used++
		default:
			t.Fatalf("unexpected consume error: %v", err)
		}
	}
	if success != 1 || used != 1 {
		t.Fatalf("success=%d used=%d, want 1/1", success, used)
	}
}

func TestTokenDeliverySkipsNonTTYConsole(t *testing.T) {
	var console bytes.Buffer
	token, _, _ := GenerateEnrollmentToken(testNow, 1)
	fallback := filepath.Join(t.TempDir(), "fallback.txt")
	where, err := DeliverEnrollmentToken(token, TokenSinks{Console: &console, ConsoleTTY: false, FallbackPath: fallback})
	if err != nil {
		t.Fatal(err)
	}
	if where != fallback || console.Len() != 0 {
		t.Fatalf("non-tty console was treated as delivered: where=%s console=%q", where, console.String())
	}
}
