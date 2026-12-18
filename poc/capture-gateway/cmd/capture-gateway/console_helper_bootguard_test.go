package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
)

type bootGuardRun struct {
	name string
	args []string
}

func newBootGuardTestHost(t *testing.T, failSSHD bool) (*consoleauth.SystemHost, *[]bootGuardRun, string) {
	t.Helper()
	dropIn := filepath.Join(t.TempDir(), "00-xbits-maintenance.conf")
	host := consoleauth.NewSystemHost()
	host.DropInPath = dropIn
	calls := &[]bootGuardRun{}
	host.Run = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, []byte, error) {
		*calls = append(*calls, bootGuardRun{name: name, args: args})
		base := filepath.Base(name)
		switch {
		case base == "sshd" && len(args) == 1 && args[0] == "-t":
			if failSSHD {
				return nil, []byte("sshd: simulated failure"), errors.New("sshd -t failed")
			}
			return nil, nil, nil
		case base == "sshd" && len(args) > 1 && args[0] == "-T":
			if failSSHD {
				return nil, []byte("sshd: simulated failure"), errors.New("sshd -T failed")
			}
			return []byte("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n"), nil, nil
		case base == "systemctl" && len(args) >= 2 && args[0] == "is-active":
			return []byte("inactive\n"), nil, nil
		case base == "passwd" && len(args) == 2 && args[0] == "-S":
			return []byte("root L 2026-01-01 0 99999 7 -1\n"), nil, nil
		default:
			return nil, nil, nil
		}
	}
	previous := bootGuardHost
	bootGuardHost = func() *consoleauth.SystemHost { return host }
	t.Cleanup(func() { bootGuardHost = previous })
	return host, calls, dropIn
}

func runBootGuardFallback(offline string) { forceClosedBaselineWithoutLedger(offline) }

func callsContain(calls []bootGuardRun, base string, args ...string) bool {
	for _, call := range calls {
		if filepath.Base(call.name) != base || len(call.args) != len(args) {
			continue
		}
		matches := true
		for i := range args {
			if call.args[i] != args[i] {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

// Ops 3: when the ledger cannot be opened the boot-guard fallback still forces
// the closed baseline: the closed drop-in is written, root is locked, and sshd
// is never reloaded open.
func TestBootGuardLedgerFailureForcesClosed(t *testing.T) {
	_, calls, dropIn := newBootGuardTestHost(t, false)
	runBootGuardFallback("ssh-boot-guard")
	raw, err := os.ReadFile(dropIn)
	if err != nil {
		t.Fatalf("the closed drop-in must be written: %v", err)
	}
	for _, want := range []string{"PermitRootLogin no", "PasswordAuthentication no", "KbdInteractiveAuthentication no"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("drop-in is not closed (%q missing): %s", want, raw)
		}
	}
	if !callsContain(*calls, "passwd", "-l", "root") {
		t.Fatalf("root was not locked: %+v", *calls)
	}
	if !callsContain(*calls, "passwd", "-S", "root") {
		t.Fatalf("the lock was not verified: %+v", *calls)
	}
	if callsContain(*calls, "systemctl", "reload", "ssh.service") {
		t.Fatal("the fallback must never reload sshd open")
	}
}

// Ops 3: both close steps are attempted even when ApplySSHD(false) fails.
func TestBootGuardLedgerFailureTriesBothSteps(t *testing.T) {
	_, calls, _ := newBootGuardTestHost(t, true)
	runBootGuardFallback("boot-guard")
	if !callsContain(*calls, "passwd", "-l", "root") {
		t.Fatalf("root must still be locked when the sshd close fails: %+v", *calls)
	}
}

// Only the boot-guard verb gets the ledger-failure fallback.
func TestBootGuardLedgerFailureIgnoresOtherVerbs(t *testing.T) {
	_, calls, _ := newBootGuardTestHost(t, false)
	runBootGuardFallback("auth-reset")
	if len(*calls) != 0 {
		t.Fatalf("a non boot-guard offline verb must not touch the host: %+v", *calls)
	}
}
