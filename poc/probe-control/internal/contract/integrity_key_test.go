package contract_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func rawHMACHex(key []byte, domain string, v contract.Value) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte(domain))
	_, _ = m.Write(contract.MustCanonicalize(v))
	return hex.EncodeToString(m.Sum(nil))
}

func forgeMAC(t *testing.T, key []byte, domain string, obj map[string]any) contract.Value {
	t.Helper()
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		t.Fatal(err)
	}
	withoutMAC := value.WithoutKeys("anchor_mac")
	return withoutMAC.WithField("anchor_mac", contract.StringValue(rawHMACHex(key, domain, withoutMAC)))
}

// TestIntegrityKeyMustBeExactly32Bytes covers the frozen §6.1/A8 rule at every
// MAC generation/verification and local key-load entry point.
func TestIntegrityKeyMustBeExactly32Bytes(t *testing.T) {
	g := loadGolden(t)
	goodKey := contracttest.PublicTestOnlyIntegrityKey()
	if len(goodKey) != contract.IntegrityKeySize {
		t.Fatalf("test key length = %d", len(goodKey))
	}
	badKeys := map[string][]byte{
		"zero": nil,
		"one":  {0x01},
		"31":   make([]byte, 31),
		"33":   make([]byte, 33),
	}
	for name := range badKeys {
		badKeys[name] = append([]byte(nil), badKeys[name]...)
	}

	for name, key := range badKeys {
		t.Run("domain_hmac_"+name, func(t *testing.T) {
			_, err := contract.DomainHMACHex(key, contract.DOMAIN_LOCAL_FILE_MAC, contract.StringValue("x"))
			if got := codeOf(err); got != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
				t.Fatalf("code = %q, want %s", got, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
			}
		})
	}

	if _, err := contract.DomainHMACHex(goodKey, contract.DOMAIN_LOCAL_FILE_MAC, contract.StringValue("x")); err != nil {
		t.Fatalf("32-byte key rejected: %v", err)
	}

	identityObject, err := goldenObject(g, "local_files", "identity_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	historyObject, err := goldenObject(g, "local_files", "history_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	progressObject, err := goldenObject(g, "local_files", "progress_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	ackObject, err := goldenObject(g, "local_files", "ack_txn_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	resetObject, err := goldenObject(g, "local_files", "reset_marker_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	keyringTxnObject, err := goldenObject(g, "local_files", "keyring_txn_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	swapObject, err := goldenObject(g, "local_files", "init_swap_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}
	keyringObject, err := goldenObject(g, "keyring", "protected_input_without_anchor_mac")
	if err != nil {
		t.Fatal(err)
	}

	type entry struct {
		name   string
		domain string
		obj    map[string]any
		parse  func(contract.Value, []byte) *contract.ValidationError
	}
	entries := []entry{
		{"identity", contract.DOMAIN_IDENTITY_MAC, identityObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseIdentityValue(v, key)
			return err
		}},
		{"progress", contract.DOMAIN_PROGRESS_MAC, progressObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseProgressValue(v, key)
			return err
		}},
		{"history", contract.DOMAIN_LOCAL_FILE_MAC, historyObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseHistoryValue(v, key)
			return err
		}},
		{"ack_txn", contract.DOMAIN_LOCAL_FILE_MAC, ackObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseAckTxnValue(v, key)
			return err
		}},
		{"reset_marker", contract.DOMAIN_LOCAL_FILE_MAC, resetObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseResetMarkerValue(v, key)
			return err
		}},
		{"keyring_txn", contract.DOMAIN_LOCAL_FILE_MAC, keyringTxnObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseKeyringTxnValue(v, key)
			return err
		}},
		{"init_swap", contract.DOMAIN_LOCAL_FILE_MAC, swapObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseInitSwapValue(v, key)
			return err
		}},
		{"keyring", contract.DOMAIN_LOCAL_FILE_MAC, keyringObject, func(v contract.Value, key []byte) *contract.ValidationError {
			_, err := contract.ParseKeyringValue(v, key)
			return err
		}},
	}

	for _, tc := range entries {
		for name, key := range badKeys {
			t.Run(tc.name+"_"+name, func(t *testing.T) {
				value := forgeMAC(t, key, tc.domain, tc.obj)
				if got := codeOf(tc.parse(value, key)); got != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
					t.Fatalf("code = %q, want %s", got, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
				}
			})
		}
		// Forged MAC computed with a short key must never be accepted by a
		// correct 32-byte key either.
		t.Run(tc.name+"_forged_short_key", func(t *testing.T) {
			value := forgeMAC(t, []byte{0x01}, tc.domain, tc.obj)
			if got := codeOf(tc.parse(value, goodKey)); got != contract.ERR_DISK_INTEGRITY {
				t.Fatalf("forged short-key MAC code = %q, want %s", got, contract.ERR_DISK_INTEGRITY)
			}
		})
	}

	t.Run("identity_end_to_end_short_key", func(t *testing.T) {
		sealed, err := contract.SealMacFile(mustValue(t, identityObject), goodKey, contract.DOMAIN_IDENTITY_MAC)
		if err != nil {
			t.Fatal(err)
		}
		raw := contract.MustCanonicalize(sealed)
		if _, err := contract.ParseIdentity(raw, goodKey); err != nil {
			t.Fatalf("32-byte key rejected sealed identity: %v", err)
		}
		for name, key := range badKeys {
			if _, err := contract.ParseIdentity(raw, key); codeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
				t.Fatalf("%s-byte key identity code = %q, want %s", name, codeOf(err), contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
			}
		}
		// A 1-byte-key MAC sealed and stored on disk must not be accepted by
		// the real 32-byte key.
		forgedValue := forgeMAC(t, []byte{0x01}, contract.DOMAIN_IDENTITY_MAC, identityObject)
		if _, verr := contract.ParseIdentityValue(forgedValue, goodKey); codeOf(verr) != contract.ERR_DISK_INTEGRITY {
			t.Fatalf("short-key identity forgery code = %q, want %s", codeOf(verr), contract.ERR_DISK_INTEGRITY)
		}
	})

	t.Run("seal_and_audit_mac", func(t *testing.T) {
		if _, err := contract.SealLocalFile(mustValue(t, identityObject), []byte{0x01}); codeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
			t.Fatalf("SealLocalFile short key code = %q", codeOf(err))
		}
		event, err := parseGoldenAuditEvent(g, "genesis_admin_init")
		if err != nil {
			t.Fatal(err)
		}
		if got := codeOf(contract.VerifyAuditEventMAC(event, []byte{0x01})); got != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
			t.Fatalf("VerifyAuditEventMAC short key code = %q", got)
		}
		if _, _, err := contract.BuildHistory(
			event.ProbeID, event.IdentityEpoch,
			timeNowForTest(), nil, []byte{0x01},
		); codeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
			t.Fatalf("BuildHistory short key code = %q", codeOf(err))
		}
	})
}

func mustValue(t *testing.T, obj map[string]any) contract.Value {
	t.Helper()
	value, err := parseGoldenObjectValue(obj)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func timeNowForTest() (t time.Time) {
	return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
}
