package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

// goldenValue loads one frozen golden vector section and re-parses it with the
// strict contract parser. The golden file as a whole is read with encoding/json
// (it is test-only fixture data), exactly like the contract package tests do;
// nothing from it is copied into the store.
func goldenValue(t *testing.T, path ...string) contract.Value {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(contracttest.GoldenVectors()))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	var cursor any = root
	for _, key := range path {
		m, ok := cursor.(map[string]any)
		if !ok {
			t.Fatalf("golden path %v is not an object", path)
		}
		cursor, ok = m[key]
		if !ok {
			t.Fatalf("golden vector is missing %v", path)
		}
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		t.Fatalf("marshal golden %v: %v", path, err)
	}
	v, verr := contract.ParseStrictJSON(raw, contract.DefaultParseLimits)
	if verr != nil {
		t.Fatalf("parse golden %v: %v", path, verr)
	}
	return v
}

func goldenString(t *testing.T, path ...string) string {
	t.Helper()
	s, ok := goldenValue(t, path...).String()
	if !ok {
		t.Fatalf("golden %v is not a string", path)
	}
	return s
}

// openTestStore opens a store in a fresh temporary root and, when key is
// non-nil, writes it to the protected integrity.key file. Tests use the same
// disk path as production; there is no in-memory key injection constructor.
func openTestStore(t *testing.T, key []byte) *Store {
	t.Helper()
	root := t.TempDir() + "/probe-control"
	s, err := Open(Options{Root: root})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if len(key) > 0 {
		if err := os.WriteFile(s.path(FileNameIntegrityKey), key, 0o600); err != nil {
			t.Fatalf("write test integrity key: %v", err)
		}
	}
	return s
}

// writeGoldenIdentity writes the frozen golden identity vector (test-only key)
// into the store root. It is only used to exercise the read path; the schema is
// never copied into the store.
func writeGoldenIdentity(t *testing.T, s *Store, tamperMAC bool) {
	t.Helper()
	input := goldenValue(t, "local_files", "identity_input_without_anchor_mac")
	mac := goldenString(t, "local_files", "identity_mac_test_only")
	if tamperMAC {
		mac = strings.Repeat("a", 64)
	}
	sealed := input.WithField("anchor_mac", contract.StringValue(mac))
	raw, verr := contract.Canonicalize(sealed)
	if verr != nil {
		t.Fatalf("canonicalize golden identity: %v", verr)
	}
	if err := os.WriteFile(s.path(FileNameIdentity), append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write golden identity: %v", err)
	}
}

func TestReadIdentityFromFrozenGoldenVector(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	s := openTestStore(t, key)
	writeGoldenIdentity(t, s, false)

	identity, present, err := s.ReadIdentity()
	if err != nil {
		t.Fatalf("ReadIdentity: %v", err)
	}
	if !present {
		t.Fatalf("ReadIdentity reported absent for an existing file")
	}
	if !identity.Initialized {
		t.Fatalf("golden identity must parse as initialized")
	}
	if identity.IdentityEpoch == "" || identity.ProbeID == "" {
		t.Fatalf("identity is missing frozen fields: %+v", identity)
	}
}

func TestReadIdentityRejectsTamperedMAC(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	s := openTestStore(t, key)
	writeGoldenIdentity(t, s, true)

	_, _, err := s.ReadIdentity()
	if code := errorCodeOf(err); code != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("tampered identity code = %q (%v), want %q", code, err, contract.ERR_DISK_INTEGRITY)
	}
}

func TestReadAbsentDocumentsAreNotErrors(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())

	if _, present, err := s.ReadStateFile(); present || err != nil {
		t.Fatalf("absent state.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadStatePrevFile(); present || err != nil {
		t.Fatalf("absent state.prev.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadHistory(); present || err != nil {
		t.Fatalf("absent history.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadAppliedFile(); present || err != nil {
		t.Fatalf("absent applied.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadOutboxFile(); present || err != nil {
		t.Fatalf("absent outbox.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadQuarantineFile(); present || err != nil {
		t.Fatalf("absent quarantine.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadAlertsFile(); present || err != nil {
		t.Fatalf("absent alerts.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadStateTxn(); present || err != nil {
		t.Fatalf("absent txn.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadAckTxn(); present || err != nil {
		t.Fatalf("absent ack.txn.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadResetMarker(); present || err != nil {
		t.Fatalf("absent reset.marker: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadKeyringTxn(); present || err != nil {
		t.Fatalf("absent keyring.txn.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadKeyring(); present || err != nil {
		t.Fatalf("absent platform-signing-keys.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadInitSwap(); present || err != nil {
		t.Fatalf("absent init-swap.json: present=%v err=%v", present, err)
	}
	if _, present, err := s.ReadProgress(); present || err != nil {
		t.Fatalf("absent progress: present=%v err=%v", present, err)
	}
}

func TestWriteReadAlertsRoundTrip(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if err := s.WriteAlertsFile(contract.AlertsFile{}); err != nil {
		t.Fatalf("WriteAlertsFile: %v", err)
	}
	read, present, err := s.ReadAlertsFile()
	if err != nil {
		t.Fatalf("ReadAlertsFile: %v", err)
	}
	if !present {
		t.Fatal("ReadAlertsFile reported absent after write")
	}
	if len(read.Alerts) != 0 {
		t.Fatalf("alerts round-trip changed content: %+v", read.Alerts)
	}

	// The stored bytes are canonical JCS plus one LF, mode 0600.
	info, statErr := os.Stat(s.path(FileNameAlerts))
	if statErr != nil {
		t.Fatalf("stat alerts: %v", statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("alerts mode = %#o, want 0600", info.Mode().Perm())
	}
	data, readErr := os.ReadFile(s.path(FileNameAlerts))
	if readErr != nil {
		t.Fatalf("read alerts bytes: %v", readErr)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("protected JSON document must end with LF")
	}
	parsed, verr := contract.ParseStrictJSON(data, contract.DefaultParseLimits)
	if verr != nil {
		t.Fatalf("stored alerts is not strict JSON: %v", verr)
	}
	canonical, verr := contract.Canonicalize(parsed)
	if verr != nil {
		t.Fatalf("canonicalize stored alerts: %v", verr)
	}
	if !bytes.Equal(append(canonical, '\n'), data) {
		t.Fatal("stored alerts is not canonical JCS plus LF")
	}
	if _, ok := parsed.WithoutKeys("anchor_mac").Lookup("alerts"); !ok {
		t.Fatal("stored alerts is missing the alerts field")
	}
}

func TestWriteReadHistoryRoundTrip(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	h := contract.History{
		ProbeID:       "probe-19644-01",
		IdentityEpoch: "33333333-3333-4333-8333-333333333333",
		UpdatedAt:     time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
	}
	if err := s.WriteHistory(h); err != nil {
		t.Fatalf("WriteHistory: %v", err)
	}
	read, present, err := s.ReadHistory()
	if err != nil {
		t.Fatalf("ReadHistory: %v", err)
	}
	if !present {
		t.Fatal("ReadHistory reported absent after write")
	}
	if read.ProbeID != h.ProbeID || read.IdentityEpoch != h.IdentityEpoch {
		t.Fatalf("history round-trip changed identity: %+v", read)
	}
	if len(read.Entries) != 0 {
		t.Fatalf("history round-trip changed entries: %+v", read.Entries)
	}
}

func TestWritePendingBuildConstructorsFailClosed(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())

	cases := []struct {
		name  string
		write func() error
	}{
		{"identity", func() error { return s.WriteIdentity(contract.Identity{}) }},
		{"progress", func() error { return s.WriteProgress(contract.Progress{}) }},
		{"ack_txn", func() error { return s.WriteAckTxn(contract.AckTxn{}) }},
		{"reset_marker", func() error { return s.WriteResetMarker(contract.ResetMarker{}) }},
		{"keyring_txn", func() error { return s.WriteKeyringTxn(contract.KeyringTxn{}) }},
		{"init_swap", func() error { return s.WriteInitSwap(contract.InitSwap{}) }},
		{"keyring", func() error { return s.WriteKeyring(contract.Keyring{}) }},
	}
	for _, tc := range cases {
		err := tc.write()
		if !errors.Is(err, ErrP1BBuildPending) {
			t.Fatalf("%s write = %v, want ErrP1BBuildPending", tc.name, err)
		}
	}
	// A pending write must not create a file.
	if _, err := os.Stat(s.path(FileNameIdentity)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending identity write left a file behind: %v", err)
	}
	// The key invariant still applies before the pending check.
	if err := writeLocal(s, identityCodec, make([]byte, IntegrityKeySize-1), contract.Identity{}); errorCodeOf(err) != contract.ERR_INTEGRITY_KEY_UNAVAILABLE {
		t.Fatalf("pending write with short key = %v, want ERR_INTEGRITY_KEY_UNAVAILABLE", err)
	}
}

func TestReadLocalRejectsOversizeDocument(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	// progress uses SmallParseLimits (32 KiB).
	data := append(bytes.Repeat([]byte(" "), contract.SmallParseLimits.MaxBytes+1), '\n')
	if err := os.WriteFile(s.path(FileNameProgress), data, 0o600); err != nil {
		t.Fatalf("write oversize progress: %v", err)
	}
	if _, _, err := s.ReadProgress(); errorCodeOf(err) != contract.ERR_LIMIT {
		t.Fatalf("oversize progress read = %v, want ERR_LIMIT", err)
	}
}

func TestInitSwapCodecUsesParentSiblingDirectory(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if initSwapCodec.location != locationParent {
		t.Fatalf("init-swap codec location = %v, want locationParent", initSwapCodec.location)
	}
	if got := s.codecDir(initSwapCodec.location); got == s.root {
		t.Fatal("init-swap must not live inside the protected state directory")
	}
	// A pending write must not create the record in either directory.
	if err := s.WriteInitSwap(contract.InitSwap{}); !errors.Is(err, ErrP1BBuildPending) {
		t.Fatalf("WriteInitSwap = %v, want ErrP1BBuildPending", err)
	}
	if _, err := os.Lstat(filepath.Join(s.codecDir(locationParent), FileNameInitSwap)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending init-swap write left a parent record: %v", err)
	}
}

func TestReadLocalRejectsSymlinkedDocument(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	target := t.TempDir() + "/target.json"
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Symlink(target, s.path(FileNameStateFile)); err != nil {
		t.Fatalf("symlink state.json: %v", err)
	}
	if _, _, err := s.ReadStateFile(); errorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("symlinked state read = %v, want ERR_DISK_INTEGRITY", err)
	}
}
