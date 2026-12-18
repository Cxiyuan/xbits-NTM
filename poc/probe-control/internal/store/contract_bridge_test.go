package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
		if err := os.WriteFile(s.path(contract.LocalIntegrityKeyFile), key, 0o600); err != nil {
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
	if err := os.WriteFile(s.path(contract.LocalIdentityFile), append(raw, '\n'), 0o600); err != nil {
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
	if code := contract.ErrorCodeOf(err); code != contract.ERR_DISK_INTEGRITY {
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
	info, statErr := os.Stat(s.path(contract.LocalAlertsFile))
	if statErr != nil {
		t.Fatalf("stat alerts: %v", statErr)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("alerts mode = %#o, want 0600", info.Mode().Perm())
	}
	data, readErr := os.ReadFile(s.path(contract.LocalAlertsFile))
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

// seededGoldenDoc writes one frozen golden local document to its A4 location
// after sealing it with the test-only key, and returns the exact bytes (JCS +
// LF) that the derived Build* output must reproduce byte for byte.
func seededGoldenDoc(t *testing.T, s *Store, goldenKey, name, domain string, location localLocation) []byte {
	t.Helper()
	input := goldenValue(t, "local_files", goldenKey)
	sealed, verr := contract.SealMacFile(input, contracttest.PublicTestOnlyIntegrityKey(), domain)
	if verr != nil {
		t.Fatalf("seal golden %s: %v", goldenKey, verr)
	}
	body := append(contract.MustCanonicalize(sealed), '\n')
	path := filepath.Join(s.codecDir(location), name)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("seed golden %s: %v", name, err)
	}
	return body
}

func TestWriteBuildersRoundTripFrozenGolden(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	cases := []struct {
		name      string
		goldenKey string
		fileName  string
		domain    string
		location  localLocation
		roundTrip func(*Store) error
	}{
		{
			"identity", "identity_input_without_anchor_mac", contract.LocalIdentityFile, contract.DOMAIN_IDENTITY_MAC, locationStateDir,
			func(s *Store) error {
				v, _, err := s.ReadIdentity()
				if err != nil {
					return err
				}
				return s.WriteIdentity(v)
			},
		},
		{
			"progress", "progress_input_without_anchor_mac", contract.LocalProgressFile, contract.DOMAIN_PROGRESS_MAC, locationStateDir,
			func(s *Store) error {
				v, _, err := s.ReadProgress()
				if err != nil {
					return err
				}
				return s.WriteProgress(v)
			},
		},
		{
			"ack_txn", "ack_txn_input_without_anchor_mac", contract.LocalAckTxnFile, contract.DOMAIN_LOCAL_FILE_MAC, locationStateDir,
			func(s *Store) error {
				v, _, err := s.ReadAckTxn()
				if err != nil {
					return err
				}
				return s.WriteAckTxn(v)
			},
		},
		{
			"reset_marker", "reset_marker_input_without_anchor_mac", contract.LocalResetMarkerFile, contract.DOMAIN_LOCAL_FILE_MAC, locationStateDir,
			func(s *Store) error {
				v, _, err := s.ReadResetMarker()
				if err != nil {
					return err
				}
				return s.WriteResetMarker(v)
			},
		},
		{
			"keyring_txn", "keyring_txn_input_without_anchor_mac", contract.LocalKeyringTxnFile, contract.DOMAIN_LOCAL_FILE_MAC, locationStateDir,
			func(s *Store) error {
				v, _, err := s.ReadKeyringTxn()
				if err != nil {
					return err
				}
				return s.WriteKeyringTxn(v)
			},
		},
		{
			"init_swap", "init_swap_input_without_anchor_mac", contract.InitSwapFileName, contract.DOMAIN_LOCAL_FILE_MAC, locationParent,
			func(s *Store) error {
				v, _, err := s.ReadInitSwap()
				if err != nil {
					return err
				}
				return s.WriteInitSwap(v)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := openTestStore(t, key)
			want := seededGoldenDoc(t, s, tc.goldenKey, tc.fileName, tc.domain, tc.location)
			if err := tc.roundTrip(s); err != nil {
				t.Fatalf("%s round trip: %v", tc.name, err)
			}
			got, err := os.ReadFile(filepath.Join(s.codecDir(tc.location), tc.fileName))
			if err != nil {
				t.Fatalf("read back %s: %v", tc.fileName, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s Build output changed the frozen bytes: got %q want %q", tc.name, got, want)
			}
		})
	}
}

func TestWriteKeyringRoundTrip(t *testing.T) {
	key := contracttest.PublicTestOnlyIntegrityKey()
	s := openTestStore(t, key)

	inputRaw := goldenValue(t, "keyring", "protected_input_without_anchor_mac")
	keys, ok := inputRaw.Lookup("keys")
	if !ok {
		t.Fatal("golden keyring input has no keys")
	}
	revision, ok := inputRaw.Lookup("keyring_revision")
	if !ok {
		t.Fatal("golden keyring input has no keyring_revision")
	}
	input, verr := contract.ParseKeyringInputValue(contract.ObjectValue(map[string]contract.Value{
		"schema":           contract.StringValue(contract.SchemaKeyringBootstrap),
		"keyring_revision": revision,
		"keys":             keys,
	}))
	if verr != nil {
		t.Fatalf("parse golden keyring input: %v", verr)
	}
	wrapped, _, verr := contract.WrapKeyring(input, "probe-19644-01", "33333333-3333-4333-8333-333333333333", key)
	if verr != nil {
		t.Fatalf("wrap golden keyring: %v", verr)
	}
	if err := s.WriteKeyring(wrapped); err != nil {
		t.Fatalf("WriteKeyring: %v", err)
	}
	first, err := os.ReadFile(s.path(contract.LocalKeyringFile))
	if err != nil {
		t.Fatalf("read keyring bytes: %v", err)
	}
	read, present, err := s.ReadKeyring()
	if err != nil || !present {
		t.Fatalf("ReadKeyring: present=%v err=%v", present, err)
	}
	if err := s.WriteKeyring(read); err != nil {
		t.Fatalf("WriteKeyring re-read: %v", err)
	}
	second, err := os.ReadFile(s.path(contract.LocalKeyringFile))
	if err != nil {
		t.Fatalf("read keyring bytes again: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("keyring Build round trip changed the stored bytes")
	}
}

func TestRecoveryReceiptRoundTripWithFrozenVector(t *testing.T) {
	// The receipt is unkeyed, so a receipt-only pre-init directory must work
	// without an integrity key.
	s := openTestStore(t, nil)
	want := []byte(goldenString(t, "recovery", "receipt_raw_jcs_lf"))
	if err := os.WriteFile(s.path(contract.LocalRecoveryReceiptFile), want, 0o600); err != nil {
		t.Fatalf("seed receipt: %v", err)
	}
	receipt, present, err := s.ReadRecoveryReceipt()
	if err != nil || !present {
		t.Fatalf("ReadRecoveryReceipt: present=%v err=%v", present, err)
	}
	if err := s.WriteRecoveryReceipt(receipt); err != nil {
		t.Fatalf("WriteRecoveryReceipt: %v", err)
	}
	got, err := os.ReadFile(s.path(contract.LocalRecoveryReceiptFile))
	if err != nil {
		t.Fatalf("read receipt back: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("receipt Build round trip changed the frozen bytes")
	}
}

func TestRecoveryBuildersMatchFrozenVectors(t *testing.T) {
	receipt, verr := contract.ParseRecoveryReceiptValue(goldenValue(t, "recovery", "receipt"))
	if verr != nil {
		t.Fatalf("parse frozen receipt: %v", verr)
	}
	receiptBody, verr := EncodeRecoveryReceipt(receipt)
	if verr != nil {
		t.Fatalf("EncodeRecoveryReceipt: %v", verr)
	}
	assertFrozenBody(t, "receipt", receiptBody, goldenString(t, "recovery", "receipt_raw_jcs_lf"), goldenString(t, "recovery", "receipt_raw_bytes_sha256"))

	manifest, verr := contract.ParseEvidenceManifestValue(goldenValue(t, "recovery", "manifest"))
	if verr != nil {
		t.Fatalf("parse frozen manifest: %v", verr)
	}
	manifestBody, verr := EncodeEvidenceManifest(manifest)
	if verr != nil {
		t.Fatalf("EncodeEvidenceManifest: %v", verr)
	}
	assertFrozenBody(t, "manifest", manifestBody, goldenString(t, "recovery", "manifest_raw_jcs_lf"), goldenString(t, "recovery", "manifest_raw_bytes_sha256"))
	if _, _, perr := contract.ParseEvidenceManifestBytes(manifestBody); perr != nil {
		t.Fatalf("Encoded manifest is not accepted by ParseEvidenceManifestBytes: %v", perr)
	}

	txn, verr := contract.ParseRecoveryTxnValue(goldenValue(t, "recovery", "recovery_txn"))
	if verr != nil {
		t.Fatalf("parse frozen recovery txn: %v", verr)
	}
	txnBody, verr := EncodeRecoveryTxn(txn)
	if verr != nil {
		t.Fatalf("EncodeRecoveryTxn: %v", verr)
	}
	txnValue, verr := contract.ParseStrictJSON(txnBody, contract.SmallParseLimits)
	if verr != nil {
		t.Fatalf("encoded recovery txn is not strict JSON: %v", verr)
	}
	roundTrip, verr := contract.ParseRecoveryTxnValue(txnValue)
	if verr != nil {
		t.Fatalf("encoded recovery txn is not accepted: %v", verr)
	}
	if roundTrip.Phase != txn.Phase || roundTrip.OriginalStatePath != txn.OriginalStatePath {
		t.Fatalf("recovery txn round trip changed fields: %+v", roundTrip)
	}
}

func TestEncodeAuditBatchMatchesFrozenDigest(t *testing.T) {
	batchValue := goldenValue(t, "audit_batch", "input_without_batch_digest")
	fields, ok := batchValue.Fields()
	if !ok {
		t.Fatal("frozen audit batch is not an object")
	}
	eventValues, ok := fields["events"].Array()
	if !ok {
		t.Fatal("frozen audit batch events is not an array")
	}
	events := make([]contract.AuditEvent, 0, len(eventValues))
	for _, ev := range eventValues {
		parsed, verr := contract.ParseAuditEventValue(ev, false)
		if verr != nil {
			t.Fatalf("parse frozen event: %v", verr)
		}
		events = append(events, parsed)
	}
	str := func(key string) string {
		v, ok := fields[key]
		if !ok {
			t.Fatalf("frozen audit batch has no %s", key)
		}
		s, ok := v.String()
		if !ok {
			t.Fatalf("frozen audit batch %s is not a string", key)
		}
		return s
	}
	intField := func(key string) int64 {
		v, ok := fields[key]
		if !ok {
			t.Fatalf("frozen audit batch has no %s", key)
		}
		n, ok := v.Int()
		if !ok {
			t.Fatalf("frozen audit batch %s is not an integer", key)
		}
		return n
	}
	batch := contract.AuditBatch{
		ProbeID:              str("probe_id"),
		IdentityEpoch:        str("identity_epoch"),
		BatchID:              str("batch_id"),
		FirstSeq:             intField("first_seq"),
		LastSeq:              intField("last_seq"),
		AppliedStateRevision: intField("applied_state_revision"),
		AppliedRecordsDigest: str("applied_records_digest_sha256"),
		Events:               events,
	}
	body, verr := EncodeAuditBatch(batch)
	if verr != nil {
		t.Fatalf("EncodeAuditBatch: %v", verr)
	}
	parsed, verr := contract.ParseAuditBatch(body)
	if verr != nil {
		t.Fatalf("encoded audit batch is not accepted: %v", verr)
	}
	if want := goldenString(t, "audit_batch", "batch_digest_sha256"); parsed.BatchDigestSHA256 != want {
		t.Fatalf("batch digest = %s, want %s", parsed.BatchDigestSHA256, want)
	}
}

// assertFrozenBody checks an encoded document against the frozen golden body
// and its SHA-256.
func assertFrozenBody(t *testing.T, name string, got []byte, wantBody, wantSHA string) {
	t.Helper()
	if string(got) != wantBody {
		t.Fatalf("%s body = %q, want frozen JCS+LF", name, got)
	}
	sum := sha256.Sum256(got)
	if hex.EncodeToString(sum[:]) != wantSHA {
		t.Fatalf("%s sha256 = %s, want %s", name, hex.EncodeToString(sum[:]), wantSHA)
	}
}

func TestReadLocalRejectsOversizeDocument(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	// progress uses SmallParseLimits (32 KiB).
	data := append(bytes.Repeat([]byte(" "), contract.SmallParseLimits.MaxBytes+1), '\n')
	if err := os.WriteFile(s.path(contract.LocalProgressFile), data, 0o600); err != nil {
		t.Fatalf("write oversize progress: %v", err)
	}
	if _, _, err := s.ReadProgress(); contract.ErrorCodeOf(err) != contract.ERR_LIMIT {
		t.Fatalf("oversize progress read = %v, want ERR_LIMIT", err)
	}
}

func TestInitSwapCodecUsesParentSiblingDirectory(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	if initSwapCodec.location != locationParent {
		t.Fatalf("init-swap codec location = %v, want locationParent", initSwapCodec.location)
	}
	parent := s.codecDir(initSwapCodec.location)
	if parent == s.root {
		t.Fatal("init-swap must not live inside the protected state directory")
	}
	want := seededGoldenDoc(t, s, "init_swap_input_without_anchor_mac", contract.InitSwapFileName, contract.DOMAIN_LOCAL_FILE_MAC, locationParent)
	read, present, err := s.ReadInitSwap()
	if err != nil || !present {
		t.Fatalf("ReadInitSwap: present=%v err=%v", present, err)
	}
	if err := s.WriteInitSwap(read); err != nil {
		t.Fatalf("WriteInitSwap: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(parent, contract.InitSwapFileName))
	if err != nil {
		t.Fatalf("read init-swap back: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("init-swap Build round trip changed the frozen bytes")
	}
	if _, err := os.Lstat(s.path(contract.InitSwapFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("init-swap must never be written inside the state directory: %v", err)
	}
}

func TestReadLocalRejectsSymlinkedDocument(t *testing.T) {
	s := openTestStore(t, contracttest.PublicTestOnlyIntegrityKey())
	target := t.TempDir() + "/target.json"
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	if err := os.Symlink(target, s.path(contract.LocalStateFile)); err != nil {
		t.Fatalf("symlink state.json: %v", err)
	}
	if _, _, err := s.ReadStateFile(); contract.ErrorCodeOf(err) != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("symlinked state read = %v, want ERR_DISK_INTEGRITY", err)
	}
}
