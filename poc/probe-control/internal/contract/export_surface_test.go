package contract_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract/contracttest"
)

func assertCanonicalEqual(t *testing.T, label string, got, want contract.Value) {
	t.Helper()
	gotBytes := contract.MustCanonicalize(got)
	wantBytes := contract.MustCanonicalize(want)
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("%s canonical mismatch:\n got: %s\nwant: %s", label, gotBytes, wantBytes)
	}
}

func assertFieldSet(t *testing.T, label string, v contract.Value, want []string) {
	t.Helper()
	got := v.Keys()
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("%s fields = %v, want %v", label, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s fields = %v, want %v", label, got, want)
		}
	}
}

func assertErrorCode(t *testing.T, label string, err error, want contract.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected %s, got nil", label, want)
	}
	if got := contract.ErrorCodeOf(err); got != want {
		t.Fatalf("%s: code = %q (%v), want %q", label, got, err, want)
	}
}

func sealedGolden(t *testing.T, withoutMAC contract.Value, domain string) contract.Value {
	t.Helper()
	sealed, err := contract.SealMacFile(withoutMAC, contracttest.PublicTestOnlyIntegrityKey(), domain)
	if err != nil {
		t.Fatalf("seal golden input: %v", err)
	}
	return sealed
}

// TestBuildLocalMACDocumentsMatchFrozenVectors rebuilds each MAC-bearing local
// document from the frozen vector, then re-derives it through its Build
// constructor. The result must canonicalize byte-identically to the sealed
// vector, carry the frozen MAC, and expose exactly the frozen field set.
func TestBuildLocalMACDocumentsMatchFrozenVectors(t *testing.T) {
	g := loadGolden(t)
	key := contracttest.PublicTestOnlyIntegrityKey()

	type localCase struct {
		name      string
		inputPath []any
		macPath   []any
		schemaKey string
		domain    string
		build     func(contract.Value) (contract.Value, *contract.ValidationError)
	}
	cases := []localCase{
		{
			name:      "identity",
			inputPath: []any{"local_files", "identity_input_without_anchor_mac"},
			macPath:   []any{"local_files", "identity_mac_test_only"},
			schemaKey: "identity",
			domain:    contract.DOMAIN_IDENTITY_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseIdentityValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildIdentityValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "progress",
			inputPath: []any{"local_files", "progress_input_without_anchor_mac"},
			macPath:   []any{"local_files", "progress_mac_test_only"},
			schemaKey: "progress",
			domain:    contract.DOMAIN_PROGRESS_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseProgressValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildProgressValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "progress_after_ack",
			inputPath: []any{"local_files", "progress_after_ack_input_without_anchor_mac"},
			macPath:   []any{"local_files", "progress_after_ack_mac_test_only"},
			schemaKey: "progress",
			domain:    contract.DOMAIN_PROGRESS_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseProgressValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildProgressValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "ack_txn",
			inputPath: []any{"local_files", "ack_txn_input_without_anchor_mac"},
			macPath:   []any{"local_files", "ack_txn_mac_test_only"},
			schemaKey: "ack_txn",
			domain:    contract.DOMAIN_LOCAL_FILE_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseAckTxnValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildAckTxnValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "reset_marker",
			inputPath: []any{"local_files", "reset_marker_input_without_anchor_mac"},
			macPath:   []any{"local_files", "reset_marker_mac_test_only"},
			schemaKey: "reset_marker",
			domain:    contract.DOMAIN_LOCAL_FILE_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseResetMarkerValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildResetMarkerValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "keyring_txn",
			inputPath: []any{"local_files", "keyring_txn_input_without_anchor_mac"},
			macPath:   []any{"local_files", "keyring_txn_mac_test_only"},
			schemaKey: "keyring_txn",
			domain:    contract.DOMAIN_LOCAL_FILE_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseKeyringTxnValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildKeyringTxnValue(parsed, key)
				return raw, err
			},
		},
		{
			name:      "init_swap",
			inputPath: []any{"local_files", "init_swap_input_without_anchor_mac"},
			macPath:   []any{"local_files", "init_swap_mac_test_only"},
			schemaKey: "init_swap",
			domain:    contract.DOMAIN_LOCAL_FILE_MAC,
			build: func(v contract.Value) (contract.Value, *contract.ValidationError) {
				parsed, err := contract.ParseInitSwapValue(v, key)
				if err != nil {
					return contract.Value{}, err
				}
				_, raw, err := contract.BuildInitSwapValue(parsed, key)
				return raw, err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withoutMAC := valueAt(t, g, tc.inputPath...)
			sealed := sealedGolden(t, withoutMAC, tc.domain)
			built, err := tc.build(sealed)
			if err != nil {
				t.Fatalf("build from frozen vector: %v", err)
			}
			assertCanonicalEqual(t, tc.name, built, sealed)

			mac, ok := built.Lookup("anchor_mac")
			if !ok {
				t.Fatal("built document has no anchor_mac")
			}
			macText, ok := mac.String()
			if !ok {
				t.Fatal("anchor_mac is not a string")
			}
			if want := stringAt(t, g, tc.macPath...); macText != want {
				t.Fatalf("anchor_mac = %s, want frozen %s", macText, want)
			}

			wantFields, fieldErr := goldenStringList(g, "local_schema_fields", tc.schemaKey)
			if fieldErr != nil {
				t.Fatal(fieldErr)
			}
			assertFieldSet(t, tc.name, built, wantFields)
		})
	}
}

func TestBuildLocalMACDocumentsRejectInvalidInput(t *testing.T) {
	g := loadGolden(t)
	key := contracttest.PublicTestOnlyIntegrityKey()

	t.Run("identity", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseIdentityValue(
			sealedGolden(t, valueAt(t, g, "local_files", "identity_input_without_anchor_mac"), contract.DOMAIN_IDENTITY_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		reset := parsed
		reset.ResetGeneration = 1
		reset.ResetID = nil
		_, _, buildErr = contract.BuildIdentityValue(reset, key)
		assertErrorCode(t, "reset id without generation", buildErr, contract.ERR_SCHEMA)

		uninitialized := parsed
		uninitialized.Initialized = false
		_, _, buildErr = contract.BuildIdentityValue(uninitialized, key)
		assertErrorCode(t, "uninitialized identity", buildErr, contract.ERR_SCHEMA)

		_, _, buildErr = contract.BuildIdentityValue(parsed, key[:len(key)-1])
		assertErrorCode(t, "short integrity key", buildErr, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
	})

	t.Run("progress", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseProgressValue(
			sealedGolden(t, valueAt(t, g, "local_files", "progress_input_without_anchor_mac"), contract.DOMAIN_PROGRESS_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		reset := parsed
		reset.ResetGeneration = 1
		reset.ResetID = nil
		_, _, buildErr = contract.BuildProgressValue(reset, key)
		assertErrorCode(t, "reset id without generation", buildErr, contract.ERR_SCHEMA)

		audit := parsed
		audit.AuditLastSeq = 0
		_, _, buildErr = contract.BuildProgressValue(audit, key)
		assertErrorCode(t, "zero audit seq", buildErr, contract.ERR_SCHEMA)
	})

	t.Run("ack_txn", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseAckTxnValue(
			sealedGolden(t, valueAt(t, g, "local_files", "ack_txn_input_without_anchor_mac"), contract.DOMAIN_LOCAL_FILE_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		eventType := parsed
		eventType.EventType = "AUDIT_BATCH_QUARANTINED"
		_, _, buildErr = contract.BuildAckTxnValue(eventType, key)
		assertErrorCode(t, "accepted with quarantine event type", buildErr, contract.ERR_SCHEMA)

		cursor := parsed
		cursor.PublishedCursorTarget = nil
		_, _, buildErr = contract.BuildAckTxnValue(cursor, key)
		assertErrorCode(t, "accepted without cursor target", buildErr, contract.ERR_SCHEMA)
	})

	t.Run("reset_marker", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseResetMarkerValue(
			sealedGolden(t, valueAt(t, g, "local_files", "reset_marker_input_without_anchor_mac"), contract.DOMAIN_LOCAL_FILE_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		generation := parsed
		generation.ResetGeneration = 0
		_, _, buildErr = contract.BuildResetMarkerValue(generation, key)
		assertErrorCode(t, "zero reset generation", buildErr, contract.ERR_SCHEMA)

		actor := parsed
		actor.Actor.Role = "user"
		_, _, buildErr = contract.BuildResetMarkerValue(actor, key)
		assertErrorCode(t, "non-admin actor", buildErr, contract.ERR_ACTOR_NOT_ADMIN)

		reason := parsed
		reason.Reason = ""
		_, _, buildErr = contract.BuildResetMarkerValue(reason, key)
		assertErrorCode(t, "empty reason", buildErr, contract.ERR_SCHEMA)
	})

	t.Run("keyring_txn", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseKeyringTxnValue(
			sealedGolden(t, valueAt(t, g, "local_files", "keyring_txn_input_without_anchor_mac"), contract.DOMAIN_LOCAL_FILE_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		mode := parsed
		mode.Mode = "promote"
		_, _, buildErr = contract.BuildKeyringTxnValue(mode, key)
		assertErrorCode(t, "unknown mode", buildErr, contract.ERR_SCHEMA)

		next := parsed
		next.NextStep = "COMMIT"
		_, _, buildErr = contract.BuildKeyringTxnValue(next, key)
		assertErrorCode(t, "unknown next step", buildErr, contract.ERR_SCHEMA)

		digest := parsed
		digest.KeyringSHA256 = strings.Repeat("0", 64)
		_, _, buildErr = contract.BuildKeyringTxnValue(digest, key)
		assertErrorCode(t, "candidate keyring digest mismatch", buildErr, contract.ERR_SCHEMA)
	})

	t.Run("init_swap", func(t *testing.T) {
		var buildErr error
		parsed, err := contract.ParseInitSwapValue(
			sealedGolden(t, valueAt(t, g, "local_files", "init_swap_input_without_anchor_mac"), contract.DOMAIN_LOCAL_FILE_MAC), key)
		if err != nil {
			t.Fatal(err)
		}
		staging := parsed
		staging.StagingName = "staging"
		_, _, buildErr = contract.BuildInitSwapValue(staging, key)
		assertErrorCode(t, "staging name without prefix", buildErr, contract.ERR_SCHEMA)

		swap := parsed
		swap.SwapID = "not-a-uuid"
		_, _, buildErr = contract.BuildInitSwapValue(swap, key)
		assertErrorCode(t, "invalid swap id", buildErr, contract.ERR_SCHEMA)
	})
}

func TestBuildAuditBatchMatchesFrozenDigest(t *testing.T) {
	g := loadGolden(t)
	batchValue := valueAt(t, g, "audit_batch", "input_without_batch_digest")
	eventValues, ok := batchValue.Lookup("events")
	if !ok {
		t.Fatal("frozen audit batch has no events")
	}
	events, ok := eventValues.Array()
	if !ok {
		t.Fatal("frozen audit batch events is not an array")
	}
	parsedEvents := make([]contract.AuditEvent, 0, len(events))
	for _, ev := range events {
		e, err := contract.ParseAuditEventValue(ev, false)
		if err != nil {
			t.Fatalf("parse frozen event: %v", err)
		}
		parsedEvents = append(parsedEvents, e)
	}
	batch := contract.AuditBatch{
		ProbeID:              stringAt(t, g, "audit_batch", "input_without_batch_digest", "probe_id"),
		IdentityEpoch:        stringAt(t, g, "audit_batch", "input_without_batch_digest", "identity_epoch"),
		BatchID:              stringAt(t, g, "audit_batch", "input_without_batch_digest", "batch_id"),
		FirstSeq:             intAt(t, g, "audit_batch", "input_without_batch_digest", "first_seq"),
		LastSeq:              intAt(t, g, "audit_batch", "input_without_batch_digest", "last_seq"),
		AppliedStateRevision: intAt(t, g, "audit_batch", "input_without_batch_digest", "applied_state_revision"),
		AppliedRecordsDigest: stringAt(t, g, "audit_batch", "input_without_batch_digest", "applied_records_digest_sha256"),
		Events:               parsedEvents,
	}
	built, raw, err := contract.BuildAuditBatchValue(batch)
	if err != nil {
		t.Fatalf("build audit batch: %v", err)
	}
	wantDigest := stringAt(t, g, "audit_batch", "batch_digest_sha256")
	gotDigest, ok := raw.Lookup("batch_digest_sha256")
	if !ok {
		t.Fatal("built batch has no batch_digest_sha256")
	}
	gotDigestText, _ := gotDigest.String()
	if gotDigestText != wantDigest {
		t.Fatalf("batch digest = %s, want %s", gotDigestText, wantDigest)
	}
	assertCanonicalEqual(t, "audit_batch", raw, batchValue.WithField("batch_digest_sha256", contract.StringValue(wantDigest)))
	if built.BatchDigestSHA256 != wantDigest {
		t.Fatalf("parsed batch digest = %s, want %s", built.BatchDigestSHA256, wantDigest)
	}
	assertFieldSet(t, "audit_batch", raw, []string{
		"schema", "probe_id", "identity_epoch", "batch_id", "first_seq", "last_seq",
		"batch_digest_sha256", "applied_state_revision", "applied_records_digest_sha256", "events",
	})

	t.Run("rejects mismatched input", func(t *testing.T) {
		var buildErr error
		short := batch
		short.Events = parsedEvents[:len(parsedEvents)-1]
		_, _, buildErr = contract.BuildAuditBatchValue(short)
		assertErrorCode(t, "missing event", buildErr, contract.ERR_SCHEMA)

		probe := batch
		probe.ProbeID = "probe-other-01"
		_, _, buildErr = contract.BuildAuditBatchValue(probe)
		assertErrorCode(t, "probe mismatch", buildErr, contract.ERR_SCHEMA)

		zero := batch
		zero.Events = append(append([]contract.AuditEvent(nil), parsedEvents...), contract.AuditEvent{})
		_, _, buildErr = contract.BuildAuditBatchValue(zero)
		assertErrorCode(t, "zero event", buildErr, contract.ERR_SCHEMA)
	})
}

func TestBuildRecoveryDocumentsMatchFrozenVectors(t *testing.T) {
	g := loadGolden(t)

	receipt, err := contract.ParseRecoveryReceiptValue(valueAt(t, g, "recovery", "receipt"))
	if err != nil {
		t.Fatalf("parse frozen receipt: %v", err)
	}
	builtReceipt, receiptRaw, err := contract.BuildRecoveryReceiptValue(receipt)
	if err != nil {
		t.Fatalf("build receipt: %v", err)
	}
	receiptCanon := append(contract.MustCanonicalize(receiptRaw), '\n')
	if want := stringAt(t, g, "recovery", "receipt_raw_jcs_lf"); string(receiptCanon) != want {
		t.Fatalf("receipt raw = %s, want frozen JCS+LF", receiptCanon)
	}
	receiptSum := sha256.Sum256(receiptCanon)
	if want := stringAt(t, g, "recovery", "receipt_raw_bytes_sha256"); hex.EncodeToString(receiptSum[:]) != want {
		t.Fatalf("receipt raw sha256 = %s, want %s", hex.EncodeToString(receiptSum[:]), want)
	}
	if builtReceipt.Schema != contract.SchemaRecoveryReceipt {
		t.Fatalf("receipt schema = %s", builtReceipt.Schema)
	}

	manifest, err := contract.ParseEvidenceManifestValue(valueAt(t, g, "recovery", "manifest"))
	if err != nil {
		t.Fatalf("parse frozen manifest: %v", err)
	}
	_, manifestRaw, err := contract.BuildEvidenceManifestValue(manifest)
	if err != nil {
		t.Fatalf("build manifest: %v", err)
	}
	manifestCanon := append(contract.MustCanonicalize(manifestRaw), '\n')
	if want := stringAt(t, g, "recovery", "manifest_raw_jcs_lf"); string(manifestCanon) != want {
		t.Fatalf("manifest raw = %s, want frozen JCS+LF", manifestCanon)
	}
	manifestSum := sha256.Sum256(manifestCanon)
	if want := stringAt(t, g, "recovery", "manifest_raw_bytes_sha256"); hex.EncodeToString(manifestSum[:]) != want {
		t.Fatalf("manifest raw sha256 = %s, want %s", hex.EncodeToString(manifestSum[:]), want)
	}
	roundTrip, rawSHA, err := contract.ParseEvidenceManifestBytes(manifestCanon)
	if err != nil {
		t.Fatalf("built manifest is not accepted by ParseEvidenceManifestBytes: %v", err)
	}
	if rawSHA != hex.EncodeToString(manifestSum[:]) {
		t.Fatalf("ParseEvidenceManifestBytes sha = %s", rawSHA)
	}
	if roundTrip.ReinitTxID != manifest.ReinitTxID {
		t.Fatalf("manifest round trip reinit txid = %s", roundTrip.ReinitTxID)
	}

	txn, err := contract.ParseRecoveryTxnValue(valueAt(t, g, "recovery", "recovery_txn"))
	if err != nil {
		t.Fatalf("parse frozen recovery txn: %v", err)
	}
	_, txnRaw, err := contract.BuildRecoveryTxnValue(txn)
	if err != nil {
		t.Fatalf("build recovery txn: %v", err)
	}
	assertCanonicalEqual(t, "recovery_txn", txnRaw, valueAt(t, g, "recovery", "recovery_txn"))

	for _, phase := range []string{"ARCHIVING", "ARCHIVED", "NEW_DIR_READY", "COMMITTED"} {
		next := txn
		next.Phase = phase
		if _, _, err := contract.BuildRecoveryTxnValue(next); err != nil {
			t.Fatalf("phase %s: %v", phase, err)
		}
	}
	unset := txn
	unset.OriginalStatePath = ""
	_, unsetRaw, err := contract.BuildRecoveryTxnValue(unset)
	if err != nil {
		t.Fatalf("default original_state_path: %v", err)
	}
	orig, ok := unsetRaw.Lookup("original_state_path")
	if !ok {
		t.Fatal("built recovery txn has no original_state_path")
	}
	if origText, _ := orig.String(); origText != contract.FixedStateDir {
		t.Fatalf("original_state_path = %q, want %q", origText, contract.FixedStateDir)
	}
}

func TestBuildRecoveryDocumentsRejectInvalidInput(t *testing.T) {
	g := loadGolden(t)

	receipt, parseErr := contract.ParseRecoveryReceiptValue(valueAt(t, g, "recovery", "receipt"))
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	txid := receipt
	txid.ReinitTxID = "not-a-uuid"
	if _, _, err := contract.BuildRecoveryReceiptValue(txid); err == nil {
		t.Fatal("invalid reinit txid accepted")
	} else {
		assertErrorCode(t, "invalid reinit txid", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	evidence := receipt
	outside := "/tmp/evidence"
	evidence.EvidencePath = &outside
	if _, _, err := contract.BuildRecoveryReceiptValue(evidence); err == nil {
		t.Fatal("evidence outside fixed root accepted")
	} else {
		assertErrorCode(t, "evidence outside fixed root", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	halfEvidence := receipt
	halfEvidence.EvidencePath = nil
	if _, _, err := contract.BuildRecoveryReceiptValue(halfEvidence); err == nil {
		t.Fatal("manifest hash without evidence path accepted")
	} else {
		assertErrorCode(t, "manifest hash without evidence path", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	manifest, parseErr := contract.ParseEvidenceManifestValue(valueAt(t, g, "recovery", "manifest"))
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	unsorted := manifest
	unsorted.Files = []contract.ManifestFile{manifest.Files[1], manifest.Files[0]}
	if _, _, err := contract.BuildEvidenceManifestValue(unsorted); err == nil {
		t.Fatal("unsorted manifest accepted")
	} else {
		assertErrorCode(t, "unsorted manifest", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	traversal := manifest
	traversal.Files = []contract.ManifestFile{{Path: "../evil", Size: 1, SHA256: strings.Repeat("a", 64)}}
	if _, _, err := contract.BuildEvidenceManifestValue(traversal); err == nil {
		t.Fatal("manifest path traversal accepted")
	} else {
		assertErrorCode(t, "manifest path traversal", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	duplicate := manifest
	duplicate.Files = []contract.ManifestFile{manifest.Files[0], manifest.Files[0]}
	if _, _, err := contract.BuildEvidenceManifestValue(duplicate); err == nil {
		t.Fatal("duplicate manifest path accepted")
	} else {
		assertErrorCode(t, "duplicate manifest path", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	txn, parseErr := contract.ParseRecoveryTxnValue(valueAt(t, g, "recovery", "recovery_txn"))
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	phase := txn
	phase.Phase = "DONE"
	if _, _, err := contract.BuildRecoveryTxnValue(phase); err == nil {
		t.Fatal("invalid phase accepted")
	} else {
		assertErrorCode(t, "invalid phase", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}

	original := txn
	original.OriginalStatePath = "/tmp/state"
	if _, _, err := contract.BuildRecoveryTxnValue(original); err == nil {
		t.Fatal("non-fixed original state path accepted")
	} else {
		assertErrorCode(t, "original state path not fixed", err, contract.ERR_INCOMPLETE_INITIALIZATION)
	}
}

func TestNewErrorAndErrorCodeOf(t *testing.T) {
	err := contract.NewError(contract.ERR_DISK_INTEGRITY, "state_file.anchor_mac")
	if err.Code != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("code = %s", err.Code)
	}
	if err.Field != "state_file.anchor_mac" {
		t.Fatalf("field = %q", err.Field)
	}
	if err.Message == "" {
		t.Fatal("canonical message is empty")
	}
	if want := contract.WireError(err, ""); err.Message != want.Message {
		t.Fatalf("message = %q, want canonical %q", err.Message, want.Message)
	}
	if got := contract.ErrorCodeOf(err); got != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("ErrorCodeOf = %q", got)
	}

	wrapped := fmt.Errorf("store layer: %w", fmt.Errorf("rawfs: %w", err))
	if got := contract.ErrorCodeOf(wrapped); got != contract.ERR_DISK_INTEGRITY {
		t.Fatalf("ErrorCodeOf(wrapped) = %q", got)
	}
	if got := contract.CodeOf(wrapped); got != "" {
		t.Fatalf("CodeOf(wrapped) = %q; CodeOf must stay a strict direct check", got)
	}

	detail := contract.NewErrorDetail(contract.ERR_LIMIT, "audit_batch.events", "BATCH_TOO_LARGE")
	if detail.DetailCode != "BATCH_TOO_LARGE" {
		t.Fatalf("detail code = %q", detail.DetailCode)
	}
	if got := contract.ErrorCodeOf(fmt.Errorf("%w", detail)); got != contract.ERR_LIMIT {
		t.Fatalf("ErrorCodeOf(detail wrap) = %q", got)
	}

	if got := contract.ErrorCodeOf(nil); got != "" {
		t.Fatalf("ErrorCodeOf(nil) = %q", got)
	}
	if got := contract.ErrorCodeOf(errors.New("plain")); got != "" {
		t.Fatalf("ErrorCodeOf(plain) = %q", got)
	}
	var typedNil *contract.ValidationError
	if got := contract.ErrorCodeOf(fmt.Errorf("wrap: %w", typedNil)); got != "" {
		t.Fatalf("ErrorCodeOf(typed nil) = %q", got)
	}

	unknown := contract.NewError(contract.ErrorCode("ERR_NOT_FROZEN"), "x")
	if unknown.Message != "ERR_NOT_FROZEN" {
		t.Fatalf("unknown code message = %q", unknown.Message)
	}
	if got := contract.ErrorCodeOf(unknown); got != contract.ErrorCode("ERR_NOT_FROZEN") {
		t.Fatalf("unknown code round trip = %q", got)
	}
}

func TestLocalFileNamesMatchFrozenA4(t *testing.T) {
	wantMAC := []string{
		"state.json",
		"state.prev.json",
		"history.json",
		"applied.json",
		"outbox.json",
		"quarantine.json",
		"alerts.json",
		"txn.json",
		"reset.marker",
		"ack.txn.json",
		"keyring.txn.json",
		"platform-signing-keys.json",
	}
	got := contract.LocalMACFileNames()
	if len(got) != 12 {
		t.Fatalf("LocalMACFileNames len = %d, want 12", len(got))
	}
	for i := range wantMAC {
		if got[i] != wantMAC[i] {
			t.Fatalf("LocalMACFileNames[%d] = %q, want %q", i, got[i], wantMAC[i])
		}
	}
	seen := map[string]struct{}{}
	for _, name := range got {
		if _, dup := seen[name]; dup {
			t.Fatalf("duplicate A4 file name %q", name)
		}
		seen[name] = struct{}{}
		if !contract.IsLocalMACFileName(name) {
			t.Fatalf("IsLocalMACFileName(%q) = false", name)
		}
	}
	if contract.LocalResetMarkerFile != "reset.marker" || strings.HasSuffix(contract.LocalResetMarkerFile, ".json") {
		t.Fatalf("reset marker name = %q", contract.LocalResetMarkerFile)
	}

	wantSpecial := []string{
		"identity.json",
		"progress.json",
		"integrity.key",
		"audit.jsonl",
		"lock",
		"recovery-receipt.json",
	}
	special := contract.SpecialLocalFileNames()
	if len(special) != len(wantSpecial) {
		t.Fatalf("SpecialLocalFileNames = %v", special)
	}
	for i := range wantSpecial {
		if special[i] != wantSpecial[i] {
			t.Fatalf("SpecialLocalFileNames[%d] = %q, want %q", i, special[i], wantSpecial[i])
		}
		if _, clash := seen[special[i]]; clash {
			t.Fatalf("special item %q also appears in the A4 twelve-file matrix", special[i])
		}
	}

	if contract.LocalFilePath(contract.LocalStateFile) != contract.FixedStateDir+"/state.json" {
		t.Fatalf("LocalFilePath(state) = %q", contract.LocalFilePath(contract.LocalStateFile))
	}
	if contract.LocalFilePath(contract.LocalAuditLogFile) != contract.FixedStateDir+"/audit.jsonl" {
		t.Fatalf("LocalFilePath(audit) = %q", contract.LocalFilePath(contract.LocalAuditLogFile))
	}
	if contract.LocalFilePath("../../etc/passwd") != "" {
		t.Fatal("LocalFilePath accepted an unknown name")
	}
	if contract.LocalFilePath("../escape.json") != "" {
		t.Fatal("LocalFilePath accepted a traversal name")
	}

	if contract.FixedStateParentDir+"/probe-control" != contract.FixedStateDir {
		t.Fatalf("FixedStateParentDir = %q, FixedStateDir = %q", contract.FixedStateParentDir, contract.FixedStateDir)
	}
	if contract.FixedStateParentDir+"/probe-control-evidence" != contract.FixedEvidenceRoot {
		t.Fatalf("FixedEvidenceRoot = %q", contract.FixedEvidenceRoot)
	}
	if want := contract.FixedStateParentDir + "/.probe-control-recovery.txn.json"; contract.FixedRecoveryTxn != want {
		t.Fatalf("FixedRecoveryTxn = %q, want %q", contract.FixedRecoveryTxn, want)
	}
	if contract.RecoveryTxnFileName != ".probe-control-recovery.txn.json" {
		t.Fatalf("RecoveryTxnFileName = %q", contract.RecoveryTxnFileName)
	}
	if contract.FixedRecoveryTxnMode != 0o640 {
		t.Fatalf("FixedRecoveryTxnMode = %#o, want 0640", contract.FixedRecoveryTxnMode)
	}

	// Init swap lives in the parent directory with a leading dot and is not a
	// state-directory file.
	if contract.InitSwapFileName != ".probe-control-init-swap.json" {
		t.Fatalf("InitSwapFileName = %q", contract.InitSwapFileName)
	}
	if !strings.HasPrefix(contract.InitSwapFileName, ".probe-control-init-") {
		t.Fatalf("init swap name lost its leading dot/prefix: %q", contract.InitSwapFileName)
	}
	if want := contract.FixedStateParentDir + "/" + contract.InitSwapFileName; contract.FixedInitSwapPath != want {
		t.Fatalf("FixedInitSwapPath = %q, want %q", contract.FixedInitSwapPath, want)
	}
	if contract.LocalFilePath(contract.InitSwapFileName) != "" {
		t.Fatal("LocalFilePath accepted the parent-directory init swap name")
	}
	if contract.InitStagingDirPrefix != ".probe-control-init-" {
		t.Fatalf("InitStagingDirPrefix = %q", contract.InitStagingDirPrefix)
	}
	if contract.InitPrevDirPrefix != ".probe-control-init-prev-" {
		t.Fatalf("InitPrevDirPrefix = %q", contract.InitPrevDirPrefix)
	}

	// Evidence: one directory inside the state dir and the separate root-reinit
	// evidence root with manifest.json plus state/.
	if contract.LocalEvidenceDir != "evidence" {
		t.Fatalf("LocalEvidenceDir = %q", contract.LocalEvidenceDir)
	}
	if want := contract.FixedStateDir + "/evidence"; contract.LocalEvidenceDirPath != want {
		t.Fatalf("LocalEvidenceDirPath = %q, want %q", contract.LocalEvidenceDirPath, want)
	}
	if contract.LocalFilePath(contract.LocalEvidenceDir) != "" {
		t.Fatal("LocalFilePath accepted the evidence directory name")
	}
	if contract.EvidenceManifestFile != "manifest.json" || contract.EvidenceStateDirName != "state" {
		t.Fatalf("evidence layout = %q/%q", contract.EvidenceManifestFile, contract.EvidenceStateDirName)
	}
	if contract.EvidenceNoEpochLabel != "no-epoch" {
		t.Fatalf("EvidenceNoEpochLabel = %q", contract.EvidenceNoEpochLabel)
	}

	// Config surface is read-only and never the protected keyring.
	if contract.FixedConfigDir != "/etc/xbits/probe-control" {
		t.Fatalf("FixedConfigDir = %q", contract.FixedConfigDir)
	}
	if want := contract.FixedConfigDir + "/config.yaml"; contract.FixedConfigPath != want {
		t.Fatalf("FixedConfigPath = %q, want %q", contract.FixedConfigPath, want)
	}
	if want := contract.FixedConfigDir + "/platform-signing-keys.bootstrap.json"; contract.FixedKeyringBootstrapPath != want {
		t.Fatalf("FixedKeyringBootstrapPath = %q, want %q", contract.FixedKeyringBootstrapPath, want)
	}
	if contract.ConfigFileMode != 0o640 || contract.PlatformSigningKeysBootstrapFileMode != 0o644 {
		t.Fatalf("config modes = %#o/%#o", contract.ConfigFileMode, contract.PlatformSigningKeysBootstrapFileMode)
	}

	// Runtime surface: 0750 group directory, 0660 sockets, 0640 state mirror.
	if contract.FixedRuntimeDir != "/run/xbits-probe-control" {
		t.Fatalf("FixedRuntimeDir = %q", contract.FixedRuntimeDir)
	}
	if contract.FixedRuntimeAdminSocketPath != contract.FixedRuntimeDir+"/admin.sock" ||
		contract.FixedRuntimeGatewaySocketPath != contract.FixedRuntimeDir+"/gateway.sock" ||
		contract.FixedRuntimeVerifiedStatePath != contract.FixedRuntimeDir+"/verified-state.json" {
		t.Fatalf("runtime paths = %q %q %q",
			contract.FixedRuntimeAdminSocketPath, contract.FixedRuntimeGatewaySocketPath, contract.FixedRuntimeVerifiedStatePath)
	}
	if contract.RuntimeDirMode != 0o750 || contract.RuntimeSocketMode != 0o660 || contract.RuntimeVerifiedStateMode != 0o640 {
		t.Fatalf("runtime modes = %#o/%#o/%#o", contract.RuntimeDirMode, contract.RuntimeSocketMode, contract.RuntimeVerifiedStateMode)
	}
	if contract.RuntimeDirOwner != "xbits-probe-control" ||
		contract.RuntimeDirGroup != "xbits-probe-admin" ||
		contract.RuntimeGatewayTraverseACL != "g:xbits-capture-gateway:--x" ||
		contract.RuntimeAdminSocketGroup != "xbits-probe-admin" ||
		contract.RuntimeGatewaySocketGroup != "xbits-capture-gateway" ||
		contract.RuntimeVerifiedStateGroup != "xbits-capture-gateway" {
		t.Fatalf("runtime ownership = %q:%q acl=%q groups=%q/%q/%q",
			contract.RuntimeDirOwner, contract.RuntimeDirGroup, contract.RuntimeGatewayTraverseACL,
			contract.RuntimeAdminSocketGroup, contract.RuntimeGatewaySocketGroup, contract.RuntimeVerifiedStateGroup)
	}

	// Permissions frozen together with the names.
	if contract.FixedStateDirMode != 0o700 || contract.FixedLocalFileMode != 0o600 {
		t.Fatalf("state modes = %#o/%#o", contract.FixedStateDirMode, contract.FixedLocalFileMode)
	}
	if contract.InitSwapFileMode != 0o600 || contract.InitStagingDirMode != 0o700 || contract.InitPrevDirMode != 0o700 {
		t.Fatalf("init modes = %#o/%#o/%#o", contract.InitSwapFileMode, contract.InitStagingDirMode, contract.InitPrevDirMode)
	}
	if contract.LocalEvidenceDirMode != 0o700 || contract.LocalEvidenceRecordMode != 0o600 {
		t.Fatalf("state evidence modes = %#o/%#o", contract.LocalEvidenceDirMode, contract.LocalEvidenceRecordMode)
	}
	if contract.LocalEvidenceResetPrefix != "reset-" {
		t.Fatalf("LocalEvidenceResetPrefix = %q", contract.LocalEvidenceResetPrefix)
	}
	if !contract.IsFixedStateDir(contract.FixedStateDir) {
		t.Fatal("IsFixedStateDir(FixedStateDir) = false")
	}
	if contract.IsFixedStateDir(t.TempDir()) {
		t.Fatal("IsFixedStateDir(temp dir) = true")
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestEvidenceArchiveNamingMatchesFrozenVector(t *testing.T) {
	g := loadGolden(t)
	receipt, err := contract.ParseRecoveryReceiptValue(valueAt(t, g, "recovery", "receipt"))
	if err != nil {
		t.Fatalf("parse frozen receipt: %v", err)
	}
	if receipt.EvidencePath == nil || receipt.PreviousIdentityEpoch == nil {
		t.Fatal("frozen receipt has no evidence_path/previous_identity_epoch")
	}
	if !strings.HasPrefix(*receipt.EvidencePath, contract.FixedEvidenceRoot+"/") {
		t.Fatalf("evidence_path = %q, want under %q", *receipt.EvidencePath, contract.FixedEvidenceRoot)
	}
	base := path.Base(*receipt.EvidencePath)
	if want := *receipt.PreviousIdentityEpoch + contract.EvidenceArchiveInfix; !strings.HasPrefix(base, want) {
		t.Fatalf("archive dir %q does not start with %q", base, want)
	}
	parts := strings.Split(base, "-")
	if len(parts) != 8 || parts[5] != "reinit" {
		t.Fatalf("archive dir %q does not follow <epoch|no-epoch>-reinit-<UTC>-<txid>", base)
	}
	stamp := parts[6]
	if len(stamp) != 16 || !strings.HasSuffix(stamp, "Z") {
		t.Fatalf("archive UTC stamp = %q", stamp)
	}
	txidSuffix := parts[7]
	if len(txidSuffix) != 12 || strings.Trim(txidSuffix, "0123456789abcdef") != "" {
		t.Fatalf("archive txid suffix = %q", txidSuffix)
	}
	if contract.EvidenceNoEpochLabel != "no-epoch" {
		t.Fatalf("EvidenceNoEpochLabel = %q", contract.EvidenceNoEpochLabel)
	}
	if contract.EvidenceManifestFile != "manifest.json" || contract.EvidenceStateDirName != "state" {
		t.Fatalf("evidence layout = %q/%q", contract.EvidenceManifestFile, contract.EvidenceStateDirName)
	}
	if contract.EvidenceRootMode != 0o750 || contract.EvidenceArchiveDirMode != 0o550 ||
		contract.EvidenceArchivedFileMode != 0o400 || contract.EvidenceManifestFileMode != 0o440 ||
		contract.EvidenceStateDirMode != 0o550 {
		t.Fatalf("evidence modes = %#o/%#o/%#o/%#o/%#o",
			contract.EvidenceRootMode, contract.EvidenceArchiveDirMode, contract.EvidenceArchivedFileMode,
			contract.EvidenceManifestFileMode, contract.EvidenceStateDirMode)
	}
}

func TestReadLocalFileSizeCap(t *testing.T) {
	if contract.MaxLocalFileBytes != int64(contract.DefaultParseLimits.MaxBytes) {
		t.Fatalf("MaxLocalFileBytes = %d, DefaultParseLimits.MaxBytes = %d",
			contract.MaxLocalFileBytes, contract.DefaultParseLimits.MaxBytes)
	}
	if contract.LocalFileMaxBytes(contract.LocalIdentityFile) != contract.MaxLocalSmallFileBytes {
		t.Fatalf("identity limit = %d", contract.LocalFileMaxBytes(contract.LocalIdentityFile))
	}
	if contract.LocalFileMaxBytes(contract.LocalProgressFile) != contract.MaxLocalSmallFileBytes {
		t.Fatalf("progress limit = %d", contract.LocalFileMaxBytes(contract.LocalProgressFile))
	}
	if contract.LocalFileMaxBytes(contract.LocalStateFile) != contract.MaxLocalFileBytes {
		t.Fatalf("state limit = %d", contract.LocalFileMaxBytes(contract.LocalStateFile))
	}
	if contract.LocalFileMaxBytes(contract.LocalIntegrityKeyFile) != contract.IntegrityKeySize {
		t.Fatalf("integrity key limit = %d", contract.LocalFileMaxBytes(contract.LocalIntegrityKeyFile))
	}
	if contract.LocalFileMaxBytes(contract.InitSwapFileName) != contract.MaxLocalSmallFileBytes ||
		contract.LocalFileMaxBytes(contract.RecoveryTxnFileName) != contract.MaxLocalSmallFileBytes {
		t.Fatalf("parent-dir small file limits = %d/%d",
			contract.LocalFileMaxBytes(contract.InitSwapFileName), contract.LocalFileMaxBytes(contract.RecoveryTxnFileName))
	}
	// The audit log is never truncated, so it must not share the 4 MiB
	// single-document cap and must cover at least the control-directory quota.
	auditBudget := contract.LocalFileMaxBytes(contract.LocalAuditLogFile)
	if auditBudget == contract.MaxLocalFileBytes {
		t.Fatalf("audit budget = %d, must not be the 4 MiB document cap", auditBudget)
	}
	if contract.MaxControlDirBytes < 256*1024*1024 {
		t.Fatalf("control dir quota = %d, want >= 256 MiB", contract.MaxControlDirBytes)
	}
	if auditBudget < contract.MaxControlDirBytes {
		t.Fatalf("audit budget = %d, want >= control dir quota %d", auditBudget, contract.MaxControlDirBytes)
	}
	if contract.LocalFileMaxBytes("future.json") != contract.MaxLocalFileBytes {
		t.Fatalf("unknown name limit = %d", contract.LocalFileMaxBytes("future.json"))
	}

	t.Run("normal", func(t *testing.T) {
		body := []byte(`{"schema":"x"}`)
		got, err := contract.ReadLocalFile(contract.LocalStateFile, bytes.NewReader(body), 0)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("read = %s", got)
		}
	})

	t.Run("boundary", func(t *testing.T) {
		exact := bytes.Repeat([]byte("a"), int(contract.MaxLocalSmallFileBytes))
		got, err := contract.ReadLocalFile(contract.LocalIdentityFile, bytes.NewReader(exact), 0)
		if err != nil {
			t.Fatalf("exact limit must pass: %v", err)
		}
		if len(got) != len(exact) {
			t.Fatalf("read len = %d", len(got))
		}
	})

	t.Run("over limit", func(t *testing.T) {
		over := bytes.Repeat([]byte("a"), int(contract.MaxLocalSmallFileBytes)+1)
		_, err := contract.ReadLocalFile(contract.LocalIdentityFile, bytes.NewReader(over), 0)
		assertErrorCode(t, "identity over limit", err, contract.ERR_LIMIT)
		var validation *contract.ValidationError
		if !errors.As(err, &validation) {
			t.Fatalf("error is not a *ValidationError: %T", err)
		}
		if validation.Field != "local_file.identity.json" {
			t.Fatalf("field = %q", validation.Field)
		}
		if validation.DetailCode != "LOCAL_FILE_TOO_LARGE" {
			t.Fatalf("detail = %q", validation.DetailCode)
		}

		overState := bytes.Repeat([]byte("a"), int(contract.MaxLocalFileBytes)+1)
		_, err = contract.ReadLocalFile(contract.LocalStateFile, bytes.NewReader(overState), 0)
		assertErrorCode(t, "state over limit", err, contract.ERR_LIMIT)
	})

	t.Run("explicit limit parameter", func(t *testing.T) {
		body := []byte("abcdefghij")
		if _, err := contract.ReadLocalFile(contract.LocalStateFile, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("explicit exact limit: %v", err)
		}
		_, err := contract.ReadLocalFile(contract.LocalStateFile, bytes.NewReader(body), int64(len(body)-1))
		assertErrorCode(t, "explicit over limit", err, contract.ERR_LIMIT)
	})

	t.Run("explicit limit can only tighten", func(t *testing.T) {
		// 33-byte integrity.key with explicit maxBytes=33 must still fail: the
		// key budget is always IntegrityKeySize.
		keyOver := make([]byte, contract.IntegrityKeySize+1)
		_, err := contract.ReadLocalFile(contract.LocalIntegrityKeyFile, bytes.NewReader(keyOver), int64(len(keyOver)))
		assertErrorCode(t, "explicit 33-byte integrity key", err, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)

		keyExact := make([]byte, contract.IntegrityKeySize)
		if _, err := contract.ReadLocalFile(contract.LocalIntegrityKeyFile, bytes.NewReader(keyExact), 1024); err != nil {
			t.Fatalf("explicit wider integrity key limit must clamp to 32: %v", err)
		}

		// Explicit maxBytes cannot lift a small document above its own budget.
		overSmall := bytes.Repeat([]byte("a"), int(contract.MaxLocalSmallFileBytes)+1)
		_, err = contract.ReadLocalFile(contract.LocalIdentityFile, bytes.NewReader(overSmall), 2*contract.MaxLocalSmallFileBytes)
		assertErrorCode(t, "explicit raise on identity", err, contract.ERR_LIMIT)
		if err := contract.ValidateLocalFileSize(contract.LocalIdentityFile, contract.MaxLocalSmallFileBytes+1, 2*contract.MaxLocalSmallFileBytes); err == nil {
			t.Fatal("ValidateLocalFileSize allowed an explicit raise on identity")
		}

		// Explicit maxBytes cannot lift audit above the control-dir quota.
		if err := contract.ValidateLocalFileSize(contract.LocalAuditLogFile, contract.MaxControlDirBytes, 2*contract.MaxControlDirBytes); err != nil {
			t.Fatalf("audit at the quota must pass: %v", err)
		}
		err = contract.ValidateLocalFileSize(contract.LocalAuditLogFile, contract.MaxControlDirBytes+1, 2*contract.MaxControlDirBytes)
		assertErrorCode(t, "explicit raise on audit", err, contract.ERR_LIMIT)

		// Explicit maxBytes can still lower audit.
		err = contract.ValidateLocalFileSize(contract.LocalAuditLogFile, 101, 100)
		assertErrorCode(t, "explicit lower on audit", err, contract.ERR_LIMIT)
	})

	t.Run("integrity key uses unavailable key error", func(t *testing.T) {
		exact := make([]byte, contract.IntegrityKeySize)
		if _, err := contract.ReadLocalFile(contract.LocalIntegrityKeyFile, bytes.NewReader(exact), 0); err != nil {
			t.Fatalf("32-byte key must pass: %v", err)
		}
		over := make([]byte, contract.IntegrityKeySize+1)
		_, err := contract.ReadLocalFile(contract.LocalIntegrityKeyFile, bytes.NewReader(over), 0)
		assertErrorCode(t, "33-byte key file", err, contract.ERR_INTEGRITY_KEY_UNAVAILABLE)
	})

	t.Run("size validation", func(t *testing.T) {
		if err := contract.ValidateLocalFileSize(contract.LocalIdentityFile, contract.MaxLocalSmallFileBytes, 0); err != nil {
			t.Fatalf("exact size: %v", err)
		}
		err := contract.ValidateLocalFileSize(contract.LocalIdentityFile, contract.MaxLocalSmallFileBytes+1, 0)
		assertErrorCode(t, "over size", err, contract.ERR_LIMIT)
		err = contract.ValidateLocalFileSize(contract.LocalStateFile, -1, 0)
		assertErrorCode(t, "negative size", err, contract.ERR_SCHEMA)
	})

	t.Run("reader errors pass through", func(t *testing.T) {
		sentinel := errors.New("io failure")
		_, err := contract.ReadLocalFile(contract.LocalStateFile, failingReader{err: sentinel}, 0)
		if !errors.Is(err, sentinel) {
			t.Fatalf("reader error = %v, want sentinel", err)
		}
		_, err = contract.ReadLocalFile(contract.LocalStateFile, nil, 0)
		assertErrorCode(t, "nil reader", err, contract.ERR_SCHEMA)
	})
}
