package contract

import (
	"bytes"
	"strings"
	"time"
)

const (
	FixedStateDir     = "/var/lib/xbits-ntm/probe-control"
	FixedEvidenceRoot = "/var/lib/xbits-ntm/probe-control-evidence"
	// FixedRecoveryTxn is the external root-reinit recovery transaction in the
	// parent directory. It is root-exclusive 0640 (FixedRecoveryTxnMode).
	FixedRecoveryTxn = FixedStateParentDir + "/" + RecoveryTxnFileName
)

type RecoveryReceipt struct {
	Schema                 string
	ReinitTxID             string
	PreviousIdentityEpoch  *string
	EvidencePath           *string
	EvidenceManifestSHA256 *string
	IntegrityVerified      bool
	CreatedAt              time.Time
	raw                    Value
}

func (r RecoveryReceipt) Value() Value { return r.raw.Clone() }

func ParseRecoveryReceiptValue(v Value) (RecoveryReceipt, *ValidationError) {
	fields, err := exactObject(v, "recovery_receipt", []string{
		"schema", "reinit_txid", "previous_identity_epoch", "evidence_path",
		"evidence_manifest_sha256", "integrity_verified", "created_at",
	})
	if err != nil {
		return RecoveryReceipt{}, err
	}
	// A receipt that is not the frozen v1 schema is an incomplete
	// initialization, not a generic schema failure: the only safe response is
	// root reinitialization (frozen recovery.bad_receipt_mutations).
	if schema, err := stringField(fields, "schema", "recovery_receipt"); err != nil || schema != SchemaRecoveryReceipt {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.schema")
	}
	txid, err := stringField(fields, "reinit_txid", "recovery_receipt")
	if err != nil || !isUUIDv4(txid) {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.reinit_txid")
	}
	prev, err := nullableStringField(fields, "previous_identity_epoch", "recovery_receipt")
	if err != nil || (prev != nil && !isUUIDv4(*prev)) {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.previous_identity_epoch")
	}
	path, err := nullableStringField(fields, "evidence_path", "recovery_receipt")
	if err != nil || (path != nil && !safeEvidencePath(*path)) {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence_path")
	}
	manifestSHA, err := nullableStringField(fields, "evidence_manifest_sha256", "recovery_receipt")
	if err != nil || (manifestSHA != nil && !isHex64(*manifestSHA)) {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence_manifest_sha256")
	}
	if (path == nil) != (manifestSHA == nil) {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence")
	}
	verified, err := boolField(fields, "integrity_verified", "recovery_receipt")
	if err != nil {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.integrity_verified")
	}
	createdText, err := stringField(fields, "created_at", "recovery_receipt")
	if err != nil {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.created_at")
	}
	created, err := parseUTC(createdText, "recovery_receipt.created_at")
	if err != nil {
		return RecoveryReceipt{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.created_at")
	}
	return RecoveryReceipt{
		Schema: SchemaRecoveryReceipt, ReinitTxID: txid, PreviousIdentityEpoch: prev,
		EvidencePath: path, EvidenceManifestSHA256: manifestSHA,
		IntegrityVerified: verified, CreatedAt: created, raw: v.Clone(),
	}, nil
}

func safeEvidencePath(path string) bool {
	if !strings.HasPrefix(path, FixedEvidenceRoot+"/") || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

type ManifestFile struct {
	Path   string
	Size   int64
	SHA256 string
	raw    Value
}

type EvidenceManifest struct {
	Schema                string
	ReinitTxID            string
	PreviousIdentityEpoch *string
	ArchivedAt            time.Time
	IntegrityVerified     bool
	Files                 []ManifestFile
	raw                   Value
}

func (m EvidenceManifest) Value() Value { return m.raw.Clone() }

func ParseEvidenceManifestValue(v Value) (EvidenceManifest, *ValidationError) {
	fields, err := exactObject(v, "evidence_manifest", []string{
		"schema", "reinit_txid", "previous_identity_epoch", "archived_at",
		"integrity_verified", "files",
	})
	if err != nil {
		return EvidenceManifest{}, err
	}
	if err := requireSchema(fields, SchemaEvidenceManifest, "evidence_manifest"); err != nil {
		return EvidenceManifest{}, err
	}
	txid, err := stringField(fields, "reinit_txid", "evidence_manifest")
	if err != nil || !isUUIDv4(txid) {
		return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest.reinit_txid")
	}
	prev, err := nullableStringField(fields, "previous_identity_epoch", "evidence_manifest")
	if err != nil || (prev != nil && !isUUIDv4(*prev)) {
		return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest.previous_identity_epoch")
	}
	archivedText, err := stringField(fields, "archived_at", "evidence_manifest")
	if err != nil {
		return EvidenceManifest{}, err
	}
	archived, err := parseUTC(archivedText, "evidence_manifest.archived_at")
	if err != nil {
		return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest.archived_at")
	}
	verified, err := boolField(fields, "integrity_verified", "evidence_manifest")
	if err != nil {
		return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest.integrity_verified")
	}
	fileVals, err := arrayField(fields, "files", "evidence_manifest")
	if err != nil {
		return EvidenceManifest{}, err
	}
	files := make([]ManifestFile, 0, len(fileVals))
	prevPath := ""
	seen := make(map[string]struct{}, len(fileVals))
	for i, fv := range fileVals {
		field := "evidence_manifest.files[" + itoa(i) + "]"
		ff, err := exactObject(fv, field, []string{"path", "size", "sha256"})
		if err != nil {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field)
		}
		path, err := stringField(ff, "path", field)
		if err != nil || !safeManifestPath(path) {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field+".path")
		}
		if path == "manifest.json" {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field+".path")
		}
		if _, dup := seen[path]; dup || (i > 0 && path <= prevPath) {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field+".path")
		}
		seen[path] = struct{}{}
		prevPath = path
		size, err := intField(ff, "size", field)
		if err != nil || size < 0 {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field+".size")
		}
		sha, err := stringField(ff, "sha256", field)
		if err != nil || !isHex64(sha) {
			return EvidenceManifest{}, fail(ERR_INCOMPLETE_INITIALIZATION, field+".sha256")
		}
		files = append(files, ManifestFile{Path: path, Size: size, SHA256: sha, raw: fv.Clone()})
	}
	return EvidenceManifest{
		Schema: SchemaEvidenceManifest, ReinitTxID: txid, PreviousIdentityEpoch: prev,
		ArchivedAt: archived, IntegrityVerified: verified, Files: files, raw: v.Clone(),
	}, nil
}

func safeManifestPath(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func ParseEvidenceManifestBytes(raw []byte) (EvidenceManifest, string, *ValidationError) {
	v, err := ParseStrictJSON(raw, DefaultParseLimits)
	if err != nil {
		return EvidenceManifest{}, "", fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest")
	}
	canon, err := Canonicalize(v)
	if err != nil {
		return EvidenceManifest{}, "", fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest")
	}
	wantRaw := append(append([]byte(nil), canon...), '\n')
	if !bytes.Equal(raw, wantRaw) {
		return EvidenceManifest{}, "", fail(ERR_INCOMPLETE_INITIALIZATION, "evidence_manifest.raw")
	}
	manifest, err := ParseEvidenceManifestValue(v)
	if err != nil {
		return EvidenceManifest{}, "", err
	}
	return manifest, sha256HexBytes(raw), nil
}

func ValidateRecoveryReceiptBinding(receipt RecoveryReceipt, manifest *EvidenceManifest, manifestRawSHA string) *ValidationError {
	if receipt.PreviousIdentityEpoch != nil && receipt.EvidencePath == nil && receipt.EvidenceManifestSHA256 == nil {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence")
	}
	if receipt.IntegrityVerified && receipt.PreviousIdentityEpoch == nil {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.integrity_verified")
	}
	if receipt.EvidencePath == nil {
		if manifest != nil || receipt.EvidenceManifestSHA256 != nil {
			return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence")
		}
		return nil
	}
	if manifest == nil || receipt.EvidenceManifestSHA256 == nil ||
		!constantHexEqual(*receipt.EvidenceManifestSHA256, manifestRawSHA) {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.evidence_manifest_sha256")
	}
	if receipt.ReinitTxID != manifest.ReinitTxID {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.reinit_txid")
	}
	if receipt.IntegrityVerified != manifest.IntegrityVerified {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.integrity_verified")
	}
	if (receipt.PreviousIdentityEpoch == nil) != (manifest.PreviousIdentityEpoch == nil) {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.previous_identity_epoch")
	}
	if receipt.PreviousIdentityEpoch != nil && *receipt.PreviousIdentityEpoch != *manifest.PreviousIdentityEpoch {
		return fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_receipt.previous_identity_epoch")
	}
	return nil
}

type RecoveryTxn struct {
	Schema                string
	ReinitTxID            string
	PreviousIdentityEpoch *string
	OriginalStatePath     string
	EvidencePath          *string
	ManifestSHA256        *string
	Phase                 string
	StartedAt             time.Time
	raw                   Value
}

func ParseRecoveryTxnValue(v Value) (RecoveryTxn, *ValidationError) {
	fields, err := exactObject(v, "recovery_txn", []string{
		"schema", "reinit_txid", "previous_identity_epoch", "original_state_path",
		"evidence_path", "manifest_sha256", "phase", "started_at",
	})
	if err != nil {
		return RecoveryTxn{}, err
	}
	if err := requireSchema(fields, SchemaRecoveryTxn, "recovery_txn"); err != nil {
		return RecoveryTxn{}, err
	}
	txid, err := stringField(fields, "reinit_txid", "recovery_txn")
	if err != nil || !isUUIDv4(txid) {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.reinit_txid")
	}
	prev, err := nullableStringField(fields, "previous_identity_epoch", "recovery_txn")
	if err != nil || (prev != nil && !isUUIDv4(*prev)) {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.previous_identity_epoch")
	}
	orig, err := stringField(fields, "original_state_path", "recovery_txn")
	if err != nil || orig != FixedStateDir {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.original_state_path")
	}
	evidencePath, err := nullableStringField(fields, "evidence_path", "recovery_txn")
	if err != nil || (evidencePath != nil && !safeEvidencePath(*evidencePath)) {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.evidence_path")
	}
	manifestSHA, err := nullableStringField(fields, "manifest_sha256", "recovery_txn")
	if err != nil || (manifestSHA != nil && !isHex64(*manifestSHA)) {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.manifest_sha256")
	}
	if (evidencePath == nil) != (manifestSHA == nil) {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.evidence")
	}
	phase, err := stringField(fields, "phase", "recovery_txn")
	if err != nil {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.phase")
	}
	switch phase {
	case "ARCHIVING", "ARCHIVED", "NEW_DIR_READY", "COMMITTED":
	default:
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.phase")
	}
	startedText, err := stringField(fields, "started_at", "recovery_txn")
	if err != nil {
		return RecoveryTxn{}, err
	}
	started, err := parseUTC(startedText, "recovery_txn.started_at")
	if err != nil {
		return RecoveryTxn{}, fail(ERR_INCOMPLETE_INITIALIZATION, "recovery_txn.started_at")
	}
	return RecoveryTxn{
		Schema: SchemaRecoveryTxn, ReinitTxID: txid, PreviousIdentityEpoch: prev,
		OriginalStatePath: orig, EvidencePath: evidencePath, ManifestSHA256: manifestSHA,
		Phase: phase, StartedAt: started, raw: v.Clone(),
	}, nil
}
