package store

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file is the typed contract bridge between the storage primitives
// (rawFS) and the frozen P1 contract. It is the only place in the store that
// touches contract documents:
//
//	read : ReadProtectedFile(O_NOFOLLOW + contract read budget) ->
//	       ParseStrictJSON(limits) -> Parse*Value(v, key)
//	write: Build*Value(typed, key) -> Canonicalize -> WriteFileAtomic
//
// Business code must never call os.Open/os.Create on protected state and must
// never assemble schema fields by hand: every write goes through the P1
// export-surface Build* constructor that owns the frozen field set and
// re-parses its output.

// localLocation selects the directory a protected document lives in.
type localLocation int

const (
	// locationStateDir is the protected state directory (default).
	locationStateDir localLocation = iota
	// locationParent is the parent sibling directory used by init-swap items.
	locationParent
)

// localCodec binds one protected local document to its frozen file name, read
// budget and the P1 contract parse/build entry points.
type localCodec[T any] struct {
	// name is the A4 file name (inside the state directory, or the parent for
	// locationParent documents).
	name string
	// location selects the owning directory. Zero value is the state directory.
	location localLocation
	// field is the non-sensitive contract field prefix used in error reports.
	field string
	// limits is the frozen parse budget for this document.
	limits contract.ParseLimits
	// parse is the P1 Parse*Value entry point.
	parse func(contract.Value, []byte) (T, *contract.ValidationError)
	// build is the P1 export-surface Build* entry point. It re-parses its own
	// output, so a
	// writeLocal call can never persist a self-inconsistent document.
	build func(T, []byte) (T, contract.Value, *contract.ValidationError)
}

func renamedCodec[T any](c localCodec[T], name string) localCodec[T] {
	c.name = name
	return c
}

var (
	stateCodec = localCodec[contract.StateFile]{
		name:   contract.LocalStateFile,
		field:  "state_file",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseStateFileValue,
		build:  contract.BuildStateFileValue,
	}
	statePrevCodec = renamedCodec(stateCodec, contract.LocalStatePrevFile)
	appliedCodec   = localCodec[contract.AppliedFile]{
		name:   contract.LocalAppliedFile,
		field:  "applied",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseAppliedFileValue,
		build:  contract.BuildAppliedFileValue,
	}
	outboxCodec = localCodec[contract.OutboxFile]{
		name:   contract.LocalOutboxFile,
		field:  "outbox",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseOutboxFileValue,
		build:  contract.BuildOutboxFileValue,
	}
	quarantineCodec = localCodec[contract.QuarantineFile]{
		name:   contract.LocalQuarantineFile,
		field:  "quarantine",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseQuarantineFileValue,
		build:  contract.BuildQuarantineFileValue,
	}
	alertsCodec = localCodec[contract.AlertsFile]{
		name:   contract.LocalAlertsFile,
		field:  "alerts",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseAlertsFileValue,
		build:  contract.BuildAlertsFileValue,
	}
	stateTxnCodec = localCodec[contract.StateTxn]{
		name:   contract.LocalStateTxnFile,
		field:  "txn",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseStateTxnValue,
		build:  contract.BuildStateTxnValue,
	}
	historyCodec = localCodec[contract.History]{
		name:   contract.LocalHistoryFile,
		field:  "history",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseHistoryValue,
		// BuildHistory takes the history identity separately; adapt it here so
		// the write path stays "Build -> Canonicalize -> WriteFileAtomic".
		build: func(h contract.History, key []byte) (contract.History, contract.Value, *contract.ValidationError) {
			return contract.BuildHistory(h.ProbeID, h.IdentityEpoch, h.UpdatedAt, h.Entries, key)
		},
	}
	keyringCodec = localCodec[contract.Keyring]{
		name:   contract.LocalKeyringFile,
		field:  "keyring",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseKeyringValue,
		// P1 exports keyring assembly as WrapKeyring(KeyringInput, probeID,
		// identityEpoch, key); the parsed key entries are already frozen Values,
		// so the adapter only supplies the identity the writer is bound to.
		build: func(k contract.Keyring, key []byte) (contract.Keyring, contract.Value, *contract.ValidationError) {
			input := contract.KeyringInput{KeyringRevision: k.KeyringRevision, Keys: k.Keys}
			return contract.WrapKeyring(input, k.ProbeID, k.IdentityEpoch, key)
		},
	}

	// Special items: their schemas carry their own MAC domain.
	identityCodec = localCodec[contract.Identity]{
		name:   contract.LocalIdentityFile,
		field:  "identity",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseIdentityValue,
		build:  contract.BuildIdentityValue,
	}
	progressCodec = localCodec[contract.Progress]{
		name:   contract.LocalProgressFile,
		field:  "progress",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseProgressValue,
		build:  contract.BuildProgressValue,
	}
	ackTxnCodec = localCodec[contract.AckTxn]{
		name:   contract.LocalAckTxnFile,
		field:  "ack_txn",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseAckTxnValue,
		build:  contract.BuildAckTxnValue,
	}
	resetMarkerCodec = localCodec[contract.ResetMarker]{
		name:   contract.LocalResetMarkerFile,
		field:  "reset_marker",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseResetMarkerValue,
		build:  contract.BuildResetMarkerValue,
	}
	keyringTxnCodec = localCodec[contract.KeyringTxn]{
		name:   contract.LocalKeyringTxnFile,
		field:  "keyring_txn",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseKeyringTxnValue,
		build:  contract.BuildKeyringTxnValue,
	}
	initSwapCodec = localCodec[contract.InitSwap]{
		name:     contract.InitSwapFileName,
		location: locationParent,
		field:    "init_swap",
		limits:   contract.SmallParseLimits,
		parse:    contract.ParseInitSwapValue,
		build:    contract.BuildInitSwapValue,
	}
)

// readLocalValue reads and strictly parses one protected document body under
// the contract's per-file read budget. The bool reports whether the file
// exists; a missing file is not an error so callers can apply init/recovery
// semantics explicitly.
func (s *Store) readLocalValue(name string, location localLocation, limits contract.ParseLimits) (contract.Value, bool, error) {
	if s == nil {
		return contract.Value{}, false, contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, "store")
	}
	data, err := s.fs.ReadProtectedFile(filepath.Join(s.codecDir(location), name), name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return contract.Value{}, false, nil
		}
		return contract.Value{}, false, mapStoreError(err)
	}
	v, verr := contract.ParseStrictJSON(data, limits)
	if verr != nil {
		return contract.Value{}, false, verr
	}
	return v, true, nil
}

// readLocal reads, strictly parses and contract-validates one protected local
// document. Every returned non-nil error is a *contract.ValidationError, so
// contract.CodeOf keeps working at the wire boundary.
func readLocal[T any](s *Store, c localCodec[T], key []byte) (T, bool, error) {
	var zero T
	if s == nil {
		return zero, false, contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, c.field)
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return zero, false, verr
	}
	v, present, err := s.readLocalValue(c.name, c.location, c.limits)
	if err != nil || !present {
		return zero, present, err
	}
	typed, verr := c.parse(v, key)
	if verr != nil {
		return zero, false, verr
	}
	return typed, true, nil
}

// writeLocal builds, canonicalizes and atomically writes one protected local
// document through its P1 export-surface Build* constructor.
func writeLocal[T any](s *Store, c localCodec[T], key []byte, typed T) error {
	if s == nil {
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, c.field)
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return verr
	}
	return s.writeBuilt(c.field, s.codecDir(c.location), c.name, func() ([]byte, *contract.ValidationError) {
		_, v, verr := c.build(typed, key)
		if verr != nil {
			return nil, verr
		}
		return canonicalDocument(v)
	})
}

// writeBuilt runs one build closure and writes its canonical body atomically.
// It keeps the nil-store/bad-directory guard in one place; the build closure
// owns the frozen schema entirely.
func (s *Store) writeBuilt(field, dir, name string, build func() ([]byte, *contract.ValidationError)) error {
	if s == nil {
		return contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, field)
	}
	data, verr := build()
	if verr != nil {
		return verr
	}
	if err := s.fs.WriteFileAtomic(dir, name, data); err != nil {
		return mapStoreError(err)
	}
	return nil
}

// canonicalDocument returns the canonical JCS body plus one LF. Protected JSON
// documents are stored as canonical JCS plus one LF: strict parsing ignores
// trailing whitespace, and the LF keeps text tooling and evidence archiving
// line-oriented.
func canonicalDocument(v contract.Value) ([]byte, *contract.ValidationError) {
	data, verr := contract.Canonicalize(v)
	if verr != nil {
		return nil, verr
	}
	return append(data, '\n'), nil
}

// writeLocalUnkeyed builds and atomically writes a local document whose frozen
// schema carries no MAC (the recovery receipt). It deliberately does not
// require an integrity key: a receipt-only directory is a legal pre-init state.
func (s *Store) writeLocalUnkeyed(name, field string, build func() ([]byte, *contract.ValidationError)) error {
	return s.writeBuilt(field, s.codecDir(locationStateDir), name, build)
}

// readLocalUnkeyed reads and strictly parses a local document that has no MAC.
func (s *Store) readLocalUnkeyed(name, field string, limits contract.ParseLimits) (contract.Value, bool, error) {
	if s == nil {
		return contract.Value{}, false, contract.NewError(contract.ERR_STORAGE_BACKPRESSURE, field)
	}
	return s.readLocalValue(name, locationStateDir, limits)
}

// readDoc loads the epoch key from disk and then reads one protected document.
// The on-disk integrity.key is the only key source: there is no in-memory,
// environment or configuration injection path in the production adapter.
func (s *Store) readDoc[T any](c localCodec[T]) (T, bool, error) {
	var zero T
	key, err := s.LoadIntegrityKey()
	if err != nil {
		return zero, false, err
	}
	return readLocal(s, c, key)
}

// writeDoc loads the epoch key from disk and then writes one protected document.
func (s *Store) writeDoc[T any](c localCodec[T], typed T) error {
	key, err := s.LoadIntegrityKey()
	if err != nil {
		return err
	}
	return writeLocal(s, c, key, typed)
}

// codecDir returns the directory that owns the codec's document.
func (s *Store) codecDir(c localLocation) string {
	if c == locationParent {
		return filepath.Dir(s.root)
	}
	return s.root
}

// ReadIdentity reads the special identity item. The bool reports presence.
func (s *Store) ReadIdentity() (contract.Identity, bool, error) {
	return s.readDoc(identityCodec)
}

// ReadProgress reads the special progress item. The bool reports presence.
func (s *Store) ReadProgress() (contract.Progress, bool, error) {
	return s.readDoc(progressCodec)
}

// ReadStateFile reads state.json.
func (s *Store) ReadStateFile() (contract.StateFile, bool, error) {
	return s.readDoc(stateCodec)
}

// ReadStatePrevFile reads state.prev.json.
func (s *Store) ReadStatePrevFile() (contract.StateFile, bool, error) {
	return s.readDoc(statePrevCodec)
}

// ReadHistory reads history.json.
func (s *Store) ReadHistory() (contract.History, bool, error) {
	return s.readDoc(historyCodec)
}

// ReadKeyring reads platform-signing-keys.json.
func (s *Store) ReadKeyring() (contract.Keyring, bool, error) {
	return s.readDoc(keyringCodec)
}

// ReadAppliedFile reads applied.json.
func (s *Store) ReadAppliedFile() (contract.AppliedFile, bool, error) {
	return s.readDoc(appliedCodec)
}

// ReadOutboxFile reads outbox.json.
func (s *Store) ReadOutboxFile() (contract.OutboxFile, bool, error) {
	return s.readDoc(outboxCodec)
}

// ReadQuarantineFile reads quarantine.json.
func (s *Store) ReadQuarantineFile() (contract.QuarantineFile, bool, error) {
	return s.readDoc(quarantineCodec)
}

// ReadAlertsFile reads alerts.json.
func (s *Store) ReadAlertsFile() (contract.AlertsFile, bool, error) {
	return s.readDoc(alertsCodec)
}

// ReadStateTxn reads txn.json.
func (s *Store) ReadStateTxn() (contract.StateTxn, bool, error) {
	return s.readDoc(stateTxnCodec)
}

// ReadAckTxn reads ack.txn.json.
func (s *Store) ReadAckTxn() (contract.AckTxn, bool, error) {
	return s.readDoc(ackTxnCodec)
}

// ReadResetMarker reads reset.marker.
func (s *Store) ReadResetMarker() (contract.ResetMarker, bool, error) {
	return s.readDoc(resetMarkerCodec)
}

// ReadKeyringTxn reads keyring.txn.json.
func (s *Store) ReadKeyringTxn() (contract.KeyringTxn, bool, error) {
	return s.readDoc(keyringTxnCodec)
}

// ReadInitSwap reads the init-swap record from the parent sibling directory.
func (s *Store) ReadInitSwap() (contract.InitSwap, bool, error) {
	return s.readDoc(initSwapCodec)
}

// ReadRecoveryReceipt reads recovery-receipt.json. The receipt is unkeyed, so
// it stays readable in a receipt-only pre-init directory (no integrity key).
func (s *Store) ReadRecoveryReceipt() (contract.RecoveryReceipt, bool, error) {
	var zero contract.RecoveryReceipt
	v, present, err := s.readLocalUnkeyed(contract.LocalRecoveryReceiptFile, "recovery_receipt", contract.SmallParseLimits)
	if err != nil || !present {
		return zero, present, err
	}
	receipt, verr := contract.ParseRecoveryReceiptValue(v)
	if verr != nil {
		return zero, false, verr
	}
	return receipt, true, nil
}

// WriteStateFile writes state.json.
func (s *Store) WriteStateFile(v contract.StateFile) error {
	return s.writeDoc(stateCodec, v)
}

// WriteStatePrevFile writes state.prev.json.
func (s *Store) WriteStatePrevFile(v contract.StateFile) error {
	return s.writeDoc(statePrevCodec, v)
}

// WriteHistory writes history.json.
func (s *Store) WriteHistory(v contract.History) error {
	return s.writeDoc(historyCodec, v)
}

// WriteAppliedFile writes applied.json.
func (s *Store) WriteAppliedFile(v contract.AppliedFile) error {
	return s.writeDoc(appliedCodec, v)
}

// WriteOutboxFile writes outbox.json.
func (s *Store) WriteOutboxFile(v contract.OutboxFile) error {
	return s.writeDoc(outboxCodec, v)
}

// WriteQuarantineFile writes quarantine.json.
func (s *Store) WriteQuarantineFile(v contract.QuarantineFile) error {
	return s.writeDoc(quarantineCodec, v)
}

// WriteAlertsFile writes alerts.json.
func (s *Store) WriteAlertsFile(v contract.AlertsFile) error {
	return s.writeDoc(alertsCodec, v)
}

// WriteStateTxn writes txn.json.
func (s *Store) WriteStateTxn(v contract.StateTxn) error {
	return s.writeDoc(stateTxnCodec, v)
}

// WriteIdentity writes the special identity item.
func (s *Store) WriteIdentity(v contract.Identity) error {
	return s.writeDoc(identityCodec, v)
}

// WriteProgress writes the special progress item.
func (s *Store) WriteProgress(v contract.Progress) error {
	return s.writeDoc(progressCodec, v)
}

// WriteKeyring writes platform-signing-keys.json.
func (s *Store) WriteKeyring(v contract.Keyring) error {
	return s.writeDoc(keyringCodec, v)
}

// WriteAckTxn writes ack.txn.json.
func (s *Store) WriteAckTxn(v contract.AckTxn) error {
	return s.writeDoc(ackTxnCodec, v)
}

// WriteResetMarker writes reset.marker.
func (s *Store) WriteResetMarker(v contract.ResetMarker) error {
	return s.writeDoc(resetMarkerCodec, v)
}

// WriteKeyringTxn writes keyring.txn.json.
func (s *Store) WriteKeyringTxn(v contract.KeyringTxn) error {
	return s.writeDoc(keyringTxnCodec, v)
}

// WriteInitSwap writes the init-swap record into the parent sibling directory.
func (s *Store) WriteInitSwap(v contract.InitSwap) error {
	return s.writeDoc(initSwapCodec, v)
}

// WriteRecoveryReceipt writes recovery-receipt.json. It is unkeyed and only
// needs the protected state directory, so writing never requires an integrity
// key.
func (s *Store) WriteRecoveryReceipt(v contract.RecoveryReceipt) error {
	return s.writeLocalUnkeyed(contract.LocalRecoveryReceiptFile, "recovery_receipt", func() ([]byte, *contract.ValidationError) {
		_, raw, verr := contract.BuildRecoveryReceiptValue(v)
		if verr != nil {
			return nil, verr
		}
		return canonicalDocument(raw)
	})
}

// EncodeRecoveryReceipt returns the exact recovery-receipt.json body (canonical
// JCS plus one LF). The file placement and root-only handling belong to the
// init/recovery transaction; this function owns only the frozen bytes.
func EncodeRecoveryReceipt(v contract.RecoveryReceipt) ([]byte, *contract.ValidationError) {
	_, raw, verr := contract.BuildRecoveryReceiptValue(v)
	if verr != nil {
		return nil, verr
	}
	return canonicalDocument(raw)
}

// EncodeEvidenceManifest returns the exact manifest.json body (canonical JCS
// plus one LF). The evidence archive path and the 0440 mode are owned by the
// root-reinit transaction, so the store does not invent a location here.
func EncodeEvidenceManifest(v contract.EvidenceManifest) ([]byte, *contract.ValidationError) {
	_, raw, verr := contract.BuildEvidenceManifestValue(v)
	if verr != nil {
		return nil, verr
	}
	return canonicalDocument(raw)
}

// EncodeRecoveryTxn returns the exact external recovery transaction body
// (canonical JCS plus one LF). The file is root-exclusive 0640 in the state
// parent directory and is written by the root-reinit transaction, not by the
// generic 0600 local writer.
func EncodeRecoveryTxn(v contract.RecoveryTxn) ([]byte, *contract.ValidationError) {
	_, raw, verr := contract.BuildRecoveryTxnValue(v)
	if verr != nil {
		return nil, verr
	}
	return canonicalDocument(raw)
}

// EncodeAuditBatch returns the audit-delivery body for one batch (canonical JCS
// plus one LF). Audit batches are not A4 local files: the batch digest and the
// frozen field set are assembled by the contract builder and delivered, never
// written as a protected document by the store.
func EncodeAuditBatch(v contract.AuditBatch) ([]byte, *contract.ValidationError) {
	_, raw, verr := contract.BuildAuditBatchValue(v)
	if verr != nil {
		return nil, verr
	}
	return canonicalDocument(raw)
}
