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
//	read : ReadProtectedFile -> ParseStrictJSON(limits) -> Parse*Value(v, key)
//	write: Build*Value(typed, key) -> Canonicalize -> WriteFileAtomic
//
// Business code must never call os.Open/os.Create on protected state and must
// never assemble schema fields by hand; an unavailable Build entry point fails
// closed with ErrP1BBuildPending instead of duplicating the P1 schema.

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
	// build is the P1 Build*Value entry point. It stays nil until the matching
	// P1B constructor merges; writeLocal then fails closed.
	build func(T, []byte) (T, contract.Value, *contract.ValidationError)
}

func renamedCodec[T any](c localCodec[T], name string) localCodec[T] {
	c.name = name
	return c
}

var (
	stateCodec = localCodec[contract.StateFile]{
		name:   FileNameStateFile,
		field:  "state_file",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseStateFileValue,
		build:  contract.BuildStateFileValue,
	}
	statePrevCodec = renamedCodec(stateCodec, FileNameStatePrev)
	appliedCodec   = localCodec[contract.AppliedFile]{
		name:   FileNameApplied,
		field:  "applied",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseAppliedFileValue,
		build:  contract.BuildAppliedFileValue,
	}
	outboxCodec = localCodec[contract.OutboxFile]{
		name:   FileNameOutbox,
		field:  "outbox",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseOutboxFileValue,
		build:  contract.BuildOutboxFileValue,
	}
	quarantineCodec = localCodec[contract.QuarantineFile]{
		name:   FileNameQuarantine,
		field:  "quarantine",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseQuarantineFileValue,
		build:  contract.BuildQuarantineFileValue,
	}
	alertsCodec = localCodec[contract.AlertsFile]{
		name:   FileNameAlerts,
		field:  "alerts",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseAlertsFileValue,
		build:  contract.BuildAlertsFileValue,
	}
	stateTxnCodec = localCodec[contract.StateTxn]{
		name:   FileNameStateTxn,
		field:  "txn",
		limits: contract.DefaultParseLimits,
		parse:  contract.ParseStateTxnValue,
		build:  contract.BuildStateTxnValue,
	}
	historyCodec = localCodec[contract.History]{
		name:   FileNameHistory,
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
		name:   FileNameKeyring,
		field:  "keyring",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseKeyringValue,
		// TODO(P1B): WrapKeyring only accepts KeyringInput; a typed Keyring
		// writer needs the P1B BuildKeyringValue constructor.
		build: nil,
	}

	// Special items. Parse exists in P1; Build is pending P1B.
	identityCodec = localCodec[contract.Identity]{
		name:   FileNameIdentity,
		field:  "identity",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseIdentityValue,
	}
	progressCodec = localCodec[contract.Progress]{
		name:   FileNameProgress,
		field:  "progress",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseProgressValue,
	}
	ackTxnCodec = localCodec[contract.AckTxn]{
		name:   FileNameAckTxn,
		field:  "ack_txn",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseAckTxnValue,
	}
	resetMarkerCodec = localCodec[contract.ResetMarker]{
		name:   FileNameResetMarker,
		field:  "reset_marker",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseResetMarkerValue,
	}
	keyringTxnCodec = localCodec[contract.KeyringTxn]{
		name:   FileNameKeyringTxn,
		field:  "keyring_txn",
		limits: contract.SmallParseLimits,
		parse:  contract.ParseKeyringTxnValue,
	}
	initSwapCodec = localCodec[contract.InitSwap]{
		name:     FileNameInitSwap,
		location: locationParent,
		field:    "init_swap",
		limits:   contract.SmallParseLimits,
		parse:    contract.ParseInitSwapValue,
	}
)

// readLocal reads, strictly parses and contract-validates one protected local
// document. The bool reports whether the file exists; a missing file is not an
// error so callers can apply init/recovery semantics explicitly.
//
// Every returned non-nil error is a *contract.ValidationError, so
// contract.CodeOf keeps working at the wire boundary.
func readLocal[T any](s *Store, c localCodec[T], key []byte) (T, bool, error) {
	var zero T
	if s == nil {
		return zero, false, bridgeError(contract.ERR_STORAGE_BACKPRESSURE, c.field)
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return zero, false, verr
	}
	data, err := s.fs.ReadProtectedFile(filepath.Join(s.codecDir(c.location), c.name))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return zero, false, nil
		}
		return zero, false, mapStoreError(err)
	}
	// TODO(P1B): ReadProtectedFile gains the size cap; until then the bridge
	// enforces the frozen per-file budget before parsing.
	if len(data) > c.limits.MaxBytes {
		return zero, false, bridgeError(contract.ERR_LIMIT, c.field)
	}
	v, verr := contract.ParseStrictJSON(data, c.limits)
	if verr != nil {
		return zero, false, verr
	}
	typed, verr := c.parse(v, key)
	if verr != nil {
		return zero, false, verr
	}
	return typed, true, nil
}

// writeLocal builds, canonicalizes and atomically writes one protected local
// document. It fails closed when the matching P1B Build constructor is still
// pending.
func writeLocal[T any](s *Store, c localCodec[T], key []byte, typed T) error {
	if s == nil {
		return bridgeError(contract.ERR_STORAGE_BACKPRESSURE, c.field)
	}
	if verr := ValidateIntegrityKey(key); verr != nil {
		return verr
	}
	if c.build == nil {
		return &pendingBuildError{op: "write", name: c.name}
	}
	_, v, verr := c.build(typed, key)
	if verr != nil {
		return verr
	}
	data, verr := contract.Canonicalize(v)
	if verr != nil {
		return verr
	}
	// Protected JSON documents are stored as canonical JCS plus one LF. Strict
	// parsing ignores trailing whitespace, and the LF keeps text tooling and
	// evidence archiving line-oriented.
	data = append(data, '\n')
	if err := s.fs.WriteFileAtomic(s.codecDir(c.location), c.name, data); err != nil {
		return mapStoreError(err)
	}
	return nil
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

// ReadInitSwap reads init-swap.json from the parent sibling directory.
func (s *Store) ReadInitSwap() (contract.InitSwap, bool, error) {
	return s.readDoc(initSwapCodec)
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

// WriteInitSwap writes init-swap.json into the parent sibling directory.
func (s *Store) WriteInitSwap(v contract.InitSwap) error {
	return s.writeDoc(initSwapCodec, v)
}
