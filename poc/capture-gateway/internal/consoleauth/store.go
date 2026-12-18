package consoleauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Console state file layout (root-owned, 0700 directory):
//
//	state.json     0600  account metadata + SSH maintenance window (atomic)
//	admin.pbkdf2   0600  pbkdf2_sha256$600000$salt_b64$key_b64
//	state.lock     0600  flock for every read-modify-write
//
// Root's own password hash stays in /etc/shadow only; it is never copied here.
const (
	StateFileName     = "state.json"
	AdminHashFileName = "admin.pbkdf2"
	stateLockFileName = "state.lock"
)

var (
	ErrNotInitialized          = errors.New("console account store is not initialized")
	ErrAlreadySeeded           = errors.New("console account store is already seeded")
	ErrStorePermissions        = errors.New("console account store permissions are invalid")
	ErrAccountLocked           = errors.New("console account is temporarily locked")
	ErrRevisionConflict        = errors.New("console account revision conflict")
	ErrAccountStateUnwritable  = errors.New("console account state could not be written")
	ErrRootRotationFailedValue = ErrRootRotationFailed
)

// AccountPrincipal is the single Web console principal. It is deliberately not
// the OS probe account: the OS probe credential is a separate identity and is
// never an SSH principal.
type AccountPrincipal struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

// AccountMetadata is the non-secret part of the account state.
type AccountMetadata struct {
	Principal             AccountPrincipal `json:"principal"`
	MustChange            bool             `json:"must_change_password"`
	PasswordRevision      int64            `json:"password_revision"`
	PasswordChangedAt     *time.Time       `json:"password_changed_at,omitempty"`
	RootPasswordRotatedAt *time.Time       `json:"root_password_rotated_at,omitempty"`
	SessionEpoch          int64            `json:"session_epoch"`
	CreatedAt             time.Time        `json:"created_at"`
	SeededAt              time.Time        `json:"seeded_at"`
	SeedSource            string           `json:"seed_source,omitempty"`
	FailedAttempts        int              `json:"failed_attempts"`
	LockedUntil           *time.Time       `json:"locked_until,omitempty"`
	LastChangeRequestID   string           `json:"last_change_request_id,omitempty"`
	LastChangeChangedAt   *time.Time       `json:"last_change_changed_at,omitempty"`
	LastChangeRotatedAt   *time.Time       `json:"last_change_rotated_at,omitempty"`
	// TokenSettlePending records that the committed first password change still
	// owes the single-use bookkeeping of its bootstrap token (mark used, drop the
	// installer fallback). The commit itself is authoritative; this flag only
	// drives the idempotent settle retry and never undoes the password change.
	TokenSettlePending bool `json:"token_settle_pending,omitempty"`
	// Commissioned flips to true when the first token-gated password change
	// succeeds; before that the account is UNCOMMISSIONED and every mutating
	// verb except the token-gated password change is refused.
	Commissioned bool `json:"commissioned"`
}

// ConsoleState is the single atomic state.json document (account + SSH window).
type ConsoleState struct {
	SchemaVersion int                 `json:"schema_version"`
	Account       AccountMetadata     `json:"account"`
	SSH           SSHMaintenanceState `json:"ssh"`
}

// AccountStatus is the non-secret account view.
type AccountStatus struct {
	Initialized           bool       `json:"initialized"`
	Principal             string     `json:"principal"`
	DisplayName           string     `json:"display_name"`
	Role                  string     `json:"role"`
	MustChange            bool       `json:"must_change_password"`
	PasswordRevision      int64      `json:"password_revision"`
	PasswordChangedAt     *time.Time `json:"password_changed_at,omitempty"`
	RootPasswordRotatedAt *time.Time `json:"root_password_rotated_at,omitempty"`
	SessionEpoch          int64      `json:"session_epoch"`
	// FailedAttempts and LockedUntil are policy internals of the root helper.
	// They are never serialised: the gateway (UID 1000) must not learn how many
	// attempts are left or when the lockout ends.
	FailedAttempts    int        `json:"-"`
	LockedUntil       *time.Time `json:"-"`
	Commissioned      bool       `json:"commissioned"`
	BootstrapRequired bool       `json:"bootstrap_required"`
}

func (state ConsoleState) AccountStatus(initialized bool) AccountStatus {
	return AccountStatus{
		Initialized:           initialized,
		Principal:             state.Account.Principal.ID,
		DisplayName:           state.Account.Principal.DisplayName,
		Role:                  state.Account.Principal.Role,
		MustChange:            state.Account.MustChange,
		PasswordRevision:      state.Account.PasswordRevision,
		PasswordChangedAt:     state.Account.PasswordChangedAt,
		RootPasswordRotatedAt: state.Account.RootPasswordRotatedAt,
		SessionEpoch:          state.Account.SessionEpoch,
		FailedAttempts:        state.Account.FailedAttempts,
		LockedUntil:           state.Account.LockedUntil,
		Commissioned:          state.Account.Commissioned,
		BootstrapRequired:     !state.Account.Commissioned,
	}
}

// HelperStatus is the `status` verb payload: both account and SSH window.
type HelperStatus struct {
	Account AccountStatus `json:"account"`
	SSH     SSHStatus     `json:"ssh"`
}

// StateStore owns the root-only console state directory.
type StateStore struct {
	Dir        string
	Iterations int64
	Now        func() time.Time
	// fault is a test-only seam: when set it can fail one durable write so the
	// crash-consistency paths are exercised. Production leaves it nil.
	fault func(operation string) error
}

// faultInjection fires the test seam for one named durable step.
func (s *StateStore) faultInjection(operation string) error {
	if s.fault == nil {
		return nil
	}
	return s.fault(operation)
}

// NewStateStore returns a store rooted at dir with the default PBKDF2 work factor.
func NewStateStore(dir string) *StateStore {
	return &StateStore{Dir: dir, Iterations: DefaultPasswordIterations, Now: time.Now}
}

func (s *StateStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *StateStore) iterationCount() int64 {
	if s.Iterations > 0 {
		return s.Iterations
	}
	return DefaultPasswordIterations
}

// EnsureDir creates and verifies the 0700 console directory.
func (s *StateStore) EnsureDir() error {
	if s.Dir == "" {
		return errors.New("console state directory is not configured")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create console state directory: %w", err)
	}
	info, err := os.Lstat(s.Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrStorePermissions
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(s.Dir, 0o700); err != nil {
			return ErrStorePermissions
		}
	}
	return nil
}

// WithLock runs fn under the exclusive state flock.
func (s *StateStore) WithLock(fn func() error) error {
	if err := s.EnsureDir(); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(s.Dir, stateLockFileName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// LoadState reads state.json, defaulting to the disabled baseline when absent.
func (s *StateStore) LoadState() (ConsoleState, error) {
	path := filepath.Join(s.Dir, StateFileName)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConsoleState{SchemaVersion: AccountSchemaVersion}, nil
		}
		return ConsoleState{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return ConsoleState{}, ErrStorePermissions
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ConsoleState{}, err
	}
	var state ConsoleState
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return ConsoleState{}, fmt.Errorf("decode console state: %w", err)
	}
	if err := ensureNoTrailing(decoder); err != nil {
		return ConsoleState{}, err
	}
	if state.SchemaVersion == 0 {
		state.SchemaVersion = AccountSchemaVersion
	}
	if state.SchemaVersion != AccountSchemaVersion {
		return ConsoleState{}, errors.New("console state schema is unsupported")
	}
	return state, nil
}

// SaveState persists state.json atomically as 0600.
func (s *StateStore) SaveState(state ConsoleState) error {
	if err := s.faultInjection("state"); err != nil {
		return err
	}
	if state.SchemaVersion == 0 {
		state.SchemaVersion = AccountSchemaVersion
	}
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Dir, StateFileName, append(payload, '\n'), 0o600)
}

// LoadPassword reads admin.pbkdf2. ErrNotInitialized means no account exists.
func (s *StateStore) LoadPassword() (PasswordRecord, error) {
	path := filepath.Join(s.Dir, AdminHashFileName)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PasswordRecord{}, ErrNotInitialized
		}
		return PasswordRecord{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return PasswordRecord{}, ErrStorePermissions
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return PasswordRecord{}, err
	}
	return ParsePasswordLine(string(raw))
}

// SavePassword writes admin.pbkdf2 as 0600 in the frozen line format.
func (s *StateStore) SavePassword(record PasswordRecord) error {
	if err := s.faultInjection("password"); err != nil {
		return err
	}
	line, err := record.Line()
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Dir, AdminHashFileName, []byte(line+"\n"), 0o600)
}

// AccountStatus returns the current account status.
func (s *StateStore) AccountStatus() (AccountStatus, error) {
	state, err := s.LoadState()
	if err != nil {
		return AccountStatus{}, err
	}
	if _, err := s.LoadPassword(); err != nil {
		if errors.Is(err, ErrNotInitialized) {
			return AccountStatus{Initialized: false}, nil
		}
		return AccountStatus{}, err
	}
	return state.AccountStatus(true), nil
}

// Status returns the `status` verb payload.
func (s *StateStore) Status() (HelperStatus, error) {
	state, err := s.LoadState()
	if err != nil {
		return HelperStatus{}, err
	}
	account := AccountStatus{Initialized: false}
	if _, err := s.LoadPassword(); err == nil {
		account = state.AccountStatus(true)
	} else if !errors.Is(err, ErrNotInitialized) {
		return HelperStatus{}, err
	}
	return HelperStatus{Account: account, SSH: state.SSH.Status(s.now())}, nil
}

// SeedResult carries the one-time bootstrap token back to the offline caller.
type SeedResult struct {
	Status         AccountStatus
	BootstrapToken string
}

// SeedDelivery writes the one-time bootstrap token to the operator console. It
// runs inside the state lock and strictly before the seed is committed: an
// account must never exist before the only source of its first credential has
// been confirmed, otherwise a failed delivery strands the appliance with an
// unusable account and a plaintext token nobody ever received.
type SeedDelivery func(token string) error

// Seed creates the account with the bootstrap password and must_change=true. It
// returns the one-time bootstrap token that must be delivered on /dev/console
// and consumed by the first password change.
func (v *Vault) Seed(principalID, password, source string, deliver SeedDelivery) (SeedResult, error) {
	var result SeedResult
	err := v.Store.WithLock(func() error {
		if _, err := v.Store.LoadPassword(); err == nil {
			return ErrAlreadySeeded
		} else if !errors.Is(err, ErrNotInitialized) {
			return err
		}
		if err := validateSeedPassword(password); err != nil {
			return err
		}
		now := v.Store.now()
		record, err := NewPasswordRecord(password, v.Store.iterationCount(), 1)
		if err != nil {
			return err
		}
		bootstrapToken, err := newBootstrapToken()
		if err != nil {
			return err
		}
		state, err := v.Store.LoadState()
		if err != nil {
			return err
		}
		state.Account = AccountMetadata{
			Principal: AccountPrincipal{
				ID:          principalID,
				DisplayName: PrincipalAdminDisplayName,
				Role:        PrincipalAdminRole,
			},
			MustChange:       true,
			PasswordRevision: 1,
			SessionEpoch:     1,
			CreatedAt:        now,
			SeededAt:         now,
			SeedSource:       source,
		}
		// Delivery first, commit second (same flock/txn): a delivery failure
		// leaves no account, so the operator can simply retry the seed.
		if deliver != nil {
			if err := deliver(bootstrapToken); err != nil {
				return fmt.Errorf("bootstrap token delivery failed: %w", err)
			}
		}
		if err := v.Store.SaveBootstrapToken(NewBootstrapTokenState(bootstrapToken, now)); err != nil {
			return err
		}
		if err := v.Store.SavePassword(record); err != nil {
			_ = v.Store.RemoveBootstrapToken()
			return err
		}
		if err := v.Store.SaveState(state); err != nil {
			_ = v.Store.RemoveBootstrapToken()
			_ = os.Remove(filepath.Join(v.Store.Dir, AdminHashFileName))
			return err
		}
		result.Status = state.AccountStatus(true)
		result.BootstrapToken = bootstrapToken
		return nil
	})
	return result, err
}

// ResetPassword replaces the password, returns the account to UNCOMMISSIONED
// and re-issues a fresh single-use bootstrap token. The token is delivered
// before the reset is committed; a delivery failure leaves the account exactly
// as it was.
func (v *Vault) ResetPassword(principalID, password string, deliver SeedDelivery) (AccountStatus, error) {
	var status AccountStatus
	err := v.Store.WithLock(func() error {
		state, err := v.Store.LoadState()
		if err != nil {
			return err
		}
		previous, previousErr := v.Store.LoadPassword()
		if previousErr != nil && !errors.Is(previousErr, ErrNotInitialized) {
			return previousErr
		}
		if err := validateSeedPassword(password); err != nil {
			return err
		}
		now := v.Store.now()
		record, err := NewPasswordRecord(password, v.Store.iterationCount(), state.Account.PasswordRevision+1)
		if err != nil {
			return err
		}
		token, err := newBootstrapToken()
		if err != nil {
			return err
		}
		state.Account.MustChange = true
		// A reset always returns to UNCOMMISSIONED: the new bootstrap token is
		// required again for the next password change.
		state.Account.Commissioned = false
		state.Account.PasswordRevision = record.Revision
		state.Account.SessionEpoch++
		state.Account.FailedAttempts = 0
		state.Account.LockedUntil = nil
		state.Account.PasswordChangedAt = nil
		state.Account.RootPasswordRotatedAt = nil
		state.Account.LastChangeRequestID = ""
		state.Account.LastChangeChangedAt = nil
		state.Account.LastChangeRotatedAt = nil
		// A reset issues a fresh token, so any settle owed by an older committed
		// change is obsolete.
		state.Account.TokenSettlePending = false
		if state.Account.Principal.ID == "" {
			state.Account.Principal = AccountPrincipal{ID: principalID, DisplayName: PrincipalAdminDisplayName, Role: PrincipalAdminRole}
		}
		if deliver != nil {
			if err := deliver(token); err != nil {
				return fmt.Errorf("bootstrap token delivery failed: %w", err)
			}
		}
		if err := v.Store.SaveBootstrapToken(NewBootstrapTokenState(token, now)); err != nil {
			return err
		}
		if err := v.Store.SavePassword(record); err != nil {
			_ = v.Store.RemoveBootstrapToken()
			return err
		}
		if err := v.Store.SaveState(state); err != nil {
			_ = v.Store.RemoveBootstrapToken()
			if previousErr == nil {
				_ = v.Store.SavePassword(previous)
			} else {
				_ = os.Remove(filepath.Join(v.Store.Dir, AdminHashFileName))
			}
			return err
		}
		status = state.AccountStatus(true)
		return nil
	})
	return status, err
}

// VerifyResult is the outcome of a credential check.
type VerifyResult struct {
	Status            AccountStatus
	Match             bool
	Locked            bool
	RetryAfterSeconds int
}

// Vault layers the frozen policy (lockout, password rules) over the store.
type Vault struct {
	Store             *StateStore
	MaxFailedAttempts int
	Lockout           time.Duration
}

// NewVault returns a vault using the frozen 5-failure/300s policy defaults.
func NewVault(store *StateStore) *Vault {
	return &Vault{Store: store, MaxFailedAttempts: DefaultMaxFailedAttempts, Lockout: DefaultLockoutDuration}
}

func (v *Vault) maxFailed() int {
	if v.MaxFailedAttempts > 0 {
		return v.MaxFailedAttempts
	}
	return DefaultMaxFailedAttempts
}

func (v *Vault) lockout() time.Duration {
	if v.Lockout > 0 {
		return v.Lockout
	}
	return DefaultLockoutDuration
}

// Verify checks a login credential and persists failures/lockout.
func (v *Vault) Verify(username, password string) (VerifyResult, error) {
	var result VerifyResult
	err := v.Store.WithLock(func() error {
		state, err := v.Store.LoadState()
		if err != nil {
			return err
		}
		record, err := v.Store.LoadPassword()
		if err != nil {
			return err
		}
		now := v.Store.now()
		result.Status = state.AccountStatus(true)
		if state.Account.LockedUntil != nil && now.Before(*state.Account.LockedUntil) {
			result.Locked = true
			result.RetryAfterSeconds = retryAfterSeconds(now, *state.Account.LockedUntil)
			return ErrAccountLocked
		}
		// Derive first, compare second: `||` would otherwise short-circuit the
		// PBKDF2 work for an unknown username and leak the difference in timing.
		passwordMatched := constantTimeCredentialMatch(record, password)
		if username != state.Account.Principal.ID || !passwordMatched {
			state.Account.FailedAttempts++
			locked := state.Account.FailedAttempts >= v.maxFailed()
			if locked {
				until := now.Add(v.lockout())
				state.Account.LockedUntil = &until
			}
			// Fail closed: a failure counter that cannot be persisted must never
			// produce a usable answer, otherwise the lockout can be bypassed by
			// making the state write fail.
			if err := v.Store.SaveState(state); err != nil {
				return fmt.Errorf("%w: failed login counter could not be persisted: %v", ErrAccountStateUnwritable, err)
			}
			result.Status = state.AccountStatus(true)
			if locked {
				result.Locked = true
				result.RetryAfterSeconds = retryAfterSeconds(now, *state.Account.LockedUntil)
				return ErrAccountLocked
			}
			return errors.New("invalid credentials")
		}
		state.Account.FailedAttempts = 0
		state.Account.LockedUntil = nil
		if err := v.Store.SaveState(state); err != nil {
			return err
		}
		result.Match = true
		result.Status = state.AccountStatus(true)
		return nil
	})
	return result, err
}

// ChangeRequest is the frozen POST /v1/ui/password payload plus session context.
type ChangeRequest struct {
	Username         string
	CurrentPassword  string
	NewPassword      string
	BootstrapToken   string
	ExpectedRevision int64
	RequestID        string
}

// ChangeResult carries only timestamps and revisions, never secrets.
type ChangeResult struct {
	PasswordChangedAt     time.Time  `json:"password_changed_at"`
	RootPasswordRotatedAt *time.Time `json:"root_password_rotated_at"`
	RootPasswordRotated   bool       `json:"root_password_rotated"`
	PasswordRevision      int64      `json:"password_revision"`
	SessionEpoch          int64      `json:"session_epoch"`
	// TokenConsumed reports whether this change consumed the one-time bootstrap
	// token (the T6 receipt detail).
	TokenConsumed bool `json:"token_consumed"`
}

// Host performs the privileged actions of the root console helper. Production
// uses SystemHost; tests inject a fake.
type Host interface {
	RotateRootPassword(ctx context.Context, derivedPassword string) error
	// RootPasswordCredential and RestoreRootPasswordCredential prove a failed
	// rotation was rolled back: the credential is captured before root is
	// touched and re-read after the restore. Neither value is persisted.
	RootPasswordCredential(ctx context.Context) (string, error)
	RestoreRootPasswordCredential(ctx context.Context, credential string) error
	LockRootPassword(ctx context.Context) error
	ApplySSHD(ctx context.Context, enabled bool) error
	SSHTimerActive(ctx context.Context) (bool, error)
}

// ChangePassword rotates root first and only then commits the new admin hash.
// Any failure rolls the admin hash and root back and re-reads both. Only a
// verified rollback is answered as root_password_rotation_failed; a rollback
// that cannot be proven is ErrRootRotationUnverified instead, because the new
// password may already be in effect.
func (v *Vault) ChangePassword(ctx context.Context, req ChangeRequest, host Host) (ChangeResult, error) {
	var result ChangeResult
	tokenConsumed := false
	err := v.Store.WithLock(func() error {
		state, err := v.Store.LoadState()
		if err != nil {
			return err
		}
		record, err := v.Store.LoadPassword()
		if err != nil {
			return err
		}
		now := v.Store.now()
		if state.Account.LockedUntil != nil && now.Before(*state.Account.LockedUntil) {
			return ErrAccountLocked
		}
		if req.RequestID != "" && state.Account.LastChangeRequestID == req.RequestID && record.Verify(req.NewPassword) {
			// Replay of a committed change. Finish the token bookkeeping if the
			// first attempt could not, then return exactly the committed result.
			// Nothing is rotated again and the admin password cannot change here.
			if settleErr := v.settleBootstrapTokenLocked(&state, now); settleErr != nil {
				slog.Warn("bootstrap token settle is still pending", "error", settleErr)
			}
			result = resultFromState(state)
			result.TokenConsumed = !state.Account.TokenSettlePending
			return nil
		}
		if req.ExpectedRevision > 0 && req.ExpectedRevision != state.Account.PasswordRevision {
			return ErrRevisionConflict
		}
		currentMatched := constantTimeCredentialMatch(record, req.CurrentPassword)
		if req.Username != state.Account.Principal.ID || !currentMatched {
			return errInvalidCurrentPassword
		}
		var bootstrapDoc BootstrapTokenState
		if !state.Account.Commissioned {
			// First password change is gated by the one-time console token. A
			// missing/incorrect/expired/used token is indistinguishable from a
			// bad password so the account state is never disclosed.
			doc, err := v.Store.LoadBootstrapToken()
			if err != nil {
				return ErrBootstrapTokenRequired
			}
			if !doc.Active(now) || !constantTimeHashEqual(doc.TokenHash, HashToken(req.BootstrapToken)) {
				return ErrBootstrapTokenRequired
			}
			bootstrapDoc = doc
		}
		if err := ValidateNewPassword(req.NewPassword, req.CurrentPassword); err != nil {
			return err
		}
		changed := now
		next, err := NewPasswordRecord(req.NewPassword, v.Store.iterationCount(), state.Account.PasswordRevision+1)
		if err != nil {
			return fmt.Errorf("%w: could not derive password record", ErrRootRotationFailed)
		}
		// Root is re-derived only while the SSH maintenance window is active.
		// The window and its expires_at stay untouched (never extended), and a
		// closed/expired window keeps root locked with no root touch at all.
		windowActive := state.SSH.Active(now)
		derived := req.NewPassword + RootPasswordSuffix
		var rootBefore string
		if windowActive {
			// Capture root's credential before touching it: a rollback that cannot
			// be proven byte-for-byte must never be reported as "root was rolled
			// back". Failing to read it now refuses the change while root and the
			// admin hash are still provably untouched.
			snapshot, snapshotErr := host.RootPasswordCredential(ctx)
			if snapshotErr != nil {
				return fmt.Errorf("%w: the root credential state is unreadable: %v", ErrRootRotationFailed, snapshotErr)
			}
			rootBefore = snapshot
			if err := host.RotateRootPassword(ctx, derived); err != nil {
				// The rotation may have applied before it reported the error. Only
				// a root credential that is re-read as the captured snapshot may
				// be answered as a clean failure.
				if rollbackErr := rollbackRoot(ctx, host, rootBefore, true); rollbackErr != nil {
					return fmt.Errorf("%w: the rotation failed and the root credential was not restored (%s)",
						ErrRootRotationUnverified, rollbackErr)
				}
				return fmt.Errorf("%w: %v", ErrRootRotationFailed, err)
			}
		}
		if err := v.Store.SavePassword(next); err != nil {
			// The new hash may already have reached disk. Restore the previous
			// hash and root, then re-read both. Only a *verified* rollback may be
			// answered as root_password_rotation_failed.
			passwordErr := v.rollbackAdminPassword(record, req.CurrentPassword)
			rootErr := rollbackRoot(ctx, host, rootBefore, windowActive)
			if passwordErr != nil || rootErr != nil {
				return fmt.Errorf("%w: the account write failed and the rollback could not be verified (admin hash: %s, root: %s)",
					ErrRootRotationUnverified, rollbackDetail(passwordErr), rollbackDetail(rootErr))
			}
			return fmt.Errorf("%w: account write failed", ErrRootRotationFailed)
		}
		wasMustChange := state.Account.MustChange
		state.Account.MustChange = false
		state.Account.PasswordRevision = next.Revision
		state.Account.PasswordChangedAt = &changed
		state.Account.SessionEpoch++
		state.Account.FailedAttempts = 0
		state.Account.LockedUntil = nil
		state.Account.LastChangeRequestID = req.RequestID
		state.Account.LastChangeChangedAt = &changed
		if windowActive {
			rotated := now
			state.Account.RootPasswordRotatedAt = &rotated
			state.Account.LastChangeRotatedAt = &rotated
		} else {
			// The returned timestamp describes this change only: root was not
			// re-derived, so it is null and any historical value is cleared.
			state.Account.RootPasswordRotatedAt = nil
			state.Account.LastChangeRotatedAt = nil
		}
		if !state.Account.Commissioned {
			state.Account.Commissioned = true
			state.Account.MustChange = false
		}
		// The commit also records that the single-use token settle is still owed.
		// The settle runs in the same flock right after the commit and is retried
		// by the same-key replay, the status verb and the reconciler if it fails.
		state.Account.TokenSettlePending = bootstrapDoc.TokenHash != ""
		_ = wasMustChange
		if err := v.Store.SaveState(state); err != nil {
			// Restore the previous hash so the admin password is unchanged and
			// roll root back to the snapshot taken before the rotation. Both
			// restores are re-read and verified: an unproven rollback is an
			// explicit indeterminacy, never "the password is unchanged".
			passwordErr := v.rollbackAdminPassword(record, req.CurrentPassword)
			rootErr := rollbackRoot(ctx, host, rootBefore, windowActive)
			if passwordErr != nil || rootErr != nil {
				return fmt.Errorf("%w: the account write failed and the rollback could not be verified (admin hash: %s, root: %s)",
					ErrRootRotationUnverified, rollbackDetail(passwordErr), rollbackDetail(rootErr))
			}
			return fmt.Errorf("%w: account write failed", ErrRootRotationFailed)
		}
		// The password change is now committed. A failed token settle must never
		// be reported as a failed change: the next retry/reconciler finishes it.
		if state.Account.TokenSettlePending {
			if settleErr := v.settleBootstrapTokenLocked(&state, now); settleErr != nil {
				slog.Warn("bootstrap token settle is pending after a committed password change", "error", settleErr)
			}
			tokenConsumed = !state.Account.TokenSettlePending
		}
		result = resultFromState(state)
		result.TokenConsumed = tokenConsumed
		return nil
	})
	return result, err
}

// ErrRootRotationFailed maps every password-change host failure to the frozen
// 503 root_password_rotation_failed response. It is only ever returned when the
// admin hash is provably the pre-change record again and, if root had been
// re-derived, root was re-read as the credential captured before the rotation.
var ErrRootRotationFailed = errors.New("root password rotation failed")

// ErrRootRotationUnverified is the post-action failure for a change that failed
// while its rollback could not be proven: the new admin hash and/or the new root
// password may already be in effect. It is never root_password_rotation_failed,
// it maps to the independent root_rotation_indeterminate 503, and the gateway
// never records it as a success.
var ErrRootRotationUnverified = errors.New("root password rotation could not be verified as rolled back")

// rollbackAdminPassword restores the pre-change hash and proves it: the re-read
// file must be the exact previous record and must still authenticate the
// password the caller used.
func (v *Vault) rollbackAdminPassword(previous PasswordRecord, previousPassword string) error {
	if err := v.Store.SavePassword(previous); err != nil {
		return fmt.Errorf("restore admin hash: %w", err)
	}
	stored, err := v.Store.LoadPassword()
	if err != nil {
		return fmt.Errorf("re-read admin hash: %w", err)
	}
	want, err := previous.Line()
	if err != nil {
		return err
	}
	got, err := stored.Line()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return errors.New("the stored hash is not the pre-change record")
	}
	if !stored.Verify(previousPassword) {
		return errors.New("the stored hash does not authenticate the pre-change password")
	}
	return nil
}

// rollbackRoot restores the credential snapshot captured before the rotation and
// proves it by re-reading the host state. A closed window never touched root, so
// there is nothing to roll back there.
func rollbackRoot(ctx context.Context, host Host, snapshot string, windowActive bool) error {
	if !windowActive {
		return nil
	}
	if current, err := host.RootPasswordCredential(ctx); err == nil &&
		subtle.ConstantTimeCompare([]byte(current), []byte(snapshot)) == 1 {
		// Nothing was applied: the snapshot is already the live credential.
		return nil
	}
	if err := host.RestoreRootPasswordCredential(ctx, snapshot); err != nil {
		return fmt.Errorf("restore root credential: %w", err)
	}
	restored, err := host.RootPasswordCredential(ctx)
	if err != nil {
		return fmt.Errorf("re-read root credential: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(restored), []byte(snapshot)) != 1 {
		return errors.New("the root credential is not the pre-change snapshot")
	}
	return nil
}

// rollbackDetail renders a rollback outcome without printing a nil error.
func rollbackDetail(err error) string {
	if err == nil {
		return "verified"
	}
	return err.Error()
}

// constantTimeCredentialMatch always performs the PBKDF2 derivation, even when
// the principal is wrong, so an unknown username cannot be detected by a fast
// rejection. Callers must not short-circuit on the username.
func constantTimeCredentialMatch(record PasswordRecord, password string) bool {
	matched := record.Verify(password)
	return matched
}

// settleBootstrapTokenLocked finishes the post-commit bookkeeping of the
// single-use bootstrap token. It runs under the state flock and is strictly
// idempotent: the committed account state (commissioned=true) is authoritative,
// so a failure here can never invalidate the already-committed password change.
// Only the token document is marked used and the installer fallback removed.
func (v *Vault) settleBootstrapTokenLocked(state *ConsoleState, now time.Time) error {
	if state == nil || !state.Account.Commissioned || !state.Account.TokenSettlePending {
		return nil
	}
	doc, err := v.Store.LoadBootstrapToken()
	if err != nil && !errors.Is(err, ErrNotInitialized) {
		return err
	}
	if err == nil && !doc.Used {
		consumed := now.UTC()
		doc.Used = true
		doc.UsedAt = &consumed
		if saveErr := v.Store.SaveBootstrapToken(doc); saveErr != nil {
			return saveErr
		}
	}
	if removeErr := os.Remove(InstallerBootstrapFallbackPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		// The committed change is not affected; a stale root-only fallback token
		// file is a cleanup failure, so it is surfaced instead of swallowed.
		slog.Warn("installer bootstrap-token fallback could not be removed", "error", removeErr)
	}
	state.Account.TokenSettlePending = false
	if saveErr := v.Store.SaveState(*state); saveErr != nil {
		// The token is already marked/removed; leaving the flag set only makes the
		// next settle redo an idempotent step.
		return saveErr
	}
	return nil
}

// SettleBootstrapToken retries a pending token settle (used by the helper's
// status verb so the state heals without another password-change attempt).
func (v *Vault) SettleBootstrapToken() error {
	return v.Store.WithLock(func() error {
		state, err := v.Store.LoadState()
		if err != nil {
			return err
		}
		return v.settleBootstrapTokenLocked(&state, v.Store.now())
	})
}

func resultFromState(state ConsoleState) ChangeResult {
	result := ChangeResult{
		PasswordRevision: state.Account.PasswordRevision,
		SessionEpoch:     state.Account.SessionEpoch,
	}
	if state.Account.PasswordChangedAt != nil {
		result.PasswordChangedAt = *state.Account.PasswordChangedAt
	}
	result.RootPasswordRotatedAt = state.Account.RootPasswordRotatedAt
	if state.Account.LastChangeChangedAt != nil {
		result.PasswordChangedAt = *state.Account.LastChangeChangedAt
	}
	if state.Account.LastChangeRotatedAt != nil {
		result.RootPasswordRotatedAt = state.Account.LastChangeRotatedAt
	}
	result.RootPasswordRotated = result.RootPasswordRotatedAt != nil
	return result
}

func retryAfterSeconds(now, until time.Time) int {
	remaining := until.Sub(now)
	if remaining <= 0 {
		return 0
	}
	return int((remaining + time.Second - 1) / time.Second)
}

// bytesReader and ensureNoTrailing are shared strict-JSON helpers.
func bytesReader(raw []byte) *bytes.Reader { return bytes.NewReader(raw) }

func ensureNoTrailing(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

// writeFileAtomic writes payload with mode under dir using temp -> fsync ->
// rename -> fsync(dir).
func writeFileAtomic(dir, name string, payload []byte, mode os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	temp, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := temp.Write(payload); err != nil {
		_ = temp.Close()
		_ = os.Remove(temp.Name())
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		_ = os.Remove(temp.Name())
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(temp.Name())
		return err
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		_ = os.Remove(temp.Name())
		return err
	}
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	return handle.Sync()
}

// BootstrapTokenTTL bounds how long the first-boot console token stays valid.
const BootstrapTokenTTL = 72 * time.Hour

// ErrBootstrapTokenRequired is returned when the first password change does not
// carry the valid one-time console token.
var ErrBootstrapTokenRequired = errors.New("bootstrap token is required")

// errInvalidCurrentPassword is the internal sentinel for a failed current check.
var errInvalidCurrentPassword = errors.New("invalid current password")

func newBootstrapToken() (string, error) {
	return randomToken(32)
}

// validateSeedPassword accepts the short bootstrap value while still rejecting
// control characters and ':' (which would corrupt the chpasswd line format).
func validateSeedPassword(password string) error {
	if len(password) == 0 || len(password) > MaxPasswordBytes {
		return errors.New("seed password length is invalid")
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f || r == ':' {
			return errors.New("seed password contains an invalid character")
		}
	}
	return nil
}
