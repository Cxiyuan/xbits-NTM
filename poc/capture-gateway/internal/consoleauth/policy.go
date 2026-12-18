// Package consoleauth implements the ISO Phase 1 console account, browser
// session and SSH maintenance boundary. The gateway process (UID 1000) never
// reads the password hash: every credential check and every privileged host
// action is delegated to the root console helper over a fixed AF_UNIX protocol.
package consoleauth

import (
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Account and policy constants are frozen by the PM decision and the ISO
// Phase 1 design report.
const (
	// AccountSchemaVersion is the current console state document. It requires
	// account.admin_hash_sha256: the SHA-256 of the exact admin.pbkdf2 bytes the
	// document was committed with. A current-schema document without the field is
	// refused instead of being treated as legacy forever.
	AccountSchemaVersion = 2
	// AccountSchemaVersionLegacy is the pre-binding document. It is accepted only
	// so the single locked migration step can upgrade it; every new write uses
	// AccountSchemaVersion.
	AccountSchemaVersionLegacy = 1

	PrincipalAdminID          = "admin"
	PrincipalAdminDisplayName = "Probe Administrator"
	PrincipalAdminRole        = "admin"

	PermissionSettingsRead  = "settings:read"
	PermissionSettingsWrite = "settings:write"

	// DefaultPassword is the ISO bootstrap password. It is only ever seeded by
	// the ISO firstboot path and must never appear in the login page, logs,
	// audit records or error messages.
	DefaultPassword = "xbitprobe"

	// RootPasswordSuffix derives the root password from the Web admin password.
	RootPasswordSuffix = ".xbit@probe"

	// MinPasswordRunes is the minimum accepted new-password length measured in
	// Unicode code points; MaxPasswordBytes bounds the encoded size.
	MinPasswordRunes = 12
	MaxPasswordBytes = 128

	// DefaultMaxFailedAttempts and DefaultLockoutDuration implement the frozen
	// "5 failures lock 300s" login policy.
	DefaultMaxFailedAttempts = 5
	DefaultLockoutDuration   = 300 * time.Second

	// DefaultPasswordIterations is the PBKDF2-HMAC-SHA256 work factor used when
	// the account file does not pin its own parameters.
	DefaultPasswordIterations = 600000

	// SSHMaintenanceTTL is the fixed 24 hour root SSH maintenance window.
	SSHMaintenanceTTL = 24 * time.Hour

	// Console state file names below the console state directory.
	AuthFileName         = "auth.json"
	SSHStateFileName     = "ssh-state.json"
	RootAuditFileName    = "root-audit.jsonl"
	GatewayAuditFileName = "console-audit.jsonl"
)

// Default state paths. The socket and the sshd drop-in are root-owned; the
// gateway only ever writes its own audit ledger.
const (
	DefaultStateDir       = "/var/lib/xbits-ntm/console"
	DefaultSocketPath     = "/run/xbits/console/control.sock"
	DefaultSSHDDropInPath = "/etc/ssh/sshd_config.d/00-xbits-maintenance.conf"
	DefaultGatewayAudit   = "/var/lib/xbits-ntm/capture-gateway/console-audit.jsonl"
)

// weakPasswords are rejected even when they satisfy the length rule.
var weakPasswords = map[string]struct{}{
	"xbitprobe":     {},
	"password":      {},
	"password123":   {},
	"password1234":  {},
	"administrator": {},
	"changeme":      {},
	"qwertyuiop":    {},
}

// Error is a typed console failure carrying the frozen HTTP status/API code
// pair (plus optional field locator and retry hint) so handlers stay dumb.
type Error struct {
	Status            int
	Code              string
	Message           string
	Field             string
	RetryAfterSeconds int
	// StateMayHaveChanged marks the audit_indeterminate 503: the privileged
	// action already ran (or was started) but its gateway-side record could not
	// be committed, so the caller must reconcile instead of retrying blindly.
	StateMayHaveChanged bool
	// Reconcile names the read-only lookups that reveal what was committed. It
	// is only meaningful together with StateMayHaveChanged.
	Reconcile string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("console auth error %s: %s", e.Code, e.Message)
}

func newError(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

// ErrUnauthorized is the generic "no valid session" failure.
func ErrUnauthorized() *Error {
	return newError(http.StatusUnauthorized, "unauthorized", "a valid browser session is required")
}

// ErrPasswordChangeRequired is returned by the transport gate while the
// bootstrap password is still active.
func ErrPasswordChangeRequired() *Error {
	return newError(http.StatusForbidden, "password_change_required", "the bootstrap password must be changed before using this endpoint")
}

// ErrWeakPassword carries details.field=new_password.
func ErrWeakPassword(reason string) *Error {
	err := newError(http.StatusUnprocessableEntity, "weak_password", "new password does not satisfy the password policy: "+reason)
	err.Field = "new_password"
	return err
}

// ErrInvalidCurrentPassword is the 401 for a failed current-password check.
func ErrInvalidCurrentPassword() *Error {
	return newError(http.StatusUnauthorized, "invalid_current_password", "current password is incorrect")
}

// ErrInvalidAdminPassword is the 401 for a failed ssh-enable re-authentication.
// It is deliberately *not* invalid_credentials: the browser session is still
// valid, so the UI keeps the operator on the form instead of logging them out
// (B-1).
func ErrInvalidAdminPassword() *Error {
	return newError(http.StatusUnauthorized, "invalid_admin_password", "admin password re-authentication failed")
}

// ErrSSHControlUnavailable is the fail-closed SSH maintenance error.
func ErrSSHControlUnavailable(message string) *Error {
	if message == "" {
		message = "ssh maintenance control is unavailable"
	}
	return newError(http.StatusServiceUnavailable, "ssh_control_unavailable", message)
}

// ErrInvalidHours rejects an ssh window length outside the frozen 1..24 range
// with a 400 instead of silently substituting the 24h default.
func ErrInvalidHours() *Error {
	return newError(http.StatusBadRequest, "invalid_hours", "hours must be an integer between 1 and 24")
}

// Reconcile entry points returned with audit_indeterminate. They are read-only:
// the caller may retry the same Idempotency-Key (a committed password change
// replays) but must never assume the first attempt failed.
const (
	PasswordChangeReconcile = "POST /v1/ui/session (a 200 with the new password proves the change committed) and GET /v1/system/ssh-maintenance"
	SSHMaintenanceReconcile = "GET /v1/system/ssh-maintenance"
)

// ErrAuditRefused is the pre-action fail-closed 503: the gateway intent record
// could not be appended and fsynced, so the privileged action was never started
// and the persisted state is provably unchanged.
func ErrAuditRefused() *Error {
	return newError(http.StatusServiceUnavailable, "audit_unavailable", "the console audit ledger is unavailable; the action was refused before it started, so no state changed")
}

// ErrAuditIndeterminate is the post-action 503: the privileged action may
// already be committed while its gateway-side result record could not be
// written. It never claims "state unchanged"; the body carries
// state_may_have_changed=true plus the read-only reconcile procedure.
func ErrAuditIndeterminate(reconcile string) *Error {
	err := newError(http.StatusServiceUnavailable, "audit_indeterminate", "the console audit ledger failed after the action; the action may already be applied. Reconcile before retrying: "+reconcile)
	err.StateMayHaveChanged = true
	err.Reconcile = reconcile
	return err
}

// ErrRootRotationIndeterminate is the post-action 503 for a password change that
// failed while its rollback could not be proven: the new admin hash and/or the
// new root password may already be in effect. It is deliberately distinct from
// root_password_rotation_failed (which is only returned after a *verified*
// rollback) and it carries state_may_have_changed=true plus the same read-only
// reconcile procedure as audit_indeterminate.
func ErrRootRotationIndeterminate() *Error {
	err := newError(http.StatusServiceUnavailable, "root_rotation_indeterminate", "the password change failed and the rollback could not be verified; the admin password and/or the root password may already be the new one. Reconcile before retrying: "+PasswordChangeReconcile)
	err.StateMayHaveChanged = true
	err.Reconcile = PasswordChangeReconcile
	return err
}

// ValidateUsername enforces the frozen account-name shape. Phase 1 only ever
// accepts the single admin principal but the syntax is validated first so a
// hostile name never reaches the helper.
func ValidateUsername(username string) bool {
	if username != PrincipalAdminID {
		return false
	}
	if len(username) < 1 || len(username) > 32 {
		return false
	}
	for index, r := range username {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && index > 0:
		case (r == '.' || r == '_' || r == '-') && index > 0:
		default:
			return false
		}
	}
	return true
}

// ValidateNewPassword applies the frozen password policy: >= 12 code points,
// <= 128 bytes, valid UTF-8, no control characters (including newline/NUL) or
// ':' (which would corrupt the chpasswd line format), not the bootstrap
// password, not the current password and not a well-known weak value.
func ValidateNewPassword(newPassword, currentPassword string) error {
	if !utf8.ValidString(newPassword) {
		return ErrWeakPassword("must be valid UTF-8")
	}
	if len(newPassword) > MaxPasswordBytes {
		return ErrWeakPassword(fmt.Sprintf("must be at most %d bytes", MaxPasswordBytes))
	}
	if utf8.RuneCountInString(newPassword) < MinPasswordRunes {
		return ErrWeakPassword(fmt.Sprintf("must be at least %d characters", MinPasswordRunes))
	}
	for _, r := range newPassword {
		if unicode.IsControl(r) {
			return ErrWeakPassword("must not contain control characters")
		}
		if r == ':' {
			return ErrWeakPassword("must not contain ':'")
		}
	}
	if strings.TrimSpace(newPassword) == "" {
		return ErrWeakPassword("must not be blank")
	}
	if newPassword == DefaultPassword {
		return ErrWeakPassword("must not be the ISO bootstrap password")
	}
	if currentPassword != "" && newPassword == currentPassword {
		return ErrWeakPassword("must differ from the current password")
	}
	if _, weak := weakPasswords[strings.ToLower(newPassword)]; weak {
		return ErrWeakPassword("is a well-known weak password")
	}
	return nil
}

// ValidateCredentialInput bounds the credentials accepted by the login endpoint
// before they are forwarded to the helper.
func ValidateCredentialInput(username, password string) error {
	if len(username) > 64 || len(password) > MaxPasswordBytes || !utf8.ValidString(username) || !utf8.ValidString(password) {
		return newError(http.StatusUnauthorized, "invalid_credentials", "username or password is incorrect")
	}
	return nil
}

// ValidRequestID matches the helper protocol request identifier grammar.
func ValidRequestID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == ':', r == '-':
		default:
			return false
		}
	}
	return true
}
