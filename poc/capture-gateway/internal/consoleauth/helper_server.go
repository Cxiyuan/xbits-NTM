package consoleauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// defaultConsolePath is the primary delivery target for the one-time bootstrap
// token.
const defaultConsolePath = "/dev/console"

func constantTimeHashEqual(left, right string) bool {
	if left == "" || right == "" || len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

// HelperServer implements the socket-activated root console helper.
type HelperServer struct {
	Vault       *Vault
	Host        Host
	Audit       *Ledger
	Now         func() time.Time
	GatewayUIDs map[uint32]bool
	// ConsolePath receives the one-time bootstrap token (default /dev/console).
	ConsolePath string
}

// NewHelperServer wires the helper with the production host and stores.
func NewHelperServer(vault *Vault, host Host, audit *Ledger) *HelperServer {
	return &HelperServer{
		Vault:       vault,
		Host:        host,
		Audit:       audit,
		Now:         time.Now,
		GatewayUIDs: map[uint32]bool{1000: true},
		ConsolePath: defaultConsolePath,
	}
}

func (s *HelperServer) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

var gatewayVerbs = map[string]bool{
	VerbStatus:                  true,
	VerbAuthVerify:              true,
	VerbChangePassword:          true,
	VerbBootstrapChangePassword: true,
	VerbSSHEnable:               true,
	VerbDisable:                 true,
}

// Handle serves one connection: peer authentication first, then exactly one
// request and one response.
func (s *HelperServer) Handle(ctx context.Context, conn net.Conn, peerUID uint32) Response {
	if conn != nil {
		_ = conn.SetDeadline(time.Now().Add(HelperTimeout))
	}
	if peerUID != 0 && !s.GatewayUIDs[peerUID] {
		response := s.failure(CodePeer, "peer is not allowed to use the console helper", nil, peerUID)
		s.writeResponse(conn, response)
		return response
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		response := s.failure(CodeProtocol, "helper frame is unreadable", nil, peerUID)
		s.writeResponse(conn, response)
		return response
	}
	request, err := DecodeRequest(raw)
	if err != nil {
		response := s.failure(CodeProtocol, "helper request is invalid", nil, peerUID)
		s.writeResponse(conn, response)
		return response
	}
	response := s.dispatch(ctx, request, peerUID)
	s.writeResponse(conn, response)
	return response
}

func (s *HelperServer) writeResponse(conn net.Conn, response Response) {
	if conn == nil {
		return
	}
	if encoded, err := EncodeResponse(response); err == nil {
		_ = WriteFrame(conn, encoded)
	}
}

func (s *HelperServer) dispatch(ctx context.Context, request Request, peerUID uint32) Response {
	if peerUID != 0 && !s.GatewayUIDs[peerUID] {
		return s.failure(CodePeer, "peer is not allowed to use the console helper", &request, peerUID)
	}
	if peerUID != 0 && !gatewayVerbs[request.Verb] {
		return s.failure(CodePeer, "verb is restricted to root", &request, peerUID)
	}
	// B1: while the bootstrap password is still active only status, auth-verify
	// and the token-gated password change are allowed.
	if peerUID != 0 && mutatingVerb(request.Verb) {
		pending, err := s.bootstrapPending()
		if err != nil {
			// Fail closed: an unreadable account state cannot prove the account is
			// commissioned, so mutating verbs are refused.
			s.auditBestEffort("console.helper_reject", "failed", "", request.RequestID, peerUID, map[string]any{"reason_code": CodeState})
			return s.failure(CodeState, "console state is unreadable", &request, peerUID)
		}
		if pending {
			return s.failure(CodeMustChange, "the bootstrap password must be changed with the one-time console token first", &request, peerUID)
		}
	}
	switch request.Verb {
	case VerbStatus:
		return s.status(&request, peerUID)
	case VerbAuthVerify:
		return s.authVerify(ctx, request, peerUID)
	case VerbChangePassword, VerbBootstrapChangePassword:
		return s.changePassword(ctx, request, peerUID)
	case VerbSSHEnable:
		return s.sshEnable(ctx, request, peerUID)
	case VerbDisable:
		return s.disable(ctx, request, peerUID)
	case VerbAuthSeed:
		return s.authSeed(request, peerUID)
	case VerbAuthReset:
		return s.authReset(request, peerUID)
	case VerbOfflineReconcile:
		return s.reconcile(ctx, request, peerUID)
	case VerbSSHBootGuard:
		return s.bootGuard(ctx, request, peerUID)
	case VerbRotateRootPassword:
		return s.rotateRootPassword(ctx, request, peerUID)
	default:
		return s.failure(CodeOperation, "unknown helper verb", &request, peerUID)
	}
}

func mutatingVerb(verb string) bool {
	switch verb {
	case VerbStatus, VerbAuthVerify, VerbChangePassword, VerbBootstrapChangePassword:
		return false
	default:
		return true
	}
}

func (s *HelperServer) bootstrapPending() (bool, error) {
	state, err := s.Vault.Store.LoadState()
	if err != nil {
		return false, err
	}
	return !state.Account.Commissioned, nil
}

func (s *HelperServer) status(request *Request, peerUID uint32) Response {
	// Heal a committed password change whose token settle could not finish.
	// Idempotent, and it never touches the committed password or root unless a
	// settle is actually pending.
	if err := s.Vault.SettleBootstrapToken(); err != nil {
		slog.Warn("bootstrap token settle failed", "error", err)
	}
	status, err := s.Vault.Store.Status()
	if err != nil {
		if errors.Is(err, ErrAccountStateInconsistent) {
			// Same fail-closed answer as auth-verify: the dedicated hash-binding
			// wire code maps to 503 console_auth_unavailable with wording that never
			// claims the password is unchanged.
			return s.failure(CodeAdminHashBindingMismatch, "console account state is inconsistent", request, peerUID)
		}
		return s.failure(CodeState, "console state is unreadable", request, peerUID)
	}
	return s.success(request, status)
}

func (s *HelperServer) authVerify(_ context.Context, request Request, peerUID uint32) Response {
	var payload VerifyPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "verify payload is invalid", &request, peerUID)
	}
	// The intent record is durable before the credential is examined: a login
	// that cannot be recorded must not be answered as a success.
	if _, err := s.audit("console.login", "intent", payload.Username, request.RequestID, peerUID, map[string]any{"source_ip": payload.SourceIP}); err != nil {
		return s.auditFailure(&request, peerUID)
	}
	result, err := s.Vault.Verify(payload.Username, payload.Password)
	switch {
	case err == nil:
		if _, auditErr := s.audit("console.login", "succeeded", payload.Username, request.RequestID, peerUID, map[string]any{"source_ip": payload.SourceIP}); auditErr != nil {
			return s.auditFailure(&request, peerUID)
		}
		return s.success(&request, VerifyOutcome{Match: true, Status: result.Status})
	case errors.Is(err, ErrAccountLocked):
		if _, auditErr := s.audit("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeAuth, "source_ip": payload.SourceIP}); auditErr != nil {
			return s.auditFailure(&request, peerUID)
		}
		return s.failureWithRetry(CodeAuth, "username or password is incorrect", &request, peerUID, result.RetryAfterSeconds)
	case errors.Is(err, ErrAccountStateUnwritable):
		// The failure counter could not be persisted: refuse instead of
		// answering an unrecorded credential attempt.
		s.auditBestEffort("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeState})
		return s.failure(CodeState, "console account state could not be written", &request, peerUID)
	case errors.Is(err, ErrAccountStateInconsistent):
		// The document and the hash do not come from the same commit (for example
		// after a failed commit whose rollback was not proven). Never authenticate
		// with the old hash while the state announces the new revision: fail closed
		// with the dedicated hash-binding code (503 console_auth_unavailable).
		s.auditBestEffort("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeAdminHashBindingMismatch})
		return s.failure(CodeAdminHashBindingMismatch, "console account state is inconsistent", &request, peerUID)
	default:
		if _, auditErr := s.audit("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeAuth, "source_ip": payload.SourceIP}); auditErr != nil {
			return s.auditFailure(&request, peerUID)
		}
		return s.failure(CodeAuth, "username or password is incorrect", &request, peerUID)
	}
}

func (s *HelperServer) changePassword(ctx context.Context, request Request, peerUID uint32) Response {
	var payload ChangePasswordPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "change-password payload is invalid", &request, peerUID)
	}
	if payload.RequestID == "" {
		payload.RequestID = request.RequestID
	}
	if payload.Username == "" {
		payload.Username = PrincipalAdminID
	}
	if _, auditErr := s.audit("console.password_change", "intent", payload.Username, payload.RequestID, peerUID, nil); auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	result, err := s.Vault.ChangePassword(ctx, ChangeRequest(payload), s.Host)
	if err != nil {
		return s.mapChangePasswordError(err, &request, peerUID)
	}
	// The one-time token is single-use; delete the root-only fallback file.
	_ = s.Vault.Store.RemoveBootstrapToken()
	receipt, auditErr := s.audit("console.password_change", "succeeded", payload.Username, payload.RequestID, peerUID, map[string]any{
		"password_revision":     result.PasswordRevision,
		"root_password_rotated": result.RootPasswordRotated,
		"token_consumed":        result.TokenConsumed,
	})
	if auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	return s.successWithReceipt(&request, result, receipt)
}

// consoleStateFailureCode maps a consistent-loader failure to the helper wire
// code: a missing/mismatched admin hash binding uses the dedicated hash-binding
// code (503 console_auth_unavailable, never "password unchanged"), while an
// unreadable or unsupported document keeps the generic state code.
func consoleStateFailureCode(err error) string {
	if errors.Is(err, ErrAccountStateInconsistent) {
		return CodeAdminHashBindingMismatch
	}
	return CodeState
}

func (s *HelperServer) mapChangePasswordError(err error, request *Request, peerUID uint32) Response {
	code := CodeAuth
	message := "password change failed"
	var typed *Error
	switch {
	case errors.As(err, &typed) && typed.Code == "weak_password":
		code = CodeValidation
	case errors.Is(err, ErrAccountLocked):
		return s.failure(CodeAuth, "username or password is incorrect", request, peerUID)
	case errors.Is(err, ErrRevisionConflict), errors.Is(err, ErrAccountStateUnwritable):
		code = CodeAccountState
	case errors.Is(err, ErrAccountStateInconsistent):
		code = CodeAdminHashBindingMismatch
	case errors.Is(err, ErrRootRotationUnverified):
		// The change failed and the rollback could not be proven, so the new
		// password may already be in effect: never answer as a clean rollback.
		code = CodeRootRotationIndeterminate
	case errors.Is(err, ErrRootRotationFailed):
		code = CodeRootRotation
	case errors.Is(err, ErrBootstrapTokenRequired), errors.Is(err, errInvalidCurrentPassword):
		// A dedicated 401 code: the session is still valid, so the UI shows a
		// form error instead of logging the operator out (B-1).
		code = CodeInvalidCurrentPassword
		message = "current password or one-time console token is incorrect"
	}
	return s.failure(code, message, request, peerUID)
}

// sshEnable opens the 24h window. It re-authenticates the admin password, is
// idempotent while active (never extends) and creates root's password only in
// this transaction.
func (s *HelperServer) sshEnable(ctx context.Context, request Request, peerUID uint32) Response {
	var payload SSHEnablePayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "ssh-enable payload is invalid", &request, peerUID)
	}
	if len(payload.AdminPassword) == 0 {
		return s.failure(CodeValidation, "admin_password is required to open root SSH", &request, peerUID)
	}
	hours := 24
	if payload.Hours != nil {
		hours = *payload.Hours
	}
	if hours < 1 || hours > 24 {
		// Never silently replace an out-of-range request with a different window:
		// the caller asked for something the contract forbids, so the answer is a
		// refusal before any privileged step or intent record.
		return s.failure(CodeInvalidHours, "hours must be between 1 and 24", &request, peerUID)
	}
	now := s.now()
	var (
		response   Response
		status     SSHStatus
		transition bool
	)
	lockErr := s.Vault.Store.WithLock(func() error {
		snapshot, err := s.Vault.Store.LoadConsistentAccount()
		if err != nil {
			// The SSH re-authentication consumes both the state and the hash, so a
			// missing/unbound/mismatched pair is refused before any credential check.
			response = s.failure(consoleStateFailureCode(err), "console account state is inconsistent", &request, peerUID)
			return nil
		}
		if !snapshot.HasPassword {
			response = s.failure(CodeState, "console account is unreadable", &request, peerUID)
			return nil
		}
		state, record := snapshot.State, snapshot.Record
		if !state.Account.Commissioned {
			response = s.failure(CodeMustChange, "the bootstrap password must be changed before opening SSH", &request, peerUID)
			return nil
		}
		if state.Account.LockedUntil != nil && now.Before(*state.Account.LockedUntil) {
			response = s.failure(CodeInvalidAdminPassword, "admin password re-authentication failed", &request, peerUID)
			return nil
		}
		if !record.Verify(payload.AdminPassword) {
			state.Account.FailedAttempts++
			if state.Account.FailedAttempts >= s.Vault.maxFailed() {
				until := now.Add(s.Vault.lockout())
				state.Account.LockedUntil = &until
			}
			// Fail closed: an unrecorded failure must not be answered at all.
			if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
				response = s.failure(CodeState, "console account state could not be written", &request, peerUID)
				return nil
			}
			response = s.failure(CodeInvalidAdminPassword, "admin password re-authentication failed", &request, peerUID)
			return nil
		}
		state.Account.FailedAttempts = 0
		state.Account.LockedUntil = nil
		if state.SSH.Active(now) {
			// Idempotent: never extend, but do persist the cleared counters.
			if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
				response = s.failure(CodeState, "console account state could not be written", &request, peerUID)
				return nil
			}
			status = state.SSH.Status(now)
			response = s.success(&request, status)
			return nil
		}
		if timer, err := s.Host.SSHTimerActive(ctx); err != nil || !timer {
			response = s.failure(CodeSSH, "the ssh expiry timer is not enabled and active; refusing to open a window it cannot close", &request, peerUID)
			return nil
		}
		expires := now.Add(time.Duration(hours) * time.Hour)
		derived := payload.AdminPassword + RootPasswordSuffix
		if _, auditErr := s.audit("console.ssh_enable", "intent", payload.Actor, request.RequestID, peerUID, map[string]any{"expires_at": expires.UTC().Format(time.RFC3339)}); auditErr != nil {
			response = s.auditFailure(&request, peerUID)
			return nil
		}
		// Persist the ENABLING intent before the first privileged step, so a
		// crash between chpasswd/sshd and the commit can never leave the state
		// "disabled" while sshd is open: the boot guard and the 1 minute
		// reconciler settle every pending transition closed.
		previous := state.SSH
		state.SSH.EnablePending = true
		state.SSH.DisablePending = false
		state.SSH.LastError = ""
		if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		// fail rolls back every applied privileged step. A rollback error is
		// never dropped: an incomplete rollback leaves disable_pending set so the
		// reconciler and the boot guard retry the close.
		fail := func(causeCode, message string) {
			rollbackErr := s.closeWindow(ctx)
			revert := previous
			revert.EnablePending = false
			revert.DisablePending = rollbackErr != nil
			revert.LastError = causeCode
			state.SSH = revert
			if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
				// The persisted ENABLING intent stays on disk, so the reconciler
				// still closes the window.
				response = s.failure(CodeState, message, &request, peerUID)
				s.auditBestEffort("console.ssh_enable", "failed", payload.Actor, request.RequestID, peerUID, map[string]any{"reason_code": causeCode, "rollback": "state_unwritable"})
				return
			}
			s.auditBestEffort("console.ssh_enable", "failed", payload.Actor, request.RequestID, peerUID, map[string]any{
				"reason_code": causeCode, "rollback": rollbackErrorLabel(rollbackErr),
			})
			response = s.failure(causeCode, message, &request, peerUID)
		}
		if err := s.Host.RotateRootPassword(ctx, derived); err != nil {
			fail(CodeSSH, "root password could not be derived")
			return nil
		}
		if err := s.Host.ApplySSHD(ctx, true); err != nil {
			fail(CodeSSH, "sshd maintenance configuration was rejected")
			return nil
		}
		opened := now
		next := previous
		next.Enabled = true
		next.OpenedAt = &opened
		next.ExpiresAt = &expires
		next.OpenedBy = payload.Actor
		next.LastTransitionAt = &opened
		next.Revision = previous.Revision + 1
		next.EnablePending = false
		next.DisablePending = false
		next.LastError = ""
		state.SSH = next
		if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
			rollbackErr := s.closeWindow(ctx)
			revert := previous
			revert.EnablePending = false
			revert.DisablePending = rollbackErr != nil
			revert.LastError = CodeState
			state.SSH = revert
			_ = s.Vault.Store.SaveState(state)
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		transition = true
		status = next.Status(now)
		response = s.success(&request, status)
		return nil
	})
	if lockErr != nil {
		return s.failure(CodeState, "console state lock failed", &request, peerUID)
	}
	if response.OK && transition {
		receipt, auditErr := s.audit("console.ssh_enable", "succeeded", payload.Actor, request.RequestID, peerUID, map[string]any{
			"expires_at":             status.ExpiresAt.UTC().Format(time.RFC3339),
			"opened_by":              payload.Actor,
			"root_password_retained": false,
		})
		if auditErr != nil {
			return s.auditFailure(&request, peerUID)
		}
		return s.successWithReceipt(&request, status, receipt)
	}
	return response
}

// rollbackErrorLabel renders a rollback failure for the audit trail without
// ever dropping it.
func rollbackErrorLabel(err error) string {
	if err == nil {
		return "ok"
	}
	return "failed"
}

// disable closes the window immediately, locks root and keeps the drop-in with
// all gates set to no.
func (s *HelperServer) disable(ctx context.Context, request Request, peerUID uint32) Response {
	var payload SSHDisablePayload
	if len(request.Payload) > 0 {
		if err := decodePayload(request.Payload, &payload); err != nil {
			return s.failure(CodeProtocol, "disable payload is invalid", &request, peerUID)
		}
	}
	now := s.now()
	var (
		response Response
		status   SSHStatus
		changed  bool
	)
	lockErr := s.Vault.Store.WithLock(func() error {
		state, err := s.Vault.Store.LoadState()
		if err != nil {
			response = s.failure(CodeState, "console state is unreadable", &request, peerUID)
			return nil
		}
		if !state.SSH.Enabled && !state.SSH.Pending() {
			status = state.SSH.Status(now)
			response = s.success(&request, status)
			return nil
		}
		if _, auditErr := s.audit("console.ssh_disable", "intent", payload.Actor, request.RequestID, peerUID, nil); auditErr != nil {
			response = s.auditFailure(&request, peerUID)
			return nil
		}
		// Persist DisablePending before closing: a crash inside the close is
		// retried by the reconciler instead of leaving an open window behind.
		state.SSH.DisablePending = true
		state.SSH.LastError = ""
		if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		if err := s.closeWindow(ctx); err != nil {
			state.SSH.LastError = CodeSSH
			_ = s.Vault.Store.SaveState(state)
			s.auditBestEffort("console.ssh_disable", "failed", payload.Actor, request.RequestID, peerUID, map[string]any{"reason_code": CodeSSH})
			response = s.failure(CodeSSH, "could not close the sshd maintenance window", &request, peerUID)
			return nil
		}
		state.SSH.Enabled = false
		state.SSH.OpenedAt = nil
		state.SSH.ExpiresAt = nil
		state.SSH.OpenedBy = ""
		state.SSH.LastTransitionAt = &now
		state.SSH.Revision++
		state.SSH.DisablePending = false
		state.SSH.EnablePending = false
		state.SSH.LastError = ""
		if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
			// The window really is closed, but the disk still says pending, so the
			// reconciler settles the record on its next run.
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		changed = true
		status = state.SSH.Status(now)
		response = s.success(&request, status)
		return nil
	})
	if lockErr != nil {
		return s.failure(CodeState, "console state lock failed", &request, peerUID)
	}
	if response.OK && changed {
		receipt, auditErr := s.audit("console.ssh_disable", "succeeded", payload.Actor, request.RequestID, peerUID, map[string]any{
			"root_password_retained": true,
			"root_locked":            true,
		})
		if auditErr != nil {
			return s.auditFailure(&request, peerUID)
		}
		return s.successWithReceipt(&request, status, receipt)
	}
	return response
}

// closeWindow locks the four sshd gates and then locks root. It is the single
// implementation used by disable, expiry, boot guard and failure paths.
func (s *HelperServer) closeWindow(ctx context.Context) error {
	if err := s.Host.ApplySSHD(ctx, false); err != nil {
		_ = s.Host.LockRootPassword(ctx)
		return err
	}
	if err := s.Host.LockRootPassword(ctx); err != nil {
		return err
	}
	return nil
}

// reconcile is the 1-minute timer entry point. It runs under the same state
// flock as every other read-modify-write, so a stale snapshot can never
// overwrite a newer session_epoch or window, and it settles every interrupted
// transition closed. An unreadable state is closed too: the only safe window
// for unknown state is a closed one.
func (s *HelperServer) reconcile(ctx context.Context, request Request, peerUID uint32) Response {
	now := s.now()
	var response Response
	lockErr := s.Vault.Store.WithLock(func() error {
		state, stateErr := s.Vault.Store.LoadState()
		if stateErr != nil {
			if closeErr := s.closeWindow(ctx); closeErr != nil {
				s.auditBestEffort("console.ssh_reconcile_failed", "failed", "system", "", peerUID, map[string]any{"reason_code": CodeSSH, "state": "unreadable"})
				response = s.failure(CodeSSH, "console state is unreadable and the sshd window could not be closed", &request, peerUID)
				return nil
			}
			if _, auditErr := s.audit("console.ssh_expired", "succeeded", "system", "", peerUID, map[string]any{
				"trigger": "state_unreadable", "root_password_retained": true, "root_locked": true,
			}); auditErr != nil {
				response = s.auditFailure(&request, peerUID)
				return nil
			}
			response = s.failure(CodeState, "console state is unreadable; the sshd window was closed", &request, peerUID)
			return nil
		}
		rollback := state.SSH.Enabled && state.SSH.OpenedAt != nil && now.Before(state.SSH.OpenedAt.Add(-5*time.Minute))
		if !state.SSH.Enabled && !state.SSH.Pending() {
			response = s.success(&request, state.SSH.Status(now))
			return nil
		}
		if !rollback && !state.SSH.Expired(now) && !state.SSH.Pending() {
			response = s.success(&request, state.SSH.Status(now))
			return nil
		}
		pendingOpen := state.SSH.EnablePending
		if closeErr := s.closeWindow(ctx); closeErr != nil {
			state.SSH.DisablePending = true
			state.SSH.LastError = CodeSSH
			_ = s.Vault.Store.SaveState(state)
			s.auditBestEffort("console.ssh_reconcile_failed", "failed", "system", "", peerUID, map[string]any{"reason_code": CodeSSH})
			response = s.failure(CodeSSH, "could not close the expired sshd window", &request, peerUID)
			return nil
		}
		expiredAt := state.SSH.ExpiresAt
		openedBy := state.SSH.OpenedBy
		state.SSH.Enabled = false
		state.SSH.OpenedAt = nil
		state.SSH.ExpiresAt = nil
		state.SSH.OpenedBy = ""
		state.SSH.LastAutoDisabledAt = &now
		state.SSH.LastTransitionAt = &now
		state.SSH.Revision++
		state.SSH.DisablePending = false
		state.SSH.EnablePending = false
		state.SSH.LastError = ""
		if saveErr := s.Vault.Store.SaveState(state); saveErr != nil {
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		details := map[string]any{"opened_by": openedBy, "root_password_retained": true, "root_locked": true}
		if expiredAt != nil {
			details["expires_at"] = expiredAt.UTC().Format(time.RFC3339)
		}
		action := "console.ssh_expired"
		switch {
		case rollback:
			action = "console.clock_rollback"
		case pendingOpen:
			action = "console.ssh_enable_rolled_back"
		}
		receipt, auditErr := s.audit(action, "succeeded", "system", "", peerUID, details)
		if auditErr != nil {
			response = s.auditFailure(&request, peerUID)
			return nil
		}
		response = s.successWithReceipt(&request, state.SSH.Status(now), receipt)
		return nil
	})
	if lockErr != nil {
		// The entry pre-close already closed sshd, but the state lock failed before
		// anything could be proven: lock root, audit the actual outcome and exit
		// non-zero so sshd does not start.
		return s.bootGuardFailClosed(ctx, &request, peerUID, CodeState, "state_lock_failed", now)
	}
	return response
}

// bootGuard enforces the SSH baseline before sshd starts. It closes sshd first,
// without the state lock (so a lock or read problem can never leave sshd open),
// but it does not lock root unconditionally: a proven active window must keep
// root usable because ApplySSHD(true) only writes the drop-in and does not unlock
// a locked root. Root is locked on every failure/closed/expired/pending path.
// After the pre-close it proves the credential/state pair with the locked loader;
// only a proven, password-bearing document with an active, non-expired,
// non-rolled-back, non-pending window is enforced open, and the open writes an
// audit intent before it touches sshd and an outcome after it. Any failure ends
// closed, non-zero (the unit failure keeps ssh.service from starting) and never
// opens.
func (s *HelperServer) bootGuard(ctx context.Context, request Request, peerUID uint32) Response {
	now := s.now()
	// A: close sshd immediately, without taking the state lock.
	if err := s.Host.ApplySSHD(ctx, false); err != nil {
		locked := s.Host.LockRootPassword(ctx) == nil
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "closed", "close_failed": true,
			"root_locked": locked, "state_write_failed": false, "reason_code": CodeSSH,
		})
		return s.failure(CodeSSH, "could not enforce the closed baseline at boot", &request, peerUID)
	}
	var response Response
	lockErr := s.Vault.Store.WithLock(func() error {
		raw, rawErr := s.Vault.Store.LoadState()
		if rawErr != nil {
			response = s.bootGuardFailClosed(ctx, &request, peerUID, CodeState, "state_unreadable", now)
			return nil
		}
		proof := raw.hasWellFormedBinding()
		uninitialized := raw.Account.Principal.ID == "" &&
			raw.Account.PasswordRevision == 0 &&
			!raw.Account.Commissioned &&
			raw.Account.AdminHashSHA256 == nil
		if uninitialized {
			// An empty account document is only the fresh-appliance baseline. A
			// recorded window on it is inconsistent: there is no credential that
			// could justify an open sshd, so it fails closed instead of opening.
			if raw.SSH.Enabled || raw.SSH.Pending() || raw.SSH.OpenedAt != nil {
				response = s.bootGuardFailClosed(ctx, &request, peerUID, CodeState, "state_inconsistent", now)
				return nil
			}
			response = s.bootGuardClosedOnly(ctx, &request, peerUID, now)
			return nil
		}
		if !proof {
			// A legacy (schema 1) or unbound document is not proof: it must not
			// be migrated into an open window here.
			response = s.bootGuardFailClosed(ctx, &request, peerUID, CodeState, "binding_missing", now)
			return nil
		}
		snapshot, loadErr := s.Vault.Store.LoadConsistentAccount()
		if loadErr != nil {
			trigger := "state_unreadable"
			if errors.Is(loadErr, ErrAccountStateInconsistent) {
				trigger = "binding_mismatch"
			}
			response = s.bootGuardFailClosed(ctx, &request, peerUID, consoleStateFailureCode(loadErr), trigger, now)
			return nil
		}
		state := snapshot.State
		rollback := state.SSH.Enabled && state.SSH.OpenedAt != nil &&
			now.Before(state.SSH.OpenedAt.Add(-5*time.Minute))
		if snapshot.HasPassword && !state.SSH.Pending() && state.SSH.Active(now) && !rollback {
			response = s.bootGuardOpen(ctx, &request, peerUID, state, now)
			return nil
		}
		response = s.bootGuardKeepClosed(ctx, &request, peerUID, state, now)
		return nil
	})
	if lockErr != nil {
		// The entry pre-close already closed sshd, but the state lock failed before
		// anything could be proven: lock root, audit the actual outcome and exit
		// non-zero so sshd does not start.
		return s.bootGuardFailClosed(ctx, &request, peerUID, CodeState, "state_lock_failed", now)
	}
	return response
}

// bootGuardFailClosed locks root and records a refusal for a pair that cannot be
// proven. sshd is already closed by the pre-close. It never opens sshd, never
// writes state, never repairs the pairing, never authenticates and never settles
// the token; the answer is non-OK so the unit exits non-zero.
func (s *HelperServer) bootGuardFailClosed(ctx context.Context, request *Request, peerUID uint32, code, trigger string, now time.Time) Response {
	locked := s.Host.LockRootPassword(ctx) == nil
	receipt, auditErr := s.audit("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
		"trigger": trigger, "window": "closed", "reason_code": code,
		"root_locked": locked, "close_failed": false, "state_write_failed": false,
	})
	if auditErr != nil {
		return s.auditFailure(request, peerUID)
	}
	message := "console account state is inconsistent; the closed baseline was enforced"
	if code == CodeState {
		message = "console state is not provable; the closed baseline was enforced"
	}
	response := s.failure(code, message, request, peerUID)
	response.Receipt = receipt
	return response
}

// bootGuardClosedOnly is the fresh-appliance path (no account, no window): lock
// root, audit the closed baseline and exit 0 without evaluating or writing the
// window.
func (s *HelperServer) bootGuardClosedOnly(ctx context.Context, request *Request, peerUID uint32, now time.Time) Response {
	locked := s.Host.LockRootPassword(ctx) == nil
	if !locked {
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "closed", "root_locked": false,
			"close_failed": false, "state_write_failed": false, "reason_code": CodeSSH,
		})
		return s.failure(CodeSSH, "root could not be locked at boot", request, peerUID)
	}
	receipt, auditErr := s.audit("console.ssh_boot_guard", "succeeded", "system", "", peerUID, map[string]any{
		"trigger": "boot", "window": "closed", "root_locked": true,
		"close_failed": false, "state_write_failed": false,
	})
	if auditErr != nil {
		return s.auditFailure(request, peerUID)
	}
	response := s.success(request, SSHStatus{ServerTime: now.UTC(), RootPasswordLogin: false})
	response.Receipt = receipt
	return response
}

// bootGuardKeepClosed is the proven-but-not-open path (closed, expired, clock
// rollback or pending). It locks root, persists the closed SSH fields when the
// document recorded a window, and audits the actual outcome. sshd is already
// closed by the pre-close.
func (s *HelperServer) bootGuardKeepClosed(ctx context.Context, request *Request, peerUID uint32, state ConsoleState, now time.Time) Response {
	locked := s.Host.LockRootPassword(ctx) == nil
	if !locked {
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "closed", "root_locked": false,
			"close_failed": false, "state_write_failed": false, "reason_code": CodeSSH,
		})
		return s.failure(CodeSSH, "root could not be locked at boot", request, peerUID)
	}
	stateWriteFailed := false
	var expiredAt *time.Time
	var openedBy string
	pendingOpen := state.SSH.EnablePending
	if state.SSH.Enabled || state.SSH.Pending() {
		// The document is consistent, so updating only the SSH section keeps the
		// account binding intact in the same state write.
		expiredAt = state.SSH.ExpiresAt
		openedBy = state.SSH.OpenedBy
		state.SSH.Enabled = false
		state.SSH.OpenedAt = nil
		state.SSH.ExpiresAt = nil
		state.SSH.OpenedBy = ""
		state.SSH.LastAutoDisabledAt = &now
		state.SSH.LastTransitionAt = &now
		state.SSH.Revision++
		state.SSH.DisablePending = false
		state.SSH.EnablePending = false
		state.SSH.LastError = ""
		stateWriteFailed = s.Vault.Store.SaveState(state) != nil
	}
	if stateWriteFailed {
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "closed", "root_locked": true,
			"close_failed": false, "state_write_failed": true, "reason_code": CodeState,
		})
		return s.failure(CodeState, "ssh maintenance state could not be written at boot", request, peerUID)
	}
	if expiredAt != nil || openedBy != "" || pendingOpen {
		details := map[string]any{
			"trigger": "boot", "opened_by": openedBy, "root_password_retained": true,
			"root_locked": true, "close_failed": false, "state_write_failed": false,
		}
		if expiredAt != nil {
			details["expires_at"] = expiredAt.UTC().Format(time.RFC3339)
		}
		action := "console.ssh_expired"
		if pendingOpen {
			action = "console.ssh_enable_rolled_back"
		}
		receipt, auditErr := s.audit(action, "succeeded", "system", "", peerUID, details)
		if auditErr != nil {
			return s.auditFailure(request, peerUID)
		}
		return s.successWithReceipt(request, state.SSH.Status(now), receipt)
	}
	receipt, auditErr := s.audit("console.ssh_boot_guard", "succeeded", "system", "", peerUID, map[string]any{
		"trigger": "boot", "window": "closed", "root_locked": true,
		"close_failed": false, "state_write_failed": false,
	})
	if auditErr != nil {
		return s.auditFailure(request, peerUID)
	}
	response := s.success(request, state.SSH.Status(now))
	response.Receipt = receipt
	return response
}

// bootGuardOpen enforces a proven active window: audit intent first, then open
// sshd, then audit the outcome. An intent or outcome failure must never leave
// sshd open: it re-closes, locks root and answers non-OK.
func (s *HelperServer) bootGuardOpen(ctx context.Context, request *Request, peerUID uint32, state ConsoleState, now time.Time) Response {
	if _, intentErr := s.audit("console.ssh_boot_guard", "intent", "system", "", peerUID, map[string]any{
		"trigger": "boot", "window": "open", "root_locked": false, "close_failed": false,
	}); intentErr != nil {
		locked := s.Host.LockRootPassword(ctx) == nil
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "open_refused", "root_locked": locked,
			"close_failed": false, "state_write_failed": false, "reason_code": CodeState,
		})
		return s.auditFailure(request, peerUID)
	}
	if err := s.Host.ApplySSHD(ctx, true); err != nil {
		closeFailed := s.Host.ApplySSHD(ctx, false) != nil
		locked := s.Host.LockRootPassword(ctx) == nil
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "open_failed", "root_locked": locked,
			"close_failed": closeFailed, "state_write_failed": false, "reason_code": CodeSSH,
		})
		return s.failure(CodeSSH, "could not enforce the open window at boot", request, peerUID)
	}
	receipt, auditErr := s.audit("console.ssh_boot_guard", "succeeded", "system", "", peerUID, map[string]any{
		"trigger": "boot", "window": "open", "root_locked": false, "close_failed": false,
	})
	if auditErr != nil {
		// The outcome could not be recorded: never leave sshd open behind it.
		closeFailed := s.Host.ApplySSHD(ctx, false) != nil
		locked := s.Host.LockRootPassword(ctx) == nil
		s.auditBestEffort("console.ssh_boot_guard", "failed", "system", "", peerUID, map[string]any{
			"trigger": "boot", "window": "open_unrecorded", "root_locked": locked,
			"close_failed": closeFailed, "state_write_failed": false, "reason_code": CodeState,
		})
		return s.auditFailure(request, peerUID)
	}
	return s.successWithReceipt(request, state.SSH.Status(now), receipt)
}

func (s *HelperServer) authSeed(request Request, peerUID uint32) Response {
	var payload SeedPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "seed payload is invalid", &request, peerUID)
	}
	if payload.Principal == "" {
		payload.Principal = PrincipalAdminID
	}
	if !ValidateManagedPrincipal(payload.Principal) {
		return s.failure(CodeValidation, "seed principal is invalid", &request, peerUID)
	}
	if _, auditErr := s.audit("console.seed", "intent", payload.Principal, request.RequestID, peerUID, map[string]any{"source": payload.Source}); auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	// The one-time token is delivered inside the same lock and strictly before
	// the seed commits, so a delivery failure leaves no stranded account.
	result, err := s.Vault.Seed(payload.Principal, payload.Password, payload.Source, s.deliverBootstrapToken)
	if err != nil {
		if errors.Is(err, ErrAlreadySeeded) {
			return s.failure(CodeState, "console account is already seeded", &request, peerUID)
		}
		s.auditBestEffort("console.seed", "failed", payload.Principal, request.RequestID, peerUID, map[string]any{"reason_code": CodeInternal})
		return s.failure(CodeInternal, "console account could not be seeded", &request, peerUID)
	}
	receipt, auditErr := s.audit("console.seed", "succeeded", payload.Principal, request.RequestID, peerUID, map[string]any{
		"source": payload.Source, "password_revision": result.Status.PasswordRevision,
	})
	if auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	return s.successWithReceipt(&request, result.Status, receipt)
}

// deliverBootstrapToken writes the one-time token to /dev/console, then tty1,
// then the root-only installer fallback. Delivery must be confirmed before the
// seed is committed (T4), so every console target is validated as an *active
// terminal*: a stale tty that accepts bytes nobody reads is not delivery.
func (s *HelperServer) deliverBootstrapToken(token string) error {
	if token == "" {
		return errors.New("bootstrap token is empty")
	}
	line := fmt.Sprintf("\nxbits console bootstrap token (single use, 72h): %s\n", token)
	var failures []error
	for _, path := range []string{s.ConsolePath, "/dev/tty1"} {
		if path == "" {
			continue
		}
		console, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|syscall.O_NOCTTY, 0)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if s.consoleTTYRequired(path) && !isActiveTTY(console) {
			_ = console.Close()
			failures = append(failures, fmt.Errorf("%s: not an active tty", path))
			continue
		}
		_, writeErr := fmt.Fprint(console, line)
		closeErr := console.Close()
		if writeErr == nil && closeErr == nil {
			return nil
		}
		failures = append(failures, fmt.Errorf("%s: console write failed", path))
	}
	if err := os.MkdirAll(filepath.Dir(InstallerBootstrapFallbackPath), 0o700); err != nil {
		return errors.Join(append(failures, err)...)
	}
	if err := writeFileAtomic(filepath.Dir(InstallerBootstrapFallbackPath), filepath.Base(InstallerBootstrapFallbackPath), []byte(token+"\n"), 0o600); err != nil {
		return errors.Join(append(failures, fmt.Errorf("installer fallback: %w", err))...)
	}
	return nil
}

// consoleTTYRequired reports whether path must be a real, active terminal. The
// built-in device paths always must be; an injected ConsolePath is the
// documented test/dev seam and is written as provided.
func (s *HelperServer) consoleTTYRequired(path string) bool {
	return path == defaultConsolePath || path == "/dev/tty1"
}

func (s *HelperServer) authReset(request Request, peerUID uint32) Response {
	var payload SeedPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "reset payload is invalid", &request, peerUID)
	}
	if payload.Principal == "" {
		payload.Principal = PrincipalAdminID
	}
	if !ValidateManagedPrincipal(payload.Principal) {
		return s.failure(CodeValidation, "reset principal is invalid", &request, peerUID)
	}
	if _, auditErr := s.audit("console.auth_reset", "intent", payload.Principal, request.RequestID, peerUID, map[string]any{"source": payload.Source}); auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	// A reset returns the account to UNCOMMISSIONED and re-issues a fresh
	// single-use token, delivered before the reset commits.
	status, err := s.Vault.ResetPassword(payload.Principal, payload.Password, s.deliverBootstrapToken)
	if err != nil {
		// A reset runs through the consistent loader first, so a half-committed
		// credential/state pair is refused with the dedicated binding code. A
		// reset never force-rebinds: repairing the pair needs the explicit
		// backup-pair restore or the move-both-files-and-seed recovery, not an
		// offline reset that would hide the mismatch behind E_INTERNAL.
		if errors.Is(err, ErrAccountStateInconsistent) {
			s.auditBestEffort("console.auth_reset", "failed", payload.Principal, request.RequestID, peerUID, map[string]any{"reason_code": CodeAdminHashBindingMismatch})
			return s.failure(CodeAdminHashBindingMismatch, "console account state is inconsistent", &request, peerUID)
		}
		s.auditBestEffort("console.auth_reset", "failed", payload.Principal, request.RequestID, peerUID, map[string]any{"reason_code": CodeInternal})
		return s.failure(CodeInternal, "console account could not be reset", &request, peerUID)
	}
	receipt, auditErr := s.audit("console.auth_reset", "succeeded", payload.Principal, request.RequestID, peerUID, map[string]any{
		"uncommissioned": true, "token_reissued": true, "password_revision": status.PasswordRevision,
	})
	if auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	return s.successWithReceipt(&request, status, receipt)
}

func (s *HelperServer) rotateRootPassword(ctx context.Context, request Request, peerUID uint32) Response {
	var payload SeedPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "rotate-root-password payload is invalid", &request, peerUID)
	}
	if _, auditErr := s.audit("console.root_password_rotated", "intent", "root", request.RequestID, peerUID, nil); auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	if err := s.Host.RotateRootPassword(ctx, payload.Password); err != nil {
		_ = s.Host.LockRootPassword(ctx)
		s.auditBestEffort("console.root_password_rotated", "failed", "root", request.RequestID, peerUID, map[string]any{"reason_code": CodeSSH})
		return s.failure(CodeSSH, "root password rotation failed", &request, peerUID)
	}
	receipt, auditErr := s.audit("console.root_password_rotated", "succeeded", "root", request.RequestID, peerUID, nil)
	if auditErr != nil {
		return s.auditFailure(&request, peerUID)
	}
	return s.successWithReceipt(&request, map[string]any{"rotated": true}, receipt)
}

// ValidateManagedPrincipal pins the single Phase 1 Web principal.
func ValidateManagedPrincipal(principal string) bool {
	return principal == PrincipalAdminID
}

func decodePayload(raw json.RawMessage, out any) error {
	if len(raw) == 0 {
		return errors.New("payload is required")
	}
	if err := rejectDuplicateTopLevelKeys(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytesReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	return ensureNoTrailing(decoder)
}

func (s *HelperServer) success(request *Request, data any) Response {
	return s.successWithReceipt(request, data, "")
}

func (s *HelperServer) successWithReceipt(request *Request, data any, receipt string) Response {
	response := Response{Version: HelperProtocolVersion, OK: true, Code: CodeOK, Receipt: receipt}
	if request != nil {
		response.RequestID = request.RequestID
	}
	if data != nil {
		if raw, err := json.Marshal(data); err == nil {
			response.Data = raw
		}
	}
	return response
}

func (s *HelperServer) failure(code, message string, request *Request, peerUID uint32) Response {
	return s.failureWithRetry(code, message, request, peerUID, 0)
}

func (s *HelperServer) failureWithRetry(code, message string, request *Request, peerUID uint32, retryAfter int) Response {
	response := Response{Version: HelperProtocolVersion, OK: false, Code: code, Message: message, RetryAfterSeconds: retryAfter}
	if request != nil {
		response.RequestID = request.RequestID
	}
	if code == CodePeer || code == CodeProtocol || code == CodeOperation {
		s.auditBestEffort("console.helper_reject", "failed", "", "", peerUID, map[string]any{"reason_code": code})
	}
	return response
}

// audit appends one record and fsyncs it. A failure is fatal for the caller: a
// privileged action must never be reported as successful when its root-owned
// record could not be committed, and a nil/no-op ledger is refused outright.
func (s *HelperServer) audit(action, outcome, principal, requestID string, peerUID uint32, details map[string]any) (string, error) {
	if s.Audit == nil || !s.Audit.Ready() {
		slog.Error("console helper audit ledger is unavailable", "tag", "xbits-console-control", "action", action)
		return "", ErrAuditUnavailable
	}
	uid := int(peerUID)
	receipt, err := s.Audit.Append(AuditEvent{
		Actor:     AuditActor{Principal: ApplyAuditActor(principal), Role: PrincipalAdminRole, PeerUID: &uid},
		Action:    action,
		Target:    "console-helper",
		Outcome:   outcome,
		RequestID: requestID,
		Details:   details,
	})
	if err != nil {
		slog.Error("console helper audit append failed", "tag", "xbits-console-control", "action", action, "error", err)
		return "", ErrAuditUnavailable
	}
	return receipt, nil
}

// auditBestEffort records a decision that already denies the caller, where a
// missing record cannot widen access.
func (s *HelperServer) auditBestEffort(action, outcome, principal, requestID string, peerUID uint32, details map[string]any) {
	if _, err := s.audit(action, outcome, principal, requestID, peerUID, details); err != nil {
		slog.Error("console helper audit record was not written", "tag", "xbits-console-control", "action", action)
	}
}

// auditFailure is the fail-closed answer when the record cannot be committed:
// the caller is told the action was refused because it could not be audited.
func (s *HelperServer) auditFailure(request *Request, _ uint32) Response {
	response := Response{Version: HelperProtocolVersion, OK: false, Code: CodeState, Message: "console audit ledger is unavailable; the action was refused"}
	if request != nil {
		response.RequestID = request.RequestID
	}
	return response
}

// ServeSystemdConnection serves one Accept=yes socket-activated connection.
func ServeSystemdConnection(ctx context.Context, server *HelperServer, conn net.Conn) error {
	uid, err := peerUID(conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("console helper could not identify the peer: %w", err)
	}
	server.Handle(ctx, conn, uid)
	return conn.Close()
}
