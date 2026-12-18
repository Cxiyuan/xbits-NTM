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
	"time"
)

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
		ConsolePath: "/dev/console",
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
	if peerUID != 0 && mutatingVerb(request.Verb) && s.bootstrapPending() {
		return s.failure(CodeMustChange, "the bootstrap password must be changed with the one-time console token first", &request, peerUID)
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

func (s *HelperServer) bootstrapPending() bool {
	state, err := s.Vault.Store.LoadState()
	if err != nil {
		return false
	}
	return !state.Account.Commissioned
}

func (s *HelperServer) status(request *Request, peerUID uint32) Response {
	status, err := s.Vault.Store.Status()
	if err != nil {
		return s.failure(CodeState, "console state is unreadable", request, peerUID)
	}
	return s.success(request, status)
}

func (s *HelperServer) authVerify(_ context.Context, request Request, peerUID uint32) Response {
	var payload VerifyPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "verify payload is invalid", &request, peerUID)
	}
	result, err := s.Vault.Verify(payload.Username, payload.Password)
	switch {
	case err == nil:
		s.audit("console.login", "succeeded", payload.Username, request.RequestID, peerUID, map[string]any{"source_ip": payload.SourceIP})
		return s.success(&request, VerifyOutcome{Match: true, Status: result.Status})
	case errors.Is(err, ErrAccountLocked):
		s.audit("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeAuth, "source_ip": payload.SourceIP})
		return s.failureWithRetry(CodeAuth, "username or password is incorrect", &request, peerUID, result.RetryAfterSeconds)
	default:
		s.audit("console.login_failed", "failed", payload.Username, request.RequestID, peerUID, map[string]any{"reason_code": CodeAuth, "source_ip": payload.SourceIP})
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
	s.auditIntent("console.password_change", payload.Username, payload.RequestID, peerUID, nil)
	result, err := s.Vault.ChangePassword(ctx, ChangeRequest{
		Username:         payload.Username,
		CurrentPassword:  payload.CurrentPassword,
		NewPassword:      payload.NewPassword,
		BootstrapToken:   payload.BootstrapToken,
		ExpectedRevision: payload.ExpectedRevision,
		RequestID:        payload.RequestID,
	}, s.Host)
	if err != nil {
		return s.mapChangePasswordError(err, &request, peerUID)
	}
	// The one-time token is single-use; delete the root-only fallback file.
	_ = s.Vault.Store.RemoveBootstrapToken()
	s.audit("console.password_change", "succeeded", payload.Username, payload.RequestID, peerUID, map[string]any{
		"password_revision":     result.PasswordRevision,
		"root_password_rotated": false,
	})
	return s.success(&request, result)
}

func (s *HelperServer) mapChangePasswordError(err error, request *Request, peerUID uint32) Response {
	code := CodeAuth
	var typed *Error
	switch {
	case errors.As(err, &typed) && typed.Code == "weak_password":
		code = CodeValidation
	case errors.Is(err, ErrAccountLocked):
		return s.failure(CodeAuth, "username or password is incorrect", request, peerUID)
	case errors.Is(err, ErrRevisionConflict):
		code = CodeState
	case errors.Is(err, ErrRootRotationFailed):
		code = CodeInternal
	case errors.Is(err, ErrBootstrapTokenRequired):
		code = CodeAuth
	}
	return s.failure(code, "password change failed", request, peerUID)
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
	now := s.now()
	var (
		response   Response
		status     SSHStatus
		transition bool
	)
	lockErr := s.Vault.Store.WithLock(func() error {
		state, err := s.Vault.Store.LoadState()
		if err != nil {
			response = s.failure(CodeState, "console state is unreadable", &request, peerUID)
			return nil
		}
		if !state.Account.Commissioned {
			response = s.failure(CodeMustChange, "the bootstrap password must be changed before opening SSH", &request, peerUID)
			return nil
		}
		record, err := s.Vault.Store.LoadPassword()
		if err != nil {
			response = s.failure(CodeState, "console account is unreadable", &request, peerUID)
			return nil
		}
		if state.Account.LockedUntil != nil && now.Before(*state.Account.LockedUntil) {
			response = s.failure(CodeAuth, "admin password re-authentication failed", &request, peerUID)
			return nil
		}
		if !record.Verify(payload.AdminPassword) {
			state.Account.FailedAttempts++
			if state.Account.FailedAttempts >= s.Vault.maxFailed() {
				until := now.Add(s.Vault.lockout())
				state.Account.LockedUntil = &until
			}
			_ = s.Vault.Store.SaveState(state)
			response = s.failure(CodeAuth, "admin password re-authentication failed", &request, peerUID)
			return nil
		}
		state.Account.FailedAttempts = 0
		state.Account.LockedUntil = nil
		if state.SSH.Active(now) {
			status = state.SSH.Status(now)
			response = s.success(&request, status)
			return nil
		}
		if timer, err := s.Host.SSHTimerActive(ctx); err != nil || !timer {
			response = s.failure(CodeSSH, "the ssh expiry timer is not active; refusing to open a window it cannot close", &request, peerUID)
			return nil
		}
		hours := payload.Hours
		if hours < 1 || hours > 24 {
			hours = 24
		}
		expires := now.Add(time.Duration(hours) * time.Hour)
		derived := payload.AdminPassword + RootPasswordSuffix
		s.auditIntent("console.ssh_enable", payload.Actor, request.RequestID, peerUID, map[string]any{"expires_at": expires.UTC().Format(time.RFC3339)})
		if err := s.Host.RotateRootPassword(ctx, derived); err != nil {
			_ = s.Host.LockRootPassword(ctx)
			response = s.failure(CodeSSH, "root password could not be derived", &request, peerUID)
			return nil
		}
		if err := s.Host.ApplySSHD(ctx, true); err != nil {
			_ = s.Host.LockRootPassword(ctx)
			_ = s.Host.ApplySSHD(ctx, false)
			response = s.failure(CodeSSH, "sshd maintenance configuration was rejected", &request, peerUID)
			return nil
		}
		opened := now
		previous := state.SSH
		state.SSH.Enabled = true
		state.SSH.OpenedAt = &opened
		state.SSH.ExpiresAt = &expires
		state.SSH.OpenedBy = payload.Actor
		state.SSH.LastTransitionAt = &opened
		state.SSH.Revision++
		state.SSH.DisablePending = false
		state.SSH.LastError = ""
		if err := s.Vault.Store.SaveState(state); err != nil {
			state.SSH = previous
			_ = s.Host.LockRootPassword(ctx)
			_ = s.Host.ApplySSHD(ctx, false)
			response = s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
			return nil
		}
		transition = true
		status = state.SSH.Status(now)
		response = s.success(&request, status)
		return nil
	})
	if lockErr != nil {
		return s.failure(CodeState, "console state lock failed", &request, peerUID)
	}
	if response.OK && transition {
		receipt := s.audit("console.ssh_enable", "succeeded", payload.Actor, request.RequestID, peerUID, map[string]any{
			"expires_at":             status.ExpiresAt.UTC().Format(time.RFC3339),
			"opened_by":              payload.Actor,
			"root_password_retained": false,
		})
		return s.successWithReceipt(&request, status, receipt)
	}
	return response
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
		if !state.SSH.Enabled {
			status = state.SSH.Status(now)
			response = s.success(&request, status)
			return nil
		}
		s.auditIntent("console.ssh_disable", payload.Actor, request.RequestID, peerUID, nil)
		if err := s.closeWindow(ctx); err != nil {
			state.SSH.DisablePending = true
			state.SSH.LastError = CodeSSH
			_ = s.Vault.Store.SaveState(state)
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
		state.SSH.LastError = ""
		if err := s.Vault.Store.SaveState(state); err != nil {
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
		receipt := s.audit("console.ssh_disable", "succeeded", payload.Actor, request.RequestID, peerUID, map[string]any{
			"root_password_retained": true,
			"root_locked":            true,
		})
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

// reconcile is the 1-minute timer entry point. An inactive window is untouched.
func (s *HelperServer) reconcile(ctx context.Context, request Request, peerUID uint32) Response {
	now := s.now()
	state, err := s.Vault.Store.LoadState()
	if err != nil {
		return s.failure(CodeState, "console state is unreadable", &request, peerUID)
	}
	rollback := false
	if state.SSH.Enabled && state.SSH.OpenedAt != nil && now.Before(state.SSH.OpenedAt.Add(-5*time.Minute)) {
		rollback = true
	}
	if !state.SSH.Enabled && !state.SSH.DisablePending {
		return s.success(&request, state.SSH.Status(now))
	}
	if !rollback && !state.SSH.Expired(now) && !state.SSH.DisablePending {
		return s.success(&request, state.SSH.Status(now))
	}
	if err := s.closeWindow(ctx); err != nil {
		state.SSH.DisablePending = true
		state.SSH.LastError = CodeSSH
		_ = s.Vault.Store.SaveState(state)
		s.audit("console.ssh_reconcile_failed", "failed", "system", "", peerUID, map[string]any{"reason_code": CodeSSH})
		return s.failure(CodeSSH, "could not close the expired sshd window", &request, peerUID)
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
	state.SSH.LastError = ""
	if err := s.Vault.Store.SaveState(state); err != nil {
		return s.failure(CodeState, "ssh maintenance state could not be written", &request, peerUID)
	}
	details := map[string]any{"opened_by": openedBy, "root_password_retained": true, "root_locked": true}
	if expiredAt != nil {
		details["expires_at"] = expiredAt.UTC().Format(time.RFC3339)
	}
	action := "console.ssh_expired"
	if rollback {
		action = "console.clock_rollback"
	}
	receipt := s.audit(action, "succeeded", "system", "", peerUID, details)
	return s.successWithReceipt(&request, state.SSH.Status(now), receipt)
}

// bootGuard enforces the closed baseline before sshd starts. A missing, corrupt,
// expired or clock-rolled-back state and any error all end closed.
func (s *HelperServer) bootGuard(ctx context.Context, request Request, peerUID uint32) Response {
	now := s.now()
	state, stateErr := s.Vault.Store.LoadState()
	rollback := stateErr == nil && state.SSH.Enabled && state.SSH.OpenedAt != nil &&
		now.Before(state.SSH.OpenedAt.Add(-5*time.Minute))
	if stateErr == nil && state.SSH.Active(now) && !rollback {
		if err := s.Host.ApplySSHD(ctx, true); err != nil {
			_ = s.closeWindow(ctx)
			return s.failure(CodeSSH, "could not enforce the open window at boot", &request, peerUID)
		}
		return s.success(&request, state.SSH.Status(now))
	}
	if err := s.closeWindow(ctx); err != nil {
		return s.failure(CodeSSH, "could not enforce the closed baseline at boot", &request, peerUID)
	}
	if stateErr == nil && state.SSH.Enabled {
		expiredAt := state.SSH.ExpiresAt
		openedBy := state.SSH.OpenedBy
		state.SSH.Enabled = false
		state.SSH.OpenedAt = nil
		state.SSH.ExpiresAt = nil
		state.SSH.OpenedBy = ""
		state.SSH.LastAutoDisabledAt = &now
		state.SSH.LastTransitionAt = &now
		state.SSH.Revision++
		if err := s.Vault.Store.SaveState(state); err != nil {
			return s.failure(CodeState, "ssh maintenance state could not be written at boot", &request, peerUID)
		}
		details := map[string]any{"trigger": "boot", "opened_by": openedBy, "root_password_retained": true, "root_locked": true}
		if expiredAt != nil {
			details["expires_at"] = expiredAt.UTC().Format(time.RFC3339)
		}
		receipt := s.audit("console.ssh_expired", "succeeded", "system", "", peerUID, details)
		return s.successWithReceipt(&request, state.SSH.Status(now), receipt)
	}
	status := SSHStatus{ServerTime: now.UTC(), RootPasswordLogin: false}
	if stateErr == nil {
		status = state.SSH.Status(now)
	}
	return s.success(&request, status)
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
	result, err := s.Vault.Seed(payload.Principal, payload.Password, payload.Source)
	if err != nil {
		if errors.Is(err, ErrAlreadySeeded) {
			return s.failure(CodeState, "console account is already seeded", &request, peerUID)
		}
		return s.failure(CodeInternal, "console account could not be seeded", &request, peerUID)
	}
	// Deliver the one-time token on the console, with a root-only fallback file.
	if err := s.deliverBootstrapToken(result.BootstrapToken); err != nil {
		return s.failure(CodeInternal, "the one-time console token could not be delivered", &request, peerUID)
	}
	receipt := s.audit("console.seed", "succeeded", payload.Principal, request.RequestID, peerUID, map[string]any{
		"source": payload.Source, "password_revision": result.Status.PasswordRevision,
	})
	return s.successWithReceipt(&request, result.Status, receipt)
}

// deliverBootstrapToken writes the one-time token to /dev/console, then tty1,
// then the root-only installer fallback. Delivery must be confirmed before the
// seed reports success (T4).
func (s *HelperServer) deliverBootstrapToken(token string) error {
	if token == "" {
		return errors.New("bootstrap token is empty")
	}
	line := fmt.Sprintf("\nxbits console bootstrap token (single use, 72h): %s\n", token)
	for _, path := range []string{s.ConsolePath, "/dev/tty1"} {
		if path == "" {
			continue
		}
		console, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			continue
		}
		_, writeErr := fmt.Fprint(console, line)
		_ = console.Close()
		if writeErr == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(InstallerBootstrapFallbackPath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(InstallerBootstrapFallbackPath, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	return nil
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
	status, err := s.Vault.ResetPassword(payload.Principal, payload.Password)
	if err != nil {
		return s.failure(CodeInternal, "console account could not be reset", &request, peerUID)
	}
	receipt := s.audit("console.auth_reset", "succeeded", payload.Principal, request.RequestID, peerUID, nil)
	return s.successWithReceipt(&request, status, receipt)
}

func (s *HelperServer) rotateRootPassword(ctx context.Context, request Request, peerUID uint32) Response {
	var payload SeedPayload
	if err := decodePayload(request.Payload, &payload); err != nil {
		return s.failure(CodeProtocol, "rotate-root-password payload is invalid", &request, peerUID)
	}
	if err := s.Host.RotateRootPassword(ctx, payload.Password); err != nil {
		_ = s.Host.LockRootPassword(ctx)
		return s.failure(CodeSSH, "root password rotation failed", &request, peerUID)
	}
	receipt := s.audit("console.root_password_rotated", "succeeded", "root", request.RequestID, peerUID, nil)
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
		s.audit("console.helper_reject", "failed", "", "", peerUID, map[string]any{"reason_code": code})
	}
	return response
}

func (s *HelperServer) auditIntent(action, principal, requestID string, peerUID uint32, details map[string]any) {
	s.audit(action, "intent", principal, requestID, peerUID, details)
}

func (s *HelperServer) audit(action, outcome, principal, requestID string, peerUID uint32, details map[string]any) string {
	if s.Audit == nil {
		return ""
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
		return ""
	}
	return receipt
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
