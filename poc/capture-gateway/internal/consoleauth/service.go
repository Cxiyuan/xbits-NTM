package consoleauth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Options configures the console service facade.
type Options struct {
	Backend      Backend
	Sessions     *SessionStore
	Audit        *Ledger
	Now          func() time.Time
	StatusMaxAge time.Duration
}

// Service is the console facade used by the management API. It owns browser
// sessions, the cached account view and the console audit ledger. Every
// credential check and privileged host action goes through Backend, i.e. the
// root helper; the gateway never reads the password hash.
type Service struct {
	backend  Backend
	sessions *SessionStore
	audit    *Ledger
	now      func() time.Time
	maxAge   time.Duration

	mu        sync.RWMutex
	status    HelperStatus
	statusErr *Error
	lastSync  time.Time
}

// NewService wires the console facade.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	maxAge := opts.StatusMaxAge
	if maxAge <= 0 {
		maxAge = 15 * time.Second
	}
	sessions := opts.Sessions
	if sessions == nil {
		sessions = NewSessionStore()
	}
	// Deliberately no Nop ledger fallback: a console whose audit ledger could not
	// be opened keeps a nil ledger, Ready() reports false and every audited
	// action is refused before it starts. Production wiring must always open the
	// real root-owned ledger.
	audit := opts.Audit
	return &Service{
		backend:  opts.Backend,
		sessions: sessions,
		audit:    audit,
		now:      now,
		maxAge:   maxAge,
	}
}

// Start refreshes the account view in the background and cleans expired
// sessions. Account state changed out of band is picked up within the interval.
func (s *Service) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.maxAge)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.refresh(ctx)
				s.sessions.Cleanup()
			}
		}
	}()
}

// Refresh forces an immediate account-status read (used at startup and by tests).
func (s *Service) Refresh(ctx context.Context) *Error {
	_, err := s.refresh(ctx)
	return err
}

func (s *Service) refresh(ctx context.Context) (HelperStatus, *Error) {
	if s.backend == nil {
		return HelperStatus{}, &Error{Status: 503, Code: "console_auth_unavailable", Message: "console auth backend is unavailable"}
	}
	status, err := s.backend.Status(ctx)
	if err != nil {
		mapped := asConsoleError(err)
		s.mu.Lock()
		s.statusErr = mapped
		s.lastSync = s.now().UTC()
		s.mu.Unlock()
		return HelperStatus{}, mapped
	}
	s.mu.Lock()
	s.status = status
	s.statusErr = nil
	s.lastSync = s.now().UTC()
	stale := s.sessions.Epoch() != status.Account.SessionEpoch
	s.mu.Unlock()
	if stale {
		s.sessions.SetEpoch(status.Account.SessionEpoch)
	}
	return status, nil
}

func (s *Service) cachedStatus(ctx context.Context) (HelperStatus, *Error) {
	s.mu.RLock()
	status := s.status
	statusErr := s.statusErr
	last := s.lastSync
	s.mu.RUnlock()
	if !last.IsZero() && s.now().UTC().Sub(last) < s.maxAge {
		return status, statusErr
	}
	return s.refresh(ctx)
}

func (s *Service) accountStatus(ctx context.Context) (AccountStatus, *Error) {
	status, err := s.cachedStatus(ctx)
	return status.Account, err
}

func asConsoleError(err error) *Error {
	var typed *Error
	if errors.As(err, &typed) {
		return typed
	}
	return &Error{Status: 503, Code: "console_auth_unavailable", Message: "console auth service is unavailable"}
}

// AccountStatus exposes the cached account view to the transport gate so a
// bootstrap password cannot be bypassed with the bearer credential.
func (s *Service) AccountStatus(ctx context.Context) (AccountStatus, *Error) {
	return s.accountStatus(ctx)
}

// LoginResult is the successful POST /v1/ui/session payload source.
type LoginResult struct {
	Session                Session
	PasswordChangeRequired bool
	Status                 AccountStatus
}

// Login verifies the username/password through the helper, then issues a
// browser session. While the bootstrap password is active the session only
// carries settings:read and the transport gate blocks every other endpoint.
func (s *Service) Login(ctx context.Context, username, password, sourceIP string) (LoginResult, *Error) {
	if err := ValidateCredentialInput(username, password); err != nil {
		return LoginResult{}, asConsoleError(err)
	}
	if s.backend == nil {
		return LoginResult{}, &Error{Status: 503, Code: "console_auth_unavailable", Message: "console auth backend is unavailable"}
	}
	outcome, err := s.backend.Verify(ctx, VerifyPayload{Username: username, Password: password, SourceIP: sourceIP})
	if err != nil {
		mapped := asConsoleError(err)
		_ = s.recordAudit(AuditEvent{
			Actor:      AuditActor{Principal: username, SourceIP: sourceIP},
			Action:     loginAction(mapped),
			Target:     "console-session",
			Outcome:    "failed",
			ReasonCode: mapped.Code,
		})
		return LoginResult{}, mapped
	}
	status := outcome.Status
	if auditErr := s.recordAudit(AuditEvent{
		Actor:     AuditActor{Principal: status.Principal, Role: status.Role, SourceIP: sourceIP},
		Action:    "console.login",
		Target:    "console-session",
		Outcome:   "succeeded",
		RequestID: outcome.Receipt,
	}); auditErr != nil {
		// Fail closed: a login that cannot be recorded never yields a session.
		return LoginResult{}, s.auditFailure()
	}
	s.mu.Lock()
	s.status.Account = status
	s.status.SSH.ServerTime = s.now().UTC()
	s.statusErr = nil
	s.lastSync = s.now().UTC()
	s.mu.Unlock()
	if s.sessions.Epoch() != status.SessionEpoch {
		s.sessions.SetEpoch(status.SessionEpoch)
	}
	permissions := []string{PermissionSettingsRead, PermissionSettingsWrite}
	if status.MustChange {
		permissions = []string{PermissionSettingsRead}
	}
	session, createErr := s.sessions.Create(status.Principal, status.DisplayName, status.Role, permissions, status.MustChange, status.SessionEpoch, sourceIP)
	if createErr != nil {
		slog.Error("console session creation failed", "error", createErr)
		return LoginResult{}, &Error{Status: 503, Code: "console_auth_unavailable", Message: "could not create a console session"}
	}
	return LoginResult{Session: session, PasswordChangeRequired: status.MustChange, Status: status}, nil
}

func loginAction(err *Error) string {
	switch err.Code {
	case "too_many_attempts":
		return "console.rate_limited"
	default:
		return "console.login_failed"
	}
}

// VerifyAdminPassword re-authenticates the admin account without creating a
// session. It is used as the second confirmation for a saved platform_ip change.
func (s *Service) VerifyAdminPassword(ctx context.Context, password, sourceIP string) *Error {
	if s.backend == nil {
		return &Error{Status: 503, Code: "console_auth_unavailable", Message: "console auth backend is unavailable"}
	}
	if password == "" {
		return &Error{Status: 401, Code: "invalid_admin_password", Message: "administrator password is required"}
	}
	outcome, err := s.backend.Verify(ctx, VerifyPayload{Username: "admin", Password: password, SourceIP: sourceIP})
	if err != nil {
		return asConsoleError(err)
	}
	if outcome.Status.Principal == "" {
		return &Error{Status: 401, Code: "invalid_admin_password", Message: "administrator password is invalid"}
	}
	return nil
}

// AuthenticateSession resolves the ntm_session cookie.
func (s *Service) AuthenticateSession(ctx context.Context, token string) (Session, *Error) {
	session, err := s.sessions.Authenticate(token)
	if err != nil {
		return Session{}, ErrUnauthorized()
	}
	status, statusErr := s.accountStatus(ctx)
	if statusErr != nil {
		// Fail closed: without a trusted account view the session cannot be used.
		return Session{}, statusErr
	}
	if status.MustChange && !session.PasswordChangeRequired {
		// The account was reset out of band; downgrade the live session.
		session.PasswordChangeRequired = true
		session.Permissions = []string{PermissionSettingsRead}
	}
	if !status.MustChange && session.PasswordChangeRequired {
		session.PasswordChangeRequired = false
		session.Permissions = []string{PermissionSettingsRead, PermissionSettingsWrite}
	}
	return session, nil
}

// RenewSession extends the idle window and rotates the CSRF token.
func (s *Service) RenewSession(token string) (Session, *Error) {
	session, err := s.sessions.Renew(token)
	if err != nil {
		return Session{}, ErrUnauthorized()
	}
	return session, nil
}

// Logout revokes the current session. An absent session is still a 204.
func (s *Service) Logout(token string) {
	if token == "" {
		return
	}
	session, err := s.sessions.Authenticate(token)
	if err == nil {
		_ = s.recordAudit(AuditEvent{
			Actor:   AuditActor{Principal: session.PrincipalID, Role: session.Role, SessionFingerprint: SessionFingerprint(token), SourceIP: session.SourceIP},
			Action:  "console.logout",
			Target:  "console-session",
			Outcome: "succeeded",
		})
	}
	// Revocation is the safe direction even when the record cannot be written.
	s.sessions.Revoke(token)
}

// PasswordChangeResult is the frozen POST /v1/ui/password response source.
type PasswordChangeResult struct {
	PasswordChangedAt     time.Time
	RootPasswordRotatedAt *time.Time
	RootPasswordRotated   bool
	Session               Session
	PasswordRevision      int64
	SessionEpoch          int64
}

// ChangePassword delegates to the helper (root rotates first, then the admin
// hash commits) and then rotates the caller's session and revokes the others.
func (s *Service) ChangePassword(ctx context.Context, current Session, currentPassword, newPassword, bootstrapToken, requestID string) (PasswordChangeResult, *Error) {
	if s.backend == nil {
		return PasswordChangeResult{}, &Error{Status: 503, Code: "console_auth_unavailable", Message: "console auth backend is unavailable"}
	}
	status, statusErr := s.accountStatus(ctx)
	if statusErr != nil {
		return PasswordChangeResult{}, statusErr
	}
	// The gateway intent record is appended and fsynced BEFORE the helper is
	// asked to touch anything: a change whose intent cannot be recorded is
	// refused while the state is still provably unchanged.
	if intentErr := s.recordAudit(AuditEvent{
		Actor:     AuditActor{Principal: current.PrincipalID, Role: current.Role, SessionFingerprint: SessionFingerprint(current.Token), SourceIP: current.SourceIP},
		Action:    "console.password_change",
		Target:    "console-account",
		Outcome:   "intent",
		RequestID: requestID,
	}); intentErr != nil {
		return PasswordChangeResult{}, ErrAuditRefused()
	}
	result, err := s.backend.ChangePassword(ctx, ChangePasswordPayload{
		Username:         current.PrincipalID,
		CurrentPassword:  currentPassword,
		NewPassword:      newPassword,
		BootstrapToken:   bootstrapToken,
		ExpectedRevision: status.PasswordRevision,
		RequestID:        requestID,
	})
	if err != nil {
		mapped := asConsoleError(err)
		// Best effort: the helper transaction rolled back, so the caller gets the
		// authoritative helper error. The durable intent record above already
		// accounts for the attempt.
		_ = s.recordAudit(AuditEvent{
			Actor:      AuditActor{Principal: current.PrincipalID, Role: current.Role, SessionFingerprint: SessionFingerprint(current.Token), SourceIP: current.SourceIP},
			Action:     "console.password_change_failed",
			Target:     "console-account",
			Outcome:    "failed",
			ReasonCode: mapped.Code,
			RequestID:  requestID,
		})
		return PasswordChangeResult{}, mapped
	}
	// The account changed in the helper and its root-owned ledger already holds
	// the authoritative record. If the gateway result record cannot be written
	// the action may already be committed, so the answer is an explicit
	// indeterminacy, never "unchanged".
	if auditErr := s.recordAudit(AuditEvent{
		Actor:     AuditActor{Principal: current.PrincipalID, Role: current.Role, SessionFingerprint: SessionFingerprint(current.Token), SourceIP: current.SourceIP},
		Action:    "console.password_change",
		Target:    "console-account",
		Outcome:   "succeeded",
		RequestID: requestID,
		Details: map[string]any{
			"password_revision":     result.PasswordRevision,
			"root_password_rotated": result.RootPasswordRotated,
			"password_changed_at":   result.PasswordChangedAt.UTC().Format(time.RFC3339),
			"token_consumed":        result.TokenConsumed,
		},
	}); auditErr != nil {
		return PasswordChangeResult{}, ErrAuditIndeterminate(PasswordChangeReconcile)
	}
	s.mu.Lock()
	s.status.Account.PasswordRevision = result.PasswordRevision
	s.status.Account.SessionEpoch = result.SessionEpoch
	s.status.Account.MustChange = false
	s.status.Account.Commissioned = true
	s.status.Account.PasswordChangedAt = &result.PasswordChangedAt
	s.status.Account.FailedAttempts = 0
	s.status.Account.LockedUntil = nil
	s.lastSync = s.now().UTC()
	s.mu.Unlock()
	// Every other session (and the pre-change token) is invalidated.
	s.sessions.SetEpoch(result.SessionEpoch)
	session, createErr := s.sessions.Create(current.PrincipalID, current.DisplayName, current.Role,
		[]string{PermissionSettingsRead, PermissionSettingsWrite}, false, result.SessionEpoch, current.SourceIP)
	if createErr != nil {
		return PasswordChangeResult{}, &Error{Status: 503, Code: "console_auth_unavailable", Message: "password changed but the session could not be renewed"}
	}
	return PasswordChangeResult{
		PasswordChangedAt:     result.PasswordChangedAt,
		RootPasswordRotatedAt: result.RootPasswordRotatedAt,
		RootPasswordRotated:   result.RootPasswordRotated,
		Session:               session,
		PasswordRevision:      result.PasswordRevision,
		SessionEpoch:          result.SessionEpoch,
	}, nil
}

// SSHStatus implements GET /v1/system/ssh-maintenance from the helper status
// verb; the gateway never invents a local window.
func (s *Service) SSHStatus(ctx context.Context) (SSHStatus, *Error) {
	status, err := s.cachedStatus(ctx)
	if err != nil {
		return SSHStatus{}, ErrSSHControlUnavailable("ssh maintenance state is unreadable")
	}
	return status.SSH, nil
}

// SetSSH implements PUT /v1/system/ssh-maintenance. The helper owns idempotency
// and the 1..24h window; the helper's own transaction rolls a failed transition
// back and records any half-applied close as pending for the reconciler.
func (s *Service) SetSSH(ctx context.Context, actor, requestID string, enabled bool, adminPassword string, hours int) (SSHStatus, *Error) {
	if s.backend == nil {
		return SSHStatus{}, ErrSSHControlUnavailable("console helper is unavailable")
	}
	var payload any = SSHDisablePayload{Actor: actor, RequestID: requestID}
	action := "console.ssh_disable"
	if enabled {
		payload = SSHEnablePayload{AdminPassword: adminPassword, Hours: &hours, Actor: actor, RequestID: requestID}
		action = "console.ssh_enable"
	}
	// Intent first: an ssh window that cannot be recorded in the gateway ledger
	// is never opened or closed.
	if intentErr := s.recordAudit(AuditEvent{
		Actor:     AuditActor{Principal: actor, Role: PrincipalAdminRole},
		Action:    action,
		Target:    "ssh-maintenance",
		Outcome:   "intent",
		RequestID: requestID,
	}); intentErr != nil {
		return SSHStatus{}, ErrAuditRefused()
	}
	status, err := s.backend.SetSSH(ctx, enabled, payload)
	if err != nil {
		mapped := asConsoleError(err)
		failedAction := "console.ssh_disable_failed"
		if enabled {
			failedAction = "console.ssh_enable_failed"
		}
		_ = s.recordAudit(AuditEvent{
			Actor:      AuditActor{Principal: actor, Role: PrincipalAdminRole},
			Action:     failedAction,
			Target:     "ssh-maintenance",
			Outcome:    "failed",
			ReasonCode: mapped.Code,
			RequestID:  requestID,
		})
		return SSHStatus{}, mapped
	}
	details := map[string]any{"enabled": status.Enabled, "revision": status.Revision}
	if status.ExpiresAt != nil {
		details["expires_at"] = status.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if auditErr := s.recordAudit(AuditEvent{
		Actor:     AuditActor{Principal: actor, Role: PrincipalAdminRole},
		Action:    action,
		Target:    "ssh-maintenance",
		Outcome:   "succeeded",
		RequestID: requestID,
		Details:   details,
	}); auditErr != nil {
		return SSHStatus{}, ErrAuditIndeterminate(SSHMaintenanceReconcile)
	}
	return status, nil
}

// RecordPlatformTrustAudit appends one platform egress trust record to the
// root-owned console audit ledger. The caller treats an error as fatal: a trust
// change must never be applied without an fsynced record.
func (s *Service) RecordPlatformTrustAudit(event AuditEvent) error {
	return s.recordAudit(event)
}

// ContainsPlatformTrustAudit exposes the ledger's (action, seq) idempotence
// check to the platform trust service.
func (s *Service) ContainsPlatformTrustAudit(seq string) (bool, error) {
	if s.audit == nil {
		return false, ErrAuditUnavailable
	}
	return s.audit.ContainsPlatformTrustSucceeded(seq)
}

func (s *Service) recordAudit(event AuditEvent) error {
	if s.audit == nil || !s.audit.Ready() {
		slog.Error("console audit ledger is unavailable", "action", event.Action)
		return ErrAuditUnavailable
	}
	if _, err := s.audit.Append(event); err != nil {
		slog.Error("console audit append failed", "action", event.Action, "error", err)
		return ErrAuditUnavailable
	}
	return nil
}

// auditFailure is the fail-closed 503 for an action whose gateway-side record
// could not be committed.
func (s *Service) auditFailure() *Error {
	return &Error{Status: 503, Code: "console_auth_unavailable", Message: "the console audit ledger is unavailable; the action was refused"}
}

// ApplyAuditActor normalises a principal for audit records.
func ApplyAuditActor(principal string) string {
	if strings.TrimSpace(principal) == "" {
		return "unknown"
	}
	return principal
}
