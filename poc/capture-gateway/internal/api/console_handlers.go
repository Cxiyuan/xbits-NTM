package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

const (
	maxConsoleBody        = 8 << 10
	consoleSessionCookie  = "ntm_session"
	consoleSessionPath    = "/v1/ui/session"
	consoleSessionRenew   = "/v1/ui/session/renew"
	consolePasswordPath   = "/v1/ui/password"
	consoleSSHMaintenance = "/v1/system/ssh-maintenance"
)

// ConsoleService is the API boundary over the console facade. Sessions,
// credential checks and SSH control stay behind this seam so the handlers never
// touch a password hash or the helper socket directly.
type ConsoleService interface {
	Login(ctx context.Context, username, password, sourceIP string) (consoleauth.LoginResult, *consoleauth.Error)
	AuthenticateSession(ctx context.Context, token string) (consoleauth.Session, *consoleauth.Error)
	RenewSession(token string) (consoleauth.Session, *consoleauth.Error)
	Logout(token string)
	ChangePassword(ctx context.Context, current consoleauth.Session, currentPassword, newPassword, bootstrapToken, requestID string) (consoleauth.PasswordChangeResult, *consoleauth.Error)
	AccountStatus(ctx context.Context) (consoleauth.AccountStatus, *consoleauth.Error)
	SSHStatus(ctx context.Context) (consoleauth.SSHStatus, *consoleauth.Error)
	SetSSH(ctx context.Context, actor, requestID string, enabled bool, adminPassword string, hours int) (consoleauth.SSHStatus, *consoleauth.Error)
	VerifyAdminPassword(ctx context.Context, password, sourceIP string) *consoleauth.Error
}

type identityContextKey struct{}

// requestIdentity is the outcome of the unified /v1/* authentication gate.
type requestIdentity struct {
	Bearer     bool
	HasSession bool
	Token      string
	Session    consoleauth.Session
	// PasswordReplay marks a POST /v1/ui/password that is authorised by the
	// exact recorded (Idempotency-Key, credential body fingerprint) pair instead
	// of a live session. Only a byte-identical recorded 2xx may be returned.
	PasswordReplay bool
}

func identityFromRequest(request *http.Request) requestIdentity {
	if value, ok := request.Context().Value(identityContextKey{}).(requestIdentity); ok {
		return value
	}
	return requestIdentity{}
}

// ConfigureConsole wires the console service into the management API.
func (s *Server) ConfigureConsole(service ConsoleService) {
	s.consoleMu.Lock()
	defer s.consoleMu.Unlock()
	s.consoleSvc = service
}

func (s *Server) consoleService() ConsoleService {
	s.consoleMu.RLock()
	defer s.consoleMu.RUnlock()
	return s.consoleSvc
}

// ConsoleSettingsAuthenticator adapts the console session to the settings
// cookie-session interface so settings handlers keep one code path.
func ConsoleSettingsAuthenticator(service ConsoleService) SettingsSessionAuthenticator {
	return consoleSettingsAuthenticator{service: service}
}

type consoleSettingsAuthenticator struct {
	service ConsoleService
}

func (a consoleSettingsAuthenticator) AuthenticateSettingsSession(ctx context.Context, token string) (SettingsSession, error) {
	if a.service == nil {
		return SettingsSession{}, errors.New("console session service is unavailable")
	}
	session, consoleErr := a.service.AuthenticateSession(ctx, token)
	if consoleErr != nil {
		return SettingsSession{}, errors.New(consoleErr.Code)
	}
	return SettingsSession{
		Principal:   settings.Principal{ID: session.PrincipalID, Role: session.Role},
		Permissions: session.Permissions,
		CSRFToken:   session.CSRF,
	}, nil
}

type uiSessionPrincipal struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"display_name"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

type uiSessionResponse struct {
	CSRFToken              string             `json:"csrf_token"`
	Principal              uiSessionPrincipal `json:"principal"`
	IdleExpiresAt          string             `json:"idle_expires_at"`
	AbsoluteExpiresAt      string             `json:"absolute_expires_at"`
	PasswordChangeRequired bool               `json:"password_change_required"`
}

func sessionResponse(session consoleauth.Session) uiSessionResponse {
	return uiSessionResponse{
		CSRFToken: session.CSRF,
		Principal: uiSessionPrincipal{
			ID:          session.PrincipalID,
			DisplayName: session.DisplayName,
			Role:        session.Role,
			Permissions: append([]string(nil), session.Permissions...),
		},
		IdleExpiresAt:          session.IdleExpiresAt.UTC().Format(time.RFC3339),
		AbsoluteExpiresAt:      session.AbsoluteExpiresAt.UTC().Format(time.RFC3339),
		PasswordChangeRequired: session.PasswordChangeRequired,
	}
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// createUiSession implements POST /v1/ui/session with the frozen
// username/password exchange. It is the only unauthenticated /v1 mutation.
func (s *Server) createUiSession(writer http.ResponseWriter, request *http.Request) {
	service := s.consoleService()
	if service == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "console_uninitialized", "the console account is not initialized")
		return
	}
	body, ok := readConsoleBody(writer, request)
	if !ok {
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var payload loginRequest
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "request body contains more than one JSON value")
		return
	}
	result, consoleErr := service.Login(request.Context(), payload.Username, payload.Password, clientIP(request))
	if consoleErr != nil {
		s.writeConsoleError(writer, request, consoleErr)
		return
	}
	s.setSessionCookie(writer, request, result.Session.Token)
	writeJSON(writer, http.StatusOK, sessionResponse(result.Session))
}

// deleteUiSession implements DELETE /v1/ui/session.
func (s *Server) deleteUiSession(writer http.ResponseWriter, request *http.Request) {
	identity := identityFromRequest(request)
	if service := s.consoleService(); service != nil && identity.HasSession {
		service.Logout(identity.Token)
	}
	s.clearSessionCookie(writer, request)
	writer.WriteHeader(http.StatusNoContent)
}

// renewUiSession implements POST /v1/ui/session/renew: it extends the idle
// window and rotates the CSRF token without revoking the session.
func (s *Server) renewUiSession(writer http.ResponseWriter, request *http.Request) {
	service := s.consoleService()
	identity := identityFromRequest(request)
	if service == nil || !identity.HasSession {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnauthorized, "unauthorized", "a valid browser session is required")
		return
	}
	session, consoleErr := service.RenewSession(identity.Token)
	if consoleErr != nil {
		s.writeConsoleError(writer, request, consoleErr)
		return
	}
	s.setSessionCookie(writer, request, session.Token)
	writeJSON(writer, http.StatusOK, sessionResponse(session))
}

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	// BootstrapToken is required for the first (UNCOMMISSIONED) password change.
	BootstrapToken string `json:"bootstrap_token,omitempty"`
}

// changeUiPassword implements POST /v1/ui/password. It requires a cookie
// session plus CSRF (enforced by the transport gate) so a long-lived bearer
// token can never change the account password. An Idempotency-Key is mandatory:
// the call rotates root and the admin hash, so a retry must replay the recorded
// result instead of rotating a second time.
//
// Only a committed 2xx is recorded against the key. A 4xx (form error) and a
// 5xx (the helper refused, root was rolled back and the admin hash was not
// changed) are never cached: the same key then re-executes the transaction, so
// a transient root_password_rotation_failed can never turn into a permanent
// "always fails" answer.
func (s *Server) changeUiPassword(writer http.ResponseWriter, request *http.Request) {
	service := s.consoleService()
	identity := identityFromRequest(request)
	if service == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "console_uninitialized", "the console account is not initialized")
		return
	}
	if identity.Bearer {
		// The long-lived script credential never changes the console password,
		// with or without an Idempotency-Key.
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "console_session_required", "a browser session is required to change the password")
		return
	}
	if !s.requireIdempotency(writer, request) {
		return
	}
	body, ok := readConsoleBody(writer, request)
	if !ok {
		return
	}
	requestID := strings.TrimSpace(request.Header.Get("Idempotency-Key"))
	cacheKey := request.Method + " " + request.URL.Path + " " + requestID
	payload, ok := decodePasswordChange(body)
	if !ok {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "current_password and new_password are required")
		return
	}
	// The fingerprint covers the normalised credential fields only and is
	// stored as a digest, never as the passwords themselves.
	bodyHash := hashBytes(passwordFingerprint(payload))
	if cached, ok, conflict := s.cachedResponse(cacheKey, bodyHash); ok {
		// Replay: the recorded body and the recorded (rotated) session are
		// returned again. Root is not rotated twice. This branch is reached
		// before the session check because the first attempt already revoked the
		// cookie that carried it (see authorizeV1Request's password-replay path).
		if token, exists := s.rememberedPasswordSession(cacheKey); exists {
			s.setSessionCookie(writer, request, token)
		}
		writeRawJSON(writer, cached.status, cached.body)
		return
	} else if conflict {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusConflict, "idempotency_key_conflict", "Idempotency-Key was already used with a different request body")
		return
	}
	if !identity.HasSession {
		if identity.PasswordReplay {
			// The recorded answer disappeared between the gate and the handler
			// (for example the gateway restarted) and the old session is revoked:
			// there is nothing left to replay safely.
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnauthorized, "unauthorized", "the recorded password-change response is no longer available; log in again")
			return
		}
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "console_session_required", "a browser session is required to change the password")
		return
	}
	result, consoleErr := service.ChangePassword(request.Context(), identity.Session, payload.CurrentPassword, payload.NewPassword, payload.BootstrapToken, requestID)
	if consoleErr != nil {
		s.writeConsoleError(writer, request, consoleErr)
		return
	}
	var rootRotatedAt any
	if result.RootPasswordRotatedAt != nil {
		rootRotatedAt = result.RootPasswordRotatedAt.UTC().Format(time.RFC3339)
	}
	encoded, err := json.Marshal(map[string]any{
		"password_changed_at":      result.PasswordChangedAt.UTC().Format(time.RFC3339),
		"root_password_rotated_at": rootRotatedAt,
		"root_password_rotated":    result.RootPasswordRotated,
		"session":                  sessionResponse(result.Session),
	})
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusInternalServerError, "internal_error", "could not encode response")
		return
	}
	s.setSessionCookie(writer, request, result.Session.Token)
	s.rememberPasswordReplay(cacheKey, bodyHash, http.StatusOK, encoded, result.Session.Token)
	writeRawJSON(writer, http.StatusOK, encoded)
}

// passwordFingerprint builds the canonical byte form of the credential fields
// used as the Idempotency-Key body fingerprint. Only the digest is stored.
func passwordFingerprint(payload passwordChangeRequest) []byte {
	canonical, err := json.Marshal(struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		BootstrapToken  string `json:"bootstrap_token"`
	}{CurrentPassword: payload.CurrentPassword, NewPassword: payload.NewPassword, BootstrapToken: payload.BootstrapToken})
	if err != nil {
		return nil
	}
	return canonical
}

// decodePasswordChange parses the frozen POST /v1/ui/password body.
func decodePasswordChange(body []byte) (passwordChangeRequest, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var payload passwordChangeRequest
	if err := decoder.Decode(&payload); err != nil {
		return passwordChangeRequest{}, false
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		return passwordChangeRequest{}, false
	}
	return payload, true
}

// passwordReplayRequest reports whether an unauthenticated POST /v1/ui/password
// is a retry whose cookie session was revoked by the very commit it replays.
// The authorisation is the exact recorded pair (Idempotency-Key, credential body
// fingerprint); the body is consumed here and restored for the handler. A
// different body or an unknown key falls through to normal session
// authentication, which answers 401 for the revoked cookie.
func (s *Server) passwordReplayRequest(request *http.Request) bool {
	if request.Method != http.MethodPost || request.URL.Path != consolePasswordPath || request.Body == nil {
		return false
	}
	key := strings.TrimSpace(request.Header.Get("Idempotency-Key"))
	if key == "" || len(key) > 128 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, maxConsoleBody+1))
	request.Body = io.NopCloser(bytes.NewReader(raw))
	if err != nil || len(raw) > maxConsoleBody {
		return false
	}
	payload, ok := decodePasswordChange(raw)
	if !ok {
		return false
	}
	cacheKey := request.Method + " " + request.URL.Path + " " + key
	_, hit, conflict := s.cachedResponse(cacheKey, hashBytes(passwordFingerprint(payload)))
	return hit || conflict
}

// rememberedPasswordSession returns the rotated session token recorded for a
// password-change Idempotency-Key.
func (s *Server) rememberedPasswordSession(cacheKey string) (string, bool) {
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	token, ok := s.passwordReplays[cacheKey]
	return token, ok
}

// rememberPasswordReplay records the response and the rotated session token of
// one successful password change. Only a 2xx may be recorded: caching a 4xx or
// 5xx would pin a transient failure to the key and make every retry return the
// old error without touching the (already rolled back) account.
func (s *Server) rememberPasswordReplay(cacheKey, bodyHash string, status int, body []byte, token string) {
	if status < http.StatusOK || status > 299 {
		return
	}
	s.rememberResponse(cacheKey, bodyHash, status, body)
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	if s.passwordReplays == nil {
		s.passwordReplays = make(map[string]string)
	}
	s.passwordReplays[cacheKey] = token
}

// getSSHMaintenance implements GET /v1/system/ssh-maintenance. operator may
// read (settings:read) but never write.
func (s *Server) getSSHMaintenance(writer http.ResponseWriter, request *http.Request) {
	identity := identityFromRequest(request)
	if !identity.hasPermission(settingsPermissionRead) {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "settings_read_forbidden", "settings:read permission is required")
		return
	}
	service := s.consoleService()
	if service == nil {
		s.writeConsoleError(writer, request, consoleauth.ErrSSHControlUnavailable("ssh maintenance control is unavailable"))
		return
	}
	status, consoleErr := service.SSHStatus(request.Context())
	if consoleErr != nil {
		s.writeConsoleError(writer, request, consoleErr)
		return
	}
	writeJSON(writer, http.StatusOK, status)
}

type sshMaintenanceRequest struct {
	Enabled *bool `json:"enabled"`
	// AdminPassword re-authenticates the admin for ssh-enable (B2).
	AdminPassword string `json:"admin_password,omitempty"`
	// Hours is the requested window length. It is a pointer so an explicitly
	// sent 0 is distinguishable from an omitted field: the contract requires
	// 1..24 and the handler refuses anything else with 400 invalid_hours instead
	// of silently substituting the 24h default.
	Hours *int `json:"hours,omitempty"`
}

// putSSHMaintenance implements PUT /v1/system/ssh-maintenance. It requires a
// cookie session, CSRF, settings:write and an Idempotency-Key. A bearer token is
// rejected so the long-lived deployment secret cannot open root SSH by itself.
func (s *Server) putSSHMaintenance(writer http.ResponseWriter, request *http.Request) {
	identity := identityFromRequest(request)
	if identity.Bearer || !identity.HasSession {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "console_session_required", "a browser admin session is required to change ssh maintenance")
		return
	}
	if !identity.hasPermission(settingsPermissionWrite) {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "settings_write_forbidden", "settings:write permission is required")
		return
	}
	idempotencyKey, present := singleHeaderValue(request.Header, "Idempotency-Key")
	if !present || !settings.ValidIdempotencyKey(idempotencyKey) {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "Idempotency-Key must be between 1 and 128 characters")
		return
	}
	body, ok := readConsoleBody(writer, request)
	if !ok {
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var payload sshMaintenanceRequest
	if err := decoder.Decode(&payload); err != nil || payload.Enabled == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "enabled is required and must be a boolean")
		return
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "request body contains more than one JSON value")
		return
	}
	service := s.consoleService()
	if service == nil {
		s.writeConsoleError(writer, request, consoleauth.ErrSSHControlUnavailable("ssh maintenance control is unavailable"))
		return
	}
	if *payload.Enabled && payload.AdminPassword == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "admin_password is required to open ssh maintenance")
		return
	}
	hours := 24
	if payload.Hours != nil {
		hours = *payload.Hours
		if hours < 1 || hours > 24 {
			// The contract range is 1..24; never invent a different window.
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_hours", "hours must be an integer between 1 and 24")
			return
		}
	}
	if !*payload.Enabled {
		hours = 0
	}
	status, consoleErr := service.SetSSH(request.Context(), identity.Session.PrincipalID, idempotencyKey, *payload.Enabled, payload.AdminPassword, hours)
	if consoleErr != nil {
		s.writeConsoleError(writer, request, consoleErr)
		return
	}
	writeJSON(writer, http.StatusOK, status)
}

// hasPermission resolves bearer bypass and cookie permission lists.
func (identity requestIdentity) hasPermission(required string) bool {
	if identity.Bearer {
		return true
	}
	if !identity.HasSession {
		return false
	}
	for _, permission := range identity.Session.Permissions {
		if permission == required {
			return true
		}
	}
	return false
}

func readConsoleBody(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	if request.Body == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "request body is required")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxConsoleBody))
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "request body could not be read")
		return nil, false
	}
	return body, true
}

func clientIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(request.RemoteAddr)
	}
	return host
}

func (s *Server) setSessionCookie(writer http.ResponseWriter, request *http.Request, token string) {
	cookie := &http.Cookie{
		Name:     consoleSessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   request.TLS != nil,
	}
	if maxAge := int(consoleauth.SessionAbsoluteTimeout.Seconds()); maxAge > 0 {
		cookie.MaxAge = maxAge
	}
	http.SetCookie(writer, cookie)
}

func (s *Server) clearSessionCookie(writer http.ResponseWriter, request *http.Request) {
	http.SetCookie(writer, &http.Cookie{
		Name:     consoleSessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   request.TLS != nil,
		MaxAge:   -1,
	})
}

// writeConsoleError renders the frozen error envelope, including the optional
// retry hint and the field-only details locator used by weak_password.
func (s *Server) writeConsoleError(writer http.ResponseWriter, request *http.Request, consoleErr *consoleauth.Error) {
	if consoleErr == nil {
		return
	}
	if consoleErr.RetryAfterSeconds > 0 {
		writer.Header().Set("Retry-After", strconv.Itoa(consoleErr.RetryAfterSeconds))
	}
	var details *errorDetails
	switch {
	case consoleErr.StateMayHaveChanged:
		// audit_indeterminate: the privileged action may already be committed, so
		// the body carries the reconcile procedure instead of a field locator.
		details = &errorDetails{Indeterminate: true, Reconcile: consoleErr.Reconcile}
	case consoleErr.Field != "":
		details = &errorDetails{Field: consoleErr.Field, FieldOnly: true}
	}
	writeConsoleErrorWithDetails(writer, request, consoleErr, details)
}

// writeConsoleErrorWithDetails renders the console error envelope. It mirrors
// writeErrorWithDetails but carries the retry hint on the frozen error object
// (and the Retry-After header) for 429 responses.
func writeConsoleErrorWithDetails(writer http.ResponseWriter, request *http.Request, consoleErr *consoleauth.Error, details *errorDetails) {
	requestID := request.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = newRequestID()
	}
	writer.Header().Set("X-Request-ID", requestID)
	writeJSON(writer, consoleErr.Status, errorEnvelope{Error: errorBody{
		Code:              consoleErr.Code,
		Message:           consoleErr.Message,
		RequestID:         requestID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339Nano),
		Details:           details,
		RetryAfterSeconds: consoleErr.RetryAfterSeconds,
	}})
}

// authorizeV1Request is the unified /v1/* transport gate. Cookie sessions cover
// every Web endpoint; the bearer token remains the script/API credential. The
// two are mutually exclusive: presenting both is rejected as a credential
// conflict so an ambiguous request can never silently pick one.
func (s *Server) authorizeV1Request(writer http.ResponseWriter, request *http.Request, requestID string) bool {
	path := request.URL.Path
	if !strings.HasPrefix(path, "/v1/") {
		return true
	}
	// A single-use artifact ticket authorises exactly one artifact download; it
	// must not also require the management bearer token.
	if request.Method == http.MethodGet && strings.HasSuffix(path, "/artifact") && request.Header.Get("Artifact-Ticket") != "" {
		return true
	}
	// Login is the only unauthenticated /v1 mutation.
	if path == consoleSessionPath && request.Method == http.MethodPost {
		return true
	}

	_, hasBearerHeader := headerValuesCaseInsensitive(request.Header, "Authorization")
	cookieToken, hasCookie := settingsSessionCookie(request)
	if hasBearerHeader && hasCookie {
		writeError(writer, request, requestID, http.StatusBadRequest, "credential_conflict",
			"send either the ntm_session cookie or the bearer token, never both")
		return false
	}

	identity := requestIdentity{}
	accountMustChange := false
	switch {
	case hasBearerHeader:
		token, valid := parseBearerCredential(request.Header.Get("Authorization"))
		if !valid || len(token) == 0 || len(s.token) == 0 || subtle.ConstantTimeCompare([]byte(token), s.token) != 1 {
			writer.Header().Set("WWW-Authenticate", "Bearer")
			writeError(writer, request, requestID, http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
			return false
		}
		identity.Bearer = true
		if service := s.consoleService(); service != nil {
			// Fail closed: a bearer request may only pass while the account state
			// is readable. If the helper answers 503 the gate must answer 503 too
			// instead of silently treating the account as commissioned.
			status, consoleErr := service.AccountStatus(request.Context())
			if consoleErr != nil {
				s.writeConsoleError(writer, request, consoleErr)
				return false
			}
			accountMustChange = status.MustChange
		}
	case hasCookie:
		service := s.consoleService()
		switch {
		case service != nil:
			// A committed password change rotates the session epoch, so the
			// cookie that carried the original request is already revoked. The
			// retry is authorised by the recorded (Idempotency-Key, body
			// fingerprint) pair instead: both are secrets only the original
			// client holds, and the handler can only return the byte-identical
			// recorded 2xx. CSRF is not required here because a replay performs
			// no new mutation; a miss falls through to the 401 below.
			if s.passwordReplayRequest(request) {
				identity.PasswordReplay = true
				*request = *request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
				return true
			}
			session, consoleErr := service.AuthenticateSession(request.Context(), cookieToken)
			if consoleErr != nil {
				s.writeConsoleError(writer, request, consoleErr)
				return false
			}
			identity.HasSession = true
			identity.Token = cookieToken
			identity.Session = session
			accountMustChange = session.PasswordChangeRequired
		case func() bool { _, authenticator := s.settingsRuntime(); return authenticator != nil }():
			// Settings-only deployments keep their historical cookie session.
			_, authenticator := s.settingsRuntime()
			session, err := authenticator.AuthenticateSettingsSession(request.Context(), cookieToken)
			if err != nil {
				writeError(writer, request, requestID, http.StatusUnauthorized, "unauthorized", "a valid browser session is required")
				return false
			}
			identity.HasSession = true
			identity.Token = cookieToken
			identity.Session = consoleauth.Session{
				Token:       cookieToken,
				CSRF:        session.CSRFToken,
				PrincipalID: session.Principal.ID,
				Role:        session.Principal.Role,
				Permissions: append([]string(nil), session.Permissions...),
			}
		default:
			writeError(writer, request, requestID, http.StatusUnauthorized, "unauthorized", "a valid browser session is required")
			return false
		}
		if isMutatingMethod(request.Method) && !validSettingsCSRF(request, identity.Session.CSRF) {
			writeError(writer, request, requestID, http.StatusForbidden, "CSRF_INVALID", "CSRF token is missing or invalid")
			return false
		}
	default:
		if len(s.token) > 0 {
			writer.Header().Set("WWW-Authenticate", "Bearer")
			writeError(writer, request, requestID, http.StatusUnauthorized, "unauthorized", "a valid bearer token or browser session is required")
			return false
		}
		// Loopback deployments without a management token keep the historical
		// unauthenticated behaviour for scripts.
		identity.Bearer = true
	}

	if accountMustChange && !passwordChangeEndpoint(request) {
		writeError(writer, request, requestID, http.StatusForbidden, "password_change_required",
			"the bootstrap password must be changed before using this endpoint")
		return false
	}

	*request = *request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
	return true
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// passwordChangeEndpoint is the forced-change allowlist.
func passwordChangeEndpoint(request *http.Request) bool {
	path := request.URL.Path
	switch request.Method {
	case http.MethodPost:
		return path == consoleSessionPath || path == consoleSessionRenew || path == consolePasswordPath
	case http.MethodDelete:
		return path == consoleSessionPath
	default:
		return false
	}
}
