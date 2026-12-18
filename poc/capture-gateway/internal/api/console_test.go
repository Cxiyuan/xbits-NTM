package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
)

type fakeConsole struct {
	sessions       map[string]consoleauth.Session
	loginResult    consoleauth.LoginResult
	loginErr       *consoleauth.Error
	changeErr      *consoleauth.Error
	sshStatus      consoleauth.SSHStatus
	sshErr         *consoleauth.Error
	lastSSHEnabled *bool
	lastAdminPass  string
	lastHours      *int
	lastRequestID  string
	accountStatus  consoleauth.AccountStatus
	accountErr     *consoleauth.Error
	changeCalls    int
	lastBootstrap  string
	// revokeOnChange mirrors production: a committed change revokes the session
	// that carried it and registers the rotated one.
	revokeOnChange bool
}

func (f *fakeConsole) Login(_ context.Context, _, _, sourceIP string) (consoleauth.LoginResult, *consoleauth.Error) {
	if f.loginErr != nil {
		return consoleauth.LoginResult{}, f.loginErr
	}
	result := f.loginResult
	if result.Session.Token == "" {
		result = consoleauth.LoginResult{Session: consoleauth.Session{
			Token: "session-token", CSRF: "csrf-token", PrincipalID: "admin", DisplayName: "Probe Administrator",
			Role: "admin", Permissions: []string{consoleauth.PermissionSettingsRead, consoleauth.PermissionSettingsWrite},
			IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(8 * time.Hour),
		}}
	}
	return result, nil
}

func (f *fakeConsole) AuthenticateSession(_ context.Context, token string) (consoleauth.Session, *consoleauth.Error) {
	session, ok := f.sessions[token]
	if !ok {
		return consoleauth.Session{}, consoleauth.ErrUnauthorized()
	}
	return session, nil
}

func (f *fakeConsole) RenewSession(token string) (consoleauth.Session, *consoleauth.Error) {
	session, ok := f.sessions[token]
	if !ok {
		return consoleauth.Session{}, consoleauth.ErrUnauthorized()
	}
	session.CSRF = "csrf-renewed"
	return session, nil
}

func (f *fakeConsole) Logout(string) {}

func (f *fakeConsole) ChangePassword(_ context.Context, current consoleauth.Session, _, newPassword, bootstrapToken, requestID string) (consoleauth.PasswordChangeResult, *consoleauth.Error) {
	f.changeCalls++
	f.lastRequestID = requestID
	f.lastBootstrap = bootstrapToken
	if f.changeErr != nil {
		return consoleauth.PasswordChangeResult{}, f.changeErr
	}
	changed := time.Now().UTC()
	rotated := changed
	rotatedSession := consoleauth.Session{
		Token: "rotated-token", CSRF: "rotated-csrf", PrincipalID: current.PrincipalID, Role: current.Role,
		Permissions:   []string{consoleauth.PermissionSettingsRead, consoleauth.PermissionSettingsWrite},
		IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(8 * time.Hour),
	}
	if f.revokeOnChange && f.sessions != nil {
		delete(f.sessions, current.Token)
		f.sessions[rotatedSession.Token] = rotatedSession
	}
	return consoleauth.PasswordChangeResult{
		PasswordChangedAt:     changed,
		RootPasswordRotated:   true,
		RootPasswordRotatedAt: &rotated,
		Session: consoleauth.Session{
			Token: "rotated-token", CSRF: "rotated-csrf", PrincipalID: current.PrincipalID, Role: current.Role,
			Permissions:   []string{consoleauth.PermissionSettingsRead, consoleauth.PermissionSettingsWrite},
			IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(8 * time.Hour),
		},
		PasswordRevision: 2,
		SessionEpoch:     2,
	}, nil
}

func (f *fakeConsole) VerifyAdminPassword(context.Context, string, string) *consoleauth.Error {
	return nil
}

func (f *fakeConsole) AccountStatus(context.Context) (consoleauth.AccountStatus, *consoleauth.Error) {
	if f.accountErr != nil {
		return consoleauth.AccountStatus{}, f.accountErr
	}
	return f.accountStatus, nil
}

func (f *fakeConsole) SSHStatus(context.Context) (consoleauth.SSHStatus, *consoleauth.Error) {
	if f.sshErr != nil {
		return consoleauth.SSHStatus{}, f.sshErr
	}
	return f.sshStatus, nil
}

func (f *fakeConsole) SetSSH(_ context.Context, _, requestID string, enabled bool, adminPassword string, hours int) (consoleauth.SSHStatus, *consoleauth.Error) {
	f.lastSSHEnabled = &enabled
	f.lastRequestID = requestID
	f.lastAdminPass = adminPassword
	f.lastHours = &hours
	if f.sshErr != nil {
		return consoleauth.SSHStatus{}, f.sshErr
	}
	return f.sshStatus, nil
}

func consoleTestServer(t *testing.T, console *fakeConsole) *Server {
	t.Helper()
	server, _ := testServer()
	server.ConfigureConsole(console)
	return server
}

func consoleSession(mustChange bool) consoleauth.Session {
	permissions := []string{consoleauth.PermissionSettingsRead, consoleauth.PermissionSettingsWrite}
	if mustChange {
		permissions = []string{consoleauth.PermissionSettingsRead}
	}
	return consoleauth.Session{
		Token: "session-token", CSRF: "csrf-token", PrincipalID: "admin", DisplayName: "Probe Administrator",
		Role: "admin", Permissions: permissions, PasswordChangeRequired: mustChange,
		IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(8 * time.Hour),
	}
}

func serveConsole(server *Server, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	return recorder
}

func TestUiSessionLoginContract(t *testing.T) {
	console := &fakeConsole{}
	server := consoleTestServer(t, console)

	body := bytes.NewBufferString(`{"username":"admin","password":"xbitprobe"}`)
	request := httptest.NewRequest(http.MethodPost, "/v1/ui/session", body)
	request.Header.Set("X-Request-ID", "req-login")
	response := serveConsole(server, request)
	if response.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "ntm_session" || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie = %+v", cookies)
	}
	var payload uiSessionResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.CSRFToken != "csrf-token" || payload.Principal.ID != "admin" || payload.PasswordChangeRequired {
		t.Fatalf("session payload = %+v", payload)
	}

	// 401 and 429 mappings.
	console.loginErr = &consoleauth.Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "bad"}
	unauthorized := serveConsole(server, httptest.NewRequest(http.MethodPost, "/v1/ui/session", bytes.NewBufferString(`{"username":"admin","password":"x"}`)))
	if unauthorized.Code != http.StatusUnauthorized || !strings.Contains(unauthorized.Body.String(), `"invalid_credentials"`) {
		t.Fatalf("401 = %d %s", unauthorized.Code, unauthorized.Body.String())
	}
	console.loginErr = &consoleauth.Error{Status: http.StatusTooManyRequests, Code: "too_many_attempts", Message: "locked", RetryAfterSeconds: 300}
	limited := serveConsole(server, httptest.NewRequest(http.MethodPost, "/v1/ui/session", bytes.NewBufferString(`{"username":"admin","password":"x"}`)))
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") != "300" ||
		!strings.Contains(limited.Body.String(), `"retry_after_seconds":300`) {
		t.Fatalf("429 = %d %s", limited.Code, limited.Body.String())
	}
}

func TestUnifiedCookieSessionBearerConflictAndCsrf(t *testing.T) {
	console := &fakeConsole{sessions: map[string]consoleauth.Session{"session-token": consoleSession(false)}}
	server := consoleTestServer(t, console)

	cookieRead := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	cookieRead.Header.Set("Cookie", "ntm_session=session-token")
	if response := serveConsole(server, cookieRead); response.Code != http.StatusOK {
		t.Fatalf("cookie session must cover /v1/capture: %d %s", response.Code, response.Body.String())
	}

	mixed := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	mixed.Header.Set("Authorization", "Bearer test-token")
	mixed.Header.Set("Cookie", "ntm_session=session-token")
	if response := serveConsole(server, mixed); response.Code != http.StatusBadRequest ||
		!strings.Contains(response.Body.String(), "credential_conflict") {
		t.Fatalf("mixed credentials = %d %s", response.Code, response.Body.String())
	}

	missingCSRF := httptest.NewRequest(http.MethodPut, "/v1/filters/f1", bytes.NewBufferString(`{"rules":[]}`))
	missingCSRF.Header.Set("Cookie", "ntm_session=session-token")
	missingCSRF.Header.Set("Idempotency-Key", "key-1")
	if response := serveConsole(server, missingCSRF); response.Code != http.StatusForbidden ||
		!strings.Contains(response.Body.String(), "CSRF_INVALID") {
		t.Fatalf("cookie mutation without CSRF = %d %s", response.Code, response.Body.String())
	}
}

func TestForcedPasswordChangeGate(t *testing.T) {
	session := consoleSession(true)
	console := &fakeConsole{
		sessions:      map[string]consoleauth.Session{"session-token": session},
		accountStatus: consoleauth.AccountStatus{MustChange: true},
	}
	server := consoleTestServer(t, console)

	for _, target := range []string{"/v1/capture", "/v1/settings", "/v1/system/ssh-maintenance"} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set("Cookie", "ntm_session=session-token")
		response := serveConsole(server, request)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "password_change_required") {
			t.Fatalf("%s during must_change = %d %s", target, response.Code, response.Body.String())
		}
	}

	// The bearer must not bypass the gate either.
	console.accountStatus = consoleauth.AccountStatus{MustChange: true}
	bearer := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	bearer.Header.Set("Authorization", "Bearer test-token")
	if response := serveConsole(server, bearer); response.Code != http.StatusForbidden {
		t.Fatalf("bearer bypassed must_change: %d", response.Code)
	}

	// logout and renewal remain available.
	renew := httptest.NewRequest(http.MethodPost, "/v1/ui/session/renew", nil)
	renew.Header.Set("Cookie", "ntm_session=session-token")
	renew.Header.Set("X-CSRF-Token", "csrf-token")
	if response := serveConsole(server, renew); response.Code != http.StatusOK {
		t.Fatalf("renew during must_change = %d %s", response.Code, response.Body.String())
	}
}

func TestPasswordChangeContract(t *testing.T) {
	console := &fakeConsole{sessions: map[string]consoleauth.Session{"session-token": consoleSession(true)}}
	server := consoleTestServer(t, console)

	request := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(
		`{"current_password":"xbitprobe","new_password":"correct-horse-battery","bootstrap_token":"tok"}`))
	request.Header.Set("Cookie", "ntm_session=session-token")
	request.Header.Set("X-CSRF-Token", "csrf-token")
	request.Header.Set("Idempotency-Key", "change-1")
	response := serveConsole(server, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"session"`) {
		t.Fatalf("change password = %d %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"root_password_rotated":true`) {
		t.Fatalf("change password must report this rotation explicitly: %s", response.Body.String())
	}
	if console.lastBootstrap != "tok" || console.lastRequestID != "change-1" {
		t.Fatalf("bootstrap token/request id not forwarded: %q %q", console.lastBootstrap, console.lastRequestID)
	}
	if cookies := response.Result().Cookies(); len(cookies) != 1 || cookies[0].Value != "rotated-token" {
		t.Fatalf("rotated cookie = %+v", cookies)
	}

	// Bearer cannot change the password.
	bearer := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(`{"current_password":"a","new_password":"b"}`))
	bearer.Header.Set("Authorization", "Bearer test-token")
	if response := serveConsole(server, bearer); response.Code != http.StatusForbidden {
		t.Fatalf("bearer password change = %d", response.Code)
	}

	// 422 weak_password carries details.field=new_password.
	console.changeErr = consoleauth.ErrWeakPassword("too short")
	weak := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(`{"current_password":"a","new_password":"b"}`))
	weak.Header.Set("Cookie", "ntm_session=session-token")
	weak.Header.Set("X-CSRF-Token", "csrf-token")
	weak.Header.Set("Idempotency-Key", "change-weak")
	weakResponse := serveConsole(server, weak)
	if weakResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(weakResponse.Body.String(), `"field":"new_password"`) {
		t.Fatalf("weak password = %d %s", weakResponse.Code, weakResponse.Body.String())
	}
	// 503 root rotation failure.
	console.changeErr = &consoleauth.Error{Status: http.StatusServiceUnavailable, Code: "root_password_rotation_failed", Message: "failed"}
	broken := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(`{"current_password":"a","new_password":"b"}`))
	broken.Header.Set("Cookie", "ntm_session=session-token")
	broken.Header.Set("X-CSRF-Token", "csrf-token")
	broken.Header.Set("Idempotency-Key", "change-broken")
	if response := serveConsole(server, broken); response.Code != http.StatusServiceUnavailable ||
		!strings.Contains(response.Body.String(), "root_password_rotation_failed") {
		t.Fatalf("root rotation failure = %d %s", response.Code, response.Body.String())
	}
}

// authorisedPasswordChange builds a fully authorised password-change request.
func authorisedPasswordChange(t *testing.T, body, key string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(body))
	request.Header.Set("Cookie", "ntm_session=session-token")
	request.Header.Set("X-CSRF-Token", "csrf-token")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	return request
}

func TestPasswordChangeRequiresIdempotencyKey(t *testing.T) {
	console := &fakeConsole{sessions: map[string]consoleauth.Session{"session-token": consoleSession(true)}}
	server := consoleTestServer(t, console)
	response := serveConsole(server, authorisedPasswordChange(t, `{"current_password":"a","new_password":"b"}`, ""))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "idempotency_key_required") {
		t.Fatalf("missing Idempotency-Key = %d %s", response.Code, response.Body.String())
	}
	if console.changeCalls != 0 {
		t.Fatalf("a request without a key must not reach the service: %d", console.changeCalls)
	}
}

func TestPasswordChangeIdempotentReplayAndConflict(t *testing.T) {
	console := &fakeConsole{sessions: map[string]consoleauth.Session{"session-token": consoleSession(true)}}
	server := consoleTestServer(t, console)
	body := `{"current_password":"xbitprobe","new_password":"correct-horse-battery","bootstrap_token":"tok"}`

	first := serveConsole(server, authorisedPasswordChange(t, body, "change-replay"))
	if first.Code != http.StatusOK {
		t.Fatalf("first change = %d %s", first.Code, first.Body.String())
	}
	// Same key + same normalised body: the recorded result is replayed and root
	// is not rotated a second time.
	replay := serveConsole(server, authorisedPasswordChange(t, body, "change-replay"))
	if replay.Code != http.StatusOK || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay = %d %s, want %s", replay.Code, replay.Body.String(), first.Body.String())
	}
	if console.changeCalls != 1 {
		t.Fatalf("a replay must not reach the service again: %d calls", console.changeCalls)
	}
	if replay.Header().Get("Set-Cookie") == "" || !strings.Contains(replay.Header().Get("Set-Cookie"), "rotated-token") {
		t.Fatalf("a replay must re-issue the rotated cookie: %q", replay.Header().Get("Set-Cookie"))
	}
	// Same key + different body: rejected, never silently reused.
	conflict := serveConsole(server, authorisedPasswordChange(t, `{"current_password":"other","new_password":"another-strong-password"}`, "change-replay"))
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "idempotency_key_conflict") {
		t.Fatalf("conflicting body = %d %s", conflict.Code, conflict.Body.String())
	}
	if console.changeCalls != 1 {
		t.Fatalf("a conflicting body must not reach the service: %d calls", console.changeCalls)
	}
}

func TestSSHMaintenanceAccessMatrix(t *testing.T) {
	expires := time.Now().Add(2 * time.Hour).UTC()
	console := &fakeConsole{
		sessions: map[string]consoleauth.Session{
			"session-token": consoleSession(false),
			"operator-token": {
				Token: "operator-token", CSRF: "csrf-token", PrincipalID: "operator", Role: "operator",
				Permissions:   []string{consoleauth.PermissionSettingsRead},
				IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(8 * time.Hour),
			},
		},
		sshStatus: consoleauth.SSHStatus{Enabled: true, RootPasswordLogin: true, ExpiresAt: &expires, ServerTime: time.Now().UTC(), Revision: 1},
	}
	server := consoleTestServer(t, console)

	// Route exists for both directions.
	notFound := httptest.NewRequest(http.MethodPost, "/v1/system/ssh-maintenance", nil)
	notFound.Header.Set("Authorization", "Bearer test-token")
	_ = serveConsole(server, notFound)

	read := httptest.NewRequest(http.MethodGet, "/v1/system/ssh-maintenance", nil)
	read.Header.Set("Authorization", "Bearer test-token")
	if response := serveConsole(server, read); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"server_time"`) {
		t.Fatalf("operator/bearer read = %d %s", response.Code, response.Body.String())
	}
	operatorRead := httptest.NewRequest(http.MethodGet, "/v1/system/ssh-maintenance", nil)
	operatorRead.Header.Set("Cookie", "ntm_session=operator-token")
	if response := serveConsole(server, operatorRead); response.Code != http.StatusOK {
		t.Fatalf("operator cookie read = %d %s", response.Code, response.Body.String())
	}

	// operator cannot write
	operatorWrite := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":false}`))
	operatorWrite.Header.Set("Cookie", "ntm_session=operator-token")
	operatorWrite.Header.Set("X-CSRF-Token", "csrf-token")
	operatorWrite.Header.Set("Idempotency-Key", "ssh-1")
	if response := serveConsole(server, operatorWrite); response.Code != http.StatusForbidden {
		t.Fatalf("operator write = %d %s", response.Code, response.Body.String())
	}

	// bearer cannot write
	bearerWrite := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":false}`))
	bearerWrite.Header.Set("Authorization", "Bearer test-token")
	bearerWrite.Header.Set("Idempotency-Key", "ssh-1")
	if response := serveConsole(server, bearerWrite); response.Code != http.StatusForbidden ||
		!strings.Contains(response.Body.String(), "console_session_required") {
		t.Fatalf("bearer write = %d %s", response.Code, response.Body.String())
	}

	// admin write requires Idempotency-Key
	missingKey := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":false}`))
	missingKey.Header.Set("Cookie", "ntm_session=session-token")
	missingKey.Header.Set("X-CSRF-Token", "csrf-token")
	if response := serveConsole(server, missingKey); response.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key = %d %s", response.Code, response.Body.String())
	}

	// enable requires the admin password re-authentication
	noPassword := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":true}`))
	noPassword.Header.Set("Cookie", "ntm_session=session-token")
	noPassword.Header.Set("X-CSRF-Token", "csrf-token")
	noPassword.Header.Set("Idempotency-Key", "ssh-2")
	if response := serveConsole(server, noPassword); response.Code != http.StatusBadRequest {
		t.Fatalf("enable without admin_password = %d %s", response.Code, response.Body.String())
	}

	enable := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":true,"admin_password":"correct-horse-battery"}`))
	enable.Header.Set("Cookie", "ntm_session=session-token")
	enable.Header.Set("X-CSRF-Token", "csrf-token")
	enable.Header.Set("Idempotency-Key", "ssh-3")
	if response := serveConsole(server, enable); response.Code != http.StatusOK {
		t.Fatalf("admin enable = %d %s", response.Code, response.Body.String())
	}
	if console.lastAdminPass != "correct-horse-battery" || console.lastSSHEnabled == nil || !*console.lastSSHEnabled {
		t.Fatalf("enable not forwarded: %+v %v", console.lastAdminPass, console.lastSSHEnabled)
	}

	// helper failure maps to 503 and never fakes a state change.
	console.sshErr = consoleauth.ErrSSHControlUnavailable("down")
	failing := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":false}`))
	failing.Header.Set("Cookie", "ntm_session=session-token")
	failing.Header.Set("X-CSRF-Token", "csrf-token")
	failing.Header.Set("Idempotency-Key", "ssh-4")
	if response := serveConsole(server, failing); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("helper failure = %d %s", response.Code, response.Body.String())
	}
}

// TestBearerGateFailsClosedOnUnreadableState covers blocker 6: a helper that
// answers 503 must make the bearer gate answer 503, never 200.
func TestBearerGateFailsClosedOnUnreadableState(t *testing.T) {
	console := &fakeConsole{accountErr: &consoleauth.Error{Status: http.StatusServiceUnavailable, Code: "console_auth_unavailable", Message: "helper down"}}
	server := consoleTestServer(t, console)
	request := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := serveConsole(server, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "console_auth_unavailable") {
		t.Fatalf("an unreadable account state must fail closed: %d %s", response.Code, response.Body.String())
	}
}

// TestSSHMaintenanceRejectsWrongAdminPasswordWithoutLogout covers B-1: the
// re-authentication failure is a 401 with its own code, never invalid_credentials.
func TestSSHMaintenanceRejectsWrongAdminPasswordWithoutLogout(t *testing.T) {
	console := &fakeConsole{
		sessions: map[string]consoleauth.Session{"session-token": consoleSession(false)},
		sshErr:   consoleauth.ErrInvalidAdminPassword(),
	}
	server := consoleTestServer(t, console)
	request := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(`{"enabled":true,"admin_password":"wrong"}`))
	request.Header.Set("Cookie", "ntm_session=session-token")
	request.Header.Set("X-CSRF-Token", "csrf-token")
	request.Header.Set("Idempotency-Key", "ssh-wrong-password")
	response := serveConsole(server, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong admin password = %d %s", response.Code, response.Body.String())
	}
	failure := decodeEnvelopeError(t, response)
	if failure.Code != "invalid_admin_password" {
		t.Fatalf("wrong admin password must use its own code, got %q", failure.Code)
	}
	// The session must still be usable: no logout, no cookie deletion.
	console.sshErr = nil
	console.sshStatus = consoleauth.SSHStatus{ServerTime: time.Now().UTC()}
	read := httptest.NewRequest(http.MethodGet, "/v1/system/ssh-maintenance", nil)
	read.Header.Set("Cookie", "ntm_session=session-token")
	if response := serveConsole(server, read); response.Code != http.StatusOK {
		t.Fatalf("the session must survive a re-authentication failure: %d", response.Code)
	}
}

// TestPasswordChangeInvalidCurrentPasswordCode keeps the change form usable.
func TestPasswordChangeInvalidCurrentPasswordCode(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		changeErr: consoleauth.ErrInvalidCurrentPassword(),
	}
	server := consoleTestServer(t, console)
	response := serveConsole(server, authorisedPasswordChange(t, `{"current_password":"wrong","new_password":"another-strong-password"}`, "change-wrong"))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password = %d %s", response.Code, response.Body.String())
	}
	if failure := decodeEnvelopeError(t, response); failure.Code != "invalid_current_password" {
		t.Fatalf("wrong current password code = %q", failure.Code)
	}
}

// TestLoginLockoutRetryAfterMatchesBody covers the 429 parity requirement: the
// header and the body carry the same computed value.
func TestLoginLockoutRetryAfterMatchesBody(t *testing.T) {
	console := &fakeConsole{loginErr: &consoleauth.Error{
		Status: http.StatusTooManyRequests, Code: "too_many_attempts",
		Message: "too many failed attempts", RetryAfterSeconds: 137,
	}}
	server := consoleTestServer(t, console)
	request := httptest.NewRequest(http.MethodPost, "/v1/ui/session", bytes.NewBufferString(`{"username":"admin","password":"x"}`))
	response := serveConsole(server, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("lockout = %d %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Retry-After"); got != "137" {
		t.Fatalf("Retry-After = %q", got)
	}
	if got := decodeEnvelopeError(t, response).RetryAfterSeconds; got != 137 {
		t.Fatalf("body retry_after_seconds = %d", got)
	}
}

type envelopeErrorBody struct {
	Code              string `json:"code"`
	RetryAfterSeconds int    `json:"retry_after_seconds"`
}

func decodeEnvelopeError(t *testing.T, response *httptest.ResponseRecorder) envelopeErrorBody {
	t.Helper()
	var envelope struct {
		Error envelopeErrorBody `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v (%s)", err, response.Body.String())
	}
	return envelope.Error
}

// TestPasswordChangeFailureIsNotCached covers item 2: only a committed 2xx is
// recorded against the Idempotency-Key. A 5xx (root rolled back, admin hash
// unchanged) must re-execute on the next attempt with the same key instead of
// replaying the failure forever.
func TestPasswordChangeFailureIsNotCached(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		changeErr: &consoleauth.Error{Status: http.StatusServiceUnavailable, Code: "root_password_rotation_failed", Message: "rotation failed"},
	}
	server := consoleTestServer(t, console)
	body := `{"current_password":"correct-horse-battery","new_password":"another-strong-password"}`

	failed := serveConsole(server, authorisedPasswordChange(t, body, "change-5xx"))
	if failed.Code != http.StatusServiceUnavailable {
		t.Fatalf("first attempt = %d %s", failed.Code, failed.Body.String())
	}
	if failure := decodeEnvelopeError(t, failed); failure.Code != "root_password_rotation_failed" {
		t.Fatalf("first attempt code = %q", failure.Code)
	}
	if console.changeCalls != 1 {
		t.Fatalf("first attempt calls = %d", console.changeCalls)
	}

	// The transient failure is gone; the same key+body must re-execute.
	console.changeErr = nil
	retried := serveConsole(server, authorisedPasswordChange(t, body, "change-5xx"))
	if retried.Code != http.StatusOK {
		t.Fatalf("retry after 5xx = %d %s", retried.Code, retried.Body.String())
	}
	if console.changeCalls != 2 {
		t.Fatalf("a 5xx must not be replayed: calls = %d", console.changeCalls)
	}
	// And the committed 2xx is now the recorded result.
	replay := serveConsole(server, authorisedPasswordChange(t, body, "change-5xx"))
	if replay.Code != http.StatusOK || replay.Body.String() != retried.Body.String() {
		t.Fatalf("2xx replay = %d %s", replay.Code, replay.Body.String())
	}
	if console.changeCalls != 2 {
		t.Fatalf("a recorded 2xx must replay without a new call: calls = %d", console.changeCalls)
	}
}

// TestPasswordChangeIndeterminateRootRollbackShape covers the final blocker at
// the API boundary: an unverified rollback answers 503
// root_rotation_indeterminate (never root_password_rotation_failed) with the
// audit_indeterminate locator {state_may_have_changed:true, reconcile}, and the
// 5xx is never recorded against the Idempotency-Key.
func TestPasswordChangeIndeterminateRootRollbackShape(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		changeErr: consoleauth.ErrRootRotationIndeterminate(),
	}
	server := consoleTestServer(t, console)
	body := `{"current_password":"correct-horse-battery","new_password":"another-strong-password"}`

	failed := serveConsole(server, authorisedPasswordChange(t, body, "change-indeterminate"))
	if failed.Code != http.StatusServiceUnavailable {
		t.Fatalf("indeterminate = %d %s", failed.Code, failed.Body.String())
	}
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Details struct {
				StateMayHaveChanged bool   `json:"state_may_have_changed"`
				Reconcile           string `json:"reconcile"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(failed.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope: %v (%s)", err, failed.Body.String())
	}
	if envelope.Error.Code != "root_rotation_indeterminate" {
		t.Fatalf("the indeterminate answer must use its own code: %q", envelope.Error.Code)
	}
	if envelope.Error.Code == "root_password_rotation_failed" {
		t.Fatal("the indeterminate answer must not reuse root_password_rotation_failed")
	}
	if !envelope.Error.Details.StateMayHaveChanged {
		t.Fatalf("details.state_may_have_changed must be true: %s", failed.Body.String())
	}
	if !strings.Contains(envelope.Error.Details.Reconcile, "/v1/ui/session") ||
		!strings.Contains(envelope.Error.Details.Reconcile, "/v1/system/ssh-maintenance") {
		t.Fatalf("details.reconcile must name the read-only checks: %q", envelope.Error.Details.Reconcile)
	}
	if console.changeCalls != 1 {
		t.Fatalf("first attempt calls = %d", console.changeCalls)
	}

	// The same key+body must re-execute instead of replaying the 5xx.
	console.changeErr = nil
	retried := serveConsole(server, authorisedPasswordChange(t, body, "change-indeterminate"))
	if retried.Code != http.StatusOK {
		t.Fatalf("retry after the indeterminate answer = %d %s", retried.Code, retried.Body.String())
	}
	if console.changeCalls != 2 {
		t.Fatalf("an indeterminate 5xx must never be cached: calls = %d", console.changeCalls)
	}
}

// TestPasswordChange4xxIsNotCached keeps form errors out of the replay cache so
// the operator can correct the password and resubmit with the same key.
func TestPasswordChange4xxIsNotCached(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		first *consoleauth.Error
	}{
		{"invalid current password", consoleauth.ErrInvalidCurrentPassword()},
		{"weak password", consoleauth.ErrWeakPassword("too short")},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			console := &fakeConsole{
				sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
				changeErr: testCase.first,
			}
			server := consoleTestServer(t, console)
			body := `{"current_password":"wrong","new_password":"another-strong-password"}`
			failed := serveConsole(server, authorisedPasswordChange(t, body, "change-4xx"))
			if failed.Code < 400 || failed.Code >= 500 {
				t.Fatalf("first attempt = %d %s", failed.Code, failed.Body.String())
			}
			console.changeErr = nil
			retried := serveConsole(server, authorisedPasswordChange(t, body, "change-4xx"))
			if retried.Code != http.StatusOK {
				t.Fatalf("retry after 4xx = %d %s", retried.Code, retried.Body.String())
			}
			if console.changeCalls != 2 {
				t.Fatalf("a 4xx must not be replayed: calls = %d", console.changeCalls)
			}
		})
	}
}

// Blocker 2: the successful change revokes the session it was made with, so the
// retry must be authorised by the exact (Idempotency-Key, credential body) pair
// and replay the recorded response without rotating anything again.
func TestPasswordChangeReplayAfterSessionRevocation(t *testing.T) {
	console := &fakeConsole{
		sessions:       map[string]consoleauth.Session{"session-token": consoleSession(true)},
		revokeOnChange: true,
	}
	server := consoleTestServer(t, console)
	body := `{"current_password":"xbitprobe","new_password":"correct-horse-battery","bootstrap_token":"tok"}`

	first := serveConsole(server, authorisedPasswordChange(t, body, "change-revoked"))
	if first.Code != http.StatusOK {
		t.Fatalf("first change = %d %s", first.Code, first.Body.String())
	}
	if console.changeCalls != 1 {
		t.Fatalf("first change calls = %d", console.changeCalls)
	}

	// The revoked cookie can no longer be used for ordinary reads.
	read := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	read.Header.Set("Cookie", "ntm_session=session-token")
	if response := serveConsole(server, read); response.Code != http.StatusUnauthorized {
		t.Fatalf("the old cookie must be dead: %d %s", response.Code, response.Body.String())
	}

	// Blocker 2's real chain: old cookie + same key + same body replays the
	// recorded 200 (and re-issues the rotated cookie) without a second change.
	replayRequest := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(body))
	replayRequest.Header.Set("Cookie", "ntm_session=session-token")
	replayRequest.Header.Set("Idempotency-Key", "change-revoked")
	replay := serveConsole(server, replayRequest)
	if replay.Code != http.StatusOK || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay with the revoked cookie = %d %s, want %s", replay.Code, replay.Body.String(), first.Body.String())
	}
	if cookie := replay.Header().Get("Set-Cookie"); !strings.Contains(cookie, "rotated-token") {
		t.Fatalf("replay must re-issue the rotated cookie: %q", cookie)
	}
	if console.changeCalls != 1 {
		t.Fatalf("a replay must not reach the service: %d calls", console.changeCalls)
	}

	// Same key, different body: still a conflict, still no new change.
	conflictRequest := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(
		`{"current_password":"xbitprobe","new_password":"another-strong-password"}`))
	conflictRequest.Header.Set("Cookie", "ntm_session=session-token")
	conflictRequest.Header.Set("Idempotency-Key", "change-revoked")
	conflict := serveConsole(server, conflictRequest)
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "idempotency_key_conflict") {
		t.Fatalf("different body with the revoked cookie = %d %s", conflict.Code, conflict.Body.String())
	}
	if console.changeCalls != 1 {
		t.Fatalf("a conflict must not reach the service: %d calls", console.changeCalls)
	}

	// A different body never replays, so only the exact pair is authorised.
	unknownRequest := httptest.NewRequest(http.MethodPost, "/v1/ui/password", bytes.NewBufferString(
		`{"current_password":"xbitprobe","new_password":"another-strong-password"}`))
	unknownRequest.Header.Set("Cookie", "ntm_session=session-token")
	unknownRequest.Header.Set("Idempotency-Key", "change-unknown")
	unknown := serveConsole(server, unknownRequest)
	if unknown.Code != http.StatusUnauthorized {
		t.Fatalf("an unknown key with a revoked cookie must stay 401: %d %s", unknown.Code, unknown.Body.String())
	}
	if console.changeCalls != 1 {
		t.Fatalf("a revoked session must never reach the service: %d calls", console.changeCalls)
	}

	// The rotated session keeps working normally.
	rotatedRead := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	rotatedRead.Header.Set("Cookie", "ntm_session=rotated-token")
	if response := serveConsole(server, rotatedRead); response.Code != http.StatusOK {
		t.Fatalf("the rotated session must be usable: %d %s", response.Code, response.Body.String())
	}
}

// Blocker 1: an audit-indeterminate 503 renders the machine-readable locator and
// is never cached, so the same key re-executes (the helper replays its commit).
func TestPasswordChangeAuditIndeterminate(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		changeErr: consoleauth.ErrAuditIndeterminate(consoleauth.PasswordChangeReconcile),
	}
	server := consoleTestServer(t, console)
	body := `{"current_password":"correct-horse-battery","new_password":"another-strong-password"}`

	first := serveConsole(server, authorisedPasswordChange(t, body, "change-indeterminate"))
	if first.Code != http.StatusServiceUnavailable {
		t.Fatalf("indeterminate = %d %s", first.Code, first.Body.String())
	}
	if failure := decodeEnvelopeError(t, first); failure.Code != "audit_indeterminate" {
		t.Fatalf("indeterminate code = %q", failure.Code)
	}
	if !strings.Contains(first.Body.String(), `"state_may_have_changed":true`) {
		t.Fatalf("indeterminate body must flag the changed state: %s", first.Body.String())
	}
	if !strings.Contains(first.Body.String(), `"reconcile"`) || !strings.Contains(first.Body.String(), "/v1/ui/session") {
		t.Fatalf("indeterminate body must name the reconcile entry point: %s", first.Body.String())
	}

	// Not cached: the retry reaches the service again and can commit.
	console.changeErr = nil
	retried := serveConsole(server, authorisedPasswordChange(t, body, "change-indeterminate"))
	if retried.Code != http.StatusOK {
		t.Fatalf("retry after indeterminate = %d %s", retried.Code, retried.Body.String())
	}
	if console.changeCalls != 2 {
		t.Fatalf("a 503 must not be cached: %d calls", console.changeCalls)
	}
	replay := serveConsole(server, authorisedPasswordChange(t, body, "change-indeterminate"))
	if replay.Code != http.StatusOK || replay.Body.String() != retried.Body.String() || console.changeCalls != 2 {
		t.Fatalf("the committed 2xx must replay: %d %s calls=%d", replay.Code, replay.Body.String(), console.changeCalls)
	}
}

// Blocker 5: hours is validated by the handler (1..24) and never silently
// replaced, while an omitted hours field keeps the 24h default.
func TestSSHMaintenanceHoursValidation(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		sshStatus: consoleauth.SSHStatus{ServerTime: time.Now().UTC()},
	}
	server := consoleTestServer(t, console)

	put := func(body string, key string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/v1/system/ssh-maintenance", bytes.NewBufferString(body))
		request.Header.Set("Cookie", "ntm_session=session-token")
		request.Header.Set("X-CSRF-Token", "csrf-token")
		request.Header.Set("Idempotency-Key", key)
		return serveConsole(server, request)
	}

	for _, hours := range []int{25, 0, -1} {
		body := `{"enabled":true,"admin_password":"correct-horse-battery","hours":` + strconv.Itoa(hours) + `}`
		response := put(body, "ssh-hours-"+strconv.Itoa(hours))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_hours") {
			t.Fatalf("hours=%d = %d %s, want 400 invalid_hours", hours, response.Code, response.Body.String())
		}
		if console.lastSSHEnabled != nil {
			t.Fatalf("hours=%d must not reach the helper", hours)
		}
	}

	if response := put(`{"enabled":true,"admin_password":"correct-horse-battery"}`, "ssh-hours-default"); response.Code != http.StatusOK {
		t.Fatalf("omitted hours = %d %s", response.Code, response.Body.String())
	}
	if console.lastHours == nil || *console.lastHours != 24 {
		t.Fatalf("omitted hours must forward the 24h default: %v", console.lastHours)
	}
	if response := put(`{"enabled":true,"admin_password":"correct-horse-battery","hours":1}`, "ssh-hours-1"); response.Code != http.StatusOK {
		t.Fatalf("hours=1 = %d %s", response.Code, response.Body.String())
	}
	if console.lastHours == nil || *console.lastHours != 1 {
		t.Fatalf("explicit hours must be forwarded unchanged: %v", console.lastHours)
	}
}

// TestPasswordChangeBindingMismatchIsNotCached covers the dedicated hash-binding
// answer at the API boundary: 503 console_auth_unavailable, no claim that the
// password is unchanged, no internal detail, and the 5xx is never recorded
// against the Idempotency-Key.
func TestPasswordChangeBindingMismatchIsNotCached(t *testing.T) {
	console := &fakeConsole{
		sessions:  map[string]consoleauth.Session{"session-token": consoleSession(false)},
		changeErr: consoleauth.ErrorFromResponse(consoleauth.Response{Code: consoleauth.CodeAdminHashBindingMismatch}),
	}
	server := consoleTestServer(t, console)
	body := `{"current_password":"correct-horse-battery","new_password":"another-strong-password"}`

	failed := serveConsole(server, authorisedPasswordChange(t, body, "change-binding"))
	if failed.Code != http.StatusServiceUnavailable {
		t.Fatalf("binding mismatch = %d %s", failed.Code, failed.Body.String())
	}
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(failed.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope: %v (%s)", err, failed.Body.String())
	}
	if envelope.Error.Code != "console_auth_unavailable" {
		t.Fatalf("binding mismatch code = %q", envelope.Error.Code)
	}
	if strings.Contains(envelope.Error.Message, "password is unchanged") {
		t.Fatalf("the binding answer must not claim the password is unchanged: %q", envelope.Error.Message)
	}
	for _, leaked := range []string{"admin.pbkdf2", "sha256", "binding ", "revision"} {
		if strings.Contains(envelope.Error.Message, leaked) {
			t.Fatalf("the binding answer leaks %q: %q", leaked, envelope.Error.Message)
		}
	}

	console.changeErr = nil
	retried := serveConsole(server, authorisedPasswordChange(t, body, "change-binding"))
	if retried.Code != http.StatusOK {
		t.Fatalf("retry after the binding answer = %d %s", retried.Code, retried.Body.String())
	}
	if console.changeCalls != 2 {
		t.Fatalf("a 5xx must re-execute, calls = %d", console.changeCalls)
	}
}
