package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

const maxSettingsBody = 64 << 10

const (
	settingsPermissionRead  = "settings:read"
	settingsPermissionWrite = "settings:write"
)

// SettingsService is the narrow API boundary over the MySQL-backed settings
// service. The implementation owns persistence, transactional updates, and
// runtime apply semantics.
type SettingsService interface {
	Snapshot(context.Context) (settings.SettingsSnapshot, error)
	Summary(context.Context) (settings.SettingsSummary, error)
	Update(context.Context, settings.UpdateRequest) (settings.SettingsApplyOperation, error)
	GetOperation(context.Context, string) (settings.SettingsApplyOperation, error)
	ConnectivityTest(context.Context, []string) (settings.PlatformConnectivityTestResult, error)
}

// SettingsSession is the authenticated browser-session view consumed by the
// settings handlers. CSRF tokens are compared but never serialized or logged.
type SettingsSession struct {
	Principal   settings.Principal
	Permissions []string
	CSRFToken   string
}

// SettingsSessionAuthenticator resolves a single ntm_session cookie value to a
// live session. Cookie session storage is supplied by the UI authentication
// layer; this package does not invent an in-memory login store.
type SettingsSessionAuthenticator interface {
	AuthenticateSettingsSession(context.Context, string) (SettingsSession, error)
}

type SettingsSessionAuthenticatorFunc func(context.Context, string) (SettingsSession, error)

func (f SettingsSessionAuthenticatorFunc) AuthenticateSettingsSession(ctx context.Context, token string) (SettingsSession, error) {
	return f(ctx, token)
}

type settingsIdentity struct {
	bearer      bool
	principal   settings.Principal
	permissions []string
	csrfToken   string
}

func (s *Server) settingsSnapshot(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	if _, ok := s.authorizeSettingsRequest(writer, request, settingsPermissionRead, false, authenticator); !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrStoreUnavailable)
		return
	}
	snapshot, err := service.Snapshot(request.Context())
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, snapshot)
}

func (s *Server) settingsSummary(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	if _, ok := s.authorizeSettingsRequest(writer, request, settingsPermissionRead, false, authenticator); !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrStoreUnavailable)
		return
	}
	summary, err := service.Summary(request.Context())
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, summary)
}

func (s *Server) settingsOperation(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	if _, ok := s.authorizeSettingsRequest(writer, request, settingsPermissionRead, false, authenticator); !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrStoreUnavailable)
		return
	}
	operation, err := service.GetOperation(request.Context(), request.PathValue("operation_id"))
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, operation)
}

func platformIPFieldPresent(body []byte) bool {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil {
		return false
	}
	_, present := object["platform_ip"]
	return present
}

var (
	errDuplicateJSONKey    = errors.New("duplicate json key")
	errNullPlatformIP      = errors.New("platform_ip must be a string")
	errMixedPlatformIPBody = errors.New("platform_ip must be sent alone")
)

func splitPlatformIPBody(body []byte) ([]byte, *string, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, nil, errors.New("body must be a JSON object")
	}
	seen := make(map[string]struct{})
	others := make(map[string]json.RawMessage)
	var savedIP *string
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, nil, errors.New("body key is not a string")
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, nil, errDuplicateJSONKey
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, nil, err
		}
		if key != "platform_ip" {
			others[key] = raw
			continue
		}
		if string(bytes.TrimSpace(raw)) == "null" {
			return nil, nil, errNullPlatformIP
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, nil, errNullPlatformIP
		}
		savedIP = &value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, nil, err
	}
	if decoder.More() {
		return nil, nil, errors.New("body has trailing data")
	}
	if savedIP != nil && len(others) > 0 {
		return nil, nil, errMixedPlatformIPBody
	}
	rest, err := json.Marshal(others)
	if err != nil {
		return nil, nil, err
	}
	return rest, savedIP, nil
}

func (s *Server) savePlatformIP(writer http.ResponseWriter, request *http.Request, identity settingsIdentity, platformIP string) bool {
	trust := s.platformTrustRuntime()
	if trust == nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "platform_trust_unavailable", "platform trust service is unavailable")
		return false
	}
	if saveErr := trust.SaveSettingsIP(request.Context(), identity.principal.ID, platformIP); saveErr != nil && !errors.Is(saveErr, platformtrust.ErrSettingsIPAuditPending) {
		writePlatformTrustError(writer, request, saveErr)
		return false
	}
	return true
}

func (s *Server) putPlatformSettings(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	identity, ok := s.authorizeSettingsWrite(writer, request, authenticator)
	if !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrStoreUnavailable)
		return
	}
	idempotencyKey, ifMatch, ok := s.requireSettingsWriteHeaders(writer, request)
	if !ok {
		return
	}
	body, ok := readSettingsBody(writer, request)
	if !ok {
		return
	}
	if platformIPFieldPresent(body) {
		console := s.consoleService()
		if console == nil {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "console_auth_unavailable", "administrator re-authentication is unavailable")
			return
		}
		password := request.Header.Get("X-Admin-Password")
		if password == "" {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "X-Admin-Password is required to change settings.platform_ip")
			return
		}
		sourceIP, _, _ := net.SplitHostPort(request.RemoteAddr)
		if consoleErr := console.VerifyAdminPassword(request.Context(), password, sourceIP); consoleErr != nil {
			writeError(writer, request, request.Header.Get("X-Request-ID"), consoleErr.Status, consoleErr.Code, consoleErr.Message)
			return
		}
	}
	rest, savedIP, splitErr := splitPlatformIPBody(body)
	if splitErr != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "platform_ip must be sent alone as a string (duplicate keys and null are rejected)")
		return
	}
	if savedIP != nil {
		if ok := s.savePlatformIP(writer, request, identity, *savedIP); !ok {
			return
		}
		readback, snapErr := service.Snapshot(request.Context())
		if snapErr != nil {
			s.writeSettingsError(writer, request, snapErr)
			return
		}
		writeJSON(writer, http.StatusOK, readback.Platform)
		return
	}
	parsed, inputErr := settings.ParsePlatformInput(rest)
	if inputErr != nil {
		s.writeSettingsError(writer, request, inputErr)
		return
	}
	// Brokers-only PUT that does not change the effective target returns the
	// readback document instead of creating an operation.
	readback, snapErr := service.Snapshot(request.Context())
	if snapErr != nil {
		s.writeSettingsError(writer, request, snapErr)
		return
	}
	requestedBrokers, _ := parsedPlatformBrokers(parsed)
	desiredBrokers := []string(nil)
	if readback.Platform.Desired != nil {
		desiredBrokers = readback.Platform.Desired.KafkaBrokers
	}
	if reflect.DeepEqual(desiredBrokers, requestedBrokers) {
		writeJSON(writer, http.StatusOK, readback.Platform)
		return
	}
	operation, err := service.Update(request.Context(), settings.UpdateRequest{
		Category:       parsed.Category,
		Values:         parsed.Values,
		IdempotencyKey: idempotencyKey,
		IfMatch:        ifMatch,
		Principal:      identity.principal,
	})
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeSettingsOperation(writer, request, operation)
}

func (s *Server) putProbeConfig(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	identity, ok := s.authorizeSettingsWrite(writer, request, authenticator)
	if !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrStoreUnavailable)
		return
	}
	category := settings.Category(request.PathValue("category"))
	if !settings.IsProbeCategory(category) {
		s.writeSettingsError(writer, request, &settings.InputError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_category",
			Message: "category must be capture, recording, filters, suppression, or normalization",
		})
		return
	}
	idempotencyKey, ifMatch, ok := s.requireSettingsWriteHeaders(writer, request)
	if !ok {
		return
	}
	body, ok := readSettingsBody(writer, request)
	if !ok {
		return
	}
	parsed, inputErr := settings.ParseProbeConfigInput(category, body)
	if inputErr != nil {
		s.writeSettingsError(writer, request, inputErr)
		return
	}
	operation, err := service.Update(request.Context(), settings.UpdateRequest{
		Category:       parsed.Category,
		Values:         parsed.Values,
		IdempotencyKey: idempotencyKey,
		IfMatch:        ifMatch,
		Principal:      identity.principal,
	})
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeSettingsOperation(writer, request, operation)
}

func (s *Server) settingsConnectivityTest(writer http.ResponseWriter, request *http.Request) {
	service, authenticator := s.settingsRuntime()
	if _, ok := s.authorizeSettingsWrite(writer, request, authenticator); !ok {
		return
	}
	if service == nil {
		s.writeSettingsError(writer, request, settings.ErrConnectivityUnavailable)
		return
	}
	body, ok := readSettingsBody(writer, request)
	if !ok {
		return
	}
	if platformIPFieldPresent(body) {
		console := s.consoleService()
		if console == nil {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "console_auth_unavailable", "administrator re-authentication is unavailable")
			return
		}
		password := request.Header.Get("X-Admin-Password")
		if password == "" {
			writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", "X-Admin-Password is required to change settings.platform_ip")
			return
		}
		sourceIP, _, _ := net.SplitHostPort(request.RemoteAddr)
		if consoleErr := console.VerifyAdminPassword(request.Context(), password, sourceIP); consoleErr != nil {
			writeError(writer, request, request.Header.Get("X-Request-ID"), consoleErr.Status, consoleErr.Code, consoleErr.Message)
			return
		}
	}
	parsed, inputErr := settings.ParsePlatformInput(body)
	if inputErr != nil {
		s.writeSettingsError(writer, request, inputErr)
		return
	}
	brokers, ok := parsedPlatformBrokers(parsed)
	if !ok {
		s.writeSettingsError(writer, request, settings.ErrInvalidRequest)
		return
	}
	result, err := service.ConnectivityTest(request.Context(), brokers)
	if err != nil {
		s.writeSettingsError(writer, request, err)
		return
	}
	writeJSON(writer, http.StatusOK, result)
}

func writeSettingsOperation(writer http.ResponseWriter, request *http.Request, operation settings.SettingsApplyOperation) {
	writer.Header().Set("Location", "/v1/settings/operations/"+operation.OperationID)
	writeJSON(writer, http.StatusAccepted, operation)
}

func (s *Server) requireSettingsWriteHeaders(writer http.ResponseWriter, request *http.Request) (string, int64, bool) {
	idempotencyKey, present := singleHeaderValue(request.Header, "Idempotency-Key")
	if !present || !settings.ValidIdempotencyKey(idempotencyKey) {
		s.writeSettingsError(writer, request, &settings.InputError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_request",
			Message: "Idempotency-Key must be between 1 and 128 characters",
		})
		return "", 0, false
	}
	ifMatchRaw, present := singleHeaderValue(request.Header, "If-Match")
	if !present {
		s.writeSettingsError(writer, request, &settings.InputError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_request",
			Message: "If-Match must be a positive decimal desired revision",
		})
		return "", 0, false
	}
	ifMatch, valid := parseSettingsIfMatch(ifMatchRaw)
	if !valid {
		s.writeSettingsError(writer, request, &settings.InputError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_request",
			Message: "If-Match must be a positive decimal desired revision",
		})
		return "", 0, false
	}
	return idempotencyKey, ifMatch, true
}

func parseSettingsIfMatch(raw string) (int64, bool) {
	if raw == "" || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	for index := 1; index < len(raw); index++ {
		if raw[index] < '0' || raw[index] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 1 {
		return 0, false
	}
	return value, true
}

func readSettingsBody(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	if request.Body == nil {
		return []byte{}, true
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxSettingsBody))
	if err != nil {
		var maxErr *http.MaxBytesError
		message := "request body could not be read"
		if errors.As(err, &maxErr) {
			message = "request body exceeds 65536 bytes"
		}
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_request", message)
		return nil, false
	}
	return body, true
}

func parsedPlatformBrokers(parsed settings.ParsedInput) ([]string, bool) {
	value, exists := parsed.Values["kafka_brokers"]
	if !exists {
		return nil, false
	}
	switch items := value.(type) {
	case []any:
		brokers := make([]string, 0, len(items))
		for _, item := range items {
			broker, ok := item.(string)
			if !ok {
				return nil, false
			}
			brokers = append(brokers, broker)
		}
		return brokers, len(brokers) > 0
	case []string:
		return append([]string(nil), items...), len(items) > 0
	default:
		return nil, false
	}
}

func (s *Server) authorizeSettingsWrite(writer http.ResponseWriter, request *http.Request, authenticator SettingsSessionAuthenticator) (settingsIdentity, bool) {
	return s.authorizeSettingsRequest(writer, request, settingsPermissionWrite, true, authenticator)
}

func (s *Server) authorizeSettingsRequest(writer http.ResponseWriter, request *http.Request, permission string, mutating bool, authenticator SettingsSessionAuthenticator) (settingsIdentity, bool) {
	authorization, hasAuthorization := headerValuesCaseInsensitive(request.Header, "Authorization")
	if hasAuthorization {
		if len(authorization) != 1 {
			s.writeSettingsUnauthorized(writer, request)
			return settingsIdentity{}, false
		}
		token, valid := parseBearerCredential(authorization[0])
		if !valid || len(token) == 0 || len(s.token) == 0 ||
			subtle.ConstantTimeCompare([]byte(token), s.token) != 1 {
			s.writeSettingsUnauthorized(writer, request)
			return settingsIdentity{}, false
		}
		return settingsIdentity{
			bearer:    true,
			principal: settings.Principal{ID: "management-bearer", Role: "admin"},
		}, true
	}

	cookieToken, ok := settingsSessionCookie(request)
	if !ok || authenticator == nil {
		s.writeSettingsUnauthorized(writer, request)
		return settingsIdentity{}, false
	}
	session, err := authenticator.AuthenticateSettingsSession(request.Context(), cookieToken)
	if err != nil {
		s.writeSettingsUnauthorized(writer, request)
		return settingsIdentity{}, false
	}
	identity := settingsIdentity{
		principal:   session.Principal,
		permissions: append([]string(nil), session.Permissions...),
		csrfToken:   session.CSRFToken,
	}
	if mutating && !validSettingsCSRF(request, identity.csrfToken) {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, "CSRF_INVALID", "CSRF token is missing or invalid")
		return settingsIdentity{}, false
	}
	if !identity.hasPermission(permission) {
		code := "settings_read_forbidden"
		message := "settings:read permission is required"
		if permission == settingsPermissionWrite {
			code = "settings_write_forbidden"
			message = "settings:write permission is required"
		}
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusForbidden, code, message)
		return settingsIdentity{}, false
	}
	return identity, true
}

func (identity settingsIdentity) hasPermission(required string) bool {
	if identity.bearer {
		return true
	}
	for _, permission := range identity.permissions {
		if permission == required {
			return true
		}
	}
	return false
}

func (s *Server) writeSettingsUnauthorized(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("WWW-Authenticate", "Bearer")
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnauthorized, "unauthorized", "a valid bearer token or browser session is required")
}

func settingsSessionCookie(request *http.Request) (string, bool) {
	if rawCookieNameCount(request.Header, "ntm_session") != 1 {
		return "", false
	}
	var values []string
	for _, cookie := range request.Cookies() {
		if cookie.Name == "ntm_session" {
			values = append(values, cookie.Value)
		}
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", false
	}
	return values[0], true
}

func rawCookieNameCount(header http.Header, wanted string) int {
	values, _ := headerValuesCaseInsensitive(header, "Cookie")
	count := 0
	for _, raw := range values {
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := part
			if index := strings.IndexByte(part, '='); index >= 0 {
				name = strings.TrimSpace(part[:index])
			}
			if name == wanted {
				count++
			}
		}
	}
	return count
}

func validSettingsCSRF(request *http.Request, expected string) bool {
	values, present := headerValuesCaseInsensitive(request.Header, "X-CSRF-Token")
	if !present || len(values) != 1 || values[0] == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(values[0]), []byte(expected)) == 1
}

func parseBearerCredential(raw string) (string, bool) {
	space := strings.IndexByte(raw, ' ')
	if space <= 0 || !strings.EqualFold(raw[:space], "Bearer") {
		return "", false
	}
	token := raw[space+1:]
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func headerValuesCaseInsensitive(header http.Header, name string) ([]string, bool) {
	var values []string
	present := false
	for key, items := range header {
		if !strings.EqualFold(key, name) {
			continue
		}
		present = true
		values = append(values, items...)
	}
	return values, present
}

func singleHeaderValue(header http.Header, name string) (string, bool) {
	values, present := headerValuesCaseInsensitive(header, name)
	if !present || len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", false
	}
	return values[0], true
}

func (s *Server) writeSettingsError(writer http.ResponseWriter, request *http.Request, err error) {
	requestID := request.Header.Get("X-Request-ID")
	var inputErr *settings.InputError
	switch {
	case errors.As(err, &inputErr):
		status := inputErr.Status
		if status < 400 || status > 599 {
			status = http.StatusBadRequest
		}
		var details *errorDetails
		if inputErr.Category != "" && inputErr.Field != "" {
			details = &errorDetails{Category: inputErr.Category, Field: inputErr.Field}
		}
		writeErrorWithDetails(writer, request, requestID, status, inputErr.Code, inputErr.Message, details)
	case errors.Is(err, settings.ErrStoreUnavailable):
		writeError(writer, request, requestID, http.StatusServiceUnavailable, "settings_store_unavailable", "settings store is unavailable")
	case errors.Is(err, settings.ErrStoreUninitialized):
		writeError(writer, request, requestID, http.StatusConflict, "settings_store_uninitialized", "settings store is not initialized")
	case errors.Is(err, settings.ErrIdempotencyConflict):
		writeError(writer, request, requestID, http.StatusConflict, "idempotency_conflict", "Idempotency-Key was reused with a different request")
	case errors.Is(err, settings.ErrPreconditionFailed):
		writeError(writer, request, requestID, http.StatusPreconditionFailed, "precondition_failed", "If-Match does not match the current desired revision")
	case errors.Is(err, settings.ErrOperationNotFound):
		writeError(writer, request, requestID, http.StatusNotFound, "settings_operation_not_found", "settings operation was not found")
	case errors.Is(err, settings.ErrConnectivityUnavailable):
		writeError(writer, request, requestID, http.StatusServiceUnavailable, "connectivity_test_unavailable", "connectivity test is unavailable")
	case errors.Is(err, settings.ErrInvalidRequest):
		writeError(writer, request, requestID, http.StatusBadRequest, "invalid_request", "request is invalid")
	default:
		slog.Error("settings API request failed", "request_id", requestID, "code", "internal_error")
		writeError(writer, request, requestID, http.StatusInternalServerError, "internal_error", "internal settings error")
	}
}
