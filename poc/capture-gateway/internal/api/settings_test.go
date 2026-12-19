package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

type settingsStubService struct {
	snapshotFn       func(context.Context) (settings.SettingsSnapshot, error)
	summaryFn        func(context.Context) (settings.SettingsSummary, error)
	updateFn         func(context.Context, settings.UpdateRequest) (settings.SettingsApplyOperation, error)
	getOperationFn   func(context.Context, string) (settings.SettingsApplyOperation, error)
	connectivityTest func(context.Context, []string) (settings.PlatformConnectivityTestResult, error)
	savePlatformIPFn func(context.Context, settings.Principal, string) (settings.PlatformIPChange, error)
}

func (s *settingsStubService) Snapshot(ctx context.Context) (settings.SettingsSnapshot, error) {
	if s.snapshotFn != nil {
		return s.snapshotFn(ctx)
	}
	return settings.SettingsSnapshot{}, nil
}

func (s *settingsStubService) Summary(ctx context.Context) (settings.SettingsSummary, error) {
	if s.summaryFn != nil {
		return s.summaryFn(ctx)
	}
	return settings.SettingsSummary{}, nil
}

func (s *settingsStubService) Update(ctx context.Context, request settings.UpdateRequest) (settings.SettingsApplyOperation, error) {
	if s.updateFn != nil {
		return s.updateFn(ctx, request)
	}
	return settings.SettingsApplyOperation{}, nil
}

func (s *settingsStubService) GetOperation(ctx context.Context, id string) (settings.SettingsApplyOperation, error) {
	if s.getOperationFn != nil {
		return s.getOperationFn(ctx, id)
	}
	return settings.SettingsApplyOperation{}, nil
}

func (s *settingsStubService) ConnectivityTest(ctx context.Context, brokers []string) (settings.PlatformConnectivityTestResult, error) {
	if s.connectivityTest != nil {
		return s.connectivityTest(ctx, brokers)
	}
	return settings.PlatformConnectivityTestResult{}, nil
}

func (s *settingsStubService) SavePlatformIP(ctx context.Context, principal settings.Principal, platformIP string) (settings.PlatformIPChange, error) {
	if s.savePlatformIPFn != nil {
		return s.savePlatformIPFn(ctx, principal, platformIP)
	}
	return settings.PlatformIPChange{}, nil
}

type settingsTesterFunc func(context.Context, []string) []settings.EndpointConnectivityResult

func (f settingsTesterFunc) Test(ctx context.Context, endpoints []string) []settings.EndpointConnectivityResult {
	return f(ctx, endpoints)
}

func testSettingsSeed() settings.BootstrapSeed {
	return settings.ResolveBootstrap(
		config.Default(),
		false,
		time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		nil,
	)
}

func newReadySettingsService(t *testing.T, hooks settings.Hooks, tester settings.ConnectivityTester) *settings.Service {
	t.Helper()
	seed := testSettingsSeed()
	repo := settings.NewMemoryRepository()
	if err := repo.MigrateAndSeed(context.Background(), seed); err != nil {
		t.Fatalf("migrate settings memory store: %v", err)
	}
	svc := settings.NewService(repo, seed, hooks, tester)
	svc.SetPlatformIPFile(t.TempDir() + "/platform-ip")
	return svc
}

func newUninitializedSettingsService(t *testing.T) *settings.Service {
	t.Helper()
	seed := testSettingsSeed()
	svc := settings.NewService(settings.NewMemoryRepository(), seed, nil, nil)
	svc.SetPlatformIPFile(t.TempDir() + "/platform-ip")
	return svc
}

func workingSettingsHooks() settings.Hooks {
	return settings.Hooks{
		ApplyPlatformFunc:        func(context.Context, []string) error { return nil },
		ApplyCaptureHotFunc:      func(context.Context, settings.CaptureSettings) error { return nil },
		ApplyRecordingPolicyFunc: func(context.Context, settings.RecordingSettings) error { return nil },
		ApplySuppressionHotFunc:  func(context.Context, settings.SuppressionSettings) error { return nil },
	}
}

func settingsAPIRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Content-Type", "application/json")
	return request
}

func settingsWriteRequest(path, body, key, ifMatch string) *http.Request {
	request := settingsAPIRequest(http.MethodPut, path, body)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	if ifMatch != "" {
		request.Header.Set("If-Match", ifMatch)
	}
	return request
}

func serveSettingsRequest(server *Server, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	return recorder
}

func decodeSettingsError(t *testing.T, recorder *httptest.ResponseRecorder) errorEnvelope {
	t.Helper()
	var envelope errorEnvelope
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode settings error body %q: %v", recorder.Body.String(), err)
	}
	return envelope
}

func requireSettingsErrorCode(t *testing.T, recorder *httptest.ResponseRecorder, status int, code string) errorEnvelope {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d; body=%s", recorder.Code, status, recorder.Body.String())
	}
	envelope := decodeSettingsError(t, recorder)
	if envelope.Error.Code != code {
		t.Fatalf("error.code = %q, want %q; body=%s", envelope.Error.Code, code, recorder.Body.String())
	}
	if envelope.Error.RequestID == "" {
		t.Fatalf("error.request_id is empty: %s", recorder.Body.String())
	}
	if _, err := time.Parse(time.RFC3339Nano, envelope.Error.Timestamp); err != nil {
		t.Fatalf("error.timestamp %q is not RFC3339Nano: %v", envelope.Error.Timestamp, err)
	}
	return envelope
}

func TestSettingsResponseCarriesEveryContractField(t *testing.T) {
	service := newReadySettingsService(t, workingSettingsHooks(), settingsTesterFunc(func(_ context.Context, endpoints []string) []settings.EndpointConnectivityResult {
		latency := 1.5
		results := make([]settings.EndpointConnectivityResult, len(endpoints))
		for index, endpoint := range endpoints {
			results[index] = settings.EndpointConnectivityResult{Endpoint: endpoint, State: settings.ConnectivityReachable, LatencyMS: &latency}
		}
		return results
	}))
	server, _ := testServer()
	server.ConfigureSettings(service, nil)

	snapshotResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	if snapshotResponse.Code != http.StatusOK {
		t.Fatalf("GET /v1/settings status = %d body=%s", snapshotResponse.Code, snapshotResponse.Body.String())
	}
	var snapshotPayload map[string]any
	if err := json.Unmarshal(snapshotResponse.Body.Bytes(), &snapshotPayload); err != nil {
		t.Fatalf("decode settings snapshot: %v", err)
	}
	for _, field := range openapiRequiredFields(t, "SettingsSnapshot") {
		if _, exists := snapshotPayload[field]; !exists {
			t.Fatalf("SettingsSnapshot is missing required field %q: %s", field, snapshotResponse.Body.String())
		}
	}
	if strings.Contains(snapshotResponse.Body.String(), "test-token") {
		t.Fatalf("settings snapshot leaked the bearer credential: %s", snapshotResponse.Body.String())
	}

	storePayload, ok := snapshotPayload["store"].(map[string]any)
	if !ok {
		t.Fatalf("store is not an object: %#v", snapshotPayload["store"])
	}
	for _, field := range openapiRequiredFields(t, "SettingsStore") {
		if _, exists := storePayload[field]; !exists {
			t.Fatalf("SettingsStore is missing required field %q: %#v", field, storePayload)
		}
	}

	summaryResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings/summary", ""))
	if summaryResponse.Code != http.StatusOK {
		t.Fatalf("GET /v1/settings/summary status = %d body=%s", summaryResponse.Code, summaryResponse.Body.String())
	}
	var summaryPayload map[string]any
	if err := json.Unmarshal(summaryResponse.Body.Bytes(), &summaryPayload); err != nil {
		t.Fatalf("decode settings summary: %v", err)
	}
	for _, field := range openapiRequiredFields(t, "SettingsSummary") {
		if _, exists := summaryPayload[field]; !exists {
			t.Fatalf("SettingsSummary is missing required field %q: %s", field, summaryResponse.Body.String())
		}
	}

	platformSave := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/platform", `{"kafka_brokers":["10.0.0.8"]}`, "contract-platform", "1"))
	if platformSave.Code != http.StatusAccepted {
		t.Fatalf("platform save status = %d body=%s", platformSave.Code, platformSave.Body.String())
	}
	connectivityRequest := settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.9.9.9"]}`)
	connectivityResponse := serveSettingsRequest(server, connectivityRequest)
	if connectivityResponse.Code != http.StatusOK {
		t.Fatalf("connectivity status = %d body=%s", connectivityResponse.Code, connectivityResponse.Body.String())
	}
	var connectivityPayload map[string]any
	if err := json.Unmarshal(connectivityResponse.Body.Bytes(), &connectivityPayload); err != nil {
		t.Fatalf("decode connectivity result: %v", err)
	}
	for _, field := range openapiRequiredFields(t, "PlatformConnectivityTestResult") {
		if _, exists := connectivityPayload[field]; !exists {
			t.Fatalf("PlatformConnectivityTestResult is missing required field %q: %s", field, connectivityResponse.Body.String())
		}
	}
}

func TestSettingsAuthorizationCookieCSRFAndPermissions(t *testing.T) {
	updateCalls := 0
	connectivityCalls := 0
	service := &settingsStubService{
		snapshotFn: func(context.Context) (settings.SettingsSnapshot, error) {
			return settings.SettingsSnapshot{SchemaVersion: 1, Platform: settings.PlatformSettingsState{CategoryState: settings.CategoryState[settings.PlatformSettings]{Applied: &settings.PlatformSettings{KafkaBrokers: []string{"10.0.0.1:9092"}}}}}, nil
		},
		updateFn: func(_ context.Context, request settings.UpdateRequest) (settings.SettingsApplyOperation, error) {
			updateCalls++
			return settings.SettingsApplyOperation{
				SchemaVersion:   1,
				OperationID:     "op-auth",
				Category:        request.Category,
				State:           settings.OperationApplied,
				DesiredRevision: request.IfMatch + 1,
				ChangedFields:   []string{"max_active_sets"},
			}, nil
		},
		connectivityTest: func(_ context.Context, brokers []string) (settings.PlatformConnectivityTestResult, error) {
			connectivityCalls++
			latency := 2.5
			results := make([]settings.EndpointConnectivityResult, len(brokers))
			for index, broker := range brokers {
				results[index] = settings.EndpointConnectivityResult{Endpoint: broker, State: settings.ConnectivityReachable, LatencyMS: &latency}
			}
			return settings.PlatformConnectivityTestResult{
				SchemaVersion: 1,
				State:         settings.ConnectivityReachable,
				CheckedAt:     time.Now().UTC(),
				LatencyMS:     &latency,
				Results:       results,
			}, nil
		},
	}

	server, _ := testServer()
	authCalls := 0
	authenticator := SettingsSessionAuthenticatorFunc(func(_ context.Context, token string) (SettingsSession, error) {
		authCalls++
		switch token {
		case "read-session":
			return SettingsSession{
				Principal:   settings.Principal{ID: "reader", Role: "operator"},
				Permissions: []string{settingsPermissionRead},
				CSRFToken:   "csrf-read",
			}, nil
		case "write-session":
			return SettingsSession{
				Principal:   settings.Principal{ID: "admin", Role: "admin"},
				Permissions: []string{settingsPermissionRead, settingsPermissionWrite},
				CSRFToken:   "csrf-write",
			}, nil
		case "write-only-session":
			return SettingsSession{
				Principal:   settings.Principal{ID: "writer", Role: "admin"},
				Permissions: []string{settingsPermissionWrite},
				CSRFToken:   "csrf-only",
			}, nil
		case "lookup-error":
			return SettingsSession{}, errors.New("session backend secret-dsn unavailable")
		default:
			return SettingsSession{}, errors.New("unknown session")
		}
	})
	server.ConfigureSettings(service, authenticator)

	noAuth := serveSettingsRequest(server, httptest.NewRequest(http.MethodGet, "/v1/settings", nil))
	if noAuth.Code != http.StatusUnauthorized || noAuth.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthenticated status=%d header=%q body=%s", noAuth.Code, noAuth.Header().Get("WWW-Authenticate"), noAuth.Body.String())
	}
	requireSettingsErrorCode(t, noAuth, http.StatusUnauthorized, "unauthorized")

	multipleAuth := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	multipleAuth.Header.Add("Authorization", "Bearer wrong-token")
	multipleAuth.Header.Add("Authorization", "Bearer test-token")
	multipleAuth.Header.Set("Cookie", "ntm_session=read-session")
	beforeAuthCalls := authCalls
	multipleAuthResponse := serveSettingsRequest(server, multipleAuth)
	requireSettingsErrorCode(t, multipleAuthResponse, http.StatusBadRequest, "credential_conflict")
	if authCalls != beforeAuthCalls {
		t.Fatalf("multiple Authorization headers fell back to cookie auth: calls=%d", authCalls-beforeAuthCalls)
	}

	invalidBearerWithCookie := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	invalidBearerWithCookie.Header.Set("Authorization", "Bearer wrong-token")
	invalidBearerWithCookie.Header.Set("Cookie", "ntm_session=read-session")
	beforeAuthCalls = authCalls
	invalidBearerResponse := serveSettingsRequest(server, invalidBearerWithCookie)
	requireSettingsErrorCode(t, invalidBearerResponse, http.StatusBadRequest, "credential_conflict")
	if authCalls != beforeAuthCalls {
		t.Fatal("mixed bearer and cookie credentials fell back to cookie auth")
	}

	bearer := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	if bearer.Code != http.StatusOK {
		t.Fatalf("valid bearer status = %d body=%s", bearer.Code, bearer.Body.String())
	}

	cookieRead := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	cookieRead.Header.Set("Cookie", "ntm_session=read-session")
	cookieReadResponse := serveSettingsRequest(server, cookieRead)
	if cookieReadResponse.Code != http.StatusOK {
		t.Fatalf("cookie read session status = %d body=%s", cookieReadResponse.Code, cookieReadResponse.Body.String())
	}

	cookieWriteOnlyRead := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	cookieWriteOnlyRead.Header.Set("Cookie", "ntm_session=write-only-session")
	requireSettingsErrorCode(t, serveSettingsRequest(server, cookieWriteOnlyRead), http.StatusForbidden, "settings_read_forbidden")

	for _, cookieHeader := range []string{
		"ntm_session=read-session; ntm_session=write-session",
		"ntm_session=",
	} {
		request := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
		request.Header.Set("Cookie", cookieHeader)
		beforeAuthCalls = authCalls
		response := serveSettingsRequest(server, request)
		requireSettingsErrorCode(t, response, http.StatusUnauthorized, "unauthorized")
		if authCalls != beforeAuthCalls {
			t.Fatalf("malformed Cookie %q reached authenticator", cookieHeader)
		}
	}

	duplicateCookieHeaders := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	duplicateCookieHeaders.Header.Add("Cookie", "ntm_session=read-session")
	duplicateCookieHeaders.Header.Add("Cookie", "ntm_session=read-session")
	beforeAuthCalls = authCalls
	requireSettingsErrorCode(t, serveSettingsRequest(server, duplicateCookieHeaders), http.StatusUnauthorized, "unauthorized")
	if authCalls != beforeAuthCalls {
		t.Fatal("duplicate Cookie headers reached authenticator")
	}

	lookupError := httptest.NewRequest(http.MethodGet, "/v1/settings", nil)
	lookupError.Header.Set("Cookie", "ntm_session=lookup-error")
	lookupErrorResponse := serveSettingsRequest(server, lookupError)
	requireSettingsErrorCode(t, lookupErrorResponse, http.StatusUnauthorized, "unauthorized")
	if strings.Contains(lookupErrorResponse.Body.String(), "secret-dsn") {
		t.Fatalf("authenticator error leaked session backend detail: %s", lookupErrorResponse.Body.String())
	}

	const filterBody = `{"max_active_sets":8}`
	readWriteRequest := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "filter-csrf-missing", "1")
	readWriteRequest.Header.Del("Authorization")
	readWriteRequest.Header.Set("Cookie", "ntm_session=write-session")
	requireSettingsErrorCode(t, serveSettingsRequest(server, readWriteRequest), http.StatusForbidden, "CSRF_INVALID")

	wrongCSRF := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "filter-csrf-wrong", "1")
	wrongCSRF.Header.Del("Authorization")
	wrongCSRF.Header.Set("Cookie", "ntm_session=write-session")
	wrongCSRF.Header.Set("X-CSRF-Token", "wrong")
	requireSettingsErrorCode(t, serveSettingsRequest(server, wrongCSRF), http.StatusForbidden, "CSRF_INVALID")

	readOnlyWrite := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "filter-read-only", "1")
	readOnlyWrite.Header.Del("Authorization")
	readOnlyWrite.Header.Set("Cookie", "ntm_session=read-session")
	readOnlyWrite.Header.Set("X-CSRF-Token", "csrf-read")
	requireSettingsErrorCode(t, serveSettingsRequest(server, readOnlyWrite), http.StatusForbidden, "settings_write_forbidden")

	cookieWrite := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "filter-cookie-write", "1")
	cookieWrite.Header.Del("Authorization")
	cookieWrite.Header.Set("Cookie", "ntm_session=write-session")
	cookieWrite.Header.Set("X-CSRF-Token", "csrf-write")
	cookieWriteResponse := serveSettingsRequest(server, cookieWrite)
	if cookieWriteResponse.Code != http.StatusAccepted {
		t.Fatalf("authorized cookie write status = %d body=%s", cookieWriteResponse.Code, cookieWriteResponse.Body.String())
	}
	if updateCalls != 1 {
		t.Fatalf("cookie update calls = %d, want 1", updateCalls)
	}

	bearerWrite := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "filter-bearer-write", "1"))
	if bearerWrite.Code != http.StatusAccepted {
		t.Fatalf("bearer write without CSRF status = %d body=%s", bearerWrite.Code, bearerWrite.Body.String())
	}

	for _, tc := range []struct {
		name       string
		session    string
		csrf       string
		wantStatus int
		wantCode   string
	}{
		{name: "read-only connectivity", session: "read-session", csrf: "csrf-read", wantStatus: http.StatusForbidden, wantCode: "settings_write_forbidden"},
		{name: "write connectivity missing csrf", session: "write-session", csrf: "", wantStatus: http.StatusForbidden, wantCode: "CSRF_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.0.0.1"]}`)
			request.Header.Del("Authorization")
			request.Header.Set("Cookie", "ntm_session="+tc.session)
			if tc.csrf != "" {
				request.Header.Set("X-CSRF-Token", tc.csrf)
			}
			requireSettingsErrorCode(t, serveSettingsRequest(server, request), tc.wantStatus, tc.wantCode)
		})
	}

	connectivityCookie := settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.0.0.1"]}`)
	connectivityCookie.Header.Del("Authorization")
	connectivityCookie.Header.Set("Cookie", "ntm_session=write-session")
	connectivityCookie.Header.Set("X-CSRF-Token", "csrf-write")
	connectivityCookieResponse := serveSettingsRequest(server, connectivityCookie)
	if connectivityCookieResponse.Code != http.StatusOK {
		t.Fatalf("authorized cookie connectivity status = %d body=%s", connectivityCookieResponse.Code, connectivityCookieResponse.Body.String())
	}
	if connectivityCalls != 1 {
		t.Fatalf("connectivity calls = %d, want 1", connectivityCalls)
	}

	connectivityBearer := serveSettingsRequest(server, settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.0.0.2"]}`))
	if connectivityBearer.Code != http.StatusOK {
		t.Fatalf("bearer connectivity status = %d body=%s", connectivityBearer.Code, connectivityBearer.Body.String())
	}
}

func TestSettingsWriteHeaderAndBodyValidation(t *testing.T) {
	service := newReadySettingsService(t, workingSettingsHooks(), nil)
	server, _ := testServer()
	server.ConfigureSettings(service, nil)
	const filterBody = `{"max_active_sets":8}`

	withoutKey := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "", "1")
	requireSettingsErrorCode(t, serveSettingsRequest(server, withoutKey), http.StatusBadRequest, "invalid_request")

	duplicateKey := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "dup-key", "1")
	duplicateKey.Header.Add("Idempotency-Key", "other-key")
	requireSettingsErrorCode(t, serveSettingsRequest(server, duplicateKey), http.StatusBadRequest, "invalid_request")

	emptyKey := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "", "1")
	emptyKey.Header.Set("Idempotency-Key", "")
	requireSettingsErrorCode(t, serveSettingsRequest(server, emptyKey), http.StatusBadRequest, "invalid_request")

	tooLongKey := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, strings.Repeat("k", 129), "1"))
	requireSettingsErrorCode(t, tooLongKey, http.StatusBadRequest, "invalid_request")
	maxKey := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, strings.Repeat("k", 128), "1"))
	if maxKey.Code != http.StatusAccepted {
		t.Fatalf("128-character idempotency key status = %d body=%s", maxKey.Code, maxKey.Body.String())
	}

	withoutIfMatch := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "missing-if-match", "")
	requireSettingsErrorCode(t, serveSettingsRequest(server, withoutIfMatch), http.StatusBadRequest, "invalid_request")

	duplicateIfMatch := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "dup-if-match", "1")
	duplicateIfMatch.Header.Add("If-Match", "2")
	requireSettingsErrorCode(t, serveSettingsRequest(server, duplicateIfMatch), http.StatusBadRequest, "invalid_request")

	for _, invalid := range []string{"0", "01", "+1", "-1", "1 ", "abc"} {
		t.Run("invalid If-Match "+invalid, func(t *testing.T) {
			request := settingsWriteRequest("/v1/settings/probe-config/filters", filterBody, "bad-if-match", invalid)
			requireSettingsErrorCode(t, serveSettingsRequest(server, request), http.StatusBadRequest, "invalid_request")
		})
	}

	invalidCategory := settingsWriteRequest("/v1/settings/probe-config/platform", filterBody, "bad-category", "1")
	requireSettingsErrorCode(t, serveSettingsRequest(server, invalidCategory), http.StatusBadRequest, "invalid_category")

	for _, tc := range []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{name: "malformed json", body: `{`, status: http.StatusBadRequest, code: "invalid_json"},
		{name: "empty body", body: ``, status: http.StatusBadRequest, code: "invalid_json"},
		{name: "duplicate keys", body: `{"ring_mib":128,"ring_mib":129,"warn_percent":80,"degrade_percent":90}`, status: http.StatusBadRequest, code: "invalid_json"},
		{name: "trailing json", body: `{"ring_mib":128,"warn_percent":80,"degrade_percent":90} {}`, status: http.StatusBadRequest, code: "invalid_json"},
		{name: "non object", body: `[]`, status: http.StatusBadRequest, code: "invalid_json"},
		{name: "unknown property", body: `{"ring_mib":128,"warn_percent":80,"degrade_percent":90,"extra":true}`, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "missing property", body: `{"ring_mib":128,"warn_percent":80}`, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "wrong type", body: `{"ring_mib":"128","warn_percent":80,"degrade_percent":90}`, status: http.StatusBadRequest, code: "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := settingsWriteRequest("/v1/settings/probe-config/capture", tc.body, "shape-key", "1")
			requireSettingsErrorCode(t, serveSettingsRequest(server, request), tc.status, tc.code)
		})
	}

	platform := settingsWriteRequest(
		"/v1/settings/platform",
		`{"kafka_brokers":["http://user:supersecret@example.com:9092"]}`,
		"platform-bad-broker",
		"1",
	)
	platformResponse := serveSettingsRequest(server, platform)
	platformError := requireSettingsErrorCode(t, platformResponse, http.StatusUnprocessableEntity, "invalid_settings")
	if platformError.Error.Details == nil || platformError.Error.Details.Category != settings.CategoryPlatform || platformError.Error.Details.Field != "kafka_brokers[0]" {
		t.Fatalf("platform details = %+v, want category=platform field=kafka_brokers[0]", platformError.Error.Details)
	}
	if strings.Contains(platformResponse.Body.String(), "supersecret") || strings.Contains(platformResponse.Body.String(), "user:") {
		t.Fatalf("platform validation error echoed credentials: %s", platformResponse.Body.String())
	}
	if strings.Contains(platformResponse.Body.String(), `"rule_index"`) {
		t.Fatalf("settings details must not include rule_index: %s", platformResponse.Body.String())
	}

	duplicateBroker := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/platform",
		`{"kafka_brokers":["10.0.0.1","10.0.0.1:9092"]}`,
		"platform-duplicate-broker",
		"1",
	))
	duplicateError := requireSettingsErrorCode(t, duplicateBroker, http.StatusUnprocessableEntity, "invalid_settings")
	if duplicateError.Error.Details == nil || duplicateError.Error.Details.Field != "kafka_brokers[1]" {
		t.Fatalf("normalized duplicate details = %+v, want kafka_brokers[1]", duplicateError.Error.Details)
	}

	capture := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/probe-config/capture",
		`{"ring_mib":1,"warn_percent":99,"degrade_percent":2}`,
		"capture-invalid",
		"1",
	))
	captureError := requireSettingsErrorCode(t, capture, http.StatusUnprocessableEntity, "invalid_settings")
	if captureError.Error.Details == nil || captureError.Error.Details.Category != settings.CategoryCapture || captureError.Error.Details.Field != "ring_mib" {
		t.Fatalf("capture details = %+v, want first canonical field ring_mib", captureError.Error.Details)
	}

	normalization := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/probe-config/normalization",
		`{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":true,"tls_max_blocks":257}}`,
		"normalization-invalid",
		"1",
	))
	normalizationError := requireSettingsErrorCode(t, normalization, http.StatusUnprocessableEntity, "invalid_settings")
	if normalizationError.Error.Details == nil || normalizationError.Error.Details.Category != settings.CategoryNormalization || normalizationError.Error.Details.Field != "ndpi.tls_max_blocks" {
		t.Fatalf("normalization details = %+v, want ndpi.tls_max_blocks", normalizationError.Error.Details)
	}

	unknownNested := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/probe-config/normalization",
		`{"ndpi":{"ja3s_fingerprint_enabled":true,"ja4c_fingerprint_enabled":true,"tls_max_blocks":0,"extra":true}}`,
		"normalization-extra",
		"1",
	))
	requireSettingsErrorCode(t, unknownNested, http.StatusBadRequest, "invalid_request")

	baseBody := `{"max_active_sets":64}`
	atLimit := baseBody + strings.Repeat(" ", maxSettingsBody-len(baseBody))
	tooLarge := baseBody + strings.Repeat(" ", maxSettingsBody-len(baseBody)+1)
	if len(atLimit) != maxSettingsBody || len(tooLarge) != maxSettingsBody+1 {
		t.Fatalf("constructed body lengths = %d/%d", len(atLimit), len(tooLarge))
	}
	tooLargeResponse := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/filters", tooLarge, "too-large", "1"))
	requireSettingsErrorCode(t, tooLargeResponse, http.StatusBadRequest, "invalid_request")
	if !strings.Contains(tooLargeResponse.Body.String(), "65536") {
		t.Fatalf("oversized-body error did not identify the 64 KiB limit: %s", tooLargeResponse.Body.String())
	}
	atLimitResponse := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/filters", atLimit, "at-limit", "2"))
	if atLimitResponse.Code != http.StatusAccepted {
		t.Fatalf("64 KiB exact body status = %d body=%s", atLimitResponse.Code, atLimitResponse.Body.String())
	}
}

func TestFilterErrorDetailsRuleIndexZero(t *testing.T) {
	server, _ := testServer()
	request := filterRequest([]byte(`{"rules":[{"protocols":["udp"],"dst_cidrs":["not-a-cidr"]}]}`), "filter-zero-rule")
	response := serveSettingsRequest(server, request)
	envelope := requireSettingsErrorCode(t, response, http.StatusUnprocessableEntity, "invalid_filter")
	if envelope.Error.Details == nil || envelope.Error.Details.RuleIndex != 0 || envelope.Error.Details.Field != "dst_cidrs" {
		t.Fatalf("filter details = %+v, want rule_index=0 field=dst_cidrs", envelope.Error.Details)
	}
	var raw map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode filter error: %v", err)
	}
	details, ok := raw["error"].(map[string]any)["details"].(map[string]any)
	if !ok {
		t.Fatalf("filter error details missing: %s", response.Body.String())
	}
	if _, exists := details["rule_index"]; !exists {
		t.Fatalf("rule_index=0 must be serialized explicitly: %s", response.Body.String())
	}
	if _, exists := details["category"]; exists {
		t.Fatalf("filter details must not carry category: %s", response.Body.String())
	}
}

func TestSettingsSentinelAndGenericErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
		wantDetail bool
	}{
		{
			name: "input error",
			err: &settings.InputError{
				Status:   http.StatusUnprocessableEntity,
				Code:     "invalid_settings",
				Message:  "ring_mib is invalid",
				Category: settings.CategoryCapture,
				Field:    "ring_mib",
			},
			wantStatus: http.StatusUnprocessableEntity,
			wantCode:   "invalid_settings",
			wantDetail: true,
		},
		{name: "store unavailable", err: settings.ErrStoreUnavailable, wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "wrapped store unavailable", err: fmt.Errorf("outer: %w", settings.ErrStoreUnavailable), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "store uninitialized", err: settings.ErrStoreUninitialized, wantStatus: http.StatusConflict, wantCode: "settings_store_uninitialized"},
		{name: "idempotency conflict", err: settings.ErrIdempotencyConflict, wantStatus: http.StatusConflict, wantCode: "idempotency_conflict"},
		{name: "precondition failed", err: settings.ErrPreconditionFailed, wantStatus: http.StatusPreconditionFailed, wantCode: "precondition_failed"},
		{name: "operation not found", err: settings.ErrOperationNotFound, wantStatus: http.StatusNotFound, wantCode: "settings_operation_not_found"},
		{name: "connectivity unavailable", err: settings.ErrConnectivityUnavailable, wantStatus: http.StatusServiceUnavailable, wantCode: "connectivity_test_unavailable"},
		{name: "invalid request", err: settings.ErrInvalidRequest, wantStatus: http.StatusBadRequest, wantCode: "invalid_request"},
		{name: "generic internal", err: errors.New("dial secret-dsn failed with response body hidden-payload"), wantStatus: http.StatusInternalServerError, wantCode: "internal_error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := &settingsStubService{
				snapshotFn: func(context.Context) (settings.SettingsSnapshot, error) {
					return settings.SettingsSnapshot{}, tc.err
				},
			}
			server, _ := testServer()
			server.ConfigureSettings(service, nil)
			response := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
			envelope := requireSettingsErrorCode(t, response, tc.wantStatus, tc.wantCode)
			if tc.wantDetail {
				if envelope.Error.Details == nil || envelope.Error.Details.Category != settings.CategoryCapture || envelope.Error.Details.Field != "ring_mib" {
					t.Fatalf("details = %+v", envelope.Error.Details)
				}
			} else if envelope.Error.Details != nil || strings.Contains(response.Body.String(), `"details"`) {
				t.Fatalf("unexpected details in error response: %s", response.Body.String())
			}
			if tc.wantStatus == http.StatusInternalServerError {
				for _, forbidden := range []string{"secret-dsn", "hidden-payload", "dial"} {
					if strings.Contains(response.Body.String(), forbidden) {
						t.Fatalf("500 response leaked %q: %s", forbidden, response.Body.String())
					}
				}
			}
		})
	}
}

func TestSettingsNilServiceFailsClosed(t *testing.T) {
	server, _ := testServer()

	cases := []struct {
		name       string
		request    *http.Request
		wantStatus int
		wantCode   string
	}{
		{name: "snapshot", request: settingsAPIRequest(http.MethodGet, "/v1/settings", ""), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "summary", request: settingsAPIRequest(http.MethodGet, "/v1/settings/summary", ""), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "operation", request: settingsAPIRequest(http.MethodGet, "/v1/settings/operations/op-1", ""), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "platform write", request: settingsWriteRequest("/v1/settings/platform", `{"kafka_brokers":["10.0.0.1"]}`, "nil-platform", "1"), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "probe write", request: settingsWriteRequest("/v1/settings/probe-config/filters", `{"max_active_sets":8}`, "nil-filter", "1"), wantStatus: http.StatusServiceUnavailable, wantCode: "settings_store_unavailable"},
		{name: "connectivity", request: settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.0.0.1"]}`), wantStatus: http.StatusServiceUnavailable, wantCode: "connectivity_test_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireSettingsErrorCode(t, serveSettingsRequest(server, tc.request), tc.wantStatus, tc.wantCode)
		})
	}
}

func TestSettingsEndToEndWritesPollingAndUninitialized(t *testing.T) {
	applyCalls := 0
	hooks := workingSettingsHooks()
	hooks.ApplyPlatformFunc = func(_ context.Context, brokers []string) error {
		applyCalls++
		if len(brokers) != 1 || brokers[0] != "10.0.0.1:9092" {
			return fmt.Errorf("unexpected normalized brokers: %v", brokers)
		}
		return nil
	}
	absLatency := 3.0
	service := newReadySettingsService(t, hooks, settingsTesterFunc(func(_ context.Context, endpoints []string) []settings.EndpointConnectivityResult {
		results := make([]settings.EndpointConnectivityResult, len(endpoints))
		for index, endpoint := range endpoints {
			results[index] = settings.EndpointConnectivityResult{Endpoint: endpoint, State: settings.ConnectivityReachable, LatencyMS: &absLatency}
		}
		return results
	}))
	server, _ := testServer()
	server.ConfigureSettings(service, nil)

	initialResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	if initialResponse.Code != http.StatusOK {
		t.Fatalf("initial snapshot status = %d body=%s", initialResponse.Code, initialResponse.Body.String())
	}
	var initial settings.SettingsSnapshot
	if err := json.Unmarshal(initialResponse.Body.Bytes(), &initial); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if initial.Store.State != settings.StoreReady || initial.Store.SchemaVersion == nil || *initial.Store.SchemaVersion != 1 {
		t.Fatalf("initial store = %+v", initial.Store)
	}
	if initial.Platform.DefaultPort != settings.DefaultKafkaPort {
		t.Fatalf("platform.default_port = %d, want %d", initial.Platform.DefaultPort, settings.DefaultKafkaPort)
	}
	if initial.Capture.Desired == nil || *initial.Capture.Desired != (settings.CaptureSettings{RingMiB: 128, WarnPercent: 80, DegradePercent: 90}) {
		t.Fatalf("initial capture desired = %+v", initial.Capture.Desired)
	}
	if initial.Summary.ApplyState != settings.ApplyApplied || initial.SystemInfo.Bootstrap.EffectiveSettings.Capture == nil {
		t.Fatalf("initial summary/bootstrap = %+v / %+v", initial.Summary, initial.SystemInfo.Bootstrap)
	}

	captureBody := `{"ring_mib":256,"warn_percent":80,"degrade_percent":90}`
	captureRequest := settingsWriteRequest("/v1/settings/probe-config/capture", captureBody, "capture-restart-1", "1")
	captureResponse := serveSettingsRequest(server, captureRequest)
	if captureResponse.Code != http.StatusAccepted {
		t.Fatalf("capture update status = %d body=%s", captureResponse.Code, captureResponse.Body.String())
	}
	var operation settings.SettingsApplyOperation
	if err := json.Unmarshal(captureResponse.Body.Bytes(), &operation); err != nil {
		t.Fatalf("decode capture operation: %v", err)
	}
	if operation.OperationID == "" || operation.State != settings.OperationAwaitingRestart || !operation.RequiresRestart || operation.DesiredRevision != 2 {
		t.Fatalf("capture operation = %+v", operation)
	}
	if len(operation.ChangedFields) != 1 || operation.ChangedFields[0] != "ring_mib" {
		t.Fatalf("capture changed_fields = %v, want [ring_mib]", operation.ChangedFields)
	}
	wantLocation := "/v1/settings/operations/" + operation.OperationID
	if got := captureResponse.Header().Get("Location"); got != wantLocation {
		t.Fatalf("Location = %q, want %q", got, wantLocation)
	}
	var operationPayload map[string]any
	if err := json.Unmarshal(captureResponse.Body.Bytes(), &operationPayload); err != nil {
		t.Fatalf("decode raw operation: %v", err)
	}
	for _, field := range openapiRequiredFields(t, "SettingsApplyOperation") {
		if _, exists := operationPayload[field]; !exists {
			t.Fatalf("SettingsApplyOperation is missing required field %q: %s", field, captureResponse.Body.String())
		}
	}

	pollResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, wantLocation, ""))
	if pollResponse.Code != http.StatusOK {
		t.Fatalf("operation poll status = %d body=%s", pollResponse.Code, pollResponse.Body.String())
	}
	var polled settings.SettingsApplyOperation
	if err := json.Unmarshal(pollResponse.Body.Bytes(), &polled); err != nil {
		t.Fatalf("decode polled operation: %v", err)
	}
	if polled.OperationID != operation.OperationID || polled.State != settings.OperationAwaitingRestart {
		t.Fatalf("polled operation = %+v", polled)
	}

	restartSnapshotResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	var restartSnapshot settings.SettingsSnapshot
	if err := json.Unmarshal(restartSnapshotResponse.Body.Bytes(), &restartSnapshot); err != nil {
		t.Fatalf("decode restart snapshot: %v", err)
	}
	if restartSnapshot.Capture.Desired == nil || restartSnapshot.Capture.Applied == nil {
		t.Fatal("capture desired/applied missing after restart-pending write")
	}
	if restartSnapshot.Capture.Desired.RingMiB != 256 || restartSnapshot.Capture.Applied.RingMiB != 128 {
		t.Fatalf("capture desired/applied ring = %d/%d, want 256/128", restartSnapshot.Capture.Desired.RingMiB, restartSnapshot.Capture.Applied.RingMiB)
	}
	if len(restartSnapshot.Capture.FieldStates) != 3 || restartSnapshot.Capture.FieldStates[0].ApplyState != settings.ApplyPending {
		t.Fatalf("capture field states = %+v", restartSnapshot.Capture.FieldStates)
	}
	if len(restartSnapshot.Summary.PendingSections) != 1 || restartSnapshot.Summary.PendingSections[0] != settings.CategoryCapture || len(restartSnapshot.Summary.PendingRestartSections) != 1 {
		t.Fatalf("restart summary = %+v", restartSnapshot.Summary)
	}

	replayResponse := serveSettingsRequest(server, settingsWriteRequest("/v1/settings/probe-config/capture", captureBody, "capture-restart-1", "1"))
	if replayResponse.Code != http.StatusAccepted {
		t.Fatalf("idempotent replay status = %d body=%s", replayResponse.Code, replayResponse.Body.String())
	}
	if replayResponse.Header().Get("Location") != wantLocation {
		t.Fatalf("replay Location = %q, want %q", replayResponse.Header().Get("Location"), wantLocation)
	}
	var replayed settings.SettingsApplyOperation
	if err := json.Unmarshal(replayResponse.Body.Bytes(), &replayed); err != nil {
		t.Fatalf("decode replayed operation: %v", err)
	}
	if replayed.OperationID != operation.OperationID {
		t.Fatalf("replayed operation = %+v, want id %q", replayed, operation.OperationID)
	}

	conflict := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/probe-config/capture",
		`{"ring_mib":257,"warn_percent":80,"degrade_percent":90}`,
		"capture-restart-1",
		"1",
	))
	requireSettingsErrorCode(t, conflict, http.StatusConflict, "idempotency_conflict")

	stale := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/probe-config/capture",
		`{"ring_mib":257,"warn_percent":80,"degrade_percent":90}`,
		"capture-stale",
		"1",
	))
	requireSettingsErrorCode(t, stale, http.StatusPreconditionFailed, "precondition_failed")

	platformResponse := serveSettingsRequest(server, settingsWriteRequest(
		"/v1/settings/platform",
		`{"kafka_brokers":["10.0.0.1"]}`,
		"platform-bare-ip",
		"1",
	))
	if platformResponse.Code != http.StatusAccepted {
		t.Fatalf("platform update status = %d body=%s", platformResponse.Code, platformResponse.Body.String())
	}
	var platformOperation settings.SettingsApplyOperation
	if err := json.Unmarshal(platformResponse.Body.Bytes(), &platformOperation); err != nil {
		t.Fatalf("decode platform operation: %v", err)
	}
	if platformOperation.State != settings.OperationApplied || platformOperation.RequiresRestart || applyCalls != 1 {
		t.Fatalf("platform operation = %+v applyCalls=%d", platformOperation, applyCalls)
	}
	afterPlatformResponse := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	var afterPlatform settings.SettingsSnapshot
	if err := json.Unmarshal(afterPlatformResponse.Body.Bytes(), &afterPlatform); err != nil {
		t.Fatalf("decode snapshot after platform write: %v", err)
	}
	if afterPlatform.Platform.Desired == nil || afterPlatform.Platform.Desired.KafkaBrokers[0] != "10.0.0.1:9092" || afterPlatform.Platform.Applied == nil || afterPlatform.Platform.Applied.KafkaBrokers[0] != "10.0.0.1:9092" {
		t.Fatalf("platform values after write = %+v", afterPlatform.Platform)
	}

	connectivity := serveSettingsRequest(server, settingsAPIRequest(http.MethodPost, "/v1/settings/platform/connectivity-test", `{"kafka_brokers":["10.0.0.2"]}`))
	if connectivity.Code != http.StatusOK {
		t.Fatalf("connectivity status = %d body=%s", connectivity.Code, connectivity.Body.String())
	}
	var connectivityResult settings.PlatformConnectivityTestResult
	if err := json.Unmarshal(connectivity.Body.Bytes(), &connectivityResult); err != nil {
		t.Fatalf("decode connectivity result: %v", err)
	}
	if connectivityResult.State != settings.ConnectivityReachable || len(connectivityResult.Results) != 1 || connectivityResult.Results[0].Endpoint != "10.0.0.1:9092" {
		t.Fatalf("connectivity result = %+v", connectivityResult)
	}

	t.Run("uninitialized store read and write contract", func(t *testing.T) {
		uninitializedServer, _ := testServer()
		uninitializedServer.ConfigureSettings(newUninitializedSettingsService(t), nil)

		getResponse := serveSettingsRequest(uninitializedServer, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
		if getResponse.Code != http.StatusOK {
			t.Fatalf("uninitialized snapshot status = %d body=%s", getResponse.Code, getResponse.Body.String())
		}
		var snapshot settings.SettingsSnapshot
		if err := json.Unmarshal(getResponse.Body.Bytes(), &snapshot); err != nil {
			t.Fatalf("decode uninitialized snapshot: %v", err)
		}
		if snapshot.Store.State != settings.StoreUninitialized || snapshot.Capture.Desired != nil || snapshot.Capture.DesiredRevision != nil {
			t.Fatalf("uninitialized snapshot = %+v", snapshot)
		}
		if len(snapshot.Capture.FieldStates) != 3 || snapshot.Capture.FieldStates[0].ApplyState != settings.ApplyUnknown {
			t.Fatalf("uninitialized capture field states = %+v", snapshot.Capture.FieldStates)
		}
		if snapshot.SystemInfo.Bootstrap.EffectiveSettings.Capture == nil {
			t.Fatal("bootstrap effective settings must remain available when the store is uninitialized")
		}

		summaryResponse := serveSettingsRequest(uninitializedServer, settingsAPIRequest(http.MethodGet, "/v1/settings/summary", ""))
		if summaryResponse.Code != http.StatusOK {
			t.Fatalf("uninitialized summary status = %d body=%s", summaryResponse.Code, summaryResponse.Body.String())
		}
		var summary settings.SettingsSummary
		if err := json.Unmarshal(summaryResponse.Body.Bytes(), &summary); err != nil {
			t.Fatalf("decode uninitialized summary: %v", err)
		}
		if summary.StoreState != settings.StoreUninitialized || summary.ApplyState != settings.ApplyUnknown {
			t.Fatalf("uninitialized summary = %+v", summary)
		}

		writeResponse := serveSettingsRequest(uninitializedServer, settingsWriteRequest(
			"/v1/settings/probe-config/filters",
			`{"max_active_sets":8}`,
			"uninitialized-write",
			"1",
		))
		requireSettingsErrorCode(t, writeResponse, http.StatusConflict, "settings_store_uninitialized")

		operationResponse := serveSettingsRequest(uninitializedServer, settingsAPIRequest(http.MethodGet, "/v1/settings/operations/op-missing", ""))
		requireSettingsErrorCode(t, operationResponse, http.StatusNotFound, "settings_operation_not_found")
	})
}

func TestPlatformIPOnlyPutSavesWithoutRevisionOrApplyState(t *testing.T) {
	service := newReadySettingsService(t, workingSettingsHooks(), settingsTesterFunc(func(context.Context, []string) []settings.EndpointConnectivityResult { return nil }))
	var audited []settings.PlatformIPAuditEvent
	service.SetPlatformIPAuditSink(func(_ context.Context, event settings.PlatformIPAuditEvent) error {
		audited = append(audited, event)
		return nil
	})
	server, _ := testServer()
	server.ConfigureSettings(service, nil)

	request := settingsAPIRequest(http.MethodPut, "/v1/settings/platform", `{"platform_ip":"2001:DB8::1"}`)
	response := serveSettingsRequest(server, request)
	if response.Code != http.StatusOK {
		t.Fatalf("platform IP PUT status = %d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["platform_ip"] != "2001:db8::1" {
		t.Fatalf("platform IP response = %+v", payload)
	}
	if len(audited) != 2 || audited[0].Phase != settings.PlatformIPAuditIntent || audited[1].Phase != settings.PlatformIPAuditResult || audited[1].NewIP != "2001:db8::1" || audited[1].OldIP != "" {
		t.Fatalf("audit changes = %+v", audited)
	}

	snapshot := serveSettingsRequest(server, settingsAPIRequest(http.MethodGet, "/v1/settings", ""))
	if snapshot.Code != http.StatusOK {
		t.Fatalf("settings snapshot status = %d", snapshot.Code)
	}
	var snapshotPayload struct {
		Platform struct {
			PlatformIP          *string `json:"platform_ip"`
			PlatformIPUpdatedAt *string `json:"platform_ip_updated_at"`
			DesiredRevision     *int64  `json:"desired_revision"`
		} `json:"platform"`
	}
	if err := json.Unmarshal(snapshot.Body.Bytes(), &snapshotPayload); err != nil {
		t.Fatal(err)
	}
	if snapshotPayload.Platform.PlatformIP == nil || *snapshotPayload.Platform.PlatformIP != "2001:db8::1" || snapshotPayload.Platform.PlatformIPUpdatedAt == nil {
		t.Fatalf("saved platform IP = %+v", snapshotPayload.Platform)
	}
	if snapshotPayload.Platform.DesiredRevision == nil || *snapshotPayload.Platform.DesiredRevision != 1 {
		t.Fatalf("platform IP-only save must not bump the revision: %+v", snapshotPayload.Platform)
	}

	invalid := serveSettingsRequest(server, settingsAPIRequest(http.MethodPut, "/v1/settings/platform", `{"platform_ip":"platform.example"}`))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid platform IP status = %d body=%s", invalid.Code, invalid.Body.String())
	}
	envelope := decodeSettingsError(t, invalid)
	if envelope.Error.Code != "invalid_platform_ip" {
		t.Fatalf("invalid platform IP code = %q", envelope.Error.Code)
	}

	mixed := serveSettingsRequest(server, settingsAPIRequest(http.MethodPut, "/v1/settings/platform", `{"platform_ip":"10.0.0.5","kafka_brokers":["10.0.0.5:9092"]}`))
	if mixed.Code != http.StatusBadRequest {
		t.Fatalf("mixed platform IP body status = %d body=%s", mixed.Code, mixed.Body.String())
	}
}

func TestPlatformIPAuditFailureReturns503AndLeavesValueUnchanged(t *testing.T) {
	service := newReadySettingsService(t, workingSettingsHooks(), settingsTesterFunc(func(context.Context, []string) []settings.EndpointConnectivityResult { return nil }))
	service.SetPlatformIPAuditSink(func(context.Context, settings.PlatformIPAuditEvent) error {
		return settings.ErrPlatformIPAuditUnavailable
	})
	server, _ := testServer()
	server.ConfigureSettings(service, nil)
	response := serveSettingsRequest(server, settingsAPIRequest(http.MethodPut, "/v1/settings/platform", `{"platform_ip":"10.0.0.5"}`))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure status = %d body=%s", response.Code, response.Body.String())
	}
	envelope := decodeSettingsError(t, response)
	if envelope.Error.Code != "settings_audit_unavailable" {
		t.Fatalf("audit failure code = %q", envelope.Error.Code)
	}
	if _, err := service.SavedPlatformIP(context.Background()); !errors.Is(err, settings.ErrPlatformIPNotConfigured) {
		t.Fatalf("audit failure saved a value: %v", err)
	}
}

func TestPlatformIPBusyAndIndeterminateErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		code    string
		details bool
	}{
		{name: "busy", err: settings.ErrPlatformIPBusy, status: http.StatusConflict, code: "settings_platform_ip_busy"},
		{name: "indeterminate", err: &settings.PlatformIPAuditIncompleteError{Reconcile: "inspect file"}, status: http.StatusServiceUnavailable, code: "settings_platform_ip_audit_incomplete", details: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &settingsStubService{
				savePlatformIPFn: func(context.Context, settings.Principal, string) (settings.PlatformIPChange, error) {
					return settings.PlatformIPChange{}, tc.err
				},
			}
			server, _ := testServer()
			server.ConfigureSettings(service, nil)
			response := serveSettingsRequest(server, settingsAPIRequest(http.MethodPut, "/v1/settings/platform", `{"platform_ip":"10.0.0.5"}`))
			if response.Code != tc.status {
				t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
			}
			envelope := decodeSettingsError(t, response)
			if envelope.Error.Code != tc.code {
				t.Fatalf("code = %q", envelope.Error.Code)
			}
			if tc.details {
				if envelope.Error.Details == nil || !envelope.Error.Details.Indeterminate || envelope.Error.Details.Reconcile == "" {
					t.Fatalf("details = %+v", envelope.Error.Details)
				}
			}
		})
	}
}
