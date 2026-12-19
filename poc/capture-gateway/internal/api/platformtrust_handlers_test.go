package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
)

type platformTrustStub struct {
	probeFn  func(ctx context.Context, rawIP string, port int, actor, requestID string) (platformtrust.SanitizedProbe, error)
	bindFn   func(ctx context.Context, probeID, platformIP, savedPlatformIP, actor, requestID string) (platformtrust.Status, error)
	revokeFn func(ctx context.Context, actor, requestID string) error
	saveIPFn func(ctx context.Context, actor, platformIP string) error
}

func (s *platformTrustStub) Probe(ctx context.Context, rawIP string, port int, actor, requestID string) (platformtrust.SanitizedProbe, error) {
	return s.probeFn(ctx, rawIP, port, actor, requestID)
}

func (s *platformTrustStub) Bind(ctx context.Context, probeID, platformIP, savedPlatformIP, actor, requestID string) (platformtrust.Status, error) {
	return s.bindFn(ctx, probeID, platformIP, savedPlatformIP, actor, requestID)
}

func (s *platformTrustStub) Revoke(ctx context.Context, actor, requestID string) error {
	return s.revokeFn(ctx, actor, requestID)
}

func (s *platformTrustStub) SaveSettingsIP(ctx context.Context, actor, platformIP string) error {
	if s.saveIPFn == nil {
		return nil
	}
	return s.saveIPFn(ctx, actor, platformIP)
}

func platformTrustServer(t *testing.T, stub *platformTrustStub) *Server {
	t.Helper()
	server := New(nil, "test-token")
	server.ConfigureSettings(&settingsStubService{
		snapshotFn: func(context.Context) (settings.SettingsSnapshot, error) {
			saved := "172.16.196.77"
			return settings.SettingsSnapshot{
				Platform: settings.PlatformSettingsState{
					SavedPlatformIP: &saved,
					CategoryState: settings.CategoryState[settings.PlatformSettings]{
						Desired: &settings.PlatformSettings{KafkaBrokers: []string{"172.16.196.77:9094"}},
					},
				},
			}, nil
		},
	}, nil)
	server.ConfigurePlatformTrust(stub)
	return server
}

func platformTrustRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	return request
}

func TestPlatformTrustProbeEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	stub := &platformTrustStub{
		probeFn: func(_ context.Context, rawIP string, port int, actor, requestID string) (platformtrust.SanitizedProbe, error) {
			if rawIP != "172.16.196.77" || port != 0 || actor == "" {
				t.Fatalf("probe args = %q %d %q", rawIP, port, actor)
			}
			return platformtrust.SanitizedProbe{
				ProbeID: "probe-1", PlatformIP: rawIP, Port: port,
				LeafSHA256: "a", SPKISHA256: "b", NotBefore: now, NotAfter: now.Add(time.Hour),
			}, nil
		},
	}
	server := platformTrustServer(t, stub)
	response := httptestRecorder(server, platformTrustRequest(http.MethodPost, "/v1/settings/platform/trust/probe", `{"platform_ip":"172.16.196.77","port":9094}`))
	if response.Code != http.StatusOK {
		t.Fatalf("probe status = %d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload["probe_id"] != "probe-1" || payload["leaf_der_sha256"] != "a" {
		t.Fatalf("payload = %v", payload)
	}
}

func TestPlatformTrustBindRejectsClientSuppliedPin(t *testing.T) {
	bindCalled := false
	stub := &platformTrustStub{
		bindFn: func(context.Context, string, string, string, string, string) (platformtrust.Status, error) {
			bindCalled = true
			return platformtrust.Status{}, nil
		},
	}
	server := platformTrustServer(t, stub)
	for _, body := range []string{
		`{"probe_id":"probe-1","platform_ip":"172.16.196.77","leaf_sha256":"attacker"}`,
		`{"probe_id":"probe-1","platform_ip":"172.16.196.77","leaf_der_sha256":"attacker"}`,
		`{"probe_id":"probe-1","platform_ip":"172.16.196.77","spki_sha256":"attacker"}`,
		`{"probe_id":"probe-1","platform_ip":"172.16.196.77","skip_verification":true}`,
	} {
		response := httptestRecorder(server, platformTrustRequest(http.MethodPost, "/v1/settings/platform/trust/bind", body))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("client-supplied pin body %s status = %d", body, response.Code)
		}
	}
	if bindCalled {
		t.Fatal("bind service was called for a client-supplied pin")
	}
}

func TestPlatformTrustBindAndRevokeOutcomes(t *testing.T) {
	stub := &platformTrustStub{
		bindFn: func(context.Context, string, string, string, string, string) (platformtrust.Status, error) {
			return platformtrust.Status{PlatformIP: "172.16.196.77"}, nil
		},
		revokeFn: func(context.Context, string, string) error { return nil },
	}
	server := platformTrustServer(t, stub)
	bind := httptestRecorder(server, platformTrustRequest(http.MethodPost, "/v1/settings/platform/trust/bind", `{"probe_id":"probe-1","platform_ip":"172.16.196.77"}`))
	if bind.Code != http.StatusAccepted {
		t.Fatalf("bind status = %d body=%s", bind.Code, bind.Body.String())
	}
	var accepted platformTrustAccepted
	if err := json.Unmarshal(bind.Body.Bytes(), &accepted); err != nil || accepted.State != platformTrustPendingApply {
		t.Fatalf("bind payload = %s err=%v", bind.Body.String(), err)
	}
	revoke := httptestRecorder(server, platformTrustRequest(http.MethodDelete, "/v1/settings/platform/trust", ""))
	if revoke.Code != http.StatusAccepted {
		t.Fatalf("revoke status = %d", revoke.Code)
	}

	for _, testCase := range []struct {
		err    error
		status int
		code   string
	}{
		{platformtrust.ErrProbeNotFound, http.StatusNotFound, "platform_trust_probe_not_found"},
		{platformtrust.ErrProbeMismatch, http.StatusConflict, "platform_trust_probe_mismatch"},
		{platformtrust.ErrIntentRejected, http.StatusServiceUnavailable, "platform_trust_intent_rejected"},
		{errInvalidPlatformIP{}, http.StatusUnprocessableEntity, "invalid_platform_ip"},
	} {
		failing := &platformTrustStub{
			bindFn: func(context.Context, string, string, string, string, string) (platformtrust.Status, error) {
				return platformtrust.Status{}, testCase.err
			},
		}
		response := httptestRecorder(platformTrustServer(t, failing), platformTrustRequest(http.MethodPost, "/v1/settings/platform/trust/bind", `{"probe_id":"probe-1","platform_ip":"172.16.196.77"}`))
		if response.Code != testCase.status {
			t.Fatalf("error %v status = %d body=%s", testCase.err, response.Code, response.Body.String())
		}
		var envelope errorEnvelope
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || envelope.Error.Code != testCase.code {
			t.Fatalf("error code = %q err=%v", envelope.Error.Code, err)
		}
	}
}

func TestPlatformTrustEndpointsRequireAuth(t *testing.T) {
	server := platformTrustServer(t, &platformTrustStub{
		probeFn: func(context.Context, string, int, string, string) (platformtrust.SanitizedProbe, error) {
			return platformtrust.SanitizedProbe{}, nil
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/v1/settings/platform/trust/probe", strings.NewReader(`{"platform_ip":"172.16.196.77"}`))
	response := httptestRecorder(server, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated probe status = %d", response.Code)
	}
}

type errInvalidPlatformIP struct{}

func (errInvalidPlatformIP) Error() string { return "platform_ip must be a literal IP address" }

func (errInvalidPlatformIP) Unwrap() error { return platformtrust.ErrInvalidPlatformIP }

func TestPlatformIPOnlyPutReturnsReadbackWithoutOperation(t *testing.T) {
	updateCalled := false
	saveCalled := false
	server := New(nil, "test-token")
	server.ConfigureConsole(&fakeConsole{})
	server.ConfigureSettings(&settingsStubService{
		snapshotFn: func(context.Context) (settings.SettingsSnapshot, error) {
			saved := "172.16.196.77"
			state := "set"
			return settings.SettingsSnapshot{
				Platform: settings.PlatformSettingsState{
					SavedPlatformIP:      &saved,
					SavedPlatformIPState: &state,
					CategoryState: settings.CategoryState[settings.PlatformSettings]{
						Desired: &settings.PlatformSettings{KafkaBrokers: []string{"172.16.196.77:9094"}},
					},
				},
			}, nil
		},
		updateFn: func(context.Context, settings.UpdateRequest) (settings.SettingsApplyOperation, error) {
			updateCalled = true
			return settings.SettingsApplyOperation{}, nil
		},
	}, nil)
	server.ConfigurePlatformTrust(&platformTrustStub{
		saveIPFn: func(_ context.Context, actor, platformIP string) error {
			saveCalled = true
			if platformIP != "172.16.196.77" {
				t.Fatalf("saved IP = %q", platformIP)
			}
			return nil
		},
	})
	request := httptest.NewRequest(http.MethodPut, "/v1/settings/platform", strings.NewReader(`{"platform_ip":"172.16.196.77"}`))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", "ip-only-1")
	request.Header.Set("If-Match", "1")
	request.Header.Set("X-Admin-Password", "policy-password")
	response := httptestRecorder(server, request)
	if response.Code != http.StatusOK {
		t.Fatalf("IP-only PUT status = %d body=%s", response.Code, response.Body.String())
	}
	if !saveCalled || updateCalled {
		t.Fatalf("saveCalled=%v updateCalled=%v", saveCalled, updateCalled)
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode readback: %v", err)
	}
	if payload["saved_platform_ip"] != "172.16.196.77" {
		t.Fatalf("readback = %v", payload)
	}
}

func TestPlatformIPPutValidatesBrokersBeforeSaving(t *testing.T) {
	saveCalled := false
	server := New(nil, "test-token")
	server.ConfigureConsole(&fakeConsole{})
	server.ConfigureSettings(&settingsStubService{
		snapshotFn: func(context.Context) (settings.SettingsSnapshot, error) {
			return settings.SettingsSnapshot{
				Platform: settings.PlatformSettingsState{
					CategoryState: settings.CategoryState[settings.PlatformSettings]{
						Desired: &settings.PlatformSettings{KafkaBrokers: []string{"172.16.196.77:9094"}},
					},
				},
			}, nil
		},
	}, nil)
	server.ConfigurePlatformTrust(&platformTrustStub{
		saveIPFn: func(context.Context, string, string) error {
			saveCalled = true
			return nil
		},
	})
	for index, body := range []string{
		`{"platform_ip":"172.16.196.77","kafka_brokers":"not-an-array"}`,
		`{"platform_ip":null}`,
		`{"platform_ip":"172.16.196.77","platform_ip":"172.16.196.78"}`,
	} {
		request := httptest.NewRequest(http.MethodPut, "/v1/settings/platform", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer test-token")
		request.Header.Set("Idempotency-Key", "bad-ip-body-"+string(rune('a'+index)))
		request.Header.Set("If-Match", "999")
		request.Header.Set("X-Admin-Password", "policy-password")
		response := httptestRecorder(server, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %s status = %d body=%s", body, response.Code, response.Body.String())
		}
	}
	if saveCalled {
		t.Fatal("platform_ip was saved from a mixed, null or duplicate key body")
	}
}
