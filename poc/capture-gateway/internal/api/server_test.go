package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
)

type fakeBackend struct {
	status  gateway.Status
	filters []gateway.FilterStatus
}

func (f *fakeBackend) Status() gateway.Status { return f.status }

func (f *fakeBackend) Capabilities() gateway.Capabilities { return gateway.Capabilities{} }

func (f *fakeBackend) DesiredConfig() config.DesiredConfig { return config.DesiredConfig{} }

func (f *fakeBackend) Metrics() gateway.MetricsView {
	return gateway.MetricsView{Snapshot: metrics.Snapshot{SchemaVersion: 1, CaptureContinuity: "UNKNOWN"}}
}

func (f *fakeBackend) ApplyFilter(_ context.Context, id string, spec filter.Spec) (gateway.FilterStatus, error) {
	compiled, err := filter.Compile(spec)
	if err != nil {
		return gateway.FilterStatus{}, err
	}
	status := gateway.FilterStatus{
		ID:        id,
		Revision:  int64(len(f.filters) + 1),
		Version:   compiled.Version,
		Hash:      compiled.Hash,
		Interface: compiled.Interface,
		Rules:     compiled.Rules,
		UpdatedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
	}
	f.filters = append(f.filters, status)
	return status, nil
}

func (f *fakeBackend) ListFilters() []gateway.FilterStatus { return f.filters }

func testServer() (*Server, *fakeBackend) {
	backend := &fakeBackend{status: gateway.Status{SchemaVersion: 1, State: gateway.StateDisabled, Ready: true}}
	return New(backend, "test-token"), backend
}

func TestHealthDoesNotRequireAuthAndV1Does(t *testing.T) {
	server, _ := testServer()
	health := httptest.NewRecorder()
	server.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d", health.Code)
	}

	unauthorized := httptest.NewRecorder()
	server.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/v1/capture", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", unauthorized.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/v1/capture", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	authorized := httptest.NewRecorder()
	server.ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK {
		t.Fatalf("authorized status = %d body=%s", authorized.Code, authorized.Body.String())
	}
}

func TestFilterPutIdempotencyAndUnknownFieldRejection(t *testing.T) {
	server, backend := testServer()
	body := []byte(`{"interface":"eth0","rules":[{"protocols":["tcp"],"dst_ports":["443"],"dst_cidrs":["192.0.2.10/32"]}]}`)
	request := filterRequest(body, "key-1")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("first put status = %d body=%s", response.Code, response.Body.String())
	}
	if len(backend.filters) != 1 || backend.filters[0].Hash == "" {
		t.Fatalf("filter was not applied: %+v", backend.filters)
	}

	replay := filterRequest(body, "key-1")
	replayResponse := httptest.NewRecorder()
	server.ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusOK || replayResponse.Body.String() != response.Body.String() {
		t.Fatalf("idempotent replay = %d %s", replayResponse.Code, replayResponse.Body.String())
	}

	conflict := filterRequest([]byte(`{"rules":[{"protocols":["udp"]}]}`), "key-1")
	conflictResponse := httptest.NewRecorder()
	server.ServeHTTP(conflictResponse, conflict)
	if conflictResponse.Code != http.StatusConflict {
		t.Fatalf("idempotency conflict status = %d body=%s", conflictResponse.Code, conflictResponse.Body.String())
	}

	missingKey := httptest.NewRequest(http.MethodPut, "/v1/filters/raw", bytes.NewReader(body))
	missingKey.Header.Set("Authorization", "Bearer test-token")
	missingResponse := httptest.NewRecorder()
	server.ServeHTTP(missingResponse, missingKey)
	if missingResponse.Code != http.StatusBadRequest {
		t.Fatalf("missing key status = %d", missingResponse.Code)
	}

	bpf := filterRequest([]byte(`{"rules":[{"protocols":["tcp"]}],"bpf":"tcp port 443"}`), "key-2")
	bpfResponse := httptest.NewRecorder()
	server.ServeHTTP(bpfResponse, bpf)
	if bpfResponse.Code != http.StatusBadRequest || !strings.Contains(bpfResponse.Body.String(), "invalid_json") {
		t.Fatalf("raw bpf response = %d %s", bpfResponse.Code, bpfResponse.Body.String())
	}
}

func TestUnsupportedRecordingsReturnExplicitError(t *testing.T) {
	server, _ := testServer()
	request := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(`{"filter":{"rules":[{"protocols":["tcp"]}]},"limits":{}}`))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", "record-1")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	if envelope.Error.Code != "recorder_unavailable" {
		t.Fatalf("error code = %q", envelope.Error.Code)
	}
}

func TestMetricsEndpointKeepsUnknownCountersNull(t *testing.T) {
	server, _ := testServer()
	request := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics status = %d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	capture, ok := payload["capture"].(map[string]any)
	if !ok {
		t.Fatalf("capture missing: %#v", payload)
	}
	if value, exists := capture["n_written"]; !exists || value != nil {
		t.Fatalf("n_written = %#v, want null", value)
	}
	if payload["capture_continuity"] != "UNKNOWN" {
		t.Fatalf("capture_continuity = %#v", payload["capture_continuity"])
	}
}

func TestRequestIDIsReusedByHandlerAndErrorBody(t *testing.T) {
	server, _ := testServer()
	for _, provided := range []string{"trace-123", ""} {
		request := httptest.NewRequest(http.MethodGet, "/v1/feeds/missing", nil)
		request.Header.Set("Authorization", "Bearer test-token")
		if provided != "" {
			request.Header.Set("X-Request-ID", provided)
		}
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("status = %d", response.Code)
		}
		headerID := response.Header().Get("X-Request-ID")
		if headerID == "" {
			t.Fatal("response request id is empty")
		}
		if provided != "" && headerID != provided {
			t.Fatalf("response request id = %q, want %q", headerID, provided)
		}
		var envelope errorEnvelope
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("decode error envelope: %v", err)
		}
		if envelope.Error.RequestID != headerID {
			t.Fatalf("body request id = %q, header = %q", envelope.Error.RequestID, headerID)
		}
	}
}

func TestFeedListAndSingleUseFeedIDContract(t *testing.T) {
	server, backend := testServer()
	backend.status.Feeds = []gateway.FeedStatus{{
		Snapshot:     feed.Snapshot{FeedID: "suricata", State: feed.StateReady, QueueCapacity: 4096},
		Engine:       "suricata",
		FanoutStatus: "frozen",
	}}
	for _, path := range []string{"/v1/feeds", "/v1/feeds/suricata"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer test-token")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", path, response.Code, response.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s decode: %v", path, err)
		}
		item := payload
		if path == "/v1/feeds" {
			items, ok := payload["items"].([]any)
			if !ok || len(items) != 1 {
				t.Fatalf("%s items = %#v", path, payload["items"])
			}
			item = items[0].(map[string]any)
		}
		if item["feed_id"] != "suricata" {
			t.Fatalf("%s feed_id = %#v", path, item["feed_id"])
		}
		if _, exists := item["id"]; exists {
			t.Fatalf("%s still emits legacy id: %#v", path, item)
		}
	}
}

func filterRequest(body []byte, key string) *http.Request {
	request := httptest.NewRequest(http.MethodPut, "/v1/filters/edge", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", key)
	request.Header.Set("Content-Type", "application/json")
	return request
}
