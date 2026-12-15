package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/logring"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
)

type fakeBackend struct {
	status       gateway.Status
	filters      []gateway.FilterStatus
	recordings   []gateway.RecordingStatus
	logs         []logring.Entry
	artifactPath string
	startCalls   int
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

func (f *fakeBackend) GetFilter(id string) (gateway.FilterStatus, bool) {
	for _, item := range f.filters {
		if item.ID == id {
			return item, true
		}
	}
	return gateway.FilterStatus{}, false
}

func (f *fakeBackend) GetFilterDetail(id string) (gateway.FilterStatus, filter.Spec, bool) {
	item, exists := f.GetFilter(id)
	if !exists {
		return gateway.FilterStatus{}, filter.Spec{}, false
	}
	return item, filter.Spec{Rules: []filter.Rule{{Protocols: []string{"udp"}}}}, true
}

func (f *fakeBackend) ListRecordings() []gateway.RecordingStatus { return f.recordings }

func (f *fakeBackend) StartRecording(_ context.Context, id string, _ *filter.Spec, limits recording.Limits) (gateway.RecordingStatus, error) {
	f.startCalls++
	if err := limits.Validate(); err != nil {
		return gateway.RecordingStatus{}, err
	}
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	status := gateway.RecordingStatus{ID: id, State: string(recording.StateActive), Revision: 1, UpdatedAt: &now}
	f.recordings = append(f.recordings, status)
	return status, nil
}

func (f *fakeBackend) StopRecording(id string) (gateway.RecordingStatus, error) {
	for index, item := range f.recordings {
		if item.ID != id {
			continue
		}
		updated := time.Date(2026, 12, 14, 0, 0, 30, 0, time.UTC)
		f.recordings[index].State = string(recording.StateCompleted)
		f.recordings[index].Revision = 2
		f.recordings[index].UpdatedAt = &updated
		f.recordings[index].Manifest = &recording.Manifest{
			RecordingID: id,
			Artifact:    id + ".pcapng",
			Format:      "pcapng",
			Bytes:       4096,
			Packets:     128,
			FirstPacket: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
			LastPacket:  time.Date(2026, 12, 14, 0, 0, 1, 0, time.UTC),
			Checksum:    recording.Checksum{Algorithm: "sha256", Value: strings.Repeat("a", 64)},
			Complete:    true,
		}
		return f.recordings[index], nil
	}
	return gateway.RecordingStatus{}, recording.ErrRecordingNotFound
}

func (f *fakeBackend) RecordingArtifact(id string) (string, string, bool) {
	for _, item := range f.recordings {
		if item.ID != id || item.Manifest == nil {
			continue
		}
		return f.artifactPath, item.Manifest.Checksum.Value, true
	}
	return "", "", false
}

func (f *fakeBackend) Logs(sinceSeq uint64, severity, component string, limit int) ([]logring.Entry, *uint64) {
	items := make([]logring.Entry, 0, limit)
	for _, entry := range f.logs {
		if entry.Seq <= sinceSeq {
			continue
		}
		if severity != "" && entry.Severity != severity {
			continue
		}
		if component != "" && entry.Component != component {
			continue
		}
		items = append(items, entry)
		if len(items) == limit {
			break
		}
	}
	if len(items) == 0 {
		return items, nil
	}
	next := items[len(items)-1].Seq
	return items, &next
}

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

func TestTriggeredRecordingStartAndStopSucceed(t *testing.T) {
	server, backend := testServer()
	startBody := `{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"triggered","trigger":"qa","duration_seconds":30,"ttl_seconds":60}}`
	request := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(startBody))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", "record-1")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("start status = %d body=%s", response.Code, response.Body.String())
	}
	var started gateway.RecordingStatus
	if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode recording status: %v", err)
	}
	if started.State != string(recording.StateActive) || started.ID == "" {
		t.Fatalf("started = %+v", started)
	}
	if backend.startCalls != 1 {
		t.Fatalf("backend start calls = %d, want 1", backend.startCalls)
	}

	stop := httptest.NewRequest(http.MethodPost, "/v1/recordings/"+started.ID+"/stop", nil)
	stop.Header.Set("Authorization", "Bearer test-token")
	stop.Header.Set("Idempotency-Key", "record-1-stop")
	stopResponse := httptest.NewRecorder()
	server.ServeHTTP(stopResponse, stop)
	if stopResponse.Code != http.StatusOK {
		t.Fatalf("stop status = %d body=%s", stopResponse.Code, stopResponse.Body.String())
	}
	var stopped gateway.RecordingStatus
	if err := json.Unmarshal(stopResponse.Body.Bytes(), &stopped); err != nil {
		t.Fatalf("decode stopped status: %v", err)
	}
	if stopped.State != string(recording.StateCompleted) || stopped.Manifest == nil || stopped.Manifest.Packets != 128 {
		t.Fatalf("stopped = %+v", stopped)
	}
	if len(backend.recordings) != 1 {
		t.Fatalf("backend recordings = %d, want 1", len(backend.recordings))
	}

	missing := httptest.NewRequest(http.MethodPost, "/v1/recordings/unknown/stop", nil)
	missing.Header.Set("Authorization", "Bearer test-token")
	missing.Header.Set("Idempotency-Key", "record-missing")
	missingResponse := httptest.NewRecorder()
	server.ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing stop status = %d", missingResponse.Code)
	}
}

func TestContinuousRecordingIsRejected(t *testing.T) {
	server, _ := testServer()
	body := `{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"continuous","trigger":"qa","duration_seconds":30,"ttl_seconds":60}}`
	request := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", "record-continuous")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("continuous status = %d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "continuous_not_supported") {
		t.Fatalf("continuous body = %s", response.Body.String())
	}
}

func TestRecordingStartRequiresTTLSeconds(t *testing.T) {
	server, backend := testServer()
	body := `{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"triggered","trigger":"qa","duration_seconds":30}}`
	request := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	request.Header.Set("Idempotency-Key", "record-missing-ttl")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing ttl status = %d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "invalid_recording") || !strings.Contains(response.Body.String(), "ttl_seconds") {
		t.Fatalf("missing ttl body = %s", response.Body.String())
	}
	if backend.startCalls != 0 || len(backend.recordings) != 0 {
		t.Fatalf("missing ttl called backend: start_calls=%d recordings=%d", backend.startCalls, len(backend.recordings))
	}
}

func TestGetFilterReturns200Or404(t *testing.T) {
	server, backend := testServer()
	backend.filters = append(backend.filters, gateway.FilterStatus{ID: "f1", Revision: 1, Version: filter.Version, Hash: "sha256:" + strings.Repeat("b", 64), Rules: 1, UpdatedAt: time.Now().UTC()})

	ok := httptest.NewRequest(http.MethodGet, "/v1/filters/f1", nil)
	ok.Header.Set("Authorization", "Bearer test-token")
	okResponse := httptest.NewRecorder()
	server.ServeHTTP(okResponse, ok)
	if okResponse.Code != http.StatusOK {
		t.Fatalf("get filter status = %d body=%s", okResponse.Code, okResponse.Body.String())
	}
	if !strings.Contains(okResponse.Body.String(), "\"f1\"") {
		t.Fatalf("get filter body = %s", okResponse.Body.String())
	}

	missing := httptest.NewRequest(http.MethodGet, "/v1/filters/nope", nil)
	missing.Header.Set("Authorization", "Bearer test-token")
	missingResponse := httptest.NewRecorder()
	server.ServeHTTP(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("missing filter status = %d body=%s", missingResponse.Code, missingResponse.Body.String())
	}
}

func TestDiagnosticLogsPageAndValidation(t *testing.T) {
	server, backend := testServer()
	backend.logs = append(backend.logs, logring.Entry{Seq: 1, Component: "capture", Severity: "INFO", Code: "STOPPED", Message: "capture gateway stopped", Timestamp: time.Now().UTC()})

	request := httptest.NewRequest(http.MethodGet, "/v1/logs?since_seq=0&limit=10", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("logs status = %d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "capture gateway stopped") {
		t.Fatalf("logs body = %s", response.Body.String())
	}

	bad := httptest.NewRequest(http.MethodGet, "/v1/logs?severity=LOUD", nil)
	bad.Header.Set("Authorization", "Bearer test-token")
	badResponse := httptest.NewRecorder()
	server.ServeHTTP(badResponse, bad)
	if badResponse.Code != http.StatusBadRequest {
		t.Fatalf("bad severity status = %d", badResponse.Code)
	}

	badLimit := httptest.NewRequest(http.MethodGet, "/v1/logs?limit=0", nil)
	badLimit.Header.Set("Authorization", "Bearer test-token")
	badLimitResponse := httptest.NewRecorder()
	server.ServeHTTP(badLimitResponse, badLimit)
	if badLimitResponse.Code != http.StatusBadRequest {
		t.Fatalf("bad limit status = %d", badLimitResponse.Code)
	}

	longComponent := strings.Repeat("c", 65)
	badComponent := httptest.NewRequest(http.MethodGet, "/v1/logs?component="+longComponent, nil)
	badComponent.Header.Set("Authorization", "Bearer test-token")
	badComponentResponse := httptest.NewRecorder()
	server.ServeHTTP(badComponentResponse, badComponent)
	if badComponentResponse.Code != http.StatusBadRequest || !strings.Contains(badComponentResponse.Body.String(), "invalid_component") {
		t.Fatalf("long component response = %d %s", badComponentResponse.Code, badComponentResponse.Body.String())
	}

	okComponent := httptest.NewRequest(http.MethodGet, "/v1/logs?component="+strings.Repeat("c", 64), nil)
	okComponent.Header.Set("Authorization", "Bearer test-token")
	okComponentResponse := httptest.NewRecorder()
	server.ServeHTTP(okComponentResponse, okComponent)
	if okComponentResponse.Code != http.StatusOK {
		t.Fatalf("64-char component status = %d body=%s", okComponentResponse.Code, okComponentResponse.Body.String())
	}

	lowerSeverity := httptest.NewRequest(http.MethodGet, "/v1/logs?severity=info", nil)
	lowerSeverity.Header.Set("Authorization", "Bearer test-token")
	lowerSeverityResponse := httptest.NewRecorder()
	server.ServeHTTP(lowerSeverityResponse, lowerSeverity)
	if lowerSeverityResponse.Code != http.StatusOK {
		t.Fatalf("lowercase severity must stay accepted: %d %s", lowerSeverityResponse.Code, lowerSeverityResponse.Body.String())
	}
}

func TestFilter422CarriesStructuredDetailsAndOtherErrorsOmitThem(t *testing.T) {
	server, _ := testServer()
	request := filterRequest([]byte(`{"rules":[{"protocols":["udp"]},{"dst_cidrs":["not-a-cidr"]}]}`), "filter-details")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid filter status = %d body=%s", response.Code, response.Body.String())
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	if envelope.Error.Code != "invalid_filter" || !strings.Contains(envelope.Error.Message, "rules[1].dst_cidrs:") {
		t.Fatalf("error = %+v", envelope.Error)
	}
	if envelope.Error.Details == nil || envelope.Error.Details.RuleIndex != 1 || envelope.Error.Details.Field != "dst_cidrs" {
		t.Fatalf("details = %+v, want rule_index=1 field=dst_cidrs", envelope.Error.Details)
	}

	// Spec-level filter 422 keeps the flat envelope without a locator.
	specLevel := filterRequest([]byte(`{"rules":[]}`), "filter-spec-level")
	specLevelResponse := httptest.NewRecorder()
	server.ServeHTTP(specLevelResponse, specLevel)
	if specLevelResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty rules status = %d body=%s", specLevelResponse.Code, specLevelResponse.Body.String())
	}
	var specEnvelope errorEnvelope
	if err := json.Unmarshal(specLevelResponse.Body.Bytes(), &specEnvelope); err != nil {
		t.Fatalf("decode spec-level envelope: %v", err)
	}
	if specEnvelope.Error.Details != nil || strings.Contains(specLevelResponse.Body.String(), `"details"`) {
		t.Fatalf("spec-level 422 must omit details: %s", specLevelResponse.Body.String())
	}

	// Non-filter errors, including recording 422, must omit details.
	continuous := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(`{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"continuous","trigger":"qa","duration_seconds":30,"ttl_seconds":60}}`))
	continuous.Header.Set("Authorization", "Bearer test-token")
	continuous.Header.Set("Idempotency-Key", "recording-no-details")
	continuousResponse := httptest.NewRecorder()
	server.ServeHTTP(continuousResponse, continuous)
	if continuousResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("continuous status = %d body=%s", continuousResponse.Code, continuousResponse.Body.String())
	}
	if strings.Contains(continuousResponse.Body.String(), `"details"`) {
		t.Fatalf("recording 422 must omit details: %s", continuousResponse.Body.String())
	}

	badRequest := filterRequest([]byte(`{"rules":[{"protocols":["udp"]}]}`), "")
	badResponse := httptest.NewRecorder()
	server.ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusBadRequest || strings.Contains(badResponse.Body.String(), `"details"`) {
		t.Fatalf("400 response must omit details: %d %s", badResponse.Code, badResponse.Body.String())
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

func TestArtifactDownloadTicketIsSingleUseAndRangeAware(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "rec-1.pcapng")
	payload := []byte("0123456789abcdef")
	if err := os.WriteFile(artifact, payload, 0o600); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	server, backend := testServer()
	backend.artifactPath = artifact
	now := time.Now().UTC()
	backend.recordings = append(backend.recordings, gateway.RecordingStatus{
		ID: "rec-1", State: string(recording.StateCompleted), Revision: 2, UpdatedAt: &now,
		Manifest: &recording.Manifest{RecordingID: "rec-1", Artifact: "rec-1.pcapng", Format: "pcapng",
			Bytes: uint64(len(payload)), Packets: 1, FirstPacket: now, LastPacket: now,
			Checksum: recording.Checksum{Algorithm: "sha256", Value: strings.Repeat("c", 64)}, Complete: true},
	})

	ticketRequest := httptest.NewRequest(http.MethodPost, "/v1/recordings/rec-1/download-ticket", nil)
	ticketRequest.Header.Set("Authorization", "Bearer test-token")
	ticketRequest.Header.Set("Idempotency-Key", "ticket-1")
	ticketResponse := httptest.NewRecorder()
	server.ServeHTTP(ticketResponse, ticketRequest)
	if ticketResponse.Code != http.StatusCreated {
		t.Fatalf("ticket status = %d body=%s", ticketResponse.Code, ticketResponse.Body.String())
	}
	var issued struct {
		Ticket    string `json:"ticket"`
		SingleUse bool   `json:"single_use"`
		MaxRanges int    `json:"max_ranges"`
	}
	if err := json.Unmarshal(ticketResponse.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode ticket: %v", err)
	}
	if len(issued.Ticket) < 32 || !issued.SingleUse || issued.MaxRanges != 1 {
		t.Fatalf("issued ticket = %+v", issued)
	}

	download := func(rangeHeader string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/v1/recordings/rec-1/artifact", nil)
		request.Header.Set("Artifact-Ticket", issued.Ticket)
		if rangeHeader != "" {
			request.Header.Set("Range", rangeHeader)
		}
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	full := download("")
	if full.Code != http.StatusOK {
		t.Fatalf("download status = %d", full.Code)
	}
	if got := full.Header().Get("X-Artifact-SHA256"); got != strings.Repeat("c", 64) {
		t.Fatalf("sha header = %q", got)
	}
	if got := full.Header().Get("Accept-Ranges"); got != "bytes" {
		t.Fatalf("accept-ranges = %q", got)
	}
	if !bytes.Equal(full.Body.Bytes(), payload) {
		t.Fatalf("artifact body = %q", full.Body.Bytes())
	}

	// Single use: the same ticket must be gone.
	if reused := download(""); reused.Code != http.StatusGone {
		t.Fatalf("reused ticket status = %d", reused.Code)
	}

	// A fresh ticket serves a byte range.
	secondRequest := httptest.NewRequest(http.MethodPost, "/v1/recordings/rec-1/download-ticket", nil)
	secondRequest.Header.Set("Authorization", "Bearer test-token")
	secondRequest.Header.Set("Idempotency-Key", "ticket-2")
	secondResponse := httptest.NewRecorder()
	server.ServeHTTP(secondResponse, secondRequest)
	var second struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(secondResponse.Body.Bytes(), &second); err != nil {
		t.Fatalf("decode second ticket: %v", err)
	}
	rangeRequest := httptest.NewRequest(http.MethodGet, "/v1/recordings/rec-1/artifact", nil)
	rangeRequest.Header.Set("Artifact-Ticket", second.Ticket)
	rangeRequest.Header.Set("Range", "bytes=2-5")
	rangeResponse := httptest.NewRecorder()
	server.ServeHTTP(rangeResponse, rangeRequest)
	if rangeResponse.Code != http.StatusPartialContent {
		t.Fatalf("range status = %d", rangeResponse.Code)
	}
	if got := rangeResponse.Body.String(); got != "2345" {
		t.Fatalf("range body = %q", got)
	}

	unknown := httptest.NewRequest(http.MethodPost, "/v1/recordings/nope/download-ticket", nil)
	unknown.Header.Set("Authorization", "Bearer test-token")
	unknown.Header.Set("Idempotency-Key", "ticket-3")
	unknownResponse := httptest.NewRecorder()
	server.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusNotFound {
		t.Fatalf("unknown recording ticket status = %d", unknownResponse.Code)
	}
}

func TestWriteJSONMarshalFailureReturnsCompleteJSON500(t *testing.T) {
	recorder := httptest.NewRecorder()
	writeJSON(recorder, http.StatusOK, map[string]any{"bad": func() {}})
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("marshal failure status=%d want 500", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), `"bad"`) {
		t.Fatalf("marshal failure wrote partial body: %q", recorder.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("marshal failure response must be complete JSON: %q: %v", recorder.Body.String(), err)
	}
	errBody, ok := decoded["error"].(map[string]any)
	if !ok || errBody["code"] != "response_marshal_failed" {
		t.Fatalf("unexpected error body: %v", decoded)
	}
}
