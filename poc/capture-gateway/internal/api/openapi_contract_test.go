package api

import (
	"encoding/json"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
)

// openapiRequiredFields reads the required list of a schema straight from the
// frozen document. The contract test below compares real responses with it, so a
// missing field can never again be discovered by eye.
func openapiRequiredFields(t *testing.T, schema string) []string {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	document := string(payload)
	start := strings.Index(document, "\n    "+schema+":")
	if start < 0 {
		t.Fatalf("schema %s not found in openapi", schema)
	}
	block := document[start:]
	if end := strings.Index(block, "\n    Apply"); end > 0 && strings.Contains(block[:end], "required:") {
		block = block[:end]
	}
	match := regexp.MustCompile(`required: \[([^\]]*)\]`).FindStringSubmatch(block)
	if len(match) != 2 {
		t.Fatalf("schema %s has no required list", schema)
	}
	fields := []string{}
	for _, field := range strings.Split(match[1], ",") {
		fields = append(fields, strings.TrimSpace(field))
	}
	return fields
}

func httptestRecorder(server *Server, request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	return recorder
}

func TestFilterResponsesCarryEveryContractField(t *testing.T) {
	required := openapiRequiredFields(t, "FilterStatus")
	if len(required) < 8 {
		t.Fatalf("parsed required fields look wrong: %v", required)
	}
	cfg := config.Default()
	service, err := gateway.New(gateway.Options{Config: cfg, SourceMode: config.SourceMock})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	server := New(service, "test-token")
	body := `{"rules":[{"protocols":["udp"],"dst_ports":["9000"]}]}`
	put := filterRequest([]byte(body), "contract-put")
	putResponse := httptestRecorder(server, put)
	if putResponse.Code != 200 {
		t.Fatalf("put status = %d body=%s", putResponse.Code, putResponse.Body.String())
	}
	var putPayload map[string]any
	if err := json.Unmarshal(putResponse.Body.Bytes(), &putPayload); err != nil {
		t.Fatalf("decode put: %v", err)
	}
	for _, field := range required {
		if _, exists := putPayload[field]; !exists {
			t.Fatalf("PUT response is missing required field %q: %s", field, putResponse.Body.String())
		}
	}
	if putPayload["apply_state"] != "APPLIED" {
		t.Fatalf("apply_state = %v, want APPLIED", putPayload["apply_state"])
	}
	if putPayload["applied_hash"] != putPayload["desired_hash"] {
		t.Fatalf("synchronous apply must expose applied_hash == desired_hash: %v vs %v", putPayload["applied_hash"], putPayload["desired_hash"])
	}

	get := httptest.NewRequest(http.MethodGet, "/v1/filters/"+putPayload["id"].(string), nil)
	get.Header.Set("Authorization", "Bearer test-token")
	getResponse := httptestRecorder(server, get)
	if getResponse.Code != 200 {
		t.Fatalf("get status = %d", getResponse.Code)
	}
	var getPayload map[string]any
	if err := json.Unmarshal(getResponse.Body.Bytes(), &getPayload); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	// GET returns FilterDetail: FilterStatus plus the structured spec; PUT keeps
	// the FilterStatus shape and must not carry spec.
	if _, hasSpec := putPayload["spec"]; hasSpec {
		t.Fatalf("PUT must not expose spec: %s", putResponse.Body.String())
	}
	detailRequired := openapiRequiredFields(t, "FilterDetail")
	if len(detailRequired) == 0 || detailRequired[0] != "spec" {
		t.Fatalf("FilterDetail required = %v, want [spec]", detailRequired)
	}
	getSpec, hasSpec := getPayload["spec"]
	if !hasSpec {
		t.Fatalf("GET is missing the FilterDetail spec field: %s", getResponse.Body.String())
	}
	rules, ok := getSpec.(map[string]any)["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatalf("GET spec.rules is empty or malformed: %v", getSpec)
	}
	for _, field := range required {
		if getPayload[field] != putPayload[field] {
			t.Fatalf("GET %q = %v, PUT %q = %v", field, getPayload[field], field, putPayload[field])
		}
	}
}

// openapiCaptureRequired reads the required list of Metrics.properties.capture.
func openapiCaptureRequired(t *testing.T) []string {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	document := string(payload)
	index := strings.Index(document, "\n        capture:")
	if index < 0 {
		t.Fatalf("Metrics.capture block not found in openapi")
	}
	block := document[index:]
	if end := strings.Index(block, "\n        feeds:"); end > 0 {
		block = block[:end]
	}
	match := regexp.MustCompile(`required: \[([^\]]*)\]`).FindStringSubmatch(block)
	if len(match) != 2 {
		t.Fatalf("Metrics.capture has no required list")
	}
	fields := []string{}
	for _, field := range strings.Split(match[1], ",") {
		fields = append(fields, strings.TrimSpace(field))
	}
	return fields
}

// TestMetricsCaptureCarriesEveryContractField proves the newly required capture
// counters are actually present in the runtime response, including the null case:
// a field that is listed as required but never serialized would fail here.
func TestMetricsCaptureCarriesEveryContractField(t *testing.T) {
	required := openapiCaptureRequired(t)
	for _, wanted := range []string{"filtered_out", "expected_advanced_by_filter", "missing_frames"} {
		found := false
		for _, field := range required {
			if field == wanted {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("openapi Metrics.capture.required is missing %q: %v", wanted, required)
		}
	}

	cfg := config.Default()
	service, err := gateway.New(gateway.Options{Config: cfg, SourceMode: config.SourceDisabled})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	server := New(service, "test-token")
	request := httptest.NewRequest(http.MethodGet, "/v1/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics status = %d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Capture map[string]json.RawMessage `json:"capture"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	for _, field := range required {
		if _, exists := payload.Capture[field]; !exists {
			t.Fatalf("metrics capture is missing required field %q", field)
		}
	}
	t.Logf("metrics capture carries all %d required fields (null allowed): filtered_out=%s expected_advanced_by_filter=%s missing_frames=%s",
		len(required), payload.Capture["filtered_out"], payload.Capture["expected_advanced_by_filter"], payload.Capture["missing_frames"])
}

// TestRecordingStatusCarriesContractArtifactFields proves the runtime
// recording status emits the LocalArtifactStatus fields required by OpenAPI
// and never leaks the filesystem path.
func TestRecordingStatusCarriesContractArtifactFields(t *testing.T) {
	required := openapiRequiredFields(t, "LocalArtifactStatus")
	for _, wanted := range []string{"available", "size_bytes", "sha256", "remote_state"} {
		found := false
		for _, field := range required {
			if field == wanted {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("openapi LocalArtifactStatus.required is missing %q: %v", wanted, required)
		}
	}

	cfg := config.Default()
	cfg.Recording.Directory = filepath.Join(t.TempDir(), "recordings")
	service, err := gateway.New(gateway.Options{Config: cfg, SourceMode: config.SourceMock})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	server := New(service, "test-token")
	body := `{"filter":{"rules":[{"protocols":["udp"]}]},"limits":{"mode":"triggered","trigger":"contract","duration_seconds":30,"ttl_seconds":60}}`
	start := httptest.NewRequest(http.MethodPost, "/v1/recordings", strings.NewReader(body))
	start.Header.Set("Authorization", "Bearer test-token")
	start.Header.Set("Idempotency-Key", "contract-recording-start")
	startResponse := httptestRecorder(server, start)
	if startResponse.Code != http.StatusAccepted {
		t.Fatalf("start status = %d body=%s", startResponse.Code, startResponse.Body.String())
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(startResponse.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}
	if started.ID == "" {
		t.Fatalf("start response missing id: %s", startResponse.Body.String())
	}

	get := httptest.NewRequest(http.MethodGet, "/v1/recordings/"+started.ID, nil)
	get.Header.Set("Authorization", "Bearer test-token")
	getResponse := httptestRecorder(server, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("get status = %d body=%s", getResponse.Code, getResponse.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(getResponse.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode recording: %v", err)
	}
	artifact, ok := payload["artifact"].(map[string]any)
	if !ok {
		t.Fatalf("recording artifact missing or not an object: %s", getResponse.Body.String())
	}
	for _, field := range required {
		if _, exists := artifact[field]; !exists {
			t.Fatalf("artifact is missing required field %q: %s", field, getResponse.Body.String())
		}
	}
	if _, leaked := artifact["path"]; leaked {
		t.Fatalf("artifact must not expose filesystem path: %s", getResponse.Body.String())
	}
	if _, leaked := artifact["bytes"]; leaked {
		t.Fatalf("artifact must not expose legacy bytes field: %s", getResponse.Body.String())
	}
	if _, leaked := artifact["packets"]; leaked {
		t.Fatalf("artifact must not expose legacy packets field: %s", getResponse.Body.String())
	}
	if _, emitted := payload["upload"]; emitted {
		t.Fatalf("0.3.x recording status must not emit upload: %s", getResponse.Body.String())
	}
	if artifact["remote_state"] != "NOT_CONFIGURED" {
		t.Fatalf("remote_state = %#v, want NOT_CONFIGURED", artifact["remote_state"])
	}
	if artifact["available"] != false || artifact["size_bytes"] != nil || artifact["sha256"] != nil {
		t.Fatalf("active recording artifact must be honest about unknown values: %s", getResponse.Body.String())
	}
}

// Blocker 5: the frozen SshMaintenanceState.required list must match what the
// gateway actually serialises, so revision/disable_pending cannot silently drop
// out of the response.
func TestSshMaintenanceStateCarriesEveryContractField(t *testing.T) {
	required := openapiRequiredFields(t, "SshMaintenanceState")
	if len(required) < 9 {
		t.Fatalf("parsed required fields look wrong: %v", required)
	}
	expires := time.Now().UTC().Add(time.Hour)
	opened := time.Now().UTC()
	status := consoleauth.SSHStatus{
		Enabled: true, RootPasswordLogin: true, ExpiresAt: &expires, OpenedAt: &opened,
		ServerTime: time.Now().UTC(), Revision: 2, DisablePending: false,
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	for _, field := range required {
		if _, exists := payload[field]; !exists {
			t.Fatalf("SSHStatus is missing required field %q: %s", field, encoded)
		}
	}
	for _, field := range []string{"revision", "disable_pending"} {
		found := false
		for _, requiredField := range required {
			if requiredField == field {
				found = true
			}
		}
		if !found {
			t.Fatalf("SshMaintenanceState.required must list %q: %v", field, required)
		}
	}
}
