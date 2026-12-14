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
