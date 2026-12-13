// Package api exposes the P0 management boundary. It validates transport-level
// concerns (authentication, idempotency, JSON shape) and delegates state to the
// gateway backend.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
)

const maxFilterBody = 1 << 20

type Backend interface {
	Status() gateway.Status
	Capabilities() gateway.Capabilities
	DesiredConfig() config.DesiredConfig
	Metrics() gateway.MetricsView
	ApplyFilter(context.Context, string, filter.Spec) (gateway.FilterStatus, error)
	ListFilters() []gateway.FilterStatus
}

type Server struct {
	backend Backend
	token   []byte
	mux     *http.ServeMux

	idempotencyMu sync.Mutex
	idempotency   map[string]idempotentResponse
}

type idempotentResponse struct {
	bodyHash string
	status   int
	body     []byte
}

type errorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
	Timestamp string `json:"timestamp"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type itemsResponse[T any] struct {
	Items []T `json:"items"`
}

func New(backend Backend, authToken string) *Server {
	server := &Server{
		backend:     backend,
		token:       []byte(authToken),
		mux:         http.NewServeMux(),
		idempotency: make(map[string]idempotentResponse),
	}
	server.routes()
	return server
}

func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID := request.Header.Get("X-Request-ID")
	if requestID == "" || len(requestID) > 128 {
		requestID = newRequestID()
	}
	request.Header.Set("X-Request-ID", requestID)
	writer.Header().Set("X-Request-ID", requestID)
	writer.Header().Set("Cache-Control", "no-store")

	if strings.HasPrefix(request.URL.Path, "/v1/") && len(s.token) > 0 {
		header := request.Header.Get("Authorization")
		provided := strings.TrimPrefix(header, "Bearer ")
		if provided == header || subtle.ConstantTimeCompare([]byte(provided), s.token) != 1 {
			writeError(writer, request, requestID, http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
			return
		}
	}
	s.mux.ServeHTTP(writer, request)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("GET /readyz", s.ready)
	s.mux.HandleFunc("GET /v1/capture", s.capture)
	s.mux.HandleFunc("GET /v1/capture/capabilities", s.capabilities)
	s.mux.HandleFunc("GET /v1/config/applied", s.appliedConfig)
	s.mux.HandleFunc("GET /v1/config/desired", s.desiredConfig)
	s.mux.HandleFunc("GET /v1/feeds", s.feeds)
	s.mux.HandleFunc("GET /v1/feeds/{id}", s.feed)
	s.mux.HandleFunc("POST /v1/feeds/{id}/restart", s.restartFeed)
	s.mux.HandleFunc("GET /v1/filters", s.filters)
	s.mux.HandleFunc("PUT /v1/filters/{id}", s.putFilter)
	s.mux.HandleFunc("GET /v1/recordings", s.recordings)
	s.mux.HandleFunc("POST /v1/recordings", s.startRecording)
	s.mux.HandleFunc("GET /v1/recordings/{id}", s.recording)
	s.mux.HandleFunc("GET /v1/metrics", s.metrics)
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	writeJSON(writer, http.StatusOK, map[string]any{
		"status":    "ok",
		"timestamp": time.Now().UTC(),
	})
}

func (s *Server) ready(writer http.ResponseWriter, request *http.Request) {
	if !s.backend.Status().Ready {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusServiceUnavailable, "not_ready", "management control plane is not ready")
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"status":    "ready",
		"timestamp": time.Now().UTC(),
	})
}

func (s *Server) capture(writer http.ResponseWriter, request *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, map[string]any{
		"schema_version": status.SchemaVersion,
		"service": map[string]any{
			"version": status.Version,
			"commit":  status.Commit,
			"state":   status.State,
			"ready":   status.Ready,
		},
		"capture":         status.Capture,
		"config_revision": status.ConfigRevision,
		"generated_at":    time.Now().UTC(),
	})
}

func (s *Server) capabilities(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.Capabilities())
}

func (s *Server) appliedConfig(writer http.ResponseWriter, _ *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, status.AppliedConfig)
}

func (s *Server) desiredConfig(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.DesiredConfig())
}

func (s *Server) feeds(writer http.ResponseWriter, _ *http.Request) {
	status := s.backend.Status()
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.FeedStatus]{Items: status.Feeds})
}

func (s *Server) feed(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("id")
	status := s.backend.Status()
	for _, item := range status.Feeds {
		if item.FeedID == id {
			writeJSON(writer, http.StatusOK, item)
			return
		}
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "feed_not_found", "feed does not exist")
}

func (s *Server) restartFeed(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotImplemented, "not_implemented", "feed restart is not implemented in P0")
}

func (s *Server) filters(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.FilterStatus]{Items: s.backend.ListFilters()})
}

func (s *Server) putFilter(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxFilterBody))
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_body", err.Error())
		return
	}
	id := request.PathValue("id")
	cacheKey := request.Method + " " + request.URL.Path + " " + request.Header.Get("Idempotency-Key")
	bodyHash := hashBytes(body)
	if cached, ok, conflict := s.cachedResponse(cacheKey, bodyHash); ok {
		writeRawJSON(writer, cached.status, cached.body)
		return
	} else if conflict {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusConflict, "idempotency_conflict", "Idempotency-Key was already used with a different request body")
		return
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var spec filter.Spec
	if err := decoder.Decode(&spec); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := ensureNoTrailingJSON(decoder); err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	status, err := s.backend.ApplyFilter(request.Context(), id, spec)
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusUnprocessableEntity, "invalid_filter", err.Error())
		return
	}
	payload, err := json.Marshal(status)
	if err != nil {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusInternalServerError, "internal_error", "could not encode response")
		return
	}
	s.rememberResponse(cacheKey, bodyHash, http.StatusOK, payload)
	writeRawJSON(writer, http.StatusOK, payload)
}

func (s *Server) recordings(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, itemsResponse[gateway.RecordingStatus]{Items: s.backend.Status().Recordings})
}

func (s *Server) startRecording(writer http.ResponseWriter, request *http.Request) {
	if !s.requireIdempotency(writer, request) {
		return
	}
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotImplemented, "recorder_unavailable", "temporary recording is not implemented in P0")
}

func (s *Server) recording(writer http.ResponseWriter, request *http.Request) {
	writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusNotFound, "recording_not_found", "recording does not exist")
}

func (s *Server) metrics(writer http.ResponseWriter, _ *http.Request) {
	writeJSON(writer, http.StatusOK, s.backend.Metrics())
}

func (s *Server) requireIdempotency(writer http.ResponseWriter, request *http.Request) bool {
	key := strings.TrimSpace(request.Header.Get("Idempotency-Key"))
	if key == "" {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "idempotency_key_required", "Idempotency-Key is required for this mutation")
		return false
	}
	if len(key) > 128 {
		writeError(writer, request, request.Header.Get("X-Request-ID"), http.StatusBadRequest, "idempotency_key_invalid", "Idempotency-Key must be at most 128 characters")
		return false
	}
	return true
}

func (s *Server) cachedResponse(key, bodyHash string) (idempotentResponse, bool, bool) {
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	response, ok := s.idempotency[key]
	if !ok {
		return idempotentResponse{}, false, false
	}
	if response.bodyHash != bodyHash {
		return idempotentResponse{}, false, true
	}
	return response, true, false
}

func (s *Server) rememberResponse(key, bodyHash string, status int, body []byte) {
	s.idempotencyMu.Lock()
	defer s.idempotencyMu.Unlock()
	s.idempotency[key] = idempotentResponse{bodyHash: bodyHash, status: status, body: append([]byte(nil), body...)}
}

func hashBytes(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func ensureNoTrailingJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("request body contains more than one JSON value")
		}
		return fmt.Errorf("decode trailing JSON: %w", err)
	}
	return nil
}

func writeError(writer http.ResponseWriter, request *http.Request, requestID string, status int, code, message string) {
	if requestID == "" {
		requestID = request.Header.Get("X-Request-ID")
	}
	if requestID == "" {
		requestID = newRequestID()
	}
	writer.Header().Set("X-Request-ID", requestID)
	writeJSON(writer, status, errorEnvelope{Error: errorBody{
		Code:      code,
		Message:   message,
		RequestID: requestID,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}})
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(writer, "internal server error", http.StatusInternalServerError)
		return
	}
	writeRawJSON(writer, status, body)
}

func writeRawJSON(writer http.ResponseWriter, status int, body []byte) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(body, '\n'))
}

func newRequestID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buffer)
}
