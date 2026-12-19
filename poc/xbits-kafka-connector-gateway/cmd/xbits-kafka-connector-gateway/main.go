// Command xbits-kafka-connector-gateway is the unified probe-local Kafka
// connector gateway. It owns the protected Unix-socket ingress, single-active
// source scope serialization, payload-free tmpfs sequence checkpoints, the r3
// xbits.event.v1 envelope, bounded per-engine priority queues, sideband capture
// attestation pairing, readiness markers and least-privilege Kafka production.
//
// Sources send raw framed payload bytes only (no ingress JSON wrapper);
// engine/stream/encoding/schema/instance metadata comes exclusively from the
// protected source binding keyed by socket path and exact SO_PEERCRED UID.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	platformtls "github.com/Cxiyuan/xbits-NTM/poc/platform-tls"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/audit"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/envelope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/producer"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/queue"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ready"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/sideband"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/sourcestatus"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/state"
)

var (
	version = "dev"
	commit  = "unknown"
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)

const (
	defaultRecorderInstanceID = "rec-01"
	defaultGatewayInstanceID  = "gateway-01"
	defaultControlMetricMS    = 1000
	defaultSidebandDialRetry  = 200 * time.Millisecond
)

// Config is the protected gateway configuration. Source bindings map exact
// socket path + exact SO_PEERCRED UID to engine/stream/instance metadata.
type Config struct {
	SchemaVersion           int                      `json:"schema_version"`
	ProbeID                 string                   `json:"probe_id"`
	Iface                   string                   `json:"iface"`
	SocketDir               string                   `json:"socket_dir"`
	ReadyRoot               string                   `json:"ready_root"`
	CheckpointRoot          string                   `json:"checkpoint_root"`
	EpochHighWaterRoot      string                   `json:"epoch_high_water_root,omitempty"`
	StateRoot               string                   `json:"state_root,omitempty"`
	LocalStateRegistered    bool                     `json:"local_state_registered,omitempty"`
	StatusDir               string                   `json:"status_dir,omitempty"`
	SuricataEVETypes        []string                 `json:"suricata_eve_types,omitempty"`
	RequireTmpfs            bool                     `json:"require_tmpfs"`
	InitialEpoch            int64                    `json:"initial_epoch"`
	SidebandSocket          string                   `json:"sideband_socket"`
	SidebandUID             uint32                   `json:"sideband_uid"`
	SidebandWindowMS        int                      `json:"sideband_window_ms"`
	RecorderInstanceID      string                   `json:"recorder_instance_id"`
	CaptureAttestation      CaptureAttestationConfig `json:"capture_attestation"`
	GatewayInstanceID       string                   `json:"gateway_instance_id"`
	GatewayCapturePointID   string                   `json:"gateway_capture_point_id"`
	ControlMetricIntervalMS int                      `json:"control_metric_interval_ms"`
	QueueLimits             map[string]queue.Limits  `json:"queue_limits"`
	Kafka                   producer.Config          `json:"kafka"`
	Bindings                []routing.SourceBinding  `json:"bindings"`
}

// CaptureAttestationConfig is the independent gateway-side capture
// attestation switch. It is not controlled by suppression, defaults to enabled
// (fail-closed), and is disabled only by an explicit enabled=false.
type CaptureAttestationConfig struct {
	Enabled            bool   `json:"enabled"`
	SocketPath         string `json:"socket_path,omitempty"`
	UID                int    `json:"uid,omitempty"`
	TrustedUID         int    `json:"trusted_uid,omitempty"`
	RecorderInstanceID string `json:"recorder_instance_id,omitempty"`
	WindowMS           int    `json:"window_ms,omitempty"`
}

func (c CaptureAttestationConfig) configured() bool {
	return strings.TrimSpace(c.SocketPath) != "" || strings.TrimSpace(c.RecorderInstanceID) != "" ||
		c.UID != 0 || c.TrustedUID != 0 || c.WindowMS != 0
}

// CaptureAttestationEnabled reports whether capture attestation is enabled.
// The config field defaults to true; only an explicit enabled=false disables it.
func (c Config) CaptureAttestationEnabled() bool {
	return c.CaptureAttestation.Enabled
}

// CaptureAttestationSocketPath returns the effective sideband socket path.
func (c Config) CaptureAttestationSocketPath() string {
	if value := strings.TrimSpace(c.CaptureAttestation.SocketPath); value != "" {
		return value
	}
	if value := strings.TrimSpace(c.SidebandSocket); value != "" {
		return value
	}
	return ""
}

// CaptureAttestationUID returns the effective trusted recorder UID.
func (c Config) CaptureAttestationUID() uint32 {
	if c.CaptureAttestation.configured() {
		if c.CaptureAttestation.TrustedUID != 0 {
			return uint32(c.CaptureAttestation.TrustedUID)
		}
		return uint32(c.CaptureAttestation.UID)
	}
	return c.SidebandUID
}

// CaptureAttestationRecorderInstanceID returns the effective recorder id.
func (c Config) CaptureAttestationRecorderInstanceID() string {
	if value := strings.TrimSpace(c.CaptureAttestation.RecorderInstanceID); value != "" {
		return value
	}
	if value := strings.TrimSpace(c.RecorderInstanceID); value != "" {
		return value
	}
	return defaultRecorderInstanceID
}

// CaptureAttestationWindow returns the effective pairing window.
func (c Config) CaptureAttestationWindow() time.Duration {
	windowMS := c.CaptureAttestation.WindowMS
	if windowMS == 0 {
		windowMS = c.SidebandWindowMS
	}
	if windowMS == 0 {
		windowMS = int(sideband.DefaultWindow / time.Millisecond)
	}
	return time.Duration(windowMS) * time.Millisecond
}

// DefaultConfig returns the r3 defaults (paths under tmpfs /run/xbits).
func DefaultConfig() Config {
	kafkaCfg := producer.Config{}.Normalize()
	return Config{
		SchemaVersion:           1,
		SocketDir:               "/run/xbits/sockets",
		ReadyRoot:               "/run/xbits",
		CheckpointRoot:          "/run/xbits",
		EpochHighWaterRoot:      scope.DefaultHighWaterRoot,
		StatusDir:               "/run/xbits/status",
		SuricataEVETypes:        append([]string(nil), routing.SuricataEVEAlertTypes...),
		RequireTmpfs:            true,
		InitialEpoch:            1,
		SidebandSocket:          "/run/xbits/sideband/capture-attest.sock",
		SidebandWindowMS:        int(sideband.DefaultWindow / time.Millisecond),
		RecorderInstanceID:      defaultRecorderInstanceID,
		CaptureAttestation:      CaptureAttestationConfig{Enabled: true},
		GatewayInstanceID:       defaultGatewayInstanceID,
		ControlMetricIntervalMS: defaultControlMetricMS,
		QueueLimits:             queue.DefaultLimits(),
		Kafka:                   kafkaCfg,
	}
}

func loadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if strings.TrimSpace(cfg.Kafka.LegacyPlatformIP) != "" {
		slog.Warn("kafka.platform_ip is ignored; the single authority is the platform IP file",
			"platform_ip_file", platformIPFile)
	}
	return cfg, nil
}

// Validate checks config invariants before any socket is bound. It uses a
// pointer receiver so defaults applied during validation are visible to the
// caller (config load + --check-config + newGateway share one semantics).
func (c *Config) Validate() error {
	if c.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema_version %d", c.SchemaVersion)
	}
	if c.ProbeID == "" || c.Iface == "" {
		return errors.New("probe_id and iface are required")
	}
	if c.SocketDir == "" || c.ReadyRoot == "" || c.CheckpointRoot == "" {
		return errors.New("socket_dir, ready_root and checkpoint_root are required")
	}
	if c.StatusDir == "" {
		c.StatusDir = "/run/xbits/status"
	}
	if c.EpochHighWaterRoot == "" {
		c.EpochHighWaterRoot = scope.DefaultHighWaterRoot
	}
	if c.StateRoot == "" {
		c.StateRoot = filepath.Join(filepath.Dir(c.EpochHighWaterRoot), "connector-gateway-state")
	}
	if c.RequireTmpfs && (c.EpochHighWaterRoot == c.CheckpointRoot ||
		pathWithin(c.CheckpointRoot, c.EpochHighWaterRoot) || pathWithin(c.ReadyRoot, c.EpochHighWaterRoot)) {
		return fmt.Errorf("epoch_high_water_root %q must be outside tmpfs checkpoint/ready roots", c.EpochHighWaterRoot)
	}
	if c.RequireTmpfs && (c.StateRoot == c.CheckpointRoot || c.StateRoot == c.ReadyRoot ||
		pathWithin(c.CheckpointRoot, c.StateRoot) || pathWithin(c.ReadyRoot, c.StateRoot) ||
		c.StateRoot == c.EpochHighWaterRoot || pathWithin(c.StateRoot, c.EpochHighWaterRoot) || pathWithin(c.EpochHighWaterRoot, c.StateRoot)) {
		return fmt.Errorf("state_root %q must be a distinct persistent directory outside tmpfs roots", c.StateRoot)
	}
	if c.InitialEpoch < 1 {
		return errors.New("initial_epoch must be >= 1")
	}
	if c.SidebandWindowMS == 0 {
		c.SidebandWindowMS = int(sideband.DefaultWindow / time.Millisecond)
	}
	if c.RecorderInstanceID == "" {
		c.RecorderInstanceID = defaultRecorderInstanceID
	}
	c.RecorderInstanceID = c.CaptureAttestationRecorderInstanceID()
	if c.CaptureAttestation.UID < 0 || c.CaptureAttestation.TrustedUID < 0 {
		return errors.New("capture_attestation uid/trusted_uid must be >= 0")
	}
	if c.CaptureAttestation.WindowMS < 0 {
		return sideband.ErrInvalidWindow
	}
	window := c.CaptureAttestationWindow()
	if window < sideband.MinWindow || window > sideband.MaxWindow {
		return sideband.ErrInvalidWindow
	}
	c.SidebandWindowMS = int(window / time.Millisecond)
	recorderID := c.RecorderInstanceID
	if len(recorderID) > 128 || !identifierPattern.MatchString(recorderID) {
		return fmt.Errorf("recorder_instance_id invalid: %q", recorderID)
	}
	if c.CaptureAttestationEnabled() && strings.TrimSpace(c.CaptureAttestationSocketPath()) == "" {
		return errors.New("capture_attestation.socket_path is required when capture_attestation.enabled")
	}
	if c.GatewayInstanceID == "" {
		c.GatewayInstanceID = defaultGatewayInstanceID
	}
	if len(c.GatewayInstanceID) > 128 || !identifierPattern.MatchString(c.GatewayInstanceID) {
		return fmt.Errorf("gateway_instance_id invalid: %q", c.GatewayInstanceID)
	}
	if c.ControlMetricIntervalMS < 0 {
		return errors.New("control_metric_interval_ms must be >= 0")
	}
	effectiveSidebandSocket := c.SidebandSocket
	effectiveSidebandUID := c.SidebandUID
	if c.CaptureAttestation.configured() {
		effectiveSidebandSocket = c.CaptureAttestationSocketPath()
		effectiveSidebandUID = c.CaptureAttestationUID()
	}
	if effectiveSidebandSocket == "" {
		return errors.New("sideband_socket is required")
	}
	if filepath.Base(effectiveSidebandSocket) != "capture-attest.sock" {
		return fmt.Errorf("sideband_socket must be .../sideband/capture-attest.sock: %q", effectiveSidebandSocket)
	}
	if c.ReadyRoot == "/run/xbits" && effectiveSidebandSocket != "/run/xbits/sideband/capture-attest.sock" {
		return fmt.Errorf("sideband_socket must be /run/xbits/sideband/capture-attest.sock: %q", effectiveSidebandSocket)
	}
	if effectiveSidebandUID == 0 {
		return errors.New("sideband_uid must be a dedicated non-zero UID")
	}
	if c.SuricataEVETypes == nil {
		c.SuricataEVETypes = append([]string(nil), routing.SuricataEVEAlertTypes...)
	} else if err := routing.ValidateSuricataEVETypes(c.SuricataEVETypes); err != nil {
		return fmt.Errorf("suricata_eve_types startup drift guard failed: %w", err)
	}
	if len(c.Kafka.Brokers) == 0 {
		return errors.New("kafka.brokers must be non-empty (no NullProducer in production)")
	}
	if err := c.Kafka.Validate(); err != nil {
		return err
	}
	if len(c.Bindings) == 0 {
		return errors.New("at least one source binding is required")
	}
	if _, err := queue.NewManager(c.QueueLimits); err != nil {
		return err
	}
	// Each (engine, instance_id) group shares one dedicated non-zero peer_uid;
	// different groups and the sideband UID are mutually distinct.
	seenScopes := map[scope.ScopeKey]string{}
	seenSockets := map[string]struct{}{}
	for _, binding := range c.Bindings {
		if err := routing.ValidateBinding(binding, routing.DefaultRoutes()); err != nil {
			return fmt.Errorf("binding %s: %w", binding.SourceID, err)
		}
		if binding.ProbeID != c.ProbeID || binding.Iface != c.Iface {
			return fmt.Errorf("binding %s probe_id/iface does not match gateway registration", binding.SourceID)
		}
		if !pathWithin(c.SocketDir, binding.SocketPath) {
			return fmt.Errorf("binding %s socket_path %s is outside socket_dir %s", binding.SourceID, binding.SocketPath, c.SocketDir)
		}
		wantName := fmt.Sprintf("%s-%s-%s.sock", binding.Engine, binding.InstanceID, binding.Stream)
		if filepath.Base(binding.SocketPath) != wantName {
			return fmt.Errorf("binding %s socket_path must match <engine>-<instance_id>-<stream>.sock (%s): %q", binding.SourceID, wantName, binding.SocketPath)
		}
		if _, exists := seenSockets[binding.SocketPath]; exists {
			return fmt.Errorf("duplicate socket_path %s", binding.SocketPath)
		}
		seenSockets[binding.SocketPath] = struct{}{}
		if binding.Engine == "recorder" && binding.Stream == "suppress_audit" && binding.InstanceID != c.RecorderInstanceID {
			return fmt.Errorf("recorder binding instance_id %q must match recorder_instance_id %q", binding.InstanceID, c.RecorderInstanceID)
		}
		key := scope.ScopeKey{
			ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
			InstanceID: binding.InstanceID, Stream: binding.Stream,
		}
		if existing, exists := seenScopes[key]; exists {
			return fmt.Errorf("bindings %s and %s share scope %+v", existing, binding.SourceID, key)
		}
		seenScopes[key] = binding.SourceID
	}
	if err := routing.ValidatePeerUIDGroups(c.Bindings); err != nil {
		return err
	}
	checkedGroups := map[[2]string]bool{}
	for _, binding := range c.Bindings {
		groupKey := [2]string{binding.Engine, binding.InstanceID}
		if checkedGroups[groupKey] {
			continue
		}
		checkedGroups[groupKey] = true
		if binding.PeerUID == effectiveSidebandUID {
			return fmt.Errorf("sideband_uid %d must differ from engine group %s peer_uid", effectiveSidebandUID, routing.PeerUIDGroupLabel(binding))
		}
	}
	return nil
}

func pathWithin(parent, child string) bool {
	parentAbs, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	childAbs, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(parentAbs, childAbs)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

type gatewayMetrics struct {
	mu                        sync.Mutex
	rejectedByReason          map[string]int64
	checkpointFailures        atomic.Int64
	authFailures              atomic.Int64
	busyRejections            atomic.Int64
	deliveryFailuresTotal     atomic.Int64
	deliveryFailuresByLane    map[string]int64
	admittedByLane            map[string]int64
	deliveredByLane           map[string]int64
	auditAcceptedTotal        int64
	auditRejectedTotal        int64
	auditAckedFalseTotal      int64
	auditDroppedTotal         int64
	auditFlushFailedTotal     int64
	progressWriteFailedTotal  int64
	controlMetricRejected     int64
	controlMetricEnqueued     int64
	readyHealthcheckFailures  int64
	sourceStatusPolls         int64
	sourceStatusErrors        int64
	captureAttestTimeoutTotal atomic.Int64
}

func newGatewayMetrics() *gatewayMetrics {
	return &gatewayMetrics{
		rejectedByReason:       map[string]int64{},
		deliveryFailuresByLane: map[string]int64{},
		admittedByLane:         map[string]int64{},
		deliveredByLane:        map[string]int64{},
	}
}

func (m *gatewayMetrics) recordRejected(reason string) {
	if reason == "" {
		reason = "unknown"
	}
	m.mu.Lock()
	m.rejectedByReason[reason]++
	m.mu.Unlock()
}

func (m *gatewayMetrics) recordAdmitted(lane string) {
	m.mu.Lock()
	m.admittedByLane[lane]++
	m.mu.Unlock()
}

func (m *gatewayMetrics) recordDelivered(lane string) {
	m.mu.Lock()
	m.deliveredByLane[lane]++
	m.mu.Unlock()
}

func (m *gatewayMetrics) recordDeliveryFailure(lane string) {
	m.deliveryFailuresTotal.Add(1)
	m.mu.Lock()
	m.deliveryFailuresByLane[lane]++
	m.mu.Unlock()
}

func (m *gatewayMetrics) recordAuditAccepted() {
	m.mu.Lock()
	m.auditAcceptedTotal++
	m.mu.Unlock()
}

func (m *gatewayMetrics) recordAuditRejected() {
	m.mu.Lock()
	m.auditRejectedTotal++
	m.auditAckedFalseTotal++
	m.auditDroppedTotal++
	m.mu.Unlock()
}

func (m *gatewayMetrics) snapshotMap(source map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

type gateway struct {
	cfg                       Config
	routing                   *routing.Table
	queues                    *queue.Manager
	scopes                    *scope.Manager
	sideband                  *sideband.Client
	pairer                    *sideband.RuntimePairer
	producer                  producer.Producer
	metrics                   *gatewayMetrics
	captureAttestationEnabled bool
	// pairAlertHook is an optional test seam invoked while an admitted alert
	// waits for sideband pairing. Production leaves it nil.
	pairAlertHook func()

	suppressMu         sync.RWMutex
	activeSuppressions map[string]sideband.ActiveSuppression

	listeners      []*ingress.Listener
	datagramListen []*ingress.DatagramListener
	servers        []*ingress.Server
	readyFiles     []string
	controlBinding *routing.SourceBinding

	auditMu         sync.Mutex
	auditEvents     []map[string]any
	stateStore      *state.Store
	stateMu         sync.Mutex
	stateLoaded     bool
	auditOutbox     *state.Outbox
	gatewayAudit    *state.AuditLedger
	auditStateAlarm string

	shimMu         sync.Mutex
	lastFrame      map[string]time.Time
	activeConns    map[string]int
	sourceStatus   map[string]sourcestatus.Status
	sourcePrev     map[string]*sourcestatus.Status
	sourceDeltas   map[string]map[string]sourcestatus.StatusDelta
	sourceErrors   map[string]string
	sourceLastPoll map[string]time.Time

	readyHealthcheckInterval time.Duration
	sourceStatusInterval     time.Duration

	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	stopped bool
}

// platformIPFile is the single authority file path. Tests may override it; the
// packaged default is fixed and config.json never carries the IP.
var platformIPFile = platformIPFileFromEnv()

func platformIPFileFromEnv() string {
	if value := strings.TrimSpace(os.Getenv("XBITS_PLATFORM_IP_FILE")); value != "" {
		return value
	}
	return platformtls.DefaultPlatformIPFile
}

// newProducer is injectable in package tests; production always builds the
// real franz-go KafkaProducer (NullProducer is test-injection only).
var newProducer = func(cfg producer.Config) (producer.Producer, error) {
	return producer.NewKafkaProducerWithPath(cfg, platformIPFile)
}

func newGateway(cfg Config) (*gateway, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	attestationEnabled := cfg.CaptureAttestationEnabled()
	cfg.RecorderInstanceID = cfg.CaptureAttestationRecorderInstanceID()
	cfg.SidebandSocket = cfg.CaptureAttestationSocketPath()
	cfg.SidebandUID = cfg.CaptureAttestationUID()
	cfg.SidebandWindowMS = int(cfg.CaptureAttestationWindow() / time.Millisecond)
	if cfg.GatewayCapturePointID == "" && len(cfg.Bindings) > 0 {
		cfg.GatewayCapturePointID = cfg.Bindings[0].CapturePointID
	}
	cfg.Kafka = cfg.Kafka.Normalize()
	if err := resolveStartupRegistration(&cfg); err != nil {
		return nil, err
	}
	routingTable := routing.NewTable()
	for _, binding := range cfg.Bindings {
		if err := routingTable.AddBinding(binding); err != nil {
			return nil, err
		}
	}
	queues, err := queue.NewManager(cfg.QueueLimits)
	if err != nil {
		return nil, err
	}
	scopes, err := scope.NewManagerWithState(cfg.CheckpointRoot, cfg.RequireTmpfs, cfg.EpochHighWaterRoot, cfg.StateRoot)
	if err != nil {
		return nil, err
	}
	if cfg.LocalStateRegistered {
		scopes.SetInitializedHint(true)
	}
	stateStore := state.NewStore(cfg.StateRoot)
	if stateStore.Initialized() {
		if _, _, _, _, err := stateStore.Open(); err != nil {
			return nil, fmt.Errorf("persistent local state invalid: %w", err)
		}
	}
	window := time.Duration(cfg.SidebandWindowMS) * time.Millisecond
	var sidebandClient *sideband.Client
	if attestationEnabled {
		sidebandClient, err = sideband.NewClient(cfg.SidebandSocket, cfg.SidebandUID, window)
		if err != nil {
			return nil, err
		}
	}
	pairer, err := sideband.NewRuntimePairer(window, int(cfg.SidebandUID), []string{cfg.RecorderInstanceID})
	if err != nil {
		return nil, err
	}
	outbound, err := newProducer(cfg.Kafka)
	if err != nil {
		return nil, fmt.Errorf("initialize kafka producer: %w", err)
	}
	gw := &gateway{
		cfg:                       cfg,
		routing:                   routingTable,
		queues:                    queues,
		scopes:                    scopes,
		sideband:                  sidebandClient,
		pairer:                    pairer,
		producer:                  outbound,
		metrics:                   newGatewayMetrics(),
		captureAttestationEnabled: attestationEnabled,
		stateStore:                stateStore,
		activeSuppressions:        map[string]sideband.ActiveSuppression{},
		lastFrame:                 map[string]time.Time{},
		activeConns:               map[string]int{},
		sourceStatus:              map[string]sourcestatus.Status{},
		sourcePrev:                map[string]*sourcestatus.Status{},
		sourceDeltas:              map[string]map[string]sourcestatus.StatusDelta{},
		sourceErrors:              map[string]string{},
		sourceLastPoll:            map[string]time.Time{},
		readyHealthcheckInterval:  time.Second,
		sourceStatusInterval:      time.Second,
	}
	pairer.SetOnAudit(func(audit sideband.AttestAudit) {
		gw.recordAuditEvent("capture_attest_audit", map[string]any{
			"audit_id":                audit.AuditID,
			"counter":                 audit.Counter,
			"outcome_code":            audit.OutcomeCode,
			"transport_connection_id": audit.TransportConnectionID,
			"correlation_id":          audit.CorrelationID,
			"peer_uid":                audit.PeerUID,
			"binding":                 audit.Binding,
			"detail":                  audit.Detail,
			"audit":                   audit,
		})
	})
	return gw, nil
}

func (g *gateway) recordAuditEvent(event string, fields map[string]any) {
	record := map[string]any{
		"schema": "xbits.gateway.audit.v1",
		"event":  event,
		"at":     time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	for key, value := range fields {
		record[key] = value
	}
	// Operations audit ledger is persistent local state: write+fsync+hash
	// chain before exposing the event in the in-memory cache.
	if err := g.persistGatewayAudit(record); err != nil {
		g.auditMu.Lock()
		g.auditStateAlarm = err.Error()
		g.auditMu.Unlock()
		slog.Error("gateway audit ledger persist failed", "error", err)
	}
	g.auditMu.Lock()
	if len(g.auditEvents) >= 256 {
		copy(g.auditEvents, g.auditEvents[1:])
		g.auditEvents = g.auditEvents[:len(g.auditEvents)-1]
	}
	g.auditEvents = append(g.auditEvents, record)
	g.auditMu.Unlock()
}

func (g *gateway) ensureStateLoaded() error {
	if g.stateStore == nil {
		return nil
	}
	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	if g.stateLoaded {
		return nil
	}
	if !g.stateStore.Initialized() {
		return scope.ErrNotInitialized
	}
	if err := state.VerifyStateFiles(g.cfg.StateRoot); err != nil {
		g.auditMu.Lock()
		g.auditStateAlarm = err.Error()
		g.auditMu.Unlock()
		return err
	}
	outbox, err := state.OpenOutbox(g.cfg.StateRoot)
	if err != nil {
		g.auditMu.Lock()
		g.auditStateAlarm = err.Error()
		g.auditMu.Unlock()
		return err
	}
	ledger, err := state.GatewayAuditLedger(g.cfg.StateRoot)
	if err != nil {
		g.auditMu.Lock()
		g.auditStateAlarm = err.Error()
		g.auditMu.Unlock()
		return err
	}
	g.auditOutbox = outbox
	g.gatewayAudit = ledger
	g.stateLoaded = true
	// Restore bounded recent operation audit events from the durable ledger.
	var restored []map[string]any
	entries := ledger.Entries()
	start := 0
	if len(entries) > 256 {
		start = len(entries) - 256
	}
	for _, entry := range entries[start:] {
		var record map[string]any
		if json.Unmarshal(entry.Payload, &record) == nil {
			restored = append(restored, record)
		}
	}
	g.auditMu.Lock()
	if len(restored) > 0 && len(g.auditEvents) == 0 {
		g.auditEvents = restored
	}
	g.auditMu.Unlock()
	return nil
}

func (g *gateway) persistGatewayAudit(record map[string]any) error {
	if g.stateStore == nil || !g.stateStore.Initialized() {
		return nil
	}
	if err := g.ensureStateLoaded(); err != nil {
		return err
	}
	g.stateMu.Lock()
	ledger := g.gatewayAudit
	g.stateMu.Unlock()
	if ledger == nil {
		return nil
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	_, err = ledger.Append(state.AuditLedgerSchema, time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), "", "", nil, raw)
	return err
}

func (g *gateway) initializeLocalState(now time.Time) error {
	if g.cfg.StateRoot == "" {
		return errors.New("state_root is required")
	}
	anchor := state.InitAnchor{
		Schema: state.InitAnchorSchema, ProbeID: g.cfg.ProbeID, Iface: g.cfg.Iface,
		GatewayInstanceID: g.cfg.GatewayInstanceID, InitialEpoch: g.cfg.InitialEpoch,
		InitializedAt: now.UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	if err := state.InitializeLocalState(g.cfg.StateRoot, anchor, now); err != nil {
		return err
	}
	if err := writeRegistrationSidecar(g.cfg.StateRoot, g.cfg.ProbeID, g.cfg.Iface, g.cfg.GatewayInstanceID, g.cfg.InitialEpoch, now); err != nil {
		return fmt.Errorf("write registration sidecar: %w", err)
	}
	return g.ensureStateLoaded()
}

// validateAuditEvent / ValidateAuditEvent are thin aliases over the single
// strict validator in internal/audit so no alternate validation path exists in
// the gateway command either.
func validateAuditEvent(event audit.Event) error { return audit.ValidateAuditEvent(event) }

// ValidateAuditEvent is the exported alias over the same single validator.
func ValidateAuditEvent(event audit.Event) error { return audit.ValidateAuditEvent(event) }

func (g *gateway) appendAuditOutbox(binding *routing.SourceBinding, payload []byte, item queue.Item, now time.Time) error {
	if err := g.ensureStateLoaded(); err != nil {
		return err
	}
	event, err := audit.ParseAndValidate(payload)
	if err != nil {
		return err
	}
	if err := validateAuditEvent(*event); err != nil {
		return err
	}
	g.stateMu.Lock()
	outbox := g.auditOutbox
	g.stateMu.Unlock()
	if outbox == nil {
		return fmt.Errorf("%w: audit outbox unavailable", state.ErrStateLoss)
	}
	return outbox.Append(event.AuditID, item.Topic, item.Key, item.Payload, now)
}

// flushAudit publishes pending suppress_audit records to the platform
// boundary. Cursor/published advance only after a positive producer ACK; a
// negative ACK leaves the entry pending, counts failed and never fakes success
// or drops audit.
func (g *gateway) flushAudit(ctx context.Context) error {
	if err := g.ensureStateLoaded(); err != nil {
		return err
	}
	g.stateMu.Lock()
	outbox := g.auditOutbox
	g.stateMu.Unlock()
	if outbox == nil {
		return fmt.Errorf("%w: audit outbox unavailable", state.ErrStateLoss)
	}
	_, err := outbox.Flush(ctx, func(entry state.Entry) error {
		return g.producer.Produce(ctx, producer.Record{
			Topic: entry.Topic, Key: entry.Key, Value: entry.Payload,
			IdempotencyKey: entry.IdempotencyKey(),
		})
	}, time.Now().UTC())
	return err
}

type suppressAuditRecord struct {
	Event          string   `json:"event"`
	Action         string   `json:"action"`
	Outcome        string   `json:"outcome"`
	OutcomeCode    string   `json:"outcome_code"`
	SuppressionID  string   `json:"suppression_id"`
	SuppressionIDs []string `json:"suppression_ids"`
	ReasonCode     string   `json:"reason_code"`
	SID            uint32   `json:"sid"`
	Rev            uint32   `json:"rev"`
	Tuple          *struct {
		SrcIP    string `json:"src_ip"`
		SrcPort  *int   `json:"src_port"`
		DstIP    string `json:"dst_ip"`
		DstPort  *int   `json:"dst_port"`
		Protocol string `json:"protocol"`
	} `json:"tuple"`
}

// applySuppressAuditToActiveTable keeps the gateway-side active suppression
// view in sync with accepted suppress_audit control records so the pairing
// engine can validate pcap_suppressed suppression_id values against the active
// table (unknown/mismatched ids are counted, never accepted silently).
func (g *gateway) applySuppressAuditToActiveTable(payload []byte) {
	var record suppressAuditRecord
	if err := json.Unmarshal(payload, &record); err != nil {
		return
	}
	action := strings.ToLower(strings.TrimSpace(record.Event))
	if action == "" {
		action = strings.ToLower(strings.TrimSpace(record.Action))
	}
	changed := false
	g.suppressMu.Lock()
	if g.activeSuppressions == nil {
		g.activeSuppressions = map[string]sideband.ActiveSuppression{}
	}
	remove := func(id string) {
		if id == "" {
			return
		}
		if _, exists := g.activeSuppressions[id]; exists {
			delete(g.activeSuppressions, id)
			changed = true
		}
	}
	switch action {
	case "applied":
		id := record.SuppressionID
		if id == "" && len(record.SuppressionIDs) > 0 {
			id = record.SuppressionIDs[0]
		}
		if id != "" {
			entry := g.activeSuppressions[id]
			entry.SuppressionID = id
			if record.ReasonCode != "" {
				entry.ReasonCode = record.ReasonCode
			}
			if record.Tuple != nil {
				entry.Tuple = sideband.Tuple{
					SrcIP: record.Tuple.SrcIP, DstIP: record.Tuple.DstIP,
					Protocol: record.Tuple.Protocol,
				}
				if record.Tuple.SrcPort != nil {
					entry.Tuple.SrcPort = *record.Tuple.SrcPort
				}
				if record.Tuple.DstPort != nil {
					entry.Tuple.DstPort = *record.Tuple.DstPort
				}
			}
			if record.SID != 0 {
				entry.Members = append(entry.Members, struct {
					SID int `json:"sid"`
					Rev int `json:"rev"`
				}{SID: int(record.SID), Rev: int(record.Rev)})
			}
			g.activeSuppressions[id] = entry
			changed = true
		}
	case "released", "expired":
		remove(record.SuppressionID)
		for _, id := range record.SuppressionIDs {
			remove(id)
		}
	case "fail_open_cleared", "resumed", "capture_all_override_on":
		for id := range g.activeSuppressions {
			if id != "" {
				delete(g.activeSuppressions, id)
				changed = true
			}
		}
	}
	var snapshot []sideband.ActiveSuppression
	for _, entry := range g.activeSuppressions {
		snapshot = append(snapshot, entry)
	}
	g.suppressMu.Unlock()
	if changed {
		g.pairer.SetActiveSuppressions(snapshot)
	}
}

func (g *gateway) drainScopeEvents() []scope.CheckpointEvent {
	events := g.scopes.DrainEvents()
	for _, event := range events {
		g.recordAuditEvent(event.Event, map[string]any{
			"engine": event.Engine, "instance_id": event.InstanceID, "stream": event.Stream,
			"epoch": event.Epoch, "last_seq": event.LastSeq, "prior_epoch": event.PriorEpoch,
			"prior_seq": event.PriorSeq, "detail": event.Detail,
		})
	}
	return events
}

func (g *gateway) recentAuditEvents(limit int) []map[string]any {
	g.auditMu.Lock()
	defer g.auditMu.Unlock()
	if len(g.auditEvents) == 0 {
		return []map[string]any{}
	}
	start := 0
	if len(g.auditEvents) > limit {
		start = len(g.auditEvents) - limit
	}
	out := make([]map[string]any, 0, len(g.auditEvents)-start)
	for _, event := range g.auditEvents[start:] {
		copyEvent := make(map[string]any, len(event))
		for key, value := range event {
			copyEvent[key] = value
		}
		out = append(out, copyEvent)
	}
	return out
}

func (g *gateway) start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	g.cancel = cancel
	if err := g.validateStartupDriftGuard(); err != nil {
		cancel()
		return err
	}
	if g.captureAttestationEnabled {
		if err := validateSidebandSocketMode(g.cfg.SidebandSocket); err != nil {
			cancel()
			return err
		}
	}
	now := time.Now().UTC()
	for _, binding := range g.cfg.Bindings {
		key := scopeKeyForBinding(binding)
		result, err := g.scopes.OpenScope(key, g.cfg.InitialEpoch, now)
		g.drainScopeEvents()
		if err != nil {
			cancel()
			if errors.Is(err, scope.ErrNotInitialized) {
				return fmt.Errorf("open scope %+v: %w (run --init-local-state for fresh install or --reset-local-state after confirmed loss)", key, err)
			}
			return fmt.Errorf("open scope %+v: %w", key, err)
		}
		if result.FailClosed {
			g.recordAuditEvent("scope_failclosed_alarm", map[string]any{
				"engine": binding.Engine, "instance_id": binding.InstanceID, "stream": binding.Stream,
				"epoch": result.Epoch, "checkpoint_loss": result.CheckpointLoss,
				"reason": "local state loss/corruption: refusing send until manual --reset-local-state",
			})
			slog.Error("scope fail-closed alarm; refusing sends until manual reset",
				"engine", binding.Engine, "instance_id", binding.InstanceID, "stream", binding.Stream,
				"epoch", result.Epoch)
		}
	}
	if err := g.openControlScope(now); err != nil {
		cancel()
		return err
	}
	g.drainScopeEvents()

	// Probe the real Kafka client before advertising ready; construction alone
	// never reports ok. Connectivity failure degrades to bounded-queue state.
	if probe, ok := g.producer.(producer.HealthProbe); ok {
		probeCtx, probeCancel := context.WithTimeout(runCtx, time.Second)
		err := probe.Probe(probeCtx)
		probeCancel()
		if err != nil {
			slog.Warn("kafka connectivity probe failed; state remains unavailable", "error", err)
		} else {
			slog.Info("kafka connectivity probe succeeded")
		}
	}

	if err := cleanupStaleReadyFiles(g.cfg.ReadyRoot); err != nil {
		slog.Warn("stale ready cleanup completed with error", "error", err)
	}

	// Start background helpers before binding sockets so alerts can pair as
	// soon as ingress is live.
	g.startPairerLoops(runCtx)
	g.startSidebandLoop(runCtx)
	g.startOutboundWorkers(runCtx)
	g.startAuditFlushLoop(runCtx)
	g.startControlMetrics(runCtx)
	g.startSourceStatusPolling(runCtx)

	if err := validateSocketGroups(g.cfg.Bindings); err != nil {
		g.stopWithCancel()
		return err
	}
	for _, binding := range g.cfg.Bindings {
		readyPath, err := ready.ReadyPath(g.cfg.ReadyRoot, binding.Engine, binding.InstanceID, binding.Stream)
		if err != nil {
			g.stopWithCancel()
			return err
		}
		if err := prepareSocketPath(binding.SocketPath, readyPath, g.cfg.ReadyRoot); err != nil {
			g.stopWithCancel()
			return err
		}
		if binding.Framing == routing.FramingDatagram {
			if err := g.startDatagramBinding(runCtx, binding, readyPath, now); err != nil {
				g.stopWithCancel()
				return err
			}
			continue
		}
		if err := g.startStreamBinding(runCtx, binding, readyPath, now); err != nil {
			g.stopWithCancel()
			return err
		}
	}
	g.startReadyHealthchecks(runCtx)
	slog.Info("gateway ready",
		"version", version, "commit", commit,
		"bindings", len(g.cfg.Bindings),
		"ready_files", len(g.readyFiles))
	return nil
}

func (g *gateway) validateStartupDriftGuard() error {
	if err := routing.ValidateSuricataEVETypes(g.cfg.SuricataEVETypes); err != nil {
		return fmt.Errorf("suricata eve types startup fail-closed drift guard: %w", err)
	}
	return nil
}

func validateSidebandSocketMode(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("sideband_socket %s is not a Unix socket", path)
	}
	if info.Mode().Perm() != 0o660 {
		return fmt.Errorf("sideband_socket %s mode=%04o want 0660", path, info.Mode().Perm())
	}
	return nil
}

func validateSocketGroups(bindings []routing.SourceBinding) error {
	for _, binding := range bindings {
		groupName, err := ingress.SocketGroupForBinding(binding.Engine, binding.Stream)
		if err != nil {
			return fmt.Errorf("binding %s: %w", binding.SourceID, err)
		}
		if _, err := ingress.ResolveSocketGroup(groupName); err != nil {
			return fmt.Errorf("binding %s socket group %s: %w", binding.SourceID, groupName, err)
		}
	}
	return nil
}

func ensureSocketDirectory(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return nil
}

func (g *gateway) startStreamBinding(ctx context.Context, binding routing.SourceBinding, readyPath string, now time.Time) error {
	if err := ensureSocketDirectory(binding.SocketPath); err != nil {
		return err
	}
	groupName, err := ingress.SocketGroupForBinding(binding.Engine, binding.Stream)
	if err != nil {
		return fmt.Errorf("socket group for %s: %w", binding.SocketPath, err)
	}
	listener, err := ingress.Listen(binding.SocketPath, 0o660, groupName)
	if err != nil {
		return fmt.Errorf("listen %s: %w", binding.SocketPath, err)
	}
	g.listeners = append(g.listeners, listener)
	if _, _, err := ready.WriteAfterListen(g.cfg.ReadyRoot, listener.Unix, binding.SocketPath, binding.Engine, binding.InstanceID, binding.Stream, os.Getpid(), now); err != nil {
		return fmt.Errorf("ready write failed for %s: %w", binding.SocketPath, err)
	}
	g.readyFiles = append(g.readyFiles, readyPath)
	bindingCopy := binding
	server := &ingress.Server{
		Listener: listener,
		Bindings: g.routing,
		Handler: func(handlerCtx context.Context, resolved *routing.SourceBinding, conn net.Conn) error {
			return g.handleConnection(handlerCtx, resolved, conn)
		},
	}
	g.servers = append(g.servers, server)
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := server.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			slog.Error("ingress server exited", "socket", bindingCopy.SocketPath, "error", err)
		}
	}()
	return nil
}

func (g *gateway) startDatagramBinding(ctx context.Context, binding routing.SourceBinding, readyPath string, now time.Time) error {
	if err := ensureSocketDirectory(binding.SocketPath); err != nil {
		return err
	}
	groupName, err := ingress.SocketGroupForBinding(binding.Engine, binding.Stream)
	if err != nil {
		return fmt.Errorf("socket group for %s: %w", binding.SocketPath, err)
	}
	listener, err := ingress.ListenDatagram(binding.SocketPath, 0o660, groupName)
	if err != nil {
		return fmt.Errorf("listen datagram %s: %w", binding.SocketPath, err)
	}
	g.datagramListen = append(g.datagramListen, listener)
	if _, _, err := ready.WriteAfterBindStats(g.cfg.ReadyRoot, listener.Unix, binding.SocketPath, binding.Engine, binding.InstanceID, binding.Stream, os.Getpid(), now); err != nil {
		return fmt.Errorf("ready write failed for %s: %w", binding.SocketPath, err)
	}
	g.readyFiles = append(g.readyFiles, readyPath)
	bindingCopy := binding
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		g.serveDatagram(ctx, listener, &bindingCopy)
	}()
	return nil
}

func (g *gateway) openControlScope(now time.Time) error {
	if g.cfg.ControlMetricIntervalMS <= 0 {
		return nil
	}
	binding := routing.SourceBinding{
		SourceID:             "gateway-control-metric",
		ProbeID:              g.cfg.ProbeID,
		Iface:                g.cfg.Iface,
		Engine:               "gateway",
		Stream:               "control_metric",
		PayloadSchemaVersion: "xbits.control_metric.v1",
		InstanceID:           g.cfg.GatewayInstanceID,
		CapturePointID:       g.cfg.GatewayCapturePointID,
		Framing:              routing.FramingNewline,
		SocketPath:           "/run/xbits/internal/gateway-control-metric.sock",
		PeerUID:              1,
	}
	if binding.CapturePointID == "" {
		binding.CapturePointID = "gateway"
	}
	if err := routing.ValidateBinding(binding, routing.DefaultRoutes()); err != nil {
		return fmt.Errorf("gateway control metric binding: %w", err)
	}
	key := scopeKeyForBinding(binding)
	result, err := g.scopes.OpenScope(key, g.cfg.InitialEpoch, now)
	if err != nil {
		return fmt.Errorf("open gateway control scope: %w", err)
	}
	if result.FailClosed {
		g.recordAuditEvent("scope_failclosed_alarm", map[string]any{
			"engine": key.Engine, "instance_id": key.InstanceID, "stream": key.Stream,
			"epoch": result.Epoch, "reason": "control_metric scope fail-closed until manual reset",
		})
		slog.Error("gateway control scope fail-closed alarm; refusing sends until manual reset")
	}
	g.controlBinding = &binding
	return nil
}

func scopeKeyForBinding(binding routing.SourceBinding) scope.ScopeKey {
	return scope.ScopeKey{
		ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
		InstanceID: binding.InstanceID, Stream: binding.Stream,
	}
}

func cleanupStaleReadyFiles(root string) error {
	dir := filepath.Join(root, "ready")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".ready") {
			continue
		}
		if _, err := ready.CleanupStale(root, filepath.Join(dir, entry.Name()), pidAlive, statSocketInode); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func statSocketInode(path string) (uint64, bool) {
	inode, err := ready.SocketInode(path)
	if err != nil {
		return 0, false
	}
	return inode, true
}

func prepareSocketPath(socketPath, readyPath, readyRoot string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket path %s", socketPath)
	}
	if _, statErr := os.Stat(readyPath); statErr == nil {
		stale, cleanupErr := ready.CleanupStale(readyRoot, readyPath, pidAlive, statSocketInode)
		if cleanupErr != nil {
			// Fail closed: never remove a socket when stale state cannot be
			// confirmed (it may belong to a live gateway).
			return fmt.Errorf("cannot confirm ready marker %s stale; refusing to remove socket %s: %w", readyPath, socketPath, cleanupErr)
		}
		if !stale {
			return fmt.Errorf("socket %s is owned by a live gateway ready marker", socketPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("cannot stat ready marker %s; refusing to remove socket %s: %w", readyPath, socketPath, statErr)
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket %s: %w", socketPath, err)
	}
	return nil
}

type admissionResult struct {
	Accepted   bool
	AuditAcked bool
	Epoch      int64
	Seq        int64
	Reason     string
}

func (g *gateway) handleConnection(ctx context.Context, binding *routing.SourceBinding, conn net.Conn) error {
	key := scopeKeyForBinding(*binding)
	connectionID := fmt.Sprintf("%s-%d", binding.SourceID, time.Now().UnixNano())
	if err := g.scopes.Acquire(key, connectionID); err != nil {
		if errors.Is(err, scope.ErrBusy) {
			g.metrics.busyRejections.Add(1)
			g.metrics.recordRejected("busy")
			slog.Warn("source connection rejected: busy", "scope", key)
		}
		return err
	}
	defer func() { _ = g.scopes.Release(key, connectionID) }()
	g.shimMu.Lock()
	g.activeConns[binding.SourceID]++
	g.shimMu.Unlock()
	defer func() {
		g.shimMu.Lock()
		g.activeConns[binding.SourceID]--
		g.shimMu.Unlock()
	}()

	auditStream := binding.Engine == "recorder" && binding.Stream == "suppress_audit"
	alertStream := binding.Engine == "suricata" && binding.Stream == "alert"
	ackMode := false
	var ackMu sync.Mutex
	var pending sync.WaitGroup
	prevDone := make(chan struct{})
	close(prevDone)
	defer pending.Wait()
	sendAck := func(result admissionResult) {
		if !auditStream || !ackMode {
			return
		}
		ackMu.Lock()
		defer ackMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		_ = ingress.WriteAuditAck(conn, ingress.AuditAck{
			Schema: ingress.AuditAckSchema, AuditAcked: result.AuditAcked, Accepted: result.Accepted,
			Epoch: result.Epoch, Seq: result.Seq, Reason: result.Reason,
			At: time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		})
		_ = conn.SetWriteDeadline(time.Time{})
	}

	reader := bufio.NewReader(conn)
	limits := ingress.DefaultLimits()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		frame, err := ingress.ReadFrame(reader, binding, limits)
		if err != nil {
			if errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var frameErr *ingress.FrameError
			if errors.As(err, &frameErr) {
				g.metrics.recordRejected(frameErr.Reason)
				g.recordAuditEvent("ingress_frame_rejected", map[string]any{
					"binding": binding.SourceID, "reason": frameErr.Reason, "detail": frameErr.Detail,
				})
				slog.Warn("ingress frame rejected", "binding", binding.SourceID, "reason", frameErr.Reason, "detail", frameErr.Detail)
				if auditStream {
					sendAck(admissionResult{Accepted: false, AuditAcked: false, Reason: frameErr.Reason})
				}
				if frameErr.Reason == "oversized_frame" && binding.Framing == routing.FramingNewline {
					// readNewlineFrame already drained to the next LF.
					continue
				}
				if frameErr.Reason == "truncated_frame" {
					return nil
				}
				// length_prefix oversized cannot be resynchronized safely.
				return nil
			}
			return err
		}
		g.noteFrame(binding.SourceID)
		if auditStream && !ackMode && ingress.IsAuditAckCapability(frame.Payload) {
			// Capability declaration only on recorder/suppress_audit; never
			// consumes seq and never enters the audit event stream.
			ackMode = true
			continue
		}
		route, epoch, seq, now, rejected, err := g.prepareFrame(binding, frame, connectionID)
		if err != nil {
			g.handleAdmissionError(binding, err)
			if auditStream {
				sendAck(admissionResult{Accepted: false, AuditAcked: false, Reason: rejectionReason(err)})
			}
			return err
		}
		if rejected != nil {
			sendAck(*rejected)
			continue
		}
		if alertStream {
			done := make(chan struct{})
			waitPrev := prevDone
			prevDone = done
			payload := append([]byte(nil), frame.Payload...)
			routeCopy := route
			pending.Add(1)
			g.wg.Add(1)
			go func() {
				defer g.wg.Done()
				defer pending.Done()
				defer close(done)
				capture := g.pairAlertCapture(ctx, binding, payload)
				<-waitPrev
				result, finishErr := g.finishFrame(binding, payload, routeCopy, epoch, seq, now, capture)
				if finishErr != nil {
					g.handleAdmissionError(binding, finishErr)
				}
				sendAck(result)
			}()
			continue
		}
		result, finishErr := g.finishFrame(binding, frame.Payload, route, epoch, seq, now, nil)
		sendAck(result)
		if finishErr != nil {
			g.handleAdmissionError(binding, finishErr)
			return finishErr
		}
	}
}

func (g *gateway) noteFrame(sourceID string) {
	g.shimMu.Lock()
	g.lastFrame[sourceID] = time.Now().UTC()
	g.shimMu.Unlock()
}

func rejectionReason(err error) string {
	switch {
	case errors.Is(err, scope.ErrCheckpointWriteFail):
		return "checkpoint_write_failed"
	case errors.Is(err, scope.ErrFailClosed):
		return "scope_fail_closed"
	default:
		return "internal_error"
	}
}

func (g *gateway) handleAdmissionError(binding *routing.SourceBinding, err error) {
	if errors.Is(err, scope.ErrFailClosed) || errors.Is(err, scope.ErrCheckpointWriteFail) {
		g.metrics.checkpointFailures.Add(1)
		g.drainScopeEvents()
		slog.Error("scope fail-closed on checkpoint write failure", "binding", binding.SourceID, "error", err)
	}
}

func (g *gateway) serveDatagram(ctx context.Context, listener *ingress.DatagramListener, binding *routing.SourceBinding) {
	key := scopeKeyForBinding(*binding)
	connectionID := fmt.Sprintf("datagram-%s", binding.SourceID)
	if err := g.scopes.Acquire(key, connectionID); err != nil {
		slog.Error("datagram scope acquire failed", "binding", binding.SourceID, "error", err)
		return
	}
	defer func() { _ = g.scopes.Release(key, connectionID) }()
	limits := binding.EffectiveLimits()
	maxRead := limits.MaxFrameBytes
	if limits.MaxPayloadBytes > maxRead {
		maxRead = limits.MaxPayloadBytes
	}
	buffer := make([]byte, maxRead+1)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = listener.Unix.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, truncated, credentials, err := ingress.ReadDatagramWithCredentials(listener.Unix, buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || ctx.Err() != nil {
				return
			}
			if strings.Contains(err.Error(), "SCM_CREDENTIALS") {
				g.metrics.authFailures.Add(1)
				g.metrics.recordRejected("auth_failed")
			}
			slog.Warn("datagram read failed", "socket", listener.SocketPath, "error", err)
			continue
		}
		resolved, ok := g.routing.LookupBinding(listener.SocketPath, credentials.UID)
		if !ok {
			g.metrics.authFailures.Add(1)
			g.metrics.recordRejected("auth_failed")
			slog.Warn("datagram rejected: unregistered peer UID", "socket", listener.SocketPath, "peer_uid", credentials.UID)
			continue
		}
		if truncated || int64(n) > maxRead {
			g.metrics.recordRejected("oversized_frame")
			slog.Warn("datagram rejected: oversized_frame", "binding", resolved.SourceID)
			continue
		}
		frame, err := ingress.DecodeDatagramFrame(append([]byte(nil), buffer[:n]...), resolved, ingress.DefaultLimits())
		if err != nil {
			g.metrics.recordRejected("invalid_frame")
			slog.Warn("datagram frame rejected", "binding", resolved.SourceID, "error", err)
			continue
		}
		g.noteFrame(resolved.SourceID)
		route, epoch, seq, now, rejected, err := g.prepareFrame(resolved, frame, connectionID)
		if err != nil {
			g.handleAdmissionError(resolved, err)
			return
		}
		if rejected != nil {
			continue
		}
		if _, err := g.finishFrame(resolved, frame.Payload, route, epoch, seq, now, nil); err != nil {
			g.handleAdmissionError(resolved, err)
			return
		}
	}
}

func (g *gateway) prepareFrame(binding *routing.SourceBinding, frame *ingress.Frame, connectionID string) (routing.Route, int64, int64, time.Time, *admissionResult, error) {
	route, ok := g.routing.LookupRoute(binding.Engine, binding.Stream)
	if !ok {
		g.metrics.recordRejected("route_missing")
		return routing.Route{}, 0, 0, time.Time{}, nil, fmt.Errorf("route disappeared for %s/%s", binding.Engine, binding.Stream)
	}
	if binding.Engine == "recorder" && binding.Stream == "suppress_audit" {
		// Strict single-validator publish gate: malformed/invalid audit events
		// are rejected before any seq allocation and never ACKed/published.
		if _, err := audit.ParseAndValidate(frame.Payload); err != nil {
			g.metrics.recordRejected("audit_validation_failed")
			g.metrics.recordAuditRejected()
			g.recordAuditEvent("suppress_audit_rejected", map[string]any{
				"binding": binding.SourceID, "reason": "audit_validation_failed", "detail": err.Error(),
			})
			slog.Warn("suppress_audit rejected by strict validator", "binding", binding.SourceID, "error", err)
			return routing.Route{}, 0, 0, time.Time{}, &admissionResult{Accepted: false, AuditAcked: false, Reason: "audit_validation_failed"}, nil
		}
	}
	// Admission validation before any seq allocation. For payload_encoding=json
	// this only checks UTF-8 well-formedness and never parses JSON.
	if err := envelope.ValidateRawPayload(frame.Payload, route.PayloadEncoding); err != nil {
		g.metrics.recordRejected("payload_encoding_invalid")
		g.recordAuditEvent("frame_rejected_before_admission", map[string]any{
			"binding": binding.SourceID, "reason": "payload_encoding_invalid", "detail": err.Error(),
		})
		slog.Warn("frame rejected before admission", "binding", binding.SourceID, "reason", "payload_encoding_invalid", "detail", err.Error())
		return routing.Route{}, 0, 0, time.Time{}, &admissionResult{Accepted: false, AuditAcked: false, Reason: "payload_encoding_invalid"}, nil
	}
	key := scopeKeyForBinding(*binding)
	now := time.Now().UTC()
	epoch, seq, err := g.scopes.NextSeq(key, connectionID, now)
	if err != nil {
		reason := rejectionReason(err)
		g.metrics.recordRejected(reason)
		return routing.Route{}, 0, 0, time.Time{}, nil, err
	}
	g.metrics.recordAdmitted(queue.LaneForBinding(binding.Engine, binding.Stream))
	return route, epoch, seq, now, nil, nil
}

func (g *gateway) finishFrame(binding *routing.SourceBinding, payload []byte, route routing.Route, epoch, seq int64, now time.Time, capture *envelope.Capture) (admissionResult, error) {
	buildInput := envelope.BuildInput{
		Binding: *binding,
		Route:   route,
		Epoch:   epoch,
		Seq:     seq,
		Now:     now,
		Payload: payload,
		Capture: capture,
	}
	event, err := envelope.Build(buildInput)
	if err != nil {
		g.recordPostAdmissionDrop(binding, route, "envelope_build_failed", seq)
		return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "envelope_build_failed"}, nil
	}
	encoded, err := envelope.Encode(event)
	if err != nil {
		g.recordPostAdmissionDrop(binding, route, "encode_failed", seq)
		return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "encode_failed"}, nil
	}
	item := queue.Item{
		Engine:     binding.Engine,
		InstanceID: binding.InstanceID,
		Stream:     binding.Stream,
		Priority:   route.Priority,
		Epoch:      epoch,
		Seq:        seq,
		Topic:      route.Topic,
		Key:        producer.PartitionKey(binding.ProbeID, binding.Iface, binding.Engine, binding.Stream),
		Payload:    encoded,
	}
	lane := queue.LaneForBinding(binding.Engine, binding.Stream)
	accepted, err := g.queues.Enqueue(lane, item)
	if err != nil {
		if errors.Is(err, queue.ErrAuditNotAccepted) {
			g.metrics.recordRejected("suppress_audit_not_accepted")
			g.metrics.recordAuditRejected()
			g.recordAuditEvent("suppress_audit_not_accepted", map[string]any{
				"binding": binding.SourceID, "seq": seq, "epoch": epoch,
				"audit_acked": false, "reason": "control_lane_cannot_accept_audit",
			})
			slog.Warn("suppress_audit not accepted; audit_acked=false", "seq", seq, "binding", binding.SourceID)
			return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "suppress_audit_not_accepted"}, nil
		}
		g.metrics.recordRejected("queue_error")
		return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "queue_error"}, err
	}
	if !accepted {
		g.metrics.recordRejected("queue_full")
		return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "queue_full"}, nil
	}
	if binding.Engine == "recorder" && binding.Stream == "suppress_audit" {
		if err := g.appendAuditOutbox(binding, payload, item, now); err != nil {
			g.metrics.recordRejected("audit_ledger_write_failed")
			g.metrics.recordAuditRejected()
			// Roll back the just-enqueued marker so accepted=false leaves no
			// stale queue item that could be processed later; seq remains
			// consumed (never reused) and the drop is still counted.
			g.queues.Remove(lane, item)
			g.queues.RecordDrop(lane, item, "audit_ledger_write_failed")
			g.recordAuditEvent("suppress_audit_ledger_failed", map[string]any{
				"binding": binding.SourceID, "seq": seq, "epoch": epoch,
				"audit_acked": false, "reason": "audit_ledger_write_failed", "detail": err.Error(),
			})
			slog.Error("suppress_audit local ledger write failed; audit_acked=false", "seq", seq, "error", err)
			return admissionResult{Accepted: false, AuditAcked: false, Epoch: epoch, Seq: seq, Reason: "audit_ledger_write_failed"}, nil
		}
		g.metrics.recordAuditAccepted()
		g.applySuppressAuditToActiveTable(payload)
		return admissionResult{Accepted: true, AuditAcked: true, Epoch: epoch, Seq: seq}, nil
	}
	return admissionResult{Accepted: true, AuditAcked: true, Epoch: epoch, Seq: seq}, nil
}

func (g *gateway) admitFrame(ctx context.Context, binding *routing.SourceBinding, frame *ingress.Frame, connectionID string) error {
	route, epoch, seq, now, rejected, err := g.prepareFrame(binding, frame, connectionID)
	if err != nil {
		return err
	}
	if rejected != nil {
		// Preserve direct-call behavior: pre-admission rejection is handled by caller/connection.
		if rejected.Reason == "payload_encoding_invalid" {
			return nil
		}
		return nil
	}
	var capture *envelope.Capture
	if binding.Engine == "suricata" && binding.Stream == "alert" {
		capture = g.pairAlertCapture(ctx, binding, frame.Payload)
	}
	_, finishErr := g.finishFrame(binding, frame.Payload, route, epoch, seq, now, capture)
	return finishErr
}

func (g *gateway) recordPostAdmissionDrop(binding *routing.SourceBinding, route routing.Route, reason string, seq int64) {
	lane := queue.LaneForBinding(binding.Engine, binding.Stream)
	g.queues.RecordDrop(lane, queue.Item{
		Engine: binding.Engine, Stream: binding.Stream, Priority: route.Priority, Seq: seq,
	}, reason)
	g.metrics.recordRejected(reason)
	g.recordAuditEvent("post_admission_drop", map[string]any{
		"binding": binding.SourceID, "engine": binding.Engine, "stream": binding.Stream,
		"seq": seq, "reason": reason,
	})
	slog.Warn("admitted frame dropped", "binding", binding.SourceID, "seq", seq, "reason", reason)
}

func (g *gateway) pairAlertCapture(ctx context.Context, binding *routing.SourceBinding, payload []byte) *envelope.Capture {
	if !g.captureAttestationEnabled || g.sideband == nil {
		// Explicitly disabled or unconfigured attestation: forward the alert
		// immediately without registering a pairing frame or waiting a window.
		return nil
	}
	if g.pairAlertHook != nil {
		g.pairAlertHook()
	}
	correlationID, err := sideband.NewCorrelationID()
	if err != nil {
		return nil
	}
	transportConnectionID := g.sideband.ConnectionID()
	if transportConnectionID == "" {
		transportConnectionID = "conn-unconnected"
	}
	resultCh := g.pairer.Register(transportConnectionID, correlationID, true, binding.Engine, binding.Stream, time.Now())
	request := sideband.CaptureRequest{
		Schema:                sideband.RequestSchemaV1,
		TransportConnectionID: transportConnectionID,
		CorrelationID:         correlationID,
		ProbeID:               binding.ProbeID,
		Iface:                 binding.Iface,
		RecorderInstanceID:    g.cfg.RecorderInstanceID,
		PcapState:             "pending",
	}
	if g.sideband.Connected() {
		if err := g.sideband.SendRequest(request, payload); err != nil {
			slog.Warn("sideband capture request send failed", "correlation_id", correlationID, "error", err)
			if !errors.Is(err, sideband.ErrConnectionChanged) {
				// Drop the stale transport so the reader loop reconnects instead
				// of continuing to send requests into a broken connection.
				_ = g.sideband.Close()
			}
		}
	}
	timer := time.NewTimer(g.pairer.Window() + 2*time.Millisecond)
	defer timer.Stop()
	fromResult := func(result sideband.PairResult) *envelope.Capture {
		if result.Status == "timed_out" {
			g.metrics.captureAttestTimeoutTotal.Add(1)
		}
		if result.Status == "paired" && result.Capture != nil {
			return envelope.CaptureFromAttest(result.Capture.PcapState, result.Capture.SuppressionID, result.Capture.ReasonCode)
		}
		return nil
	}
	select {
	case result := <-resultCh:
		return fromResult(result)
	case <-ctx.Done():
		return nil
	case <-timer.C:
		g.pairer.Expire(time.Now())
		select {
		case result := <-resultCh:
			return fromResult(result)
		default:
			return nil
		}
	}
}

func (g *gateway) startPairerLoops(ctx context.Context) {
	interval := g.pairer.Window() / 10
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	if interval > 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		cleanupTicker := time.NewTicker(time.Minute)
		defer cleanupTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				g.pairer.Expire(now)
			case now := <-cleanupTicker.C:
				g.pairer.Cleanup(now, 5*time.Minute)
			}
		}
	}()
}

func (g *gateway) startSidebandLoop(ctx context.Context) {
	if !g.captureAttestationEnabled || g.sideband == nil || g.cfg.SidebandSocket == "" {
		return
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		for {
			if ctx.Err() != nil {
				return
			}
			dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			err := g.sideband.Dial(dialCtx)
			cancel()
			if err != nil {
				if !sleepContext(ctx, defaultSidebandDialRetry) {
					return
				}
				continue
			}
			slog.Info("sideband connected", "connection_id", g.sideband.ConnectionID())
			for {
				attestation, err := g.sideband.ReadAttest()
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("sideband connection lost", "error", err)
					}
					_ = g.sideband.Close()
					break
				}
				uid, pid, ok := g.sideband.VerifiedPeerUID()
				if !ok {
					g.recordAuditEvent("capture_attest_peer_missing", map[string]any{
						"correlation_id":          attestation.CorrelationID,
						"transport_connection_id": attestation.TransportConnectionID,
					})
					continue
				}
				g.deliverSidebandAttestation(uid, pid, *attestation, time.Now())
			}
			if !sleepContext(ctx, defaultSidebandDialRetry) {
				return
			}
		}
	}()
}

// sidebandBindingForUID resolves the pre-registered recorder binding from the
// actual SO_PEERCRED UID observed on the live connection, never blindly from a
// config echo.
func (g *gateway) sidebandBindingForUID(uid uint32) string {
	for _, binding := range g.cfg.Bindings {
		if binding.Engine == "recorder" && binding.Stream == "suppress_audit" && binding.PeerUID == uid {
			return binding.InstanceID
		}
	}
	if uid == g.cfg.SidebandUID {
		return g.cfg.RecorderInstanceID
	}
	return ""
}

// deliverSidebandAttestation feeds one attestation using actual observed peer
// UID/PID and pre-registered binding; wrong UID/binding are rejected as forged.
func (g *gateway) deliverSidebandAttestation(uid uint32, pid int32, attestation sideband.CaptureAttest, now time.Time) {
	binding := g.sidebandBindingForUID(uid)
	g.pairer.Deliver(sideband.AttestStep{
		PeerUID: int(uid),
		Binding: binding,
		Attest:  attestation,
	}, now)
	if binding == "" {
		g.recordAuditEvent("capture_attest_forged_peer", map[string]any{
			"peer_uid": uid, "peer_pid": pid,
			"correlation_id":          attestation.CorrelationID,
			"transport_connection_id": attestation.TransportConnectionID,
			"reason":                  "observed SO_PEERCRED UID/binding not registered",
		})
	}
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (g *gateway) startOutboundWorkers(ctx context.Context) {
	lanes := []string{queue.LaneSuricata, queue.LaneZeek, queue.LaneNDPI, queue.LaneControl}
	for _, lane := range lanes {
		laneName := lane
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			g.outboundWorker(ctx, laneName)
		}()
	}
}

func (g *gateway) outboundWorker(ctx context.Context, lane string) {
	for {
		if ctx.Err() != nil {
			return
		}
		item, ok := g.queues.Dequeue(lane)
		if !ok {
			if !sleepContext(ctx, 2*time.Millisecond) {
				return
			}
			continue
		}
		if item.Engine == "recorder" && item.Stream == "suppress_audit" {
			// Durable audit outbox: only a positive platform ACK advances
			// cursor/published; negative ACK keeps the entry for retry.
			if err := g.flushAudit(ctx); err != nil {
				g.metrics.recordDeliveryFailure(lane)
				g.metrics.mu.Lock()
				g.metrics.auditFlushFailedTotal++
				g.metrics.mu.Unlock()
				slog.Warn("suppress_audit flush failed; retained for retry",
					"lane", lane, "seq", item.Seq, "error", err)
				continue
			}
			// flushAudit publishes all pending audit entries in order; the
			// queued marker item may represent an already flushed entry.
			g.metrics.recordDelivered(lane)
			continue
		}
		err := g.producer.Produce(ctx, producer.Record{
			Topic: item.Topic,
			Key:   item.Key,
			Value: item.Payload,
		})
		if err != nil {
			g.metrics.recordDeliveryFailure(lane)
			g.queues.RecordDrop(lane, *item, "kafka_unavailable")
			g.recordAuditEvent("kafka_delivery_failed", map[string]any{
				"lane": lane, "engine": item.Engine, "stream": item.Stream,
				"seq": item.Seq, "topic": item.Topic, "error": err.Error(),
			})
			slog.Warn("kafka delivery failed; frame dropped after admission",
				"lane", lane, "engine", item.Engine, "stream", item.Stream,
				"seq", item.Seq, "topic", item.Topic, "error", err)
			continue
		}
		if g.stateStore != nil && g.stateStore.Initialized() {
			if err := g.stateStore.RecordProgress(g.cfg.ProbeID, g.cfg.Iface, item.Engine, item.InstanceID, item.Stream, item.Topic, item.Epoch, item.Seq, time.Now().UTC()); err != nil {
				g.metrics.mu.Lock()
				g.metrics.progressWriteFailedTotal++
				g.metrics.mu.Unlock()
				g.recordAuditEvent("progress_write_failed", map[string]any{
					"engine": item.Engine, "stream": item.Stream, "seq": item.Seq, "error": err.Error(),
				})
			}
		}
		g.metrics.recordDelivered(lane)
	}
}

func (g *gateway) auditOutboxSnapshot() map[string]any {
	g.stateMu.Lock()
	outbox := g.auditOutbox
	g.stateMu.Unlock()
	g.auditMu.Lock()
	alarm := g.auditStateAlarm
	g.auditMu.Unlock()
	result := map[string]any{"alarm": alarm}
	if outbox == nil {
		return result
	}
	stats := outbox.Stats()
	result["cursor"] = stats.Cursor
	result["published"] = stats.Published
	result["failed"] = stats.Failed
	result["pending"] = outbox.Pending()
	return result
}

func (g *gateway) startAuditFlushLoop(ctx context.Context) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := g.ensureStateLoaded(); err != nil {
					continue
				}
				g.stateMu.Lock()
				outbox := g.auditOutbox
				g.stateMu.Unlock()
				if outbox == nil || outbox.Pending() == 0 {
					continue
				}
				if err := g.flushAudit(ctx); err != nil {
					g.metrics.mu.Lock()
					g.metrics.auditFlushFailedTotal++
					g.metrics.mu.Unlock()
				}
			}
		}
	}()
}

func (g *gateway) startControlMetrics(ctx context.Context) {
	if g.cfg.ControlMetricIntervalMS <= 0 || g.controlBinding == nil {
		return
	}
	interval := time.Duration(g.cfg.ControlMetricIntervalMS) * time.Millisecond
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := g.emitControlMetric(time.Now().UTC()); err != nil {
					slog.Warn("control_metric emission failed", "error", err)
				}
			}
		}
	}()
}

var contractAttestCounters = []string{
	"accepted",
	"capture_attest_timeout_total",
	"capture_attest_duplicate_total",
	"capture_attest_orphan_total",
	"capture_attest_forged_total",
	"capture_attest_wrong_connection_total",
	"late_capture_attest_total",
	"capture_attest_rejected_total",
	"capture_attest_unknown_rejected_total",
	"capture_attest_suppression_mismatch_total",
}

func (g *gateway) emitControlMetric(now time.Time) error {
	route, ok := g.routing.LookupRoute("gateway", "control_metric")
	if !ok {
		return errors.New("gateway/control_metric route missing")
	}
	binding := *g.controlBinding
	scopeEvents := g.drainScopeEvents()
	scopeCounters := g.scopes.Counters()

	queueDepth := map[string]int{}
	queueBytes := map[string]int64{}
	dropped := map[string]int64{}
	gap := map[string]int64{}
	admitted := map[string]int64{}
	delivered := map[string]int64{}
	droppedByReason := map[string]int64{}
	lanes := []string{queue.LaneSuricata, queue.LaneZeek, queue.LaneNDPI, queue.LaneControl}
	for _, lane := range lanes {
		snapshot, exists := g.queues.Snapshot(lane)
		if !exists {
			continue
		}
		queueDepth[lane] = snapshot.Depth
		queueBytes[lane] = snapshot.Bytes
		dropped[lane] = snapshot.DroppedTotal
		for key, value := range snapshot.Dropped {
			droppedByReason[fmt.Sprintf("%s/%s/%s/%s", key.Engine, key.Stream, key.Priority, key.Reason)] += value
		}
	}
	g.metrics.mu.Lock()
	for _, lane := range lanes {
		admitted[lane] = g.metrics.admittedByLane[lane]
		delivered[lane] = g.metrics.deliveredByLane[lane]
		gapValue := admitted[lane] - delivered[lane]
		if gapValue < 0 {
			gapValue = 0
		}
		gap[lane] = gapValue
	}
	rejectedSnapshot := g.metrics.snapshotMap(g.metrics.rejectedByReason)
	deliveryFailures := g.metrics.snapshotMap(g.metrics.deliveryFailuresByLane)
	auditAccepted := g.metrics.auditAcceptedTotal
	auditRejected := g.metrics.auditRejectedTotal
	auditAckedFalse := g.metrics.auditAckedFalseTotal
	auditDropped := g.metrics.auditDroppedTotal
	auditFlushFailed := g.metrics.auditFlushFailedTotal
	progressWriteFailed := g.metrics.progressWriteFailedTotal
	controlMetricRejected := g.metrics.controlMetricRejected
	controlMetricEnqueued := g.metrics.controlMetricEnqueued
	readyFailures := g.metrics.readyHealthcheckFailures
	sourcePolls := g.metrics.sourceStatusPolls
	sourceErrorsTotal := g.metrics.sourceStatusErrors
	g.metrics.mu.Unlock()

	pairerSnapshot := g.pairer.Snapshot()
	captureAttest := map[string]int64{}
	for _, name := range contractAttestCounters {
		captureAttest[name] = pairerSnapshot.Counters[name]
	}
	for name, value := range pairerSnapshot.Counters {
		captureAttest[name] = value
	}

	kafkaStats := g.producer.Stats()
	payload := map[string]any{
		"queue_depth":                        queueDepth,
		"queue_bytes":                        queueBytes,
		"dropped_total":                      dropped,
		"dropped_by_reason":                  droppedByReason,
		"gap_count":                          gap,
		"admitted_total":                     admitted,
		"delivered_total":                    delivered,
		"kafka_state":                        kafkaStats.State,
		"kafka":                              map[string]any{"state": kafkaStats.State, "produced": kafkaStats.Produced, "failed": kafkaStats.Failed, "retries": kafkaStats.Retries},
		"kafka_retries":                      kafkaStats.Retries,
		"kafka_failures":                     kafkaStats.Failed,
		"checkpoint_filesystem":              scope.CheckpointFilesystem(g.cfg.CheckpointRoot),
		"checkpoint_require_tmpfs":           g.cfg.RequireTmpfs,
		"checkpoint_counters":                scopeCounters,
		"checkpoint_events":                  scopeEvents,
		"rejected_total":                     rejectedSnapshot,
		"delivery_failures":                  deliveryFailures,
		"delivery_failures_total":            g.metrics.deliveryFailuresTotal.Load(),
		"audit_accepted_total":               auditAccepted,
		"audit_rejected_total":               auditRejected,
		"audit_acked_false_total":            auditAckedFalse,
		"audit_acked":                        map[string]any{"accepted_total": auditAccepted, "rejected_total": auditRejected, "acked_false_total": auditAckedFalse},
		"audit_dropped_total":                auditDropped,
		"audit_flush_failed_total":           auditFlushFailed,
		"progress_write_failed_total":        progressWriteFailed,
		"progress":                           g.stateStore.SnapshotProgress(),
		"audit_outbox":                       g.auditOutboxSnapshot(),
		"capture_attest":                     captureAttest,
		"capture_attestation_enabled":        g.captureAttestationEnabled,
		"capture_attest_pending":             pairerSnapshot.Pending,
		"capture_attest_active_suppressions": pairerSnapshot.ActiveSuppressions,
		"capture_attest_audit_limit":         pairerSnapshot.AuditLimit,
		"capture_attest_audit_evicted":       pairerSnapshot.AuditEvicted,
		"control_metric_rejected_total":      controlMetricRejected,
		"control_metric_enqueued_total":      controlMetricEnqueued,
		"ready_healthcheck_failures":         readyFailures,
		"source_status_polls":                sourcePolls,
		"source_status_errors_total":         sourceErrorsTotal,
		"audit_events":                       g.recentAuditEvents(64),
	}
	for name, value := range captureAttest {
		payload[name] = value
	}

	g.shimMu.Lock()
	sourceStatus := make(map[string]sourcestatus.Status, len(g.sourceStatus))
	for key, value := range g.sourceStatus {
		sourceStatus[key] = value
	}
	sourceDeltas := make(map[string]map[string]sourcestatus.StatusDelta, len(g.sourceDeltas))
	for key, value := range g.sourceDeltas {
		copied := make(map[string]sourcestatus.StatusDelta, len(value))
		for stream, delta := range value {
			copied[stream] = delta
		}
		sourceDeltas[key] = copied
	}
	sourceErrors := make(map[string]string, len(g.sourceErrors))
	for key, value := range g.sourceErrors {
		sourceErrors[key] = value
	}
	shimHealth := map[string]any{}
	for _, cfgBinding := range g.cfg.Bindings {
		lastFrame, seen := g.lastFrame[cfgBinding.SourceID]
		entry := map[string]any{
			"connected":          g.activeConns[cfgBinding.SourceID] > 0,
			"active_connections": g.activeConns[cfgBinding.SourceID],
			"no_data":            !seen,
		}
		if seen {
			entry["last_frame_at"] = lastFrame.Format("2006-01-02T15:04:05.000000Z")
			entry["heartbeat_age_ms"] = now.Sub(lastFrame).Milliseconds()
		}
		shimHealth[cfgBinding.SourceID] = entry
	}
	g.shimMu.Unlock()
	var shimAcceptTotal, shimAuthFailedTotal int64
	for _, server := range g.servers {
		shimAcceptTotal += server.AcceptTotal.Load()
		shimAuthFailedTotal += server.AuthFailedTotal.Load()
	}
	payload["source_status"] = sourceStatus
	payload["source_status_deltas"] = sourceDeltas
	payload["source_status_errors"] = sourceErrors
	payload["shim_health"] = shimHealth
	payload["shim_accept_total"] = shimAcceptTotal
	payload["shim_auth_failed_total"] = shimAuthFailedTotal
	payload["busy_rejections_total"] = scopeCounters.BusyRejectTotal

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	key := scopeKeyForBinding(binding)
	connectionID := "gateway-control-" + g.cfg.GatewayInstanceID
	if err := g.scopes.Acquire(key, connectionID); err != nil {
		return err
	}
	defer func() { _ = g.scopes.Release(key, connectionID) }()
	epoch, seq, err := g.scopes.NextSeq(key, connectionID, now)
	if err != nil {
		g.metrics.recordRejected(rejectionReason(err))
		g.drainScopeEvents()
		return err
	}
	g.metrics.recordAdmitted(queue.LaneControl)
	event, err := envelope.Build(envelope.BuildInput{
		Binding: binding,
		Route:   route,
		Epoch:   epoch,
		Seq:     seq,
		Now:     now,
		Payload: rawPayload,
	})
	if err != nil {
		g.queues.RecordDrop(queue.LaneControl, queue.Item{Engine: "gateway", Stream: "control_metric", Priority: route.Priority, Seq: seq}, "envelope_build_failed")
		g.metrics.recordRejected("envelope_build_failed")
		return err
	}
	encoded, err := envelope.Encode(event)
	if err != nil {
		g.queues.RecordDrop(queue.LaneControl, queue.Item{Engine: "gateway", Stream: "control_metric", Priority: route.Priority, Seq: seq}, "encode_failed")
		g.metrics.recordRejected("encode_failed")
		return err
	}
	accepted, err := g.queues.Enqueue(queue.LaneControl, queue.Item{
		Engine:     "gateway",
		InstanceID: binding.InstanceID,
		Stream:     "control_metric",
		Priority:   route.Priority,
		Epoch:      epoch,
		Seq:        seq,
		Topic:      route.Topic,
		Key:        producer.PartitionKey(binding.ProbeID, binding.Iface, binding.Engine, binding.Stream),
		Payload:    encoded,
	})
	if err != nil || !accepted {
		g.metrics.mu.Lock()
		g.metrics.controlMetricRejected++
		g.metrics.mu.Unlock()
		g.metrics.recordRejected("control_metric_queue_rejected")
		g.recordAuditEvent("control_metric_enqueue_failed", map[string]any{
			"seq": seq, "accepted": accepted, "error": fmt.Sprint(err),
		})
		if err != nil {
			return fmt.Errorf("control_metric enqueue rejected: %w", err)
		}
		return errors.New("control_metric enqueue rejected on full control lane")
	}
	g.metrics.mu.Lock()
	g.metrics.controlMetricEnqueued++
	g.metrics.mu.Unlock()
	return nil
}

type sourceStatusTarget struct {
	engine     string
	instanceID string
	key        string
}

func (g *gateway) sourceStatusTargets() []sourceStatusTarget {
	seen := map[string]struct{}{}
	var targets []sourceStatusTarget
	for _, binding := range g.cfg.Bindings {
		if binding.Engine != "zeek" && binding.Engine != "ndpi" {
			continue
		}
		key := binding.Engine + "-" + binding.InstanceID
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, sourceStatusTarget{engine: binding.Engine, instanceID: binding.InstanceID, key: key})
	}
	return targets
}

func (g *gateway) pollSourceStatusOnce(ctx context.Context) {
	for _, target := range g.sourceStatusTargets() {
		path, err := sourcestatus.SocketPathInDir(g.cfg.StatusDir, target.engine, target.instanceID)
		if err != nil {
			g.recordSourceStatusError(target.key, err)
			continue
		}
		status, err := sourcestatus.Poll(ctx, path)
		if err != nil {
			g.recordSourceStatusError(target.key, err)
			continue
		}
		g.shimMu.Lock()
		previous := g.sourcePrev[target.key]
		g.sourcePrev[target.key] = status
		if previous != nil {
			g.sourceDeltas[target.key] = sourcestatus.ComputeDelta(previous, status)
		} else {
			g.sourceDeltas[target.key] = sourcestatus.ComputeDelta(nil, status)
		}
		g.sourceStatus[target.key] = *status
		delete(g.sourceErrors, target.key)
		g.sourceLastPoll[target.key] = time.Now().UTC()
		g.shimMu.Unlock()
		g.metrics.mu.Lock()
		g.metrics.sourceStatusPolls++
		g.metrics.mu.Unlock()
	}
}

func (g *gateway) recordSourceStatusError(key string, err error) {
	g.shimMu.Lock()
	g.sourceErrors[key] = err.Error()
	g.shimMu.Unlock()
	g.metrics.mu.Lock()
	g.metrics.sourceStatusErrors++
	g.metrics.mu.Unlock()
	g.recordAuditEvent("source_status_poll_failed", map[string]any{"target": key, "error": err.Error()})
}

func (g *gateway) startSourceStatusPolling(ctx context.Context) {
	if len(g.sourceStatusTargets()) == 0 {
		return
	}
	interval := g.sourceStatusInterval
	if interval <= 0 {
		interval = time.Second
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		g.pollSourceStatusOnce(ctx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				g.pollSourceStatusOnce(ctx)
			}
		}
	}()
}

func (g *gateway) checkReadyFilesOnce() error {
	var firstErr error
	for _, readyPath := range g.readyFiles {
		if err := ready.Healthcheck(g.cfg.ReadyRoot, readyPath, pidAlive, statSocketInode); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			g.metrics.mu.Lock()
			g.metrics.readyHealthcheckFailures++
			g.metrics.mu.Unlock()
			g.recordAuditEvent("ready_healthcheck_failed", map[string]any{"ready_path": readyPath, "error": err.Error()})
			slog.Error("ready healthcheck failed", "ready_path", readyPath, "error", err)
		}
	}
	return firstErr
}

func (g *gateway) startReadyHealthchecks(ctx context.Context) {
	interval := g.readyHealthcheckInterval
	if interval <= 0 {
		interval = time.Second
	}
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = g.checkReadyFilesOnce()
			}
		}
	}()
}

// CaptureAttestTimeoutTotal exposes the r3 capture_attest_timeout_total counter.
func (g *gateway) CaptureAttestTimeoutTotal() int64 {
	return g.metrics.captureAttestTimeoutTotal.Load()
}

func (g *gateway) stop() {
	g.stopWithCancel()
}

func (g *gateway) stopWithCancel() {
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return
	}
	g.stopped = true
	g.mu.Unlock()
	if g.cancel != nil {
		g.cancel()
	}
	for _, server := range g.servers {
		_ = server
	}
	for _, listener := range g.listeners {
		_ = listener.Close()
	}
	for _, listener := range g.datagramListen {
		_ = listener.Close()
	}
	for _, readyPath := range g.readyFiles {
		_ = ready.Remove(g.cfg.ReadyRoot, readyPath)
	}
	if g.sideband != nil {
		_ = g.sideband.Close()
	}
	g.wg.Wait()
	if g.producer != nil {
		_ = g.producer.Close()
	}
}

// ensure crypto/sha256 and encoding/hex stay available for endpoint tests that
// verify checkpoint and envelope digests without reimplementing hashing.
var (
	_ = sha256.New
	_ = hex.EncodeToString
)

func main() {
	if err := run(); err != nil {
		slog.Error("xbits-kafka-connector-gateway exited", "error", err)
		os.Exit(1)
	}
}

const (
	registrationSidecarFile    = "registration.json"
	registrationSidecarSchema  = "xbits.local-state.registration.v1"
	maxRegistrationSidecarSize = 64 << 10
)

// registrationSidecarPath returns the protected registration sidecar inside
// state_root. Keeping it in state_root lets the configuration directory remain
// read-only during normal operation and keeps all local-state anchors under the
// same 0700/0600 ownership boundary.
func registrationSidecarPath(stateRoot string) string {
	return filepath.Join(stateRoot, registrationSidecarFile)
}

func legacyRegistrationSidecarPath(configPath string) string {
	return configPath + ".state-initialized"
}

type registrationMarker struct {
	Schema            string `json:"schema"`
	ProbeID           string `json:"probe_id"`
	Iface             string `json:"iface"`
	GatewayInstanceID string `json:"gateway_instance_id"`
	LastEpoch         int64  `json:"last_epoch"`
	RegisteredAt      string `json:"registered_at"`
}

func inspectRegistrationStateRoot(stateRoot string) (bool, error) {
	if stateRoot == "" {
		return false, errors.New("state_root is required")
	}
	info, err := os.Lstat(stateRoot)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("state_root %s must not be a symlink", stateRoot)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("state_root %s must be a directory", stateRoot)
	}
	if info.Mode().Perm() != 0o700 {
		return false, fmt.Errorf("state_root %s mode %04o must be 0700", stateRoot, info.Mode().Perm())
	}
	return true, nil
}

func validateRegistrationMarker(marker registrationMarker) error {
	if marker.Schema != registrationSidecarSchema {
		return fmt.Errorf("schema %q must be %s", marker.Schema, registrationSidecarSchema)
	}
	if strings.TrimSpace(marker.ProbeID) == "" || strings.TrimSpace(marker.Iface) == "" || strings.TrimSpace(marker.GatewayInstanceID) == "" {
		return errors.New("probe_id, iface and gateway_instance_id are required")
	}
	if marker.LastEpoch < 1 {
		return fmt.Errorf("last_epoch %d must be >= 1", marker.LastEpoch)
	}
	if strings.TrimSpace(marker.RegisteredAt) == "" {
		return errors.New("registered_at is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, marker.RegisteredAt); err != nil {
		return fmt.Errorf("registered_at invalid RFC3339: %w", err)
	}
	return nil
}

func validateRegistrationMarkerForConfig(marker registrationMarker, cfg Config) error {
	if marker.ProbeID != cfg.ProbeID || marker.Iface != cfg.Iface || marker.GatewayInstanceID != cfg.GatewayInstanceID {
		return fmt.Errorf("registration sidecar identity %s/%s/%s does not match configured %s/%s/%s",
			marker.ProbeID, marker.Iface, marker.GatewayInstanceID,
			cfg.ProbeID, cfg.Iface, cfg.GatewayInstanceID)
	}
	return nil
}

func writeRegistrationSidecar(stateRoot, probeID, iface, gatewayID string, lastEpoch int64, now time.Time) error {
	if stateRoot == "" {
		return errors.New("state_root is required")
	}
	if lastEpoch < 1 {
		lastEpoch = 1
	}
	record := registrationMarker{
		Schema: registrationSidecarSchema, ProbeID: probeID,
		Iface: iface, GatewayInstanceID: gatewayID,
		LastEpoch:    lastEpoch,
		RegisteredAt: now.UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	// WriteAtomicFile enforces 0700 state_root, 0600 sidecar, no symlink,
	// atomic rename and fsync; it never writes beside the configuration file.
	return state.WriteAtomicFile(stateRoot, registrationSidecarPath(stateRoot), data)
}

// readRegistrationSidecar reads and strictly validates the protected sidecar.
// Missing is reported as (zero, false, nil) only when the path does not exist.
// Permission/IO errors, symlinks, wrong modes, corrupt/truncated JSON, unknown
// fields and invalid values are always returned as errors so every caller can
// fail closed instead of treating them as absent.
func readRegistrationSidecar(stateRoot string) (registrationMarker, bool, error) {
	exists, err := inspectRegistrationStateRoot(stateRoot)
	if err != nil {
		return registrationMarker{}, false, err
	}
	if !exists {
		return registrationMarker{}, false, nil
	}
	path := registrationSidecarPath(stateRoot)
	data, err := state.ReadProtectedFile(stateRoot, path, maxRegistrationSidecarSize)
	if errors.Is(err, os.ErrNotExist) {
		return registrationMarker{}, false, nil
	}
	if err != nil {
		return registrationMarker{}, true, fmt.Errorf("read registration sidecar %s: %w", path, err)
	}
	var marker registrationMarker
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&marker); err != nil {
		return registrationMarker{}, true, fmt.Errorf("decode registration sidecar %s: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("trailing data")
		}
		return registrationMarker{}, true, fmt.Errorf("decode registration sidecar %s: %w", path, err)
	}
	if err := validateRegistrationMarker(marker); err != nil {
		return registrationMarker{}, true, fmt.Errorf("invalid registration sidecar %s: %w", path, err)
	}
	return marker, true, nil
}

// rejectLegacyRegistrationSidecar refuses to silently ignore an old-release
// sidecar at <config_path>.state-initialized. Migration is an explicit
// operator action (no automatic move) and the legacy path must disappear.
func rejectLegacyRegistrationSidecar(configPath, stateRoot string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	legacyPath := legacyRegistrationSidecarPath(configPath)
	if _, err := os.Lstat(legacyPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect legacy registration sidecar %s: %w", legacyPath, err)
	}
	newPath := registrationSidecarPath(stateRoot)
	detail := fmt.Sprintf("legacy registration sidecar %s exists; fail-closed and automatic migration is disabled. Stop the gateway, verify the legacy sidecar, then migrate it explicitly: install -d -m 0700 -o <gateway-user> -g <gateway-group> %s && mv %s %s && chown <gateway-user>:<gateway-group> %s && chmod 0600 %s; remove/archive %s so it no longer exists, then restart.",
		legacyPath, stateRoot, legacyPath, newPath, newPath, newPath, legacyPath)
	if _, err := os.Lstat(newPath); err == nil {
		detail = fmt.Sprintf("legacy registration sidecar %s still exists while new sidecar %s is present; fail-closed. Verify %s is the intended migrated sidecar, then remove/archive %s so only the state_root sidecar remains.",
			legacyPath, newPath, newPath, legacyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect registration sidecar %s: %w", newPath, err)
	}
	return errors.New(detail)
}

// resolveStartupRegistration enforces the registration sidecar fail-closed
// contract for normal startup: read/corruption/invalid-content failures are
// errors; a missing sidecar is accepted only on a truly fresh installation with
// no local state traces. Existing traces without a sidecar are state loss and
// require an explicit manual reset.
func resolveStartupRegistration(cfg *Config) error {
	marker, found, err := readRegistrationSidecar(cfg.StateRoot)
	if err != nil {
		return fmt.Errorf("registration sidecar fail-closed: %w; confirm loss then run --reset-local-state --confirm-local-state-reset", err)
	}
	if found {
		if err := validateRegistrationMarkerForConfig(marker, *cfg); err != nil {
			return fmt.Errorf("registration sidecar fail-closed: %w", err)
		}
		cfg.LocalStateRegistered = true
		return nil
	}
	traces, traceErr := state.ExistingInitializationTraces(cfg.StateRoot)
	if traceErr != nil {
		return fmt.Errorf("inspect local state traces: %w", traceErr)
	}
	if len(traces) > 0 {
		return fmt.Errorf("registration sidecar missing at %s while local state traces %v exist: fail-closed as initialization/state loss; confirm loss then run --reset-local-state --confirm-local-state-reset",
			registrationSidecarPath(cfg.StateRoot), traces)
	}
	cfg.LocalStateRegistered = false
	return nil
}

func run() error {
	flags := flag.NewFlagSet("xbits-kafka-connector-gateway", flag.ContinueOnError)
	var (
		configPath             = flags.String("config", "", "path to JSON configuration")
		checkConfig            = flags.Bool("check-config", false, "validate configuration and exit")
		showVersion            = flags.Bool("version", false, "print version and exit")
		initLocalState         = flags.Bool("init-local-state", false, "fresh-install manual initialization: write local state anchor (required before first start)")
		resetLocalState        = flags.Bool("reset-local-state", false, "manual confirmed reset after local state loss/corruption: open new epochs and repair state files")
		confirmLocalStateReset = flags.Bool("confirm-local-state-reset", false, "explicit operator confirmation required together with --reset-local-state")
		resetEpoch             = flags.Int64("reset-epoch", 0, "operator/platform confirmed new epoch for --reset-local-state after full local state/high-water loss (must be > prior/configured epoch)")
		recoverIdentity        = flags.Bool("recover-checkpoint-identity", false, "offline repair: adopt/replace the checkpoint inode identity pair without deleting state")
	)
	args := os.Args[1:]
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		_, _ = fmt.Printf("xbits-kafka-connector-gateway version=%s commit=%s\n", version, commit)
		return nil
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *configPath == "" {
		return errors.New("--config is required")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	if *checkConfig {
		// Pure validation: no directories, sockets, producer client or
		// sideband state are created, and the same Brokers/limits/UID/path
		// rules as runtime startup apply.
		validated := cfg
		if err := validated.Validate(); err != nil {
			return err
		}
		slog.Info("configuration valid", "bindings", len(validated.Bindings))
		return nil
	}
	if *recoverIdentity {
		validated := cfg
		if err := validated.Validate(); err != nil {
			return err
		}
		keys := make([]scope.ScopeKey, 0, len(validated.Bindings)+1)
		for _, binding := range validated.Bindings {
			keys = append(keys, scope.ScopeKey{
				ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
				InstanceID: binding.InstanceID, Stream: binding.Stream,
			})
		}
		if validated.ControlMetricIntervalMS > 0 {
			keys = append(keys, scope.ScopeKey{
				ProbeID: validated.ProbeID, Iface: validated.Iface, Engine: "gateway",
				InstanceID: validated.GatewayInstanceID, Stream: "control_metric",
			})
		}
		adopted := 0
		for _, key := range keys {
			changed, err := scope.RecoverCheckpointIdentity(validated.CheckpointRoot, key)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("recover checkpoint identity %+v: %w", key, err)
			}
			if changed {
				adopted++
				_, _ = fmt.Printf("checkpoint identity adopted: engine=%s instance=%s stream=%s\n", key.Engine, key.InstanceID, key.Stream)
			}
		}
		_, _ = fmt.Printf("checkpoint identity recovery complete: adopted=%d scopes=%d\n", adopted, len(keys))
		return nil
	}
	if *initLocalState {
		validated := cfg
		if err := validated.Validate(); err != nil {
			return err
		}
		if err := rejectLegacyRegistrationSidecar(*configPath, validated.StateRoot); err != nil {
			return err
		}
		now := time.Now().UTC()
		if marker, sidecarFound, sidecarErr := readRegistrationSidecar(validated.StateRoot); sidecarErr != nil {
			return fmt.Errorf("registration sidecar fail-closed: %w; refusing --init-local-state", sidecarErr)
		} else if sidecarFound {
			if err := validateRegistrationMarkerForConfig(marker, validated); err != nil {
				return fmt.Errorf("registration sidecar fail-closed: %w; refusing --init-local-state", err)
			}
			return errors.New("registration sidecar already exists; refusing --init-local-state overwrite; use --reset-local-state --confirm-local-state-reset")
		}
		if traces, traceErr := state.ExistingInitializationTraces(validated.StateRoot); traceErr != nil {
			return fmt.Errorf("inspect existing local state traces: %w", traceErr)
		} else if len(traces) > 0 {
			return fmt.Errorf("registration sidecar missing at %s while existing local state traces %v found; refusing --init-local-state overwrite; fail-closed as initialization/state loss; use --reset-local-state --confirm-local-state-reset", registrationSidecarPath(validated.StateRoot), traces)
		}
		if _, found, readErr := state.ReadInitAnchor(validated.StateRoot); readErr != nil {
			return fmt.Errorf("read local state anchor: %w", readErr)
		} else if found {
			return errors.New("local state already initialized; use --reset-local-state --confirm-local-state-reset only after confirmed loss/corruption")
		}
		anchor := state.InitAnchor{
			Schema: state.InitAnchorSchema, ProbeID: validated.ProbeID, Iface: validated.Iface,
			GatewayInstanceID: validated.GatewayInstanceID, InitialEpoch: validated.InitialEpoch,
			InitializedAt: now.Format("2006-01-02T15:04:05.000000Z"),
		}
		if err := state.InitializeLocalState(validated.StateRoot, anchor, now); err != nil {
			return fmt.Errorf("initialize local state: %w", err)
		}
		if err := writeRegistrationSidecar(validated.StateRoot, validated.ProbeID, validated.Iface, validated.GatewayInstanceID, validated.InitialEpoch, now); err != nil {
			return fmt.Errorf("write registration sidecar: %w", err)
		}
		_, _ = fmt.Printf("local state initialized: state_root=%s anchor=%s\n", validated.StateRoot, state.InitAnchorPath(validated.StateRoot))
		return nil
	}
	if *resetLocalState {
		if !*confirmLocalStateReset {
			return errors.New("--reset-local-state requires explicit --confirm-local-state-reset after confirming local state loss/corruption")
		}
		validated := cfg
		if err := validated.Validate(); err != nil {
			return err
		}
		if err := rejectLegacyRegistrationSidecar(*configPath, validated.StateRoot); err != nil {
			return err
		}
		now := time.Now().UTC()
		marker, markerFound, markerErr := readRegistrationSidecar(validated.StateRoot)
		if markerErr != nil {
			return fmt.Errorf("registration sidecar fail-closed: %w; refusing --reset-local-state", markerErr)
		}
		if markerFound {
			if err := validateRegistrationMarkerForConfig(marker, validated); err != nil {
				return fmt.Errorf("registration sidecar fail-closed: %w; refusing --reset-local-state", err)
			}
		}
		floor := validated.InitialEpoch
		sidecarLastEpoch := int64(0)
		if markerFound && marker.LastEpoch > sidecarLastEpoch {
			sidecarLastEpoch = marker.LastEpoch
		}
		if sidecarLastEpoch > floor {
			floor = sidecarLastEpoch
		}
		if *resetEpoch > 0 && *resetEpoch <= floor {
			return fmt.Errorf("--reset-epoch %d must be strictly greater than prior floor %d (configured_initial_epoch=%d, sidecar_last_epoch=%d) after local history loss", *resetEpoch, floor, validated.InitialEpoch, sidecarLastEpoch)
		}
		keys := make([]scope.ScopeKey, 0, len(validated.Bindings)+1)
		for _, binding := range validated.Bindings {
			keys = append(keys, scope.ScopeKey{
				ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
				InstanceID: binding.InstanceID, Stream: binding.Stream,
			})
		}
		if validated.ControlMetricIntervalMS > 0 {
			keys = append(keys, scope.ScopeKey{
				ProbeID: validated.ProbeID, Iface: validated.Iface, Engine: "gateway",
				InstanceID: validated.GatewayInstanceID, Stream: "control_metric",
			})
		}
		// Validate every scope before mutating any persistent state (non-atomic
		// retry bug: a rejected call must leave state/sidecar unchanged).
		for _, key := range keys {
			observed, _ := scope.PeekObservedEpoch(validated.CheckpointRoot, validated.EpochHighWaterRoot, validated.StateRoot, key)
			if *resetEpoch > 0 {
				if *resetEpoch <= floor || (observed > 0 && *resetEpoch <= observed) {
					return fmt.Errorf("--reset-epoch %d must be strictly greater than prior floor %d and observed epoch %d for scope %+v", *resetEpoch, floor, observed, key)
				}
			} else if observed == 0 {
				return fmt.Errorf("reset scope %+v: local history lost (observed=0) prior_floor=%d; pass --reset-epoch N with N > %d after confirming local state/high-water loss", key, floor, floor)
			}
		}
		anchor := state.InitAnchor{
			Schema: state.InitAnchorSchema, ProbeID: validated.ProbeID, Iface: validated.Iface,
			GatewayInstanceID: validated.GatewayInstanceID, InitialEpoch: validated.InitialEpoch,
			InitializedAt: now.Format("2006-01-02T15:04:05.000000Z"),
		}
		backups, err := state.ResetLocalState(validated.StateRoot, anchor, now)
		if err != nil {
			return fmt.Errorf("reset local state files: %w", err)
		}
		manager, err := scope.NewManagerWithState(validated.CheckpointRoot, validated.RequireTmpfs, validated.EpochHighWaterRoot, validated.StateRoot)
		if err != nil {
			return err
		}
		manager.SetPriorEpochFloor(floor)
		maxEpoch := floor
		for _, key := range keys {
			var result scope.ScopeOpenResult
			var resetErr error
			if *resetEpoch > 0 {
				result, resetErr = manager.ResetScopeConfirmed(key, validated.InitialEpoch, *resetEpoch, now)
			} else {
				result, resetErr = manager.ResetScope(key, validated.InitialEpoch, now)
				if errors.Is(resetErr, scope.ErrResetRequiresConfirmedEpoch) {
					return fmt.Errorf("reset scope %+v: %w; pass --reset-epoch N with N > %d after confirming full local state/high-water loss", key, resetErr, floor)
				}
			}
			if resetErr != nil {
				return fmt.Errorf("reset scope %+v: %w", key, resetErr)
			}
			if result.Epoch > maxEpoch {
				maxEpoch = result.Epoch
			}
			_, _ = fmt.Printf("scope reset: engine=%s instance=%s stream=%s epoch=%d checkpoint_loss=%t lost_high_water=%t prior_floor=%d\n", key.Engine, key.InstanceID, key.Stream, result.Epoch, result.CheckpointLoss, result.PriorTailUnknown, floor)
		}
		if err := writeRegistrationSidecar(validated.StateRoot, validated.ProbeID, validated.Iface, validated.GatewayInstanceID, maxEpoch, now); err != nil {
			return fmt.Errorf("write registration sidecar: %w", err)
		}
		_, _ = fmt.Printf("local state reset confirmed: state_root=%s backups=%d prior_floor=%d last_epoch=%d\n", validated.StateRoot, len(backups), floor, maxEpoch)
		return nil
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := rejectLegacyRegistrationSidecar(*configPath, cfg.StateRoot); err != nil {
		return err
	}
	if err := resolveStartupRegistration(&cfg); err != nil {
		return err
	}
	gw, err := newGateway(cfg)
	if err != nil {
		return err
	}
	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	if err := gw.start(rootCtx); err != nil {
		gw.stop()
		return err
	}
	<-rootCtx.Done()
	gw.stop()
	return nil
}
