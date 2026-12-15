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

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/envelope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/producer"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/queue"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ready"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/sideband"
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
	SchemaVersion           int                     `json:"schema_version"`
	ProbeID                 string                  `json:"probe_id"`
	Iface                   string                  `json:"iface"`
	SocketDir               string                  `json:"socket_dir"`
	ReadyRoot               string                  `json:"ready_root"`
	CheckpointRoot          string                  `json:"checkpoint_root"`
	RequireTmpfs            bool                    `json:"require_tmpfs"`
	InitialEpoch            int64                   `json:"initial_epoch"`
	SidebandSocket          string                  `json:"sideband_socket"`
	SidebandUID             uint32                  `json:"sideband_uid"`
	SidebandWindowMS        int                     `json:"sideband_window_ms"`
	RecorderInstanceID      string                  `json:"recorder_instance_id"`
	GatewayInstanceID       string                  `json:"gateway_instance_id"`
	GatewayCapturePointID   string                  `json:"gateway_capture_point_id"`
	ControlMetricIntervalMS int                     `json:"control_metric_interval_ms"`
	QueueLimits             map[string]queue.Limits `json:"queue_limits"`
	Kafka                   producer.Config         `json:"kafka"`
	Bindings                []routing.SourceBinding `json:"bindings"`
}

// DefaultConfig returns the r3 defaults (paths under tmpfs /run/xbits).
func DefaultConfig() Config {
	kafkaCfg := producer.Config{}.Normalize()
	return Config{
		SchemaVersion:           1,
		SocketDir:               "/run/xbits/sockets",
		ReadyRoot:               "/run/xbits",
		CheckpointRoot:          "/run/xbits",
		RequireTmpfs:            true,
		InitialEpoch:            1,
		SidebandSocket:          "/run/xbits/sideband/capture-attest.sock",
		SidebandWindowMS:        int(sideband.DefaultWindow / time.Millisecond),
		RecorderInstanceID:      defaultRecorderInstanceID,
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
	return cfg, nil
}

// Validate checks config invariants before any socket is bound.
func (c Config) Validate() error {
	if c.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema_version %d", c.SchemaVersion)
	}
	if c.ProbeID == "" || c.Iface == "" {
		return errors.New("probe_id and iface are required")
	}
	if c.SocketDir == "" || c.ReadyRoot == "" || c.CheckpointRoot == "" {
		return errors.New("socket_dir, ready_root and checkpoint_root are required")
	}
	if c.InitialEpoch < 1 {
		return errors.New("initial_epoch must be >= 1")
	}
	if c.SidebandWindowMS == 0 {
		c.SidebandWindowMS = int(sideband.DefaultWindow / time.Millisecond)
	}
	window := time.Duration(c.SidebandWindowMS) * time.Millisecond
	if window < sideband.MinWindow || window > sideband.MaxWindow {
		return sideband.ErrInvalidWindow
	}
	if c.RecorderInstanceID == "" {
		c.RecorderInstanceID = defaultRecorderInstanceID
	}
	if len(c.RecorderInstanceID) > 128 || !identifierPattern.MatchString(c.RecorderInstanceID) {
		return fmt.Errorf("recorder_instance_id invalid: %q", c.RecorderInstanceID)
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
	if err := c.Kafka.Validate(); err != nil {
		return err
	}
	if len(c.Bindings) == 0 {
		return errors.New("at least one source binding is required")
	}
	if _, err := queue.NewManager(c.QueueLimits); err != nil {
		return err
	}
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
		if _, exists := seenSockets[binding.SocketPath]; exists {
			return fmt.Errorf("duplicate socket_path %s", binding.SocketPath)
		}
		seenSockets[binding.SocketPath] = struct{}{}
		key := scope.ScopeKey{
			ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
			InstanceID: binding.InstanceID, Stream: binding.Stream,
		}
		if existing, exists := seenScopes[key]; exists {
			return fmt.Errorf("bindings %s and %s share scope %+v", existing, binding.SourceID, key)
		}
		seenScopes[key] = binding.SourceID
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
	rejectedTotal      atomic.Int64
	checkpointFailures atomic.Int64
	authFailures       atomic.Int64
	deliveryFailures   atomic.Int64
	busyRejections     atomic.Int64
}

type gateway struct {
	cfg      Config
	routing  *routing.Table
	queues   *queue.Manager
	scopes   *scope.Manager
	sideband *sideband.Client
	pairer   *sideband.RuntimePairer
	producer producer.Producer
	metrics  *gatewayMetrics

	listeners      []*ingress.Listener
	datagramListen []*ingress.DatagramListener
	servers        []*ingress.Server
	readyFiles     []string
	controlBinding *routing.SourceBinding

	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	stopped bool
}

func newGateway(cfg Config) (*gateway, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.RecorderInstanceID == "" {
		cfg.RecorderInstanceID = defaultRecorderInstanceID
	}
	if cfg.GatewayInstanceID == "" {
		cfg.GatewayInstanceID = defaultGatewayInstanceID
	}
	if cfg.GatewayCapturePointID == "" && len(cfg.Bindings) > 0 {
		cfg.GatewayCapturePointID = cfg.Bindings[0].CapturePointID
	}
	if cfg.ControlMetricIntervalMS == 0 {
		cfg.ControlMetricIntervalMS = defaultControlMetricMS
	}
	cfg.Kafka = cfg.Kafka.Normalize()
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
	scopes, err := scope.NewManager(cfg.CheckpointRoot, cfg.RequireTmpfs)
	if err != nil {
		return nil, err
	}
	window := time.Duration(cfg.SidebandWindowMS) * time.Millisecond
	sidebandClient, err := sideband.NewClient(cfg.SidebandSocket, cfg.SidebandUID, window)
	if err != nil {
		return nil, err
	}
	pairer, err := sideband.NewRuntimePairer(window, int(cfg.SidebandUID), []string{cfg.RecorderInstanceID})
	if err != nil {
		return nil, err
	}
	var outbound producer.Producer
	if len(cfg.Kafka.Brokers) > 0 {
		outbound, err = producer.NewKafkaProducer(cfg.Kafka)
		if err != nil {
			return nil, err
		}
	} else {
		outbound = producer.NewNullProducer()
	}
	gw := &gateway{
		cfg:      cfg,
		routing:  routingTable,
		queues:   queues,
		scopes:   scopes,
		sideband: sidebandClient,
		pairer:   pairer,
		producer: outbound,
		metrics:  &gatewayMetrics{},
	}
	pairer.SetOnAudit(func(audit sideband.AttestAudit) {
		slog.Warn("capture attestation audit",
			"counter", audit.Counter, "outcome", audit.OutcomeCode,
			"transport_connection_id", audit.TransportConnectionID,
			"correlation_id", audit.CorrelationID, "peer_uid", audit.PeerUID,
			"binding", audit.Binding, "detail", audit.Detail, "audit_receipt", audit.AuditReceipt)
	})
	return gw, nil
}

func (g *gateway) start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	g.cancel = cancel
	now := time.Now().UTC()
	for _, binding := range g.cfg.Bindings {
		key := scopeKeyForBinding(binding)
		if _, err := g.scopes.OpenScope(key, g.cfg.InitialEpoch, now); err != nil {
			cancel()
			return fmt.Errorf("open scope %+v: %w", key, err)
		}
	}
	if err := g.openControlScope(now); err != nil {
		cancel()
		return err
	}

	if err := cleanupStaleReadyFiles(g.cfg.ReadyRoot); err != nil {
		slog.Warn("stale ready cleanup completed with error", "error", err)
	}

	// Start background helpers before binding sockets so alerts can pair as
	// soon as ingress is live.
	g.startPairerLoops(runCtx)
	g.startSidebandLoop(runCtx)
	g.startOutboundWorkers(runCtx)
	g.startControlMetrics(runCtx)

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
	slog.Info("gateway ready",
		"version", version, "commit", commit,
		"bindings", len(g.cfg.Bindings),
		"ready_files", len(g.readyFiles))
	return nil
}

func (g *gateway) startStreamBinding(ctx context.Context, binding routing.SourceBinding, readyPath string, now time.Time) error {
	if err := os.MkdirAll(filepath.Dir(binding.SocketPath), 0o755); err != nil {
		return err
	}
	listener, err := ingress.Listen(binding.SocketPath, 0o660)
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
	if err := os.MkdirAll(filepath.Dir(binding.SocketPath), 0o755); err != nil {
		return err
	}
	listener, err := ingress.ListenDatagram(binding.SocketPath, 0o660)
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
	}
	if binding.CapturePointID == "" {
		binding.CapturePointID = "gateway"
	}
	if err := routing.ValidateBinding(binding, routing.DefaultRoutes()); err != nil {
		return fmt.Errorf("gateway control metric binding: %w", err)
	}
	key := scopeKeyForBinding(binding)
	if _, err := g.scopes.OpenScope(key, g.cfg.InitialEpoch, now); err != nil {
		return fmt.Errorf("open gateway control scope: %w", err)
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
		if cleanupErr == nil && !stale {
			return fmt.Errorf("socket %s is owned by a live gateway ready marker", socketPath)
		}
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket %s: %w", socketPath, err)
	}
	return nil
}

func (g *gateway) handleConnection(ctx context.Context, binding *routing.SourceBinding, conn net.Conn) error {
	key := scopeKeyForBinding(*binding)
	connectionID := fmt.Sprintf("%s-%d", binding.SourceID, time.Now().UnixNano())
	if err := g.scopes.Acquire(key, connectionID); err != nil {
		if errors.Is(err, scope.ErrBusy) {
			g.metrics.busyRejections.Add(1)
			slog.Warn("source connection rejected: busy", "scope", key)
		}
		return err
	}
	defer func() { _ = g.scopes.Release(key, connectionID) }()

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
				g.metrics.rejectedTotal.Add(1)
				slog.Warn("ingress frame rejected", "binding", binding.SourceID, "reason", frameErr.Reason, "detail", frameErr.Detail)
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
		if err := g.admitFrame(ctx, binding, frame, connectionID); err != nil {
			if errors.Is(err, scope.ErrFailClosed) || errors.Is(err, scope.ErrCheckpointWriteFail) {
				g.metrics.checkpointFailures.Add(1)
				slog.Error("scope fail-closed on checkpoint write failure", "binding", binding.SourceID, "error", err)
			}
			return err
		}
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
			}
			slog.Warn("datagram read failed", "socket", listener.SocketPath, "error", err)
			continue
		}
		resolved, ok := g.routing.LookupBinding(listener.SocketPath, credentials.UID)
		if !ok {
			g.metrics.authFailures.Add(1)
			slog.Warn("datagram rejected: unregistered peer UID", "socket", listener.SocketPath, "peer_uid", credentials.UID)
			continue
		}
		if truncated || int64(n) > maxRead {
			g.metrics.rejectedTotal.Add(1)
			slog.Warn("datagram rejected: oversized_frame", "binding", resolved.SourceID)
			continue
		}
		frame, err := ingress.DecodeDatagramFrame(append([]byte(nil), buffer[:n]...), resolved, ingress.DefaultLimits())
		if err != nil {
			g.metrics.rejectedTotal.Add(1)
			slog.Warn("datagram frame rejected", "binding", resolved.SourceID, "error", err)
			continue
		}
		if err := g.admitFrame(ctx, resolved, frame, connectionID); err != nil {
			if errors.Is(err, scope.ErrFailClosed) || errors.Is(err, scope.ErrCheckpointWriteFail) {
				g.metrics.checkpointFailures.Add(1)
				slog.Error("scope fail-closed on checkpoint write failure", "binding", resolved.SourceID, "error", err)
			}
			return
		}
	}
}

func (g *gateway) admitFrame(ctx context.Context, binding *routing.SourceBinding, frame *ingress.Frame, connectionID string) error {
	route, ok := g.routing.LookupRoute(binding.Engine, binding.Stream)
	if !ok {
		g.metrics.rejectedTotal.Add(1)
		return fmt.Errorf("route disappeared for %s/%s", binding.Engine, binding.Stream)
	}
	// Admission validation before any seq allocation. For payload_encoding=json
	// this only checks UTF-8 well-formedness and never parses JSON.
	if err := envelope.ValidateRawPayload(frame.Payload, route.PayloadEncoding); err != nil {
		g.metrics.rejectedTotal.Add(1)
		slog.Warn("frame rejected before admission", "binding", binding.SourceID, "reason", "payload_encoding_invalid", "detail", err.Error())
		return nil
	}
	key := scopeKeyForBinding(*binding)
	now := time.Now().UTC()
	epoch, seq, err := g.scopes.NextSeq(key, connectionID, now)
	if err != nil {
		g.metrics.rejectedTotal.Add(1)
		return err
	}

	var capture *envelope.Capture
	if binding.Engine == "suricata" && binding.Stream == "alert" {
		capture = g.pairAlertCapture(ctx, binding, frame.Payload)
	}
	event, err := envelope.Build(envelope.BuildInput{
		Binding: *binding,
		Route:   route,
		Epoch:   epoch,
		Seq:     seq,
		Now:     now,
		Payload: frame.Payload,
		Capture: capture,
	})
	if err != nil {
		g.metrics.rejectedTotal.Add(1)
		slog.Warn("envelope build failed after admission", "binding", binding.SourceID, "seq", seq, "error", err)
		return nil
	}
	encoded, err := envelope.Encode(event)
	if err != nil {
		g.recordPostAdmissionDrop(binding, route, "encode_failed", seq)
		return nil
	}
	item := queue.Item{
		Engine:   binding.Engine,
		Stream:   binding.Stream,
		Priority: route.Priority,
		Seq:      seq,
		Topic:    route.Topic,
		Key:      producer.PartitionKey(binding.ProbeID, binding.Iface, binding.Engine, binding.Stream),
		Payload:  encoded,
	}
	lane := queue.LaneForBinding(binding.Engine, binding.Stream)
	accepted, err := g.queues.Enqueue(lane, item)
	if err != nil {
		if errors.Is(err, queue.ErrAuditNotAccepted) {
			slog.Warn("suppress_audit not accepted; audit_acked=false", "seq", seq, "binding", binding.SourceID)
		} else {
			return err
		}
	}
	if !accepted && errors.Is(err, queue.ErrAuditNotAccepted) {
		g.metrics.rejectedTotal.Add(1)
	}
	return nil
}

func (g *gateway) recordPostAdmissionDrop(binding *routing.SourceBinding, route routing.Route, reason string, seq int64) {
	lane := queue.LaneForBinding(binding.Engine, binding.Stream)
	g.queues.RecordDrop(lane, queue.Item{
		Engine: binding.Engine, Stream: binding.Stream, Priority: route.Priority, Seq: seq,
	}, reason)
	slog.Warn("admitted frame dropped", "binding", binding.SourceID, "seq", seq, "reason", reason)
}

func (g *gateway) pairAlertCapture(ctx context.Context, binding *routing.SourceBinding, payload []byte) *envelope.Capture {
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
		}
	}
	timer := time.NewTimer(g.pairer.Window() + 2*time.Millisecond)
	defer timer.Stop()
	fromResult := func(result sideband.PairResult) *envelope.Capture {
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
	if g.cfg.SidebandSocket == "" {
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
				g.pairer.Deliver(sideband.AttestStep{
					PeerUID: int(g.cfg.SidebandUID),
					Binding: g.cfg.RecorderInstanceID,
					Attest:  *attestation,
				}, time.Now())
			}
			if !sleepContext(ctx, defaultSidebandDialRetry) {
				return
			}
		}
	}()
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
		err := g.producer.Produce(ctx, producer.Record{
			Topic: item.Topic,
			Key:   item.Key,
			Value: item.Payload,
		})
		if err != nil {
			g.metrics.deliveryFailures.Add(1)
			g.queues.RecordDrop(lane, *item, "kafka_unavailable")
			slog.Warn("kafka delivery failed; frame dropped after admission",
				"lane", lane, "engine", item.Engine, "stream", item.Stream,
				"seq", item.Seq, "topic", item.Topic, "error", err)
		}
	}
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

func (g *gateway) emitControlMetric(now time.Time) error {
	route, ok := g.routing.LookupRoute("gateway", "control_metric")
	if !ok {
		return errors.New("gateway/control_metric route missing")
	}
	binding := *g.controlBinding
	payload := map[string]any{
		"queue_depth":           map[string]int{},
		"dropped_total":         map[string]int64{},
		"gap_count":             map[string]int64{},
		"kafka_state":           g.producer.Stats().State,
		"checkpoint_filesystem": "tmpfs",
	}
	queueDepth := payload["queue_depth"].(map[string]int)
	dropped := payload["dropped_total"].(map[string]int64)
	gap := payload["gap_count"].(map[string]int64)
	for _, lane := range []string{queue.LaneSuricata, queue.LaneZeek, queue.LaneNDPI, queue.LaneControl} {
		snapshot, exists := g.queues.Snapshot(lane)
		if !exists {
			continue
		}
		queueDepth[lane] = snapshot.Depth
		dropped[lane] = snapshot.DroppedTotal
		gap[lane] = snapshot.DroppedTotal
	}
	gap[queue.LaneSuricata] += g.metrics.deliveryFailures.Load()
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
		return err
	}
	event, err := envelope.Build(envelope.BuildInput{
		Binding: binding,
		Route:   route,
		Epoch:   epoch,
		Seq:     seq,
		Now:     now,
		Payload: rawPayload,
	})
	if err != nil {
		return err
	}
	encoded, err := envelope.Encode(event)
	if err != nil {
		return err
	}
	_, _ = g.queues.Enqueue(queue.LaneControl, queue.Item{
		Engine:   "gateway",
		Stream:   "control_metric",
		Priority: route.Priority,
		Seq:      seq,
		Topic:    route.Topic,
		Key:      producer.PartitionKey(binding.ProbeID, binding.Iface, binding.Engine, binding.Stream),
		Payload:  encoded,
	})
	return nil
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

func run() error {
	var (
		configPath  = flag.String("config", "", "path to JSON configuration")
		checkConfig = flag.Bool("check-config", false, "validate configuration and exit")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *showVersion {
		_, _ = fmt.Printf("xbits-kafka-connector-gateway version=%s commit=%s\n", version, commit)
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flag.Args(), " "))
	}
	if *configPath == "" {
		return errors.New("--config is required")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	gw, err := newGateway(cfg)
	if err != nil {
		return err
	}
	if *checkConfig {
		slog.Info("configuration valid", "bindings", len(cfg.Bindings))
		_ = gw.producer.Close()
		return nil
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
