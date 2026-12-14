// Command xbits-kafka-connector-gateway is the A2 draft static skeleton for
// the probe-local Kafka connector gateway. It wires config loading, ingress
// listeners, ready files, scope/seq checkpoints and graceful signals.
//
// TODO(impl): Kafka producer (acks=all, idempotence), full ingress->scope->
// queue->envelope->Kafka pipeline, sideband reader loop and source status
// polling are not implemented in this draft. Ingress carries raw framed bytes
// only (no xbits.ingress.meta.v1 wrapper) and the gateway does not hold or
// synthesize capture_ts.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/ingress"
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

// Config is the draft protected gateway configuration. Source bindings map
// exact socket path + exact SO_PEERCRED UID to engine/stream/instance metadata.
type Config struct {
	SchemaVersion    int                     `json:"schema_version"`
	ProbeID          string                  `json:"probe_id"`
	Iface            string                  `json:"iface"`
	SocketDir        string                  `json:"socket_dir"`
	ReadyRoot        string                  `json:"ready_root"`
	CheckpointRoot   string                  `json:"checkpoint_root"`
	RequireTmpfs     bool                    `json:"require_tmpfs"`
	InitialEpoch     int64                   `json:"initial_epoch"`
	SidebandSocket   string                  `json:"sideband_socket"`
	SidebandUID      uint32                  `json:"sideband_uid"`
	SidebandWindowMS int                     `json:"sideband_window_ms"`
	QueueLimits      map[string]queue.Limits `json:"queue_limits"`
	Bindings         []routing.SourceBinding `json:"bindings"`
}

// DefaultConfig returns the draft defaults (paths under tmpfs /run/xbits).
func DefaultConfig() Config {
	return Config{
		SchemaVersion:    1,
		SocketDir:        "/run/xbits/sockets",
		ReadyRoot:        "/run/xbits",
		CheckpointRoot:   "/run/xbits",
		RequireTmpfs:     true,
		InitialEpoch:     1,
		SidebandSocket:   "/run/xbits/sideband/capture-attest.sock",
		SidebandWindowMS: int(sideband.DefaultWindow / time.Millisecond),
		QueueLimits:      queue.DefaultLimits(),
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

type gateway struct {
	cfg        Config
	routing    *routing.Table
	queues     *queue.Manager
	scopes     *scope.Manager
	sideband   *sideband.Client
	listeners  []*ingress.Listener
	servers    []*ingress.Server
	readyFiles []string
}

func newGateway(cfg Config) (*gateway, error) {
	if err := cfg.Validate(); err != nil {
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
	scopes, err := scope.NewManager(cfg.CheckpointRoot, cfg.RequireTmpfs)
	if err != nil {
		return nil, err
	}
	window := time.Duration(cfg.SidebandWindowMS) * time.Millisecond
	sidebandClient, err := sideband.NewClient(cfg.SidebandSocket, cfg.SidebandUID, window)
	if err != nil {
		return nil, err
	}
	return &gateway{
		cfg:      cfg,
		routing:  routingTable,
		queues:   queues,
		scopes:   scopes,
		sideband: sidebandClient,
	}, nil
}

func (g *gateway) start(ctx context.Context) error {
	now := time.Now().UTC()
	// Open every scope (resume valid tmpfs checkpoint or open new epoch).
	for _, binding := range g.cfg.Bindings {
		key := scope.ScopeKey{
			ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
			InstanceID: binding.InstanceID, Stream: binding.Stream,
		}
		if _, err := g.scopes.OpenScope(key, g.cfg.InitialEpoch, now); err != nil {
			return fmt.Errorf("open scope %+v: %w", key, err)
		}
	}

	// Bind and listen on all data sockets, write ready files only after
	// SO_ACCEPTCONN==1 + socket stat, and abort startup on any ready failure.
	for _, binding := range g.cfg.Bindings {
		if err := os.MkdirAll(filepath.Dir(binding.SocketPath), 0o755); err != nil {
			return err
		}
		listener, err := ingress.Listen(binding.SocketPath, 0o660)
		if err != nil {
			return fmt.Errorf("listen %s: %w", binding.SocketPath, err)
		}
		g.listeners = append(g.listeners, listener)
		readyPath, err := ready.ReadyPath(g.cfg.ReadyRoot, binding.Engine, binding.InstanceID, binding.Stream)
		if err != nil {
			return err
		}
		// Cleanup is only allowed for confirmed stale ready files. For this
		// skeleton we leave startup cleanup to an operator-safe hook; TODO(impl)
		// wire pidAlive/socket-inode checks before overwriting.
		_, _, err = ready.WriteAfterListen(g.cfg.ReadyRoot, listener.Unix, binding.SocketPath, binding.Engine, binding.InstanceID, binding.Stream, os.Getpid(), now)
		if err != nil {
			return fmt.Errorf("ready write failed for %s: %w", binding.SocketPath, err)
		}
		g.readyFiles = append(g.readyFiles, readyPath)
		server := &ingress.Server{
			Listener: listener,
			Bindings: g.routing,
			Handler:  g.handleConnection,
		}
		g.servers = append(g.servers, server)
		go func() {
			if err := server.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("ingress server exited", "socket", binding.SocketPath, "error", err)
			}
		}()
	}
	slog.Info("gateway ready",
		"version", version, "commit", commit,
		"bindings", len(g.cfg.Bindings),
		"ready_files", len(g.readyFiles))
	return nil
}

// handleConnection is the draft ingress pipeline skeleton. It reads raw framed
// payload bytes (no local meta header; r3 has no ingress JSON wrapper), allocates seq via the single scope
// serialization point (tmpfs checkpoint before queue) and enqueues into the
// bounded lane. Sideband pairing, envelope construction and Kafka produce are
// TODO(impl).
func (g *gateway) handleConnection(ctx context.Context, binding *routing.SourceBinding, conn net.Conn) error {
	key := scope.ScopeKey{
		ProbeID: binding.ProbeID, Iface: binding.Iface, Engine: binding.Engine,
		InstanceID: binding.InstanceID, Stream: binding.Stream,
	}
	connectionID := fmt.Sprintf("%s-%d", binding.SourceID, time.Now().UnixNano())
	if err := g.scopes.Acquire(key, connectionID); err != nil {
		if errors.Is(err, scope.ErrBusy) {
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
			if errors.Is(err, os.ErrClosed) {
				return nil
			}
			var frameErr *ingress.FrameError
			if errors.As(err, &frameErr) {
				slog.Warn("ingress frame rejected", "binding", binding.SourceID, "reason", frameErr.Reason)
				// Rejected frames get no seq and are not enqueued.
				continue
			}
			return err
		}
		_, seq, err := g.scopes.NextSeq(key, connectionID, time.Now().UTC())
		if err != nil {
			return err
		}
		route, ok := g.routing.LookupRoute(binding.Engine, binding.Stream)
		if !ok {
			return fmt.Errorf("route disappeared for %s/%s", binding.Engine, binding.Stream)
		}
		item := queue.Item{
			Engine:   binding.Engine,
			Stream:   binding.Stream,
			Priority: route.Priority,
			Seq:      seq,
			Payload:  frame.Payload,
		}
		lane := queue.LaneForBinding(binding.Engine, binding.Stream)
		if _, err := g.queues.Enqueue(lane, item); err != nil {
			if errors.Is(err, queue.ErrAuditNotAccepted) {
				slog.Warn("suppress_audit not accepted; audit_acked=false", "seq", seq)
			} else {
				return err
			}
		}
	}
}

func (g *gateway) stop() {
	for _, server := range g.servers {
		_ = server
	}
	for _, listener := range g.listeners {
		_ = listener.Close()
	}
	for _, readyPath := range g.readyFiles {
		_ = ready.Remove(g.cfg.ReadyRoot, readyPath)
	}
	if g.sideband != nil {
		_ = g.sideband.Close()
	}
}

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
		return errors.New("--config is required in this draft skeleton")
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
