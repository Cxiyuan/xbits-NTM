package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/api"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if err := run(); err != nil {
		slog.Error("capture gateway exited", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath    = flag.String("config", "", "path to JSON configuration; defaults to the built-in P0 table")
		listen        = flag.String("listen", "", "management listen address override")
		sourceMode    = flag.String("source", "", "source mode: disabled, mock, af_packet, or pcap")
		fanoutProfile = flag.String("profile", "", "fanout profile override: real or mock")
		mockPPS       = flag.Int("mock-pps", 0, "mock source packets per second; 0 uses configuration")
		mockFrameSize = flag.Int("mock-frame-size", 0, "mock frame size; 0 uses configuration")
		replayPath    = flag.String("replay-path", "", "PCAP replay path override")
		consumerPPS   = flag.Int("consumer-pps", -1, "mock consumer read limit in packets/sec; -1 uses configuration")
		consumerStop  = flag.Bool("consumer-stop", false, "start mock consumers without reading (test isolation control)")
		stateDir      = flag.String("state-dir", "", "directory for applied-config.json")
		showVersion   = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *showVersion {
		_, _ = fmt.Printf("capture-gateway version=%s commit=%s\n", version, commit)
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flag.Args(), " "))
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg := config.Default()
	if *configPath != "" {
		loaded, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	}
	if *listen != "" {
		cfg.Management.Listen = *listen
	}
	if *mockPPS != 0 {
		cfg.Capture.MockPPS = *mockPPS
	}
	if *mockFrameSize != 0 {
		cfg.Capture.MockFrameSize = *mockFrameSize
	}
	if *replayPath != "" {
		cfg.Capture.ReplayPath = *replayPath
	}
	if *consumerPPS >= 0 {
		cfg.Capture.ConsumerPPS = *consumerPPS
	}
	if *consumerStop {
		cfg.Capture.ConsumerStopped = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	var suppressionTable *suppress.Table
	if cfg.Suppression.Enabled {
		table, _, err := suppress.RuntimeFromConfig(cfg.Suppression)
		if err != nil {
			return fmt.Errorf("initialize S1 suppression runtime: %w", err)
		}
		suppressionTable = table
	}

	token := os.Getenv(cfg.Management.AuthTokenEnv)
	if token == "" && !isLoopbackListen(cfg.Management.Listen) {
		return fmt.Errorf("management listen %q is not loopback and %s is not set", cfg.Management.Listen, cfg.Management.AuthTokenEnv)
	}

	mode := strings.TrimSpace(*sourceMode)
	if mode == "" {
		mode = cfg.Capture.Backend
	}
	service, err := gateway.New(gateway.Options{
		Config:           cfg,
		SourceMode:       mode,
		Profile:          *fanoutProfile,
		MockPPS:          cfg.Capture.MockPPS,
		MockFrameSize:    cfg.Capture.MockFrameSize,
		StateDir:         *stateDir,
		Version:          version,
		Commit:           commit,
		SuppressionTable: suppressionTable,
	})
	if err != nil {
		return err
	}

	rootContext, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	if err := service.Start(rootContext); err != nil {
		return err
	}
	defer service.Stop()

	var suppressionServer *suppress.Server
	if cfg.Suppression.Enabled {
		var auditSink suppress.AuditSink
		if cfg.Suppression.GatewaySocket != "" {
			gatewaySink, err := suppress.NewGatewayAuditSink(cfg.Suppression.GatewaySocket, cfg.Suppression.AuditQueueCapacity)
			if err != nil {
				return fmt.Errorf("initialize suppress_audit gateway sink: %w", err)
			}
			defer func() { _ = gatewaySink.Close() }()
			auditSink = gatewaySink
			logger.Info("suppress_audit uplink configured", "gateway_socket", cfg.Suppression.GatewaySocket)
		}
		server, err := suppress.ServerFromConfig(cfg.Suppression, suppressionTable, auditSink, service.EvidenceMetrics)
		if err != nil {
			return fmt.Errorf("initialize S1 suppression control server: %w", err)
		}
		address, err := server.Start(rootContext)
		if err != nil {
			return fmt.Errorf("start S1 suppression control server: %w", err)
		}
		suppressionServer = server
		logger.Info("suppression control server started",
			"listen", address.String(), "probe_id", cfg.Suppression.ProbeID, "iface", cfg.Suppression.Iface)
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if err := suppressionServer.Shutdown(shutdownCtx); err != nil {
				logger.Error("suppression control server shutdown failed", "error", err)
			}
		}()
	}

	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)
	go func() {
		for {
			select {
			case <-rootContext.Done():
				return
			case <-reloadSignals:
				if *configPath == "" {
					slog.Warn("SIGHUP ignored: no --config path to reload")
					continue
				}
				loaded, err := config.Load(*configPath)
				if err != nil {
					slog.Error("config reload failed", "error", err)
					continue
				}
				if err := service.Reload(rootContext, loaded); err != nil {
					slog.Error("config reload rejected", "error", err)
					continue
				}
				slog.Info("config reloaded", "revision", loaded.Revision)
			}
		}
	}()

	handler := api.New(service, token)
	httpServer := &http.Server{
		Addr:              cfg.Management.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	listener, err := net.Listen("tcp", cfg.Management.Listen)
	if err != nil {
		return fmt.Errorf("listen management API: %w", err)
	}
	logger.Info("capture gateway started",
		"version", version,
		"commit", commit,
		"source", mode,
		"listen", listener.Addr().String(),
		"config_revision", cfg.Revision,
	)

	serveErrors := make(chan error, 1)
	go func() {
		err := httpServer.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrors <- err
			return
		}
		serveErrors <- nil
	}()

	select {
	case <-rootContext.Done():
	case err := <-serveErrors:
		if err != nil {
			return err
		}
	}

	shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownContext); err != nil {
		return fmt.Errorf("shutdown management API: %w", err)
	}
	return nil
}

func isLoopbackListen(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
