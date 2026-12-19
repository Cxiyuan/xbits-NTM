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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/api"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/gateway"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/ndpinormalization"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/platformtrust"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	// console-helper is the root-owned privileged entry point of the same
	// binary; it is dispatched before the gateway flag set is parsed.
	if len(os.Args) > 1 && os.Args[1] == "console-helper" {
		if err := runConsoleHelper(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "console-helper:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		slog.Error("capture gateway exited", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath       = flag.String("config", "", "path to JSON configuration; defaults to the built-in P0 table")
		listen           = flag.String("listen", "", "management listen address override")
		sourceMode       = flag.String("source", "", "source mode: disabled, mock, af_packet, or pcap")
		fanoutProfile    = flag.String("profile", "", "fanout profile override: real or mock")
		mockPPS          = flag.Int("mock-pps", 0, "mock source packets per second; 0 uses configuration")
		mockFrameSize    = flag.Int("mock-frame-size", 0, "mock frame size; 0 uses configuration")
		replayPath       = flag.String("replay-path", "", "PCAP replay path override")
		consumerPPS      = flag.Int("consumer-pps", -1, "mock consumer read limit in packets/sec; -1 uses configuration")
		consumerStop     = flag.Bool("consumer-stop", false, "start mock consumers without reading (test isolation control)")
		stateDir         = flag.String("state-dir", "", "directory for applied-config.json")
		suricataConfig   = flag.String("suricata-config", "", "path to Suricata YAML for the startup static pcap-log gate")
		settingsMySQLDSN = flag.String("settings-mysql-dsn", "", "settings MySQL DSN override; defaults to XBITS_SETTINGS_MYSQL_DSN (never logged)")
		showVersion      = flag.Bool("version", false, "print version and exit")
	)
	var settingsMySQLMigrate optionalBoolFlag
	flag.Var(&settingsMySQLMigrate, "settings-mysql-migrate", "run or require settings MySQL migration; true or false (defaults to true when a DSN is configured)")
	flag.Parse()
	if *showVersion {
		_, _ = fmt.Printf("capture-gateway version=%s commit=%s\n", version, commit)
		return nil
	}
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flag.Args(), " "))
	}

	if err := runSuricataStaticGate(*suricataConfig); err != nil {
		return err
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
	bootstrapSeed := settings.ResolveBootstrap(cfg, *configPath != "", time.Now().UTC(), os.LookupEnv)
	settingsOptions, err := resolveSettingsStartupOptions(*settingsMySQLDSN, &settingsMySQLMigrate, os.LookupEnv)
	if err != nil {
		return err
	}
	rootContext, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	settingsRepo, startupOverlay, settingsStoreEnabled, err := initSettingsStore(rootContext, settingsOptions, bootstrapSeed)
	if err != nil {
		return err
	}
	defer func() { _ = settingsRepo.Close() }()
	cfg = applySettingsOverlay(cfg, startupOverlay)
	if err := cfg.Validate(); err != nil {
		return err
	}
	normalizationStartup, err := materializeNormalizationStartupSnapshot(
		startupOverlay.Normalization,
		bootstrapSeed,
		ndpinormalization.DefaultConfigPath,
		ndpinormalization.DefaultReceiptPath,
	)
	if err != nil {
		return fmt.Errorf("apply nDPI normalization startup snapshot: %w", err)
	}
	slog.Info("nDPI normalization startup snapshot ready",
		"source", normalizationStartup.Source,
		"config_path", ndpinormalization.DefaultConfigPath,
		"receipt_path", ndpinormalization.DefaultReceiptPath,
		"ja3s_fingerprint_enabled", normalizationStartup.Settings.Ndpi.JA3SFingerprintEnabled,
		"ja4c_fingerprint_enabled", normalizationStartup.Settings.Ndpi.JA4CFingerprintEnabled,
		"tls_max_blocks", normalizationStartup.Settings.Ndpi.TLSMaxBlocks,
		"config_sha256", ndpinormalization.Config{
			JA3SFingerprintEnabled: normalizationStartup.Settings.Ndpi.JA3SFingerprintEnabled,
			JA4CFingerprintEnabled: normalizationStartup.Settings.Ndpi.JA4CFingerprintEnabled,
			TLSMaxBlocks:           normalizationStartup.Settings.Ndpi.TLSMaxBlocks,
		}.SHA256(),
	)
	suppressionTable, err := buildSuppressionTable(cfg)
	if err != nil {
		return err
	}
	if err := applySuppressionStartupPolicy(suppressionTable, cfg); err != nil {
		return err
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
		Config:                   cfg,
		SourceMode:               mode,
		Profile:                  *fanoutProfile,
		MockPPS:                  cfg.Capture.MockPPS,
		MockFrameSize:            cfg.Capture.MockFrameSize,
		StateDir:                 *stateDir,
		Version:                  version,
		Commit:                   commit,
		SuppressionTable:         suppressionTable,
		NormalizationConfigPath:  ndpinormalization.DefaultConfigPath,
		NormalizationReceiptPath: ndpinormalization.DefaultReceiptPath,
		NormalizationDerivedBase: settings.NormalizationDerivedFromEnv(os.LookupEnv),
	})
	if err != nil {
		return err
	}

	if err := service.Start(rootContext); err != nil {
		return err
	}
	defer service.Stop()

	if cfg.Suppression.Enabled {
		// Non-transport safety loop only: TTL expiry, local override polling and
		// the optional durable audit mirror. Inbound mTLS is intentionally not
		// started on this branch.
		var auditSink suppress.AuditSink = suppress.NewDiscardAuditSink()
		if cfg.Suppression.GatewaySocket != "" {
			gatewaySink, err := suppress.NewGatewayAuditSink(cfg.Suppression.GatewaySocket, cfg.Suppression.AuditQueueCapacity)
			if err != nil {
				return fmt.Errorf("initialize suppress_audit gateway sink: %w", err)
			}
			defer func() { _ = gatewaySink.Close() }()
			auditSink = gatewaySink
			logger.Info("suppress_audit uplink configured", "gateway_socket", cfg.Suppression.GatewaySocket)
		}
		controlRuntime, err := suppress.NewControlRuntime(suppress.ControlRuntimeOptions{
			Table:                  suppressionTable,
			AuditSink:              auditSink,
			LocalOverrideFile:      cfg.Suppression.LocalOverrideFile,
			LocalOverrideHeartbeat: time.Duration(cfg.Suppression.LocalOverrideHeartbeatSeconds) * time.Second,
		})
		if err != nil {
			return fmt.Errorf("initialize S1 suppression control runtime: %w", err)
		}
		if err := controlRuntime.Start(rootContext); err != nil {
			return fmt.Errorf("start S1 suppression control runtime: %w", err)
		}
		defer controlRuntime.Stop()
		logger.Info("suppression control runtime started without inbound mTLS",
			"probe_id", cfg.Suppression.ProbeID, "iface", cfg.Suppression.Iface)
	}

	if cfg.CaptureAttestation.Enabled {
		sidebandServer, err := gateway.NewSidebandServer(service, gateway.SidebandOptions{
			SocketPath:         cfg.CaptureAttestationSocketPath(),
			TrustedUID:         cfg.CaptureAttestationUID(),
			ProbeID:            cfg.Suppression.ProbeID,
			Iface:              cfg.Suppression.Iface,
			RecorderInstanceID: cfg.CaptureAttestationRecorderInstanceID(),
		})
		if err != nil {
			return fmt.Errorf("initialize recorder capture-attest sideband server: %w", err)
		}
		if err := sidebandServer.Start(rootContext); err != nil {
			return fmt.Errorf("start recorder capture-attest sideband server: %w", err)
		}
		logger.Info("recorder capture-attest sideband server started",
			"socket", cfg.CaptureAttestationSocketPath(), "trusted_uid", cfg.CaptureAttestationUID())
		defer func() { _ = sidebandServer.Close() }()
	} else {
		logger.Info("recorder capture-attest sideband disabled by explicit capture_attestation.enabled=false")
	}

	consoleService := buildConsoleService(rootContext, logger)
	trustService, trustErr := platformtrust.NewService(platformtrust.Options{
		TrustPath:  platformtrust.TrustPathDefault,
		IntentPath: platformtrust.IntentPathDefault,
		ProbePort:  platformtrust.ProbePortFromEnv(os.LookupEnv),
		Auditor: func(event platformtrust.AuditEvent) error {
			return consoleService.RecordPlatformTrustAudit(consoleauth.AuditEvent{
				Action:     event.Action,
				Outcome:    event.Outcome,
				ReasonCode: event.ReasonCode,
				Actor:      consoleauth.AuditActor{Principal: event.Actor},
				RequestID:  event.RequestID,
				Target:     "platform-trust",
				Details:    event.Details,
			})
		},
	})
	if trustErr != nil {
		return fmt.Errorf("configure platform trust: %w", trustErr)
	}
	settingsService := settings.NewService(settingsRepo, bootstrapSeed, settings.Hooks{
		ApplyPlatformFunc: func(context.Context, []string) error {
			// The capture gateway does not own a Kafka client; the connector
			// gateway consumes the platform target from its own config. The
			// platform target update is therefore accepted here after the
			// settings validator normalised it.
			return nil
		},
		PlatformIPChangedFunc: func(ctx context.Context, principal settings.Principal, oldIP, newIP string) error {
			return trustService.PlatformIPChanged(ctx, principal.ID, oldIP, newIP)
		},
		ApplyCaptureHotFunc:      service.ApplyCaptureSettingsHot,
		ApplyRecordingPolicyFunc: service.ApplyRecordingSettings,
		ApplySuppressionHotFunc:  service.ApplySuppressionSettingsHot,
		ApplyNormalizationFunc:   service.ApplyNormalizationSettings,
		ObserveRestartFunc:       service.ObserveRestartSettings,
		NormalizationDerivedFunc: service.NormalizationDerivedInfo,
		SystemInfoValue:          settings.RuntimeInfoFromConfig(cfg, os.LookupEnv),
		PlatformTrustFunc:        func() settings.PlatformTrustStatus { return platformTrustStatus(trustService.Status()) },
	}, settings.NewKafkaConnectivityTester(2*time.Second, platformtrust.TrustPathDefault))
	defer func() { _ = settingsService.Close() }()
	initializePlatformSettingsIP(rootContext, logger, settingsService, trustService)
	if settingsStoreEnabled {
		startSettingsRestartConfirmation(rootContext, settingsService)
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
					if suppressionTable != nil {
						suppressionTable.ApplyRulesetReload()
					}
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
	handler.ConfigureSettings(settingsService, api.ConsoleSettingsAuthenticator(consoleService))
	handler.ConfigurePlatformTrust(trustService)
	handler.ConfigureConsole(consoleService)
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

// buildSuppressionTable builds the shared recorder evidence decision table. The
// inbound mTLS control transport is moved to the identity PR; this branch keeps
// the signed command/table/TTL/audit business logic. The capture-attestation
// sideband evidence chain is independent and defaults to enabled, so
// suppression-disabled deployments still need an empty active table for the
// evidence recorder.
func buildSuppressionTable(cfg config.Config) (*suppress.Table, error) {
	if cfg.Suppression.Enabled {
		table, err := suppress.RuntimeFromConfig(cfg.Suppression)
		if err != nil {
			return nil, fmt.Errorf("initialize S1 suppression runtime: %w", err)
		}
		return table, nil
	}
	if !cfg.CaptureAttestation.Enabled {
		return nil, nil
	}
	maxEntries := cfg.Suppression.MaxEntries
	if maxEntries < 1 {
		maxEntries = 4096
	}
	epoch := cfg.Suppression.InitialEpoch
	if epoch < 1 {
		epoch = 1
	}
	return suppress.NewTable(suppress.Options{
		Scope:        suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries:   maxEntries,
		CurrentEpoch: epoch,
	}), nil
}

func runSuricataStaticGate(explicitPath string) error {
	path := strings.TrimSpace(explicitPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("XBITS_SURICATA_CONFIG"))
	}
	explicit := path != ""
	candidates := []string{}
	if explicit {
		candidates = append(candidates, path)
	} else {
		candidates = append(candidates, "deploy/suricata.yaml", "../deploy/suricata.yaml", "../../deploy/suricata.yaml")
		if executable, err := os.Executable(); err == nil {
			dir := filepath.Dir(executable)
			candidates = append(candidates,
				filepath.Join(dir, "deploy", "suricata.yaml"),
				filepath.Join(dir, "..", "deploy", "suricata.yaml"),
			)
		}
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		gate, err := config.VerifySuricataConfigFile(candidate)
		if err != nil {
			return fmt.Errorf("startup Suricata static gate failed for %s: %w", candidate, err)
		}
		slog.Info("Suricata static config gate passed",
			"path", gate.Source,
			"pcap_log_enabled", gate.PcapEnabled,
			"cid_seed", gate.EveCIDSeed,
			"alert_types", gate.AlertTypes,
			"alert_filename", gate.AlertFilename)
		return nil
	}
	if explicit {
		return fmt.Errorf("startup Suricata static gate failed: configured config %q not found", path)
	}
	return errors.New("startup Suricata static gate failed: deploy/suricata.yaml not found next to the executable or working directory (fail-closed; missing config is never skipped)")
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

// initializePlatformSettingsIP publishes the saved settings.platform_ip for the
// verifier, performs the one-time upgrade backfill from a bound trust record
// (only when the state is unset), and fails closed when the store is unreadable
// or the saved value is invalid.
func initializePlatformSettingsIP(ctx context.Context, logger *slog.Logger, settingsService *settings.Service, trustService *platformtrust.Service) {
	snapshot, err := settingsService.Snapshot(ctx)
	if err != nil {
		logger.Error("settings store is unreadable; platform egress and probe are disabled", "error", err)
		trustService.DisableSettingsIP()
		return
	}
	saved := ""
	if snapshot.Platform.Desired != nil {
		saved = snapshot.Platform.Desired.PlatformIP
	} else if snapshot.Platform.Applied != nil {
		saved = snapshot.Platform.Applied.PlatformIP
	}
	if saved != "" {
		if err := trustService.SyncSettingsIP(saved); err != nil {
			logger.Error("saved platform_ip is invalid; platform egress and probe are disabled", "error", err)
			trustService.DisableSettingsIP()
		}
		return
	}
	if trustIP, backfill := trustService.BackfillNeeded(saved); backfill {
		brokers := []string{}
		if snapshot.Platform.Desired != nil {
			brokers = append(brokers, snapshot.Platform.Desired.KafkaBrokers...)
		} else if snapshot.Platform.Applied != nil {
			brokers = append(brokers, snapshot.Platform.Applied.KafkaBrokers...)
		}
		if len(brokers) == 0 || snapshot.Platform.DesiredRevision == nil {
			logger.Warn("platform trust is bound but settings has no broker target; one-time backfill is skipped and egress stays fail-closed")
			trustService.DisableSettingsIP()
			return
		}
		values := map[string]any{}
		brokerValues := make([]any, len(brokers))
		for index := range brokers {
			brokerValues[index] = brokers[index]
		}
		values["kafka_brokers"] = brokerValues
		values["platform_ip"] = trustIP
		if _, updateErr := settingsService.Update(ctx, settings.UpdateRequest{
			Category:       settings.CategoryPlatform,
			Values:         values,
			IdempotencyKey: "platform-trust-backfill-v1",
			IfMatch:        *snapshot.Platform.DesiredRevision,
			Principal:      settings.Principal{ID: "system-backfill", Role: "admin"},
		}); updateErr != nil {
			logger.Error("platform settings backfill failed; egress stays fail-closed", "error", updateErr)
			trustService.DisableSettingsIP()
			return
		}
		if auditErr := trustService.RecordBackfill("system-backfill", trustIP); auditErr != nil {
			logger.Error("platform settings backfill audit failed", "error", auditErr)
		}
		if syncErr := trustService.SyncSettingsIP(trustIP); syncErr != nil {
			logger.Error("platform settings backfill publish failed", "error", syncErr)
			trustService.DisableSettingsIP()
		}
		return
	}
	trustService.DisableSettingsIP()
}

// platformTrustStatus maps the shared trust view onto the read-only settings
// projection. No pointer is shared with the trust record.
func platformTrustStatus(status platformtrust.Status) settings.PlatformTrustStatus {
	result := settings.PlatformTrustStatus{Bound: status.Bound, ProbePort: status.ProbePort}
	if status.PlatformIP != "" {
		value := status.PlatformIP
		result.PlatformIP = &value
	}
	if status.LeafSHA256 != "" {
		value := status.LeafSHA256
		result.LeafSHA256 = &value
	}
	if status.SPKISHA256 != "" {
		value := status.SPKISHA256
		result.SPKISHA256 = &value
	}
	if status.SerialNumber != "" {
		value := status.SerialNumber
		result.SerialNumber = &value
	}
	if status.Actor != "" {
		value := status.Actor
		result.Actor = &value
	}
	if status.LastError != "" {
		value := status.LastError
		result.LastError = &value
	}
	if len(status.SANs) > 0 {
		value := append([]string(nil), status.SANs...)
		result.SANs = &value
	}
	if !status.NotBefore.IsZero() {
		value := status.NotBefore
		result.NotBefore = &value
	}
	if !status.NotAfter.IsZero() {
		value := status.NotAfter
		result.NotAfter = &value
	}
	if !status.BoundAt.IsZero() {
		value := status.BoundAt
		result.BoundAt = &value
	}
	result.ApplyOutcome = status.ApplyOutcome
	result.ApplyReason = status.ApplyReason
	result.ApplyAt = status.ApplyAt
	result.ApplyIntentSHA256 = status.ApplyIntentSHA256
	return result
}
