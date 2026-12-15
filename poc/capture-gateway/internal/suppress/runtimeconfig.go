package suppress

import (
	"fmt"
	"os"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

// RuntimeFromConfig builds the suppression table, key registry and mTLS client
// bindings from validated capture-gateway configuration.
func RuntimeFromConfig(cfg config.SuppressionConfig) (*Table, []KeyBinding, error) {
	if !cfg.Enabled {
		return nil, nil, nil
	}
	rulesetData, err := os.ReadFile(cfg.RulesetSnapshotFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read ruleset snapshot: %w", err)
	}
	ruleset, err := LoadRulesetSnapshot(rulesetData)
	if err != nil {
		return nil, nil, fmt.Errorf("load ruleset snapshot: %w", err)
	}
	verifier := NewVerifier()
	bindings := make([]KeyBinding, 0, len(cfg.Keys))
	for _, key := range cfg.Keys {
		pemBytes, readErr := os.ReadFile(key.PublicKeyFile)
		if readErr != nil {
			return nil, nil, fmt.Errorf("read public key %s: %w", key.KeyID, readErr)
		}
		if loadErr := verifier.LoadKeyPEM(key.KeyID, KeyStatus(key.Status), pemBytes); loadErr != nil {
			return nil, nil, fmt.Errorf("load public key %s: %w", key.KeyID, loadErr)
		}
		if key.Status == string(KeyActive) {
			bindings = append(bindings, KeyBinding{
				KeyID:            key.KeyID,
				ClientCertSHA256: key.ClientCertSHA256,
				ClientSubject:    key.ClientSubject,
			})
		}
	}
	table := NewTable(Options{
		Scope:        Scope{Engine: "recorder", ProbeID: cfg.ProbeID, Iface: cfg.Iface},
		MaxEntries:   cfg.MaxEntries,
		Ruleset:      ruleset,
		Verifier:     verifier,
		ReasonCodes:  DefaultReasonRegistry(),
		CurrentEpoch: cfg.InitialEpoch,
		ClockSkew:    time.Duration(cfg.ClockSkewSeconds) * time.Second,
	})
	return table, bindings, nil
}

// ServerFromConfig builds the independent mTLS control server from config.
func ServerFromConfig(cfg config.SuppressionConfig, table *Table, sink AuditSink, evidenceMetrics func() map[string]any) (*Server, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if table == nil {
		return nil, fmt.Errorf("suppression server from config requires table")
	}
	bindings := make([]KeyBinding, 0, len(cfg.Keys))
	for _, key := range cfg.Keys {
		if key.Status != string(KeyActive) {
			continue
		}
		bindings = append(bindings, KeyBinding{
			KeyID:            key.KeyID,
			ClientCertSHA256: key.ClientCertSHA256,
			ClientSubject:    key.ClientSubject,
		})
	}
	if sink == nil {
		sink = NewMemoryAuditQueue(cfg.AuditQueueCapacity)
	}
	return NewServer(ServerOptions{
		Table:                  table,
		Listen:                 cfg.Listen,
		CertFile:               cfg.CertFile,
		KeyFile:                cfg.KeyFile,
		ClientCAFile:           cfg.ClientCAFile,
		KeyBindings:            bindings,
		AuditSink:              sink,
		LocalOverrideFile:      cfg.LocalOverrideFile,
		LocalOverrideHeartbeat: time.Duration(cfg.LocalOverrideHeartbeatSeconds) * time.Second,
		EvidenceMetrics:        evidenceMetrics,
	})
}
