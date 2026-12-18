package suppress

import (
	"fmt"
	"os"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

// RuntimeFromConfig builds the non-transport suppression table and Ed25519
// key registry from validated capture-gateway configuration. Inbound mTLS is
// intentionally not part of this branch.
func RuntimeFromConfig(cfg config.SuppressionConfig) (*Table, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	auditPath := cfg.AuditLogFile
	if auditPath == "" {
		auditPath = DefaultAuditLedgerPath
	}
	var ledger AuditLedger
	var ledgerErr error
	fileLedger, openErr := OpenFileAuditLedger(auditPath)
	if openErr != nil {
		ledgerErr = openErr
		ledger = NewUnavailableAuditLedger(openErr)
	} else {
		ledger = fileLedger
	}
	var ruleset *Ruleset
	var rulesetErr error
	rulesetData, readErr := os.ReadFile(cfg.RulesetSnapshotFile)
	if readErr != nil {
		rulesetErr = fmt.Errorf("read ruleset snapshot: %w", readErr)
	} else if loaded, loadErr := LoadRulesetSnapshot(rulesetData); loadErr != nil {
		rulesetErr = fmt.Errorf("load ruleset snapshot: %w", loadErr)
	} else {
		ruleset = loaded
	}
	verifier := NewVerifier()
	for _, key := range cfg.Keys {
		pemBytes, readErr := os.ReadFile(key.PublicKeyFile)
		if readErr != nil {
			return nil, fmt.Errorf("read public key %s: %w", key.KeyID, readErr)
		}
		if loadErr := verifier.LoadKeyPEM(key.KeyID, KeyStatus(key.Status), pemBytes); loadErr != nil {
			return nil, fmt.Errorf("load public key %s: %w", key.KeyID, loadErr)
		}
	}
	table := NewTable(Options{
		Scope:                Scope{Engine: "recorder", ProbeID: cfg.ProbeID, Iface: cfg.Iface},
		MaxEntries:           cfg.MaxEntries,
		Ruleset:              ruleset,
		Verifier:             verifier,
		ReasonCodes:          DefaultReasonRegistry(),
		CurrentEpoch:         cfg.InitialEpoch,
		ClockSkew:            time.Duration(cfg.ClockSkewSeconds) * time.Second,
		AuditLedger:          ledger,
		CommandRatePerSecond: cfg.CommandRatePerSecond,
		CommandRateBurst:     cfg.CommandRateBurst,
	})
	if ledgerErr != nil {
		table.MarkLedgerUnavailable(ledgerErr)
	} else if rulesetErr != nil {
		table.MarkLedgerUnavailable(rulesetErr)
	}
	return table, nil
}
