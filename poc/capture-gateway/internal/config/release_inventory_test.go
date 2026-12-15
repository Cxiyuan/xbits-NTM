package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSuppressionDefaultsMatchReleaseInventory(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "release-inventory.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read release inventory: %v", err)
	}
	var inventory struct {
		Suppression struct {
			MaxEntries           int    `json:"max_entries"`
			CommandRatePerSecond int    `json:"command_rate_per_second"`
			CommandRateBurst     int    `json:"command_rate_burst"`
			AuditLedgerFile      string `json:"audit_ledger_file"`
		} `json:"suppression"`
	}
	if err := json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	if cfg.Suppression.MaxEntries != inventory.Suppression.MaxEntries ||
		cfg.Suppression.CommandRatePerSecond != inventory.Suppression.CommandRatePerSecond ||
		cfg.Suppression.CommandRateBurst != inventory.Suppression.CommandRateBurst ||
		cfg.Suppression.AuditLogFile != inventory.Suppression.AuditLedgerFile {
		t.Fatalf("release-inventory drift: inventory=%+v config=%+v", inventory.Suppression, cfg.Suppression)
	}
	if inventory.Suppression.CommandRatePerSecond != 20 || inventory.Suppression.CommandRateBurst != 100 {
		t.Fatalf("r3 command rate defaults drifted: %+v", inventory.Suppression)
	}
}
