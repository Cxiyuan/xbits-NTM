package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/scope"
)

func TestB1GatewayConfigWiresPersistentHighWaterOutsideTmpfs(t *testing.T) {
	got := DefaultConfig().EpochHighWaterRoot
	if got != scope.DefaultHighWaterRoot {
		t.Fatalf("default epoch_high_water_root=%q want %q", got, scope.DefaultHighWaterRoot)
	}
	if scope.DefaultHighWaterRoot != "/var/lib/xbits-ntm/connector-gateway-epoch" {
		t.Fatalf("DefaultHighWaterRoot=%q unexpectedly changed", scope.DefaultHighWaterRoot)
	}
	cfg := testConfig(t)
	cfg.RequireTmpfs = true
	cfg.CheckpointRoot = "/run/xbits"
	cfg.ReadyRoot = "/run/xbits"
	cfg.SocketDir = "/run/xbits/sockets"
	cfg.Bindings[0].SocketPath = "/run/xbits/sockets/suricata-suri-01-alert.sock"
	cfg.SidebandSocket = "/run/xbits/sideband/capture-attest.sock"
	cfg.EpochHighWaterRoot = "/run/xbits/connector-gateway-epoch"
	if err := cfg.Validate(); err == nil {
		t.Fatal("tmpfs epoch_high_water_root must be rejected when require_tmpfs=true")
	}
}

func TestB1GatewayRebootFullRootLossAdvancesEpochThroughWiring(t *testing.T) {
	cfg := testConfig(t)
	root := filepath.Join(t.TempDir(), "run-xbits")
	cfg.CheckpointRoot = root
	cfg.RequireTmpfs = false
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.stop()
	initializeTestGateway(t, gw)
	key := scopeKeyForBinding(cfg.Bindings[0])
	now := time.Date(2026, 12, 14, 10, 0, 1, 0, time.UTC)
	result, err := gw.scopes.OpenScope(key, cfg.InitialEpoch, now)
	if err != nil || result.Epoch != 7 || result.CheckpointLoss {
		t.Fatalf("fresh open result=%+v err=%v", result, err)
	}
	if err := gw.scopes.Acquire(key, "conn-1"); err != nil {
		t.Fatal(err)
	}
	if epoch, seq, err := gw.scopes.NextSeq(key, "conn-1", now); err != nil || epoch != 7 || seq != 1 {
		t.Fatalf("seq1 epoch=%d seq=%d err=%v", epoch, seq, err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	restarted, err := newGateway(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.stop()
	result, err = restarted.scopes.OpenScope(key, cfg.InitialEpoch, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Resumed || result.OpenedNewEpoch || !result.CheckpointLoss || !result.PriorTailUnknown || !result.FailClosed || result.Epoch != 8 {
		t.Fatalf("after full root loss result=%+v want fail-closed loss/prior-tail-unknown epoch 8", result)
	}
	if err := restarted.scopes.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := restarted.scopes.NextSeq(key, "conn-2", now); err == nil {
		t.Fatal("lost local state must refuse sending until manual reset")
	}
	if err := restarted.scopes.Release(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.scopes.ResetScope(key, cfg.InitialEpoch, now); err != nil {
		t.Fatalf("manual reset: %v", err)
	}
	if err := restarted.scopes.Acquire(key, "conn-2"); err != nil {
		t.Fatal(err)
	}
	if epoch, seq, err := restarted.scopes.NextSeq(key, "conn-2", now); err != nil || epoch != 8 || seq != 1 {
		t.Fatalf("post-reboot next seq epoch=%d seq=%d err=%v (reused 7/1?)", epoch, seq, err)
	}
}
