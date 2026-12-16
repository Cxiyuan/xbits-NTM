package main

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

func requireGroupGID(t *testing.T, name string) uint32 {
	t.Helper()
	grp, err := user.LookupGroup(name)
	if err != nil {
		t.Skipf("required socket group %s is not provisioned on this host: %v", name, err)
	}
	gid, err := strconv.ParseUint(grp.Gid, 10, 32)
	if err != nil {
		t.Fatalf("parse gid for %s: %v", name, err)
	}
	return uint32(gid)
}

func statSocketGroupMode(t *testing.T, path string) (uint32, os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("cannot read stat for %s", path)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket", path)
	}
	return stat.Gid, info.Mode().Perm()
}

func TestB4GatewayDataSocketsUseEngineGroups(t *testing.T) {
	zeekGID := requireGroupGID(t, "xbits-io-zeek")
	ndpiGID := requireGroupGID(t, "xbits-io-ndpi")
	sharedGID := requireGroupGID(t, "xbits")
	cfg := testConfig(t)
	cfg.ControlMetricIntervalMS = 0
	cfg.Bindings = []routing.SourceBinding{
		{
			SourceID: "zeek-meta", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "zeek", Stream: "meta", PayloadSchemaVersion: "zeek.json.v9",
			InstanceID: "01", CapturePointID: "cp-review-01",
			Framing:    routing.FramingLengthPrefixU32BE,
			SocketPath: filepath.Join(cfg.SocketDir, "zeek-01-meta.sock"), PeerUID: 1001,
		},
		{
			SourceID: "zeek-raw", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "zeek", Stream: "raw", PayloadSchemaVersion: "zeek.raw.v9",
			InstanceID: "01", CapturePointID: "cp-review-01",
			Framing:    routing.FramingLengthPrefixU32BE,
			SocketPath: filepath.Join(cfg.SocketDir, "zeek-01-raw.sock"), PeerUID: 1001,
		},
		{
			SourceID: "ndpi-hint", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "ndpi", Stream: "hint", PayloadSchemaVersion: "ndpi.json.v6",
			InstanceID: "01", CapturePointID: "cp-review-01",
			Framing:    routing.FramingLengthPrefixU32BE,
			SocketPath: filepath.Join(cfg.SocketDir, "ndpi-01-hint.sock"), PeerUID: 1002,
		},
		{
			SourceID: "recorder-suppress-audit", ProbeID: cfg.ProbeID, Iface: cfg.Iface,
			Engine: "recorder", Stream: "suppress_audit", PayloadSchemaVersion: "xbits.suppress_audit.v1",
			InstanceID: "rec-01", CapturePointID: "cp-review-01",
			Framing:    routing.FramingLengthPrefixU32BE,
			SocketPath: filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"), PeerUID: 1003,
		},
	}
	gw, err := newGateway(cfg)
	if err != nil {
		t.Fatalf("newGateway: %v", err)
	}
	gw.producer = newFakeProducer()
	initializeTestGateway(t, gw)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := gw.start(ctx); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.stop()

	for path, wantGID := range map[string]uint32{
		filepath.Join(cfg.SocketDir, "zeek-01-meta.sock"):                   zeekGID,
		filepath.Join(cfg.SocketDir, "zeek-01-raw.sock"):                    zeekGID,
		filepath.Join(cfg.SocketDir, "ndpi-01-hint.sock"):                   ndpiGID,
		filepath.Join(cfg.SocketDir, "recorder-rec-01-suppress_audit.sock"): sharedGID,
	} {
		gid, mode := statSocketGroupMode(t, path)
		if mode != 0o660 {
			t.Fatalf("%s mode=%04o want 0660", path, mode)
		}
		if gid != wantGID {
			t.Fatalf("%s gid=%d want %d", path, gid, wantGID)
		}
	}
}
