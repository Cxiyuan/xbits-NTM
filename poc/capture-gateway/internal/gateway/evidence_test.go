package gateway

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func TestGatewayEvidencePathUsesSharedSuppressionTableAndMetrics(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.ProbeID = "probe-review-01"
	cfg.Suppression.Iface = "eth0"
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 4096,
	})
	tuple := suppress.Tuple{
		SrcIP: "10.0.0.10", SrcPort: suppress.NullablePort{Set: true, Value: 54321},
		DstIP: "10.0.0.20", DstPort: suppress.NullablePort{Set: true, Value: 443},
		Protocol: suppress.ProtoTCP,
	}
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "22222222-2222-4222-8222-222222222222", Unit: suppress.UnitRuleTuple,
		SID: 2100101, Rev: 1, Tuple: tuple, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	frames := []recording.EvidenceFrame{{Timestamp: now, Data: make([]byte, 60)}}
	suppressed, err := service.OfferEvidence(suppress.Offer{
		OfferID: "offer-1", SID: 2100101, Rev: 1, Tuple: tuple, State: "active",
	}, frames)
	if err != nil {
		t.Fatalf("offer suppressed evidence: %v", err)
	}
	if suppressed.Capture == nil || suppressed.Capture.PcapState != "pcap_suppressed" ||
		suppressed.Capture.SuppressionID != "22222222-2222-4222-8222-222222222222" || suppressed.NewPcap {
		t.Fatalf("suppressed result = %+v", suppressed)
	}
	if _, err := os.Stat(filepath.Join(cfg.Recording.Directory, "evidence", "offer-1.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("suppressed evidence created pcap: %v", err)
	}
	captured, err := service.OfferEvidence(suppress.Offer{
		OfferID: "offer-2", SID: 2100102, Rev: 4, Tuple: tuple, State: "active",
	}, frames)
	if err != nil {
		t.Fatalf("offer captured evidence: %v", err)
	}
	if captured.Capture == nil || captured.Capture.PcapState != "captured" || !captured.NewPcap || captured.Manifest == nil {
		t.Fatalf("captured result = %+v", captured)
	}
	if _, err := os.Stat(filepath.Join(cfg.Recording.Directory, "evidence", "offer-2.pcapng")); err != nil {
		t.Fatalf("captured evidence pcap missing: %v", err)
	}
	metrics := service.EvidenceMetrics()
	if metrics["conservation_ok"] != true {
		t.Fatalf("evidence metrics not conserved: %+v", metrics)
	}
	counts := metrics["counts"].(suppress.Counts)
	if counts.EvidenceOffered != 2 || counts.EvidenceCaptured != 1 || counts.EvidenceSuppressed != 1 || counts.EvidenceFailed != 0 {
		t.Fatalf("evidence counts = %+v", counts)
	}
}
