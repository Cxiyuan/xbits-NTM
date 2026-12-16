package gateway

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func testTCPFrame(t *testing.T, src, dst string, srcPort, dstPort uint16) []byte {
	t.Helper()
	srcAddr, err := netip.ParseAddr(src)
	if err != nil {
		t.Fatalf("parse src %q: %v", src, err)
	}
	dstAddr, err := netip.ParseAddr(dst)
	if err != nil {
		t.Fatalf("parse dst %q: %v", dst, err)
	}
	if srcAddr.Is4() != dstAddr.Is4() {
		t.Fatalf("mixed address families %q -> %q", src, dst)
	}
	if srcAddr.Is4() {
		frame := make([]byte, 14+20+20)
		copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
		copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
		packet := frame[14:]
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], 40)
		packet[8] = 64
		packet[9] = 6
		s4, d4 := srcAddr.As4(), dstAddr.As4()
		copy(packet[12:16], s4[:])
		copy(packet[16:20], d4[:])
		binary.BigEndian.PutUint16(packet[20:22], srcPort)
		binary.BigEndian.PutUint16(packet[22:24], dstPort)
		packet[32] = 0x50
		return frame
	}
	frame := make([]byte, 14+40+20)
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	packet := frame[14:]
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], 20)
	packet[6] = 6
	packet[7] = 64
	s16, d16 := srcAddr.As16(), dstAddr.As16()
	copy(packet[8:24], s16[:])
	copy(packet[24:40], d16[:])
	binary.BigEndian.PutUint16(packet[40:42], srcPort)
	binary.BigEndian.PutUint16(packet[42:44], dstPort)
	packet[52] = 0x50
	return frame
}

func TestSuricataAlertCanonicalizesIPv4AndIPv6Addresses(t *testing.T) {
	tests := []struct {
		name             string
		src, dst         string
		proto            string
		srcPort, dstPort *int
		wantSrc, wantDst string
		wantProto        suppress.Protocol
	}{
		{
			name: "ipv4", src: "10.0.0.1", dst: "192.0.2.2", proto: "TCP",
			srcPort: intPointer(1234), dstPort: intPointer(443),
			wantSrc: "10.0.0.1", wantDst: "192.0.2.2", wantProto: suppress.ProtoTCP,
		},
		{
			name: "ipv6-long-form", src: "FE80:0000:0000:0000:0202:B3FF:FE1E:8329", dst: "2001:0db8:0000:0000:0000:0000:0000:0001", proto: "TCP",
			srcPort: intPointer(55555), dstPort: intPointer(443),
			wantSrc: "fe80::202:b3ff:fe1e:8329", wantDst: "2001:db8::1", wantProto: suppress.ProtoTCP,
		},
		{
			name: "ipv6-reverse", src: "2001:0db8:0000:0000:0000:0000:0000:0001", dst: "fe80:0000:0000:0000:0202:b3ff:fe1e:8329", proto: "UDP",
			srcPort: intPointer(443), dstPort: intPointer(55555),
			wantSrc: "2001:db8::1", wantDst: "fe80::202:b3ff:fe1e:8329", wantProto: suppress.ProtoUDP,
		},
		{
			name: "icmpv6-long-form", src: "FE80:0000:0000:0000:0000:0000:0000:0001", dst: "FF02:0000:0000:0000:0000:0000:0000:0001", proto: "icmpv6",
			wantSrc: "fe80::1", wantDst: "ff02::1", wantProto: suppress.ProtoICMP,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]any{
				"timestamp": "2026-12-16T00:00:00.000000+0000", "event_type": "alert",
				"src_ip": test.src, "dest_ip": test.dst, "proto": test.proto,
				"alert": map[string]any{"signature_id": 9000101, "rev": 1},
			}
			if test.srcPort != nil {
				payload["src_port"], payload["dest_port"] = *test.srcPort, *test.dstPort
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			offer, _, err := parseSuricataAlert(raw)
			if err != nil {
				t.Fatalf("parse alert: %v", err)
			}
			if offer.Tuple.SrcIP != test.wantSrc || offer.Tuple.DstIP != test.wantDst || offer.Tuple.Protocol != test.wantProto {
				t.Fatalf("tuple=%+v want src=%s dst=%s proto=%s", offer.Tuple, test.wantSrc, test.wantDst, test.wantProto)
			}
			if test.srcPort == nil {
				if !offer.Tuple.SrcPort.Set || !offer.Tuple.SrcPort.Null || !offer.Tuple.DstPort.Set || !offer.Tuple.DstPort.Null {
					t.Fatalf("icmp ports=%+v/%+v want null", offer.Tuple.SrcPort, offer.Tuple.DstPort)
				}
			} else if offer.Tuple.SrcPort.Value != *test.srcPort || offer.Tuple.DstPort.Value != *test.dstPort {
				t.Fatalf("ports=%+v/%+v want %d/%d", offer.Tuple.SrcPort, offer.Tuple.DstPort, *test.srcPort, *test.dstPort)
			}
		})
	}
	for _, bad := range []string{"fe80::1%eth0", "2001:db8:::1", "10.0.0.1/24"} {
		payload, _ := json.Marshal(map[string]any{
			"timestamp": "2026-12-16T00:00:00Z", "event_type": "alert",
			"src_ip": bad, "dest_ip": "192.0.2.2", "proto": "icmp",
			"alert": map[string]any{"signature_id": 9000101, "rev": 1},
		})
		if _, _, err := parseSuricataAlert(payload); err == nil {
			t.Fatalf("invalid address %q was accepted", bad)
		}
	}
}

func TestAlertEvidenceMatchesIPv4AndIPv6FramesBothDirections(t *testing.T) {
	tests := []struct {
		name               string
		srcCanon, dstCanon string
		srcEVE, dstEVE     string
		srcPort, dstPort   uint16
	}{
		{
			name: "ipv4-forward", srcCanon: "10.0.0.1", dstCanon: "192.0.2.2",
			srcEVE: "10.0.0.1", dstEVE: "192.0.2.2", srcPort: 1234, dstPort: 443,
		},
		{
			name: "ipv4-reverse", srcCanon: "192.0.2.2", dstCanon: "10.0.0.1",
			srcEVE: "192.0.2.2", dstEVE: "10.0.0.1", srcPort: 443, dstPort: 1234,
		},
		{
			name: "ipv6-forward", srcCanon: "fe80::202:b3ff:fe1e:8329", dstCanon: "2001:db8::1",
			srcEVE: "fe80:0000:0000:0000:0202:b3ff:fe1e:8329", dstEVE: "2001:0db8:0000:0000:0000:0000:0000:0001",
			srcPort: 55555, dstPort: 443,
		},
		{
			name: "ipv6-reverse", srcCanon: "2001:db8::1", dstCanon: "fe80::202:b3ff:fe1e:8329",
			srcEVE: "2001:0db8:0000:0000:0000:0000:0000:0001", dstEVE: "fe80:0000:0000:0000:0202:b3ff:fe1e:8329",
			srcPort: 443, dstPort: 55555,
		},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.Default()
			cfg.Capture.Backend = config.SourceDisabled
			cfg.Recording.Directory = filepath.Join(dir, "recordings")
			cfg.Suppression.ProbeID = "probe-evidence"
			cfg.Suppression.Iface = "eth0"
			table := suppress.NewTable(suppress.Options{
				Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
				MaxEntries: 64,
			})
			service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
			if err != nil {
				t.Fatalf("new gateway: %v", err)
			}
			frame := testTCPFrame(t, test.srcCanon, test.dstCanon, test.srcPort, test.dstPort)
			tuple := filter.Decode(frame)
			if tuple.Malformed || tuple.Truncated {
				t.Fatalf("decode frame: %+v", tuple)
			}
			if tuple.Source.String() != test.srcCanon || tuple.Destination.String() != test.dstCanon {
				t.Fatalf("decoded addr=%s->%s want %s->%s", tuple.Source, tuple.Destination, test.srcCanon, test.dstCanon)
			}
			now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
			service.recordRecentEvidenceFrame("eth0", tuple, recording.EvidenceFrame{Timestamp: now, Data: frame})
			payload, err := json.Marshal(map[string]any{
				"timestamp": "2026-12-16T00:00:00.000000+0000", "event_type": "alert",
				"src_ip": test.srcEVE, "dest_ip": test.dstEVE,
				"src_port": test.srcPort, "dest_port": test.dstPort, "proto": "TCP",
				"alert": map[string]any{"signature_id": 9000200 + index, "rev": 1},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.HandleSuricataAlert("evidence-"+test.name, payload)
			if err != nil {
				t.Fatalf("handle alert: %v", err)
			}
			if result.Result.Capture == nil || result.Result.Capture.PcapState != "captured" || !result.Result.NewPcap || result.Result.Manifest == nil {
				t.Fatalf("evidence result=%+v", result.Result)
			}
			if result.Result.Manifest.Packets != 1 || !result.Result.Manifest.Complete || result.Result.Manifest.Bytes == 0 {
				t.Fatalf("manifest=%+v", result.Result.Manifest)
			}
			pcapBytes, err := os.ReadFile(result.Result.PcapPath)
			if err != nil {
				t.Fatalf("read pcap %s: %v", result.Result.PcapPath, err)
			}
			sum := sha256.Sum256(pcapBytes)
			if result.Result.Manifest.Checksum.Value != hex.EncodeToString(sum[:]) || result.Result.Manifest.Bytes != uint64(len(pcapBytes)) {
				t.Fatalf("pcap/manifest mismatch checksum=%s/%x bytes=%d/%d", result.Result.Manifest.Checksum.Value, sum, result.Result.Manifest.Bytes, len(pcapBytes))
			}
			manifestPath := filepath.Join(filepath.Dir(result.Result.PcapPath), "evidence-"+test.name+".manifest.json")
			manifestBytes, err := os.ReadFile(manifestPath)
			if err != nil {
				t.Fatalf("read manifest %s: %v", manifestPath, err)
			}
			var diskManifest recording.Manifest
			if err := json.Unmarshal(manifestBytes, &diskManifest); err != nil {
				t.Fatalf("parse manifest: %v", err)
			}
			if diskManifest.Packets != 1 || diskManifest.Checksum.Value != result.Result.Manifest.Checksum.Value || !diskManifest.Complete {
				t.Fatalf("disk manifest=%+v", diskManifest)
			}
			if metrics := service.EvidenceMetrics(); metrics["conservation_ok"] != true {
				t.Fatalf("evidence metrics not conserved: %+v", metrics)
			}
		})
	}
}

func intPointer(value int) *int { return &value }
