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

type evidenceProtocolCase struct {
	name           string
	ipv6           bool
	filterProtocol byte
	eveProtocol    string
	ports          bool
	wantSuppress   suppress.Protocol
}

func buildEvidenceTestFrame(t *testing.T, ipv6 bool, ipProtocol byte, src, dst string, srcPort, dstPort uint16) []byte {
	t.Helper()
	srcAddr, err := netip.ParseAddr(src)
	if err != nil {
		t.Fatalf("parse src %q: %v", src, err)
	}
	dstAddr, err := netip.ParseAddr(dst)
	if err != nil {
		t.Fatalf("parse dst %q: %v", dst, err)
	}
	if srcAddr.Is6() != ipv6 || dstAddr.Is6() != ipv6 {
		t.Fatalf("address family mismatch for %q -> %q (ipv6=%v)", src, dst, ipv6)
	}
	l4 := make([]byte, 20)
	switch ipProtocol {
	case 6, 17, 132:
		binary.BigEndian.PutUint16(l4[0:2], srcPort)
		binary.BigEndian.PutUint16(l4[2:4], dstPort)
	case 1, 58:
		l4[0] = 128
	default:
		l4[0] = 0x40
	}
	if !ipv6 {
		frame := make([]byte, 14+20+len(l4))
		copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
		copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
		binary.BigEndian.PutUint16(frame[12:14], 0x0800)
		packet := frame[14:]
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(20+len(l4)))
		packet[8] = 64
		packet[9] = ipProtocol
		s4, d4 := srcAddr.As4(), dstAddr.As4()
		copy(packet[12:16], s4[:])
		copy(packet[16:20], d4[:])
		copy(packet[20:], l4)
		return frame
	}
	frame := make([]byte, 14+40+len(l4))
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	packet := frame[14:]
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(l4)))
	packet[6] = ipProtocol
	packet[7] = 64
	s16, d16 := srcAddr.As16(), dstAddr.As16()
	copy(packet[8:24], s16[:])
	copy(packet[24:40], d16[:])
	copy(packet[40:], l4)
	return frame
}

func newEvidenceTestGateway(t *testing.T, dir string) (*Gateway, *suppress.Table) {
	t.Helper()
	cfg := config.Default()
	cfg.Capture.Backend = config.SourceDisabled
	cfg.Recording.Directory = filepath.Join(dir, "recordings")
	cfg.Suppression.ProbeID = "probe-evidence-protocol"
	cfg.Suppression.Iface = "eth0"
	table := suppress.NewTable(suppress.Options{
		Scope:      suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
		MaxEntries: 64,
	})
	service, err := New(Options{Config: cfg, SourceMode: config.SourceDisabled, SuppressionTable: table})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	return service, table
}

func TestIPv4IPv6AllProtocolsEvidenceMatchBothDirections(t *testing.T) {
	cases := []evidenceProtocolCase{
		{name: "tcp", filterProtocol: 6, eveProtocol: "TCP", ports: true, wantSuppress: suppress.ProtoTCP},
		{name: "udp", filterProtocol: 17, eveProtocol: "UDP", ports: true, wantSuppress: suppress.ProtoUDP},
		{name: "icmp", filterProtocol: 1, eveProtocol: "icmp", wantSuppress: suppress.ProtoICMP},
		{name: "icmpv6", ipv6: true, filterProtocol: 58, eveProtocol: "icmpv6", wantSuppress: suppress.ProtoICMP},
		{name: "sctp", filterProtocol: 132, eveProtocol: "sctp", ports: true, wantSuppress: suppress.ProtoSCTP},
		{name: "other", filterProtocol: 99, eveProtocol: "other", wantSuppress: suppress.ProtoOther},
	}
	for _, proto := range cases {
		families := []bool{false, true}
		if proto.ipv6 {
			families = []bool{true}
		} else if proto.name == "icmp" {
			families = []bool{false}
		}
		for _, ipv6 := range families {
			for _, reverse := range []bool{false, true} {
				name := proto.name + "-ipv4"
				if ipv6 {
					name = proto.name + "-ipv6"
				}
				if reverse {
					name += "-reverse"
				}
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					service, _ := newEvidenceTestGateway(t, dir)
					srcCanon, dstCanon := "10.0.0.10", "10.0.0.20"
					srcEVE, dstEVE := "10.0.0.10", "10.0.0.20"
					if ipv6 {
						srcCanon, dstCanon = "2001:db8::10", "2001:db8::20"
						srcEVE, dstEVE = "2001:0db8:0000:0000:0000:0000:0000:0010", "2001:0db8:0000:0000:0000:0000:0000:0020"
					}
					var srcPort, dstPort uint16 = 54321, 443
					if reverse {
						srcCanon, dstCanon = dstCanon, srcCanon
						srcEVE, dstEVE = dstEVE, srcEVE
						srcPort, dstPort = dstPort, srcPort
					}
					frame := buildEvidenceTestFrame(t, ipv6, proto.filterProtocol, srcCanon, dstCanon, srcPort, dstPort)
					tuple := filter.Decode(frame)
					if tuple.Malformed || tuple.Truncated {
						t.Fatalf("decode frame: %+v", tuple)
					}
					wantProtocol := ""
					if proto.name != "other" {
						wantProtocol = proto.name
						if proto.name == "icmp" {
							wantProtocol = "icmp"
						}
					}
					if tuple.Protocol != wantProtocol {
						t.Fatalf("filter protocol=%q want %q (tuple=%+v)", tuple.Protocol, wantProtocol, tuple)
					}
					suppressTuple, ok := suppressTupleFromFilter(tuple)
					if !ok || suppressTuple.Protocol != proto.wantSuppress {
						t.Fatalf("suppress tuple=%+v ok=%v want proto=%s", suppressTuple, ok, proto.wantSuppress)
					}
					now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
					service.recordRecentEvidenceFrame("eth0", tuple, recording.EvidenceFrame{Timestamp: now, Data: frame})
					payload := map[string]any{
						"timestamp": "2026-12-16T00:00:00.000000+0000", "event_type": "alert",
						"src_ip": srcEVE, "dest_ip": dstEVE, "proto": proto.eveProtocol,
						"alert": map[string]any{"signature_id": 9100000, "rev": 1},
					}
					if proto.ports {
						payload["src_port"], payload["dest_port"] = int(srcPort), int(dstPort)
					}
					raw, err := json.Marshal(payload)
					if err != nil {
						t.Fatal(err)
					}
					result, err := service.HandleSuricataAlert("evidence-"+name, raw)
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
					manifestPath := filepath.Join(filepath.Dir(result.Result.PcapPath), "evidence-"+name+".manifest.json")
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
	}
}

func TestSuppressionRuleMatchesIPv6ICMPEvidenceAndKeepsReverseDirectional(t *testing.T) {
	dir := t.TempDir()
	service, table := newEvidenceTestGateway(t, dir)
	tuple := suppress.Tuple{
		SrcIP: "fe80::1", SrcPort: suppress.NullablePort{Set: true, Null: true},
		DstIP: "ff02::1", DstPort: suppress.NullablePort{Set: true, Null: true},
		Protocol: suppress.ProtoICMP,
	}
	if err := table.SeedActive([]suppress.Entry{{
		SuppressionID: "55555555-5555-4555-8555-555555555555", Unit: suppress.UnitRuleTuple,
		SID: 9100200, Rev: 1, Tuple: tuple, State: "active",
		ReasonCode: "R_FALSE_POSITIVE_WEB_SCANNER", MonoDeadline: int64(3600) * int64(time.Second),
	}}); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	frame := buildEvidenceTestFrame(t, true, 58, "fe80::1", "ff02::1", 0, 0)
	decoded := filter.Decode(frame)
	if decoded.Protocol != "icmpv6" || decoded.Malformed || decoded.Truncated {
		t.Fatalf("decoded=%+v", decoded)
	}
	service.recordRecentEvidenceFrame("eth0", decoded, recording.EvidenceFrame{
		Timestamp: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), Data: frame,
	})
	payload, err := json.Marshal(map[string]any{
		"timestamp": "2026-12-16T00:00:00.000000+0000", "event_type": "alert",
		"src_ip":  "fe80:0000:0000:0000:0000:0000:0000:0001",
		"dest_ip": "ff02:0000:0000:0000:0000:0000:0000:0001",
		"proto":   "icmpv6", "alert": map[string]any{"signature_id": 9100200, "rev": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	suppressed, err := service.HandleSuricataAlert("evidence-icmpv6-suppressed", payload)
	if err != nil {
		t.Fatalf("handle alert: %v", err)
	}
	if suppressed.Result.Capture == nil || suppressed.Result.Capture.PcapState != "pcap_suppressed" ||
		suppressed.Result.NewPcap || suppressed.Result.Capture.SuppressionID != "55555555-5555-4555-8555-555555555555" {
		t.Fatalf("suppressed result=%+v", suppressed.Result)
	}
	if _, err := os.Stat(filepath.Join(dir, "recordings", "evidence", "evidence-icmpv6-suppressed.pcapng")); !os.IsNotExist(err) {
		t.Fatalf("suppressed alert wrote pcap: %v", err)
	}
	// Reverse-direction tuple is not suppressed by the directional rule.
	reverseFrame := buildEvidenceTestFrame(t, true, 58, "ff02::1", "fe80::1", 0, 0)
	reverseDecoded := filter.Decode(reverseFrame)
	service.recordRecentEvidenceFrame("eth0", reverseDecoded, recording.EvidenceFrame{
		Timestamp: time.Date(2026, 12, 16, 0, 1, 0, 0, time.UTC), Data: reverseFrame,
	})
	reversePayload, _ := json.Marshal(map[string]any{
		"timestamp": "2026-12-16T00:01:00.000000+0000", "event_type": "alert",
		"src_ip":  "ff02:0000:0000:0000:0000:0000:0000:0001",
		"dest_ip": "fe80:0000:0000:0000:0000:0000:0000:0001",
		"proto":   "icmpv6", "alert": map[string]any{"signature_id": 9100200, "rev": 1},
	})
	reverse, err := service.HandleSuricataAlert("evidence-icmpv6-reverse", reversePayload)
	if err != nil {
		t.Fatalf("handle reverse alert: %v", err)
	}
	if reverse.Result.Capture == nil || reverse.Result.Capture.PcapState != "captured" || !reverse.Result.NewPcap {
		t.Fatalf("reverse result=%+v", reverse.Result)
	}
}
