package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func ethernetFrame(etherType uint16, payload []byte) []byte {
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x01})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[14:], payload)
	return frame
}

func ipv4UDPFrame(t *testing.T, src, dst string, srcPort, dstPort uint16, flagsAndOffset uint16) []byte {
	t.Helper()
	packet := make([]byte, 20+8)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[6:8], flagsAndOffset)
	packet[8] = 64
	packet[9] = protoUDP
	source := netip.MustParseAddr(src).As4()
	destination := netip.MustParseAddr(dst).As4()
	copy(packet[12:16], source[:])
	copy(packet[16:20], destination[:])
	binary.BigEndian.PutUint16(packet[20:22], srcPort)
	binary.BigEndian.PutUint16(packet[22:24], dstPort)
	binary.BigEndian.PutUint16(packet[24:26], 8)
	return ethernetFrame(etherTypeIPv4, packet)
}

func TestDecodeIPv4UDP(t *testing.T) {
	frame := ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9000, 0)
	tuple := Decode(frame)
	if tuple.Malformed || tuple.Truncated {
		t.Fatalf("tuple = %+v, want clean decode", tuple)
	}
	if tuple.Source != netip.MustParseAddr("10.0.0.1") || tuple.Destination != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("addresses = %v -> %v", tuple.Source, tuple.Destination)
	}
	if tuple.SourcePort != 1000 || tuple.DestPort != 9000 {
		t.Fatalf("ports = %d -> %d", tuple.SourcePort, tuple.DestPort)
	}
	if tuple.Protocol != "udp" || !tuple.L4HeaderAvailable {
		t.Fatalf("protocol = %q l4 = %v", tuple.Protocol, tuple.L4HeaderAvailable)
	}
}

func TestDecodeVLANTaggedFrame(t *testing.T) {
	inner := ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9000, 0)
	ipPayload := inner[14:]
	tagged := make([]byte, 18+len(ipPayload))
	copy(tagged[0:12], inner[0:12])
	binary.BigEndian.PutUint16(tagged[12:14], etherTypeVLAN)
	binary.BigEndian.PutUint16(tagged[14:16], 100) // VLAN id 100
	binary.BigEndian.PutUint16(tagged[16:18], etherTypeIPv4)
	copy(tagged[18:], ipPayload)
	tuple := Decode(tagged)
	if tuple.DestPort != 9000 || tuple.Protocol != "udp" {
		t.Fatalf("vlan decode = %+v", tuple)
	}
}

func TestDecodeNonInitialFragmentHasNoL4Header(t *testing.T) {
	frame := ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9000, 0x00ff)
	tuple := Decode(frame)
	if !tuple.Fragmented || tuple.FragmentOffset == 0 {
		t.Fatalf("tuple = %+v, want fragment offset > 0", tuple)
	}
	if tuple.L4HeaderAvailable {
		t.Fatal("non-initial fragment must not expose an L4 header")
	}
}

func TestDecodeRejectsShortAndTruncatedFrames(t *testing.T) {
	if tuple := Decode([]byte{1, 2, 3}); !tuple.Malformed || !tuple.Truncated {
		t.Fatalf("short frame = %+v, want malformed+truncated", tuple)
	}
	frame := ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9000, 0)
	cut := frame[:20]
	if tuple := Decode(cut); !tuple.Truncated && !tuple.Malformed {
		t.Fatalf("cut frame = %+v, want truncated or malformed", tuple)
	}
}

func TestDecodeIPv6TCP(t *testing.T) {
	packet := make([]byte, 40+20)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], 20)
	packet[6] = protoTCP
	packet[7] = 64
	source := netip.MustParseAddr("2001:db8::1").As16()
	destination := netip.MustParseAddr("2001:db8::2").As16()
	copy(packet[8:24], source[:])
	copy(packet[24:40], destination[:])
	binary.BigEndian.PutUint16(packet[40:42], 443)
	binary.BigEndian.PutUint16(packet[42:44], 55555)
	tuple := Decode(ethernetFrame(etherTypeIPv6, packet))
	if tuple.Protocol != "tcp" || tuple.SourcePort != 443 || tuple.DestPort != 55555 {
		t.Fatalf("ipv6 tuple = %+v", tuple)
	}
	if tuple.Source != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("source = %v", tuple.Source)
	}
}

func TestDecodedTupleMatchesCompiledFilter(t *testing.T) {
	compiled, err := Compile(Spec{Rules: []Rule{{Protocols: []string{"udp"}, DstPorts: []string{"9000"}}}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	matching := Decode(ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9000, 0))
	if !compiled.Match(matching) {
		t.Fatal("decoded matching frame did not match")
	}
	other := Decode(ipv4UDPFrame(t, "10.0.0.1", "192.0.2.2", 1000, 9001, 0))
	if compiled.Match(other) {
		t.Fatal("decoded non-matching frame matched")
	}
}
