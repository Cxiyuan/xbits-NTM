package filter

import (
	"encoding/binary"
	"net/netip"
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	etherTypeVLAN = 0x8100
	etherTypeQinQ = 0x88a8

	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
	protoSCTP   = 132
)

// Decode extracts the filter tuple from one captured Ethernet frame. Short or
// malformed input never panics: the returned tuple is marked Malformed or
// Truncated, and Match refuses such tuples by contract.
func Decode(data []byte) Tuple {
	tuple := Tuple{}
	if len(data) < 14 {
		tuple.Malformed = true
		tuple.Truncated = true
		return tuple
	}
	etherType := binary.BigEndian.Uint16(data[12:14])
	offset := 14
	for etherType == etherTypeVLAN || etherType == etherTypeQinQ {
		if len(data) < offset+4 {
			tuple.Malformed = true
			tuple.Truncated = true
			return tuple
		}
		etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case etherTypeIPv4:
		decodeIPv4(data[offset:], &tuple)
	case etherTypeIPv6:
		decodeIPv6(data[offset:], &tuple)
	default:
		// Non-IP frames stay non-malformed but carry no addresses, so they can
		// only satisfy rules that constrain nothing but the interface.
	}
	return tuple
}

func decodeIPv4(packet []byte, tuple *Tuple) {
	if len(packet) < 20 {
		tuple.Malformed = true
		tuple.Truncated = true
		return
	}
	if packet[0]>>4 != 4 {
		tuple.Malformed = true
		return
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 {
		tuple.Malformed = true
		return
	}
	if len(packet) < headerLength {
		tuple.Truncated = true
		return
	}
	totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLength == 0 || totalLength < headerLength {
		tuple.Malformed = true
		return
	}
	if totalLength > len(packet) {
		// The capture was cut before the datagram ended (snaplen/truncation).
		tuple.Truncated = true
	}
	tuple.Source = netip.AddrFrom4([4]byte{packet[12], packet[13], packet[14], packet[15]})
	tuple.Destination = netip.AddrFrom4([4]byte{packet[16], packet[17], packet[18], packet[19]})

	flagsAndOffset := binary.BigEndian.Uint16(packet[6:8])
	fragmentOffset := flagsAndOffset & 0x1fff
	moreFragments := flagsAndOffset&0x2000 != 0
	tuple.FragmentOffset = fragmentOffset
	tuple.Fragmented = fragmentOffset > 0 || moreFragments
	if fragmentOffset > 0 {
		// Non-initial fragments carry no L4 header.
		return
	}
	decodeL4(packet[9], packet[headerLength:], tuple)
}

func decodeIPv6(packet []byte, tuple *Tuple) {
	if len(packet) < 40 {
		tuple.Malformed = true
		tuple.Truncated = true
		return
	}
	if packet[0]>>4 != 6 {
		tuple.Malformed = true
		return
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	tuple.Source = netip.AddrFrom16([16]byte(packet[8:24]))
	tuple.Destination = netip.AddrFrom16([16]byte(packet[24:40]))
	if 40+payloadLength > len(packet) {
		tuple.Truncated = true
	}

	nextHeader := packet[6]
	offset := 40
	for hops := 0; hops < 8; hops++ {
		switch nextHeader {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(packet) < offset+2 {
				tuple.Truncated = true
				return
			}
			length := (int(packet[offset+1]) + 1) * 8
			if len(packet) < offset+length {
				tuple.Truncated = true
				return
			}
			nextHeader = packet[offset]
			offset += length
			continue
		case 44: // fragment header
			if len(packet) < offset+8 {
				tuple.Truncated = true
				return
			}
			nextHeader = packet[offset]
			fragmentField := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
			fragmentOffset := (fragmentField >> 3) & 0x1fff
			tuple.FragmentOffset = fragmentOffset
			tuple.Fragmented = true
			offset += 8
			if fragmentOffset > 0 {
				return
			}
			continue
		}
		break
	}
	decodeL4(nextHeader, packet[offset:], tuple)
}

func decodeL4(protocol byte, segment []byte, tuple *Tuple) {
	switch protocol {
	case protoTCP, protoUDP, protoSCTP:
		if len(segment) < 4 {
			tuple.Truncated = true
			return
		}
		tuple.L4HeaderAvailable = true
		tuple.SourcePort = binary.BigEndian.Uint16(segment[0:2])
		tuple.DestPort = binary.BigEndian.Uint16(segment[2:4])
		switch protocol {
		case protoTCP:
			tuple.Protocol = "tcp"
		case protoUDP:
			tuple.Protocol = "udp"
		case protoSCTP:
			tuple.Protocol = "sctp"
		}
	case protoICMP, protoICMPv6:
		if len(segment) < 4 {
			tuple.Truncated = true
			return
		}
		tuple.L4HeaderAvailable = true
		if protocol == protoICMP {
			tuple.Protocol = "icmp"
		} else {
			tuple.Protocol = "icmpv6"
		}
	default:
		// Unknown or unhandled transport: no protocol label, so rules that
		// constrain protocols never match it.
	}
}
