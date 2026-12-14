// Package ingress implements the r3 draft Unix-socket ingress for
// xbits-kafka-connector-gateway: SO_PEERCRED exact UID check, raw payload
// framing (newline, length_prefix_u32be, datagram) and source-binding lookup.
// r3 has no xbits.ingress.v1/xbits.ingress.meta.v1 JSON wrapper: writers send
// raw framed payload bytes only and engine/stream/encoding/schema/instance
// metadata comes exclusively from the protected source binding.
package ingress

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway/internal/routing"
)

// Limits bounds payload and frame sizes (r3: 8 MiB payload / 32 MiB frame).
type Limits struct {
	MaxPayloadBytes int64
	MaxFrameBytes   int64
}

// DefaultLimits returns the frozen r3 limits.
func DefaultLimits() Limits {
	return Limits{
		MaxPayloadBytes: routing.DefaultMaxPayloadBytes,
		MaxFrameBytes:   routing.DefaultMaxFrameBytes,
	}
}

func effectiveLimits(limits Limits, binding *routing.SourceBinding) Limits {
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = routing.DefaultMaxPayloadBytes
	}
	if limits.MaxFrameBytes <= 0 {
		limits.MaxFrameBytes = routing.DefaultMaxFrameBytes
	}
	if binding != nil {
		bindingLimits := binding.EffectiveLimits()
		if bindingLimits.MaxPayloadBytes < limits.MaxPayloadBytes {
			limits.MaxPayloadBytes = bindingLimits.MaxPayloadBytes
		}
		if bindingLimits.MaxFrameBytes < limits.MaxFrameBytes {
			limits.MaxFrameBytes = bindingLimits.MaxFrameBytes
		}
	}
	return limits
}

// Frame is one admitted raw payload frame read using the source-binding framing.
type Frame struct {
	Payload       []byte
	PayloadBytes  int
	PayloadSHA256 string
	Framing       routing.Framing
	FrameBytes    int
}

// FrameError carries the gateway rejection reason label. Rejected frames never
// get an epoch/seq.
type FrameError struct {
	Reason string
	Detail string
}

func (e *FrameError) Error() string {
	if e.Detail == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Detail
}

// ReadFrame reads one raw payload frame for stream framings (newline or
// length_prefix_u32be). Datagram framing is read per datagram by
// ReadDatagramFrame/DecodeDatagramFrame.
func ReadFrame(reader *bufio.Reader, binding *routing.SourceBinding, limits Limits) (*Frame, error) {
	if reader == nil || binding == nil {
		return nil, errors.New("ingress reader and binding are required")
	}
	limits = effectiveLimits(limits, binding)
	var payload []byte
	var err error
	switch binding.Framing {
	case routing.FramingNewline:
		payload, err = readNewlineFrame(reader, limits)
	case routing.FramingLengthPrefixU32BE:
		payload, err = readLengthPrefixFrame(reader, limits)
	default:
		return nil, &FrameError{Reason: "framing_not_supported", Detail: string(binding.Framing)}
	}
	if err != nil {
		return nil, err
	}
	return makeFrame(payload, binding.Framing), nil
}

// ReadDatagramFrame reads one unix_dgram datagram and rejects MSG_TRUNC or
// oversized datagrams without truncation/seq allocation.
func ReadDatagramFrame(conn *net.UnixConn, binding *routing.SourceBinding, limits Limits) (*Frame, error) {
	if conn == nil || binding == nil {
		return nil, errors.New("ingress datagram conn and binding are required")
	}
	limits = effectiveLimits(limits, binding)
	maxRead := limits.MaxFrameBytes
	if limits.MaxPayloadBytes > maxRead {
		maxRead = limits.MaxPayloadBytes
	}
	buffer := make([]byte, maxRead+1)
	n, _, flags, _, err := conn.ReadMsgUnix(buffer, nil)
	if err != nil {
		return nil, err
	}
	if flags&syscall.MSG_TRUNC != 0 || int64(n) > maxRead {
		return nil, &FrameError{Reason: "oversized_frame", Detail: "datagram truncated/oversized"}
	}
	return DecodeDatagramFrame(buffer[:n], binding, limits)
}

// DecodeDatagramFrame validates one complete datagram payload frame.
func DecodeDatagramFrame(data []byte, binding *routing.SourceBinding, limits Limits) (*Frame, error) {
	if binding == nil {
		return nil, errors.New("ingress binding is required")
	}
	limits = effectiveLimits(limits, binding)
	if int64(len(data)) > limits.MaxFrameBytes || int64(len(data)) > limits.MaxPayloadBytes {
		return nil, &FrameError{Reason: "oversized_frame", Detail: fmt.Sprintf("datagram %d bytes exceeds limits", len(data))}
	}
	return makeFrame(append([]byte(nil), data...), routing.FramingDatagram), nil
}

func makeFrame(payload []byte, framing routing.Framing) *Frame {
	sum := sha256.Sum256(payload)
	return &Frame{
		Payload:       payload,
		PayloadBytes:  len(payload),
		PayloadSHA256: hex.EncodeToString(sum[:]),
		Framing:       framing,
		FrameBytes:    len(payload),
	}
}

func readNewlineFrame(reader *bufio.Reader, limits Limits) ([]byte, error) {
	maxAllowed := limits.MaxFrameBytes
	if limits.MaxPayloadBytes < maxAllowed {
		maxAllowed = limits.MaxPayloadBytes
	}
	var collected []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(collected)+len(chunk) > int(maxAllowed)+1 {
			// Never truncate/admit; drain to next LF for stream resync.
			for {
				if idx := bytes.IndexByte(chunk, '\n'); idx >= 0 {
					return nil, &FrameError{Reason: "oversized_frame", Detail: "newline frame exceeds limits"}
				}
				if err == nil {
					chunk, err = reader.ReadSlice('\n')
				}
				if err != nil {
					if errors.Is(err, bufio.ErrBufferFull) {
						continue
					}
					return nil, &FrameError{Reason: "oversized_frame", Detail: "oversized frame drained to EOF"}
				}
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			collected = append(collected, chunk...)
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(collected) == 0 && len(chunk) == 0 {
					return nil, io.EOF
				}
				return nil, &FrameError{Reason: "truncated_frame", Detail: "EOF before newline delimiter"}
			}
			return nil, err
		}
		// '\n' delimiter excluded; CR is preserved.
		collected = append(collected, chunk[:len(chunk)-1]...)
		if int64(len(collected)) > limits.MaxPayloadBytes || int64(len(collected)) > limits.MaxFrameBytes {
			return nil, &FrameError{Reason: "oversized_frame", Detail: "newline frame exceeds limits"}
		}
		return collected, nil
	}
}

func readLengthPrefixFrame(reader *bufio.Reader, limits Limits) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, &FrameError{Reason: "truncated_frame", Detail: "short length prefix header"}
		}
		return nil, err
	}
	length := uint64(header[0])<<24 | uint64(header[1])<<16 | uint64(header[2])<<8 | uint64(header[3])
	if int64(length) > limits.MaxFrameBytes || int64(length) > limits.MaxPayloadBytes {
		return nil, &FrameError{Reason: "oversized_frame", Detail: fmt.Sprintf("length prefix N=%d", length)}
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(reader, payload); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, &FrameError{Reason: "truncated_frame", Detail: "short length-prefixed body"}
			}
			return nil, err
		}
	}
	return payload, nil
}

// unused guard to keep binary import explicit for framing helpers in tests.
var _ = binary.BigEndian
