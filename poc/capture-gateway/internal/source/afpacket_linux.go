//go:build linux

package source

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

const (
	packetVersion    = 10
	tpacketV3        = 2
	packetRxRing     = 5
	packetStatistics = 6
	packetFanout     = 18
	packetFanoutHash = 0
	tpStatusUser     = 1
	tpStatusKernel   = 0

	blockSize  = 1 << 20
	frameSize  = 2048
	blockFrame = blockSize / frameSize
)

type tpacketReq3 struct {
	BlockSize      uint32
	BlockNr        uint32
	FrameSize      uint32
	FrameNr        uint32
	RetireTOV      uint32
	SizeofPriv     uint32
	FeatureReqWord uint32
}

type tpacketStatsV3 struct {
	Packets    uint32
	Drops      uint32
	FreezeQCnt uint32
}

type afPacketStream struct {
	mu sync.Mutex

	fd        int
	ring      []byte
	blockSize int
	blockNr   int
	nextBlock int
	pending   []feed.Frame
	sequence  uint64
	closed    bool
	feedID    string

	totalPackets uint64
	totalDrops   uint64
	delivered    uint64
	statsKnown   bool
	ifaceName    string
	observedAt   time.Time
}

func openAFPacket(ctx context.Context, request OpenRequest, ringMiB int, retire time.Duration) (Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(request.Interface)
	if err != nil {
		return nil, fmt.Errorf("af_packet interface %q: %w", request.Interface, err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("af_packet socket: %w", err)
	}
	cleanup := func() { _ = syscall.Close(fd) }
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetVersion, tpacketV3); err != nil {
		cleanup()
		return nil, fmt.Errorf("af_packet TPACKET_V3: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  iface.Index,
	}); err != nil {
		cleanup()
		return nil, fmt.Errorf("af_packet bind %s: %w", request.Interface, err)
	}
	fanout := (packetFanoutHash << 16) | request.FanoutID
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetFanout, fanout); err != nil {
		cleanup()
		// PACKET_FANOUT ids are unique per network namespace and type: an id
		// already held by another process makes this call fail with EINVAL even
		// on a different interface. Say so instead of leaving a bare errno.
		if errors.Is(err, syscall.EINVAL) {
			// Same id + same mode on the *same* interface silently joins the
			// group (traffic is hash-split between the processes); the same id
			// on another interface, or with a different mode, is rejected with
			// EINVAL. Both mean "this id is taken", so say which id on which
			// interface, and point at the two ways out.
			return nil, fmt.Errorf("af_packet fanout: iface=%s id=%d mode=hash opt=PACKET_FANOUT errno=EINVAL (%s): the id is already held in this network namespace; on the same interface this program would silently share the group and split traffic, so refuse to start - use a unique id (the QA script allocates free ids) or stop the other instance", request.Interface, request.FanoutID, err)
		}
		return nil, fmt.Errorf("af_packet fanout_id %d (mode hash, opt PACKET_FANOUT): %w", request.FanoutID, err)
	}
	req := tpacketReq3{
		BlockSize: blockSize,
		BlockNr:   uint32(ringMiB),
		FrameSize: frameSize,
		FrameNr:   blockFrame * uint32(ringMiB),
		RetireTOV: 10,
	}
	if retire > 0 {
		req.RetireTOV = uint32(retire / time.Millisecond)
	}
	if err := setsockoptPtr(fd, syscall.SOL_PACKET, packetRxRing, unsafe.Pointer(&req), unsafe.Sizeof(req)); err != nil {
		cleanup()
		return nil, fmt.Errorf("af_packet RX ring: %w", err)
	}
	ring, err := syscall.Mmap(fd, 0, int(req.BlockSize)*int(req.BlockNr), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("af_packet mmap ring: %w", err)
	}
	stream := &afPacketStream{
		fd:         fd,
		ring:       ring,
		blockSize:  int(req.BlockSize),
		blockNr:    int(req.BlockNr),
		feedID:     request.FeedID,
		ifaceName:  iface.Name,
		observedAt: time.Now().UTC(),
	}
	stream.refreshStats()
	return stream, nil
}

func (s *afPacketStream) Next(ctx context.Context) (feed.Frame, error) {
	for {
		if err := ctx.Err(); err != nil {
			return feed.Frame{}, err
		}
		if len(s.pending) > 0 {
			frame := s.pending[0]
			s.pending = s.pending[1:]
			s.mu.Lock()
			s.delivered++
			s.mu.Unlock()
			return frame, nil
		}
		offset := s.nextBlock * s.blockSize
		block := s.ring[offset : offset+s.blockSize]
		status := binary.LittleEndian.Uint32(block[8:12])
		if status&tpStatusUser == 0 {
			if !sleepContext(ctx, time.Millisecond) {
				return feed.Frame{}, ctx.Err()
			}
			continue
		}
		frames, err := decodePacketBlock(block)
		binary.LittleEndian.PutUint32(block[8:12], tpStatusKernel)
		s.nextBlock = (s.nextBlock + 1) % s.blockNr
		if err != nil {
			return feed.Frame{}, err
		}
		for index := range frames {
			frames[index].Sequence = s.sequence
			frames[index].Source = "af_packet:" + s.feedID
			s.sequence++
		}
		s.pending = frames
		s.refreshStats()
	}
}

func (s *afPacketStream) Stats() StreamStats {
	// Refresh on every observation so Metrics() and the periodic sampler see
	// drops that happened since the last call. PACKET_STATISTICS is get-and-
	// clear, so refreshStats accumulates deltas.
	s.refreshStats()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.statsKnown {
		return StreamStats{}
	}
	return StreamStats{
		// tp_packets/tp_drops are source-observed ring counters, not upstream
		// offered. Live capture must expose n_sent as null.
		Delivered:        s.delivered,
		Drops:            s.totalDrops,
		Known:            true,
		OfferedKnown:     false,
		DeliveredKnown:   true,
		OfferedSource:    "unavailable",
		SampledAt:        time.Now().UTC(),
		ObservationKnown: true,
		Interface:        s.ifaceName,
		FilterHash:       "none",
		Direction:        "forward",
		WindowStart:      s.observedAt,
		WindowEnd:        time.Now().UTC(),
		SamplingInterval: time.Millisecond,
	}
}

func (s *afPacketStream) refreshStats() {
	var stats tpacketStatsV3
	length := uint32(unsafe.Sizeof(stats))
	if err := getsockoptPtr(s.fd, syscall.SOL_PACKET, packetStatistics, unsafe.Pointer(&stats), &length); err != nil {
		return
	}
	// PACKET_STATISTICS is a get-and-clear counter on Linux. Accumulate the
	// deltas so the exposed value remains cumulative.
	s.mu.Lock()
	s.totalPackets += uint64(stats.Packets)
	s.totalDrops += uint64(stats.Drops)
	s.statsKnown = true
	s.mu.Unlock()
}

func (s *afPacketStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	if s.ring != nil {
		if err := syscall.Munmap(s.ring); err != nil {
			errs = append(errs, err)
		}
	}
	if err := syscall.Close(s.fd); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func decodePacketBlock(block []byte) ([]feed.Frame, error) {
	if len(block) < 48 {
		return nil, errors.New("tpacket block is too small")
	}
	count := int(binary.LittleEndian.Uint32(block[12:16]))
	offset := int(binary.LittleEndian.Uint32(block[16:20]))
	blockLen := int(binary.LittleEndian.Uint32(block[20:24]))
	if blockLen > len(block) {
		blockLen = len(block)
	}
	frames := make([]feed.Frame, 0, count)
	for index := 0; index < count; index++ {
		if offset < 48 || offset+48 > blockLen {
			return frames, errors.New("tpacket frame header is outside the block")
		}
		next := int(binary.LittleEndian.Uint32(block[offset : offset+4]))
		sec := int64(binary.LittleEndian.Uint32(block[offset+4 : offset+8]))
		nsec := int64(binary.LittleEndian.Uint32(block[offset+8 : offset+12]))
		snaplen := int(binary.LittleEndian.Uint32(block[offset+12 : offset+16]))
		mac := int(binary.LittleEndian.Uint16(block[offset+24 : offset+26]))
		start := offset + mac
		if start < 0 || start+snaplen > blockLen {
			return frames, errors.New("tpacket packet data is outside the block")
		}
		data := make([]byte, snaplen)
		copy(data, block[start:start+snaplen])
		frames = append(frames, feed.Frame{
			Data:      data,
			Timestamp: time.Unix(sec, nsec).UTC(),
		})
		if next <= 0 {
			break
		}
		offset += next
	}
	return frames, nil
}

func setsockoptPtr(fd, level, option int, value unsafe.Pointer, length uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(option), uintptr(value), length, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func getsockoptPtr(fd, level, option int, value unsafe.Pointer, length *uint32) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(option), uintptr(value), uintptr(unsafe.Pointer(length)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func htons(value uint16) uint16 {
	return value<<8 | value>>8
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
