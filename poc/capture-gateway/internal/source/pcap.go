package source

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

// PCAPSource replays classic pcap files through the same stream interface as
// live capture. It never opens a network interface, so CI can drive the whole
// feed/consumer loop without root or a NIC. PCAPNG replay remains an explicit
// P1 gap and fails rather than guessing.
type PCAPSource struct {
	PPS       int
	StartedAt time.Time
	Path      string
}

func (PCAPSource) Name() string { return "pcap_replay" }

func (s PCAPSource) OpenFeed(_ context.Context, request OpenRequest) (Stream, error) {
	path := request.ReplayPath
	if path == "" {
		path = s.Path
	}
	if path == "" {
		return nil, &UnsupportedError{Component: "pcap replay source", Detail: "replay path is required"}
	}
	if s.PPS < 0 {
		return nil, errors.New("pcap replay pps must be >= 0")
	}
	totalFrames, err := countPcapFrames(path)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open pcap: %w", err)
	}
	reader := &pcapStream{
		sourceTotal: totalFrames,
		file:        file,
		feedID:      request.FeedID,
		pps:         s.PPS,
		startedAt:   s.StartedAt.UTC(),
	}
	if err := reader.readHeader(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return reader, nil
}

func countPcapFrames(path string) (uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open pcap for count: %w", err)
	}
	defer func() { _ = file.Close() }()
	var header [24]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		return 0, fmt.Errorf("read pcap header for count: %w", err)
	}
	var endian binary.ByteOrder
	switch [4]byte{header[0], header[1], header[2], header[3]} {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}, [4]byte{0x4d, 0x3c, 0xb2, 0xa1}:
		endian = binary.LittleEndian
	case [4]byte{0xa1, 0xb2, 0xc3, 0xd4}, [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
		endian = binary.BigEndian
	default:
		return 0, errors.New("countPcapFrames: unsupported pcap magic")
	}
	var count uint64
	for {
		var record [16]byte
		if _, err := io.ReadFull(file, record[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return count, nil
			}
			return 0, fmt.Errorf("read pcap record for count: %w", err)
		}
		captured := endian.Uint32(record[8:12])
		if _, err := io.CopyN(io.Discard, file, int64(captured)); err != nil {
			return 0, fmt.Errorf("skip pcap payload for count: %w", err)
		}
		count++
	}
}

type pcapStream struct {
	mu          sync.Mutex
	file        *os.File
	feedID      string
	pps         int
	startedAt   time.Time
	endian      binary.ByteOrder
	nanos       bool
	linkType    uint32
	sequence    uint64
	offered     uint64
	delivered   uint64
	closed      bool
	sourceTotal uint64
}

func (s *pcapStream) readHeader() error {
	var header [24]byte
	if _, err := io.ReadFull(s.file, header[:]); err != nil {
		return fmt.Errorf("read pcap header: %w", err)
	}
	switch [4]byte{header[0], header[1], header[2], header[3]} {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}:
		s.endian = binary.LittleEndian
	case [4]byte{0xa1, 0xb2, 0xc3, 0xd4}:
		s.endian = binary.BigEndian
	case [4]byte{0x4d, 0x3c, 0xb2, 0xa1}:
		s.endian = binary.LittleEndian
		s.nanos = true
	case [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
		s.endian = binary.BigEndian
		s.nanos = true
	default:
		return &UnsupportedError{Component: "pcap replay source", Detail: "file is not classic pcap (pcapng is not implemented in P1)"}
	}
	major := s.endian.Uint16(header[4:6])
	minor := s.endian.Uint16(header[6:8])
	if major != 2 || minor != 4 {
		return fmt.Errorf("unsupported pcap version %d.%d", major, minor)
	}
	s.linkType = s.endian.Uint32(header[20:24])
	if s.linkType != 1 {
		return fmt.Errorf("unsupported pcap link type %d, want Ethernet (1)", s.linkType)
	}
	return nil
}

func (s *pcapStream) Next(ctx context.Context) (feed.Frame, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return feed.Frame{}, errors.New("pcap stream is closed")
	}
	sequence := s.sequence
	pps := s.pps
	s.mu.Unlock()

	if pps > 0 && sequence > 0 {
		interval := time.Second / time.Duration(pps)
		if interval < time.Nanosecond {
			interval = time.Nanosecond
		}
		timer := time.NewTimer(interval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return feed.Frame{}, ctx.Err()
		case <-timer.C:
		}
	}

	var record [16]byte
	if _, err := io.ReadFull(s.file, record[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return feed.Frame{}, io.EOF
		}
		return feed.Frame{}, fmt.Errorf("read pcap record header: %w", err)
	}
	seconds := s.endian.Uint32(record[0:4])
	fraction := s.endian.Uint32(record[4:8])
	captured := s.endian.Uint32(record[8:12])
	original := s.endian.Uint32(record[12:16])
	if captured > 16<<20 {
		return feed.Frame{}, fmt.Errorf("pcap record length %d is unreasonable", captured)
	}
	data := make([]byte, captured)
	if _, err := io.ReadFull(s.file, data); err != nil {
		return feed.Frame{}, fmt.Errorf("read pcap packet data: %w", err)
	}
	nanos := int64(fraction)
	if !s.nanos {
		nanos *= 1000
	}
	timestamp := time.Unix(int64(seconds), nanos).UTC()
	if timestamp.IsZero() && !s.startedAt.IsZero() {
		timestamp = s.startedAt
	}

	s.mu.Lock()
	s.sequence++
	s.offered++
	s.delivered++
	sequence = s.sequence - 1
	s.mu.Unlock()
	return feed.Frame{
		Data:      data,
		Timestamp: timestamp,
		Sequence:  sequence,
		Source:    "pcap:" + s.feedID + ":" + fmt.Sprint(original),
	}, nil
}

func (s *pcapStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.file.Close()
}

func (s *pcapStream) Stats() StreamStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StreamStats{
		Offered:           s.offered,
		Delivered:         s.delivered,
		Known:             true,
		OfferedKnown:      true,
		DeliveredKnown:    true,
		SourceTotalFrames: s.sourceTotal,
		SourceTotalKnown:  true,
		OfferedSource:     "pcap_file",
		SampledAt:         time.Now().UTC(),
		ObservationKnown:  true,
		Interface:         "pcap",
		FilterHash:        "none",
		Direction:         "forward",
		WindowStart:       s.startedAt,
		WindowEnd:         time.Now().UTC(),
		SamplingInterval:  time.Millisecond,
	}
}
