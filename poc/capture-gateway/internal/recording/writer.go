package recording

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"os"
	"time"
)

// ErrLimitReached reports that a recording hit its byte or packet cap and must
// be finalized by the manager.
var ErrLimitReached = errors.New("recording limit reached")

var errWriterClosed = errors.New("recording writer is closed")

const (
	blockSectionHeader        = 0x0A0D0D0A
	blockInterfaceDescription = 1
	blockEnhancedPacket       = 6
	linkTypeEthernet          = 1
	tsResolutionMicroseconds  = 6
)

// Writer emits a single-section pcapng file: one section header, one interface
// description (Ethernet, microsecond timestamps) and one enhanced packet block
// per captured frame. tcpdump -r and tshark -r both read this format.
type Writer struct {
	file        *os.File
	path        string
	snaplen     uint32
	maxBytes    uint64
	maxPackets  uint64
	hasher      hash.Hash
	bytes       uint64
	packets     uint64
	firstPacket time.Time
	lastPacket  time.Time
	closed      bool
}

type Summary struct {
	Path        string
	Bytes       uint64
	Packets     uint64
	FirstPacket time.Time
	LastPacket  time.Time
	SHA256      string
}

func NewWriter(path string, snaplen uint32, maxBytes, maxPackets uint64) (*Writer, error) {
	if path == "" {
		return nil, errors.New("recording path is required")
	}
	if snaplen < 64 || snaplen > 262144 {
		return nil, errors.New("snaplen must be between 64 and 262144")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	writer := &Writer{
		file:       file,
		path:       path,
		snaplen:    snaplen,
		maxBytes:   maxBytes,
		maxPackets: maxPackets,
		hasher:     sha256.New(),
	}
	if err := writer.writeSectionHeader(); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := writer.writeInterfaceDescription(); err != nil {
		_ = file.Close()
		return nil, err
	}
	return writer, nil
}

func (w *Writer) WriteFrame(timestamp time.Time, data []byte) error {
	if w.closed {
		return errWriterClosed
	}
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}
	if w.maxPackets > 0 && w.packets >= w.maxPackets {
		return ErrLimitReached
	}
	captured := len(data)
	if captured > int(w.snaplen) {
		captured = int(w.snaplen)
	}
	padded := pad4(captured)
	blockLength := uint64(8 + 20 + padded + 4 + 4)
	if w.maxBytes > 0 && w.bytes+blockLength > w.maxBytes {
		return ErrLimitReached
	}

	block := make([]byte, blockLength)
	binary.LittleEndian.PutUint32(block[0:4], blockEnhancedPacket)
	binary.LittleEndian.PutUint32(block[4:8], uint32(blockLength))
	binary.LittleEndian.PutUint32(block[8:12], 0) // interface id
	micros := uint64(timestamp.UTC().Unix())*1_000_000 + uint64(timestamp.UTC().Nanosecond()/1_000)
	binary.LittleEndian.PutUint32(block[12:16], uint32(micros>>32))
	binary.LittleEndian.PutUint32(block[16:20], uint32(micros&0xffffffff))
	binary.LittleEndian.PutUint32(block[20:24], uint32(captured))
	binary.LittleEndian.PutUint32(block[24:28], uint32(len(data)))
	copy(block[28:28+captured], data[:captured])
	// Packet padding and the trailing end-of-options already are zero.
	binary.LittleEndian.PutUint32(block[blockLength-4:], uint32(blockLength))

	if err := w.write(block); err != nil {
		return err
	}
	w.packets++
	if w.firstPacket.IsZero() || timestamp.Before(w.firstPacket) {
		w.firstPacket = timestamp.UTC()
	}
	if timestamp.After(w.lastPacket) {
		w.lastPacket = timestamp.UTC()
	}
	return nil
}

func (w *Writer) Close() (Summary, error) {
	if w.closed {
		return Summary{}, errWriterClosed
	}
	w.closed = true
	syncErr := w.file.Sync()
	closeErr := w.file.Close()
	summary := Summary{
		Path:        w.path,
		Bytes:       w.bytes,
		Packets:     w.packets,
		FirstPacket: w.firstPacket,
		LastPacket:  w.lastPacket,
		SHA256:      hex.EncodeToString(w.hasher.Sum(nil)),
	}
	return summary, errors.Join(syncErr, closeErr)
}

func (w *Writer) write(payload []byte) error {
	if _, err := w.file.Write(payload); err != nil {
		return err
	}
	if _, err := w.hasher.Write(payload); err != nil {
		return err
	}
	w.bytes += uint64(len(payload))
	return nil
}

func (w *Writer) writeSectionHeader() error {
	block := make([]byte, 28)
	binary.LittleEndian.PutUint32(block[0:4], blockSectionHeader)
	binary.LittleEndian.PutUint32(block[4:8], 28)
	binary.LittleEndian.PutUint32(block[8:12], 0x1A2B3C4D)
	binary.LittleEndian.PutUint16(block[12:14], 1) // major
	binary.LittleEndian.PutUint16(block[14:16], 0) // minor
	binary.LittleEndian.PutUint64(block[16:24], ^uint64(0))
	binary.LittleEndian.PutUint32(block[24:28], 28)
	return w.write(block)
}

func (w *Writer) writeInterfaceDescription() error {
	block := make([]byte, 32)
	binary.LittleEndian.PutUint32(block[0:4], blockInterfaceDescription)
	binary.LittleEndian.PutUint32(block[4:8], 32)
	binary.LittleEndian.PutUint16(block[8:10], linkTypeEthernet)
	binary.LittleEndian.PutUint16(block[10:12], 0)
	binary.LittleEndian.PutUint32(block[12:16], w.snaplen)
	// if_tsresol option: code 9, length 1, value 6 (microseconds), 3 bytes pad.
	binary.LittleEndian.PutUint16(block[16:18], 9)
	binary.LittleEndian.PutUint16(block[18:20], 1)
	block[20] = tsResolutionMicroseconds
	// opt_endofopt at 24..28 (code 0, length 0), trailing length at 28..32.
	binary.LittleEndian.PutUint32(block[28:32], 32)
	return w.write(block)
}

func pad4(length int) int { return (length + 3) &^ 3 }
