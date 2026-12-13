//go:build linux

package source

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"time"
)

func syntheticBlock(t *testing.T) []byte {
	t.Helper()
	block := make([]byte, 4096)
	// tpacket_block_desc: version, offset_to_priv, then tpacket_hdr_v1.
	binary.LittleEndian.PutUint32(block[0:4], 1)
	binary.LittleEndian.PutUint32(block[8:12], tpStatusUser)
	binary.LittleEndian.PutUint32(block[12:16], 1)  // num_pkts
	binary.LittleEndian.PutUint32(block[16:20], 64) // offset_to_first_pkt
	binary.LittleEndian.PutUint32(block[20:24], 4096)

	frame := block[64:]
	binary.LittleEndian.PutUint32(frame[0:4], 0) // next
	binary.LittleEndian.PutUint32(frame[4:8], 1797159600)
	binary.LittleEndian.PutUint32(frame[8:12], 123000000)
	binary.LittleEndian.PutUint32(frame[12:16], 64) // snaplen
	binary.LittleEndian.PutUint32(frame[16:20], 64) // len
	binary.LittleEndian.PutUint16(frame[24:26], 68) // tp_mac -> data at 64+68
	for index := 0; index < 64; index++ {
		block[64+68+index] = byte(index)
	}
	return block
}

func TestDecodePacketBlockReadsTPACKETV3Frame(t *testing.T) {
	frames, err := decodePacketBlock(syntheticBlock(t))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(frames) != 1 {
		t.Fatalf("frames = %d, want 1", len(frames))
	}
	if len(frames[0].Data) != 64 {
		t.Fatalf("data length = %d", len(frames[0].Data))
	}
	if frames[0].Data[0] != 0 || frames[0].Data[63] != 63 {
		t.Fatalf("data was not copied from tp_mac")
	}
	want := time.Unix(1797159600, 123000000).UTC()
	if !frames[0].Timestamp.Equal(want) {
		t.Fatalf("timestamp = %s, want %s", frames[0].Timestamp, want)
	}
}

func TestDecodePacketBlockRejectsTruncatedFrame(t *testing.T) {
	block := syntheticBlock(t)
	binary.LittleEndian.PutUint32(block[16:20], 4090)
	if _, err := decodePacketBlock(block); err == nil {
		t.Fatal("truncated block decoded without an error")
	}
}

func TestAFPacketOpenRejectsMissingConfiguration(t *testing.T) {
	if _, err := (AFPacketSource{RingMiB: 128}).OpenFeed(context.Background(), OpenRequest{FanoutID: 199}); err == nil {
		t.Fatal("missing interface succeeded")
	}
	if _, err := (AFPacketSource{RingMiB: 128}).OpenFeed(context.Background(), OpenRequest{Interface: "lo"}); err == nil {
		t.Fatal("missing fanout id succeeded")
	}
}

func TestAFPacketOpenLiveWhenPermitted(t *testing.T) {
	src := AFPacketSource{RingMiB: 1, RetireTimeout: 10 * time.Millisecond}
	stream, err := src.OpenFeed(context.Background(), OpenRequest{
		FeedID:    "probe",
		Interface: "lo",
		FanoutID:  65000,
	})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("live AF_PACKET requires CAP_NET_RAW: %v", err)
		}
		t.Fatalf("open live AF_PACKET on lo: %v", err)
	}
	defer func() { _ = stream.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _ = stream.Next(ctx)
}

func TestAFPacketStatsSeparatesOfferedDeliveredAndDrops(t *testing.T) {
	stream := &afPacketStream{
		fd:           -1,
		totalPackets: 90,
		totalDrops:   10,
		delivered:    90,
		statsKnown:   true,
	}
	stats := stream.Stats()
	if !stats.Known {
		t.Fatal("stats became unknown")
	}
	if stats.OfferedKnown {
		t.Fatal("live AF_PACKET must not claim a source offered count")
	}
	if !stats.DeliveredKnown || stats.Delivered != 90 || stats.Drops != 10 {
		t.Fatalf("stats = %+v, want delivered 90 drops 10 and delivered known", stats)
	}
}
