// Shared, Zeek-independent validation for TCP records observed at the tap
// boundary.  It distinguishes capture truncation (a fault that preserves any
// captured payload prefix) from malformed TCP headers/frame lengths.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

namespace xbits::db {

struct TcpTapInput {
    const std::uint8_t* packet_data = nullptr;
    std::size_t captured_length = 0;
    std::size_t wire_length = 0;
    // Offset from packet_data to the IP payload (TCP header).  Missing when
    // the link/IP headers were not available or the pointer was out of range.
    std::optional<std::size_t> tcp_offset;
    // IP payload length in bytes, including the TCP header.  Negative means
    // the IP header did not provide a length.
    std::int64_t declared_segment_length = -1;
    // Zeek reports SkipReason::BadProtoHeader via PacketAction::Skip when the
    // IP/TCP length or offset fields are invalid.
    bool bad_proto_header = false;
};

struct TcpTapSegment {
    std::uint32_t sequence = 0;
    bool syn = false;
    bool ack = false;
    bool fin = false;
    bool rst = false;
    const std::uint8_t* payload = nullptr;
    std::size_t payload_length = 0;
    bool capture_truncated = false;
};

struct TcpTapParseResult {
    bool capture_loss = false;
    bool malformed = false;
    // Present only when the TCP header is structurally valid.  For a
    // truncated packet this carries the captured payload prefix.
    std::optional<TcpTapSegment> segment;
};

TcpTapParseResult ParseTcpTap(const TcpTapInput& input);

} // namespace xbits::db
