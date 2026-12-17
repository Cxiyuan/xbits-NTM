#include "transport/tcp_header.h"

#include <algorithm>

namespace xbits::db {

TcpTapParseResult ParseTcpTap(const TcpTapInput& input) {
    TcpTapParseResult result;
    const bool capture_short = input.captured_length < input.wire_length;
    result.capture_loss = capture_short;

    // A packet cannot capture more bytes than exist on the wire.  Zeek's
    // explicit BadProtoHeader skip is authoritative even when the bytes that
    // were captured look superficially valid.
    if (input.bad_proto_header || input.captured_length > input.wire_length) {
        result.malformed = true;
        return result;
    }
    if (input.packet_data == nullptr || !input.tcp_offset.has_value()) {
        if (!capture_short) {
            result.malformed = true;
        }
        return result;
    }

    const std::size_t tcp_offset = *input.tcp_offset;
    if (tcp_offset >= input.wire_length ||
        tcp_offset >= input.captured_length) {
        if (!capture_short) {
            result.malformed = true;
        }
        return result;
    }

    if (input.declared_segment_length < 20) {
        result.malformed = true;
        return result;
    }
    const std::size_t declared =
        static_cast<std::size_t>(input.declared_segment_length);
    const std::size_t wire_available = input.wire_length - tcp_offset;
    if (declared > wire_available) {
        // The IP header claims more TCP bytes than the on-wire frame holds.
        result.malformed = true;
        return result;
    }

    const std::size_t available = input.captured_length - tcp_offset;
    if (available < 20) {
        // A short captured header is capture loss when the frame itself was
        // cut short; on a complete capture it is malformed.
        if (!capture_short) {
            result.malformed = true;
        }
        return result;
    }

    const std::uint8_t* const tcp = input.packet_data + tcp_offset;
    const std::size_t header_length =
        static_cast<std::size_t>((tcp[12] >> 4) & 0x0f) * 4;
    if (header_length < 20 || header_length > declared) {
        result.malformed = true;
        return result;
    }
    if (header_length > available) {
        if (!capture_short) {
            result.malformed = true;
        }
        return result;
    }

    const std::size_t captured_segment = std::min(declared, available);
    TcpTapSegment segment;
    segment.sequence =
        (static_cast<std::uint32_t>(tcp[4]) << 24) |
        (static_cast<std::uint32_t>(tcp[5]) << 16) |
        (static_cast<std::uint32_t>(tcp[6]) << 8) |
        static_cast<std::uint32_t>(tcp[7]);
    const std::uint8_t flags = tcp[13];
    segment.syn = (flags & 0x02) != 0;
    segment.ack = (flags & 0x10) != 0;
    segment.fin = (flags & 0x01) != 0;
    segment.rst = (flags & 0x04) != 0;
    segment.payload = tcp + header_length;
    segment.payload_length = captured_segment - header_length;
    segment.capture_truncated = capture_short || declared > available;
    result.segment = segment;
    return result;
}

} // namespace xbits::db
