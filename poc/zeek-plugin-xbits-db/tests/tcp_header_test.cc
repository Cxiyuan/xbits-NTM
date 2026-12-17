#include <cstdint>
#include <iostream>
#include <string_view>
#include <vector>

#include "transport/tcp_header.h"

namespace {

using namespace xbits::db;

int failures = 0;

void Expect(bool condition, std::string_view message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << "\n";
    }
}

struct Frame {
    std::vector<std::uint8_t> bytes;
};

Frame MakeFrame(std::size_t payload_length,
                std::uint8_t data_offset_words = 5,
                std::uint8_t flags = 0x18,
                std::uint32_t sequence = 0x01020304u) {
    constexpr std::size_t kL2Prefix = 14;
    Frame frame;
    frame.bytes.assign(kL2Prefix + 20 + payload_length, 0x00);
    frame.bytes[0] = 0x45;  // Marker for the fake L2/IP prefix.
    const std::size_t tcp = kL2Prefix;
    frame.bytes[tcp + 4] = static_cast<std::uint8_t>(sequence >> 24);
    frame.bytes[tcp + 5] = static_cast<std::uint8_t>(sequence >> 16);
    frame.bytes[tcp + 6] = static_cast<std::uint8_t>(sequence >> 8);
    frame.bytes[tcp + 7] = static_cast<std::uint8_t>(sequence);
    frame.bytes[tcp + 12] = static_cast<std::uint8_t>(data_offset_words << 4);
    frame.bytes[tcp + 13] = flags;
    for (std::size_t i = 0; i < payload_length; ++i) {
        frame.bytes[tcp + 20 + i] = static_cast<std::uint8_t>('A' + (i % 26));
    }
    return frame;
}

TcpTapInput InputFor(const Frame& frame,
                     std::size_t declared_segment_length,
                     std::size_t captured_length = 0,
                     std::size_t wire_length = 0) {
    TcpTapInput input;
    input.packet_data = frame.bytes.data();
    input.captured_length = captured_length == 0 ? frame.bytes.size()
                                                 : captured_length;
    input.wire_length = wire_length == 0 ? frame.bytes.size() : wire_length;
    input.tcp_offset = 14;
    input.declared_segment_length =
        static_cast<std::int64_t>(declared_segment_length);
    return input;
}

void TestValidCompleteAndTruncatedSegments() {
    const Frame frame = MakeFrame(3);
    const auto complete = ParseTcpTap(InputFor(frame, 23));
    Expect(!complete.capture_loss && !complete.malformed,
           "valid complete TCP segment faulted");
    Expect(complete.segment.has_value(), "valid segment was not parsed");
    if (complete.segment.has_value()) {
        const auto& segment = *complete.segment;
        Expect(segment.sequence == 0x01020304u, "sequence mismatch");
        Expect(segment.ack && !segment.syn && !segment.fin && !segment.rst,
               "TCP flags mismatch");
        Expect(segment.payload_length == 3 && !segment.capture_truncated,
               "complete payload length mismatch");
        Expect(segment.payload[0] == 'A' && segment.payload[2] == 'C',
               "complete payload bytes mismatch");
    }

    // Snaplen cut the payload after two of the three declared bytes.  The
    // captured prefix must remain deliverable while capture loss is reported.
    const Frame truncated_frame = MakeFrame(3);
    const auto truncated = ParseTcpTap(
        InputFor(truncated_frame, 23, 14 + 20 + 2, 14 + 23));
    Expect(truncated.capture_loss && !truncated.malformed,
           "truncated TCP payload was not classified as capture loss");
    Expect(truncated.segment.has_value(),
           "truncated TCP payload prefix was discarded");
    if (truncated.segment.has_value()) {
        Expect(truncated.segment->capture_truncated,
               "truncated prefix did not carry capture_truncated");
        Expect(truncated.segment->payload_length == 2,
               "truncated prefix length mismatch");
        Expect(truncated.segment->payload[0] == 'A' &&
                   truncated.segment->payload[1] == 'B',
               "truncated prefix bytes mismatch");
    }

    // A frame cut inside the captured TCP header has no deliverable segment.
    const Frame cut_header = MakeFrame(0);
    const auto header_loss = ParseTcpTap(
        InputFor(cut_header, 20, 14 + 12, 14 + 20));
    Expect(header_loss.capture_loss && !header_loss.malformed,
           "truncated TCP header was misclassified");
    Expect(!header_loss.segment.has_value(),
           "truncated TCP header produced a segment");
}

void TestMalformedCompleteHeaders() {
    // Data offset 4 means a 16-byte TCP header, below the 20-byte minimum.
    const Frame small_offset = MakeFrame(0, 4);
    const auto invalid_offset = ParseTcpTap(InputFor(small_offset, 20));
    Expect(invalid_offset.malformed && !invalid_offset.capture_loss,
           "invalid TCP data offset was silently accepted");
    Expect(!invalid_offset.segment.has_value(),
           "invalid TCP data offset produced a segment");

    // Data offset 6 declares a 24-byte header while the IP length field only
    // accounts for 20 bytes.
    const Frame oversized_header = MakeFrame(0, 6);
    const auto header_overrun = ParseTcpTap(InputFor(oversized_header, 20));
    Expect(header_overrun.malformed,
           "TCP header longer than declared segment was accepted");

    // IP declares a longer TCP segment than the on-wire frame contains.
    const Frame short_frame = MakeFrame(0);
    const auto declared_overrun = ParseTcpTap(InputFor(short_frame, 24));
    Expect(declared_overrun.malformed && !declared_overrun.capture_loss,
           "complete frame with segment length overrun was not malformed");

    // The tap layer already determined the IP/TCP header is bad.
    const Frame valid_looking = MakeFrame(3);
    TcpTapInput skipped = InputFor(valid_looking, 23);
    skipped.bad_proto_header = true;
    const auto bad_proto = ParseTcpTap(skipped);
    Expect(bad_proto.malformed && !bad_proto.capture_loss,
           "BadProtoHeader skip did not become malformed");
    Expect(!bad_proto.segment.has_value(),
           "BadProtoHeader skip delivered a segment");

    // Captured bytes without an IP payload offset cannot form a valid header.
    TcpTapInput no_offset = InputFor(valid_looking, 23);
    no_offset.tcp_offset.reset();
    Expect(ParseTcpTap(no_offset).malformed,
           "complete frame without TCP header offset was accepted");

    // cap_len > len is itself impossible and malformed.
    TcpTapInput impossible = InputFor(valid_looking, 23);
    impossible.wire_length = 10;
    impossible.captured_length = valid_looking.bytes.size();
    Expect(ParseTcpTap(impossible).malformed,
           "captured length larger than wire length was accepted");
}

void TestRankedCaptureLossAndMalformed() {
    const Frame frame = MakeFrame(3);
    TcpTapInput input = InputFor(frame, 23, 14 + 20 + 1, 14 + 23);
    input.bad_proto_header = true;
    const auto both = ParseTcpTap(input);
    Expect(both.capture_loss && both.malformed,
           "truncated BadProtoHeader did not preserve both fault signals");
    Expect(!both.segment.has_value(),
           "Malformed truncated packet delivered a segment");
}

} // namespace

int main() {
    TestValidCompleteAndTruncatedSegments();
    TestMalformedCompleteHeaders();
    TestRankedCaptureLossAndMalformed();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
