// Explicit-pcap replay driver for the shared TLS state machine.
//
// The restricted real corpus is never embedded or referenced by this tool.
// Callers provide a pcap path and ports explicitly; missing, unreadable, or
// malformed inputs fail with a non-zero exit status.

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/tls_state_machine.h"
#include "transport/tcp_causal_reassembler.h"

namespace {

using xbits::db::Direction;
using xbits::db::FourTuple;
using xbits::db::ReassembledChunk;
using xbits::db::TcpCausalReassembler;
using xbits::db::TcpPacket;
using xbits::db::TlsSnapshot;
using xbits::db::TlsStateMachine;

struct PcapFormat {
    bool little_endian = true;
    bool nanosecond = false;
    std::uint32_t link_type = 0;
};

struct TcpSegment {
    std::string source_ip;
    std::string destination_ip;
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t sequence = 0;
    bool syn = false;
    bool ack = false;
    bool fin = false;
    bool rst = false;
    std::span<const std::uint8_t> payload;
};

struct Config {
    std::string pcap_path;
    std::uint16_t client_port = 0;
    std::uint16_t server_port = 0;
    std::size_t strip_client_bytes = 0;
    std::size_t strip_server_bytes = 0;
    std::map<std::string, std::string> expectations;
};

struct ReplayStats {
    std::size_t frames = 0;
    std::size_t flow_packets = 0;
    std::size_t ignored_packets = 0;
    std::size_t chunks = 0;
    bool capture_loss_notified = false;
};

std::uint16_t ReadBe16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8) | data[1]);
}

std::uint32_t ReadBe32(const std::uint8_t* data) noexcept {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::uint32_t Read32(const std::uint8_t* data, bool little_endian) noexcept {
    if (little_endian) {
        return static_cast<std::uint32_t>(data[0]) |
               (static_cast<std::uint32_t>(data[1]) << 8) |
               (static_cast<std::uint32_t>(data[2]) << 16) |
               (static_cast<std::uint32_t>(data[3]) << 24);
    }
    return ReadBe32(data);
}

bool ReadWholeFile(const std::string& path,
                   std::vector<std::uint8_t>* bytes,
                   std::string* error) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        *error = "cannot open pcap";
        return false;
    }
    input.seekg(0, std::ios::end);
    const std::streamoff size = input.tellg();
    if (size < 24) {
        *error = "pcap is shorter than its global header";
        return false;
    }
    if (static_cast<std::uint64_t>(size) >
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        *error = "pcap size is not representable";
        return false;
    }
    input.seekg(0, std::ios::beg);
    bytes->resize(static_cast<std::size_t>(size));
    input.read(reinterpret_cast<char*>(bytes->data()), size);
    if (!input || input.gcount() != size) {
        *error = "cannot read complete pcap";
        return false;
    }
    return true;
}

bool ParsePcapFormat(const std::vector<std::uint8_t>& bytes,
                     PcapFormat* format,
                     std::string* error) {
    static constexpr std::array<std::uint8_t, 4> kLeMicro{{0xd4, 0xc3, 0xb2, 0xa1}};
    static constexpr std::array<std::uint8_t, 4> kLeNano{{0x4d, 0x3c, 0xb2, 0xa1}};
    static constexpr std::array<std::uint8_t, 4> kBeMicro{{0xa1, 0xb2, 0xc3, 0xd4}};
    static constexpr std::array<std::uint8_t, 4> kBeNano{{0xa1, 0xb2, 0x3c, 0x4d}};
    const std::span<const std::uint8_t> magic(bytes.data(), 4);
    if (std::equal(magic.begin(), magic.end(), kLeMicro.begin())) {
        format->little_endian = true;
        format->nanosecond = false;
    } else if (std::equal(magic.begin(), magic.end(), kLeNano.begin())) {
        format->little_endian = true;
        format->nanosecond = true;
    } else if (std::equal(magic.begin(), magic.end(), kBeMicro.begin())) {
        format->little_endian = false;
        format->nanosecond = false;
    } else if (std::equal(magic.begin(), magic.end(), kBeNano.begin())) {
        format->little_endian = false;
        format->nanosecond = true;
    } else {
        *error = "unsupported pcap magic (pcapng is not accepted)";
        return false;
    }
    format->link_type = Read32(bytes.data() + 20, format->little_endian);
    return true;
}

bool ExtractIpPacket(const std::uint8_t* frame,
                     std::size_t frame_size,
                     std::uint32_t link_type,
                     std::span<const std::uint8_t>* ip,
                     std::string* error) {
    std::size_t offset = 0;
    std::uint16_t ether_type = 0;
    switch (link_type) {
    case 0: // DLT_NULL: loopback family in host order trailing on both
        if (frame_size < 4) {
            *error = "short loopback header";
            return false;
        }
        offset = 4;
        break;
    case 1: // Ethernet
        if (frame_size < 14) {
            *error = "short Ethernet header";
            return false;
        }
        ether_type = ReadBe16(frame + 12);
        offset = 14;
        for (int tags = 0; tags < 2 &&
                           (ether_type == 0x8100 || ether_type == 0x88a8);
             ++tags) {
            if (frame_size - offset < 4) {
                *error = "short VLAN header";
                return false;
            }
            ether_type = ReadBe16(frame + offset + 2);
            offset += 4;
        }
        break;
    case 12:
    case 101: // Raw IP
        offset = 0;
        break;
    case 113: // Linux cooked v1
        if (frame_size < 16) {
            *error = "short Linux SLL header";
            return false;
        }
        ether_type = ReadBe16(frame + 14);
        offset = 16;
        break;
    case 228: // DLT_IPV4
        ether_type = 0x0800;
        offset = 0;
        break;
    case 229: // DLT_IPV6
        ether_type = 0x86dd;
        offset = 0;
        break;
    case 276: // Linux cooked v2
        if (frame_size < 20) {
            *error = "short Linux SLL2 header";
            return false;
        }
        ether_type = ReadBe16(frame);
        offset = 20;
        break;
    default:
        *error = "unsupported pcap link type";
        return false;
    }
    if (ether_type != 0 && ether_type != 0x0800 && ether_type != 0x86dd) {
        *error = "non-IP pcap frame";
        return false;
    }
    if (offset >= frame_size) {
        *error = "empty IP frame";
        return false;
    }
    const std::uint8_t version = frame[offset] >> 4;
    if (ether_type == 0x0800 && version != 4) {
        *error = "EtherType/version mismatch";
        return false;
    }
    if (ether_type == 0x86dd && version != 6) {
        *error = "EtherType/version mismatch";
        return false;
    }
    *ip = std::span<const std::uint8_t>(frame + offset, frame_size - offset);
    return true;
}

bool ParseTcpSegment(std::span<const std::uint8_t> ip,
                     TcpSegment* segment,
                     std::string* error) {
    if (ip.empty()) {
        *error = "empty IP packet";
        return false;
    }
    const std::uint8_t version = ip[0] >> 4;
    std::size_t transport_offset = 0;
    std::size_t packet_end = 0;
    std::uint8_t protocol = 0;
    std::array<char, INET6_ADDRSTRLEN> address_buffer{};
    if (version == 4) {
        if (ip.size() < 20) {
            *error = "short IPv4 header";
            return false;
        }
        const std::size_t header_length = (ip[0] & 0x0f) * 4u;
        if (header_length < 20 || header_length > ip.size()) {
            *error = "invalid IPv4 header length";
            return false;
        }
        const std::uint16_t total_length = ReadBe16(ip.data() + 2);
        if (total_length < header_length || total_length > ip.size()) {
            *error = "truncated IPv4 packet";
            return false;
        }
        const std::uint16_t fragment = ReadBe16(ip.data() + 6);
        if ((fragment & 0x3fff) != 0) {
            *error = "fragmented IPv4 is not supported by the replay driver";
            return false;
        }
        protocol = ip[9];
        if (!inet_ntop(AF_INET, ip.data() + 12, address_buffer.data(),
                       address_buffer.size())) {
            *error = "cannot format IPv4 source";
            return false;
        }
        segment->source_ip = address_buffer.data();
        if (!inet_ntop(AF_INET, ip.data() + 16, address_buffer.data(),
                       address_buffer.size())) {
            *error = "cannot format IPv4 destination";
            return false;
        }
        segment->destination_ip = address_buffer.data();
        transport_offset = header_length;
        packet_end = total_length;
    } else if (version == 6) {
        if (ip.size() < 40) {
            *error = "short IPv6 header";
            return false;
        }
        const std::size_t payload_length = ReadBe16(ip.data() + 4);
        packet_end = 40 + payload_length;
        if (packet_end > ip.size()) {
            *error = "truncated IPv6 packet";
            return false;
        }
        if (!inet_ntop(AF_INET6, ip.data() + 8, address_buffer.data(),
                       address_buffer.size())) {
            *error = "cannot format IPv6 source";
            return false;
        }
        segment->source_ip = address_buffer.data();
        if (!inet_ntop(AF_INET6, ip.data() + 24, address_buffer.data(),
                       address_buffer.size())) {
            *error = "cannot format IPv6 destination";
            return false;
        }
        segment->destination_ip = address_buffer.data();
        protocol = ip[6];
        transport_offset = 40;
        while (protocol != 6) {
            if (protocol == 44 || protocol == 50 || protocol == 51) {
                *error = "fragmented/IPsec IPv6 is not supported by the replay driver";
                return false;
            }
            if (protocol != 0 && protocol != 43 && protocol != 60) {
                return false;
            }
            if (packet_end - transport_offset < 2) {
                *error = "short IPv6 extension header";
                return false;
            }
            const std::size_t extension_length =
                (static_cast<std::size_t>(ip[transport_offset + 1]) + 1u) * 8u;
            if (extension_length > packet_end - transport_offset) {
                *error = "truncated IPv6 extension header";
                return false;
            }
            protocol = ip[transport_offset];
            transport_offset += extension_length;
        }
    } else {
        *error = "unsupported IP version";
        return false;
    }
    if (protocol != 6) {
        return false;
    }
    if (packet_end - transport_offset < 20) {
        *error = "short TCP header";
        return false;
    }
    const std::uint8_t* tcp = ip.data() + transport_offset;
    const std::size_t data_offset = ((tcp[12] >> 4) & 0x0f) * 4u;
    if (data_offset < 20 || data_offset > packet_end - transport_offset) {
        *error = "invalid TCP data offset";
        return false;
    }
    segment->source_port = ReadBe16(tcp);
    segment->destination_port = ReadBe16(tcp + 2);
    segment->sequence = ReadBe32(tcp + 4);
    segment->syn = (tcp[13] & 0x02) != 0;
    segment->ack = (tcp[13] & 0x10) != 0;
    segment->fin = (tcp[13] & 0x01) != 0;
    segment->rst = (tcp[13] & 0x04) != 0;
    segment->payload = ip.subspan(transport_offset + data_offset,
                                  packet_end - transport_offset - data_offset);
    return true;
}

bool ParseUnsigned(std::string_view text,
                   std::uint64_t maximum,
                   std::uint64_t* out) {
    if (text.empty()) {
        return false;
    }
    std::uint64_t value = 0;
    for (const char character : text) {
        if (character < '0' || character > '9') {
            return false;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(character - '0');
        if (value > (maximum - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return true;
}

bool ParseBool(std::string_view text, bool* out) {
    if (text == "1" || text == "true") {
        *out = true;
        return true;
    }
    if (text == "0" || text == "false") {
        *out = false;
        return true;
    }
    return false;
}

bool ParseArguments(int argc, char** argv, Config* config, std::string* error) {
    if (argc < 4) {
        *error = "usage: xbits_db_tls_pcap_replay <pcap> <client-port> <server-port> "
                 "[--strip-client-bytes N] [--strip-server-bytes N] "
                 "[--expected key=value]";
        return false;
    }
    config->pcap_path = argv[1];
    std::uint64_t value = 0;
    if (!ParseUnsigned(argv[2], 65535, &value) || value == 0) {
        *error = "client port must be 1..65535";
        return false;
    }
    config->client_port = static_cast<std::uint16_t>(value);
    if (!ParseUnsigned(argv[3], 65535, &value) || value == 0) {
        *error = "server port must be 1..65535";
        return false;
    }
    config->server_port = static_cast<std::uint16_t>(value);
    for (int index = 4; index < argc; ++index) {
        const std::string_view option = argv[index];
        if (option == "--strip-client-bytes" ||
            option == "--strip-server-bytes") {
            if (index + 1 >= argc ||
                !ParseUnsigned(argv[++index], 65536, &value)) {
                *error = "strip byte count must be 0..65536";
                return false;
            }
            if (option == "--strip-client-bytes") {
                config->strip_client_bytes = static_cast<std::size_t>(value);
            } else {
                config->strip_server_bytes = static_cast<std::size_t>(value);
            }
            continue;
        }
        if (option == "--expected") {
            if (index + 1 >= argc) {
                *error = "--expected requires key=value";
                return false;
            }
            const std::string_view pair = argv[++index];
            const std::size_t equals = pair.find('=');
            if (equals == std::string_view::npos || equals == 0 ||
                equals + 1 == pair.size()) {
                *error = "--expected requires key=value";
                return false;
            }
            config->expectations[std::string(pair.substr(0, equals))] =
                std::string(pair.substr(equals + 1));
            continue;
        }
        *error = "unknown replay option";
        return false;
    }
    return true;
}

std::string JsonBool(bool value) { return value ? "true" : "false"; }

bool MatchesBoolExpectation(const std::map<std::string, std::string>& expected,
                            const std::string& key,
                            bool actual,
                            std::string* error) {
    const auto iterator = expected.find(key);
    if (iterator == expected.end()) {
        return true;
    }
    bool wanted = false;
    if (!ParseBool(iterator->second, &wanted)) {
        *error = "invalid boolean expectation for " + key;
        return false;
    }
    if (actual == wanted) {
        return true;
    }
    *error = key + " mismatch";
    return false;
}

bool MatchesNumberExpectation(
    const std::map<std::string, std::string>& expected,
    const std::string& key,
    std::uint64_t actual,
    std::string* error) {
    const auto iterator = expected.find(key);
    if (iterator == expected.end()) {
        return true;
    }
    std::uint64_t wanted = 0;
    const std::string& text = iterator->second;
    if (text.rfind("0x", 0) == 0) {
        // Numeric expectations are decimal by default; accept the compact
        // 0x token form used for TLS versions and cipher suites.
        const std::string digits = text.substr(2);
        if (digits.empty()) {
            *error = "invalid numeric expectation for " + key;
            return false;
        }
        std::uint64_t parsed = 0;
        for (const char character : digits) {
            int digit = -1;
            if (character >= '0' && character <= '9') {
                digit = character - '0';
            } else if (character >= 'a' && character <= 'f') {
                digit = character - 'a' + 10;
            } else if (character >= 'A' && character <= 'F') {
                digit = character - 'A' + 10;
            }
            if (digit < 0 || parsed > (std::numeric_limits<std::uint64_t>::max() - digit) / 16u) {
                *error = "invalid hexadecimal expectation for " + key;
                return false;
            }
            parsed = parsed * 16u + static_cast<std::uint64_t>(digit);
        }
        wanted = parsed;
    } else if (!ParseUnsigned(
                   text, std::numeric_limits<std::uint64_t>::max(), &wanted)) {
        *error = "invalid numeric expectation for " + key;
        return false;
    }
    if (actual == wanted) {
        return true;
    }
    *error = key + " mismatch";
    return false;
}

bool MatchesFaultExpectation(const std::map<std::string, std::string>& expected,
                             std::string_view actual,
                             std::string* error) {
    const auto iterator = expected.find("fault");
    if (iterator == expected.end()) {
        return true;
    }
    if (iterator->second == actual) {
        return true;
    }
    *error = "fault mismatch";
    return false;
}

} // namespace

int main(int argc, char** argv) {
    Config config;
    std::string error;
    if (!ParseArguments(argc, argv, &config, &error)) {
        std::cerr << error << "\n";
        return 2;
    }

    std::vector<std::uint8_t> pcap;
    PcapFormat format;
    if (!ReadWholeFile(config.pcap_path, &pcap, &error) ||
        !ParsePcapFormat(pcap, &format, &error)) {
        std::cerr << error << "\n";
        return 1;
    }

    ReplayStats stats;
    bool flow_selected = false;
    FourTuple tuple;
    std::uint64_t last_timestamp_ns = 0;
    std::uint64_t capture_loss_timestamp_ns = 0;
    std::vector<ReassembledChunk> chunks;
    TcpCausalReassembler reassembler([&](std::uint64_t timestamp_ns) {
        stats.capture_loss_notified = true;
        capture_loss_timestamp_ns = timestamp_ns;
    });

    std::size_t offset = 24;
    while (offset + 16 <= pcap.size()) {
        const std::uint8_t* record = pcap.data() + offset;
        const std::uint32_t timestamp_seconds =
            Read32(record, format.little_endian);
        const std::uint32_t timestamp_fraction =
            Read32(record + 4, format.little_endian);
        const std::uint32_t included_length =
            Read32(record + 8, format.little_endian);
        const std::uint32_t original_length =
            Read32(record + 12, format.little_endian);
        offset += 16;
        if (included_length > pcap.size() - offset) {
            std::cerr << "pcap record exceeds file bounds\n";
            return 1;
        }
        if (included_length != original_length) {
            std::cerr << "truncated pcap record is not accepted\n";
            return 1;
        }
        const std::span<const std::uint8_t> frame(
            pcap.data() + offset, included_length);
        offset += included_length;
        ++stats.frames;
        const std::uint64_t timestamp_ns =
            static_cast<std::uint64_t>(timestamp_seconds) * 1000000000ull +
            static_cast<std::uint64_t>(timestamp_fraction) *
                (format.nanosecond ? 1ull : 1000ull);
        last_timestamp_ns = std::max(last_timestamp_ns, timestamp_ns);

        std::span<const std::uint8_t> ip;
        std::string frame_error;
        if (!ExtractIpPacket(frame.data(), frame.size(), format.link_type,
                             &ip, &frame_error)) {
            if (frame_error == "non-IP pcap frame") {
                continue;
            }
            std::cerr << frame_error << "\n";
            return 1;
        }
        TcpSegment segment;
        frame_error.clear();
        if (!ParseTcpSegment(ip, &segment, &frame_error)) {
            if (frame_error.empty()) {
                // A well-formed non-TCP IP packet is outside this replay.
                continue;
            }
            std::cerr << frame_error << "\n";
            return 1;
        }

        Direction direction;
        std::string client_ip;
        std::string server_ip;
        if (segment.source_port == config.client_port &&
            segment.destination_port == config.server_port) {
            direction = Direction::kClientToServer;
            client_ip = segment.source_ip;
            server_ip = segment.destination_ip;
        } else if (segment.source_port == config.server_port &&
                   segment.destination_port == config.client_port) {
            direction = Direction::kServerToClient;
            client_ip = segment.destination_ip;
            server_ip = segment.source_ip;
        } else {
            continue;
        }

        if (!flow_selected) {
            flow_selected = true;
            tuple = FourTuple{"tcp", client_ip, config.client_port,
                              server_ip, config.server_port};
        } else if (tuple.orig_h != client_ip || tuple.resp_h != server_ip) {
            ++stats.ignored_packets;
            continue;
        }
        ++stats.flow_packets;
        const TcpPacket packet{
            direction,
            segment.sequence,
            segment.syn,
            segment.ack,
            segment.fin,
            segment.rst,
            timestamp_ns,
        };
        const auto output = reassembler.Feed(tuple, packet, segment.payload);
        chunks.insert(chunks.end(), output.chunks.begin(), output.chunks.end());
    }
    if (offset != pcap.size()) {
        std::cerr << "trailing partial pcap record header\n";
        return 1;
    }
    if (!flow_selected || stats.flow_packets == 0) {
        std::cerr << "requested TCP flow not found in pcap\n";
        return 1;
    }

    const auto finished = reassembler.FinishAll(last_timestamp_ns + 1);
    if (finished.capture_loss_new) {
        stats.capture_loss_notified = true;
        capture_loss_timestamp_ns = finished.capture_loss_ts_ns;
    }

    TlsStateMachine tls;
    std::size_t client_stripped = 0;
    std::size_t server_stripped = 0;
    for (const ReassembledChunk& chunk : chunks) {
        if (chunk.bytes.empty()) {
            continue;
        }
        std::size_t skip = 0;
        if (chunk.direction == Direction::kClientToServer) {
            skip = std::min(
                config.strip_client_bytes - client_stripped,
                chunk.bytes.size());
            client_stripped += skip;
        } else {
            skip = std::min(
                config.strip_server_bytes - server_stripped,
                chunk.bytes.size());
            server_stripped += skip;
        }
        if (skip == chunk.bytes.size()) {
            continue;
        }
        tls.Feed(chunk.direction,
                 std::span<const std::uint8_t>(chunk.bytes).subspan(skip),
                 chunk.capture_ts_ns);
        ++stats.chunks;
    }
    if (stats.capture_loss_notified) {
        // The reassembler emits only complete chunks preceding an unresolved
        // gap; notify capture loss after those earlier bytes are processed.
        tls.NotifyCaptureLoss(capture_loss_timestamp_ns);
    }
    if (client_stripped < config.strip_client_bytes ||
        server_stripped < config.strip_server_bytes) {
        std::cerr << "requested prefix exceeds captured stream bytes\n";
        return 1;
    }
    tls.Finish(last_timestamp_ns + 1);
    const TlsSnapshot snapshot = tls.Snapshot();

    bool matched = true;
    matched &= MatchesBoolExpectation(
        config.expectations, "looks_like_tls", snapshot.looks_like_tls,
        &error);
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "encrypted", snapshot.encrypted, &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "tls_negotiated", snapshot.tls_negotiated,
            &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "ever_encrypted", snapshot.ever_encrypted,
            &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "renegotiating", snapshot.renegotiating,
            &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "tls13", snapshot.tls13, &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "hello_retry_seen",
            snapshot.hello_retry_seen, &error);
    }
    if (matched) {
        matched &= MatchesBoolExpectation(
            config.expectations, "capture_loss_notified",
            stats.capture_loss_notified, &error);
    }
    if (matched) {
        matched &= MatchesNumberExpectation(
            config.expectations, "negotiated_version",
            snapshot.negotiated_version, &error);
    }
    if (matched) {
        matched &= MatchesNumberExpectation(
            config.expectations, "cipher_suite", snapshot.cipher_suite,
            &error);
    }
    if (matched) {
        matched &= MatchesNumberExpectation(
            config.expectations, "generation", snapshot.generation, &error);
    }
    if (matched) {
        matched &= MatchesFaultExpectation(
            config.expectations,
            xbits::db::ToString(snapshot.primary_fault), &error);
    }
    for (const auto& [key, value] : config.expectations) {
        (void)value;
        if (key != "looks_like_tls" && key != "encrypted" &&
            key != "tls_negotiated" && key != "ever_encrypted" &&
            key != "renegotiating" && key != "tls13" &&
            key != "hello_retry_seen" && key != "capture_loss_notified" &&
            key != "negotiated_version" && key != "cipher_suite" &&
            key != "generation" && key != "fault") {
            matched = false;
            error = "unknown expectation key " + key;
            break;
        }
    }
    if (!matched) {
        std::cerr << error << "\n";
        return 1;
    }

    std::cout << "{\"ok\":true"
              << ",\"frames\":" << stats.frames
              << ",\"flow_packets\":" << stats.flow_packets
              << ",\"ignored_packets\":" << stats.ignored_packets
              << ",\"chunks\":" << stats.chunks
              << ",\"capture_loss_notified\":"
              << JsonBool(stats.capture_loss_notified)
              << ",\"looks_like_tls\":"
              << JsonBool(snapshot.looks_like_tls)
              << ",\"encrypted\":" << JsonBool(snapshot.encrypted)
              << ",\"tls_negotiated\":"
              << JsonBool(snapshot.tls_negotiated)
              << ",\"ever_encrypted\":"
              << JsonBool(snapshot.ever_encrypted)
              << ",\"renegotiating\":"
              << JsonBool(snapshot.renegotiating)
              << ",\"tls13\":" << JsonBool(snapshot.tls13)
              << ",\"hello_retry_seen\":"
              << JsonBool(snapshot.hello_retry_seen)
              << ",\"negotiated_version\":\"0x"
              << std::hex << snapshot.negotiated_version << std::dec
              << "\",\"cipher_suite\":\"0x"
              << std::hex << snapshot.cipher_suite << std::dec
              << "\",\"generation\":" << snapshot.generation
              << ",\"faults\":[";
    for (std::size_t i = 0; i < snapshot.faults.size(); ++i) {
        if (i != 0) {
            std::cout << ",";
        }
        std::cout << "\"" << xbits::db::ToString(snapshot.faults[i]) << "\"";
    }
    std::cout << "],\"fault\":\""
              << xbits::db::ToString(snapshot.primary_fault)
              << "\",\"fault_count\":" << snapshot.faults.size()
              << "}\n";
    return 0;
}
