// Plugin-level raw HTTP header block extractor (B1).
//
// Zeek's script-level http_all_headers event only exposes parsed MIME headers,
// which loses the request/status line, obsolete line-fold CRLF bytes, original
// whitespace/casing, and the terminating blank line. This tap observes the raw
// TCP packets of each connection, reassembles each direction in sequence order,
// and emits the exact on-wire HTTP header block bytes (from request/status line
// through the terminating CRLFCRLF) on the raw stream. The gateway carries the
// exact bytes as raw_base64 in xbits.event.v1.
#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace zeek {
class Connection;
}

namespace xbits::plugin::rawhttp {

class RawHttpTap final : public zeek::packet_analysis::TapAnalyzer {
public:
    explicit RawHttpTap(const zeek::Connection* conn) : conn_(conn) {}
    ~RawHttpTap() override = default;

    void Init() override;
    void Done() override;
    void TapPacket(const zeek::Packet& pkt,
                   zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason skip_reason) override;

private:
    enum class Phase {
        Detect,
        Headers,
        FixedBody,
        ChunkSize,
        ChunkData,
        ChunkCrlf,
        ChunkTrailers,
        Ignore,
    };

    struct DirectionState {
        bool seq_initialized = false;
        uint32_t next_seq = 0;
        uint32_t initial_seq = 0;
        std::map<uint32_t, std::vector<uint8_t>> out_of_order;
        size_t buffered_bytes = 0;

        Phase phase = Phase::Detect;
        std::vector<uint8_t> buffer;
        uint64_t body_remaining = 0;
        uint64_t chunk_remaining = 0;
    };

    void ResetConnectionState();
    void Feed(bool is_orig, uint32_t seq, const uint8_t* data, size_t len,
              bool syn, bool ack, bool fin, bool rst);
    void Consume(bool is_orig, const uint8_t* data, size_t len);
    void ProcessBuffer(bool is_orig);
    void HandleHeaderBlock(bool is_orig, const std::vector<uint8_t>& block);
    void EmitRawBlockEvent(bool is_orig, uint64_t line_start, uint64_t line_end);
    std::string ResolveUid();

    const zeek::Connection* conn_ = nullptr;
    std::string uid_;
    DirectionState orig_;
    DirectionState resp_;
    uint64_t raw_line_cursor_ = 0;
    // Request methods (in order) for response body semantics (HEAD/CONNECT).
    std::deque<std::string> request_methods_;
    bool saw_syn_ = false;
};

} // namespace xbits::plugin::rawhttp
