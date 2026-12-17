#include "analyzer/session_analyzer.h"

#include <arpa/inet.h>

#include <algorithm>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "analyzer/registry.h"
#include "common/session.h"
#include "log/zeek_log_sink.h"
#include "zeek/Conn.h"
#include "zeek/ID.h"
#include "zeek/Val.h"
#include "zeek/iosource/Packet.h"

namespace xbits::db {
namespace {

struct ParsedTcpPayload {
    std::uint32_t sequence = 0;
    bool syn = false;
    bool ack = false;
    bool fin = false;
    bool rst = false;
    const std::uint8_t* data = nullptr;
    std::size_t length = 0;
    bool capture_truncated = false;
};

std::optional<std::uint64_t> PacketTimeNs(const zeek::Packet& packet) {
    if (packet.ts.tv_sec < 0 || packet.ts.tv_usec < 0 ||
        packet.ts.tv_usec >= 1000000) {
        return std::nullopt;
    }
    const auto seconds = static_cast<std::uint64_t>(packet.ts.tv_sec);
    const auto micros = static_cast<std::uint64_t>(packet.ts.tv_usec);
    constexpr std::uint64_t kNanosPerSecond = 1000000000ull;
    if (seconds >
        (std::numeric_limits<std::uint64_t>::max() - micros * 1000ull) /
            kNanosPerSecond) {
        return std::nullopt;
    }
    const std::uint64_t nanos = seconds * kNanosPerSecond + micros * 1000ull;
    if (nanos == 0) {
        return std::nullopt;
    }
    return nanos;
}

std::optional<ParsedTcpPayload> ParseTcpPayload(const zeek::Packet& packet) {
    if (packet.data == nullptr || packet.ip_hdr == nullptr) {
        return std::nullopt;
    }
    const std::uint8_t* const tcp = packet.ip_hdr->Payload();
    if (tcp == nullptr) {
        return std::nullopt;
    }
    const std::uint8_t* const packet_data =
        reinterpret_cast<const std::uint8_t*>(packet.data);
    if (tcp < packet_data) {
        return std::nullopt;
    }
    const std::size_t tcp_offset =
        static_cast<std::size_t>(tcp - packet_data);
    if (tcp_offset >= packet.cap_len) {
        return std::nullopt;
    }
    const std::size_t available = packet.cap_len - tcp_offset;
    const int declared_signed = packet.ip_hdr->PayloadLen();
    if (declared_signed < 20) {
        return std::nullopt;
    }
    const std::size_t declared = static_cast<std::size_t>(declared_signed);
    const std::size_t captured = std::min(declared, available);
    const bool capture_truncated = declared > available;
    if (captured < 20) {
        return std::nullopt;
    }
    const std::size_t header_length =
        static_cast<std::size_t>((tcp[12] >> 4) & 0x0f) * 4;
    if (header_length < 20 || header_length > captured) {
        return std::nullopt;
    }
    ParsedTcpPayload parsed;
    parsed.sequence = (static_cast<std::uint32_t>(tcp[4]) << 24) |
                      (static_cast<std::uint32_t>(tcp[5]) << 16) |
                      (static_cast<std::uint32_t>(tcp[6]) << 8) |
                      static_cast<std::uint32_t>(tcp[7]);
    const std::uint8_t flags = tcp[13];
    parsed.syn = (flags & 0x02) != 0;
    parsed.ack = (flags & 0x10) != 0;
    parsed.fin = (flags & 0x01) != 0;
    parsed.rst = (flags & 0x04) != 0;
    parsed.data = tcp + header_length;
    parsed.length = captured - header_length;
    parsed.capture_truncated = capture_truncated;
    return parsed;
}

std::optional<std::string> ScriptString(std::string_view name) {
    const auto& id = zeek::id::find(name);
    if (!id || !id->HasVal()) {
        return std::nullopt;
    }
    const auto& value = id->GetVal();
    if (!value) {
        return std::nullopt;
    }
    const auto* string_value = value->AsStringVal();
    if (string_value == nullptr) {
        return std::nullopt;
    }
    return std::string(string_value->ToStdStringView());
}

} // namespace

SessionAnalyzer::SessionAnalyzer(const zeek::Connection* connection,
                                 Protocol protocol)
    : connection_(connection),
      protocol_(protocol),
      emitter_(MakeZeekLogSink()) {}

SessionAnalyzer::~SessionAnalyzer() = default;

void SessionAnalyzer::EnsureRuntime(std::uint64_t capture_ts_ns) {
    if (runtime_.has_value() || connection_ == nullptr) {
        return;
    }
    const auto engine_id = ScriptString("XbitsDB::engine_id");
    const auto capture_scope_id = ScriptString("XbitsDB::capture_scope_id");
    if (!engine_id.has_value() || !capture_scope_id.has_value() ||
        engine_id->empty() || capture_scope_id->empty()) {
        return;
    }
    auto decoder = DecoderRegistry::Instance().Create(protocol_);
    if (decoder == nullptr) {
        return;
    }
    const std::string analyzer_version(decoder->analyzer_version());
    const std::string component(AnalyzerComponent(protocol_));
    const std::uint32_t orig_port =
        ntohs(static_cast<std::uint16_t>(connection_->OrigPort()));
    const std::uint32_t resp_port =
        ntohs(static_cast<std::uint16_t>(connection_->RespPort()));
    const std::string orig_h = connection_->OrigAddr().AsString();
    const std::string resp_h = connection_->RespAddr().AsString();
    const FourTuple tuple{"tcp", orig_h, orig_port, resp_h, resp_port};

    SessionBuildResult built;
    const auto zeek_uid = connection_->GetUID();
    if (static_cast<bool>(zeek_uid)) {
        built = BuildUidSession(*engine_id, *capture_scope_id, component,
                                analyzer_version, zeek_uid.Base62("C"),
                                capture_ts_ns);
    } else {
        built = BuildTupleSession(*engine_id, *capture_scope_id, component,
                                  analyzer_version, tuple.transport,
                                  tuple.orig_h, tuple.orig_p, tuple.resp_h,
                                  tuple.resp_p, capture_ts_ns);
    }
    if (!built.ok()) {
        return;
    }
    runtime_.emplace(std::move(built.binding), tuple, std::move(decoder),
                     emitter_);
}

void SessionAnalyzer::TapPacket(
    const zeek::Packet& packet,
    zeek::packet_analysis::PacketAction action,
    zeek::packet_analysis::SkipReason skip_reason) {
    // TapAnalyzer invokes this hook once per packet regardless of whether the
    // packet is delivered or skipped.  Keep skipped packets in the raw tap so
    // truncated/malformed frames can still produce B7 fault evidence; the
    // shared parser validates all length and header bounds before delivery.
    (void)action;
    (void)skip_reason;
    const auto capture_ts_ns = PacketTimeNs(packet);
    if (!capture_ts_ns.has_value()) {
        return;
    }
    last_capture_ts_ns_ = *capture_ts_ns;
    EnsureRuntime(*capture_ts_ns);
    if (!runtime_.has_value()) {
        return;
    }
    const auto parsed = ParseTcpPayload(packet);
    if (!parsed.has_value()) {
        // A frame truncated before a complete TCP header has no deliverable
        // payload prefix; report the loss directly.
        if (packet.cap_len < packet.len) {
            runtime_->NoteCaptureLoss(*capture_ts_ns);
        }
        return;
    }
    const TcpPacket tcp{
        packet.is_orig ? Direction::kClientToServer
                       : Direction::kServerToClient,
        parsed->sequence,
        parsed->syn,
        parsed->ack,
        parsed->fin,
        parsed->rst,
        *capture_ts_ns,
    };
    const std::span<const std::uint8_t> payload(
        parsed->data, parsed->length);
    // Deliver any complete captured prefix first so a decoder can emit
    // observations that precede the truncation boundary, then notify the
    // capture-loss gap once.  Decoder Finish follows the loss notification.
    runtime_->Feed(tcp, payload);
    if (packet.cap_len < packet.len || parsed->capture_truncated) {
        runtime_->NoteCaptureLoss(*capture_ts_ns);
    }
    if (parsed->rst) {
        runtime_->Finish(*capture_ts_ns);
    }
}

void SessionAnalyzer::Done() {
    if (runtime_.has_value() && last_capture_ts_ns_ != 0) {
        runtime_->Finish(last_capture_ts_ns_);
    }
    runtime_.reset();
}

} // namespace xbits::db
