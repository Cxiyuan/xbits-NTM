#include "analyzer/session_analyzer.h"

#include <arpa/inet.h>

#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "analyzer/registry.h"
#include "common/session.h"
#include "log/zeek_log_sink.h"
#include "transport/tcp_header.h"
#include "zeek/Conn.h"
#include "zeek/ID.h"
#include "zeek/Val.h"
#include "zeek/iosource/Packet.h"

namespace xbits::db {
namespace {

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
    // truncated/malformed frames still produce B7 fault evidence; the shared
    // transport parser validates all length and header bounds before delivery.
    const auto capture_ts_ns = PacketTimeNs(packet);
    if (!capture_ts_ns.has_value()) {
        return;
    }
    last_capture_ts_ns_ = *capture_ts_ns;
    EnsureRuntime(*capture_ts_ns);
    if (!runtime_.has_value()) {
        return;
    }

    TcpTapInput input;
    const std::uint8_t* const packet_data =
        reinterpret_cast<const std::uint8_t*>(packet.data);
    input.packet_data = packet_data;
    input.captured_length = packet.cap_len;
    input.wire_length = packet.len;
    input.bad_proto_header =
        action == zeek::packet_analysis::PacketAction::Skip &&
        skip_reason == zeek::packet_analysis::SkipReason::BadProtoHeader;
    if (packet.data != nullptr && packet.ip_hdr != nullptr) {
        input.declared_segment_length =
            static_cast<std::int64_t>(packet.ip_hdr->PayloadLen());
        const std::uint8_t* const tcp = packet.ip_hdr->Payload();
        if (tcp != nullptr && packet_data != nullptr && tcp >= packet_data) {
            const std::size_t offset =
                static_cast<std::size_t>(tcp - packet_data);
            if (offset < packet.cap_len) {
                input.tcp_offset = offset;
            }
        }
    }

    const TcpTapParseResult parsed = ParseTcpTap(input);
    if (parsed.segment.has_value()) {
        const TcpTapSegment& segment = *parsed.segment;
        const TcpPacket tcp{
            packet.is_orig ? Direction::kClientToServer
                           : Direction::kServerToClient,
            segment.sequence,
            segment.syn,
            segment.ack,
            segment.fin,
            segment.rst,
            *capture_ts_ns,
        };
        const std::span<const std::uint8_t> payload(
            segment.payload, segment.payload_length);
        // Deliver the complete captured prefix before reporting a missing
        // tail, so observations before the loss boundary are preserved.
        runtime_->Feed(tcp, payload);
    }
    // Report ranked shared faults once.  A malformed header never yields a
    // segment; a truncated payload can yield both a captured prefix and loss.
    if (parsed.capture_loss) {
        runtime_->NoteCaptureLoss(*capture_ts_ns);
    }
    if (parsed.malformed) {
        runtime_->NoteMalformed(*capture_ts_ns);
    }
    if (parsed.segment.has_value() && parsed.segment->rst) {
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
