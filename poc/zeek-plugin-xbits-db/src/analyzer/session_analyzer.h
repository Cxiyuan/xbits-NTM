// Zeek TCP tap that binds a standard database port to the shared analyzer
// runtime.  Protocol selection is port based and never guessed from payload.
#pragma once

#include <cstdint>
#include <optional>

#include "analyzer/session_runtime.h"
#include "log/emitter.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace zeek {
class Connection;
}

namespace xbits::db {

class SessionAnalyzer final : public zeek::packet_analysis::TapAnalyzer {
public:
    SessionAnalyzer(const zeek::Connection* connection, Protocol protocol);
    ~SessionAnalyzer() override;

    void TapPacket(const zeek::Packet& packet,
                   zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason skip_reason) override;
    void Done() override;

private:
    void EnsureRuntime(std::uint64_t capture_ts_ns);

    const zeek::Connection* connection_ = nullptr;
    Protocol protocol_;
    ValidatingJsonEmitter emitter_;
    std::optional<SessionRuntime> runtime_;
    std::uint64_t last_capture_ts_ns_ = 0;
};

} // namespace xbits::db
