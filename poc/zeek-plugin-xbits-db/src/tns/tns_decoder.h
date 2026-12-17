// Native Oracle TNS/TTC decoder core (PR-5, first version).
//
// Profile: Oracle 21c real-wire profile (TTC v6) aligned against the real
// gvenzl/oracle-xe:21-slim + SQL*Plus 21.3 capture set; Oracle 19c profile
// fields are retained but the 19c real-capture boundary is not yet verified.
//
// Runtime gate: parser_enabled defaults to false so that before deployment /
// real-capture acceptance all oracle.* fields stay not_observed +
// R_ANALYZER_UNAVAILABLE exactly as required by Gate 0.  Unit tests construct
// TnsDecoder with parser_enabled=true to exercise the parser core.
#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "../analyzer/decoder.h"

namespace xbits::db::tns {

struct TnsDecoderConfig {
    bool parser_enabled = false;
    std::string analyzer_version = "0.1.0-oracle21c-ttc-v6";
};

class TnsDecoder final : public Decoder {
public:
    explicit TnsDecoder(TnsDecoderConfig config = {});
    ~TnsDecoder() override;

    TnsDecoder(const TnsDecoder&) = delete;
    TnsDecoder& operator=(const TnsDecoder&) = delete;

    std::string_view protocol_name() const noexcept override { return "oracle"; }
    std::string_view analyzer_version() const noexcept override;

    ObservationBatch Feed(Direction direction,
                          std::span<const std::uint8_t> bytes,
                          std::uint64_t capture_ts_ns) override;
    ObservationBatch Finish(std::uint64_t capture_ts_ns) override;

    // Shared analyzer/transport fault hooks.  Both are idempotent, retain
    // earlier complete observations, and forward synchronously to the shared
    // TLS state machine when the flow is TLS.  Fault evidence drives
    // connection_outcome=present "incomplete" with ranked reasons.
    void NotifyCaptureLoss(std::uint64_t capture_ts_ns) override;
    void NotifyMalformed(std::uint64_t capture_ts_ns) override;

    // Factory with the safe blind default; PR-2 wiring may enable parsing only
    // after deployment/Gate acceptance.
    static std::unique_ptr<Decoder> CreateDefault();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace xbits::db::tns
