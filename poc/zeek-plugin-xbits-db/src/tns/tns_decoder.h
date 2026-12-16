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

    // Optional analyzer hook for Zeek TCP capture-loss/gap evidence.  When
    // called, affected not-observed session fields use R_CAPTURE_LOSS (ranked
    // above R_REASSEMBLY_INCOMPLETE/R_MALFORMED_RECORD per v0.3.3).  Shared
    // analyzer calls this when its TCP reassembler reports a packet-loss gap.
    void NoteCaptureLoss(std::uint64_t capture_ts_ns = 0);

    // Factory with the safe blind default; PR-2 wiring may enable parsing only
    // after deployment/Gate acceptance.
    static std::unique_ptr<Decoder> CreateDefault();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace xbits::db::tns
