#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

#include "analyzer/decoder.h"
#include "common/observation.h"

namespace xbits::db::tds {

// Pure C++ MSSQL/TDS 7.x passive decoder core implementing the shared
// xbits::db::Decoder contract.  The shared Zeek analyzer owns TCP reassembly
// and calls Feed(direction, reassembled_bytes, capture_ts_ns) /
// NotifyCaptureLoss / NotifyMalformed / Finish.  No raw passwords/hashes/auth
// tokens/SQL text/parameter values/result rows/error text ever leave this
// decoder.
class Decoder final : public xbits::db::Decoder {
  public:
    Decoder();
    ~Decoder() override;

    std::string_view protocol_name() const noexcept override { return "mssql"; }
    std::string_view analyzer_version() const noexcept override {
        return "0.2.0-tds-shared";
    }

    xbits::db::ObservationBatch Feed(xbits::db::Direction direction,
                                     std::span<const std::uint8_t> bytes,
                                     std::uint64_t capture_ts_ns) override;
    void NotifyCaptureLoss(std::uint64_t capture_ts_ns) override;
    void NotifyMalformed(std::uint64_t capture_ts_ns) override;
    xbits::db::ObservationBatch Finish(std::uint64_t capture_ts_ns) override;

    Decoder(const Decoder&) = delete;
    Decoder& operator=(const Decoder&) = delete;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

std::unique_ptr<xbits::db::Decoder> CreateTdsDecoder();
bool RegisterTdsDecoder();

}  // namespace xbits::db::tds
