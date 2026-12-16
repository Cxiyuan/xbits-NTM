// Protocol decoder interface.  Implementations live under src/<protocol>/.
#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

#include "common/observation.h"

namespace xbits::db {

class Decoder {
public:
    virtual ~Decoder() = default;

    virtual std::string_view protocol_name() const noexcept = 0;
    virtual std::string_view analyzer_version() const noexcept = 0;

    // bytes is borrowed for the duration of this call only.  Implementations
    // must never retain the span or copy raw unredacted bytes into Observation.
    virtual ObservationBatch Feed(Direction direction,
                                   std::span<const std::uint8_t> bytes,
                                   std::uint64_t capture_ts_ns) = 0;
    virtual ObservationBatch Finish(std::uint64_t capture_ts_ns) = 0;
};

} // namespace xbits::db
