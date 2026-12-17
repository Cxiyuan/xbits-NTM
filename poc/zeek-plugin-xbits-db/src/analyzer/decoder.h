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
    // A protocol-level decode failure or ambiguous packet must also emit a
    // record-level R_FIELD_DECODE_UNSUPPORTED reason (or the MSSQL 0x0F packet
    // marker) so connection_outcome becomes present "incomplete".  A single
    // field-local unsupported reason by itself is not promoted to a session
    // decode fault.
    virtual ObservationBatch Feed(Direction direction,
                                   std::span<const std::uint8_t> bytes,
                                   std::uint64_t capture_ts_ns) = 0;

    // Called by the shared causal reassembler when a per-session TCP sequence
    // gap first becomes unrecoverable.  The timestamp is the capture time of
    // that first gap and is preserved if later gaps occur.  Decoders retain
    // earlier complete observations and mark affected unfinished fields with
    // SessionMissingReason::kCaptureLoss (rank 6), then finish with
    // connection_outcome=present incomplete.  The analyzer calls this at most
    // once per session before Finish().
    virtual void NotifyCaptureLoss(std::uint64_t capture_ts_ns) = 0;

    // Called by the shared analyzer/transport fault boundary when a packet
    // has a malformed protocol header (for example an invalid TCP data offset,
    // length overrun, or Zeek SkipReason::BadProtoHeader).  Decoders retain
    // earlier complete observations, mark affected unfinished fields with
    // R_MALFORMED_RECORD (rank 8), and finish with connection_outcome=present
    // incomplete.  If capture loss was also reported for the same session,
    // the higher-precedence capture-loss reason (rank 6) must be preserved.
    // The analyzer calls this at most once per session before Finish().
    virtual void NotifyMalformed(std::uint64_t capture_ts_ns) = 0;
    virtual ObservationBatch Finish(std::uint64_t capture_ts_ns) = 0;
};

} // namespace xbits::db
