// Protocol-independent runtime that adapts one shared decoder to one DB
// session, TCP causal reassembly, and the validating atomic emitter.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "analyzer/decoder.h"
#include "common/observation.h"
#include "log/emitter.h"
#include "transport/tcp_causal_reassembler.h"

namespace xbits::db {

class SessionRuntime final {
public:
    SessionRuntime(SessionBinding binding,
                   FourTuple tuple,
                   std::unique_ptr<Decoder> decoder,
                   Emitter& emitter);
    ~SessionRuntime();

    SessionRuntime(const SessionRuntime&) = delete;
    SessionRuntime& operator=(const SessionRuntime&) = delete;

    void Feed(const TcpPacket& packet,
              std::span<const std::uint8_t> payload);
    void NoteCaptureLoss(std::uint64_t capture_ts_ns);
    void NoteMalformed(std::uint64_t capture_ts_ns);
    void Finish(std::uint64_t capture_ts_ns);

    bool HasDecoder() const noexcept { return decoder_ != nullptr; }
    bool CaptureLossNotified() const noexcept { return capture_loss_notified_; }
    bool MalformedNotified() const noexcept { return malformed_notified_; }
    bool Finished() const noexcept { return finished_; }
    std::size_t FeedCount() const noexcept { return decoder_feed_count_; }
    std::size_t RejectedBatchCount() const noexcept {
        return rejected_batch_count_;
    }

private:
    void NotifyDecoderOnce(std::uint64_t capture_ts_ns);
    void HandleReassembly(ReassemblyOutput output);
    void EmitBatch(ObservationBatch batch);

    SessionBinding binding_;
    FourTuple tuple_;
    std::unique_ptr<Decoder> decoder_;
    Emitter& emitter_;
    TcpCausalReassembler reassembler_;
    bool session_valid_ = false;
    bool decoder_compatible_ = false;
    bool capture_loss_notified_ = false;
    bool malformed_notified_ = false;
    bool emission_disabled_ = false;
    bool finished_ = false;
    std::size_t decoder_feed_count_ = 0;
    std::size_t rejected_batch_count_ = 0;
};

} // namespace xbits::db
