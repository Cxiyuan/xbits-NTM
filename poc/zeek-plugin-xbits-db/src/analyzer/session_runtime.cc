#include "analyzer/session_runtime.h"

#include <utility>

namespace xbits::db {
namespace {

std::optional<Protocol> ProtocolForComponent(std::string_view component) {
    for (const auto protocol : {Protocol::kPostgresql, Protocol::kMysql,
                                Protocol::kRedis, Protocol::kMssql,
                                Protocol::kOracle}) {
        if (AnalyzerComponent(protocol) == component) {
            return protocol;
        }
    }
    return std::nullopt;
}

} // namespace

SessionRuntime::SessionRuntime(SessionBinding binding,
                               FourTuple tuple,
                               std::unique_ptr<Decoder> decoder,
                               Emitter& emitter)
    : binding_(std::move(binding)),
      tuple_(std::move(tuple)),
      decoder_(std::move(decoder)),
      emitter_(emitter) {
    session_valid_ = ValidateSessionBinding(binding_).empty();
    if (decoder_ != nullptr) {
        const auto protocol = ProtocolForComponent(binding_.analyzer_component);
        decoder_compatible_ =
            protocol.has_value() &&
            ParseProtocol(decoder_->protocol_name()) == protocol;
    }
}

SessionRuntime::~SessionRuntime() = default;

void SessionRuntime::NotifyDecoderOnce(std::uint64_t capture_ts_ns) {
    if (capture_loss_notified_ || decoder_ == nullptr || capture_ts_ns == 0) {
        return;
    }
    capture_loss_notified_ = true;
    decoder_->NotifyCaptureLoss(capture_ts_ns);
}

void SessionRuntime::NoteCaptureLoss(std::uint64_t capture_ts_ns) {
    if (finished_) {
        return;
    }
    NotifyDecoderOnce(capture_ts_ns);
}

void SessionRuntime::NoteMalformed(std::uint64_t capture_ts_ns) {
    if (finished_ || malformed_notified_ || decoder_ == nullptr ||
        capture_ts_ns == 0) {
        return;
    }
    malformed_notified_ = true;
    decoder_->NotifyMalformed(capture_ts_ns);
}

void SessionRuntime::EmitBatch(ObservationBatch batch) {
    if (batch.empty() || emission_disabled_) {
        return;
    }
    if (!session_valid_ || decoder_ == nullptr || !decoder_compatible_) {
        emission_disabled_ = true;
        ++rejected_batch_count_;
        return;
    }
    const EmitResult result = emitter_.Emit(binding_, batch.observations);
    if (result.status != EmitStatus::kEmitted) {
        emission_disabled_ = true;
        ++rejected_batch_count_;
    }
}

void SessionRuntime::HandleReassembly(ReassemblyOutput output) {
    if (decoder_ == nullptr || emission_disabled_) {
        return;
    }
    for (auto& chunk : output.chunks) {
        ++decoder_feed_count_;
        EmitBatch(decoder_->Feed(chunk.direction, chunk.bytes,
                                 chunk.capture_ts_ns));
        if (emission_disabled_) {
            return;
        }
    }
    if (output.capture_loss_new) {
        // Emit every complete chunk preceding the unresolved gap before the
        // decoder receives capture-loss notification.
        NotifyDecoderOnce(output.capture_loss_ts_ns);
    }
}

void SessionRuntime::Feed(const TcpPacket& packet,
                          std::span<const std::uint8_t> payload) {
    if (finished_ || decoder_ == nullptr) {
        return;
    }
    HandleReassembly(reassembler_.Feed(tuple_, packet, payload));
}

void SessionRuntime::Finish(std::uint64_t capture_ts_ns) {
    if (finished_) {
        return;
    }
    finished_ = true;
    if (decoder_ == nullptr) {
        return;
    }
    HandleReassembly(reassembler_.Finish(tuple_, capture_ts_ns));
    EmitBatch(decoder_->Finish(capture_ts_ns));
}

} // namespace xbits::db
