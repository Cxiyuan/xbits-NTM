#include <cstdint>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "analyzer/session_runtime.h"
#include "common/session.h"

namespace {

using namespace xbits::db;

int failures = 0;

void Expect(bool condition, std::string_view message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << "\n";
    }
}

std::span<const std::uint8_t> Bytes(std::string_view text) {
    return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};
}

Observation FakeObservation(RecordKind kind, std::uint64_t timestamp) {
    Observation observation;
    observation.protocol = Protocol::kRedis;
    observation.record_kind = kind;
    observation.capture_ts_ns = timestamp;
    observation.analyzer_component = "xbits/db/redis";
    observation.analyzer_version = "test-1";
    return observation;
}

class FakeDecoder final : public Decoder {
public:
    FakeDecoder(std::string* received,
                std::vector<std::uint64_t>* loss_events,
                bool invalid_feed = false,
                bool emit_feed = true,
                std::vector<std::string>* event_order = nullptr)
        : received_(received),
          loss_events_(loss_events),
          invalid_feed_(invalid_feed),
          emit_feed_(emit_feed),
          event_order_(event_order) {}

    std::string_view protocol_name() const noexcept override { return "redis"; }
    std::string_view analyzer_version() const noexcept override { return "test-1"; }

    ObservationBatch Feed(Direction, std::span<const std::uint8_t> bytes,
                          std::uint64_t capture_ts_ns) override {
        if (event_order_ != nullptr) {
            event_order_->push_back("feed");
        }
        ++feed_calls_;
        received_->append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (!emit_feed_) {
            return {};
        }
        Observation observation = FakeObservation(RecordKind::kCommand,
                                                  capture_ts_ns);
        const std::uint64_t index = invalid_feed_ ? 0 : feed_calls_;
        observation.pipeline_index = index;
        observation.fields = {
            FieldCell::PresentUint("redis.pipeline_index", index),
            FieldCell::PresentString("redis.command", "GET"),
        };
        FinalizeObservation(observation);
        ObservationBatch batch;
        batch.observations.push_back(std::move(observation));
        return batch;
    }

    void NotifyCaptureLoss(std::uint64_t capture_ts_ns) override {
        if (event_order_ != nullptr) {
            event_order_->push_back("loss");
        }
        loss_events_->push_back(capture_ts_ns);
    }

    ObservationBatch Finish(std::uint64_t capture_ts_ns) override {
        if (event_order_ != nullptr) {
            event_order_->push_back("finish");
        }
        ++finish_calls_;
        if (loss_events_->empty()) {
            return {};
        }
        Observation observation = FakeObservation(RecordKind::kSession,
                                                  capture_ts_ns);
        observation.visibility = Visibility::kCaptureLoss;
        observation.fields = {
            FieldCell::PresentString("redis.connection_outcome", "incomplete",
                                     WitnessType::kDerivedProtocolState),
            FieldCell::NotObserved("redis.auth_mechanism",
                                   ReasonCode::kCaptureLoss),
        };
        FinalizeObservation(observation);
        ObservationBatch batch;
        batch.observations.push_back(std::move(observation));
        return batch;
    }

    int finish_calls() const noexcept { return finish_calls_; }

private:
    std::string* received_;
    std::vector<std::uint64_t>* loss_events_;
    bool invalid_feed_ = false;
    bool emit_feed_ = true;
    std::vector<std::string>* event_order_ = nullptr;
    int feed_calls_ = 0;
    int finish_calls_ = 0;
};

SessionBinding Binding() {
    return BuildUidSession("engine-1", "scope-1", "xbits/db/redis",
                           "test-1", "C1234567890abcdef", 100)
        .binding;
}

void TestReassemblyReorderAndAtomicEmission() {
    std::string received;
    std::vector<std::uint64_t> loss;
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    FakeDecoder* decoder_view = nullptr;
    {
        auto decoder = std::make_unique<FakeDecoder>(&received, &loss);
        decoder_view = decoder.get();
        SessionRuntime runtime(
            Binding(),
            FourTuple{"tcp", "10.0.0.1", 50000, "10.0.0.2", 6379},
            std::move(decoder), emitter);

        runtime.Feed(TcpPacket{Direction::kClientToServer, 100, true, false,
                               false, false, 100},
                     {});
        runtime.Feed(TcpPacket{Direction::kClientToServer, 105, false, false,
                               false, false, 101},
                     Bytes("EF"));
        Expect(loss.empty(),
               "reordered segment notified capture loss before resolution");
        Expect(records.empty(), "out-of-order gap emitted a partial record");

        runtime.Feed(TcpPacket{Direction::kClientToServer, 101, false, false,
                               false, false, 102},
                     Bytes("ABCD"));
        Expect(received == "ABCDEF", "gap fill did not reassemble causally");
        Expect(records.size() == 1, "complete reassembled chunk was not emitted");
        Expect(loss.empty(), "resolved reorder reported capture loss");

        runtime.Feed(TcpPacket{Direction::kClientToServer, 101, false, false,
                               false, false, 103},
                     Bytes("ABCD"));
        runtime.Feed(TcpPacket{Direction::kClientToServer, 104, false, false,
                               false, false, 104},
                     Bytes("DEFG"));
        Expect(received == "ABCDEFG", "retransmit/overlap was not deduplicated");
        Expect(records.size() == 2, "post-overlap suffix was not emitted once");
        Expect(runtime.FeedCount() == 2, "decoder saw duplicate chunks");
        Expect(loss.empty(), "reorder after retransmission reported loss");

        runtime.Finish(110);
        runtime.Finish(111);
        Expect(decoder_view->finish_calls() == 1, "decoder Finish was not idempotent");
        Expect(records.size() == 2,
               "clean reassembly emitted an unexpected fault observation");
        Expect(loss.empty(), "clean Finish produced capture loss");
        Expect(runtime.RejectedBatchCount() == 0,
               "valid reassembled batches were rejected");
    }
}

void TestUnresolvedReassemblyCaptureLoss() {
    std::string received;
    std::vector<std::uint64_t> loss;
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    SessionRuntime runtime(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50007, "10.0.0.2", 6379},
        std::make_unique<FakeDecoder>(&received, &loss), emitter);
    runtime.Feed(TcpPacket{Direction::kClientToServer, 100, true, false,
                           false, false, 100},
                 {});
    runtime.Feed(TcpPacket{Direction::kClientToServer, 105, false, false,
                           false, false, 101},
                 Bytes("EF"));
    Expect(loss.empty() && records.empty(),
           "unfinished gap emitted before Finish confirmed loss");
    runtime.Finish(110);
    Expect(loss == std::vector<std::uint64_t>{101},
           "unresolved gap did not notify decoder once before Finish");
    Expect(records.size() == 1 &&
               records.back().find("\"value\":\"incomplete\"") !=
                   std::string::npos,
           "unresolved gap did not finish with incomplete outcome");
    Expect(received.empty(), "bytes across an unresolved gap were delivered");
}

void TestExternalTruncationNotification() {
    std::string received;
    std::vector<std::uint64_t> loss;
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    SessionRuntime runtime(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50001, "10.0.0.2", 6379},
        std::make_unique<FakeDecoder>(&received, &loss), emitter);
    runtime.NoteCaptureLoss(150);
    runtime.NoteCaptureLoss(151);
    runtime.Feed(TcpPacket{Direction::kClientToServer, 10, false, false,
                           false, false, 152},
                 Bytes("GET"));
    runtime.Finish(160);
    Expect(loss == std::vector<std::uint64_t>{150},
           "external truncation notification was not once-only");
    Expect(records.size() == 2 &&
               records.back().find("\"value\":\"incomplete\"") !=
                   std::string::npos,
           "external truncation did not produce a faulted finish");
    runtime.NoteCaptureLoss(170);
    Expect(loss == std::vector<std::uint64_t>{150},
           "post-Finish capture loss reached the decoder");
}

void TestCompletePrefixPrecedesCaptureLossNotification() {
    std::string received;
    std::vector<std::uint64_t> loss;
    std::vector<std::string> events;
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    SessionRuntime runtime(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50008, "10.0.0.2", 6379},
        std::make_unique<FakeDecoder>(&received, &loss, false, true, &events),
        emitter);

    // SessionAnalyzer feeds the captured TCP prefix before reporting the
    // missing tail, then finishes after the loss notification.
    runtime.Feed(TcpPacket{Direction::kClientToServer, 10, false, false,
                           false, false, 150},
                 Bytes("GET"));
    runtime.NoteCaptureLoss(151);
    runtime.NoteCaptureLoss(152);
    runtime.Finish(160);

    Expect(events == std::vector<std::string>{"feed", "loss", "finish"},
           "complete prefix was not delivered before capture-loss notification");
    Expect(records.size() == 2,
           "prefix command plus faulted finish were not emitted");
    Expect(records.front().find("\"redis.command\"") != std::string::npos,
           "complete prefix command was lost before capture-loss finish");
    Expect(records.back().find("\"value\":\"incomplete\"") !=
               std::string::npos,
           "capture-loss finish did not emit incomplete outcome");
}

void TestMissingDecoderAndInvalidBatch() {
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    SessionRuntime missing_decoder(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50002, "10.0.0.2", 6379},
        nullptr, emitter);
    missing_decoder.Feed(
        TcpPacket{Direction::kClientToServer, 10, false, false, false, false, 200},
        Bytes("GET"));
    missing_decoder.Finish(201);
    Expect(!missing_decoder.HasDecoder() && records.empty(),
           "missing decoder produced output");

    std::string received;
    std::vector<std::uint64_t> loss;
    SessionRuntime invalid_batch(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50003, "10.0.0.2", 6379},
        std::make_unique<FakeDecoder>(&received, &loss, true, true), emitter);
    invalid_batch.Feed(
        TcpPacket{Direction::kClientToServer, 10, false, false, false, false, 210},
        Bytes("GET"));
    Expect(records.empty() && invalid_batch.RejectedBatchCount() == 1,
           "invalid decoder batch was not rejected atomically");
    invalid_batch.Feed(
        TcpPacket{Direction::kClientToServer, 13, false, false, false, false, 211},
        Bytes("X"));
    Expect(received == "GET" && invalid_batch.RejectedBatchCount() == 1,
           "emission continued after a rejected decoder batch");
}

void TestEmptyBatchDoesNotWrite() {
    std::string received;
    std::vector<std::uint64_t> loss;
    std::vector<std::string> records;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        records.emplace_back(record);
        return true;
    });
    SessionRuntime runtime(
        Binding(),
        FourTuple{"tcp", "10.0.0.1", 50004, "10.0.0.2", 6379},
        std::make_unique<FakeDecoder>(&received, &loss, false, false), emitter);
    runtime.Feed(
        TcpPacket{Direction::kClientToServer, 10, false, false, false, false, 220},
        Bytes("GET"));
    runtime.Finish(221);
    Expect(records.empty() && runtime.RejectedBatchCount() == 0,
           "empty decoder batches were treated as writes or failures");
}

} // namespace

int main() {
    TestReassemblyReorderAndAtomicEmission();
    TestUnresolvedReassemblyCaptureLoss();
    TestExternalTruncationNotification();
    TestCompletePrefixPrecedesCaptureLossNotification();
    TestMissingDecoderAndInvalidBatch();
    TestEmptyBatchDoesNotWrite();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
