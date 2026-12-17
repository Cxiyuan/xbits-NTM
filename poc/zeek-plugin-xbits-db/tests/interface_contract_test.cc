#include <cstdint>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "analyzer/decoder.h"
#include "analyzer/registry.h"
#include "common/observation.h"
#include "common/session.h"
#include "log/emitter.h"

namespace {

using namespace xbits::db;

class DummyDecoder final : public Decoder {
public:
    std::string_view protocol_name() const noexcept override { return "postgresql"; }
    std::string_view analyzer_version() const noexcept override { return "test-1"; }
    ObservationBatch Feed(Direction, std::span<const std::uint8_t>, std::uint64_t) override {
        return {};
    }
    void NotifyCaptureLoss(std::uint64_t) override {}
    void NotifyMalformed(std::uint64_t) override {}
    ObservationBatch Finish(std::uint64_t) override { return {}; }
};

bool Check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << "\n";
    }
    return condition;
}

} // namespace

int main() {
    bool ok = true;

    const auto present = FieldCell::PresentString(
        "postgresql.protocol_version", "3.0", WitnessType::kWireField, "startup/protocol");
    ok &= Check(present.state == FieldState::kPresent, "present state mismatch");
    ok &= Check(std::get<std::string>(*present.value) == "3.0", "present value mismatch");

    const auto unknown = FieldCell::NotObserved(
        "postgresql.auth_mechanism", ReasonCode::kFieldEnumUnknown);
    ok &= Check(unknown.state == FieldState::kNotObserved, "not-observed state mismatch");
    ok &= Check(unknown.reason_code == ReasonCode::kFieldEnumUnknown, "reason mismatch");
    ok &= Check(IsParseBlindReason(ReasonCode::kFieldDecodeUnsupported),
                "decode-unsupported must be parse blind");
    ok &= Check(!IsParseBlindReason(ReasonCode::kEncryptedContent),
                "encrypted content must not be parse blind");
    ok &= Check(ReasonPrecedence(ReasonCode::kCaptureLoss) <
                    ReasonPrecedence(ReasonCode::kReassemblyIncomplete),
                "capture loss must precede reassembly incomplete");

    Observation observation;
    observation.protocol = Protocol::kPostgresql;
    observation.record_kind = RecordKind::kStatement;
    observation.capture_ts_ns = 123;
    observation.analyzer_component = "xbits/db/postgresql";
    observation.analyzer_version = "test-1";
    observation.fields.push_back(
        FieldCell::PresentUint("postgresql.statement_index", 1));
    observation.statement_index = 1;
    const auto session = BuildUidSession("engine-1",
                                         "scope-1",
                                         "xbits/db/postgresql",
                                         "test-1",
                                         "C123",
                                         123);
    ok &= Check(session.ok(), "session key build failed");
    observation.db_session = session.binding;
    FinalizeObservation(observation);
    const auto issues = ValidateObservation(observation);
    ok &= Check(issues.empty(), "valid observation rejected");

    const auto derived = ComputeRecordReasonCodes(observation);
    ok &= Check(derived.empty(), "present-only observation must have no health reasons");

    auto& registry = DecoderRegistry::Instance();
    ok &= Check(registry.Register(Protocol::kPostgresql,
                                  "xbits/db/postgresql",
                                  [] { return std::make_unique<DummyDecoder>(); }),
                "decoder registration failed");
    ok &= Check(!registry.Register(Protocol::kPostgresql,
                                   "xbits/db/postgresql",
                                   [] { return std::make_unique<DummyDecoder>(); }),
                "duplicate decoder registration accepted");
    const auto decoder = registry.Create(Protocol::kPostgresql);
    ok &= Check(decoder != nullptr, "registered decoder was not created");
    if (decoder != nullptr) {
        const std::vector<std::uint8_t> bytes{1, 2, 3};
        ok &= Check(decoder->Feed(Direction::kClientToServer, bytes, 123).empty(),
                    "dummy decoder returned records");
    }

    ok &= Check(ValidateSessionBinding(session.binding).empty(),
                "valid session rejected");

    return ok ? 0 : 1;
}
