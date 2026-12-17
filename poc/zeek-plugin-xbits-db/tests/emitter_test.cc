#include <algorithm>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/field_catalog.h"
#include "common/observation.h"
#include "common/session.h"
#include "common/sha256.h"
#include "log/emitter.h"

namespace {

using namespace xbits::db;

int failures = 0;

void Expect(bool condition, std::string_view message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << "\n";
    }
}

SessionBinding Binding(Protocol protocol, std::string_view version = "test-1") {
    const auto built = BuildUidSession(
        "engine-1", "scope-1", std::string(AnalyzerComponent(protocol)),
        std::string(version),
        "C1234567890abcdef", 123);
    return built.binding;
}

Observation Base(Protocol protocol, RecordKind kind, const SessionBinding& binding) {
    Observation observation;
    observation.protocol = protocol;
    observation.record_kind = kind;
    observation.capture_ts_ns = 123;
    observation.analyzer_component = binding.analyzer_component;
    observation.analyzer_version = binding.analyzer_version;
    observation.db_session = binding;
    return observation;
}

Observation RedisSession(const SessionBinding& binding) {
    auto observation = Base(Protocol::kRedis, RecordKind::kSession, binding);
    observation.fields.push_back(FieldCell::PresentString(
        "redis.connection_outcome", "ok", WitnessType::kDerivedProtocolState));
    FinalizeObservation(observation);
    return observation;
}

Observation RedisCommand(const SessionBinding& binding, std::uint64_t index) {
    auto observation = Base(Protocol::kRedis, RecordKind::kCommand, binding);
    observation.pipeline_index = index;
    observation.fields.push_back(
        FieldCell::PresentUint("redis.pipeline_index", index));
    observation.fields.push_back(FieldCell::PresentString(
        "redis.command", "GET", WitnessType::kWireField));
    FinalizeObservation(observation);
    return observation;
}

Observation RedisResult(const SessionBinding& binding, std::uint64_t index) {
    auto observation = Base(Protocol::kRedis, RecordKind::kResultSet, binding);
    observation.pipeline_index = index;
    observation.fields.push_back(
        FieldCell::PresentUint("redis.pipeline_index", index));
    observation.fields.push_back(FieldCell::PresentString(
        "redis.reply_type", "bulk", WitnessType::kWireField));
    FinalizeObservation(observation);
    return observation;
}

void TestCatalog() {
    Expect(CatalogFields().size() == 130, "catalog must contain 130 fields");
    Expect(kCatalogSourceSha256 ==
               "648e95fcaee8f87cff216ab12b8162a1a9d710db31afc1a15473008fe719f27d",
           "catalog source SHA-256 mismatch");
    struct Expected {
        Protocol protocol;
        std::size_t fields;
        std::size_t must;
    };
    constexpr Expected kExpected[] = {
        {Protocol::kPostgresql, 27, 17},
        {Protocol::kRedis, 21, 16},
        {Protocol::kMysql, 26, 20},
        {Protocol::kMssql, 30, 20},
        {Protocol::kOracle, 26, 17},
    };
    for (const auto& expected : kExpected) {
        Expect(CatalogFieldCount(expected.protocol) == expected.fields,
               "per-protocol field count mismatch");
        Expect(CatalogMustFieldCount(expected.protocol) == expected.must,
               "per-protocol must count mismatch");
    }

    const auto* auth = FindCatalogField(Protocol::kOracle,
                                        "oracle.auth_mechanism");
    Expect(auth != nullptr && CatalogEnumValues(*auth).size() == 7,
           "oracle.auth_mechanism enum must be closed at seven values");
    const auto* command_code = FindCatalogField(Protocol::kOracle,
                                                "oracle.command_code");
    Expect(command_code != nullptr && !command_code->pre_encryption_preserved,
           "oracle.command_code must not be pre-encryption preserved");
    for (const auto name : {"oracle.native_encryption", "oracle.tls_negotiated",
                            "oracle.service_name", "oracle.sid",
                            "oracle.username", "oracle.client_program",
                            "oracle.client_machine", "oracle.terminal"}) {
        const auto* field = FindCatalogField(Protocol::kOracle, name);
        Expect(field != nullptr && field->pre_encryption_preserved,
               "missing oracle pre-encryption whitelist field");
    }
    for (const auto name : {"mssql.rpc_proc_name", "mssql.rpc_proc_name_sha256"}) {
        const auto* field = FindCatalogField(Protocol::kMssql, name);
        const auto values = field == nullptr ? std::span<const std::string_view>{}
                                             : CatalogPredicateValues(*field);
        Expect(field != nullptr && field->predicate_op == PredicateOp::kIn &&
                   values.size() == 1 && values.front() == "rpc",
               "RPC fields must be applicable only to tds_packet_type=rpc");
    }
    const auto* severity = FindCatalogField(Protocol::kMssql,
                                            "mssql.error_severity");
    Expect(severity != nullptr && severity->minimum == 0 &&
               severity->maximum == 25,
           "mssql.error_severity range mismatch");
}

void TestCatalogValidation() {
    const auto binding = Binding(Protocol::kRedis);
    auto valid = RedisSession(binding);
    Expect(ValidateObservation(valid).empty(), "valid redis session rejected");

    auto wrong_witness = valid;
    wrong_witness.fields[0] = FieldCell::PresentString(
        "redis.connection_outcome", "ok", WitnessType::kWireField);
    FinalizeObservation(wrong_witness);
    Expect(!ValidateObservation(wrong_witness).empty(),
           "wrong catalog witness type accepted");

    auto encrypted = Base(Protocol::kRedis, RecordKind::kSession, binding);
    encrypted.fields.push_back(FieldCell::PresentString(
        "redis.connection_outcome", "encrypted",
        WitnessType::kDerivedProtocolState));
    encrypted.fields.push_back(FieldCell::PresentBool(
        "redis.tls_detected", true, WitnessType::kDerivedProtocolState));
    FinalizeObservation(encrypted);
    Expect(ValidateObservation(encrypted).empty(),
           "whitelisted field in encrypted session rejected");

    auto leaked = encrypted;
    leaked.fields.push_back(FieldCell::PresentString(
        "redis.key_sha256", std::string(64, 'a'), WitnessType::kHashOnly));
    FinalizeObservation(leaked);
    Expect(!ValidateObservation(leaked).empty(),
           "non-whitelisted present field in encrypted session accepted");

    auto bad_range = Base(Protocol::kMssql, RecordKind::kSession, binding);
    bad_range.protocol = Protocol::kMssql;
    bad_range.analyzer_component = "xbits/db/mssql";
    bad_range.db_session = Binding(Protocol::kMssql);
    bad_range.analyzer_version = bad_range.db_session->analyzer_version;
    bad_range.fields.push_back(FieldCell::PresentUint(
        "mssql.error_severity", 26, WitnessType::kWireField));
    FinalizeObservation(bad_range);
    Expect(!ValidateObservation(bad_range).empty(),
           "out-of-range mssql.error_severity accepted");

    auto enum_unknown = Base(Protocol::kOracle, RecordKind::kSession,
                             Binding(Protocol::kOracle));
    enum_unknown.fields.push_back(FieldCell::NotObserved(
        "oracle.auth_mechanism", ReasonCode::kFieldEnumUnknown,
        WitnessType::kWireField));
    FinalizeObservation(enum_unknown);
    Expect(ValidateObservation(enum_unknown).empty(),
           "oracle closed-enum unknown state rejected");
    enum_unknown.fields[0] = FieldCell::PresentString(
        "oracle.auth_mechanism", "magic", WitnessType::kWireField);
    FinalizeObservation(enum_unknown);
    Expect(!ValidateObservation(enum_unknown).empty(),
           "unlisted oracle.auth_mechanism accepted");
}

void TestHashRelationsAndPredicates() {
    const auto binding = Binding(Protocol::kPostgresql);
    auto observation = Base(Protocol::kPostgresql, RecordKind::kStatement, binding);
    observation.statement_index = 1;
    observation.fields.push_back(
        FieldCell::PresentUint("postgresql.statement_index", 1));
    observation.fields.push_back(FieldCell::PresentString(
        "postgresql.sql_template", "SELECT ?",
        WitnessType::kDerivedProtocolState, std::nullopt, "sql-template-v1"));
    observation.fields.push_back(FieldCell::PresentString(
        "postgresql.sql_sha256",
        "61d6c6c0a0a0d1c9f4e95c9a9b8c6a9b5d5b9cb9e1d8b0e9e3a1b2c3d4e5f607",
        WitnessType::kHashOnly, std::nullopt, "sql-template-v1"));
    FinalizeObservation(observation);
    Expect(!ValidateObservation(observation).empty(),
           "sql-template-v1 hash mismatch accepted");
    const std::string digest = Sha256Hex("SELECT ?");
    observation.fields[2] = FieldCell::PresentString(
        "postgresql.sql_sha256", digest, WitnessType::kHashOnly,
        std::nullopt, "sql-template-v1");
    FinalizeObservation(observation);
    Expect(ValidateObservation(observation).empty(),
           "matching sql-template-v1 hash rejected");

    const auto mssql_binding = Binding(Protocol::kMssql);
    auto predicate = Base(Protocol::kMssql, RecordKind::kStatement, mssql_binding);
    predicate.statement_index = 1;
    predicate.fields.push_back(
        FieldCell::PresentUint("mssql.statement_index", 1));
    predicate.fields.push_back(FieldCell::PresentString(
        "mssql.tds_packet_type", "sql_batch", WitnessType::kWireField));
    predicate.fields.push_back(FieldCell::NotApplicable(
        "mssql.rpc_proc_name", WitnessType::kWireField));
    predicate.fields.push_back(FieldCell::NotApplicable(
        "mssql.rpc_proc_name_sha256", WitnessType::kHashOnly));
    FinalizeObservation(predicate);
    Expect(ValidateObservation(predicate).empty(),
           "not_applicable RPC fields under SQL batch rejected");

    predicate.fields[2] = FieldCell::PresentString(
        "mssql.rpc_proc_name", "dbo.sp_x", WitnessType::kWireField);
    FinalizeObservation(predicate);
    Expect(!ValidateObservation(predicate).empty(),
           "RPC proc name under SQL batch accepted");

    auto reserved = Base(Protocol::kMssql, RecordKind::kSession, mssql_binding);
    reserved.fields.push_back(FieldCell::PresentString(
        "mssql.tds_packet_type", "rpc_batch", WitnessType::kWireField));
    FinalizeObservation(reserved);
    Expect(!ValidateObservation(reserved).empty(),
           "reserved ambiguous 0x0F enum value accepted as present");
}

std::vector<FieldCell> MssqlErrorCells(std::string_view phase) {
    return {
        FieldCell::PresentUint("mssql.error_number", 18456,
                               WitnessType::kWireField),
        FieldCell::PresentString("mssql.error_message_sha256",
                                 std::string(64, 'a'), WitnessType::kHashOnly,
                                 std::nullopt, "error-message-v1"),
        FieldCell::PresentString("mssql.error_phase", std::string(phase),
                                 WitnessType::kDerivedProtocolState),
        FieldCell::PresentUint("mssql.error_severity", 14,
                               WitnessType::kWireField),
        FieldCell::PresentUint("mssql.error_state", 1,
                               WitnessType::kWireField),
        FieldCell::PresentUint("mssql.error_line", 1,
                               WitnessType::kWireField),
    };
}

void TestMssqlErrorOwnership() {
    const auto binding = Binding(Protocol::kMssql);
    auto auth = Base(Protocol::kMssql, RecordKind::kSession, binding);
    auth.fields = MssqlErrorCells("auth");
    FinalizeObservation(auth);
    Expect(ValidateObservation(auth).empty(),
           "auth-owned TDS error rejected");

    auto misplaced = Base(Protocol::kMssql, RecordKind::kStatement, binding);
    misplaced.statement_index = 1;
    misplaced.fields.push_back(
        FieldCell::PresentUint("mssql.statement_index", 1));
    const auto errors = MssqlErrorCells("auth");
    misplaced.fields.insert(misplaced.fields.end(), errors.begin(), errors.end());
    FinalizeObservation(misplaced);
    Expect(!ValidateObservation(misplaced).empty(),
           "auth-owned TDS error on statement record accepted");

    auto result = Base(Protocol::kMssql, RecordKind::kResultSet, binding);
    result.statement_index = 1;
    result.resultset_index = 1;
    result.fields.push_back(
        FieldCell::PresentUint("mssql.statement_index", 1));
    result.fields.push_back(
        FieldCell::PresentUint("mssql.resultset_index", 1));
    const auto statement_errors = MssqlErrorCells("statement");
    result.fields.insert(result.fields.end(), statement_errors.begin(),
                         statement_errors.end());
    FinalizeObservation(result);
    Expect(ValidateObservation(result).empty(),
           "resultset-owned TDS error rejected");

    auto missing_owner_index = result;
    missing_owner_index.fields.erase(
        std::remove_if(missing_owner_index.fields.begin(),
                       missing_owner_index.fields.end(), [](const auto& cell) {
                           return cell.canonical_name == "mssql.resultset_index";
                       }),
        missing_owner_index.fields.end());
    missing_owner_index.resultset_index.reset();
    FinalizeObservation(missing_owner_index);
    Expect(!ValidateObservation(missing_owner_index).empty(),
           "resultset TDS error without resultset_index accepted");

    auto incomplete_error = auth;
    incomplete_error.fields.pop_back();
    FinalizeObservation(incomplete_error);
    Expect(!ValidateObservation(incomplete_error).empty(),
           "TDS ERROR token missing severity/state/line accepted");
}

void TestFaultAndOutcome() {
    const auto binding = Binding(Protocol::kRedis);
    auto faulted = Base(Protocol::kRedis, RecordKind::kSession, binding);
    faulted.visibility = Visibility::kCaptureLoss;
    faulted.fields.push_back(FieldCell::PresentString(
        "redis.connection_outcome", "incomplete",
        WitnessType::kDerivedProtocolState));
    faulted.fields.push_back(FieldCell::NotObserved(
        "redis.auth_mechanism", ReasonCode::kCaptureLoss,
        WitnessType::kWireField));
    FinalizeObservation(faulted);
    Expect(ValidateObservation(faulted).empty(),
           "faulted incomplete session rejected");

    auto encrypted_fault = faulted;
    encrypted_fault.fields[0] = FieldCell::PresentString(
        "redis.connection_outcome", "encrypted",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(encrypted_fault);
    Expect(!ValidateObservation(encrypted_fault).empty(),
           "fault did not outrank encrypted outcome");

    auto missing_outcome = Base(Protocol::kRedis, RecordKind::kSession, binding);
    missing_outcome.fields.push_back(FieldCell::NotObserved(
        "redis.reply_payload_bytes", ReasonCode::kCaptureLoss,
        WitnessType::kCountOnly));
    FinalizeObservation(missing_outcome);
    Expect(!ValidateObservation(missing_outcome).empty(),
           "faulted session without incomplete outcome accepted");
}

void TestEmitterInvalidUtf8Defense() {
    const auto binding = Binding(Protocol::kRedis);
    auto observation = RedisSession(binding);
    observation.fields.push_back(FieldCell::PresentString(
        "redis.username", std::string("bad\xff", 4), WitnessType::kWireField));
    FinalizeObservation(observation);
    const auto serialized = SerializeObservation(observation);
    Expect(serialized.find(std::string("\xff", 1)) == std::string::npos,
           "serializer leaked a raw invalid UTF-8 byte");
    Expect(serialized.find("\\u00ff") != std::string::npos,
           "serializer did not escape an invalid UTF-8 byte");
}

void TestEmitterAtomicBatch() {
    const auto binding = Binding(Protocol::kRedis);
    std::vector<std::string> written;
    ValidatingJsonEmitter emitter([&](Protocol, std::string_view record) {
        written.emplace_back(record);
        return true;
    });

    const std::vector<Observation> valid{
        RedisSession(binding),
        RedisCommand(binding, 1),
    };
    auto result = emitter.Emit(binding, valid);
    Expect(result.status == EmitStatus::kEmitted && result.emitted_count == 2,
           "valid batch was not emitted atomically");
    Expect(written.size() == 2, "valid batch sink count mismatch");
    if (!written.empty()) {
        Expect(written[0].find("\"schema\":\"xbits.db-observation/v1\"") !=
                   std::string::npos,
               "serialized record missing observation schema");
        Expect(written[0].find("\"contains_raw_payload\":false") !=
                   std::string::npos,
               "serialized record did not bind safe security block");
    }

    const auto deterministic_first = SerializeObservation(valid[0]);
    const auto deterministic_second = SerializeObservation(valid[0]);
    Expect(deterministic_first == deterministic_second,
           "observation serialization is not deterministic");
    Expect(deterministic_first.find("\"db_session\":{\"schema\":") !=
               std::string::npos,
           "serialized record missing bound db_session");

    written.clear();
    const std::vector<Observation> redis_results{
        RedisResult(binding, 1),
        RedisResult(binding, 2),
    };
    result = emitter.Emit(binding, redis_results);
    Expect(result.status == EmitStatus::kEmitted &&
               result.emitted_count == 2,
           "distinct Redis result-set pipeline slots collided");
    Expect(written.size() == 2,
           "Redis result-set batch sink count mismatch");

    written.clear();
    const std::vector<Observation> duplicate_redis_results{
        RedisResult(binding, 3),
        RedisResult(binding, 3),
    };
    result = emitter.Emit(binding, duplicate_redis_results);
    Expect(result.status == EmitStatus::kRejectedDuplicateRecord,
           "duplicate Redis result-set pipeline slot accepted");
    Expect(written.empty(),
           "duplicate Redis result-set batch wrote a partial record");

    written.clear();
    result = emitter.Emit(binding, {});
    Expect(result.status == EmitStatus::kEmitted && result.emitted_count == 0 &&
               result.rejected_count == 0,
           "empty batch status mismatch");
    Expect(written.empty(), "empty batch invoked the sink");

    written.clear();
    std::vector<Observation> invalid = valid;
    invalid[1].fields[0] = FieldCell::PresentUint("redis.pipeline_index", 0);
    invalid[1].pipeline_index = 0;
    FinalizeObservation(invalid[1]);
    result = emitter.Emit(binding, invalid);
    Expect(result.status == EmitStatus::kRejectedInvalidObservation,
           "invalid batch status mismatch");
    Expect(written.empty(), "invalid batch wrote a partial record");

    std::vector<Observation> duplicates{
        RedisCommand(binding, 1),
        RedisCommand(binding, 1),
    };
    result = emitter.Emit(binding, duplicates);
    Expect(result.status == EmitStatus::kRejectedDuplicateRecord,
           "duplicate record key accepted");
    Expect(written.empty(), "duplicate batch wrote a partial record");

    int calls = 0;
    ValidatingJsonEmitter failing([&](Protocol, std::string_view) {
        return ++calls <= 1;
    });
    result = failing.Emit(binding, valid);
    Expect(result.status == EmitStatus::kSinkFailure &&
               result.emitted_count == 1 && result.rejected_count == 1,
           "sink failure accounting mismatch");

    Observation mismatch = RedisCommand(binding, 2);
    auto other = binding;
    other.engine_id = "engine-2";
    mismatch.db_session = other;
    std::vector<Observation> mismatched{mismatch};
    result = emitter.Emit(binding, mismatched);
    Expect(result.status == EmitStatus::kRejectedInvalidSession,
           "observation with a different session binding accepted");
}

} // namespace

int main() {
    TestCatalog();
    TestCatalogValidation();
    TestHashRelationsAndPredicates();
    TestMssqlErrorOwnership();
    TestFaultAndOutcome();
    TestEmitterAtomicBatch();
    TestEmitterInvalidUtf8Defense();
    return failures == 0 ? 0 : 1;
}
