#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "common/algorithms.h"
#include "common/observation.h"
#include "common/session.h"
#include "common/sha256.h"
#include "common/unicode.h"
#include "transport/tcp_causal_reassembler.h"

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

std::string Text(std::span<const std::uint8_t> bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

SessionBinding BindingFor(Protocol protocol) {
    return BuildUidSession("engine-1",
                           "scope-1",
                           std::string(AnalyzerComponent(protocol)),
                           "test-1",
                           "C1234567890abcdef",
                           123)
        .binding;
}

Observation MakeObservation(Protocol protocol, RecordKind record_kind) {
    Observation observation;
    observation.protocol = protocol;
    observation.record_kind = record_kind;
    observation.capture_ts_ns = 123;
    observation.analyzer_component = std::string(AnalyzerComponent(protocol));
    observation.analyzer_version = "test-1";
    observation.db_session = BindingFor(protocol);
    return observation;
}

bool HasIssue(const Observation& observation, std::string_view fragment) {
    for (const auto& issue : ValidateObservation(observation)) {
        if (issue.message.find(fragment) != std::string::npos) {
            return true;
        }
    }
    return false;
}

void TestSha256() {
    Expect(Sha256Hex("abc") ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
           "SHA-256 abc vector");
    Expect(Sha256Hex(std::string_view{}) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256 empty vector");
}

void TestUnicode() {
    std::u32string decoded;
    Expect(DecodeUtf8("sp_\xc3\xbc", &decoded), "valid UTF-8 rejected");
    Expect(decoded == U"sp_ü", "UTF-8 decode mismatch");
    Expect(!DecodeUtf8("\xff", &decoded), "invalid UTF-8 accepted");
    Expect(!DecodeUtf8("\xc0\x80", &decoded), "overlong UTF-8 accepted");
    Expect(!DecodeUtf8("\xed\xa0\x80", &decoded), "UTF-8 surrogate accepted");

    const std::vector<std::uint8_t> pair{0x3d, 0xd8, 0x00, 0xde};
    std::string utf8;
    Expect(Utf16LeToUtf8(pair, &utf8), "UTF-16LE surrogate pair rejected");
    Expect(utf8 == "\xf0\x9f\x98\x80", "UTF-16LE surrogate pair mismatch");
    const std::vector<std::uint8_t> odd{0x41, 0x00, 0xff};
    Expect(!Utf16LeToUtf8(odd, &utf8), "odd UTF-16LE accepted");
    const std::vector<std::uint8_t> lone{0x3d, 0xd8};
    Expect(!Utf16LeToUtf8(lone, &utf8), "lone UTF-16LE surrogate accepted");
}

void TestSqlTemplate() {
    const auto one = NormalizeSqlTemplate(
        "SELECT * FROM users WHERE id = 42 AND name = 'alice' AND flag = x'deadbeef'");
    Expect(one.status == AlgorithmStatus::kOk, "sql-1 status");
    Expect(one.sql_template ==
               "SELECT * FROM users WHERE id = ? AND name = ? AND flag = ?",
           "sql-1 template");
    Expect(one.sha256 ==
               "4441a08254cfa81cb8c9cd38aac02ca3e7d33f2b8348b04c41b832ae861c9895",
           "sql-1 hash");

    const auto two = NormalizeSqlTemplate(
        "select  N'Bob' , 3.14e-2 , 0x1F from t /* c */ where a=1 -- tail\n;");
    Expect(two.sql_template == "select ? , ? , ? from t where a=?",
           "sql-2 template");
    Expect(two.sha256 ==
               "ec2a434e41291736b4479119bf90aa3d7d29c723244c45483888d3553930264c",
           "sql-2 hash");

    const auto three = NormalizeSqlTemplate(
        "SELECT $$hello 'x'$$, $tag$body$tag$, \"col\" FROM t;");
    Expect(three.sql_template == "SELECT ?, ?, ? FROM t", "sql-3 template");
    Expect(three.sha256 ==
               "b1f1385630b68233093109961abeb18ed981e50cce5fcb93982d5fac641009b9",
           "sql-3 hash");

    const auto four = NormalizeSqlTemplate(
        "SELECT E'it\\'s', b'101', X'0A', .5, 1e+3 FROM t;");
    Expect(four.sql_template == "SELECT ?, ?, ?, ?, ? FROM t",
           "sql-4 template");
    Expect(four.sha256 ==
               "33282032a428991af940574f39c3b160000408634a5ef289e04a8f78f16647c5",
           "sql-4 hash");

    const auto five = NormalizeSqlTemplate(
        "SELECT * FROM t WHERE name = '张三' AND n = 100;");
    Expect(five.sql_template == "SELECT * FROM t WHERE name = ? AND n = ?",
           "sql-5 template");
    Expect(five.sha256 ==
               "daa8b81803f9083d01e8fd69358e73ffda6eaff8d9c69ba64bd5b39e62aabdef",
           "sql-5 hash");

    Expect(NormalizeSqlTemplate("SELECT 'unterminated").status ==
               AlgorithmStatus::kMalformedRecord,
           "unterminated SQL");
    Expect(NormalizeSqlTemplate("SELECT 1 /* nested /* x */ */").status ==
               AlgorithmStatus::kMalformedRecord,
           "nested comment");
    Expect(NormalizeSqlTemplate("SELECT 1 # comment").status ==
               AlgorithmStatus::kMalformedRecord,
           "hash comment");
    Expect(NormalizeSqlTemplate("   ;  ").status ==
               AlgorithmStatus::kMalformedRecord,
           "empty SQL");
    std::string nul_sql = "SELECT ";
    nul_sql.push_back('\0');
    nul_sql += " FROM t";
    Expect(NormalizeSqlTemplate(nul_sql).status ==
               AlgorithmStatus::kMalformedRecord,
           "NUL SQL accepted");
    std::string nul_in_quote = "SELECT '";
    nul_in_quote.push_back('\0');
    nul_in_quote += "'";
    Expect(NormalizeSqlTemplate(nul_in_quote).status ==
               AlgorithmStatus::kMalformedRecord,
           "NUL inside quoted SQL literal accepted");
    std::string nul_in_comment = "SELECT 1 /*";
    nul_in_comment.push_back('\0');
    nul_in_comment += "*/";
    Expect(NormalizeSqlTemplate(nul_in_comment).status ==
               AlgorithmStatus::kMalformedRecord,
           "NUL inside SQL block comment accepted");
    std::string nul_at_end = "SELECT 1";
    nul_at_end.push_back('\0');
    Expect(NormalizeSqlTemplate(nul_at_end).status ==
               AlgorithmStatus::kMalformedRecord,
           "trailing NUL SQL accepted");
    std::string surrogate_sql = "SELECT ";
    surrogate_sql += "\xed\xa0\x80";
    surrogate_sql += " FROM t";
    Expect(NormalizeSqlTemplate(surrogate_sql).status ==
               AlgorithmStatus::kMalformedRecord,
           "UTF-8 surrogate SQL accepted");
    Expect(NormalizeSqlTemplate(std::string(4097, 'A')).status ==
               AlgorithmStatus::kDecodeUnsupported,
           "overlong SQL");
    const auto uppercase_hex_prefix = NormalizeSqlTemplate("SELECT 0X1F FROM t");
    Expect(uppercase_hex_prefix.status == AlgorithmStatus::kOk &&
               uppercase_hex_prefix.sql_template == "SELECT 0X1F FROM t",
           "sql-template-v1 must only accept lowercase 0x numeric prefix");
}

void TestProcNameAndHashes() {
    const std::vector<std::uint8_t> proc1{
        0x64, 0x00, 0x62, 0x00, 0x6f, 0x00, 0x2e, 0x00, 0x73, 0x00,
        0x70, 0x00, 0x5f, 0x00, 0x47, 0x00, 0x65, 0x00, 0x74, 0x00,
        0x55, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72, 0x00};
    const auto proc = NormalizeRpcProcNameUtf16Le(proc1);
    Expect(proc.status == AlgorithmStatus::kOk, "proc-1 status");
    Expect(proc.proc_name == "dbo.sp_GetUser", "proc-1 name");
    Expect(proc.sha256 ==
               "28e46086592d18bcbfe96d3ee5dd9d10ef8a86376244877c748ff47ec8628df9",
           "proc-1 hash");

    const std::vector<std::uint8_t> proc2{0x73, 0x00, 0x70, 0x00,
                                          0x5f, 0x00, 0xfc, 0x00};
    const auto umlaut = NormalizeRpcProcNameUtf16Le(proc2);
    Expect(umlaut.proc_name == "sp_ü", "proc-2 name");
    Expect(umlaut.sha256 ==
               "5f1e6d70e1ada6fbc1163373d5eebbbdf767ea50c1d508997045b6f4fa929fc0",
           "proc-2 hash");
    const auto umlaut_utf8 = NormalizeRpcProcNameUtf8("sp_ü");
    Expect(umlaut_utf8.status == AlgorithmStatus::kOk &&
               umlaut_utf8.proc_name == "sp_ü" &&
               umlaut_utf8.sha256 == umlaut.sha256,
           "proc-name-v1 UTF-8 revalidation mismatch");

    std::u32string long_name(300, U'a');
    const auto truncated = NormalizeRpcProcNameUnicode(long_name);
    Expect(truncated.proc_name == std::string(256, 'a'), "proc truncation");
    Expect(truncated.sha256 ==
               "02d7160d77e18c6447be80c2e355c7ed4388545271702c50253b0914c65ce5fe",
           "proc-3 hash");

    const std::vector<std::uint8_t> odd{0x41, 0x00, 0xff};
    Expect(NormalizeRpcProcNameUtf16Le(odd).status ==
               AlgorithmStatus::kMalformedRecord,
           "proc odd-length");
    const std::vector<std::uint8_t> surrogate{0x3d, 0xd8};
    Expect(NormalizeRpcProcNameUtf16Le(surrogate).status ==
               AlgorithmStatus::kMalformedRecord,
           "proc lone surrogate");
    Expect(NormalizeRpcProcNameUtf8("sp_\xff").status ==
               AlgorithmStatus::kMalformedRecord,
           "proc invalid UTF-8 accepted");
    Expect(NormalizeRpcProcNameUtf8(std::string(257, 'a')).proc_name ==
               std::string(256, 'a'),
           "proc UTF-8 truncation mismatch");

    Expect(IsSafeRedisRedactedKey("Abcdefgh***"),
           "eight-character Redis redaction prefix rejected");
    Expect(!IsSafeRedisRedactedKey("AbcdefghX***"),
           "nine-character Redis redaction prefix accepted");

    Expect(HashErrorMessage({}) ==
               "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "empty error hash");
    Expect(HashErrorMessage(Bytes(
               "password authentication failed for user \"alice\"")) ==
               "620bac3660f38a98e1f82fd8c142a0281d206fff5a15c4dc7b4ed59e086d3226",
           "error hash");

    MultiObservation<std::vector<std::uint8_t>> messages;
    const std::vector<std::uint8_t> first{1, 2};
    const std::vector<std::uint8_t> second{1, 3};
    messages.Observe(first);
    messages.Observe(first);
    Expect(!messages.conflict(), "equal error messages must be idempotent");
    messages.Observe(second);
    Expect(messages.conflict(), "differing error messages must conflict");
}

void TestSessionKeys() {
    const auto uid = BuildUidSession("zeek-probe01",
                                     "cap-20261217-a",
                                     "xbits/db/postgresql",
                                     "0.1-planned-postgresql",
                                     "C1234567890abcdef",
                                     1765950000000000000ull);
    Expect(uid.ok(), "uid session build failed");
    Expect(uid.binding.session_key ==
               "dbk1:ffa2d3dd8a047caf9c64abe4d3dcbad81ecebd1ef58f91b4f46d6351736891d0",
           "session-key uid golden");
    Expect(ValidateSessionBinding(uid.binding).empty(),
           "uid session validation failed");

    const auto tuple = BuildTupleSession("zeek-probe01",
                                         "cap-20261217-a",
                                         "xbits/db/postgresql",
                                         "0.1-planned-postgresql",
                                         "tcp",
                                         "10.0.0.1",
                                         54321,
                                         "10.0.0.2",
                                         5432,
                                         1765950000000000000ull);
    Expect(tuple.ok(), "tuple session build failed");
    Expect(tuple.binding.session_key ==
               "dbk1:c0c74e014c0b04335adf70027b9ec7c128773eb4696ebb9f9771d607b2820b49",
           "session-key tuple golden");
    Expect(ValidateSessionBinding(tuple.binding).empty(),
           "tuple session validation failed");

    SessionBinding tampered = uid.binding;
    tampered.engine_id = "zeek-probe02";
    Expect(!ValidateSessionBinding(tampered).empty(),
           "session key mismatch accepted");

    const auto scoped_ipv6 = BuildTupleSession(
        "zeek-probe01", "cap-20261217-a", "xbits/db/postgresql", "test-1",
        "tcp", "fe80::1%eth0", 54321, "2001:db8::2", 5432,
        1765950000000000000ull);
    Expect(!scoped_ipv6.ok() && !ValidateSessionBinding(scoped_ipv6.binding).empty(),
           "scoped IPv6 fallback identity accepted");
    const auto bad_ipv4 = BuildTupleSession(
        "zeek-probe01", "cap-20261217-a", "xbits/db/postgresql", "test-1",
        "tcp", "999.1.1.1", 54321, "10.0.0.2", 5432,
        1765950000000000000ull);
    Expect(!bad_ipv4.ok(), "malformed IPv4 fallback identity accepted");
}

void TestObservationValidation() {
    const auto session = BuildUidSession("engine-1",
                                         "scope-1",
                                         "xbits/db/redis",
                                         "test-1",
                                         "C123",
                                         123);
    Observation observation;
    observation.protocol = Protocol::kRedis;
    observation.record_kind = RecordKind::kCommand;
    observation.capture_ts_ns = 123;
    observation.analyzer_component = "xbits/db/redis";
    observation.analyzer_version = "test-1";
    observation.db_session = session.binding;
    observation.fields.push_back(
        FieldCell::PresentUint("redis.pipeline_index", 1));
    observation.fields.push_back(
        FieldCell::PresentString("redis.command", "GET",
                                 WitnessType::kWireField));
    observation.pipeline_index = 1;
    FinalizeObservation(observation);
    Expect(ValidateObservation(observation).empty(), "valid observation rejected");

    Observation zero_index = observation;
    zero_index.fields[0] = FieldCell::PresentUint("redis.pipeline_index", 0);
    zero_index.pipeline_index = 0;
    FinalizeObservation(zero_index);
    Expect(!ValidateObservation(zero_index).empty(),
           "redis.pipeline_index=0 accepted");

    Observation faulted = observation;
    faulted.visibility = Visibility::kCaptureLoss;
    faulted.fields.push_back(FieldCell::NotObserved(
        "redis.key_redacted", ReasonCode::kCaptureLoss,
        WitnessType::kWireField));
    FinalizeObservation(faulted);
    Expect(ValidateObservation(faulted).empty(),
           "faulted child observation rejected without a session outcome");

    Observation session_fault = observation;
    session_fault.record_kind = RecordKind::kSession;
    session_fault.visibility = Visibility::kCaptureLoss;
    session_fault.pipeline_index.reset();
    session_fault.fields.clear();
    session_fault.fields.push_back(FieldCell::PresentString(
        "redis.connection_outcome", "ok", WitnessType::kDerivedProtocolState));
    session_fault.fields.push_back(FieldCell::NotObserved(
        "redis.auth_mechanism", ReasonCode::kCaptureLoss,
        WitnessType::kWireField));
    FinalizeObservation(session_fault);
    Expect(!ValidateObservation(session_fault).empty(),
           "connection_outcome=ok accepted with unresolved fault");

    session_fault.fields[0] = FieldCell::PresentString(
        "redis.connection_outcome", "incomplete",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(session_fault);
    Expect(ValidateObservation(session_fault).empty(),
           "faulted session with incomplete outcome rejected");

    auto bad_utf8 = MakeObservation(Protocol::kPostgresql,
                                    RecordKind::kSession);
    bad_utf8.fields = {
        FieldCell::PresentString(
            "postgresql.database", std::string("sp_\xed\xa0\x80")),
    };
    FinalizeObservation(bad_utf8);
    Expect(HasIssue(bad_utf8, "must be valid UTF-8"),
           "surrogate UTF-8 field value accepted");
    auto nul_field = MakeObservation(Protocol::kPostgresql,
                                     RecordKind::kSession);
    nul_field.fields = {
        FieldCell::PresentString("postgresql.database",
                                 std::string("sp_\0x", 4)),
    };
    FinalizeObservation(nul_field);
    Expect(HasIssue(nul_field, "without NUL"),
           "NUL field value accepted");
}

void TestPredicateParseBlindAndNormalization() {
    auto pg = MakeObservation(Protocol::kPostgresql, RecordKind::kStatement);
    pg.statement_index = 1;
    pg.fields = {
        FieldCell::PresentUint("postgresql.statement_index", 1),
        FieldCell::PresentString("postgresql.sql_template", "SELECT ?",
                                 WitnessType::kDerivedProtocolState,
                                 std::nullopt, "sql-template-v1"),
        FieldCell::PresentString("postgresql.sql_sha256", Sha256Hex("SELECT ?"),
                                 WitnessType::kHashOnly, std::nullopt,
                                 "sql-template-v1"),
    };
    FinalizeObservation(pg);
    Expect(ValidateObservation(pg).empty(),
           "normalized SQL observation rejected");
    auto raw_sql = pg;
    raw_sql.fields[1] = FieldCell::PresentString(
        "postgresql.sql_template", "SELECT 'alice'",
        WitnessType::kDerivedProtocolState, std::nullopt, "sql-template-v1");
    raw_sql.fields[2] = FieldCell::PresentString(
        "postgresql.sql_sha256", Sha256Hex("SELECT 'alice'"),
        WitnessType::kHashOnly, std::nullopt, "sql-template-v1");
    FinalizeObservation(raw_sql);
    Expect(HasIssue(raw_sql, "must equal the exact sql-template-v1 output"),
           "raw SQL with self-consistent hash bypassed sql-template-v1");
    Expect(pg.normalization_versions.size() == 2,
           "normalization_versions did not follow present normalized cells");
    auto missing_map = pg;
    missing_map.normalization_versions.erase("postgresql.sql_template");
    Expect(!ValidateObservation(missing_map).empty(),
           "tampered normalization_versions map accepted");
    auto missing_cell_version = pg;
    missing_cell_version.fields[1] = FieldCell::PresentString(
        "postgresql.sql_template", "SELECT ?",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(missing_cell_version);
    Expect(!ValidateObservation(missing_cell_version).empty(),
           "present normalized cell without normalization_version accepted");

    auto redis_key = MakeObservation(Protocol::kRedis, RecordKind::kCommand);
    redis_key.pipeline_index = 1;
    redis_key.fields = {
        FieldCell::PresentUint("redis.pipeline_index", 1),
        FieldCell::PresentString("redis.command", "GET"),
        FieldCell::PresentString("redis.key_redacted", "a\xe2\x80\xa6",
                                 WitnessType::kWireField, std::nullopt,
                                 "redis-key-v1"),
    };
    FinalizeObservation(redis_key);
    Expect(ValidateObservation(redis_key).empty(),
           "two-codepoint redacted Redis key rejected");

    auto rpc = MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    rpc.statement_index = 1;
    const std::string proc = "dbo.sp_GetUser";
    rpc.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::PresentString("mssql.tds_packet_type", "rpc"),
        FieldCell::PresentString("mssql.rpc_proc_name", proc,
                                 WitnessType::kWireField, std::nullopt,
                                 "proc-name-v1"),
        FieldCell::PresentString("mssql.rpc_proc_name_sha256", Sha256Hex(proc),
                                 WitnessType::kHashOnly, std::nullopt,
                                 "proc-name-v1"),
        FieldCell::NotApplicable("mssql.sql_template",
                                 WitnessType::kDerivedProtocolState),
        FieldCell::NotApplicable("mssql.sql_sha256", WitnessType::kHashOnly),
        FieldCell::NotApplicable("mssql.sql_class",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(rpc);
    Expect(ValidateObservation(rpc).empty(), "valid RPC observation rejected");
    auto raw_proc = rpc;
    const std::string overlong_proc(300, 'a');
    raw_proc.fields[2] = FieldCell::PresentString(
        "mssql.rpc_proc_name", overlong_proc, WitnessType::kWireField,
        std::nullopt, "proc-name-v1");
    raw_proc.fields[3] = FieldCell::PresentString(
        "mssql.rpc_proc_name_sha256", Sha256Hex(overlong_proc),
        WitnessType::kHashOnly, std::nullopt, "proc-name-v1");
    FinalizeObservation(raw_proc);
    Expect(HasIssue(raw_proc, "must equal the exact proc-name-v1 output"),
           "untruncated RPC name with self-consistent hash bypassed proc-name-v1");
    auto wrong_predicate = rpc;
    wrong_predicate.fields[6] = FieldCell::PresentString(
        "mssql.sql_class", "call", WitnessType::kDerivedProtocolState);
    FinalizeObservation(wrong_predicate);
    Expect(HasIssue(wrong_predicate,
                    "must be not_applicable when its predicate is false"),
           "present SQL field under false RPC predicate accepted");

    auto unknown_predicate =
        MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    unknown_predicate.visibility = Visibility::kAnalyzerUnavailable;
    unknown_predicate.statement_index = 1;
    unknown_predicate.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::NotObserved("mssql.tds_packet_type",
                               ReasonCode::kAnalyzerRecordMissing),
        FieldCell::NotObserved("mssql.sql_template",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("mssql.sql_sha256",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kHashOnly),
    };
    FinalizeObservation(unknown_predicate);
    Expect(ValidateObservation(unknown_predicate).empty(),
           "unknown-predicate observation rejected");
    const auto blind = ComputeParseBlindReasons(unknown_predicate);
    Expect(blind == std::vector<ReasonCode>{
                        ReasonCode::kAnalyzerRecordMissing,
                        ReasonCode::kFieldDecodeUnsupported,
                    },
           "parse_blind_B must preserve the nine-reason filtered rank order");

    auto false_predicate =
        MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    false_predicate.statement_index = 1;
    false_predicate.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::PresentString("mssql.tds_packet_type", "rpc"),
        FieldCell::NotObserved("mssql.sql_template",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(false_predicate);
    bool false_predicate_blind = false;
    for (const auto reason : ComputeParseBlindReasons(false_predicate)) {
        false_predicate_blind =
            false_predicate_blind || reason == ReasonCode::kFieldDecodeUnsupported;
    }
    Expect(!false_predicate_blind,
           "parse_blind_B counted a must field whose predicate is false");

    auto encrypted = MakeObservation(Protocol::kRedis, RecordKind::kSession);
    encrypted.visibility = Visibility::kEncrypted;
    encrypted.fields = {
        FieldCell::PresentBool("redis.tls_detected", true,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("redis.auth_mechanism",
                               ReasonCode::kEncryptedContent),
        FieldCell::PresentString("redis.connection_outcome", "encrypted",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(encrypted);
    Expect(ValidateObservation(encrypted).empty(),
           "valid encrypted Redis session rejected");
    Expect(ComputeParseBlindReasons(encrypted).empty(),
           "R_ENCRYPTED_CONTENT must not contribute to parse_blind_B");
}

void TestEncryptedB7AndRecordScope() {
    auto pg = MakeObservation(Protocol::kPostgresql, RecordKind::kSession);
    pg.visibility = Visibility::kEncrypted;
    pg.fields = {
        FieldCell::PresentBool("postgresql.ssl_requested", true),
        FieldCell::PresentBool("postgresql.ssl_negotiated", true,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("postgresql.database",
                               ReasonCode::kEncryptedContent),
        FieldCell::PresentString("postgresql.connection_outcome", "encrypted",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(pg);
    Expect(ValidateObservation(pg).empty(),
           "valid PostgreSQL encrypted observation rejected");

    auto pg_leak = pg;
    pg_leak.fields.push_back(FieldCell::PresentString(
        "postgresql.database", "app", WitnessType::kWireField));
    FinalizeObservation(pg_leak);
    Expect(HasIssue(pg_leak,
                    "non-whitelisted field cannot be present in an encrypted session"),
           "non-whitelisted present field accepted inside encryption");

    auto no_evidence = MakeObservation(Protocol::kPostgresql,
                                       RecordKind::kSession);
    no_evidence.fields = {
        FieldCell::NotObserved("postgresql.database",
                               ReasonCode::kEncryptedContent),
        FieldCell::PresentString("postgresql.connection_outcome", "ok",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(no_evidence);
    Expect(!ValidateObservation(no_evidence).empty(),
           "R_ENCRYPTED_CONTENT accepted without negotiated encryption evidence");

    auto pg_fault = pg;
    pg_fault.visibility = Visibility::kCaptureLoss;
    pg_fault.record_reason_codes.push_back(ReasonCode::kCaptureLoss);
    pg_fault.fields[3] = FieldCell::PresentString(
        "postgresql.connection_outcome", "incomplete",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(pg_fault);
    Expect(ValidateObservation(pg_fault).empty(),
           "encrypted session with a ranked B7 fault was rejected");
    auto encrypted_wins = pg_fault;
    encrypted_wins.visibility = Visibility::kEncrypted;
    encrypted_wins.fields[3] = FieldCell::PresentString(
        "postgresql.connection_outcome", "encrypted",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(encrypted_wins);
    Expect(HasIssue(encrypted_wins,
                    "encrypted is forbidden when fault evidence exists"),
           "encrypted outcome outranked a capture-loss fault");

    auto oracle = MakeObservation(Protocol::kOracle, RecordKind::kSession);
    oracle.visibility = Visibility::kEncrypted;
    oracle.fields = {
        FieldCell::PresentBool("oracle.native_encryption", true),
        FieldCell::PresentBool("oracle.tls_negotiated", false,
                               WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("oracle.service_name", "XEPDB1"),
        FieldCell::PresentString("oracle.username", "oracle"),
        FieldCell::PresentString("oracle.client_program", "sqlplus@nss"),
        FieldCell::PresentString("oracle.client_machine", "nss"),
        FieldCell::NotObserved("oracle.command_code",
                               ReasonCode::kEncryptedContent),
        FieldCell::NotObserved("oracle.auth_success",
                               ReasonCode::kEncryptedContent,
                               WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("oracle.connection_outcome", "encrypted",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(oracle);
    Expect(ValidateObservation(oracle).empty(),
           "Oracle NNE whitelist observation rejected");
    auto oracle_command = oracle;
    oracle_command.fields[6] = FieldCell::PresentUint(
        "oracle.command_code", 3, WitnessType::kWireField);
    FinalizeObservation(oracle_command);
    Expect(!ValidateObservation(oracle_command).empty(),
           "oracle.command_code accepted as pre-encryption present");

    auto tcps = MakeObservation(Protocol::kOracle, RecordKind::kSession);
    tcps.visibility = Visibility::kEncrypted;
    tcps.fields = {
        FieldCell::PresentBool("oracle.tls_negotiated", true,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("oracle.native_encryption",
                               ReasonCode::kEncryptedContent),
        FieldCell::NotObserved("oracle.service_name",
                               ReasonCode::kEncryptedContent),
        FieldCell::PresentString("oracle.connection_outcome", "encrypted",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(tcps);
    Expect(ValidateObservation(tcps).empty(),
           "Oracle TCPS encrypted boundary observation rejected");

    auto client_hello = MakeObservation(Protocol::kOracle,
                                        RecordKind::kSession);
    client_hello.visibility = Visibility::kTruncated;
    client_hello.fields = {
        FieldCell::NotObserved("oracle.tls_negotiated",
                               ReasonCode::kObjectTruncated,
                               WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("oracle.connection_outcome", "incomplete",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(client_hello);
    Expect(ValidateObservation(client_hello).empty(),
           "ClientHello-only TCPS session must be an incomplete fault");

    auto oracle_gap =
        MakeObservation(Protocol::kOracle, RecordKind::kStatement);
    oracle_gap.statement_index = 1;
    oracle_gap.fields = {
        FieldCell::PresentUint("oracle.statement_index", 1),
        FieldCell::NotObserved("oracle.statement_kind",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("oracle.sql_class",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(oracle_gap);
    Expect(ValidateObservation(oracle_gap).empty(),
           "Oracle parser-gap statement rejected");
    auto oracle_gap_encrypted = oracle_gap;
    oracle_gap_encrypted.visibility = Visibility::kEncrypted;
    oracle_gap_encrypted.fields[1] = FieldCell::NotObserved(
        "oracle.statement_kind", ReasonCode::kEncryptedContent,
        WitnessType::kDerivedProtocolState);
    oracle_gap_encrypted.fields[2] = FieldCell::NotObserved(
        "oracle.sql_class", ReasonCode::kEncryptedContent,
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(oracle_gap_encrypted);
    Expect(HasIssue(oracle_gap_encrypted,
                    "encrypted visibility is only allowed on db.session"),
           "encrypted child record with present record keys accepted");

    auto session_scope =
        MakeObservation(Protocol::kPostgresql, RecordKind::kSession);
    session_scope.fields = {
        FieldCell::PresentString("postgresql.sql_template", "SELECT ?",
                                 WitnessType::kDerivedProtocolState,
                                 std::nullopt, "sql-template-v1"),
        FieldCell::PresentString("postgresql.sql_sha256", Sha256Hex("SELECT ?"),
                                 WitnessType::kHashOnly, std::nullopt,
                                 "sql-template-v1"),
    };
    FinalizeObservation(session_scope);
    Expect(HasIssue(session_scope,
                    "session record may contain session-scoped fields"),
           "statement-scoped SQL accepted on a session record");

    auto statement_scope =
        MakeObservation(Protocol::kPostgresql, RecordKind::kStatement);
    statement_scope.statement_index = 1;
    statement_scope.fields = {
        FieldCell::PresentUint("postgresql.statement_index", 1),
        FieldCell::PresentString("postgresql.connection_outcome", "ok",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(statement_scope);
    Expect(HasIssue(statement_scope,
                    "statement record may contain statement-scoped fields"),
           "session outcome accepted on a statement record");

    auto result_scope =
        MakeObservation(Protocol::kPostgresql, RecordKind::kResultSet);
    result_scope.statement_index = 1;
    result_scope.resultset_index = 1;
    result_scope.fields = {
        FieldCell::PresentUint("postgresql.statement_index", 1),
        FieldCell::PresentUint("postgresql.resultset_index", 1),
        FieldCell::PresentString("postgresql.sql_template", "SELECT ?",
                                 WitnessType::kDerivedProtocolState,
                                 std::nullopt, "sql-template-v1"),
    };
    FinalizeObservation(result_scope);
    Expect(HasIssue(result_scope,
                    "result-set record may contain result-scoped fields"),
           "statement-scoped SQL accepted on a result-set record");

    auto login_only = MakeObservation(Protocol::kMssql, RecordKind::kSession);
    login_only.fields = {
        FieldCell::PresentString("mssql.prelogin_encryption", "ENCRYPT_ON"),
        FieldCell::PresentBool("mssql.tls_negotiated", true,
                               WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("mssql.session_encryption", "login_only",
                                 WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("mssql.connection_outcome", "ok",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(login_only);
    Expect(ValidateObservation(login_only).empty(),
           "MSSQL login_only clear post-login outcome rejected");
    auto login_encrypted = login_only;
    login_encrypted.visibility = Visibility::kEncrypted;
    login_encrypted.fields[3] = FieldCell::PresentString(
        "mssql.connection_outcome", "encrypted",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(login_encrypted);
    Expect(!ValidateObservation(login_encrypted).empty(),
           "MSSQL login_only accepted as a full encrypted outcome");

    auto decode_fault = MakeObservation(Protocol::kRedis, RecordKind::kSession);
    decode_fault.visibility = Visibility::kMalformed;
    decode_fault.record_reason_codes = {ReasonCode::kFieldDecodeUnsupported};
    decode_fault.fields = {
        FieldCell::PresentString("redis.connection_outcome", "incomplete",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(decode_fault);
    Expect(ValidateObservation(decode_fault).empty(),
           "protocol decode failure without incomplete outcome rejected");
    decode_fault.fields[0] = FieldCell::PresentString(
        "redis.connection_outcome", "ok",
        WitnessType::kDerivedProtocolState);
    decode_fault.visibility = Visibility::kClear;
    FinalizeObservation(decode_fault);
    Expect(!ValidateObservation(decode_fault).empty(),
           "protocol decode failure accepted as connection_outcome=ok");

    auto protocol_error =
        MakeObservation(Protocol::kPostgresql, RecordKind::kSession);
    protocol_error.fields = {
        FieldCell::PresentString("postgresql.sqlstate", "08P01"),
        FieldCell::PresentString("postgresql.error_message_sha256",
                                 std::string(64, 'a'), WitnessType::kHashOnly,
                                 std::nullopt, "error-message-v1"),
        FieldCell::PresentString("postgresql.error_phase", "protocol",
                                 WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("postgresql.connection_outcome", "error",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(protocol_error);
    Expect(ValidateObservation(protocol_error).empty(),
           "decodable protocol ERROR response rejected as a decode fault");

    auto phase_without_fault =
        MakeObservation(Protocol::kPostgresql, RecordKind::kSession);
    phase_without_fault.visibility = Visibility::kMalformed;
    phase_without_fault.fields = {
        FieldCell::PresentString("postgresql.error_phase", "protocol",
                                 WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("postgresql.connection_outcome", "incomplete",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(phase_without_fault);
    Expect(HasIssue(phase_without_fault,
                    "incomplete requires a fault or protocol decode-failure reason"),
           "error_phase=protocol alone was treated as a decode fault");
}

void TestMssql0x0fAndErrorOwnership() {
    auto AddErrors = [](Observation& observation, std::string phase) {
        observation.fields.push_back(FieldCell::PresentUint(
            "mssql.error_number", 18456, WitnessType::kWireField));
        observation.fields.push_back(FieldCell::PresentString(
            "mssql.error_message_sha256", std::string(64, 'a'),
            WitnessType::kHashOnly, std::nullopt, "error-message-v1"));
        observation.fields.push_back(FieldCell::PresentString(
            "mssql.error_phase", std::move(phase),
            WitnessType::kDerivedProtocolState));
        observation.fields.push_back(FieldCell::PresentUint(
            "mssql.error_severity", 14, WitnessType::kWireField));
        observation.fields.push_back(FieldCell::PresentUint(
            "mssql.error_state", 1, WitnessType::kWireField));
        observation.fields.push_back(FieldCell::PresentUint(
            "mssql.error_line", 1, WitnessType::kWireField));
    };

    auto auth = MakeObservation(Protocol::kMssql, RecordKind::kSession);
    AddErrors(auth, "auth");
    FinalizeObservation(auth);
    Expect(ValidateObservation(auth).empty(),
           "auth-owned TDS error session rejected");

    auto lone_protocol_phase =
        MakeObservation(Protocol::kMssql, RecordKind::kSession);
    lone_protocol_phase.fields = {
        FieldCell::PresentString("mssql.error_phase", "protocol",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(lone_protocol_phase);
    Expect(ValidateObservation(lone_protocol_phase).empty(),
           "lone protocol-phase metadata rejected");

    auto lone_auth_phase =
        MakeObservation(Protocol::kMssql, RecordKind::kSession);
    lone_auth_phase.fields = {
        FieldCell::PresentString("mssql.error_phase", "auth",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(lone_auth_phase);
    Expect(HasIssue(lone_auth_phase,
                    "cell is required when a TDS ERROR token is attached"),
           "lone auth-phase TDS error bypassed six-field ownership");

    auto protocol_error = MakeObservation(Protocol::kMssql, RecordKind::kSession);
    AddErrors(protocol_error, "protocol");
    protocol_error.fields.push_back(FieldCell::PresentString(
        "mssql.connection_outcome", "error", WitnessType::kDerivedProtocolState));
    FinalizeObservation(protocol_error);
    Expect(ValidateObservation(protocol_error).empty(),
           "decodable protocol-phase TDS ERROR response rejected");

    auto misplaced =
        MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    misplaced.statement_index = 1;
    misplaced.fields.push_back(
        FieldCell::PresentUint("mssql.statement_index", 1));
    AddErrors(misplaced, "auth");
    FinalizeObservation(misplaced);
    Expect(!ValidateObservation(misplaced).empty(),
           "auth-owned TDS error accepted on a statement record");

    auto result = MakeObservation(Protocol::kMssql, RecordKind::kResultSet);
    result.statement_index = 1;
    result.resultset_index = 1;
    result.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::PresentUint("mssql.resultset_index", 1),
    };
    AddErrors(result, "statement");
    FinalizeObservation(result);
    Expect(ValidateObservation(result).empty(),
           "resultset-owned TDS error rejected");
    auto missing_line = result;
    missing_line.fields.pop_back();
    FinalizeObservation(missing_line);
    Expect(!ValidateObservation(missing_line).empty(),
           "attached TDS error with missing error_line accepted");

    auto ambiguous = MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    ambiguous.visibility = Visibility::kMalformed;
    ambiguous.statement_index = 1;
    ambiguous.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::NotObserved("mssql.tds_packet_type",
                               ReasonCode::kFieldDecodeUnsupported),
        FieldCell::NotObserved("mssql.rpc_proc_name",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kWireField),
        FieldCell::NotObserved("mssql.rpc_proc_name_sha256",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kHashOnly),
        FieldCell::NotObserved("mssql.sql_template",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
        FieldCell::NotObserved("mssql.sql_sha256",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kHashOnly),
        FieldCell::NotObserved("mssql.sql_class",
                               ReasonCode::kFieldDecodeUnsupported,
                               WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("mssql.error_phase", "protocol",
                                 WitnessType::kDerivedProtocolState),
    };
    FinalizeObservation(ambiguous);
    Expect(ValidateObservation(ambiguous).empty(),
           "conservative 0x0F protocol decode fault rejected");
    auto guessed = ambiguous;
    guessed.fields[2] = FieldCell::PresentString(
        "mssql.rpc_proc_name", "dbo.sp_x", WitnessType::kWireField,
        std::nullopt, "proc-name-v1");
    FinalizeObservation(guessed);
    Expect(HasIssue(guessed, "0x0F-affected SQL/RPC field must fail closed"),
           "0x0F request guessed an RPC procedure name");
    auto wrong_reason = ambiguous;
    wrong_reason.fields[6] = FieldCell::NotObserved(
        "mssql.sql_class", ReasonCode::kObjectTruncated,
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(wrong_reason);
    Expect(HasIssue(wrong_reason,
                    "0x0F-affected SQL/RPC field must fail closed"),
           "0x0F-affected field accepted a non-decode-unsupported reason");
    auto wrong_phase = ambiguous;
    wrong_phase.fields[7] = FieldCell::PresentString(
        "mssql.error_phase", "statement",
        WitnessType::kDerivedProtocolState);
    FinalizeObservation(wrong_phase);
    Expect(HasIssue(wrong_phase,
                    "ambiguous 0x0F packet requires error_phase=protocol"),
           "0x0F fault emitted a non-protocol error_phase");

    auto reserved =
        MakeObservation(Protocol::kMssql, RecordKind::kStatement);
    reserved.statement_index = 1;
    reserved.fields = {
        FieldCell::PresentUint("mssql.statement_index", 1),
        FieldCell::PresentString("mssql.tds_packet_type", "rpc_batch"),
    };
    FinalizeObservation(reserved);
    Expect(!ValidateObservation(reserved).empty(),
           "ambiguous 0x0F enum value accepted as present");
}

void TestMultiErrorMerge() {
    using Names3 = std::array<std::string_view, 3>;
    constexpr Names3 names{
        "oracle.error_code",
        "oracle.error_phase",
        "oracle.error_message_sha256",
    };
    const std::vector<FieldCell> first{
        FieldCell::PresentString("oracle.error_code", "ORA-00942"),
        FieldCell::PresentString("oracle.error_phase", "statement",
                                 WitnessType::kDerivedProtocolState),
        FieldCell::PresentString("oracle.error_message_sha256",
                                 std::string(64, 'a'), WitnessType::kHashOnly,
                                 std::nullopt, "error-message-v1"),
    };

    std::array<std::vector<FieldCell>, 2> identical_blocks{first, first};
    const auto identical =
        MergeMultiErrorFields(names, identical_blocks);
    Expect(identical.size() == names.size(), "multi-error merge field count");
    Expect(std::all_of(identical.begin(), identical.end(),
                       [](const FieldCell& cell) {
                           return cell.state == FieldState::kPresent;
                       }),
           "identical repeated error cells did not stay present");
    if (identical.size() == 3) {
        Expect(identical[0].witness_type == WitnessType::kWireField &&
                   !identical[0].normalization_version.has_value(),
               "error_code merge lost catalog metadata");
        Expect(identical[2].witness_type == WitnessType::kHashOnly &&
                   identical[2].normalization_version ==
                       std::optional<std::string>("error-message-v1"),
               "error_message_sha256 merge lost normalization metadata");
    }

    auto conflicting_second = first;
    conflicting_second[0] = FieldCell::PresentString(
        "oracle.error_code", "ORA-01403");
    std::array<std::vector<FieldCell>, 2> conflict_blocks{
        first, conflicting_second};
    const auto conflicted = MergeMultiErrorFields(names, conflict_blocks);
    Expect(conflicted.size() == 3 &&
               conflicted[0].state == FieldState::kNotObserved &&
               conflicted[0].reason_code ==
                   std::optional<ReasonCode>(
                       ReasonCode::kFieldDecodeUnsupported),
           "different error_code values were not failed closed");
    Expect(conflicted.size() == 3 &&
               conflicted[1].state == FieldState::kPresent &&
               conflicted[2].state == FieldState::kPresent,
           "one error_code conflict contaminated other error fields");

    constexpr std::array<std::string_view, 2> pair_names{
        "oracle.error_code", "oracle.error_phase"};
    const std::vector<FieldCell> missing_second{first[1]};
    std::array<std::vector<FieldCell>, 2> missing_blocks{
        first, missing_second};
    const auto missing =
        MergeMultiErrorFields(pair_names, missing_blocks);
    Expect(missing.size() == 2 &&
               missing[0].state == FieldState::kNotObserved &&
               missing[0].reason_code ==
                   std::optional<ReasonCode>(
                       ReasonCode::kFieldDecodeUnsupported),
           "missing error_code cell did not fail only its own field");
    Expect(missing.size() == 2 && missing[1].state == FieldState::kPresent,
           "missing sibling cell contaminated present error_phase");

    constexpr std::array<std::string_view, 1> code_name{"oracle.error_code"};
    const std::vector<FieldCell> fault_second{
        FieldCell::NotObserved("oracle.error_code", ReasonCode::kCaptureLoss),
    };
    std::array<std::vector<FieldCell>, 2> fault_blocks{first, fault_second};
    const auto faulted = MergeMultiErrorFields(code_name, fault_blocks);
    Expect(faulted.size() == 1 &&
               faulted[0].state == FieldState::kNotObserved &&
               faulted[0].reason_code ==
                   std::optional<ReasonCode>(ReasonCode::kCaptureLoss),
           "higher-precedence fault reason did not outrank decode conflict");
}

void TestCausalReassembly() {
    std::vector<std::uint64_t> callbacks;
    TcpCausalReassembler reassembler(
        [&](std::uint64_t ts) { callbacks.push_back(ts); });
    const FourTuple tuple{"tcp", "10.0.0.1", 50000, "10.0.0.2", 5432};
    const FourTuple reversed{"tcp", "10.0.0.2", 5432, "10.0.0.1", 50000};

    // Establish the client sequence space with an empty SYN.  A reordered
    // segment is buffered without declaring capture loss; filling the gap
    // later must yield one clean contiguous chunk.
    ReassemblyOutput out;
    out = reassembler.Feed(tuple,
                           TcpPacket{Direction::kClientToServer,
                                     0xffffffffu,
                                     true,
                                     false,
                                     false,
                                     false,
                                     19},
                           {});
    Expect(out.chunks.empty() && callbacks.empty(), "empty SYN emitted data or loss");
    out = reassembler.Feed(tuple,
                           TcpPacket{Direction::kClientToServer,
                                     5,
                                     false,
                                     false,
                                     false,
                                     false,
                                     20},
                           Bytes("world"));
    Expect(out.chunks.empty(), "gap segment emitted prematurely");
    Expect(!out.capture_loss_new && callbacks.empty(),
           "reordered segment notified capture loss before gap resolution");
    Expect(out.gap_directions.empty(),
           "reordered segment reported a gap direction before resolution");

    out = reassembler.Feed(reversed,
                           TcpPacket{Direction::kClientToServer,
                                     0,
                                     false,
                                     false,
                                     false,
                                     false,
                                     21},
                           Bytes("hello"));
    Expect(out.chunks.size() == 1, "gap fill did not emit one contiguous chunk");
    if (!out.chunks.empty()) {
        Expect(Text(out.chunks.front().bytes) == "helloworld",
               "reassembled bytes mismatch");
    }
    Expect(callbacks.empty(), "resolved reorder reported capture loss");
    Expect(reassembler.ActiveFlows() == 1, "bidirectional tuple was not canonicalized");

    out = reassembler.Feed(tuple,
                           TcpPacket{Direction::kClientToServer,
                                     5,
                                     false,
                                     false,
                                     false,
                                     false,
                                     22},
                           Bytes("world"));
    Expect(out.chunks.empty(), "retransmit was emitted again");

    out = reassembler.Feed(tuple,
                           TcpPacket{Direction::kServerToClient,
                                     100,
                                     false,
                                     false,
                                     false,
                                     false,
                                     22},
                           Bytes("ok"));
    Expect(Text(out.chunks.front().bytes) == "ok", "server baseline chunk");
    out = reassembler.Feed(tuple,
                           TcpPacket{Direction::kServerToClient,
                                     900,
                                     false,
                                     false,
                                     false,
                                     false,
                                     23},
                           Bytes("ahead"));
    Expect(!out.capture_loss_new && out.gap_directions.empty(),
           "unresolved second-direction gap notified before Finish");
    Expect(callbacks.empty(), "unresolved gap notified before Finish");
    out = reassembler.Finish(tuple, 24);
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 23,
           "Finish did not preserve the first observed gap timestamp");
    Expect(!out.gap_directions.empty() &&
               out.gap_directions.front() == Direction::kServerToClient,
           "unresolved server gap direction was not recorded");
    Expect(callbacks == std::vector<std::uint64_t>{23},
           "Finish did not invoke capture-loss callback once");
    out = reassembler.Finish(tuple, 25);
    Expect(!out.capture_loss_new && out.gap_directions.empty() &&
               callbacks.size() == 1,
           "Finish repeated capture-loss callback");

    const FourTuple wrap_tuple{"tcp", "10.0.0.3", 50001, "10.0.0.4", 5432};
    out = reassembler.Feed(wrap_tuple,
                           TcpPacket{Direction::kClientToServer,
                                     0xfffffffeu,
                                     false,
                                     false,
                                     false,
                                     false,
                                     30},
                           Bytes("abcd"));
    Expect(out.chunks.size() == 1, "wrap initial chunk");
    out = reassembler.Feed(wrap_tuple,
                           TcpPacket{Direction::kClientToServer,
                                     2,
                                     false,
                                     false,
                                     false,
                                     false,
                                     31},
                           Bytes("ef"));
    Expect(out.chunks.size() == 1 && Text(out.chunks.front().bytes) == "ef",
           "sequence wrap reassembly");
    Expect(callbacks.size() == 1,
           "sequence wrap spuriously reported capture loss");

    std::vector<std::uint64_t> rst_callbacks;
    TcpCausalReassembler rst_reassembler(
        [&](std::uint64_t ts) { rst_callbacks.push_back(ts); });
    const FourTuple rst_tuple{"tcp", "10.0.0.5", 50002, "10.0.0.6", 5432};
    out = rst_reassembler.Feed(
        rst_tuple,
        TcpPacket{Direction::kClientToServer, 10, true, false, false, false, 40},
        {});
    out = rst_reassembler.Feed(
        rst_tuple,
        TcpPacket{Direction::kClientToServer, 20, false, false, false, false, 41},
        Bytes("queued"));
    Expect(!out.capture_loss_new && out.chunks.empty() &&
               rst_callbacks.empty(),
           "RST setup gap notified before RST resolution");
    out = rst_reassembler.Feed(
        rst_tuple,
        TcpPacket{Direction::kClientToServer, 0, false, false, false, true, 42},
        {});
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 41 &&
               out.gap_directions.size() == 1 &&
               rst_callbacks == std::vector<std::uint64_t>{41},
           "RST pending range was not closed and recorded once");
    out = rst_reassembler.Finish(rst_tuple, 43);
    Expect(out.gap_directions.empty() && rst_callbacks.size() == 1,
           "RST-cleared pending range was reported again by Finish");

    // FIN consumes one sequence number.  The peer's final pure ACK uses the
    // post-FIN sequence and must not be misclassified as a capture-loss gap.
    std::vector<std::uint64_t> fin_callbacks;
    TcpCausalReassembler fin_reassembler(
        [&](std::uint64_t ts) { fin_callbacks.push_back(ts); });
    const FourTuple fin_tuple{"tcp", "10.0.0.7", 50003, "10.0.0.8", 5432};
    out = fin_reassembler.Feed(
        fin_tuple,
        TcpPacket{Direction::kClientToServer, 100, true, false, false, false, 50},
        {});
    out = fin_reassembler.Feed(
        fin_tuple,
        TcpPacket{Direction::kClientToServer, 101, false, false, false, false, 51},
        Bytes("data"));
    Expect(Text(out.chunks.front().bytes) == "data", "FIN test payload");
    out = fin_reassembler.Feed(
        fin_tuple,
        TcpPacket{Direction::kClientToServer, 105, false, false, true, false, 52},
        {});
    Expect(out.chunks.empty() && fin_callbacks.empty(), "contiguous FIN emitted data or loss");
    out = fin_reassembler.Feed(
        fin_tuple,
        TcpPacket{Direction::kClientToServer, 106, false, false, false, false, 53},
        {});
    Expect(out.chunks.empty() && fin_callbacks.empty() && out.gap_directions.empty(),
           "pure ACK after FIN was misclassified as capture loss");

    // A fully overlapping retransmission can still carry the FIN at the next
    // expected sequence slot.  It must consume that slot rather than exposing a
    // spurious gap on the peer's following ACK.
    const FourTuple dup_fin_tuple{"tcp", "10.0.0.15", 50007,
                                  "10.0.0.16", 5432};
    fin_reassembler.Feed(
        dup_fin_tuple,
        TcpPacket{Direction::kClientToServer, 100, true, false, false, false, 55},
        {});
    out = fin_reassembler.Feed(
        dup_fin_tuple,
        TcpPacket{Direction::kClientToServer, 101, false, false, false, false, 56},
        Bytes("data"));
    Expect(out.chunks.size() == 1 && Text(out.chunks.front().bytes) == "data",
           "duplicate-FIN setup payload mismatch");
    out = fin_reassembler.Feed(
        dup_fin_tuple,
        TcpPacket{Direction::kClientToServer, 103, false, false, true, false, 57},
        Bytes("ta"));
    Expect(out.chunks.empty() && fin_callbacks.empty(),
           "duplicate payload with FIN emitted data or loss");
    out = fin_reassembler.Feed(
        dup_fin_tuple,
        TcpPacket{Direction::kClientToServer, 106, false, false, false, false, 58},
        {});
    Expect(out.chunks.empty() && fin_callbacks.empty() &&
               out.gap_directions.empty(),
           "ACK after duplicate payload FIN was misclassified as loss");
    out = fin_reassembler.Finish(dup_fin_tuple, 59);
    Expect(!out.capture_loss_new && out.gap_directions.empty(),
           "duplicate payload FIN left an unresolved gap");

    // A reordered FIN waits until the missing range is filled, then consumes
    // its slot without a spurious follow-on gap for the final ACK.
    const FourTuple queued_fin_tuple{"tcp", "10.0.0.9", 50004, "10.0.0.10", 5432};
    out = fin_reassembler.Feed(
        queued_fin_tuple,
        TcpPacket{Direction::kClientToServer, 200, true, false, false, false, 60},
        {});
    out = fin_reassembler.Feed(
        queued_fin_tuple,
        TcpPacket{Direction::kClientToServer, 204, false, false, true, false, 61},
        {});
    Expect(!out.capture_loss_new && fin_callbacks.empty(),
           "queued FIN notified capture loss before the gap was resolved");
    out = fin_reassembler.Feed(
        queued_fin_tuple,
        TcpPacket{Direction::kClientToServer, 201, false, false, false, false, 62},
        Bytes("abc"));
    Expect(Text(out.chunks.front().bytes) == "abc", "queued FIN gap fill");
    out = fin_reassembler.Feed(
        queued_fin_tuple,
        TcpPacket{Direction::kClientToServer, 205, false, false, false, false, 63},
        {});
    Expect(out.capture_loss_new == false && out.gap_directions.empty(),
           "ACK after queued FIN repeated the gap");

    // If the missing range is never delivered, Finish reports one capture-loss
    // gap using the timestamp of the first packet that exposed it.
    std::vector<std::uint64_t> lost_fin_callbacks;
    TcpCausalReassembler lost_fin_reassembler(
        [&](std::uint64_t ts) { lost_fin_callbacks.push_back(ts); });
    const FourTuple lost_fin_tuple{"tcp", "10.0.0.11", 50005,
                                   "10.0.0.12", 5432};
    lost_fin_reassembler.Feed(
        lost_fin_tuple,
        TcpPacket{Direction::kClientToServer, 300, true, false, false, false, 70},
        {});
    out = lost_fin_reassembler.Feed(
        lost_fin_tuple,
        TcpPacket{Direction::kClientToServer, 305, false, false, true, false, 71},
        {});
    Expect(!out.capture_loss_new && lost_fin_callbacks.empty(),
           "lost FIN gap notified before Finish");
    out = lost_fin_reassembler.Finish(lost_fin_tuple, 72);
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 71 &&
               out.gap_directions.size() == 1 &&
               lost_fin_callbacks == std::vector<std::uint64_t>{71},
           "unresolved FIN gap was not reported at Finish");

    // A forward RST sequence exposes an unseen payload range even when no
    // out-of-order payload was queued.
    std::vector<std::uint64_t> rst_gap_callbacks;
    TcpCausalReassembler rst_gap_reassembler(
        [&](std::uint64_t ts) { rst_gap_callbacks.push_back(ts); });
    const FourTuple rst_gap_tuple{"tcp", "10.0.0.13", 50006,
                                  "10.0.0.14", 5432};
    rst_gap_reassembler.Feed(
        rst_gap_tuple,
        TcpPacket{Direction::kClientToServer, 400, true, false, false, false, 80},
        {});
    out = rst_gap_reassembler.Feed(
        rst_gap_tuple,
        TcpPacket{Direction::kClientToServer, 406, false, false, false, true, 81},
        {});
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 81 &&
               rst_gap_callbacks == std::vector<std::uint64_t>{81},
           "forward RST gap was not reported");

    // A new SYN with a fresh ISN on the same canonical 4-tuple starts a new
    // connection generation.  Unresolved bytes from the previous generation
    // are closed as capture loss and cannot block the new sequence space.
    std::vector<std::uint64_t> reopen_callbacks;
    TcpCausalReassembler reopen(
        [&](std::uint64_t ts) { reopen_callbacks.push_back(ts); });
    const FourTuple reopen_tuple{"tcp", "10.0.0.17", 50008,
                                 "10.0.0.18", 5432};
    reopen.Feed(
        reopen_tuple,
        TcpPacket{Direction::kClientToServer, 100, true, false, false, false, 90},
        {});
    out = reopen.Feed(
        reopen_tuple,
        TcpPacket{Direction::kClientToServer, 105, false, false, false, false, 91},
        Bytes("old"));
    Expect(!out.capture_loss_new && out.chunks.empty(),
           "old generation gap notified before reopened SYN");
    out = reopen.Feed(
        reopen_tuple,
        TcpPacket{Direction::kClientToServer, 500, true, false, false, false, 92},
        {});
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 91 &&
               reopen_callbacks == std::vector<std::uint64_t>{91},
           "new SYN did not close the prior generation gap");
    out = reopen.Feed(
        reopen_tuple,
        TcpPacket{Direction::kClientToServer, 501, false, false, false, false, 93},
        Bytes("new"));
    Expect(out.chunks.size() == 1 && Text(out.chunks.front().bytes) == "new",
           "new SYN generation kept stale sequence state");
    out = reopen.Finish(reopen_tuple, 94);
    Expect(!out.capture_loss_new && out.gap_directions.empty() &&
               reopen_callbacks.size() == 1,
           "clean reopened generation reported a stale gap");
}

void TestCausalReassemblyAggregation() {
    std::vector<std::uint64_t> callbacks;
    TcpCausalReassembler reassembler(
        [&](std::uint64_t ts) { callbacks.push_back(ts); });
    const FourTuple both_directions{"tcp", "10.1.0.1", 55000,
                                    "10.1.0.2", 5432};
    reassembler.Feed(
        both_directions,
        TcpPacket{Direction::kClientToServer, 100, true, false, false, false,
                  100},
        {});
    reassembler.Feed(
        both_directions,
        TcpPacket{Direction::kClientToServer, 105, false, false, false, false,
                  200},
        Bytes("client-gap"));
    reassembler.Feed(
        both_directions,
        TcpPacket{Direction::kServerToClient, 500, false, false, false, false,
                  110},
        Bytes("ok"));
    reassembler.Feed(
        both_directions,
        TcpPacket{Direction::kServerToClient, 510, false, false, false, false,
                  150},
        Bytes("server-gap"));
    auto out = reassembler.Finish(both_directions, 999);
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 150,
           "two-direction Finish did not select the earlier gap timestamp");
    Expect(out.gap_directions.size() == 2 &&
               std::find(out.gap_directions.begin(), out.gap_directions.end(),
                         Direction::kClientToServer) !=
                   out.gap_directions.end() &&
               std::find(out.gap_directions.begin(), out.gap_directions.end(),
                         Direction::kServerToClient) !=
                   out.gap_directions.end(),
           "two-direction Finish dropped an unresolved direction");
    Expect(callbacks == std::vector<std::uint64_t>{150},
           "two-direction Finish did not invoke callback once with earliest time");
    out = reassembler.Finish(both_directions, 1000);
    Expect(!out.capture_loss_new && out.gap_directions.empty() &&
               callbacks.size() == 1,
           "repeated Finish duplicated two-direction capture loss");

    std::vector<std::uint64_t> multi_callbacks;
    TcpCausalReassembler multi(
        [&](std::uint64_t ts) { multi_callbacks.push_back(ts); });
    const FourTuple late_flow{"tcp", "10.1.0.3", 55001, "10.1.0.4", 5432};
    const FourTuple early_flow{"tcp", "10.1.0.5", 55002, "10.1.0.6", 5432};
    multi.Feed(
        late_flow,
        TcpPacket{Direction::kClientToServer, 100, true, false, false, false,
                  10},
        {});
    multi.Feed(
        late_flow,
        TcpPacket{Direction::kClientToServer, 104, false, false, false, false,
                  300},
        Bytes("late-gap"));
    multi.Feed(
        early_flow,
        TcpPacket{Direction::kClientToServer, 200, true, false, false, false,
                  11},
        {});
    multi.Feed(
        early_flow,
        TcpPacket{Direction::kClientToServer, 203, false, false, false, false,
                  250},
        Bytes("early-gap"));
    out = multi.FinishAll(500);
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 250 &&
               out.gap_directions.size() == 2,
           "FinishAll did not aggregate the minimum new-loss timestamp");
    Expect(multi_callbacks.size() == 2 &&
               std::find(multi_callbacks.begin(), multi_callbacks.end(), 250) !=
                   multi_callbacks.end() &&
               std::find(multi_callbacks.begin(), multi_callbacks.end(), 300) !=
                   multi_callbacks.end(),
           "FinishAll did not notify once per newly lost flow");
    out = multi.FinishAll(501);
    Expect(!out.capture_loss_new && out.capture_loss_ts_ns == 0 &&
               out.gap_directions.empty() && multi_callbacks.size() == 2,
           "repeated FinishAll resurrected or duplicated old loss");

    std::vector<std::uint64_t> rst_callbacks;
    TcpCausalReassembler rst(
        [&](std::uint64_t ts) { rst_callbacks.push_back(ts); });
    const FourTuple rst_flow{"tcp", "10.1.0.7", 55003, "10.1.0.8", 5432};
    rst.Feed(
        rst_flow,
        TcpPacket{Direction::kClientToServer, 10, true, false, false, false,
                  40},
        {});
    rst.Feed(
        rst_flow,
        TcpPacket{Direction::kClientToServer, 20, false, false, false, false,
                  41},
        Bytes("queued"));
    out = rst.Feed(
        rst_flow,
        TcpPacket{Direction::kClientToServer, 0, false, false, false, true,
                  42},
        {});
    Expect(out.capture_loss_new && out.capture_loss_ts_ns == 41 &&
               rst_callbacks == std::vector<std::uint64_t>{41},
           "RST did not notify pending range once before FinishAll");
    out = rst.FinishAll(50);
    Expect(!out.capture_loss_new && out.capture_loss_ts_ns == 0 &&
               out.gap_directions.empty() && rst_callbacks.size() == 1,
           "FinishAll resurrected an already-notified RST loss timestamp");
    out = rst.FinishAll(51);
    Expect(!out.capture_loss_new && out.capture_loss_ts_ns == 0 &&
               out.gap_directions.empty() && rst_callbacks.size() == 1,
           "repeated FinishAll after RST duplicated capture loss");
}

} // namespace

int main() {
    TestSha256();
    TestUnicode();
    TestSqlTemplate();
    TestProcNameAndHashes();
    TestSessionKeys();
    TestObservationValidation();
    TestPredicateParseBlindAndNormalization();
    TestEncryptedB7AndRecordScope();
    TestMssql0x0fAndErrorOwnership();
    TestMultiErrorMerge();
    TestCausalReassembly();
    TestCausalReassemblyAggregation();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    return 0;
}
