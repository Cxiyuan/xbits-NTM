#include "common/observation.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <string>
#include <unordered_set>

#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/session.h"
#include "common/sha256.h"
#include "common/unicode.h"

namespace xbits::db {
namespace {

bool ValidPrintableToken(std::string_view value, std::size_t max_size) {
    if (value.empty() || value.size() > max_size) {
        return false;
    }
    for (const unsigned char c : value) {
        if (c < 0x21 || c > 0x7e) {
            return false;
        }
    }
    return true;
}

bool IsLowerHex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool IsUpperAlphaNumeric(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
}

bool MatchesRedisRedactedKey(std::string_view value) {
    if (value == "***" || value == "[redacted]") {
        return true;
    }
    std::u32string points;
    if (!DecodeUtf8(value, &points) || points.size() < 2) {
        return false;
    }
    const char32_t first = points.front();
    if (!((first >= U'A' && first <= U'Z') ||
          (first >= U'a' && first <= U'z'))) {
        return false;
    }
    std::size_t suffix = 0;
    if (points.back() == U'*') {
        while (suffix < points.size() && points[points.size() - 1 - suffix] == U'*') {
            ++suffix;
        }
        if (suffix < 3) {
            return false;
        }
    } else if (points.back() == U'\u2026') {
        while (suffix < points.size() &&
               points[points.size() - 1 - suffix] == U'\u2026') {
            ++suffix;
        }
        if (suffix > 3) {
            return false;
        }
    } else {
        return false;
    }
    const std::size_t prefix_length = points.size() - suffix;
    if (prefix_length < 1 || prefix_length > 8) {
        return false;
    }
    auto allowed = [](char32_t c) {
        return (c >= U'A' && c <= U'Z') || (c >= U'a' && c <= U'z') ||
               c == U'_' || c == U'.' || c == U':' || c == U'/' ||
               c == U'@' || c == U'-';
    };
    for (std::size_t i = 1; i < prefix_length; ++i) {
        if (!allowed(points[i])) {
            return false;
        }
    }
    return true;
}

bool MatchesRedisErrorCode(std::string_view value) noexcept {
    static constexpr std::array<std::string_view, 27> kCodes{{
        "ERR", "ERR invalid password", "WRONGPASS", "NOAUTH", "NOPERM",
        "EXECABORT", "BUSY", "BUSYKEY", "BUSYGROUP", "LOADING",
        "MISCONF", "MASTERDOWN", "READONLY", "NOQUOTA", "CROSSSLOT",
        "TRYAGAIN", "MOVED", "ASK", "CLUSTERDOWN", "NOSCRIPT",
        "NOTBUSY", "UNKILLABLE", "WRONGTYPE", "OOM", "NOGROUP",
        "NOHELLO", "NOPROTO",
    }};
    return std::find(kCodes.begin(), kCodes.end(), value) != kCodes.end();
}

bool MatchesPattern(FieldPattern pattern, std::string_view value) {
    switch (pattern) {
    case FieldPattern::kNone:
        return true;
    case FieldPattern::kSha256Hex:
        return value.size() == 64 &&
               std::all_of(value.begin(), value.end(), IsLowerHex);
    case FieldPattern::kRawSqlRef: {
        constexpr std::string_view prefix = "raw-sql-ref:v1:sha256:";
        return value.size() == prefix.size() + 64 && value.starts_with(prefix) &&
               std::all_of(value.begin() + prefix.size(), value.end(), IsLowerHex);
    }
    case FieldPattern::kSqlstate:
        return value.size() == 5 &&
               std::all_of(value.begin(), value.end(), IsUpperAlphaNumeric);
    case FieldPattern::kIdentifier:
        return !value.empty() && value.front() >= 'A' && value.front() <= 'Z' &&
               std::all_of(value.begin() + 1, value.end(), [](char c) {
                   return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                          c == '_' || c == '.' || c == '-';
               });
    case FieldPattern::kRedisRedactedKey:
        return MatchesRedisRedactedKey(value);
    case FieldPattern::kRedisErrorCode:
        return MatchesRedisErrorCode(value);
    case FieldPattern::kHexCode:
        return value.size() >= 3 && value.size() <= 18 &&
               value.starts_with("0x") &&
               std::all_of(value.begin() + 2, value.end(), IsLowerHex);
    case FieldPattern::kOraCode:
        return value.size() == 9 && value.starts_with("ORA-") &&
               std::all_of(value.begin() + 4, value.end(), [](char c) {
                   return c >= '0' && c <= '9';
               });
    }
    return false;
}

bool ValidSafeString(std::string_view value) {
    // 4096 Unicode scalars can occupy at most 16384 UTF-8 bytes.  This is an
    // envelope guard; field-specific bounds are enforced by the catalog.
    constexpr std::size_t kMaxUtf8Bytes = 16384;
    if (value.size() > kMaxUtf8Bytes) {
        return false;
    }
    return value.find('\0') == std::string_view::npos;
}

bool ValidSessionKey(std::string_view value) {
    constexpr std::string_view prefix = "dbk1:";
    if (value.size() != prefix.size() + 64 || !value.starts_with(prefix)) {
        return false;
    }
    for (const char c : value.substr(prefix.size())) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool SameFieldValue(const FieldValue& left, const FieldValue& right) {
    if (left.index() == right.index()) {
        return left == right;
    }
    auto non_negative_integer = [](const FieldValue& value) {
        if (const auto* unsigned_value = std::get_if<std::uint64_t>(&value)) {
            return std::optional<std::uint64_t>(*unsigned_value);
        }
        if (const auto* signed_value = std::get_if<std::int64_t>(&value);
            signed_value != nullptr && *signed_value >= 0) {
            return std::optional<std::uint64_t>(
                static_cast<std::uint64_t>(*signed_value));
        }
        return std::optional<std::uint64_t>{};
    };
    const auto left_number = non_negative_integer(left);
    const auto right_number = non_negative_integer(right);
    return left_number.has_value() && right_number.has_value() &&
           *left_number == *right_number;
}

const CatalogField* FindCatalogFieldByName(std::string_view canonical_name) noexcept {
    for (const auto& field : CatalogFields()) {
        if (field.canonical_name == canonical_name) {
            return &field;
        }
    }
    return nullptr;
}

const FieldCell* FindUniqueCell(const std::vector<FieldCell>& block,
                                std::string_view canonical_name) {
    const FieldCell* found = nullptr;
    for (const auto& cell : block) {
        if (cell.canonical_name != canonical_name) {
            continue;
        }
        if (found != nullptr) {
            return nullptr;
        }
        found = &cell;
    }
    return found;
}

FieldCell MakeMergedErrorCell(std::string_view canonical_name,
                              const CatalogField* catalog_field,
                              FieldState state,
                              std::optional<FieldValue> value = std::nullopt,
                              std::optional<ReasonCode> reason_code = std::nullopt) {
    FieldCell cell;
    cell.canonical_name = std::string(canonical_name);
    cell.state = state;
    cell.value = std::move(value);
    cell.reason_code = reason_code;
    cell.witness_type =
        catalog_field != nullptr ? catalog_field->witness : WitnessType::kNone;
    if (state == FieldState::kPresent && catalog_field != nullptr &&
        catalog_field->has_normalization_version) {
        cell.normalization_version =
            std::string(catalog_field->normalization_version);
    }
    return cell;
}

void AddIssue(std::vector<ValidationIssue>& issues,
              std::string path,
              std::string message) {
    issues.push_back(ValidationIssue{std::move(path), std::move(message)});
}

std::optional<FieldCell> FindCell(const Observation& observation,
                                  std::string_view canonical_name) {
    for (const auto& cell : observation.fields) {
        if (cell.canonical_name == canonical_name) {
            return cell;
        }
    }
    return std::nullopt;
}

bool IsFaultReason(ReasonCode reason) noexcept {
    return reason == ReasonCode::kObjectTruncated ||
           reason == ReasonCode::kCaptureLoss ||
           reason == ReasonCode::kReassemblyIncomplete ||
           reason == ReasonCode::kMalformedRecord;
}

bool HasFaultReason(std::span<const ReasonCode> reasons) noexcept {
    return std::any_of(reasons.begin(), reasons.end(), IsFaultReason);
}

bool HasPredeliveryReason(std::span<const ReasonCode> reasons) noexcept {
    return std::any_of(reasons.begin(), reasons.end(), [](ReasonCode reason) {
        return reason == ReasonCode::kAnalyzerUnavailable ||
               reason == ReasonCode::kAnalyzerRecordMissing ||
               reason == ReasonCode::kObjectMissing;
    });
}

std::optional<std::string> StringValue(const FieldCell& cell) {
    if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
        return std::nullopt;
    }
    if (const auto* value = std::get_if<std::string>(&*cell.value)) {
        return *value;
    }
    return std::nullopt;
}

std::optional<bool> BoolValue(const FieldCell& cell) {
    if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
        return std::nullopt;
    }
    if (const auto* value = std::get_if<bool>(&*cell.value)) {
        return *value;
    }
    return std::nullopt;
}

std::optional<std::uint64_t> UintValue(const FieldCell& cell) {
    if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
        return std::nullopt;
    }
    if (const auto* value = std::get_if<std::uint64_t>(&*cell.value)) {
        return *value;
    }
    if (const auto* value = std::get_if<std::int64_t>(&*cell.value)) {
        if (*value >= 0) {
            return static_cast<std::uint64_t>(*value);
        }
    }
    return std::nullopt;
}

enum class PredicateTruth {
    kFalse,
    kTrue,
    kUnknown,
};

enum class EncryptionMode {
    kNone,
    kLoginOnly,
    kFull,
};

struct EncryptionContext {
    EncryptionMode mode = EncryptionMode::kNone;
    bool contradiction = false;
};

PredicateTruth EvaluatePredicate(const Observation& observation,
                                 const CatalogField& field) {
    if (field.predicate_op == PredicateOp::kAlways) {
        return PredicateTruth::kTrue;
    }
    const auto reference = FindCell(observation, field.predicate_field);
    if (!reference.has_value()) {
        return PredicateTruth::kUnknown;
    }
    if (reference->state == FieldState::kAbsent ||
        reference->state == FieldState::kNotApplicable) {
        return PredicateTruth::kFalse;
    }
    if (reference->state != FieldState::kPresent) {
        return PredicateTruth::kUnknown;
    }
    const auto value = StringValue(*reference);
    if (!value.has_value()) {
        // Predicate comparison values are strings.  A present non-string cell
        // is invalid on its own and cannot match an eq/in value.
        return PredicateTruth::kFalse;
    }
    const auto values = CatalogPredicateValues(field);
    const bool match =
        std::find(values.begin(), values.end(), *value) != values.end();
    return match ? PredicateTruth::kTrue : PredicateTruth::kFalse;
}

bool IndexPresent(const Observation& observation, std::string_view name) {
    const auto cell = FindCell(observation, name);
    return cell.has_value() && UintValue(*cell).has_value();
}

bool IsEncryptionPredeliveryReason(ReasonCode reason) noexcept {
    return reason == ReasonCode::kAnalyzerUnavailable ||
           reason == ReasonCode::kAnalyzerRecordMissing ||
           reason == ReasonCode::kObjectMissing;
}

bool IsMssqlErrorAttachmentReason(ReasonCode reason) noexcept {
    return IsFaultReason(reason) ||
           reason == ReasonCode::kFieldDecodeUnsupported;
}

bool IsErrorResponseField(Protocol protocol, std::string_view name) {
    if (protocol == Protocol::kPostgresql) {
        return name == "postgresql.sqlstate" ||
               name == "postgresql.error_message_sha256" ||
               name == "postgresql.error_phase";
    }
    if (protocol == Protocol::kRedis) {
        return name == "redis.error_code" ||
               name == "redis.error_message_sha256" ||
               name == "redis.error_phase";
    }
    if (protocol == Protocol::kMysql) {
        return name == "mysql.errno" || name == "mysql.sqlstate" ||
               name == "mysql.error_phase";
    }
    if (protocol == Protocol::kMssql) {
        return name == "mssql.error_number" ||
               name == "mssql.error_message_sha256" ||
               name == "mssql.error_phase" ||
               name == "mssql.error_severity" ||
               name == "mssql.error_state" || name == "mssql.error_line";
    }
    if (protocol == Protocol::kOracle) {
        return name == "oracle.error_code" ||
               name == "oracle.error_phase" ||
               name == "oracle.error_message_sha256";
    }
    return false;
}

bool IsOracleParserGapField(std::string_view name) noexcept {
    return name == "oracle.statement_kind" || name == "oracle.sql_class";
}

bool IsOracleParserGapAllowedReason(ReasonCode reason) noexcept {
    return reason == ReasonCode::kAnalyzerUnavailable ||
           reason == ReasonCode::kAnalyzerRecordMissing ||
           reason == ReasonCode::kObjectMissing ||
           reason == ReasonCode::kEncryptedContent || IsFaultReason(reason) ||
           reason == ReasonCode::kFieldDecodeUnsupported;
}

enum class HashPlainNormalization {
    kSqlTemplate,
    kRpcProcName,
};

void ValidateHashPair(const Observation& observation,
                      std::string_view plain_name,
                      std::string_view hash_name,
                      HashPlainNormalization normalization,
                      std::vector<ValidationIssue>& issues) {
    const auto plain = FindCell(observation, plain_name);
    const auto hash = FindCell(observation, hash_name);
    if (!plain.has_value() && !hash.has_value()) {
        return;
    }
    if (!plain.has_value() || !hash.has_value()) {
        AddIssue(issues, "fields",
                 std::string(plain_name) + " and " + std::string(hash_name) +
                     " must be emitted together");
        return;
    }
    if (plain->state != hash->state || plain->reason_code != hash->reason_code) {
        AddIssue(issues, "fields",
                 std::string(plain_name) + " and " + std::string(hash_name) +
                     " must have identical state and reason code");
        return;
    }
    if (plain->state != FieldState::kPresent) {
        return;
    }
    const auto plain_value = StringValue(*plain);
    const auto hash_value = StringValue(*hash);
    if (!plain_value.has_value() || !hash_value.has_value()) {
        return;
    }
    if (normalization == HashPlainNormalization::kSqlTemplate) {
        const auto normalized = NormalizeSqlTemplate(*plain_value);
        if (normalized.status != AlgorithmStatus::kOk ||
            normalized.sql_template != *plain_value) {
            AddIssue(issues, "fields",
                     std::string(plain_name) +
                         " must equal the exact sql-template-v1 output");
        }
    } else {
        const auto normalized = NormalizeRpcProcNameUtf8(*plain_value);
        if (normalized.status != AlgorithmStatus::kOk ||
            normalized.proc_name != *plain_value) {
            AddIssue(issues, "fields",
                     std::string(plain_name) +
                         " must equal the exact proc-name-v1 output");
        }
    }
    if (Sha256Hex(*plain_value) != *hash_value) {
        AddIssue(issues, "fields",
                 std::string(hash_name) + " must equal SHA-256 of the emitted " +
                     std::string(plain_name));
    }
}

void ValidatePredicate(const Observation& observation,
                       const CatalogField& field,
                       const FieldCell& cell,
                       std::vector<ValidationIssue>& issues) {
    if (field.predicate_op == PredicateOp::kAlways) {
        return;
    }
    const PredicateTruth truth = EvaluatePredicate(observation, field);
    if (truth == PredicateTruth::kFalse &&
        cell.state != FieldState::kNotApplicable) {
        AddIssue(issues, "fields", cell.canonical_name +
                                     " must be not_applicable when its predicate is false");
    }
    if (truth == PredicateTruth::kTrue &&
        cell.state == FieldState::kNotApplicable) {
        AddIssue(issues, "fields", cell.canonical_name +
                                     " cannot be not_applicable unless its predicate is false");
    }
    if (truth == PredicateTruth::kUnknown &&
        cell.state != FieldState::kNotObserved) {
        AddIssue(issues, "fields", cell.canonical_name +
                                     " must be not_observed when its applicability predicate is unknown");
    }
}

void ValidateRecordScope(const Observation& observation,
                         std::vector<ValidationIssue>& issues) {
    const std::string prefix(ToString(observation.protocol));
    const auto error_phase_cell = FindCell(observation, prefix + ".error_phase");
    const auto error_phase = error_phase_cell.has_value()
                                 ? StringValue(*error_phase_cell)
                                 : std::nullopt;
    const bool has_resultset_index =
        IndexPresent(observation, prefix + ".resultset_index");
    const std::string result_key = observation.protocol == Protocol::kRedis
                                       ? "redis.pipeline_index"
                                       : prefix + ".statement_index";
    for (const auto& cell : observation.fields) {
        const auto* field =
            FindCatalogField(observation.protocol, cell.canonical_name);
        if (field == nullptr) {
            continue;
        }
        if (observation.record_kind == RecordKind::kSession) {
            if (field->scope == FieldScope::kSession) {
                continue;
            }
            if (IsErrorResponseField(observation.protocol, cell.canonical_name) &&
                (!error_phase.has_value() || *error_phase == "auth" ||
                 *error_phase == "protocol")) {
                continue;
            }
            AddIssue(issues, "fields/" + cell.canonical_name,
                     "session record may contain session-scoped fields and auth/protocol error response cells only");
        } else if (observation.record_kind == RecordKind::kStatement ||
                   observation.record_kind == RecordKind::kCommand) {
            if (field->scope == FieldScope::kStatement) {
                continue;
            }
            if (IsErrorResponseField(observation.protocol, cell.canonical_name) &&
                !has_resultset_index &&
                (!error_phase.has_value() || *error_phase == "statement" ||
                 *error_phase == "protocol")) {
                continue;
            }
            AddIssue(issues, "fields/" + cell.canonical_name,
                     "statement record may contain statement-scoped fields and no-result-set error response cells only");
        } else if (observation.record_kind == RecordKind::kResultSet) {
            if (field->scope == FieldScope::kResult ||
                cell.canonical_name == result_key) {
                continue;
            }
            AddIssue(issues, "fields/" + cell.canonical_name,
                     "result-set record may contain result-scoped fields and its record key only");
        }
    }
}

void ValidateMssqlErrorOwnership(const Observation& observation,
                                std::vector<ValidationIssue>& issues) {
    static constexpr std::array<std::string_view, 6> kErrorFields{{
        "mssql.error_number",
        "mssql.error_message_sha256",
        "mssql.error_phase",
        "mssql.error_severity",
        "mssql.error_state",
        "mssql.error_line",
    }};
    bool attached = false;
    for (const auto name : kErrorFields) {
        if (name == "mssql.error_phase") {
            continue;
        }
        const auto cell = FindCell(observation, name);
        if (!cell.has_value()) {
            continue;
        }
        if (cell->state == FieldState::kPresent ||
            (cell->state == FieldState::kNotObserved &&
             cell->reason_code.has_value() &&
             IsMssqlErrorAttachmentReason(*cell->reason_code))) {
            attached = true;
            break;
        }
    }
    const auto phase_cell = FindCell(observation, "mssql.error_phase");
    const auto phase = phase_cell.has_value() ? StringValue(*phase_cell) : std::nullopt;
    if (!attached) {
        if (!phase.has_value() || *phase == "protocol") {
            return;
        }
        // A lone auth/statement (or invalid) phase proves that an ERROR token
        // is being referenced, so all six token-owned cells are mandatory.
        attached = true;
    }
    for (const auto name : kErrorFields) {
        const auto cell = FindCell(observation, name);
        if (!cell.has_value()) {
            AddIssue(issues, "fields", std::string(name) +
                                         " cell is required when a TDS ERROR token is attached");
            continue;
        }
        if (cell->state == FieldState::kPresent) {
            continue;
        }
        if (cell->state == FieldState::kNotObserved &&
            cell->reason_code.has_value() &&
            (IsMssqlErrorAttachmentReason(*cell->reason_code) ||
             *cell->reason_code == ReasonCode::kFieldEnumUnknown)) {
            continue;
        }
        AddIssue(issues, "fields/" + std::string(name),
                 "attached TDS ERROR token requires present or not_observed with DFU/malformed/fault evidence");
    }
    const bool has_statement = IndexPresent(observation, "mssql.statement_index");
    const bool has_result = IndexPresent(observation, "mssql.resultset_index");
    if (!phase.has_value()) {
        if (observation.record_kind == RecordKind::kSession &&
            (has_statement || has_result)) {
            AddIssue(issues, "record_kind",
                     "session-owned TDS error must not carry child indices");
        } else if (observation.record_kind == RecordKind::kStatement && has_result) {
            AddIssue(issues, "fields",
                     "statement-owned TDS error must not carry resultset_index");
        } else if (observation.record_kind == RecordKind::kResultSet &&
                   !(has_statement && has_result)) {
            AddIssue(issues, "fields",
                     "resultset-owned TDS error requires statement_index and resultset_index");
        }
        return;
    }
    if (*phase == "auth") {
        if (observation.record_kind != RecordKind::kSession || has_statement ||
            has_result) {
            AddIssue(issues, "record_kind",
                     "auth-phase TDS error must attach to a session without child indices");
        }
    } else if (*phase == "statement") {
        if (observation.record_kind == RecordKind::kStatement && has_result) {
            AddIssue(issues, "fields",
                     "statement-owned TDS error must not carry resultset_index");
        } else if (observation.record_kind == RecordKind::kResultSet) {
            if (!(has_statement && has_result)) {
                AddIssue(issues, "fields",
                         "resultset-owned TDS error requires statement_index and resultset_index");
            }
        } else if (observation.record_kind != RecordKind::kStatement) {
            AddIssue(issues, "record_kind",
                     "statement-phase TDS error must attach to statement or result_set");
        }
    } else if (*phase == "protocol") {
        return;
    } else {
        AddIssue(issues, "fields/mssql.error_phase",
                 "must be auth, statement, or protocol");
    }
}

void ValidateIndexMirror(const Observation& observation,
                         std::optional<std::uint64_t> mirrored,
                         std::string_view canonical_name,
                         std::vector<ValidationIssue>& issues) {
    if (!mirrored.has_value()) {
        return;
    }
    const auto cell = FindCell(observation, canonical_name);
    if (!cell.has_value()) {
        AddIssue(issues, "fields", std::string(canonical_name) + " mirror has no canonical cell");
        return;
    }
    if (cell->state != FieldState::kPresent || !cell->value.has_value()) {
        AddIssue(issues, "fields", std::string(canonical_name) + " mirror must match a present cell");
        return;
    }
    bool agrees = false;
    if (const auto* unsigned_value =
            std::get_if<std::uint64_t>(&*cell->value)) {
        agrees = *unsigned_value == *mirrored;
    } else if (const auto* signed_value =
                   std::get_if<std::int64_t>(&*cell->value)) {
        agrees = *signed_value >= 0 &&
                 static_cast<std::uint64_t>(*signed_value) == *mirrored;
    }
    if (!agrees) {
        AddIssue(issues, "fields", std::string(canonical_name) + " mirror value differs from cell");
    }
}

void ValidateMssql0x0F(const Observation& observation,
                       std::vector<ValidationIssue>& issues) {
    static constexpr std::array<std::string_view, 5> kAffectedFields{{
        "mssql.rpc_proc_name",
        "mssql.rpc_proc_name_sha256",
        "mssql.sql_template",
        "mssql.sql_sha256",
        "mssql.sql_class",
    }};
    const auto packet = FindCell(observation, "mssql.tds_packet_type");
    if (!packet.has_value()) {
        return;
    }
    if (packet->state == FieldState::kPresent) {
        const auto value = StringValue(*packet);
        if (value.has_value() &&
            (*value == "rpc_batch" || *value == "federated_auth")) {
            AddIssue(issues, "fields/mssql.tds_packet_type",
                     "0x0F is ambiguous and must not be guessed");
        }
    }
    if (packet->state != FieldState::kNotObserved ||
        packet->reason_code != ReasonCode::kFieldDecodeUnsupported) {
        return;
    }
    for (const auto name : kAffectedFields) {
        const auto cell = FindCell(observation, name);
        if (!cell.has_value()) {
            continue;
        }
        if (cell->state != FieldState::kNotObserved ||
            cell->reason_code != ReasonCode::kFieldDecodeUnsupported) {
            AddIssue(issues, "fields/" + std::string(name),
                     "0x0F-affected SQL/RPC field must fail closed with R_FIELD_DECODE_UNSUPPORTED");
        }
    }
    const auto phase = FindCell(observation, "mssql.error_phase");
    if (phase.has_value() && phase->state == FieldState::kPresent) {
        const auto phase_value = StringValue(*phase);
        if (!phase_value.has_value() || *phase_value != "protocol") {
            AddIssue(issues, "fields/mssql.error_phase",
                     "ambiguous 0x0F packet requires error_phase=protocol when emitted");
        }
    }
}

bool ProtocolDecodeFault(const Observation& observation) {
    // error_phase=protocol is also the phase of a decodable protocol ERROR
    // response.  A decode fault needs explicit fault evidence: a record-level
    // R_FIELD_DECODE_UNSUPPORTED or the ambiguous MSSQL 0x0F packet marker.
    if (std::find(observation.record_reason_codes.begin(),
                  observation.record_reason_codes.end(),
                  ReasonCode::kFieldDecodeUnsupported) !=
        observation.record_reason_codes.end()) {
        return true;
    }
    const auto packet = FindCell(observation, "mssql.tds_packet_type");
    return packet.has_value() && packet->state == FieldState::kNotObserved &&
           packet->reason_code == ReasonCode::kFieldDecodeUnsupported;
}

EncryptionContext ComputeEncryptionContext(const Observation& observation) {
    const std::string prefix(ToString(observation.protocol));
    auto present_bool = [&](std::string_view name) -> std::optional<bool> {
        const auto cell = FindCell(observation, prefix + "." + std::string(name));
        return cell.has_value() ? BoolValue(*cell) : std::nullopt;
    };
    if (observation.protocol == Protocol::kPostgresql ||
        observation.protocol == Protocol::kMysql) {
        const auto negotiated = present_bool("ssl_negotiated");
        const auto requested = present_bool("ssl_requested");
        if (negotiated.has_value() && *negotiated) {
            return EncryptionContext{
                EncryptionMode::kFull,
                requested.has_value() && !*requested,
            };
        }
        return {};
    }
    if (observation.protocol == Protocol::kRedis) {
        const auto tls = present_bool("tls_detected");
        return EncryptionContext{
            tls.has_value() && *tls ? EncryptionMode::kFull : EncryptionMode::kNone,
            false,
        };
    }
    if (observation.protocol == Protocol::kMssql) {
        const auto session_cell = FindCell(observation, "mssql.session_encryption");
        const auto session = session_cell.has_value()
                                 ? StringValue(*session_cell)
                                 : std::nullopt;
        const auto tls = present_bool("tls_negotiated");
        if (session.has_value() && *session == "full") {
            return EncryptionContext{
                EncryptionMode::kFull,
                tls.has_value() && !*tls,
            };
        }
        if (session.has_value() && *session == "login_only") {
            return EncryptionContext{
                EncryptionMode::kLoginOnly,
                tls.has_value() && !*tls,
            };
        }
        if (session.has_value() && *session == "none") {
            return EncryptionContext{
                EncryptionMode::kNone,
                tls.has_value() && *tls,
            };
        }
        return EncryptionContext{
            tls.has_value() && *tls ? EncryptionMode::kFull : EncryptionMode::kNone,
            false,
        };
    }
    if (observation.protocol == Protocol::kOracle) {
        const auto tls = present_bool("tls_negotiated");
        const auto native = present_bool("native_encryption");
        const bool tls_on = tls.has_value() && *tls;
        const bool native_on = native.has_value() && *native;
        if (tls_on && native_on) {
            return EncryptionContext{EncryptionMode::kFull, true};
        }
        return EncryptionContext{
            tls_on || native_on ? EncryptionMode::kFull : EncryptionMode::kNone,
            false,
        };
    }
    return {};
}

std::optional<Visibility> FaultVisibility(
    const std::vector<ReasonCode>& reasons) {
    for (const auto reason : reasons) {
        switch (reason) {
        case ReasonCode::kObjectTruncated:
        case ReasonCode::kReassemblyIncomplete:
            return Visibility::kTruncated;
        case ReasonCode::kCaptureLoss:
            return Visibility::kCaptureLoss;
        case ReasonCode::kMalformedRecord:
            return Visibility::kMalformed;
        default:
            break;
        }
    }
    return std::nullopt;
}

void ValidateEncryptedFields(const Observation& observation,
                             EncryptionMode mode,
                             std::vector<ValidationIssue>& issues) {
    if (observation.record_kind != RecordKind::kSession &&
        observation.visibility == Visibility::kEncrypted) {
        AddIssue(issues, "visibility",
                 "encrypted visibility is only allowed on db.session; encrypted child record keys are inner content");
        return;
    }
    if (mode == EncryptionMode::kNone) {
        for (const auto& cell : observation.fields) {
            if (cell.state == FieldState::kNotObserved &&
                cell.reason_code == ReasonCode::kEncryptedContent) {
                AddIssue(issues, "fields/" + cell.canonical_name,
                         "R_ENCRYPTED_CONTENT requires established wire encryption evidence");
            }
        }
        return;
    }
    if (mode == EncryptionMode::kLoginOnly) {
        return;
    }
    const std::string outcome_name =
        std::string(ToString(observation.protocol)) + ".connection_outcome";
    const auto tls = FindCell(observation, "oracle.tls_negotiated");
    const bool tcps = observation.protocol == Protocol::kOracle &&
                      tls.has_value() && BoolValue(*tls) == std::optional<bool>{true};
    for (const auto& cell : observation.fields) {
        bool whitelisted = cell.canonical_name == outcome_name;
        if (!whitelisted && tcps) {
            whitelisted = cell.canonical_name == "oracle.tls_negotiated";
        } else if (!whitelisted && !tcps) {
            const auto* field = FindCatalogField(observation.protocol,
                                                 cell.canonical_name);
            whitelisted = field != nullptr && field->pre_encryption_preserved;
        }
        if (whitelisted) {
            continue;
        }
        if (cell.state == FieldState::kPresent) {
            AddIssue(issues, "fields/" + cell.canonical_name,
                     "non-whitelisted field cannot be present in an encrypted session");
        } else if (cell.state == FieldState::kNotObserved) {
            const bool allowed_reason =
                cell.reason_code.has_value() &&
                (IsEncryptionPredeliveryReason(*cell.reason_code) ||
                 *cell.reason_code == ReasonCode::kEncryptedContent);
            if (!allowed_reason) {
                AddIssue(issues, "fields/" + cell.canonical_name,
                         "hidden inner field must use R_ENCRYPTED_CONTENT unless a higher-precedence pre-delivery reason applies");
            }
        } else {
            AddIssue(issues, "fields/" + cell.canonical_name,
                     "hidden inner field must be not_observed rather than absent/not_applicable");
        }
    }
}

void ValidateNegativeEncryptionFault(const Observation& observation,
                                     std::vector<ValidationIssue>& issues) {
    const std::string prefix = std::string(ToString(observation.protocol)) + ".";
    static constexpr std::array<std::string_view, 4> kNames{{
        "ssl_negotiated",
        "tls_detected",
        "tls_negotiated",
        "session_encryption",
    }};
    for (const auto name : kNames) {
        const std::string full_name = prefix + std::string(name);
        const auto cell = FindCell(observation, full_name);
        if (!cell.has_value() || cell->state != FieldState::kPresent) {
            continue;
        }
        const auto bool_value = BoolValue(*cell);
        const auto string_value = StringValue(*cell);
        const bool negative = (bool_value.has_value() && !*bool_value) ||
                              (full_name == "mssql.session_encryption" &&
                               string_value == "none");
        if (negative) {
            AddIssue(issues, "fields/" + full_name,
                     "negative encryption state cannot be present when fault evidence exists");
        }
    }
    const std::string native_name = prefix + "native_encryption";
    const auto native = FindCell(observation, native_name);
    if (native.has_value() && BoolValue(*native) == std::optional<bool>{false}) {
        AddIssue(issues, "fields/" + native_name,
                 "negative encryption state cannot be present when fault evidence exists");
    }
}

void ValidateOracleParserGapContext(
    const Observation& observation,
    const std::vector<ReasonCode>& expected_health,
    EncryptionMode encryption_mode,
    bool protocol_decode_fault,
    std::vector<ValidationIssue>& issues) {
    if (observation.protocol != Protocol::kOracle) {
        return;
    }
    std::vector<ReasonCode> predelivery;
    std::vector<ReasonCode> active_faults;
    for (const auto reason : expected_health) {
        if (IsEncryptionPredeliveryReason(reason)) {
            predelivery.push_back(reason);
        }
        if (IsFaultReason(reason)) {
            active_faults.push_back(reason);
        }
    }
    if (protocol_decode_fault &&
        std::find(active_faults.begin(), active_faults.end(),
                  ReasonCode::kFieldDecodeUnsupported) == active_faults.end()) {
        active_faults.push_back(ReasonCode::kFieldDecodeUnsupported);
    }
    static constexpr std::array<std::string_view, 2> kGapFields{{
        "oracle.statement_kind",
        "oracle.sql_class",
    }};
    for (const auto name : kGapFields) {
        const auto cell = FindCell(observation, name);
        if (!cell.has_value() || !cell->reason_code.has_value()) {
            continue;
        }
        const auto reason = *cell->reason_code;
        bool valid = false;
        if (!predelivery.empty()) {
            valid = IsEncryptionPredeliveryReason(reason);
        } else if (encryption_mode == EncryptionMode::kFull ||
                   (observation.record_kind != RecordKind::kSession &&
                    observation.visibility == Visibility::kEncrypted)) {
            valid = reason == ReasonCode::kEncryptedContent ||
                    IsEncryptionPredeliveryReason(reason);
        } else if (!active_faults.empty()) {
            valid = std::find(active_faults.begin(), active_faults.end(),
                              reason) != active_faults.end() ||
                    IsEncryptionPredeliveryReason(reason);
        } else {
            valid = reason == ReasonCode::kFieldDecodeUnsupported;
        }
        if (!valid) {
            AddIssue(issues, "fields/" + std::string(name) + "/reason_code",
                     "Oracle parser-gap field must use the context-appropriate ranked reason");
        }
    }
}

std::map<std::string, std::string> ExpectedNormalizationVersions(
    const Observation& observation) {
    std::map<std::string, std::string> versions;
    for (const auto& cell : observation.fields) {
        if (cell.state != FieldState::kPresent) {
            continue;
        }
        const auto* field =
            FindCatalogField(observation.protocol, cell.canonical_name);
        if (field != nullptr && field->has_normalization_version) {
            versions[cell.canonical_name] =
                std::string(field->normalization_version);
        }
    }
    return versions;
}

void ValidateOutcome(const Observation& observation,
                     const std::vector<ReasonCode>& expected_health,
                     std::vector<ValidationIssue>& issues) {
    const std::string protocol(ToString(observation.protocol));
    const std::string outcome_name = protocol + ".connection_outcome";
    const auto outcome = FindCell(observation, outcome_name);
    const auto outcome_value = outcome.has_value()
                                   ? StringValue(*outcome)
                                   : std::nullopt;
    const bool fault_present = HasFaultReason(expected_health);
    const bool protocol_decode_fault = ProtocolDecodeFault(observation);
    const auto encryption = ComputeEncryptionContext(observation);
    const bool has_predelivery = HasPredeliveryReason(expected_health);
    const bool primary_predelivery =
        !expected_health.empty() &&
        IsEncryptionPredeliveryReason(expected_health.front());
    const bool causes_incomplete = fault_present || protocol_decode_fault;
    const bool is_session_record =
        observation.record_kind == RecordKind::kSession;

    if (encryption.contradiction) {
        AddIssue(issues, "fields",
                 "negotiated encryption state contradicts a present negative or conflicting value");
    }
    ValidateEncryptedFields(observation, encryption.mode, issues);
    if (causes_incomplete) {
        ValidateNegativeEncryptionFault(observation, issues);
    }
    if (observation.visibility == Visibility::kAnalyzerUnavailable &&
        !has_predelivery) {
        AddIssue(issues, "visibility",
                 "analyzer_unavailable requires a pre-delivery reason");
    }
    if (!expected_health.empty() &&
        expected_health.front() == ReasonCode::kAnalyzerUnavailable &&
        observation.visibility != Visibility::kAnalyzerUnavailable) {
        AddIssue(issues, "visibility",
                 "R_ANALYZER_UNAVAILABLE requires analyzer_unavailable visibility");
    }

    if (primary_predelivery) {
        if (outcome.has_value() && outcome->state == FieldState::kPresent) {
            AddIssue(issues, "fields/" + outcome_name,
                     "pre-delivery evidence outranks a present connection outcome");
        } else if (outcome.has_value() &&
                   outcome->state == FieldState::kNotObserved &&
                   (!outcome->reason_code.has_value() ||
                    !IsEncryptionPredeliveryReason(*outcome->reason_code))) {
            AddIssue(issues, "fields/" + outcome_name,
                     "pre-delivery evidence requires a pre-delivery reason on connection_outcome");
        }
        ValidateOracleParserGapContext(observation, expected_health,
                                       encryption.mode, protocol_decode_fault,
                                       issues);
        return;
    }

    if (causes_incomplete) {
        if (is_session_record && outcome_value != "incomplete") {
            AddIssue(issues, "fields/" + outcome_name,
                     "fault evidence requires present connection_outcome=incomplete");
        }
        auto expected_visibility = FaultVisibility(expected_health);
        if (protocol_decode_fault && !expected_visibility.has_value()) {
            expected_visibility = Visibility::kMalformed;
        }
        if (expected_visibility.has_value() &&
            observation.visibility != *expected_visibility) {
            AddIssue(issues, "visibility",
                     "must reflect the highest-precedence fault (truncated, capture_loss, or malformed)");
        }
    } else {
        if (outcome_value == "incomplete") {
            AddIssue(issues, "fields/" + outcome_name,
                     "incomplete requires a fault or protocol decode-failure reason");
        }
        if (observation.visibility == Visibility::kTruncated ||
            observation.visibility == Visibility::kCaptureLoss ||
            observation.visibility == Visibility::kMalformed) {
            AddIssue(issues, "visibility",
                     "fault visibility requires a matching fault or decode-failure reason");
        }
    }

    if (outcome_value == "encrypted") {
        if (causes_incomplete) {
            AddIssue(issues, "fields/" + outcome_name,
                     "encrypted is forbidden when fault evidence exists");
        }
        if (encryption.mode != EncryptionMode::kFull) {
            AddIssue(issues, "fields/" + outcome_name,
                     "encrypted requires established full-session wire encryption evidence");
        }
    } else if (is_session_record && encryption.mode == EncryptionMode::kFull &&
               !causes_incomplete) {
        if (outcome_value != "encrypted") {
            AddIssue(issues, "fields/" + outcome_name,
                     "established encryption requires present connection_outcome=encrypted");
        }
        if (observation.visibility != Visibility::kEncrypted) {
            AddIssue(issues, "visibility",
                     "established complete encryption requires encrypted visibility");
        }
    }
    if (is_session_record && observation.visibility == Visibility::kEncrypted &&
        encryption.mode != EncryptionMode::kFull) {
        AddIssue(issues, "visibility",
                 "encrypted visibility requires full-session encryption evidence");
    }
    if (is_session_record && observation.visibility == Visibility::kEncrypted) {
        if (causes_incomplete) {
            AddIssue(issues, "fields/" + outcome_name,
                     "encrypted visibility is forbidden for a fault");
        }
        if (outcome_value != "encrypted") {
            AddIssue(issues, "fields/" + outcome_name,
                     "encrypted visibility requires encrypted outcome");
        }
    }
    if (outcome_value == "ok") {
        if (has_predelivery || encryption.mode == EncryptionMode::kFull ||
            observation.visibility != Visibility::kClear) {
            AddIssue(issues, "fields/" + outcome_name,
                     "ok requires a complete clear observation with no unresolved protocol fault");
        }
    }
    if (encryption.mode == EncryptionMode::kLoginOnly) {
        if (outcome_value == "encrypted") {
            AddIssue(issues, "fields/" + outcome_name,
                     "MSSQL login_only cannot emit encrypted connection_outcome");
        }
        if (observation.visibility == Visibility::kEncrypted) {
            AddIssue(issues, "visibility",
                     "MSSQL login_only follows the post-login clear visibility");
        }
    }
    ValidateOracleParserGapContext(observation, expected_health,
                                   encryption.mode, protocol_decode_fault,
                                   issues);
}

} // namespace

std::string_view ToString(Protocol protocol) noexcept {
    switch (protocol) {
    case Protocol::kPostgresql: return "postgresql";
    case Protocol::kMysql: return "mysql";
    case Protocol::kRedis: return "redis";
    case Protocol::kMssql: return "mssql";
    case Protocol::kOracle: return "oracle";
    }
    return "";
}

std::string_view ToString(Direction direction) noexcept {
    return direction == Direction::kClientToServer ? "client_to_server" : "server_to_client";
}

std::string_view ToString(RecordKind kind) noexcept {
    switch (kind) {
    case RecordKind::kSession: return "db.session";
    case RecordKind::kStatement: return "db.statement";
    case RecordKind::kCommand: return "db.command";
    case RecordKind::kResultSet: return "db.result_set";
    }
    return "";
}

std::string_view ToString(Visibility visibility) noexcept {
    switch (visibility) {
    case Visibility::kClear: return "clear";
    case Visibility::kEncrypted: return "encrypted";
    case Visibility::kTruncated: return "truncated";
    case Visibility::kCaptureLoss: return "capture_loss";
    case Visibility::kMalformed: return "malformed";
    case Visibility::kAnalyzerUnavailable: return "analyzer_unavailable";
    }
    return "";
}

std::string_view ToString(FieldState state) noexcept {
    switch (state) {
    case FieldState::kPresent: return "present";
    case FieldState::kNotObserved: return "not_observed";
    case FieldState::kAbsent: return "absent";
    case FieldState::kNotApplicable: return "not_applicable";
    }
    return "";
}

std::string_view ToString(WitnessType witness) noexcept {
    switch (witness) {
    case WitnessType::kWireField: return "wire_field";
    case WitnessType::kDerivedProtocolState: return "derived_protocol_state";
    case WitnessType::kCountOnly: return "count_only";
    case WitnessType::kHashOnly: return "hash_only";
    case WitnessType::kNone: return "none";
    }
    return "";
}

std::string_view ToString(ReasonCode reason) noexcept {
    switch (reason) {
    case ReasonCode::kAnalyzerUnavailable: return "R_ANALYZER_UNAVAILABLE";
    case ReasonCode::kAnalyzerRecordMissing: return "R_ANALYZER_RECORD_MISSING";
    case ReasonCode::kObjectMissing: return "R_OBJECT_MISSING";
    case ReasonCode::kEncryptedContent: return "R_ENCRYPTED_CONTENT";
    case ReasonCode::kObjectTruncated: return "R_OBJECT_TRUNCATED";
    case ReasonCode::kCaptureLoss: return "R_CAPTURE_LOSS";
    case ReasonCode::kReassemblyIncomplete: return "R_REASSEMBLY_INCOMPLETE";
    case ReasonCode::kMalformedRecord: return "R_MALFORMED_RECORD";
    case ReasonCode::kFieldDecodeUnsupported: return "R_FIELD_DECODE_UNSUPPORTED";
    case ReasonCode::kFieldEnumUnknown: return "R_FIELD_ENUM_UNKNOWN";
    case ReasonCode::kFieldStructurallyAbsent: return "R_FIELD_STRUCTURALLY_ABSENT";
    case ReasonCode::kFieldNotApplicable: return "R_FIELD_NOT_APPLICABLE";
    }
    return "";
}

std::string_view ToString(SessionMissingReason reason) noexcept {
    return ToString(ToReasonCode(reason));
}

std::optional<Protocol> ParseProtocol(std::string_view value) noexcept {
    static constexpr std::array<std::pair<std::string_view, Protocol>, 5> kProtocols{{
        {"postgresql", Protocol::kPostgresql},
        {"mysql", Protocol::kMysql},
        {"redis", Protocol::kRedis},
        {"mssql", Protocol::kMssql},
        {"oracle", Protocol::kOracle},
    }};
    for (const auto& [name, protocol] : kProtocols) {
        if (value == name) {
            return protocol;
        }
    }
    return std::nullopt;
}

std::optional<ReasonCode> ParseReasonCode(std::string_view value) noexcept {
    for (int i = 0; i < 12; ++i) {
        const auto reason = static_cast<ReasonCode>(i);
        if (ToString(reason) == value) {
            return reason;
        }
    }
    return std::nullopt;
}

ReasonCode ToReasonCode(SessionMissingReason reason) noexcept {
    switch (reason) {
    case SessionMissingReason::kAnalyzerUnavailable:
        return ReasonCode::kAnalyzerUnavailable;
    case SessionMissingReason::kAnalyzerRecordMissing:
        return ReasonCode::kAnalyzerRecordMissing;
    case SessionMissingReason::kObjectMissing:
        return ReasonCode::kObjectMissing;
    case SessionMissingReason::kEncryptedContent:
        return ReasonCode::kEncryptedContent;
    case SessionMissingReason::kObjectTruncated:
        return ReasonCode::kObjectTruncated;
    case SessionMissingReason::kCaptureLoss:
        return ReasonCode::kCaptureLoss;
    case SessionMissingReason::kReassemblyIncomplete:
        return ReasonCode::kReassemblyIncomplete;
    case SessionMissingReason::kMalformedRecord:
        return ReasonCode::kMalformedRecord;
    case SessionMissingReason::kFieldDecodeUnsupported:
        return ReasonCode::kFieldDecodeUnsupported;
    case SessionMissingReason::kFieldEnumUnknown:
        return ReasonCode::kFieldEnumUnknown;
    }
    return ReasonCode::kAnalyzerUnavailable;
}

std::optional<SessionMissingReason> ToSessionMissingReason(
    ReasonCode reason) noexcept {
    switch (reason) {
    case ReasonCode::kAnalyzerUnavailable:
        return SessionMissingReason::kAnalyzerUnavailable;
    case ReasonCode::kAnalyzerRecordMissing:
        return SessionMissingReason::kAnalyzerRecordMissing;
    case ReasonCode::kObjectMissing:
        return SessionMissingReason::kObjectMissing;
    case ReasonCode::kEncryptedContent:
        return SessionMissingReason::kEncryptedContent;
    case ReasonCode::kObjectTruncated:
        return SessionMissingReason::kObjectTruncated;
    case ReasonCode::kCaptureLoss:
        return SessionMissingReason::kCaptureLoss;
    case ReasonCode::kReassemblyIncomplete:
        return SessionMissingReason::kReassemblyIncomplete;
    case ReasonCode::kMalformedRecord:
        return SessionMissingReason::kMalformedRecord;
    case ReasonCode::kFieldDecodeUnsupported:
        return SessionMissingReason::kFieldDecodeUnsupported;
    case ReasonCode::kFieldEnumUnknown:
        return SessionMissingReason::kFieldEnumUnknown;
    case ReasonCode::kFieldStructurallyAbsent:
    case ReasonCode::kFieldNotApplicable:
        return std::nullopt;
    }
    return std::nullopt;
}

int ReasonPrecedence(ReasonCode reason) noexcept {
    return static_cast<int>(reason) + 1;
}

bool IsHealthReason(ReasonCode reason) noexcept {
    return ReasonPrecedence(reason) >= 1 && ReasonPrecedence(reason) <= 10;
}

bool IsNotObservedReason(ReasonCode reason) noexcept {
    return IsHealthReason(reason);
}

bool IsAbsentOrNotApplicable(ReasonCode reason) noexcept {
    return reason == ReasonCode::kFieldStructurallyAbsent ||
           reason == ReasonCode::kFieldNotApplicable;
}

bool IsParseBlindReason(ReasonCode reason) noexcept {
    return IsNotObservedReason(reason) && reason != ReasonCode::kEncryptedContent;
}

std::string_view AnalyzerComponent(Protocol protocol) noexcept {
    switch (protocol) {
    case Protocol::kPostgresql: return "xbits/db/postgresql";
    case Protocol::kMysql: return "xbits/db/mysql";
    case Protocol::kRedis: return "xbits/db/redis";
    case Protocol::kMssql: return "xbits/db/mssql";
    case Protocol::kOracle: return "xbits/db/oracle";
    }
    return "";
}

FieldCell FieldCell::PresentString(std::string canonical_name,
                                   std::string value,
                                   WitnessType witness,
                                   std::optional<std::string> source_anchor,
                                   std::optional<std::string> normalization_version) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kPresent;
    cell.value = FieldValue{std::move(value)};
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    cell.normalization_version = std::move(normalization_version);
    return cell;
}

FieldCell FieldCell::PresentBool(std::string canonical_name,
                                 bool value,
                                 WitnessType witness,
                                 std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kPresent;
    cell.value = FieldValue{value};
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

FieldCell FieldCell::PresentInt(std::string canonical_name,
                                std::int64_t value,
                                WitnessType witness,
                                std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kPresent;
    cell.value = FieldValue{value};
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

FieldCell FieldCell::PresentUint(std::string canonical_name,
                                 std::uint64_t value,
                                 WitnessType witness,
                                 std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kPresent;
    cell.value = FieldValue{value};
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

FieldCell FieldCell::NotObserved(std::string canonical_name,
                                 ReasonCode reason,
                                 WitnessType witness,
                                 std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kNotObserved;
    cell.reason_code = reason;
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

FieldCell FieldCell::Absent(std::string canonical_name,
                            WitnessType witness,
                            std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kAbsent;
    cell.reason_code = ReasonCode::kFieldStructurallyAbsent;
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

FieldCell FieldCell::NotApplicable(std::string canonical_name,
                                   WitnessType witness,
                                   std::optional<std::string> source_anchor) {
    FieldCell cell;
    cell.canonical_name = std::move(canonical_name);
    cell.state = FieldState::kNotApplicable;
    cell.reason_code = ReasonCode::kFieldNotApplicable;
    cell.witness_type = witness;
    cell.source_anchor = std::move(source_anchor);
    return cell;
}

bool IsForbiddenRawFieldName(std::string_view canonical_name) noexcept {
    const auto dot = canonical_name.rfind('.');
    const auto leaf = dot == std::string_view::npos
                          ? canonical_name
                          : canonical_name.substr(dot + 1);
    static constexpr std::array<std::string_view, 25> kForbidden{{
        "sql", "sql_text", "raw_sql", "query", "arg", "args", "argument",
        "arguments", "response", "payload", "value", "values", "row", "rows",
        "key", "raw_key", "script", "eval_script", "error_message", "password",
        "passwd", "token", "auth_material", "auth_response", "tls_key",
    }};
    return std::find(kForbidden.begin(), kForbidden.end(), leaf) != kForbidden.end();
}

std::vector<ValidationIssue> ValidateFieldCell(const FieldCell& cell,
                                               Protocol expected_protocol,
                                               std::string_view path_prefix) {
    std::vector<ValidationIssue> issues;
    const std::string path(path_prefix);
    const std::string expected_prefix = std::string(ToString(expected_protocol)) + ".";

    if (!ValidPrintableToken(cell.canonical_name, 256) ||
        !cell.canonical_name.starts_with(expected_prefix)) {
        AddIssue(issues, path + "/canonical_name", "must be a protocol-prefixed canonical field");
    }
    if (IsForbiddenRawFieldName(cell.canonical_name)) {
        AddIssue(issues, path + "/canonical_name", "raw payload field names are forbidden");
    }
    if (cell.source_anchor.has_value() && !ValidPrintableToken(*cell.source_anchor, 256)) {
        AddIssue(issues, path + "/source_anchor", "must use the safe symbolic anchor alphabet");
    }
    if (cell.normalization_version.has_value() &&
        !ValidPrintableToken(*cell.normalization_version, 128)) {
        AddIssue(issues, path + "/normalization_version", "must use the safe token alphabet");
    }

    switch (cell.state) {
    case FieldState::kPresent:
        if (!cell.value.has_value()) {
            AddIssue(issues, path + "/value", "present requires a non-null value");
        }
        if (cell.reason_code.has_value()) {
            AddIssue(issues, path + "/reason_code", "present forbids a reason code");
        }
        if (cell.witness_type == WitnessType::kNone) {
            AddIssue(issues, path + "/witness_type", "present requires a witness");
        }
        if (cell.value.has_value()) {
            if (const auto* value = std::get_if<std::string>(&*cell.value);
                value != nullptr && !ValidSafeString(*value)) {
                AddIssue(issues, path + "/value", "string exceeds safe envelope or contains NUL");
            }
        }
        break;
    case FieldState::kNotObserved:
        if (cell.value.has_value()) {
            AddIssue(issues, path + "/value", "not_observed requires null value");
        }
        if (!cell.reason_code.has_value() || !IsNotObservedReason(*cell.reason_code)) {
            AddIssue(issues, path + "/reason_code", "not_observed requires reason precedence 1..10");
        }
        break;
    case FieldState::kAbsent:
        if (cell.value.has_value()) {
            AddIssue(issues, path + "/value", "absent requires null value");
        }
        if (cell.reason_code != ReasonCode::kFieldStructurallyAbsent) {
            AddIssue(issues, path + "/reason_code", "absent requires R_FIELD_STRUCTURALLY_ABSENT");
        }
        break;
    case FieldState::kNotApplicable:
        if (cell.value.has_value()) {
            AddIssue(issues, path + "/value", "not_applicable requires null value");
        }
        if (cell.reason_code != ReasonCode::kFieldNotApplicable) {
            AddIssue(issues, path + "/reason_code", "not_applicable requires R_FIELD_NOT_APPLICABLE");
        }
        break;
    }

    const auto* field = FindCatalogField(expected_protocol, cell.canonical_name);
    if (field == nullptr) {
        AddIssue(issues, path + "/canonical_name",
                 "is not in the approved effective field catalog");
        return issues;
    }
    if (!CatalogAllowsState(*field, cell.state)) {
        AddIssue(issues, path + "/state",
                 "state is not allowed by the effective field catalog");
    }
    if (cell.reason_code.has_value() &&
        !CatalogAllowsReason(*field, cell.state, *cell.reason_code)) {
        AddIssue(issues, path + "/reason_code",
                 "reason is not allowed for this field and state");
    }
    if (cell.witness_type != field->witness) {
        AddIssue(issues, path + "/witness_type",
                 "must equal the effective catalog witness type");
    }
    if (field->has_normalization_version) {
        if (cell.state == FieldState::kPresent &&
            (!cell.normalization_version.has_value() ||
             *cell.normalization_version != field->normalization_version)) {
            AddIssue(issues, path + "/normalization_version",
                     "present normalized fields require the catalog normalization version");
        } else if (cell.normalization_version.has_value() &&
                   *cell.normalization_version != field->normalization_version) {
            AddIssue(issues, path + "/normalization_version",
                     "must equal the effective catalog normalization version");
        }
    } else if (cell.normalization_version.has_value()) {
        AddIssue(issues, path + "/normalization_version",
                 "must be null for this field");
    }
    if (IsOracleParserGapField(cell.canonical_name) &&
        (cell.state != FieldState::kNotObserved ||
         !cell.reason_code.has_value() ||
         !IsOracleParserGapAllowedReason(*cell.reason_code))) {
        AddIssue(issues, path + "/state",
                 "Oracle parser-gap field must remain not_observed with a context reason");
    }

    if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
        return issues;
    }

    switch (field->type) {
    case FieldValueType::kBoolean:
        if (std::get_if<bool>(&*cell.value) == nullptr) {
            AddIssue(issues, path + "/value", "must be a boolean");
        }
        break;
    case FieldValueType::kInteger: {
        bool valid = false;
        bool is_integer = false;
        std::uint64_t number = 0;
        if (const auto* unsigned_value =
                std::get_if<std::uint64_t>(&*cell.value)) {
            is_integer = true;
            number = *unsigned_value;
            valid = true;
        } else if (const auto* signed_value =
                       std::get_if<std::int64_t>(&*cell.value)) {
            is_integer = true;
            if (*signed_value >= 0) {
                number = static_cast<std::uint64_t>(*signed_value);
                valid = true;
            }
        }
        if (!is_integer) {
            AddIssue(issues, path + "/value", "must be an integer");
        } else if (!valid ||
                   (field->has_minimum && number < field->minimum) ||
                   (field->has_maximum && number > field->maximum)) {
            AddIssue(issues, path + "/value",
                     "integer is outside the effective catalog range");
        }
        break;
    }
    case FieldValueType::kString:
    case FieldValueType::kEnum: {
        const auto* value = std::get_if<std::string>(&*cell.value);
        if (value == nullptr) {
            AddIssue(issues, path + "/value", "must be a string");
            break;
        }
        std::u32string points;
        if (!DecodeUtf8(*value, &points)) {
            AddIssue(issues, path + "/value", "must be valid UTF-8");
            break;
        }
        if (value->empty() || value->find('\0') != std::string::npos) {
            AddIssue(issues, path + "/value", "must be a non-empty string without NUL");
            break;
        }
        if (points.size() > 4096) {
            AddIssue(issues, path + "/value",
                     "exceeds the 4096 Unicode-scalar safety bound");
            break;
        }
        if (field->min_chars != std::numeric_limits<std::uint32_t>::max() &&
            points.size() < field->min_chars) {
            AddIssue(issues, path + "/value", "has fewer characters than the catalog minimum");
        }
        if (field->max_chars != std::numeric_limits<std::uint32_t>::max() &&
            points.size() > field->max_chars) {
            AddIssue(issues, path + "/value", "has more characters than the catalog maximum");
        }
        if (!MatchesPattern(field->pattern, *value)) {
            AddIssue(issues, path + "/value", "does not match the effective catalog pattern");
        }
        if (field->type == FieldValueType::kEnum) {
            const auto values = CatalogEnumValues(*field);
            if (std::find(values.begin(), values.end(), *value) == values.end()) {
                AddIssue(issues, path + "/value",
                         "must be one of the effective catalog enum values");
            }
        }
        if (cell.canonical_name == "mssql.tds_packet_type" &&
            (*value == "rpc_batch" || *value == "federated_auth")) {
            AddIssue(issues, path + "/value",
                     "reserved 0x0F enum value must not be emitted as present");
        }
        break;
    }
    }
    return issues;
}

std::vector<ValidationIssue> ValidateObservation(const Observation& observation) {
    std::vector<ValidationIssue> issues;
    if (observation.schema != kObservationSchema) {
        AddIssue(issues, "schema", "must equal xbits.db-observation/v1");
    }
    if (observation.capture_ts_ns == 0) {
        AddIssue(issues, "capture_ts_ns", "must be a positive UTC nanosecond timestamp");
    }
    if (observation.analyzer_component != AnalyzerComponent(observation.protocol)) {
        AddIssue(issues, "analyzer_component", "must match protocol");
    }
    if (!ValidPrintableToken(observation.analyzer_version, 128)) {
        AddIssue(issues, "analyzer_version", "must be a non-empty safe token");
    }
    if (observation.db_session.has_value()) {
        const auto session_issues = ValidateSessionBinding(*observation.db_session);
        for (const auto& issue : session_issues) {
            issues.push_back(issue);
        }
        if (observation.db_session->analyzer_component !=
            observation.analyzer_component) {
            AddIssue(issues, "db_session/analyzer_component",
                     "must match the observation analyzer component");
        }
        if (observation.db_session->analyzer_version !=
            observation.analyzer_version) {
            AddIssue(issues, "db_session/analyzer_version",
                     "must match the observation analyzer version");
        }
    }
    if (observation.security.contains_raw_payload) {
        AddIssue(issues, "security/contains_raw_payload", "must be false");
    }
    if (observation.security.redaction_policy != kRedactionPolicy) {
        AddIssue(issues, "security/redaction_policy",
                 "must equal xbits.db-safe-observation-v1");
    }
    if (observation.protocol == Protocol::kRedis) {
        if (observation.record_kind == RecordKind::kStatement) {
            AddIssue(issues, "record_kind",
                     "redis uses db.command rather than db.statement");
        }
    } else if (observation.record_kind == RecordKind::kCommand) {
        AddIssue(issues, "record_kind",
                 "db.command is reserved for redis");
    }
    if (observation.health.capture_loss_pct.has_value()) {
        const double pct = *observation.health.capture_loss_pct;
        if (!std::isfinite(pct) || pct < 0.0 || pct > 100.0) {
            AddIssue(issues, "health/capture_loss_pct", "must be in 0..100");
        }
    }

    std::unordered_set<std::string> names;
    for (std::size_t i = 0; i < observation.record_reason_codes.size(); ++i) {
        const auto reason = observation.record_reason_codes[i];
        if (!IsNotObservedReason(reason)) {
            AddIssue(issues, "record_reason_codes", "record-level reason must be in precedence 1..10");
        }
        if (i > 0 &&
            ReasonPrecedence(observation.record_reason_codes[i - 1]) >=
                ReasonPrecedence(reason)) {
            AddIssue(issues, "record_reason_codes",
                     "must be unique and ordered by full reason precedence");
        }
    }
    for (std::size_t i = 0; i < observation.fields.size(); ++i) {
        const auto& cell = observation.fields[i];
        const std::string path = "fields/" + std::to_string(i);
        if (!names.insert(cell.canonical_name).second) {
            AddIssue(issues, path + "/canonical_name", "duplicate field cell");
        }
        auto cell_issues = ValidateFieldCell(cell, observation.protocol, path);
        issues.insert(issues.end(), cell_issues.begin(), cell_issues.end());
        if (const auto* field =
                FindCatalogField(observation.protocol, cell.canonical_name);
            field != nullptr) {
            ValidatePredicate(observation, *field, cell, issues);
        }
    }
    const auto expected_versions = ExpectedNormalizationVersions(observation);
    if (observation.normalization_versions != expected_versions) {
        AddIssue(issues, "normalization_versions",
                 "must list exactly the normalization versions of present normalized cells");
    }

    switch (observation.protocol) {
    case Protocol::kPostgresql:
        ValidateHashPair(observation, "postgresql.sql_template",
                         "postgresql.sql_sha256",
                         HashPlainNormalization::kSqlTemplate, issues);
        break;
    case Protocol::kMysql:
        ValidateHashPair(observation, "mysql.sql_template",
                         "mysql.sql_sha256",
                         HashPlainNormalization::kSqlTemplate, issues);
        break;
    case Protocol::kMssql:
        ValidateHashPair(observation, "mssql.sql_template",
                         "mssql.sql_sha256",
                         HashPlainNormalization::kSqlTemplate, issues);
        ValidateHashPair(observation, "mssql.rpc_proc_name",
                         "mssql.rpc_proc_name_sha256",
                         HashPlainNormalization::kRpcProcName, issues);
        break;
    case Protocol::kOracle:
        ValidateHashPair(observation, "oracle.sql_template",
                         "oracle.sql_sha256",
                         HashPlainNormalization::kSqlTemplate, issues);
        break;
    case Protocol::kRedis:
        break;
    }

    const std::string prefix(ToString(observation.protocol));
    ValidateIndexMirror(observation,
                        observation.statement_index,
                        prefix + ".statement_index",
                        issues);
    ValidateIndexMirror(observation,
                        observation.pipeline_index,
                        prefix + ".pipeline_index",
                        issues);
    ValidateIndexMirror(observation,
                        observation.resultset_index,
                        prefix + ".resultset_index",
                        issues);

    auto require_present_index = [&](const std::string& name,
                                     std::uint64_t minimum) {
        const auto cell = FindCell(observation, name);
        if (!cell.has_value() || !UintValue(*cell).has_value()) {
            AddIssue(issues, "fields", name + " must be present for this record kind");
            return;
        }
        if (*UintValue(*cell) < minimum) {
            AddIssue(issues, "fields",
                     name + " must be >= " + std::to_string(minimum));
        }
    };
    const bool has_statement_index =
        IndexPresent(observation, prefix + ".statement_index");
    const bool has_resultset_index =
        IndexPresent(observation, prefix + ".resultset_index");
    const bool has_pipeline_index = IndexPresent(observation, "redis.pipeline_index");
    if (observation.record_kind == RecordKind::kSession) {
        if (has_statement_index) {
            AddIssue(issues, "record_kind",
                     "session record must not carry present statement index");
        }
        if (has_resultset_index) {
            AddIssue(issues, "record_kind",
                     "session record must not carry present resultset index");
        }
        if (has_pipeline_index) {
            AddIssue(issues, "record_kind",
                     "session record must not carry present pipeline index");
        }
    }
    if (observation.protocol == Protocol::kRedis &&
        (observation.record_kind == RecordKind::kCommand ||
         observation.record_kind == RecordKind::kResultSet)) {
        // Gate 0 fixes the runtime sequence at 1-based even though the JSON
        // schema keeps minimum 0 as a structural lower bound.
        require_present_index("redis.pipeline_index", 1);
    } else if (observation.record_kind == RecordKind::kStatement ||
               observation.record_kind == RecordKind::kResultSet) {
        require_present_index(prefix + ".statement_index", 1);
        if (observation.record_kind == RecordKind::kStatement &&
            has_resultset_index) {
            AddIssue(issues, "fields/" + prefix + ".resultset_index",
                     "statement record must not carry resultset_index");
        }
        if (observation.record_kind == RecordKind::kResultSet &&
            observation.protocol != Protocol::kRedis) {
            require_present_index(prefix + ".resultset_index", 1);
        }
    }
    if (observation.protocol != Protocol::kRedis && has_pipeline_index) {
        AddIssue(issues, "record_kind", "pipeline_index is reserved for Redis");
    }
    ValidateRecordScope(observation, issues);

    const auto expected_health = ComputeRecordReasonCodes(observation);
    if (observation.protocol == Protocol::kMssql) {
        ValidateMssqlErrorOwnership(observation, issues);
        ValidateMssql0x0F(observation, issues);
    }
    if (observation.health.reason_codes != expected_health) {
        AddIssue(issues, "health/reason_codes",
                 "must equal the ranked unique union of emitted field and record reasons");
    }
    if (expected_health.empty()) {
        if (observation.health.primary_reason_code.has_value()) {
            AddIssue(issues, "health/primary_reason_code",
                     "must be null when reason_codes is empty");
        }
    } else if (observation.health.primary_reason_code != expected_health.front()) {
        AddIssue(issues, "health/primary_reason_code",
                 "must equal the first ranked health reason");
    }
    ValidateOutcome(observation, expected_health, issues);
    return issues;
}

std::vector<ReasonCode> ComputeRecordReasonCodes(const Observation& observation) {
    std::vector<ReasonCode> reasons = observation.record_reason_codes;
    for (const auto& cell : observation.fields) {
        if (cell.state == FieldState::kNotObserved && cell.reason_code.has_value() &&
            IsNotObservedReason(*cell.reason_code)) {
            reasons.push_back(*cell.reason_code);
        }
    }
    std::sort(reasons.begin(), reasons.end(), [](ReasonCode left, ReasonCode right) {
        return ReasonPrecedence(left) < ReasonPrecedence(right);
    });
    reasons.erase(std::unique(reasons.begin(), reasons.end()), reasons.end());
    return reasons;
}

std::vector<ReasonCode> ComputeParseBlindReasons(
    const Observation& observation) {
    std::array<bool, 12> emitted{};
    for (const auto& field : CatalogFields()) {
        if (field.protocol != observation.protocol || !field.must) {
            continue;
        }
        const auto cell = FindCell(observation, field.canonical_name);
        if (!cell.has_value() || cell->state != FieldState::kNotObserved ||
            !cell->reason_code.has_value() ||
            !IsParseBlindReason(*cell->reason_code)) {
            continue;
        }
        if (EvaluatePredicate(observation, field) == PredicateTruth::kFalse) {
            continue;
        }
        emitted[static_cast<std::size_t>(*cell->reason_code)] = true;
    }
    std::vector<ReasonCode> reasons;
    for (int rank = 1; rank <= 10; ++rank) {
        const auto reason = static_cast<ReasonCode>(rank - 1);
        if (reason != ReasonCode::kEncryptedContent &&
            emitted[static_cast<std::size_t>(reason)]) {
            reasons.push_back(reason);
        }
    }
    return reasons;
}

Health ComputeHealth(const Observation& observation) {
    Health health;
    health.capture_loss_pct = observation.health.capture_loss_pct;
    health.reason_codes = ComputeRecordReasonCodes(observation);
    if (!health.reason_codes.empty()) {
        health.primary_reason_code = health.reason_codes.front();
    }
    return health;
}

std::vector<FieldCell> MergeMultiErrorFields(
    std::span<const std::string_view> field_names,
    std::span<const std::vector<FieldCell>> blocks) {
    std::vector<std::string_view> unique_names;
    for (const auto name : field_names) {
        if (std::find(unique_names.begin(), unique_names.end(), name) ==
            unique_names.end()) {
            unique_names.push_back(name);
        }
    }

    std::vector<FieldCell> merged;
    merged.reserve(unique_names.size());
    for (const auto name : unique_names) {
        const auto* catalog_field = FindCatalogFieldByName(name);
        std::vector<const FieldCell*> cells;
        cells.reserve(blocks.size());
        bool missing = blocks.empty();
        for (const auto& block : blocks) {
            const auto* cell = FindUniqueCell(block, name);
            if (cell == nullptr) {
                missing = true;
                break;
            }
            cells.push_back(cell);
        }
        if (missing) {
            merged.push_back(MakeMergedErrorCell(
                name, catalog_field, FieldState::kNotObserved, std::nullopt,
                ReasonCode::kFieldDecodeUnsupported));
            continue;
        }

        const bool all_present = std::all_of(
            cells.begin(), cells.end(), [](const FieldCell* cell) {
                return cell->state == FieldState::kPresent;
            });
        if (all_present) {
            bool identical = cells.front()->value.has_value();
            if (identical) {
                for (std::size_t i = 1; i < cells.size(); ++i) {
                    if (!cells[i]->value.has_value() ||
                        !SameFieldValue(*cells.front()->value, *cells[i]->value)) {
                        identical = false;
                        break;
                    }
                }
            }
            if (identical) {
                merged.push_back(MakeMergedErrorCell(
                    name, catalog_field, FieldState::kPresent,
                    cells.front()->value));
            } else {
                merged.push_back(MakeMergedErrorCell(
                    name, catalog_field, FieldState::kNotObserved, std::nullopt,
                    ReasonCode::kFieldDecodeUnsupported));
            }
            continue;
        }
        if (std::all_of(cells.begin(), cells.end(), [](const FieldCell* cell) {
                return cell->state == FieldState::kAbsent;
            })) {
            merged.push_back(MakeMergedErrorCell(
                name, catalog_field, FieldState::kAbsent, std::nullopt,
                ReasonCode::kFieldStructurallyAbsent));
            continue;
        }
        if (std::all_of(cells.begin(), cells.end(), [](const FieldCell* cell) {
                return cell->state == FieldState::kNotApplicable;
            })) {
            merged.push_back(MakeMergedErrorCell(
                name, catalog_field, FieldState::kNotApplicable, std::nullopt,
                ReasonCode::kFieldNotApplicable));
            continue;
        }

        std::vector<ReasonCode> reasons;
        std::optional<FieldValue> first_present;
        bool present_conflict = false;
        for (const auto* cell : cells) {
            switch (cell->state) {
            case FieldState::kPresent:
                if (!cell->value.has_value()) {
                    present_conflict = true;
                } else if (!first_present.has_value()) {
                    first_present = *cell->value;
                } else if (!SameFieldValue(*first_present, *cell->value)) {
                    present_conflict = true;
                }
                break;
            case FieldState::kNotObserved:
                if (cell->reason_code.has_value() &&
                    IsNotObservedReason(*cell->reason_code)) {
                    reasons.push_back(*cell->reason_code);
                } else {
                    reasons.push_back(ReasonCode::kFieldDecodeUnsupported);
                }
                break;
            case FieldState::kAbsent:
            case FieldState::kNotApplicable:
                reasons.push_back(ReasonCode::kFieldDecodeUnsupported);
                break;
            }
        }
        if (present_conflict) {
            reasons.push_back(ReasonCode::kFieldDecodeUnsupported);
        }
        if (reasons.empty()) {
            reasons.push_back(ReasonCode::kFieldDecodeUnsupported);
        }
        const auto reason = *std::min_element(
            reasons.begin(), reasons.end(), [](ReasonCode left, ReasonCode right) {
                return ReasonPrecedence(left) < ReasonPrecedence(right);
            });
        merged.push_back(MakeMergedErrorCell(
            name, catalog_field, FieldState::kNotObserved, std::nullopt, reason));
    }
    return merged;
}

void FinalizeObservation(Observation& observation) {
    observation.record_reason_codes.erase(
        std::remove_if(observation.record_reason_codes.begin(),
                       observation.record_reason_codes.end(),
                       [](ReasonCode reason) {
                           return !IsNotObservedReason(reason);
                       }),
        observation.record_reason_codes.end());
    std::sort(observation.record_reason_codes.begin(),
              observation.record_reason_codes.end(),
              [](ReasonCode left, ReasonCode right) {
                  return ReasonPrecedence(left) < ReasonPrecedence(right);
              });
    observation.record_reason_codes.erase(
        std::unique(observation.record_reason_codes.begin(),
                    observation.record_reason_codes.end()),
        observation.record_reason_codes.end());
    observation.normalization_versions = ExpectedNormalizationVersions(observation);
    observation.health = ComputeHealth(observation);
    observation.security.contains_raw_payload = false;
    observation.security.redaction_policy = std::string(kRedactionPolicy);
}

std::vector<ValidationIssue> ValidateSessionBinding(const SessionBinding& binding) {
    std::vector<ValidationIssue> issues;
    std::string diagnostic;
    const auto expected_key = ComputeSessionKey(binding, &diagnostic);
    if (!expected_key.has_value()) {
        AddIssue(issues, "db_session", diagnostic);
    }
    if (!ValidSessionKey(binding.session_key)) {
        AddIssue(issues, "db_session/session_key", "must be dbk1 plus 64 lowercase hex characters");
    } else if (expected_key.has_value() && binding.session_key != *expected_key) {
        AddIssue(issues, "db_session/session_key",
                 "does not equal the session-key-v1 canonical-json recomputation");
    }
    return issues;
}

} // namespace xbits::db
