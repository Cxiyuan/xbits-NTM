#include "common/observation.h"

#include <algorithm>
#include <array>
#include <limits>
#include <string>
#include <unordered_set>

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
    if (const auto* value = std::get_if<std::uint64_t>(&*cell->value)) {
        agrees = *value == *mirrored;
    } else if (const auto* value = std::get_if<std::int64_t>(&*cell->value)) {
        agrees = *value >= 0 && static_cast<std::uint64_t>(*value) == *mirrored;
    }
    if (!agrees) {
        AddIssue(issues, "fields", std::string(canonical_name) + " mirror value differs from cell");
    }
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

int ReasonPrecedence(ReasonCode reason) noexcept {
    return static_cast<int>(reason) + 1;
}

bool IsNotObservedReason(ReasonCode reason) noexcept {
    return ReasonPrecedence(reason) >= 1 && ReasonPrecedence(reason) <= 10;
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

    std::unordered_set<std::string> names;
    for (const auto& reason : observation.record_reason_codes) {
        if (!IsNotObservedReason(reason)) {
            AddIssue(issues, "record_reason_codes", "record-level reason must be in precedence 1..10");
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

    auto require_present_index = [&](const std::string& name) {
        const auto cell = FindCell(observation, name);
        if (!cell.has_value() || cell->state != FieldState::kPresent) {
            AddIssue(issues, "fields", name + " must be present for this record kind");
        }
    };
    if (observation.protocol == Protocol::kRedis &&
        (observation.record_kind == RecordKind::kCommand ||
         observation.record_kind == RecordKind::kResultSet)) {
        require_present_index("redis.pipeline_index");
    } else if (observation.record_kind == RecordKind::kStatement ||
               observation.record_kind == RecordKind::kResultSet) {
        require_present_index(prefix + ".statement_index");
        if (observation.record_kind == RecordKind::kResultSet &&
            observation.protocol != Protocol::kRedis) {
            require_present_index(prefix + ".resultset_index");
        }
    }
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

std::vector<ValidationIssue> ValidateSessionBinding(const SessionBinding& binding) {
    std::vector<ValidationIssue> issues;
    if (binding.schema != kDbSessionSchema) {
        AddIssue(issues, "db_session/schema", "must equal xbits.db-session/v1");
    }
    if (!ValidPrintableToken(binding.engine_id, 128)) {
        AddIssue(issues, "db_session/engine_id", "must be a non-empty safe identifier");
    }
    if (!ValidPrintableToken(binding.capture_scope_id, 128)) {
        AddIssue(issues, "db_session/capture_scope_id", "must be a non-empty safe identifier");
    }
    if (!ValidPrintableToken(binding.analyzer_component, 128)) {
        AddIssue(issues, "db_session/analyzer_component", "must be a non-empty safe identifier");
    }
    if (!ValidPrintableToken(binding.analyzer_version, 128)) {
        AddIssue(issues, "db_session/analyzer_version", "must be a non-empty safe token");
    }
    if (binding.session_start_ts_ns == 0) {
        AddIssue(issues, "db_session/session_start_ts_ns", "must be positive UTC nanoseconds");
    }
    if (!ValidSessionKey(binding.session_key)) {
        AddIssue(issues, "db_session/session_key", "must be dbk1 plus 64 lowercase hex characters");
    }

    if (binding.method == SessionMethod::kUid) {
        if (!binding.zeek_uid.has_value() || !ValidPrintableToken(*binding.zeek_uid, 256)) {
            AddIssue(issues, "db_session/zeek_uid", "uid method requires a safe non-empty uid");
        }
        if (binding.fallback.has_value()) {
            AddIssue(issues, "db_session/fallback", "uid method forbids a tuple fallback");
        }
    } else {
        if (binding.zeek_uid.has_value()) {
            AddIssue(issues, "db_session/zeek_uid", "tuple method requires zeek_uid to be null/omitted");
        }
        if (!binding.fallback.has_value()) {
            AddIssue(issues, "db_session/fallback", "tuple method requires fallback identity");
        } else {
            const auto& fallback = *binding.fallback;
            if (fallback.transport != "tcp") {
                AddIssue(issues, "db_session/fallback/transport", "must be tcp");
            }
            if (!ValidPrintableToken(fallback.orig_h, 64) ||
                !ValidPrintableToken(fallback.resp_h, 64)) {
                AddIssue(issues, "db_session/fallback", "IPv4/IPv6 text must be non-empty and safe");
            }
            if (fallback.orig_p == 0 || fallback.resp_p == 0) {
                AddIssue(issues, "db_session/fallback", "ports must be 1..65535");
            }
            if (fallback.orig_p > std::numeric_limits<std::uint16_t>::max() ||
                fallback.resp_p > std::numeric_limits<std::uint16_t>::max()) {
                AddIssue(issues, "db_session/fallback", "ports must be 1..65535");
            }
            if (fallback.first_packet_ts_ns == 0 ||
                fallback.first_packet_ts_ns != binding.session_start_ts_ns) {
                AddIssue(issues,
                         "db_session/fallback/first_packet_ts_ns",
                         "must equal session_start_ts_ns");
            }
        }
    }
    return issues;
}

} // namespace xbits::db
