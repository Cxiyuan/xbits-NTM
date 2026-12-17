// Stable safe-observation DTO shared by database protocol decoders.
//
// The DTO deliberately has no raw-packet, raw-SQL, raw-key, raw-script,
// credential, result-row, or raw-error field.  Decoders retain wire bytes only
// for the duration of Feed() and emit catalog-approved safe values, templates,
// hashes, counts, enum codes, and redacted forms in FieldCell.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace xbits::db {

inline constexpr std::string_view kObservationSchema = "xbits.db-observation/v1";
inline constexpr std::string_view kDbSessionSchema = "xbits.db-session/v1";
inline constexpr std::string_view kRedactionPolicy =
    "xbits.db-safe-observation-v1";

enum class Protocol {
    kPostgresql,
    kMysql,
    kRedis,
    kMssql,
    kOracle,
};

enum class Direction {
    kClientToServer,
    kServerToClient,
};

enum class RecordKind {
    kSession,
    kStatement,
    kCommand,
    kResultSet,
};

enum class Visibility {
    kClear,
    kEncrypted,
    kTruncated,
    kCaptureLoss,
    kMalformed,
    kAnalyzerUnavailable,
};

enum class FieldState {
    kPresent,
    kNotObserved,
    kAbsent,
    kNotApplicable,
};

enum class WitnessType {
    kWireField,
    kDerivedProtocolState,
    kCountOnly,
    kHashOnly,
    kNone,
};

enum class ReasonCode {
    kAnalyzerUnavailable,
    kAnalyzerRecordMissing,
    kObjectMissing,
    kEncryptedContent,
    kObjectTruncated,
    kCaptureLoss,
    kReassemblyIncomplete,
    kMalformedRecord,
    kFieldDecodeUnsupported,
    kFieldEnumUnknown,
    kFieldStructurallyAbsent,
    kFieldNotApplicable,
};

// Closed shared reason set for a missing session/record segment.  These map
// one-to-one to the ten not-observed reasons in contract precedence order.
enum class SessionMissingReason {
    kAnalyzerUnavailable,
    kAnalyzerRecordMissing,
    kObjectMissing,
    kEncryptedContent,
    kObjectTruncated,
    kCaptureLoss,
    kReassemblyIncomplete,
    kMalformedRecord,
    kFieldDecodeUnsupported,
    kFieldEnumUnknown,
};

using FieldValue = std::variant<bool, std::int64_t, std::uint64_t, std::string>;

std::string_view ToString(Protocol protocol) noexcept;
std::string_view ToString(Direction direction) noexcept;
std::string_view ToString(RecordKind kind) noexcept;
std::string_view ToString(Visibility visibility) noexcept;
std::string_view ToString(FieldState state) noexcept;
std::string_view ToString(WitnessType witness) noexcept;
std::string_view ToString(ReasonCode reason) noexcept;
std::string_view ToString(SessionMissingReason reason) noexcept;
std::optional<Protocol> ParseProtocol(std::string_view value) noexcept;
std::optional<ReasonCode> ParseReasonCode(std::string_view value) noexcept;
ReasonCode ToReasonCode(SessionMissingReason reason) noexcept;
std::optional<SessionMissingReason> ToSessionMissingReason(
    ReasonCode reason) noexcept;
int ReasonPrecedence(ReasonCode reason) noexcept;
bool IsHealthReason(ReasonCode reason) noexcept;
bool IsNotObservedReason(ReasonCode reason) noexcept;
bool IsAbsentOrNotApplicable(ReasonCode reason) noexcept;
bool IsParseBlindReason(ReasonCode reason) noexcept;
std::string_view AnalyzerComponent(Protocol protocol) noexcept;

struct FieldCell {
    std::string canonical_name;
    FieldState state = FieldState::kNotObserved;
    std::optional<FieldValue> value;
    std::optional<ReasonCode> reason_code;
    WitnessType witness_type = WitnessType::kWireField;
    std::optional<std::string> source_anchor;
    std::optional<std::string> normalization_version;

    static FieldCell PresentString(std::string canonical_name,
                                   std::string value,
                                   WitnessType witness = WitnessType::kWireField,
                                   std::optional<std::string> source_anchor = std::nullopt,
                                   std::optional<std::string> normalization_version = std::nullopt);
    static FieldCell PresentBool(std::string canonical_name,
                                 bool value,
                                 WitnessType witness = WitnessType::kWireField,
                                 std::optional<std::string> source_anchor = std::nullopt);
    static FieldCell PresentInt(std::string canonical_name,
                                std::int64_t value,
                                WitnessType witness = WitnessType::kCountOnly,
                                std::optional<std::string> source_anchor = std::nullopt);
    static FieldCell PresentUint(std::string canonical_name,
                                 std::uint64_t value,
                                 WitnessType witness = WitnessType::kCountOnly,
                                 std::optional<std::string> source_anchor = std::nullopt);
    static FieldCell NotObserved(std::string canonical_name,
                                 ReasonCode reason,
                                 WitnessType witness = WitnessType::kWireField,
                                 std::optional<std::string> source_anchor = std::nullopt);
    static FieldCell Absent(std::string canonical_name,
                            WitnessType witness = WitnessType::kWireField,
                            std::optional<std::string> source_anchor = std::nullopt);
    static FieldCell NotApplicable(std::string canonical_name,
                                   WitnessType witness = WitnessType::kWireField,
                                   std::optional<std::string> source_anchor = std::nullopt);
};

struct ValidationIssue {
    std::string path;
    std::string message;
};

enum class SessionMethod {
    kUid,
    kTuple,
};

struct TupleFallback {
    std::string transport{"tcp"};
    std::string orig_h;
    std::uint32_t orig_p = 0;
    std::string resp_h;
    std::uint32_t resp_p = 0;
    std::uint64_t first_packet_ts_ns = 0;
};

struct SessionBinding {
    std::string schema{kDbSessionSchema};
    std::string engine_id;
    std::string capture_scope_id;
    std::string analyzer_component;
    std::string analyzer_version;
    std::uint64_t session_start_ts_ns = 0;
    SessionMethod method = SessionMethod::kUid;
    std::optional<std::string> zeek_uid;
    std::optional<TupleFallback> fallback;
    std::string session_key;
};

struct Health {
    std::optional<ReasonCode> primary_reason_code;
    std::vector<ReasonCode> reason_codes;
    std::optional<double> capture_loss_pct;
};

struct Security {
    bool contains_raw_payload = false;
    std::string redaction_policy{kRedactionPolicy};
};

struct Observation {
    std::string schema{kObservationSchema};
    // Decoders may leave this unbound; the shared emitter copies/validates the
    // supplied SessionBinding before any record is written.
    std::optional<SessionBinding> db_session;
    Protocol protocol = Protocol::kPostgresql;
    RecordKind record_kind = RecordKind::kSession;
    std::uint64_t capture_ts_ns = 0;
    Visibility visibility = Visibility::kClear;
    std::string analyzer_component;
    std::string analyzer_version;

    // Convenience mirrors for record keys.  The matching canonical field cell
    // remains authoritative in fields and must agree when these are present.
    std::optional<std::uint64_t> statement_index;
    std::optional<std::uint64_t> pipeline_index;
    std::optional<std::uint64_t> resultset_index;

    std::vector<FieldCell> fields;
    std::vector<ReasonCode> record_reason_codes;
    Health health;
    Security security;
    std::map<std::string, std::string> normalization_versions;
};

struct ObservationBatch {
    std::vector<Observation> observations;

    bool empty() const noexcept { return observations.empty(); }
    std::size_t size() const noexcept { return observations.size(); }
};

bool IsForbiddenRawFieldName(std::string_view canonical_name) noexcept;
std::vector<ValidationIssue> ValidateFieldCell(const FieldCell& cell,
                                               Protocol expected_protocol,
                                               std::string_view path_prefix);
std::vector<ValidationIssue> ValidateObservation(const Observation& observation);
std::vector<ReasonCode> ComputeRecordReasonCodes(const Observation& observation);
std::vector<ReasonCode> ComputeParseBlindReasons(const Observation& observation);
Health ComputeHealth(const Observation& observation);
// Merge repeated error observations one field at a time.  Identical present
// values remain present; any value difference, missing cell, or mixed state
// fails only that field closed.  The lowest-rank fault/pre-delivery/encryption
// reason is retained when present, otherwise conflict emits
// R_FIELD_DECODE_UNSUPPORTED.
std::vector<FieldCell> MergeMultiErrorFields(
    std::span<const std::string_view> field_names,
    std::span<const std::vector<FieldCell>> blocks);
void FinalizeObservation(Observation& observation);
std::vector<ValidationIssue> ValidateSessionBinding(const SessionBinding& binding);

} // namespace xbits::db
