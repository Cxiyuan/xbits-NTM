#include "tns_decoder.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../analyzer/decoder.h"
#include "../common/observation.h"
#include "tns_crypto.h"
#include "tns_field_manifest.h"
#include "tns_protocol.h"

namespace xbits::db::tns {
namespace {

using xbits::db::Direction;
using xbits::db::FieldCell;
using xbits::db::FieldState;
using xbits::db::Observation;
using xbits::db::ObservationBatch;
using xbits::db::ReasonCode;
using xbits::db::RecordKind;
using xbits::db::Visibility;
using xbits::db::WitnessType;

std::string CellName(OracleFieldId id) {
    return std::string(FieldName(id));
}

FieldCell NotObs(OracleFieldId id, ReasonCode reason,
                 WitnessType witness = WitnessType::kWireField) {
    return FieldCell::NotObserved(CellName(id), reason, witness,
                                  std::string(FieldName(id)));
}

FieldCell Absent(OracleFieldId id, WitnessType witness = WitnessType::kWireField) {
    return FieldCell::Absent(CellName(id), witness, std::string(FieldName(id)));
}

FieldCell NotApplicable(OracleFieldId id) {
    return FieldCell::NotApplicable(CellName(id), WitnessType::kWireField,
                                    std::string(FieldName(id)));
}

FieldCell BoolField(OracleFieldId id, bool value,
                    WitnessType witness = WitnessType::kWireField) {
    return FieldCell::PresentBool(CellName(id), value, witness,
                                  std::string(FieldName(id)));
}

FieldCell StringField(OracleFieldId id, std::string value,
                      WitnessType witness = WitnessType::kWireField,
                      std::optional<std::string> norm = std::nullopt) {
    return FieldCell::PresentString(CellName(id), std::move(value), witness,
                                    std::string(FieldName(id)), std::move(norm));
}

FieldCell UintField(OracleFieldId id, std::uint64_t value,
                    WitnessType witness = WitnessType::kCountOnly) {
    return FieldCell::PresentUint(CellName(id), value, witness,
                                  std::string(FieldName(id)));
}

std::uint16_t ReadBe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t MaxTnsLengthForType(std::uint8_t type) noexcept {
    // DATA/MARKER carry a 32-bit length in the real 21c profile; control
    // packets are small fixed-layout connection/control records.
    if (type == kTnsData || type == kTnsMarker) return 65535u;
    return 16384u;
}

std::uint32_t ReadBe32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

std::string TruncateUtf8(std::string s, std::size_t max_scalars) {
    if (Utf8ScalarCount(s) <= max_scalars) return s;
    std::size_t count = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        std::size_t step = 1;
        if ((c & 0xe0) == 0xc0) step = 2;
        else if ((c & 0xf0) == 0xe0) step = 3;
        else if ((c & 0xf8) == 0xf0) step = 4;
        if (i + step > s.size()) break;
        ++count;
        i += step;
        if (count == max_scalars) break;
    }
    s.resize(i);
    return s;
}

bool PrintableSafeToken(std::string_view value) {
    if (value.empty() || value.size() > 256 || !ValidUtf8(value)) return false;
    for (unsigned char c : value) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

Observation MakeObservation(RecordKind kind, std::uint64_t ts,
                            const std::string& analyzer_version) {
    Observation obs;
    obs.schema = std::string(xbits::db::kObservationSchema);
    obs.protocol = xbits::db::Protocol::kOracle;
    obs.record_kind = kind;
    obs.capture_ts_ns = ts == 0 ? 1 : ts;
    obs.visibility = Visibility::kClear;
    obs.analyzer_component = std::string(kOracleAnalyzerComponent);
    obs.analyzer_version = analyzer_version;
    return obs;
}

struct StatementState {
    Observation observation;
    std::uint64_t statement_index = 0;
    std::uint64_t next_resultset_index = 1;
    bool has_result_set = false;
    bool has_error = false;
    bool error_code_conflict = false;
    bool error_phase_conflict = false;
    bool error_message_conflict = false;
    std::string error_code;
    std::string error_phase;
    bool has_error_message = false;
    std::vector<std::uint8_t> error_message_bytes;
    bool resolved = false;
    bool plsql = false;
};

struct ResultState {
    Observation observation;
    std::uint64_t statement_index = 0;
    std::uint64_t resultset_index = 0;
};

struct TlsState {
    TlsObservation client;
    TlsObservation server;
};

} // namespace

struct TnsDecoder::Impl {
    TnsDecoderConfig config;
    bool finished = false;
    bool started = false;
    std::uint64_t session_start_ts_ns = 0;
    std::uint64_t last_ts_ns = 0;

    // Per-direction raw accumulation / TLS vs TNS decision.
    std::array<std::vector<std::uint8_t>, 2> raw_buf;
    std::array<int, 2> stream_mode; // 0 undecided, 1 tns, 2 tls
    // TLS bytes are drained record-by-record and only an incomplete tail is
    // retained; the bound caps memory and prevents session-long ciphertext
    // retention.
    static constexpr std::size_t kTlsBufferCap = 65536;
    std::array<std::vector<std::uint8_t>, 2> tls_buf;
    std::array<TlsObservation, 2> tls_state;
    bool tls_order_invalid = false;
    bool tls_evaluated = false;

    bool malformed = false;
    bool truncated = false;
    bool capture_loss = false;
    bool tls_mode = false;
    bool tls_negotiated = false;
    bool tls_encrypted = false;
    bool tls_malformed = false;
    std::string malformed_detail;

    bool saw_any_tns = false;
    bool saw_plaintext_ttc = false;
    bool saw_encrypted_opaque = false;
    bool encrypted = false;
    bool native_confirmed = false;
    bool sns_flow_seen = false;
    bool sns_client_offer = false;
    bool sns_server_accept = false;
    bool sns_client_key_exchange = false;
    bool sns_server_key_exchange = false;
    bool ttc_profile_unsupported = false;
    bool ttc_unknown_token = false;
    int ttc_version = 0;
    bool ttc_version_seen = false;

    // Session fields.
    bool has_command_code = false;
    std::uint8_t first_command_code = 0;
    std::set<std::uint8_t> command_codes_seen;
    ConnectPayloadInfo connect_info;
    ConnectDescriptorInfo descriptor;
    bool accept_seen = false;
    bool refuse_seen = false;
    bool redirect_seen = false;
    std::string redirect_service;
    std::string server_version;
    bool has_server_version = false;
    std::string username;
    bool has_username = false;
    std::string terminal;
    bool has_terminal = false;
    std::string client_program;
    bool has_client_program = false;
    std::string client_machine;
    bool has_client_machine = false;
    std::string auth_mech;
    bool has_auth_mech = false;
    bool auth_mech_unknown = false;
    bool auth_observed = false;
    bool auth_failed = false;
    bool auth_success = false;
    bool auth_server_confirmed = false;
    bool saw_password_material = false;
    bool saw_o5logon_material = false;
    bool saw_unknown_auth_material = false;
    std::string session_error_code;
    bool has_session_error = false;
    std::string session_error_phase;
    bool has_session_error_message = false;
    bool session_error_code_conflict = false;
    bool session_error_phase_conflict = false;
    bool session_error_message_conflict = false;
    std::vector<std::uint8_t> session_error_message_bytes;
    bool redirect_incomplete = false;

    std::vector<StatementState> statements;
    std::deque<std::size_t> pending_statements;
    std::optional<std::size_t> last_statement_idx;
    bool last_request_was_fetch = false;
    std::vector<ResultState> results;
    bool saw_statement_error = false;

    void TouchTimestamp(std::uint64_t ts) {
        if (ts == 0) return;
        if (session_start_ts_ns == 0) session_start_ts_ns = ts;
        last_ts_ns = ts;
    }

    void AddRecordReason(Observation& obs, ReasonCode reason) {
        if (std::find(obs.record_reason_codes.begin(), obs.record_reason_codes.end(),
                      reason) == obs.record_reason_codes.end()) {
            obs.record_reason_codes.push_back(reason);
        }
    }

    void MarkMalformed(const std::string& detail) {
        if (!malformed) {
            malformed = true;
            malformed_detail = detail;
        }
    }

    bool ProtocolDecodeFault() const {
        return ttc_unknown_token || ttc_profile_unsupported;
    }

    std::optional<ReasonCode> SessionFaultReason() const {
        std::optional<ReasonCode> reason;
        auto add = [&](ReasonCode candidate) {
            if (!reason.has_value() ||
                ReasonPrecedence(candidate) < ReasonPrecedence(*reason)) {
                reason = candidate;
            }
        };
        if (capture_loss) add(ReasonCode::kCaptureLoss);
        if (malformed) add(ReasonCode::kMalformedRecord);
        if (truncated) add(ReasonCode::kReassemblyIncomplete);
        if (ProtocolDecodeFault()) add(ReasonCode::kFieldDecodeUnsupported);
        return reason;
    }

    Visibility SessionFaultVisibility() const {
        const auto reason = SessionFaultReason();
        if (!reason.has_value()) return Visibility::kClear;
        switch (*reason) {
        case ReasonCode::kObjectTruncated:
        case ReasonCode::kReassemblyIncomplete:
            return Visibility::kTruncated;
        case ReasonCode::kCaptureLoss:
            return Visibility::kCaptureLoss;
        case ReasonCode::kMalformedRecord:
        case ReasonCode::kFieldDecodeUnsupported:
            return Visibility::kMalformed;
        default:
            return Visibility::kTruncated;
        }
    }

    void AddAllFaultReasons(Observation& obs) {
        if (capture_loss) AddRecordReason(obs, ReasonCode::kCaptureLoss);
        if (truncated) AddRecordReason(obs, ReasonCode::kReassemblyIncomplete);
        if (malformed) AddRecordReason(obs, ReasonCode::kMalformedRecord);
        if (ProtocolDecodeFault()) {
            AddRecordReason(obs, ReasonCode::kFieldDecodeUnsupported);
        }
    }

    static void SortUniqueReasons(std::vector<ReasonCode>& reasons) {
        std::sort(reasons.begin(), reasons.end(),
                  [](ReasonCode a, ReasonCode b) {
                      return ReasonPrecedence(a) < ReasonPrecedence(b);
                  });
        reasons.erase(std::unique(reasons.begin(), reasons.end()), reasons.end());
    }

    static void FinalizeReasons(Observation& obs) {
        SortUniqueReasons(obs.record_reason_codes);
    }

    static void ApplyFaultToNotObserved(Observation& obs, ReasonCode fault) {
        for (auto& cell : obs.fields) {
            if (cell.state != FieldState::kNotObserved) continue;
            if (!cell.reason_code.has_value() ||
                ReasonPrecedence(fault) < ReasonPrecedence(*cell.reason_code)) {
                cell.reason_code = fault;
            }
        }
    }

    static bool IsAuthFailureCode(const std::string& code) {
        return code == "ORA-01017" || code == "ORA-01045" ||
               code == "ORA-28000" || code == "ORA-28001" ||
               code == "ORA-28002" || code == "ORA-28040";
    }

    bool SnsNegotiationComplete() const {
        // Bidirectional negotiation success with parsed real encryption
        // parameters (client offer + server positive acceptance) AND verified
        // key-exchange structure in both directions.
        return sns_client_offer && sns_server_accept &&
               sns_client_key_exchange && sns_server_key_exchange;
    }

    static std::size_t ExpectedTlsFinishedLen(const TlsObservation& server) {
        if (!server.tls13) return 12;
        switch (server.selected_cipher) {
        case 0x1301:
        case 0x1303:
        case 0x1304:
        case 0x1305:
            return 32;
        case 0x1302:
            return 48;
        default:
            return 0;
        }
    }

    void NoteCommandCode(std::uint8_t code) {
        has_command_code = true;
        first_command_code = code; // session scalar carries the latest TNS type
        command_codes_seen.insert(code);
    }

    void ApplyAuthMessage(const TtcAuthMessage& msg) {
        auth_observed = true;
        if (msg.username_ok) {
            username = msg.username;
            has_username = true;
        }
        if (msg.has_terminal && !has_terminal) {
            terminal = msg.terminal;
            has_terminal = true;
        }
        if (msg.has_program && !has_client_program) {
            client_program = msg.program;
            has_client_program = true;
        }
        if (msg.has_machine && !has_client_machine) {
            client_machine = msg.machine;
            has_client_machine = true;
        }
        if (msg.saw_o5logon_material) saw_o5logon_material = true;
        if (msg.saw_password_material) saw_password_material = true;
        if (msg.saw_unknown_auth_material) saw_unknown_auth_material = true;
        if (saw_o5logon_material) {
            auth_mech = "o5logon";
            has_auth_mech = true;
            auth_mech_unknown = false;
        } else if (saw_password_material) {
            auth_mech = "password";
            has_auth_mech = true;
            auth_mech_unknown = false;
        } else if (saw_unknown_auth_material) {
            has_auth_mech = false;
            auth_mech_unknown = true;
        }
    }

    std::size_t CreateStatement(const Observation& ts_source, std::uint64_t ts,
                                bool parsed, bool malformed_exec,
                                TtcExecuteMessage::Kind kind,
                                std::string_view sql_text,
                                std::uint8_t call_seq) {
        StatementState st;
        st.statement_index = statements.size() + 1;
        st.observation = MakeObservation(RecordKind::kStatement, ts,
                                         config.analyzer_version);
        st.observation.statement_index = st.statement_index;
        st.observation.fields.push_back(
            UintField(OracleFieldId::statement_index, st.statement_index));
        st.plsql = (kind == TtcExecuteMessage::Kind::kPlsql);

        ReasonCode sql_reason = ReasonCode::kFieldDecodeUnsupported;
        bool sql_ok = false;
        std::string sql_template;
        std::string sql_sha;
        if (malformed_exec) {
            sql_reason = ReasonCode::kMalformedRecord;
        } else if (parsed) {
            const auto norm = NormalizeSqlTemplateV1(sql_text);
            if (norm.status == SqlTemplateStatus::kOk) {
                sql_ok = true;
                sql_template = norm.sql_template;
                sql_sha = norm.sql_sha256;
            } else if (norm.status == SqlTemplateStatus::kMalformedRecord) {
                sql_reason = ReasonCode::kMalformedRecord;
            } else {
                sql_reason = ReasonCode::kFieldDecodeUnsupported;
            }
        }

        if (malformed_exec) {
            st.observation.visibility = Visibility::kMalformed;
            AddRecordReason(st.observation, ReasonCode::kMalformedRecord);
        }

        // v0.3.4 requires a complete SQL/PLSQL parser for statement_kind and
        // sql_class; keyword/TTC-flag heuristics are forbidden.  Both remain
        // not_observed+R_FIELD_DECODE_UNSUPPORTED until that parser exists.
        const ReasonCode grammar_reason =
            malformed_exec ? ReasonCode::kMalformedRecord
                           : ReasonCode::kFieldDecodeUnsupported;
        st.observation.fields.push_back(
            NotObs(OracleFieldId::statement_kind, grammar_reason));

        if (sql_ok) {
            st.observation.fields.push_back(StringField(
                OracleFieldId::sql_template, sql_template, WitnessType::kWireField,
                std::string("sql-template-v1")));
            st.observation.fields.push_back(StringField(
                OracleFieldId::sql_sha256, sql_sha, WitnessType::kHashOnly,
                std::string("sql-template-v1")));
        } else {
            st.observation.fields.push_back(
                NotObs(OracleFieldId::sql_template, sql_reason,
                       WitnessType::kWireField));
            st.observation.fields.push_back(
                NotObs(OracleFieldId::sql_sha256, sql_reason,
                       WitnessType::kHashOnly));
        }

        st.observation.fields.push_back(
            NotObs(OracleFieldId::sql_class,
                   malformed_exec ? ReasonCode::kMalformedRecord : sql_reason));

        st.observation.fields.push_back(
            NotApplicable(OracleFieldId::raw_sql_ref));
        // TTC cursor identifiers are not yet proven stable on the 21c profile;
        // report field-level unsupported instead of guessing from call seq.
        st.observation.fields.push_back(NotObs(
            OracleFieldId::cursor_id, ReasonCode::kFieldDecodeUnsupported));
        (void)ts_source;
        (void)call_seq;
        statements.push_back(std::move(st));
        pending_statements.push_back(statements.size() - 1);
        last_statement_idx = statements.size() - 1;
        last_request_was_fetch = false;
        return statements.size() - 1;
    }

    std::optional<std::size_t> SelectPendingStatement() {
        if (last_request_was_fetch && last_statement_idx.has_value()) {
            return last_statement_idx;
        }
        if (!pending_statements.empty()) {
            return pending_statements.front();
        }
        return last_statement_idx;
    }

    void ResolvePending(std::size_t idx) {
        if (!pending_statements.empty() && pending_statements.front() == idx) {
            pending_statements.pop_front();
        } else {
            pending_statements.erase(
                std::remove(pending_statements.begin(), pending_statements.end(), idx),
                pending_statements.end());
        }
        statements[idx].resolved = true;
    }

    void AttachStatementError(std::size_t idx, const OracleError& err,
                              std::uint64_t ts) {
        auto& st = statements[idx];
        if (st.has_error) {
            if (err.error_code_conflict ||
                (!st.error_code.empty() && err.code != st.error_code)) {
                st.error_code_conflict = true;
            }
            if (!st.error_phase.empty() && st.error_phase != "statement") {
                st.error_phase_conflict = true;
            }
            if (err.error_message_conflict ||
                err.message_bytes != st.error_message_bytes) {
                st.error_message_conflict = true;
            }
            return;
        }
        st.has_error = true;
        st.error_code = err.code;
        st.error_phase = "statement";
        st.has_error_message = true;
        st.error_code_conflict = err.error_code_conflict;
        st.error_phase_conflict = false;
        st.error_message_conflict = err.error_message_conflict;
        st.error_message_bytes = err.message_bytes;
        saw_statement_error = true;
        (void)ts;
        ResolvePending(idx);
    }

    void AttachSessionError(const OracleError& err, const std::string& phase) {
        if (!has_session_error) {
            has_session_error = true;
            session_error_code = err.code;
            session_error_phase = phase;
            has_session_error_message = true;
            session_error_code_conflict = err.error_code_conflict;
            session_error_phase_conflict = false;
            session_error_message_conflict = err.error_message_conflict;
            session_error_message_bytes = err.message_bytes;
            return;
        }
        if (err.error_code_conflict ||
            (!session_error_code.empty() && err.code != session_error_code)) {
            session_error_code_conflict = true;
        }
        if (phase != session_error_phase) {
            session_error_phase_conflict = true;
        }
        if (err.error_message_conflict ||
            err.message_bytes != session_error_message_bytes) {
            session_error_message_conflict = true;
        }
    }

    void AttachAuthError(const OracleError& err) {
        auth_observed = true;
        auth_failed = true;
        auth_success = false;
        AttachSessionError(err, "auth");
    }

    void AddResultSet(std::size_t idx, std::uint64_t ts,
                      const OracleError* error) {
        auto& st = statements[idx];
        ResultState rs;
        rs.statement_index = st.statement_index;
        rs.resultset_index = st.next_resultset_index++;
        rs.observation = MakeObservation(RecordKind::kResultSet, ts,
                                         config.analyzer_version);
        rs.observation.statement_index = st.statement_index;
        rs.observation.resultset_index = rs.resultset_index;
        rs.observation.fields.push_back(
            UintField(OracleFieldId::statement_index, st.statement_index));
        rs.observation.fields.push_back(
            UintField(OracleFieldId::resultset_index, rs.resultset_index));
        // TTC row transfer values are intentionally not converted to counts in
        // this first batch; never infer counts from packet length or rows.
        rs.observation.fields.push_back(NotObs(
            OracleFieldId::row_count, ReasonCode::kFieldDecodeUnsupported,
            WitnessType::kCountOnly));
        if (error != nullptr) {
            rs.observation.fields.push_back(StringField(
                OracleFieldId::error_code, error->code,
                WitnessType::kWireField));
            const std::string phase = "statement";
            if (IsEnumValueAllowed(OracleFieldId::error_phase, phase)) {
                rs.observation.fields.push_back(StringField(
                    OracleFieldId::error_phase, phase,
                    WitnessType::kDerivedProtocolState));
            } else {
                rs.observation.fields.push_back(NotObs(
                    OracleFieldId::error_phase,
                    ReasonCode::kFieldDecodeUnsupported));
            }
            rs.observation.fields.push_back(StringField(
                OracleFieldId::error_message_sha256,
                Sha256Hex(std::string_view(
                    reinterpret_cast<const char*>(error->message_bytes.data()),
                    error->message_bytes.size())),
                WitnessType::kHashOnly, std::string("error-message-v1")));
        } else {
            rs.observation.fields.push_back(
                Absent(OracleFieldId::error_code));
            rs.observation.fields.push_back(
                Absent(OracleFieldId::error_phase));
            rs.observation.fields.push_back(
                Absent(OracleFieldId::error_message_sha256));
        }
        st.has_result_set = true;
        results.push_back(std::move(rs));
        if (!last_request_was_fetch) {
            ResolvePending(idx);
        }
    }

    void HandleOpiServerBody(const std::uint8_t* body, std::size_t size) {
        std::string banner;
        if (ParseOpiBanner(body, size, banner)) {
            server_version = banner;
            has_server_version = true;
            return;
        }
        if (size < 4) return;
        const std::size_t count = body[0];
        if (count == 0 || count > 128) return;
        std::vector<OpiParamView> params;
        if (!ParseOpiParams(body, size, 2, count, params)) {
            // Not necessarily fatal: some OPI packets use other layouts.  Mark
            // TTC unsupported for field-level blind spots instead of guessing.
            ttc_unknown_token = true;
            return;
        }
        for (const auto& p : params) {
            const std::string name(p.name);
            if (name == "AUTH_DBNAME" || name == "AUTH_SESSION_ID" ||
                name == "AUTH_SC_SERVICE_NAME" || name == "AUTH_USER_ID") {
                auth_observed = true;
                auth_server_confirmed = true;
            }
        }
    }

    void HandleTtcBody(Direction direction, std::uint8_t data_id,
                       const std::uint8_t* body, std::size_t size,
                       std::uint64_t ts) {
        if (encrypted) return;
        const bool from_client = (direction == Direction::kClientToServer);
        if (data_id == 0x00 || data_id == 0x01 || data_id == 0x02 ||
            data_id == 0x03 || data_id == 0x04 || data_id == 0x06 ||
            data_id == 0x08 || data_id == 0x09 || data_id == 0x0b ||
            data_id == 0x10 || data_id == 0x11) {
            saw_plaintext_ttc = true;
        }
        if (ttc_profile_unsupported) {
            if (data_id == 0x03 && from_client && size >= 1 && body[0] == 0x5e) {
                ObservabilityUnsupportedExecute(ts, true);
            } else if (data_id == 0x10 || data_id == 0x06) {
                ttc_unknown_token = true;
            }
            return;
        }
        switch (data_id) {
        case 0x00:
            // Real 21c profile auth-phase TTC exchange token observed in the
            // restricted auth_failure corpus.  Its inner auth payload is not
            // decoded or retained; auth_mechanism still comes from the 0x73
            // AUTH_SESSKEY parameter marker.  Recognized profile token, not an
            // unknown-token protocol fault.
            break;
        case 0x01: { // Set Protocol
            if (size >= 1 && body[0] != 0) {
                ttc_version = body[0];
                ttc_version_seen = true;
                if (ttc_version != 6) {
                    ttc_profile_unsupported = true;
                }
            } else {
                ttc_unknown_token = true;
            }
            break;
        }
        case 0x02: // Set Datatypes
            break;
        case 0x03: { // User OCI Functions
            if (!from_client) break;
            if (size < 1) {
                ttc_unknown_token = true;
                break;
            }
            const std::uint8_t call_id = body[0];
            if (call_id == 0x76 || call_id == 0x73) {
                TtcAuthMessage msg;
                if (ParseTtcAuthMessage(body, size, msg)) {
                    ApplyAuthMessage(msg);
                } else {
                    auth_observed = true;
                    saw_unknown_auth_material = true;
                    auth_mech_unknown = true;
                    ttc_unknown_token = true;
                }
            } else if (call_id == 0x5e) {
                if (size >= 275 && body[2] == 0x40 && body[274] == 0) {
                    // TTC cursor fetch/execute with no statement text: attach
                    // the fetch to the active cursor/statement result instead
                    // of fabricating a new statement_index.
                    last_request_was_fetch = true;
                    saw_plaintext_ttc = true;
                    break;
                }
                if (ttc_profile_unsupported) {
                    ObservabilityUnsupportedExecute(ts, true);
                    break;
                }
                TtcExecuteMessage exec;
                const bool parsed = ParseTtcExecuteMessage(body, size, exec);
                if (parsed) {
                    saw_plaintext_ttc = true;
                    CreateStatement(MakeObservation(RecordKind::kStatement, ts,
                                                    config.analyzer_version),
                                    ts, true, false, exec.kind, exec.sql_text,
                                    exec.call_seq);
                } else {
                    CreateStatement(MakeObservation(RecordKind::kStatement, ts,
                                                    config.analyzer_version),
                                    ts, false, exec.malformed,
                                    TtcExecuteMessage::Kind::kUnsupported,
                                    std::string_view(), 0);
                    if (!exec.malformed) ttc_unknown_token = true;
                }
            } else if (call_id == 0x05) { // Fetch a Row
                last_request_was_fetch = true;
                saw_plaintext_ttc = true;
            } else if (call_id == 0x0e) {
                // Real 21c profile cursor-close/end-of-fetch control call
                // (observed as 03 0e 0c in the restricted clear/cursor/PLSQL
                // corpus).  It creates no statement/result and is not an
                // unknown-token protocol fault.
                last_request_was_fetch = false;
                saw_plaintext_ttc = true;
            } else {
                ttc_unknown_token = true;
            }
            break;
        }
        case 0x04: { // Return Status
            OracleError err;
            if (ExtractOracleError(body, size, err)) {
                HandleErrorResponse(err, ts);
            }
            break;
        }
        case 0x06: { // Row Transfer Header (continuation rows of an existing result set)
            OracleError err;
            if (ExtractOracleError(body, size, err)) {
                // HandleErrorResponse suppresses ORA-01403 only in verified
                // fetch-end context; all other errors are recorded.
                HandleErrorResponse(err, ts);
            }
            last_request_was_fetch = false;
            break;
        }
        case 0x10: { // Describe Information / result response
            OracleError err;
            if (ExtractOracleError(body, size, err)) {
                HandleErrorResponse(err, ts);
                break;
            }
            const auto idx = SelectPendingStatement();
            if (idx.has_value() && *idx < statements.size()) {
                AddResultSet(*idx, ts, nullptr);
                last_request_was_fetch = false;
            }
            break;
        }
        case 0x08: // Return OPI Parameter / Banner / non-query execute status
            if (!from_client) {
                if (!pending_statements.empty()) {
                    // Real Oracle 21c DML/DDL/TCL execute responses arrive as
                    // Data ID 0x08 non-OPI payloads (e.g. 06 00 64 6c 2d ...)
                    // after authentication; complete the oldest pending
                    // statement without fabricating a result set.
                    ResolvePending(pending_statements.front());
                } else {
                    HandleOpiServerBody(body, size);
                }
            }
            break;
        case 0x09: // Function Complete
            if (from_client) break;
            if (!pending_statements.empty()) {
                ResolvePending(pending_statements.front());
            }
            break;
        case 0x0b: // Sending I/O Vec only for fast UPI
            break;
        case 0x11: { // Piggyback function follow
            if (!from_client) break;
            // Observed Oracle 21c layout: 0x11 body begins call id 0x69 +
            // sequence/fixed 20 bytes then nested TTC data id 0x03 at +22.
            if (size > 24 && body[22] == 0x03) {
                HandleTtcBody(direction, 0x03, body + 23, size - 23, ts);
            }
            break;
        }
        default:
            ttc_unknown_token = true;
            break;
        }
    }

    void ObservabilityUnsupportedExecute(std::uint64_t ts, bool unsupported) {
        CreateStatement(MakeObservation(RecordKind::kStatement, ts,
                                        config.analyzer_version),
                        ts, false, false,
                        TtcExecuteMessage::Kind::kUnsupported, std::string_view(), 0);
        (void)unsupported;
    }

    void HandleErrorResponse(const OracleError& err, std::uint64_t ts) {
        if (err.code == "ORA-01403" && last_request_was_fetch) {
            last_request_was_fetch = false;
            return;
        }
        if (statements.empty() && !auth_server_confirmed) {
            if (IsAuthFailureCode(err.code)) {
                AttachAuthError(err);
            } else {
                AttachSessionError(err, "protocol");
            }
            return;
        }
        const auto idx = SelectPendingStatement();
        if (idx.has_value() && *idx < statements.size()) {
            AttachStatementError(*idx, err, ts);
        } else {
            AttachSessionError(err, "protocol");
        }
        last_request_was_fetch = false;
    }

    void HandleDataPacket(Direction direction, const TnsPacket& pkt,
                          std::uint64_t ts) {
        if (encrypted) return;
        const bool from_client = (direction == Direction::kClientToServer);
        const std::uint8_t* payload = pkt.raw_packet + 8;
        const std::size_t payload_size = pkt.raw_size - 8;
        if (pkt.is_sns) {
            sns_flow_seen = true;
            const std::uint8_t* sns_body = payload + 8;
            const std::size_t sns_body_size = payload_size >= 8 ? payload_size - 8 : 0;
            SnsNegotiationInfo neg;
            const bool negotiation_valid =
                ParseSnsNegotiation(sns_body, sns_body_size, neg);
            if (from_client) {
                if (negotiation_valid && neg.is_client_offer &&
                    neg.has_encryption_params) {
                    sns_client_offer = true;
                }
                if (sns_client_offer &&
                    ValidateSnsKeyExchange(sns_body, sns_body_size)) {
                    sns_client_key_exchange = true;
                }
            } else {
                if (sns_client_offer && negotiation_valid &&
                    neg.is_server_response && neg.has_encryption_params) {
                    sns_server_accept = true;
                    if (neg.has_server_key_exchange) {
                        sns_server_key_exchange = true;
                    }
                }
                if (sns_server_accept &&
                    ValidateSnsKeyExchange(sns_body, sns_body_size)) {
                    sns_server_key_exchange = true;
                }
            }
            return;
        }
        if (!pkt.has_data_id) {
            return; // empty DATA packet (e.g. EOF flag only)
        }
        const std::uint8_t data_id = pkt.data_id;
        static const std::set<std::uint8_t> kKnownTtcIds{
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x08, 0x09, 0x0b, 0x10, 0x11};
        if (kKnownTtcIds.find(data_id) == kKnownTtcIds.end()) {
            // An unknown DATA data-id is only treated as the encrypted-state
            // transition after verified bidirectional SNS negotiation and
            // key exchange evidence.  Unknown DATA alone never implies
            // native encryption.
            if (SnsNegotiationComplete()) {
                native_confirmed = true;
                encrypted = true;
                saw_encrypted_opaque = true;
            } else {
                ttc_unknown_token = true;
            }
            return;
        }
        const std::uint8_t* body = payload + 3; // skip 2-byte flags + data id
        const std::size_t body_size = payload_size - 3;
        HandleTtcBody(direction, data_id, body, body_size, ts);
    }

    void HandlePacket(Direction direction, const TnsPacket& pkt, std::uint64_t ts) {
        saw_any_tns = true;
        NoteCommandCode(pkt.type);
        switch (pkt.type) {
        case kTnsConnect: {
            ConnectPayloadInfo info;
            if (ParseConnectPacket(pkt, info)) {
                connect_info = info;
                descriptor = info.descriptor;
                if (descriptor.has_service_name && !descriptor.service_name.empty()) {
                    // already captured in descriptor
                }
                if (descriptor.has_program) {
                    client_program = descriptor.program;
                    has_client_program = true;
                }
                if (descriptor.has_terminal) {
                    terminal = descriptor.terminal;
                    has_terminal = true;
                }
                if (descriptor.has_client_machine) {
                    client_machine = descriptor.client_machine;
                    has_client_machine = true;
                }
                if (descriptor.has_direct_user && !has_username) {
                    username = descriptor.direct_user;
                    has_username = true;
                }
            } else if (!descriptor.has_descriptor && !connect_info.descriptor_parsed) {
                // Well-formed TNS header but unsupported/compact descriptor.
                ttc_unknown_token = true;
            }
            break;
        }
        case kTnsAccept: {
            AcceptPayloadInfo info;
            if (ParseAcceptPacket(pkt, info)) {
                accept_seen = true;
            }
            break;
        }
        case kTnsRefuse: {
            refuse_seen = true;
            std::string payload(reinterpret_cast<const char*>(pkt.raw_packet + 8),
                                pkt.raw_size - 8);
            const auto pos = payload.find("ORA-");
            bool strict_ora_code = false;
            if (pos != std::string::npos && pos + 10 <= payload.size()) {
                strict_ora_code = true;
                for (std::size_t k = 4; k < 9; ++k) {
                    const char c = payload[pos + k];
                    if (c < '0' || c > '9') {
                        strict_ora_code = false;
                        break;
                    }
                }
                if (payload[pos + 9] != ':') strict_ora_code = false;
            }
            if (strict_ora_code) {
                const std::size_t msg_start = pos + 10;
                std::size_t msg_end = payload.size();
                const auto text_open = payload.rfind("(TEXT=", pos);
                if (text_open != std::string::npos && text_open < pos) {
                    int depth = 0;
                    for (std::size_t i = text_open; i < payload.size(); ++i) {
                        if (payload[i] == '(') {
                            ++depth;
                        } else if (payload[i] == ')') {
                            --depth;
                            if (depth == 0) {
                                msg_end = i;
                                break;
                            }
                        }
                    }
                }
                if (msg_end < msg_start) msg_end = msg_start;
                OracleError err;
                err.code = payload.substr(pos, 9);
                err.message_bytes.assign(payload.begin() + msg_start,
                                         payload.begin() + msg_end);
                AttachSessionError(err, "protocol");
            } else if (const auto close = payload.find("(ERR=");
                       close != std::string::npos) {
                const auto start = close + 5;
                auto end = payload.find(')', start);
                if (end == std::string::npos) end = payload.size();
                std::string digits = payload.substr(start, end - start);
                digits.erase(std::remove_if(digits.begin(), digits.end(),
                                            [](unsigned char c) { return !std::isdigit(c); }),
                             digits.end());
                if (!digits.empty()) {
                    while (digits.size() < 5) digits.insert(digits.begin(), '0');
                    has_session_error = true;
                    session_error_code = "ORA-" + digits.substr(0, 5);
                    session_error_phase = "protocol";
                }
            }
            break;
        }
        case kTnsRedirect: {
            redirect_seen = true;
            ConnectDescriptorInfo red;
            const std::string payload(
                reinterpret_cast<const char*>(pkt.raw_packet + 8),
                pkt.raw_size - 8);
            if (ParseConnectDescriptor(payload, red)) {
                if (red.has_service_name) redirect_service = red.service_name;
                if (!descriptor.has_descriptor) descriptor = red;
            }
            break;
        }
        case kTnsData:
            if (pkt.raw_size >= 10) {
                HandleDataPacket(direction, pkt, ts);
            }
            break;
        case kTnsMarker:
        case kTnsResend:
        case kTnsAbort:
        case kTnsNull:
        case kTnsAttention:
        case kTnsControl:
            break;
        default:
            break;
        }
    }

    void DrainTlsBuffer(int di, bool final) {
        auto& buf = tls_buf[di];
        std::size_t consumed = 0;
        auto ingest_record = [&](const std::uint8_t* record, std::size_t total) {
            const bool client_hello_before = tls_state[0].saw_client_hello;
            const bool server_hello_before = tls_state[1].saw_server_hello;
            AdvanceTlsRecord(record, total, tls_state[di]);
            if (di == 1 && tls_state[1].selected_cipher != 0) {
                // Propagate server-selected version/cipher so client-side
                // Finished verify_data length validation uses the negotiated
                // TLS version/cipher rather than a local guess.
                tls_state[0].selected_cipher = tls_state[1].selected_cipher;
                tls_state[0].tls13 = tls_state[1].tls13;
            }
            if (di == 0 && !client_hello_before &&
                tls_state[0].saw_client_hello && tls_state[1].saw_server_hello) {
                tls_order_invalid = true; // ServerHello before ClientHello.
            }
            if (di == 1 && !server_hello_before &&
                tls_state[1].saw_server_hello && !tls_state[0].saw_client_hello) {
                tls_order_invalid = true; // ServerHello before ClientHello.
            }
        };
        while (consumed + 5 <= buf.size()) {
            const std::uint8_t rec_type = buf[consumed];
            const std::uint8_t ver_major = buf[consumed + 1];
            const std::uint8_t ver_minor = buf[consumed + 2];
            const std::size_t rec_len = ReadBe16(buf.data() + consumed + 3);
            const bool plausible = rec_type >= 0x14 && rec_type <= 0x17 &&
                                   ver_major == 0x03 && ver_minor >= 0x01 &&
                                   ver_minor <= 0x04 && rec_len <= 18432;
            if (!plausible) {
                tls_state[di].malformed = true;
                consumed = buf.size();
                break;
            }
            const std::size_t total = 5 + rec_len;
            if (total > kTlsBufferCap) {
                tls_state[di].malformed = true;
                consumed = buf.size();
                break;
            }
            if (buf.size() - consumed < total) {
                if (final) {
                    const TlsObservation obs = InspectTlsBytes(
                        buf.data() + consumed, buf.size() - consumed);
                    tls_state[di].looks_like_tls =
                        tls_state[di].looks_like_tls || obs.looks_like_tls;
                    tls_state[di].incomplete = true;
                    if (obs.malformed || !obs.looks_like_tls) {
                        tls_state[di].malformed = true;
                    }
                    consumed = buf.size();
                }
                break;
            }
            ingest_record(buf.data() + consumed, total);
            consumed += total;
            if (tls_state[di].malformed) break;
        }
        if (final && consumed < buf.size()) {
            const TlsObservation obs =
                InspectTlsBytes(buf.data() + consumed, buf.size() - consumed);
            tls_state[di].looks_like_tls =
                tls_state[di].looks_like_tls || obs.looks_like_tls;
            if (obs.malformed || !obs.looks_like_tls) {
                tls_state[di].malformed = true;
            } else {
                tls_state[di].incomplete = true;
            }
            consumed = buf.size();
        }
        if (consumed > 0) {
            buf.erase(buf.begin(),
                      buf.begin() + static_cast<std::ptrdiff_t>(consumed));
        }
        if (buf.size() > kTlsBufferCap) {
            tls_state[di].malformed = true;
            buf.clear();
        }
        if (final && buf.empty()) {
            std::vector<std::uint8_t>().swap(buf);
        }
    }

    void AppendTlsBytes(int di, const std::uint8_t* data, std::size_t size) {
        std::size_t off = 0;
        while (off < size) {
            if (tls_buf[di].size() >= kTlsBufferCap) DrainTlsBuffer(di, false);
            if (tls_buf[di].size() >= kTlsBufferCap) {
                tls_state[di].malformed = true;
                tls_buf[di].clear();
                return;
            }
            const std::size_t room = kTlsBufferCap - tls_buf[di].size();
            const std::size_t take = std::min(room, size - off);
            tls_buf[di].insert(tls_buf[di].end(), data + off, data + off + take);
            off += take;
            DrainTlsBuffer(di, false);
        }
    }

    void EvaluateTlsState() {
        if (tls_evaluated) return;
        tls_evaluated = true;
        if (!tls_mode) return;
        for (int di = 0; di < 2; ++di) {
            DrainTlsBuffer(di, true);
        }
        const TlsObservation& c = tls_state[0];
        const TlsObservation& s = tls_state[1];
        if (c.incomplete || s.incomplete) {
            // A tail/record that ends mid-record is a detected truncation /
            // incomplete reassembly fault even when a full handshake and
            // encrypted records were already proven.  Do not erase proven
            // encryption state; fault wins only outcome/visibility/reasons.
            truncated = true;
        }
        if (c.malformed || s.malformed) {
            MarkMalformed("tls_malformed_record");
            return;
        }
        const std::size_t expected_finished =
            ExpectedTlsFinishedLen(s);
        const bool c_finished_ok =
            c.saw_finished_after_ccs &&
            (c.saw_encrypted_finished ||
             (c.saw_plaintext_finished &&
              c.finished_plaintext_len == expected_finished));
        const bool s_finished_ok =
            s.saw_finished_after_ccs &&
            (s.saw_encrypted_finished ||
             (s.saw_plaintext_finished &&
              s.finished_plaintext_len == expected_finished));
        const bool handshake_proven =
            c.saw_client_hello && s.saw_server_hello &&
            expected_finished != 0 &&
            !tls_order_invalid && !c.order_invalid && !s.order_invalid &&
            c_finished_ok && s_finished_ok;
        if (handshake_proven) {
            tls_negotiated = true;
            const bool encrypted_record_proven =
                (c.saw_application_data_after_finished ||
                 s.saw_application_data_after_finished) &&
                (c.saw_encrypted_records || s.saw_encrypted_records);
            if (encrypted_record_proven) {
                tls_encrypted = true;
                encrypted = true;
            } else {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    void ProcessTnsStream(Direction direction, std::uint64_t ts) {
        const int di = direction == Direction::kClientToServer ? 0 : 1;
        auto& buf = raw_buf[di];
        std::size_t consumed = 0;
        while (!malformed && consumed + 8 <= buf.size()) {
            const std::uint8_t type = buf[consumed + 4];
            if (!IsKnownTnsType(type)) {
                MarkMalformed("unknown_tns_type");
                break;
            }
            const bool data_like = (type == kTnsData || type == kTnsMarker);
            std::uint32_t length = 0;
            if (data_like) {
                length = ReadBe32(buf.data() + consumed);
            } else {
                length = ReadBe16(buf.data() + consumed);
            }
            const std::uint32_t min_len = (type == kTnsData) ? 10u : 8u;
            if (length < min_len) {
                MarkMalformed("tns_length_too_small");
                break;
            }
            if (length > MaxTnsLengthForType(type)) {
                MarkMalformed("tns_length_over_cap");
                break;
            }
            if (consumed + length > buf.size()) {
                break; // wait for more bytes; Finish marks truncated
            }
            TnsPacket pkt;
            std::string detail;
            const auto err = ParseTnsPacket(buf.data() + consumed, length, pkt, &detail);
            if (err != TnsFramerError::kNone) {
                MarkMalformed(detail.empty() ? "tns_parse_error" : detail);
                break;
            }
            HandlePacket(direction, pkt, ts);
            consumed += length;
        }
        if (!malformed && consumed > 0) {
            buf.erase(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(consumed));
        }
    }

    void ProcessFeedDir(Direction direction, std::span<const std::uint8_t> bytes,
                        std::uint64_t ts) {
        const int di = direction == Direction::kClientToServer ? 0 : 1;
        if (bytes.empty()) return;
        if (stream_mode[di] == 0) {
            if (raw_buf[di].empty()) {
                if (bytes.size() >= 2) {
                    const bool tls = bytes[0] >= 0x14 && bytes[0] <= 0x17 &&
                                     bytes[1] == 0x03;
                    stream_mode[di] = tls ? 2 : 1;
                    if (tls) tls_mode = true;
                } else {
                    const std::uint8_t b0 = bytes[0];
                    if (b0 >= 0x14 && b0 <= 0x17) {
                        raw_buf[di].push_back(b0);
                        return; // wait for version byte
                    }
                    stream_mode[di] = 1;
                }
            } else {
                const std::uint8_t b0 = raw_buf[di][0];
                const bool tls = b0 >= 0x14 && b0 <= 0x17 && bytes[0] == 0x03;
                if (tls) {
                    stream_mode[di] = 2;
                    tls_mode = true;
                    raw_buf[di].push_back(bytes[0]);
                    AppendTlsBytes(di, raw_buf[di].data(), raw_buf[di].size());
                    raw_buf[di].clear();
                    if (bytes.size() > 1) {
                        AppendTlsBytes(di, bytes.data() + 1, bytes.size() - 1);
                    }
                    return;
                }
                stream_mode[di] = 1;
            }
        }
        if (stream_mode[di] == 2) {
            AppendTlsBytes(di, bytes.data(), bytes.size());
            return;
        }
        raw_buf[di].insert(raw_buf[di].end(), bytes.begin(), bytes.end());
        ProcessTnsStream(direction, ts);
    }

    Observation BuildSessionObservation(std::uint64_t ts) {
        Observation obs = MakeObservation(RecordKind::kSession, ts,
                                          config.analyzer_version);
        const bool have_ts = (ts != 0 || last_ts_ns != 0);
        (void)have_ts;
        const OracleFieldId session_fields[] = {
            OracleFieldId::command_code,
            OracleFieldId::service_name,
            OracleFieldId::sid,
            OracleFieldId::username,
            OracleFieldId::auth_mechanism,
            OracleFieldId::native_encryption,
            OracleFieldId::tls_negotiated,
            OracleFieldId::client_program,
            OracleFieldId::terminal,
            OracleFieldId::error_code,
            OracleFieldId::connection_outcome,
            OracleFieldId::auth_success,
            OracleFieldId::error_phase,
            OracleFieldId::client_machine,
            OracleFieldId::error_message_sha256,
            OracleFieldId::server_version,
            OracleFieldId::transaction_status,
        };

        EvaluateTlsState();
        const std::optional<ReasonCode> fault_reason = SessionFaultReason();
        if (fault_reason.has_value()) {
            obs.visibility = SessionFaultVisibility();
            AddAllFaultReasons(obs);
        }

        if (encrypted) {
            if (!fault_reason.has_value()) {
                obs.visibility = Visibility::kEncrypted;
            } else {
                obs.visibility = SessionFaultVisibility();
            }
            AddRecordReason(obs, ReasonCode::kEncryptedContent);
            const bool native_nne = native_confirmed && !tls_mode;
            const std::string effective_username =
                descriptor.has_direct_user
                    ? descriptor.direct_user
                    : (descriptor.has_os_user ? descriptor.os_user : std::string());
            const bool has_effective_username =
                descriptor.has_descriptor && !effective_username.empty();
            for (auto id : session_fields) {
                if (id == OracleFieldId::connection_outcome) {
                    const std::string outcome =
                        fault_reason.has_value() ? "incomplete" : "encrypted";
                    obs.fields.push_back(StringField(
                        id, outcome, WitnessType::kDerivedProtocolState));
                    continue;
                }
                if (id == OracleFieldId::tls_negotiated) {
                    if (tls_negotiated) {
                        obs.fields.push_back(BoolField(id, true));
                    } else if (native_nne) {
                        if (fault_reason.has_value()) {
                            obs.fields.push_back(NotObs(id, *fault_reason));
                        } else if (saw_any_tns) {
                            obs.fields.push_back(BoolField(id, false));
                        } else {
                            obs.fields.push_back(
                                NotObs(id, ReasonCode::kEncryptedContent));
                        }
                    } else {
                        obs.fields.push_back(
                            NotObs(id, ReasonCode::kEncryptedContent));
                    }
                    continue;
                }
                if (id == OracleFieldId::native_encryption) {
                    if (native_nne) {
                        obs.fields.push_back(BoolField(
                            id, true, WitnessType::kDerivedProtocolState));
                    } else {
                        obs.fields.push_back(
                            NotObs(id, ReasonCode::kEncryptedContent));
                    }
                    continue;
                }
                if (native_nne) {
                    auto whitelist_string = [&](bool has_value,
                                                std::string value) {
                        if (!descriptor.has_descriptor) {
                            obs.fields.push_back(
                                NotObs(id, ReasonCode::kEncryptedContent));
                        } else if (has_value) {
                            obs.fields.push_back(StringField(
                                id, TruncateUtf8(std::move(value), 256)));
                        } else {
                            obs.fields.push_back(Absent(id));
                        }
                    };
                    switch (id) {
                    case OracleFieldId::service_name:
                        whitelist_string(descriptor.has_service_name,
                                         descriptor.service_name);
                        continue;
                    case OracleFieldId::sid:
                        whitelist_string(descriptor.has_sid, descriptor.sid);
                        continue;
                    case OracleFieldId::username:
                        whitelist_string(has_effective_username,
                                         effective_username);
                        continue;
                    case OracleFieldId::client_program:
                        whitelist_string(descriptor.has_descriptor &&
                                             descriptor.has_program,
                                         descriptor.program);
                        continue;
                    case OracleFieldId::terminal:
                        whitelist_string(descriptor.has_descriptor &&
                                             descriptor.has_terminal,
                                         descriptor.terminal);
                        continue;
                    case OracleFieldId::client_machine:
                        whitelist_string(descriptor.has_descriptor &&
                                             descriptor.has_client_machine,
                                         descriptor.client_machine);
                        continue;
                    default:
                        break;
                    }
                }
                // command_code and all non-whitelisted/inner fields stay
                // not_observed + R_ENCRYPTED_CONTENT in encrypted sessions.
                obs.fields.push_back(NotObs(id, ReasonCode::kEncryptedContent));
            }
            FinalizeReasons(obs);
            return obs;
        }

        const bool encrypted_reason = false;
        (void)encrypted_reason;

        const ReasonCode tls_incomplete_reason =
            fault_reason.value_or(ReasonCode::kReassemblyIncomplete);
        auto push_field = [&](OracleFieldId id, FieldCell cell) {
            if (fault_reason.has_value() &&
                cell.state == FieldState::kNotObserved &&
                (!cell.reason_code.has_value() ||
                 ReasonPrecedence(*fault_reason) <
                     ReasonPrecedence(*cell.reason_code))) {
                cell = NotObs(id, *fault_reason);
            }
            obs.fields.push_back(std::move(cell));
        };

        // command_code
        if (has_command_code) {
            push_field(OracleFieldId::command_code,
                       UintField(OracleFieldId::command_code, first_command_code));
        } else {
            push_field(OracleFieldId::command_code,
                       NotObs(OracleFieldId::command_code,
                              ReasonCode::kAnalyzerRecordMissing));
        }

        // service_name
        if (descriptor.has_service_name) {
            push_field(OracleFieldId::service_name,
                       StringField(OracleFieldId::service_name,
                                   TruncateUtf8(descriptor.service_name, 256)));
        } else if (descriptor.has_descriptor) {
            push_field(OracleFieldId::service_name,
                       Absent(OracleFieldId::service_name));
        } else if (connect_info.descriptor_parsed) {
            push_field(OracleFieldId::service_name,
                       Absent(OracleFieldId::service_name));
        } else {
            push_field(OracleFieldId::service_name,
                       NotObs(OracleFieldId::service_name,
                              refuse_seen ? ReasonCode::kFieldStructurallyAbsent
                                          : ReasonCode::kFieldDecodeUnsupported));
            if (refuse_seen) {
                obs.fields.back() = Absent(OracleFieldId::service_name);
            }
        }
        if (redirect_service.empty() && descriptor.has_service_name) {
            redirect_service = descriptor.service_name;
        }

        // sid
        if (descriptor.has_sid) {
            push_field(OracleFieldId::sid,
                       StringField(OracleFieldId::sid,
                                   TruncateUtf8(descriptor.sid, 256)));
        } else if (descriptor.has_descriptor) {
            push_field(OracleFieldId::sid, Absent(OracleFieldId::sid));
        } else {
            push_field(OracleFieldId::sid,
                       NotObs(OracleFieldId::sid,
                              ReasonCode::kFieldDecodeUnsupported));
        }

        // username
        if (has_username) {
            push_field(OracleFieldId::username,
                       StringField(OracleFieldId::username,
                                   TruncateUtf8(username, 256)));
        } else if (refuse_seen) {
            push_field(OracleFieldId::username, Absent(OracleFieldId::username));
        } else if (auth_observed) {
            push_field(OracleFieldId::username,
                       NotObs(OracleFieldId::username,
                              ReasonCode::kFieldDecodeUnsupported));
        } else if (tls_mode) {
            push_field(OracleFieldId::username,
                       NotObs(OracleFieldId::username, tls_incomplete_reason));
        } else {
            push_field(OracleFieldId::username,
                       NotObs(OracleFieldId::username,
                              truncated ? ReasonCode::kReassemblyIncomplete
                                        : ReasonCode::kAnalyzerRecordMissing));
        }

        // auth_mechanism (all present enum values must pass manifest gate).
        if (has_auth_mech &&
            IsEnumValueAllowed(OracleFieldId::auth_mechanism, auth_mech)) {
            push_field(OracleFieldId::auth_mechanism,
                       StringField(OracleFieldId::auth_mechanism, auth_mech,
                                   WitnessType::kWireField));
        } else if (has_auth_mech || auth_mech_unknown) {
            push_field(OracleFieldId::auth_mechanism,
                       NotObs(OracleFieldId::auth_mechanism,
                              ReasonCode::kFieldEnumUnknown));
        } else if (refuse_seen) {
            push_field(OracleFieldId::auth_mechanism,
                       Absent(OracleFieldId::auth_mechanism));
        } else if (tls_mode) {
            push_field(OracleFieldId::auth_mechanism,
                       NotObs(OracleFieldId::auth_mechanism,
                              tls_incomplete_reason));
        } else {
            push_field(OracleFieldId::auth_mechanism,
                       NotObs(OracleFieldId::auth_mechanism,
                              auth_observed
                                  ? ReasonCode::kFieldDecodeUnsupported
                                  : (truncated ? ReasonCode::kReassemblyIncomplete
                                               : ReasonCode::kAnalyzerRecordMissing)));
        }

        // native_encryption (derived false only on complete clear evidence).
        const bool sns_encryption_signal =
            sns_client_offer || sns_server_accept ||
            sns_client_key_exchange || sns_server_key_exchange;
        if (native_confirmed) {
            push_field(OracleFieldId::native_encryption,
                       BoolField(OracleFieldId::native_encryption, true,
                                 WitnessType::kDerivedProtocolState));
        } else if (!fault_reason.has_value() && sns_flow_seen &&
                   !sns_encryption_signal && saw_plaintext_ttc) {
            push_field(OracleFieldId::native_encryption,
                       BoolField(OracleFieldId::native_encryption, false,
                                 WitnessType::kDerivedProtocolState));
        } else if (tls_mode) {
            push_field(OracleFieldId::native_encryption,
                       NotObs(OracleFieldId::native_encryption,
                              tls_incomplete_reason));
        } else if (sns_encryption_signal && !native_confirmed) {
            push_field(OracleFieldId::native_encryption,
                       NotObs(OracleFieldId::native_encryption,
                              ReasonCode::kFieldDecodeUnsupported));
        } else {
            push_field(OracleFieldId::native_encryption,
                       NotObs(OracleFieldId::native_encryption,
                              truncated ? ReasonCode::kReassemblyIncomplete
                                        : ReasonCode::kAnalyzerRecordMissing));
        }

        // tls_negotiated (derived false only on complete clear evidence).
        if (tls_negotiated) {
            push_field(OracleFieldId::tls_negotiated,
                       BoolField(OracleFieldId::tls_negotiated, true));
        } else if (tls_mode) {
            push_field(OracleFieldId::tls_negotiated,
                       NotObs(OracleFieldId::tls_negotiated,
                              tls_incomplete_reason));
        } else if (saw_any_tns && !fault_reason.has_value()) {
            push_field(OracleFieldId::tls_negotiated,
                       BoolField(OracleFieldId::tls_negotiated, false,
                                 WitnessType::kDerivedProtocolState));
        } else if (fault_reason.has_value()) {
            push_field(OracleFieldId::tls_negotiated,
                       NotObs(OracleFieldId::tls_negotiated, *fault_reason));
        } else {
            push_field(OracleFieldId::tls_negotiated,
                       NotObs(OracleFieldId::tls_negotiated,
                              ReasonCode::kAnalyzerRecordMissing));
        }

        // client_program
        if (has_client_program) {
            push_field(OracleFieldId::client_program,
                       StringField(OracleFieldId::client_program,
                                   TruncateUtf8(client_program, 256)));
        } else if (descriptor.has_descriptor) {
            push_field(OracleFieldId::client_program,
                       Absent(OracleFieldId::client_program));
        } else {
            push_field(OracleFieldId::client_program,
                       NotObs(OracleFieldId::client_program,
                              ReasonCode::kFieldDecodeUnsupported));
        }

        // terminal
        if (has_terminal) {
            push_field(OracleFieldId::terminal,
                       StringField(OracleFieldId::terminal,
                                   TruncateUtf8(terminal, 256)));
        } else if (descriptor.has_descriptor && !auth_observed) {
            push_field(OracleFieldId::terminal, Absent(OracleFieldId::terminal));
        } else {
            push_field(OracleFieldId::terminal,
                       NotObs(OracleFieldId::terminal,
                              ReasonCode::kFieldDecodeUnsupported));
        }

        // client_machine
        if (has_client_machine) {
            push_field(OracleFieldId::client_machine,
                       StringField(OracleFieldId::client_machine,
                                   TruncateUtf8(client_machine, 256)));
        } else {
            push_field(OracleFieldId::client_machine,
                       NotObs(OracleFieldId::client_machine,
                              ReasonCode::kFieldDecodeUnsupported));
        }

        // server_version
        if (has_server_version) {
            push_field(OracleFieldId::server_version,
                       StringField(OracleFieldId::server_version,
                                   TruncateUtf8(server_version, 256)));
        } else {
            push_field(OracleFieldId::server_version,
                       NotObs(OracleFieldId::server_version,
                              ReasonCode::kFieldDecodeUnsupported));
        }

        // auth_success
        if (auth_failed) {
            push_field(OracleFieldId::auth_success,
                       BoolField(OracleFieldId::auth_success, false,
                                 WitnessType::kDerivedProtocolState));
        } else if (auth_server_confirmed) {
            push_field(OracleFieldId::auth_success,
                       BoolField(OracleFieldId::auth_success, true,
                                 WitnessType::kDerivedProtocolState));
        } else if (refuse_seen) {
            push_field(OracleFieldId::auth_success,
                       Absent(OracleFieldId::auth_success));
        } else if (tls_mode) {
            push_field(OracleFieldId::auth_success,
                       NotObs(OracleFieldId::auth_success,
                              tls_incomplete_reason));
        } else if (auth_observed) {
            push_field(OracleFieldId::auth_success,
                       NotObs(OracleFieldId::auth_success,
                              ReasonCode::kFieldDecodeUnsupported));
        } else {
            push_field(OracleFieldId::auth_success,
                       NotObs(OracleFieldId::auth_success,
                              truncated ? ReasonCode::kReassemblyIncomplete
                                        : ReasonCode::kAnalyzerRecordMissing));
        }

        // session error fields
        if (has_session_error) {
            if (session_error_code_conflict || session_error_code.empty()) {
                if (session_error_code_conflict) {
                    AddRecordReason(obs, ReasonCode::kFieldDecodeUnsupported);
                }
                push_field(OracleFieldId::error_code,
                           NotObs(OracleFieldId::error_code,
                                  ReasonCode::kFieldDecodeUnsupported));
            } else {
                push_field(OracleFieldId::error_code,
                           StringField(OracleFieldId::error_code,
                                       session_error_code));
            }
            const std::string phase = session_error_phase;
            if (!session_error_phase_conflict &&
                IsEnumValueAllowed(OracleFieldId::error_phase, phase)) {
                push_field(OracleFieldId::error_phase,
                           StringField(OracleFieldId::error_phase, phase,
                                       WitnessType::kDerivedProtocolState));
            } else {
                if (session_error_phase_conflict) {
                    AddRecordReason(obs, ReasonCode::kFieldDecodeUnsupported);
                }
                push_field(OracleFieldId::error_phase,
                           NotObs(OracleFieldId::error_phase,
                                  ReasonCode::kFieldDecodeUnsupported));
            }
            if (has_session_error_message && !session_error_message_conflict) {
                push_field(OracleFieldId::error_message_sha256,
                           StringField(
                               OracleFieldId::error_message_sha256,
                               Sha256Hex(std::string_view(
                                   reinterpret_cast<const char*>(
                                       session_error_message_bytes.data()),
                                   session_error_message_bytes.size())),
                               WitnessType::kHashOnly,
                               std::string("error-message-v1")));
            } else {
                if (session_error_message_conflict) {
                    AddRecordReason(obs, ReasonCode::kFieldDecodeUnsupported);
                }
                push_field(OracleFieldId::error_message_sha256,
                           NotObs(OracleFieldId::error_message_sha256,
                                  ReasonCode::kFieldDecodeUnsupported));
            }
        } else if (ProtocolDecodeFault()) {
            // Protocol-level decode failure/ambiguous/unsupported token or
            // profile: outcome becomes incomplete and error_phase=protocol,
            // with no fabricated error code/message (earlier complete error
            // fields stay absent if none was observed).  Combined with other
            // stronger faults, affected error cells take the ranked fault.
            const bool mixed_fault =
                fault_reason.has_value() &&
                *fault_reason != ReasonCode::kFieldDecodeUnsupported;
            if (mixed_fault) {
                push_field(OracleFieldId::error_code,
                           NotObs(OracleFieldId::error_code, *fault_reason));
                push_field(OracleFieldId::error_message_sha256,
                           NotObs(OracleFieldId::error_message_sha256,
                                  *fault_reason));
            } else {
                push_field(OracleFieldId::error_code,
                           Absent(OracleFieldId::error_code));
                push_field(OracleFieldId::error_message_sha256,
                           Absent(OracleFieldId::error_message_sha256));
            }
            if (!session_error_phase_conflict &&
                IsEnumValueAllowed(OracleFieldId::error_phase, "protocol")) {
                push_field(OracleFieldId::error_phase,
                           StringField(OracleFieldId::error_phase, "protocol",
                                       WitnessType::kDerivedProtocolState));
            } else {
                push_field(OracleFieldId::error_phase,
                           NotObs(OracleFieldId::error_phase,
                                  ReasonCode::kFieldDecodeUnsupported));
            }
        } else if (fault_reason.has_value()) {
            // A malformed/capture-loss/truncated session cannot assert that
            // no error was structurally present; affected error cells carry
            // the session fault reason instead of absent.
            push_field(OracleFieldId::error_code,
                       NotObs(OracleFieldId::error_code, *fault_reason));
            push_field(OracleFieldId::error_phase,
                       NotObs(OracleFieldId::error_phase, *fault_reason));
            push_field(OracleFieldId::error_message_sha256,
                       NotObs(OracleFieldId::error_message_sha256,
                              *fault_reason));
        } else {
            push_field(OracleFieldId::error_code,
                       Absent(OracleFieldId::error_code));
            push_field(OracleFieldId::error_phase,
                       Absent(OracleFieldId::error_phase));
            push_field(OracleFieldId::error_message_sha256,
                       Absent(OracleFieldId::error_message_sha256));
        }

        // connection_outcome: PM B7 requires present "incomplete" for
        // malformed/capture-loss/truncated sessions; affected fields carry
        // their own reason codes while earlier complete fields stay intact.
        std::string outcome;
        if (fault_reason.has_value()) {
            outcome = "incomplete";
        } else if (auth_failed) {
            outcome = "auth_failed";
        } else if (refuse_seen || has_session_error || saw_statement_error) {
            outcome = "error";
        } else if (auth_server_confirmed) {
            outcome = "ok";
        } else if (redirect_seen) {
            outcome = "incomplete";
        } else if (saw_any_tns) {
            outcome = "incomplete";
        }
        if (!outcome.empty() &&
            IsEnumValueAllowed(OracleFieldId::connection_outcome, outcome)) {
            push_field(OracleFieldId::connection_outcome,
                       StringField(OracleFieldId::connection_outcome, outcome,
                                   WitnessType::kDerivedProtocolState));
        } else {
            push_field(OracleFieldId::connection_outcome,
                       NotObs(OracleFieldId::connection_outcome,
                              ReasonCode::kAnalyzerRecordMissing));
        }

        push_field(OracleFieldId::transaction_status,
                   NotObs(OracleFieldId::transaction_status,
                          ReasonCode::kFieldDecodeUnsupported));

        if (truncated) {
            // Prior decoded fields remain present; ensure incomplete outcome is
            // present and record reason is attached above.
        }
        // Unknown/unsupported TTC tokens/profile faults are represented via
        // ranked record reasons (R_FIELD_DECODE_UNSUPPORTED) and outcome
        // incomplete above; no late mutation of already complete fields.
        FinalizeReasons(obs);
        return obs;
    }

    void AppendStatementErrorFields(StatementState& st,
                                    const std::optional<ReasonCode>& fault) {
        if (!st.has_error) {
            std::optional<ReasonCode> absent_reason;
            if (fault.has_value()) {
                absent_reason = *fault;
            } else if (st.observation.visibility == Visibility::kMalformed) {
                absent_reason = ReasonCode::kMalformedRecord;
            } else if (st.observation.visibility == Visibility::kTruncated) {
                absent_reason = ReasonCode::kReassemblyIncomplete;
            } else if (st.observation.visibility == Visibility::kCaptureLoss) {
                absent_reason = ReasonCode::kCaptureLoss;
            }
            for (auto id : {OracleFieldId::error_code,
                            OracleFieldId::error_phase,
                            OracleFieldId::error_message_sha256}) {
                st.observation.fields.push_back(
                    absent_reason.has_value() ? NotObs(id, *absent_reason)
                                              : Absent(id));
            }
            return;
        }
        const std::string code = st.error_code;
        const std::string phase = st.error_phase;
        if (!code.empty() && !st.error_code_conflict) {
            st.observation.fields.push_back(
                StringField(OracleFieldId::error_code, code));
        } else {
            if (st.error_code_conflict) {
                AddRecordReason(st.observation,
                                ReasonCode::kFieldDecodeUnsupported);
            }
            st.observation.fields.push_back(NotObs(
                OracleFieldId::error_code, ReasonCode::kFieldDecodeUnsupported));
        }
        if (!st.error_phase_conflict &&
            IsEnumValueAllowed(OracleFieldId::error_phase, phase)) {
            st.observation.fields.push_back(StringField(
                OracleFieldId::error_phase, phase,
                WitnessType::kDerivedProtocolState));
        } else {
            if (st.error_phase_conflict) {
                AddRecordReason(st.observation,
                                ReasonCode::kFieldDecodeUnsupported);
            }
            st.observation.fields.push_back(NotObs(
                OracleFieldId::error_phase, ReasonCode::kFieldDecodeUnsupported));
        }
        if (st.has_error_message && !st.error_message_conflict) {
            st.observation.fields.push_back(StringField(
                OracleFieldId::error_message_sha256,
                Sha256Hex(std::string_view(
                    reinterpret_cast<const char*>(st.error_message_bytes.data()),
                    st.error_message_bytes.size())),
                WitnessType::kHashOnly, std::string("error-message-v1")));
        } else {
            if (st.has_error_message && st.error_message_conflict) {
                AddRecordReason(st.observation,
                                ReasonCode::kFieldDecodeUnsupported);
            }
            st.observation.fields.push_back(NotObs(
                OracleFieldId::error_message_sha256,
                ReasonCode::kFieldDecodeUnsupported));
        }
    }

    ObservationBatch FinishInner(std::uint64_t ts) {
        ObservationBatch batch;
        if (finished) return batch;
        finished = true;
        TouchTimestamp(ts);
        if (!started) {
            return batch;
        }
        const std::uint64_t out_ts =
            ts != 0 ? ts : (last_ts_ns != 0 ? last_ts_ns : 1);

        if (!config.parser_enabled) {
            Observation obs = MakeObservation(RecordKind::kSession, out_ts,
                                              config.analyzer_version);
            obs.visibility = Visibility::kAnalyzerUnavailable;
            AddRecordReason(obs, ReasonCode::kAnalyzerUnavailable);
            for (const auto& spec : kOracleFieldSpecs) {
                obs.fields.push_back(NotObs(spec.id,
                                            ReasonCode::kAnalyzerUnavailable));
            }
            batch.observations.push_back(std::move(obs));
            return batch;
        }

        // Process any TLS buffers and remaining TNS leftovers.
        if (tls_mode) {
            // TLS classification happens in BuildSessionObservation.
        } else {
            bool leftover_any = false;
            for (int di = 0; di < 2; ++di) {
                const auto& buf = raw_buf[di];
                if (buf.empty()) continue;
                leftover_any = true;
                // If a complete packet remained because the stream ended right
                // after it? Try parsing once more only if length fits.
                if (buf.size() >= 8) {
                    const std::uint8_t type = buf[4];
                    if (!IsKnownTnsType(type)) {
                        MarkMalformed("unknown_tns_type");
                    } else {
                        const bool data_like =
                            (type == kTnsData || type == kTnsMarker);
                        const std::uint32_t length =
                            data_like ? ReadBe32(buf.data()) : ReadBe16(buf.data());
                        const std::uint32_t min_len =
                            (type == kTnsData) ? 10u : 8u;
                        if (length < min_len || length > MaxTnsLengthForType(type)) {
                            MarkMalformed("tns_bad_length_at_finish");
                        } else if (buf.size() >= length) {
                            TnsPacket pkt;
                            std::string detail;
                            const auto err =
                                ParseTnsPacket(buf.data(), length, pkt, &detail);
                            if (err == TnsFramerError::kNone) {
                                HandlePacket(di == 0
                                                 ? Direction::kClientToServer
                                                 : Direction::kServerToClient,
                                             pkt, out_ts);
                            } else {
                                MarkMalformed(detail.empty() ? "tns_parse_error"
                                                             : detail);
                            }
                        } else {
                            truncated = true;
                            // If a truncated execute request prefix exists,
                            // occupy the next statement_index with incomplete.
                            if (type == kTnsData && buf.size() >= 11 &&
                                buf[10] == 0x03 && buf.size() >= 13 &&
                                buf[11] == 0x5e) {
                                StatementState st;
                                st.statement_index = statements.size() + 1;
                                st.observation = MakeObservation(
                                    RecordKind::kStatement, out_ts,
                                    config.analyzer_version);
                                st.observation.visibility =
                                    Visibility::kTruncated;
                                st.observation.statement_index =
                                    st.statement_index;
                                AddRecordReason(st.observation,
                                                ReasonCode::kReassemblyIncomplete);
                                st.observation.fields.push_back(UintField(
                                    OracleFieldId::statement_index,
                                    st.statement_index));
                                for (auto id :
                                     {OracleFieldId::statement_kind,
                                      OracleFieldId::sql_template,
                                      OracleFieldId::sql_sha256,
                                      OracleFieldId::sql_class}) {
                                    st.observation.fields.push_back(NotObs(
                                        id, ReasonCode::kReassemblyIncomplete));
                                }
                                st.observation.fields.push_back(NotApplicable(
                                    OracleFieldId::raw_sql_ref));
                                st.observation.fields.push_back(NotObs(
                                    OracleFieldId::cursor_id,
                                    ReasonCode::kReassemblyIncomplete));
                                statements.push_back(std::move(st));
                            }
                        }
                    }
                } else if (buf.size() > 0) {
                    truncated = true;
                }
            }
            (void)leftover_any;
        }
        EvaluateTlsState();
        const std::optional<ReasonCode> fault_reason = SessionFaultReason();

        // Statement observations (with statement-level error fields attached).
        // PM B7: malformed/capture-loss/truncated sessions still preserve
        // earlier complete statement/result observations; only affected
        // not-observed cells pick up the fault reason by precedence.
        const bool pure_decode_fault =
            fault_reason.has_value() &&
            *fault_reason == ReasonCode::kFieldDecodeUnsupported;
        for (auto& st : statements) {
            AppendStatementErrorFields(
                st, pure_decode_fault ? std::nullopt : fault_reason);
            if (fault_reason.has_value()) {
                if (!pure_decode_fault) {
                    AddAllFaultReasons(st.observation);
                }
                ApplyFaultToNotObserved(st.observation, *fault_reason);
            }
            if (fault_reason.has_value() &&
                st.observation.visibility == Visibility::kClear) {
                bool has_present = false;
                for (const auto& cell : st.observation.fields) {
                    if (cell.state == FieldState::kPresent &&
                        cell.canonical_name != CellName(OracleFieldId::statement_index)) {
                        has_present = true;
                        break;
                    }
                }
                if (!has_present) {
                    st.observation.visibility = SessionFaultVisibility();
                    AddRecordReason(st.observation, *fault_reason);
                }
            }
            FinalizeReasons(st.observation);
            batch.observations.push_back(st.observation);
        }
        std::sort(results.begin(), results.end(),
                  [](const ResultState& a, const ResultState& b) {
                      if (a.statement_index != b.statement_index)
                          return a.statement_index < b.statement_index;
                      return a.resultset_index < b.resultset_index;
                  });
        for (auto& rs : results) {
            if (fault_reason.has_value()) {
                if (!pure_decode_fault) {
                    AddAllFaultReasons(rs.observation);
                }
                ApplyFaultToNotObserved(rs.observation, *fault_reason);
            }
            if (truncated && !capture_loss && !malformed) {
                rs.observation.visibility = Visibility::kTruncated;
                AddRecordReason(rs.observation, ReasonCode::kReassemblyIncomplete);
            }
            FinalizeReasons(rs.observation);
            batch.observations.push_back(rs.observation);
        }
        Observation session = BuildSessionObservation(out_ts);
        batch.observations.push_back(std::move(session));
        return batch;
    }
};

TnsDecoder::TnsDecoder(TnsDecoderConfig config)
    : impl_(std::make_unique<Impl>()) {
    impl_->config = std::move(config);
    impl_->stream_mode = {0, 0};
    if (!PrintableSafeToken(impl_->config.analyzer_version)) {
        impl_->config.analyzer_version = std::string(kOracleAnalyzerVersion);
    }
}

TnsDecoder::~TnsDecoder() = default;

std::string_view TnsDecoder::analyzer_version() const noexcept {
    return impl_->config.analyzer_version;
}

ObservationBatch TnsDecoder::Feed(Direction direction,
                                  std::span<const std::uint8_t> bytes,
                                  std::uint64_t capture_ts_ns) {
    ObservationBatch empty;
    if (impl_->finished) return empty;
    impl_->started = true;
    impl_->TouchTimestamp(capture_ts_ns);
    if (!impl_->config.parser_enabled) {
        // Still consume bytes for accounting only; no raw bytes retained past
        // Feed except opaque framing not needed for the blind result.
        return empty;
    }
    impl_->ProcessFeedDir(direction, bytes, capture_ts_ns);
    return empty;
}

ObservationBatch TnsDecoder::Finish(std::uint64_t capture_ts_ns) {
    return impl_->FinishInner(capture_ts_ns);
}

void TnsDecoder::NoteCaptureLoss(std::uint64_t capture_ts_ns) {
    if (impl_->finished) return;
    impl_->started = true;
    impl_->capture_loss = true;
    impl_->TouchTimestamp(capture_ts_ns);
}

std::unique_ptr<Decoder> TnsDecoder::CreateDefault() {
    return std::make_unique<TnsDecoder>(TnsDecoderConfig{});
}

} // namespace xbits::db::tns
