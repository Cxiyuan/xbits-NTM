#include "Decoder.h"
#include "analyzer/registry.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/unicode.h"

namespace xbits::db::mysql {

namespace {

enum class TextDecodeStatus { kOk, kMalformed, kUnsupported };

CharsetFamily mysql_charset_family(std::uint8_t charset) {
    switch (charset) {
    case 0x21: // utf8_general_ci
    case 0x2d: // utf8mb4_general_ci
    case 0x2e: // utf8mb4_bin
    case 0x53: // utf8_bin
    case 0xc0: // utf8_unicode_ci
    case 0xe0: // utf8mb4_unicode_ci
    case 0xff: // utf8mb4_0900_ai_ci
        return CharsetFamily::kUtf8;
    case 0x08: // latin1_swedish_ci
    case 0x2f: // latin1_bin
        return CharsetFamily::kLatin1;
    default:
        // Includes 0x3f (binary) and every collation without an explicit
        // byte-to-UTF-8 rule in this decoder.
        return CharsetFamily::kUnsupported;
    }
}

std::string latin1_to_utf8(std::string_view input) {
    // MySQL's latin1 is Windows-1252: 0x80-0x9f are CP1252 code points, and
    // 0xa0-0xff are the same code points as ISO-8859-1.  The five undefined
    // CP1252 positions map to their matching control code point so every byte
    // remains losslessly representable.
    static constexpr char32_t kCp1252[32] = {
        U'\u20ac', U'\u0081', U'\u201a', U'\u0192',
        U'\u201e', U'\u2026', U'\u2020', U'\u2021',
        U'\u02c6', U'\u2030', U'\u0160', U'\u2039',
        U'\u0152', U'\u008d', U'\u017d', U'\u008f',
        U'\u0090', U'\u2018', U'\u2019', U'\u201c',
        U'\u201d', U'\u2022', U'\u2013', U'\u2014',
        U'\u02dc', U'\u2122', U'\u0161', U'\u203a',
        U'\u0153', U'\u009d', U'\u017e', U'\u0178',
    };
    std::u32string codepoints;
    codepoints.reserve(input.size());
    for (const unsigned char byte : input) {
        if (byte >= 0x80 && byte < 0xa0) {
            codepoints.push_back(kCp1252[byte - 0x80]);
        } else {
            codepoints.push_back(static_cast<char32_t>(byte));
        }
    }
    std::string output;
    EncodeUtf8(codepoints, &output);
    return output;
}

TextDecodeStatus decode_mysql_text(std::string_view input,
                                   CharsetFamily family,
                                   std::string& output) {
    switch (family) {
    case CharsetFamily::kUtf8:
        if (!IsValidUtf8(input)) return TextDecodeStatus::kMalformed;
        output.assign(input);
        return TextDecodeStatus::kOk;
    case CharsetFamily::kLatin1:
        output = latin1_to_utf8(input);
        return TextDecodeStatus::kOk;
    case CharsetFamily::kUnsupported:
        output.clear();
        return TextDecodeStatus::kUnsupported;
    }
    return TextDecodeStatus::kUnsupported;
}

std::string stored_text(std::string_view input, CharsetFamily family,
                        std::size_t maximum) {
    std::string decoded;
    if (decode_mysql_text(input, family, decoded) == TextDecodeStatus::kOk) {
        return TruncateUtf8Codepoints(decoded, maximum);
    }
    // Keep bytes for the field-level gate so it can report the precise reason.
    return TruncateUtf8Codepoints(input, maximum);
}

bool is_free_text_field(std::string_view name) {
    return name == "mysql.server_version" || name == "mysql.username" ||
           name == "mysql.schema" || name == "mysql.sql_template";
}

void put(Observation& obs, const std::string& name, FieldCell cell) {
    cell.canonical_name = name;
    if (const auto* field = FindCatalogField(obs.protocol, name)) {
        cell.witness_type = field->witness;
        if (cell.state == FieldState::kPresent &&
            field->has_normalization_version) {
            cell.normalization_version =
                std::string(field->normalization_version);
        }
    }
    obs.fields.push_back(std::move(cell));
}
FieldCell present_bool(bool value) {
    FieldCell cell;
    cell.state = FieldState::kPresent;
    cell.value = value;
    return cell;
}
FieldCell present_uint(std::uint64_t value) {
    FieldCell cell;
    cell.state = FieldState::kPresent;
    cell.value = value;
    return cell;
}
FieldCell present_string(std::string value) {
    FieldCell cell;
    cell.state = FieldState::kPresent;
    cell.value = std::move(value);
    return cell;
}
FieldCell absent_field() {
    FieldCell cell;
    cell.state = FieldState::kAbsent;
    cell.reason_code = ReasonCode::kFieldStructurallyAbsent;
    return cell;
}
FieldCell not_applicable_field() {
    FieldCell cell;
    cell.state = FieldState::kNotApplicable;
    cell.reason_code = ReasonCode::kFieldNotApplicable;
    return cell;
}
FieldCell not_observed_field(ReasonCode reason) {
    FieldCell cell;
    cell.state = FieldState::kNotObserved;
    cell.reason_code = reason;
    return cell;
}
void add_reason(Observation& obs, ReasonCode reason) {
    obs.record_reason_codes.push_back(reason);
}
bool has_field(const Observation& obs, const std::string& name) {
    for (const auto& cell : obs.fields) {
        if (cell.canonical_name == name) return true;
    }
    return false;
}
std::string trim_ascii(const std::string& s) {
    std::size_t begin = 0;
    std::size_t end = s.size();
    auto is_ws = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
               c == '\f' || c == '\v';
    };
    while (begin < end && is_ws(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && is_ws(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}
std::vector<FieldCell> make_mysql_error_block(std::uint32_t err,
                                              const std::string& sqlstate,
                                              bool bad_sqlstate,
                                              const std::string& phase) {
    std::vector<FieldCell> block;
    block.push_back(FieldCell::PresentUint("mysql.errno", err));
    if (bad_sqlstate) {
        block.push_back(FieldCell::NotObserved(
            "mysql.sqlstate", ReasonCode::kMalformedRecord));
    } else if (!sqlstate.empty()) {
        block.push_back(FieldCell::PresentString(
            "mysql.sqlstate", sqlstate, WitnessType::kWireField));
    } else {
        block.push_back(FieldCell::Absent("mysql.sqlstate"));
    }
    block.push_back(FieldCell::PresentString(
        "mysql.error_phase", phase, WitnessType::kDerivedProtocolState));
    return block;
}

FieldCell mysql_errno_cell(const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent("mysql.errno");
    if (obs.conflict()) {
        return FieldCell::NotObserved("mysql.errno",
                                      ReasonCode::kFieldDecodeUnsupported);
    }
    return FieldCell::PresentUint("mysql.errno",
                                  static_cast<std::uint64_t>(std::stoull(*obs.value())));
}
FieldCell mysql_sqlstate_cell(const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent("mysql.sqlstate");
    if (obs.conflict()) {
        return FieldCell::NotObserved("mysql.sqlstate",
                                      ReasonCode::kFieldDecodeUnsupported);
    }
    const std::string& key = *obs.value();
    if (key == "M:") {
        return FieldCell::NotObserved("mysql.sqlstate",
                                      ReasonCode::kMalformedRecord);
    }
    if (key == "A:") return FieldCell::Absent("mysql.sqlstate");
    return FieldCell::PresentString("mysql.sqlstate", key.substr(2),
                                    WitnessType::kWireField);
}
FieldCell mysql_phase_cell(const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent("mysql.error_phase");
    if (obs.conflict()) {
        return FieldCell::NotObserved("mysql.error_phase",
                                      ReasonCode::kFieldDecodeUnsupported);
    }
    return FieldCell::PresentString("mysql.error_phase", *obs.value(),
                                    WitnessType::kDerivedProtocolState);
}
void finalize_one(Observation& obs) {
    if (obs.capture_ts_ns == 0) obs.capture_ts_ns = 1;
    FinalizeObservation(obs);
    bool fault = false;
    Visibility vis = Visibility::kClear;
    for (const auto reason : obs.health.reason_codes) {
        if (reason == ReasonCode::kObjectTruncated ||
            reason == ReasonCode::kReassemblyIncomplete) {
            vis = Visibility::kTruncated;
            fault = true;
            break;
        }
        if (reason == ReasonCode::kCaptureLoss) {
            vis = Visibility::kCaptureLoss;
            fault = true;
            break;
        }
        if (reason == ReasonCode::kMalformedRecord) {
            vis = Visibility::kMalformed;
            fault = true;
            break;
        }
    }
    if (!fault) {
        const bool decode_fault =
            std::find(obs.record_reason_codes.begin(),
                      obs.record_reason_codes.end(),
                      ReasonCode::kFieldDecodeUnsupported) !=
            obs.record_reason_codes.end();
        if (decode_fault) {
            vis = Visibility::kMalformed;
        } else if (obs.visibility == Visibility::kEncrypted) {
            vis = Visibility::kEncrypted;
        } else {
            vis = Visibility::kClear;
        }
    }
    obs.visibility = vis;
}

constexpr const char* kProtocol = "mysql";
constexpr const char* kAnalyzerComponent = "xbits/db/mysql";
constexpr const char* kAnalyzerVersion = "0.1.0";
constexpr std::size_t kMaxPacketBytes = 64u * 1024u * 1024u;

constexpr std::uint32_t CLIENT_CONNECT_WITH_DB = 0x00000008u;
constexpr std::uint32_t CLIENT_PROTOCOL_41 = 0x00000200u;
constexpr std::uint32_t CLIENT_SSL = 0x00000800u;
constexpr std::uint32_t CLIENT_TRANSACTIONS = 0x00002000u;
constexpr std::uint32_t CLIENT_SECURE_CONNECTION = 0x00008000u;
constexpr std::uint32_t CLIENT_MULTI_STATEMENTS = 0x00010000u;
constexpr std::uint32_t CLIENT_MULTI_RESULTS = 0x00020000u;
constexpr std::uint32_t CLIENT_PLUGIN_AUTH = 0x00080000u;
constexpr std::uint32_t CLIENT_CONNECT_ATTRS = 0x00100000u;
constexpr std::uint32_t CLIENT_QUERY_ATTRIBUTES = 0x08000000u;
constexpr std::uint32_t CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA = 0x00200000u;
constexpr std::uint32_t CLIENT_DEPRECATE_EOF = 0x01000000u;
constexpr std::uint16_t SERVER_STATUS_IN_TRANS = 0x0001u;
constexpr std::uint16_t SERVER_MORE_RESULTS_EXISTS = 0x0008u;

std::uint16_t le16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8);
}

std::uint32_t le32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

bool read_cstring(const std::string& payload, std::size_t& offset,
                  std::string& out) {
    const std::size_t nul = payload.find('\0', offset);
    if (nul == std::string::npos) {
        return false;
    }
    out = payload.substr(offset, nul - offset);
    offset = nul + 1;
    return true;
}

const char* command_name_for_byte(std::uint8_t b) {
    switch (b) {
    case 0: return "COM_SLEEP";
    case 1: return "COM_QUIT";
    case 2: return "COM_INIT_DB";
    case 3: return "COM_QUERY";
    case 4: return "COM_FIELD_LIST";
    case 5: return "COM_CREATE_DB";
    case 6: return "COM_DROP_DB";
    case 7: return "COM_REFRESH";
    case 8: return "COM_SHUTDOWN";
    case 9: return "COM_STATISTICS";
    case 10: return "COM_PROCESS_INFO";
    case 11: return "COM_CONNECT";
    case 12: return "COM_PROCESS_KILL";
    case 13: return "COM_DEBUG";
    case 14: return "COM_PING";
    case 15: return "COM_TIME";
    case 16: return "COM_DELAYED_INSERT";
    case 17: return "COM_CHANGE_USER";
    case 18: return "COM_BINLOG_DUMP";
    case 19: return "COM_TABLE_DUMP";
    case 20: return "COM_CONNECT_OUT";
    case 21: return "COM_REGISTER_SLAVE";
    case 22: return "COM_STMT_PREPARE";
    case 23: return "COM_STMT_EXECUTE";
    case 24: return "COM_STMT_SEND_LONG_DATA";
    case 25: return "COM_STMT_CLOSE";
    case 26: return "COM_STMT_RESET";
    case 27: return "COM_SET_OPTION";
    case 28: return "COM_STMT_FETCH";
    case 29: return "COM_DAEMON";
    case 30: return "COM_BINLOG_DUMP_GTID";
    case 31: return "COM_RESET_CONNECTION";
    default: return nullptr;
    }
}

} // namespace

Decoder::Decoder() = default;

std::string_view Decoder::protocol_name() const noexcept {
    return "mysql";
}

std::string_view Decoder::analyzer_version() const noexcept {
    return "0.1.0";
}

void Decoder::update_tls_faults() {
    if (!tls_mode_) return;
    const auto snap = tls_.Snapshot();
    for (const auto fault : snap.faults) {
        if (fault == TlsFault::kCaptureLoss) {
            capture_loss_ = true;
        } else if (fault == TlsFault::kReassemblyIncomplete) {
            tls_reassembly_ = true;
        } else if (fault == TlsFault::kMalformed) {
            malformed_ = true;
        }
    }
    if (snap.tls_negotiated) {
        ssl_negotiated_ = true;
        ssl_negotiated_known_ = true;
    }
}

std::vector<ReasonCode> Decoder::active_fault_reasons() const {
    std::vector<ReasonCode> reasons;
    if (capture_loss_) reasons.push_back(ReasonCode::kCaptureLoss);
    if (tls_reassembly_ || truncated_) reasons.push_back(ReasonCode::kReassemblyIncomplete);
    if (malformed_) reasons.push_back(ReasonCode::kMalformedRecord);
    if (protocol_fault_) reasons.push_back(ReasonCode::kFieldDecodeUnsupported);
    if (text_fault_reason_.has_value()) reasons.push_back(*text_fault_reason_);
    std::sort(reasons.begin(), reasons.end(), [](ReasonCode left, ReasonCode right) {
        return ReasonPrecedence(left) < ReasonPrecedence(right);
    });
    reasons.erase(std::unique(reasons.begin(), reasons.end()), reasons.end());
    return reasons;
}

std::optional<ReasonCode> Decoder::primary_fault_reason() const {
    const auto reasons = active_fault_reasons();
    if (reasons.empty()) return std::nullopt;
    return reasons.front();
}

void Decoder::sanitize_text_fields(Observation& obs) {
    const bool unsupported = text_charset_ == CharsetFamily::kUnsupported;
    bool changed = false;
    std::optional<ReasonCode> fault_reason;
    for (auto& cell : obs.fields) {
        if (cell.state != FieldState::kPresent || !cell.value.has_value()) continue;
        const auto* text = std::get_if<std::string>(&*cell.value);
        if (text == nullptr) continue;
        ReasonCode cell_reason;
        if (is_free_text_field(cell.canonical_name) && unsupported) {
            // Free text under an unsupported charset is always
            // decode-unsupported, whatever its bytes look like, so an
            // attacker cannot steer the reported reason code by picking
            // invalid byte sequences inside that text.
            cell_reason = ReasonCode::kFieldDecodeUnsupported;
        } else if (text->empty() || text->find('\0') != std::string::npos) {
            // UTF-8 validity applies to protocol strings too, and the
            // contract's string cells are non-empty without NUL.  Recording
            // the cell as not_observed keeps the rest of the batch emittable
            // instead of letting one cell reject all of it.
            cell_reason = ReasonCode::kMalformedRecord;
        } else if (!IsValidUtf8(*text)) {
            cell_reason = ReasonCode::kMalformedRecord;
        } else {
            continue;
        }
        cell.state = FieldState::kNotObserved;
        cell.value.reset();
        cell.reason_code = cell_reason;
        cell.normalization_version.reset();
        changed = true;
        if (!fault_reason.has_value() ||
            ReasonPrecedence(cell_reason) < ReasonPrecedence(*fault_reason)) {
            fault_reason = cell_reason;
        }
    }
    if (!changed || !fault_reason.has_value()) return;
    const ReasonCode reason = *fault_reason;
    add_reason(obs, reason);
    if (!text_fault_reason_.has_value() ||
        ReasonPrecedence(reason) < ReasonPrecedence(*text_fault_reason_)) {
        text_fault_reason_ = reason;
    }
    if (obs.record_kind == RecordKind::kSession) {
        const std::string outcome =
            std::string(ToString(obs.protocol)) + ".connection_outcome";
        bool found = false;
        for (auto& cell : obs.fields) {
            if (cell.canonical_name == outcome) {
                cell = FieldCell::PresentString(
                    outcome, "incomplete", WitnessType::kDerivedProtocolState);
                found = true;
                break;
            }
        }
        if (!found) {
            obs.fields.push_back(FieldCell::PresentString(
                outcome, "incomplete", WitnessType::kDerivedProtocolState));
        }
        // A text fault discovered after the session was built is still fault
        // evidence: a present negative encryption state would contradict it.
        const std::string prefix =
            std::string(ToString(obs.protocol)) + ".";
        for (auto& cell : obs.fields) {
            if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
                continue;
            }
            if (cell.canonical_name.rfind(prefix, 0) != 0) {
                continue;
            }
            const std::string suffix = cell.canonical_name.substr(prefix.size());
            bool negative = false;
            if (const auto* boolean = std::get_if<bool>(&*cell.value)) {
                negative = !*boolean &&
                           (suffix == "ssl_negotiated" ||
                            suffix == "tls_detected" ||
                            suffix == "tls_negotiated");
            } else if (const auto* text = std::get_if<std::string>(&*cell.value)) {
                negative = suffix == "session_encryption" && *text == "none";
            }
            if (negative) {
                cell.state = FieldState::kNotObserved;
                cell.value.reset();
                cell.reason_code = reason;
                cell.normalization_version.reset();
            }
        }
    }
}

ObservationBatch Decoder::Feed(Direction direction,
                               std::span<const std::uint8_t> bytes,
                               std::uint64_t capture_ts_ns) {
    auto local = feed_local(direction, bytes.data(), bytes.size(),
                            static_cast<std::int64_t>(capture_ts_ns));
    ObservationBatch batch;
    batch.observations.reserve(local.size());
    for (auto& item : local) {
        sanitize_text_fields(item);
        finalize_one(item);
        batch.observations.push_back(std::move(item));
    }
    return batch;
}

ObservationBatch Decoder::Feed(Direction direction, const std::string& data,
                               std::uint64_t capture_ts_ns) {
    return Feed(direction,
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(data.data()), data.size()),
                capture_ts_ns);
}

ObservationBatch Decoder::Feed(Direction direction,
                               const std::vector<std::uint8_t>& data,
                               std::uint64_t capture_ts_ns) {
    return Feed(direction,
                std::span<const std::uint8_t>(data.data(), data.size()),
                capture_ts_ns);
}

ObservationBatch Decoder::Finish(std::uint64_t capture_ts_ns) {
    auto local = finish_local(static_cast<std::int64_t>(capture_ts_ns));
    ObservationBatch batch;
    batch.observations.reserve(local.size());
    for (auto& item : local) {
        sanitize_text_fields(item);
        finalize_one(item);
        batch.observations.push_back(std::move(item));
    }
    return batch;
}

void Decoder::NotifyCaptureLoss(std::uint64_t capture_ts_ns) {
    if (finished_ || capture_loss_) return;
    capture_loss_ = true;
    if (capture_ts_ns != 0) last_ts_ns_ = static_cast<std::int64_t>(capture_ts_ns);
    if (tls_mode_) tls_.NotifyCaptureLoss(capture_ts_ns);
}

void Decoder::NotifyMalformed(std::uint64_t capture_ts_ns) {
    if (finished_ || malformed_) return;
    malformed_ = true;
    if (capture_ts_ns != 0) last_ts_ns_ = static_cast<std::int64_t>(capture_ts_ns);
    if (tls_mode_) tls_.NotifyMalformed(capture_ts_ns);
}

bool Decoder::encryption_established() const noexcept {
    return tls_mode_ && tls_.Snapshot().tls_negotiated;
}

bool Decoder::has_protocol_fault() const noexcept {
    return protocol_fault_;
}

void Decoder::process_tls_buffer(bool from_client) {
    auto& buf = from_client ? client_buf_ : server_buf_;
    if (!buf.empty()) {
        ssl_await_tls_ = false;
        tls_.Feed(from_client ? Direction::kClientToServer
                              : Direction::kServerToClient,
                  std::span<const std::uint8_t>(buf), static_cast<std::uint64_t>(
                      last_ts_ns_ > 0 ? last_ts_ns_ : 1));
        buf.clear();
    }
    update_tls_faults();
    if (malformed_) {
        client_buf_.clear();
        server_buf_.clear();
    }
}

std::string Decoder::format_hex_u64(std::uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(value));
    return std::string(buf);
}

bool Decoder::is_valid_sqlstate(const std::string& value) {
    if (value.size() != 5) return false;
    for (char c : value) {
        const bool upper = c >= 'A' && c <= 'Z';
        const bool digit = c >= '0' && c <= '9';
        if (!upper && !digit) return false;
    }
    return true;
}

bool Decoder::parse_lenenc(const std::string& payload, std::size_t& offset,
                           std::uint64_t& value) {
    if (offset >= payload.size()) return false;
    const auto b0 = static_cast<unsigned char>(payload[offset++]);
    if (b0 < 0xfb) {
        value = b0;
        return true;
    }
    if (b0 == 0xfb) return false;
    if (b0 == 0xfc) {
        if (offset + 2 > payload.size()) return false;
        value = static_cast<std::uint64_t>(
            le16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset)));
        offset += 2;
        return true;
    }
    if (b0 == 0xfd) {
        if (offset + 3 > payload.size()) return false;
        const auto* p = reinterpret_cast<const std::uint8_t*>(payload.data() + offset);
        value = static_cast<std::uint64_t>(p[0]) |
                (static_cast<std::uint64_t>(p[1]) << 8) |
                (static_cast<std::uint64_t>(p[2]) << 16);
        offset += 3;
        return true;
    }
    if (b0 == 0xfe) {
        if (offset + 8 > payload.size()) return false;
        const auto* p = reinterpret_cast<const std::uint8_t*>(payload.data() + offset);
        value = 0;
        for (int i = 7; i >= 0; --i) value = (value << 8) | p[i];
        offset += 8;
        return true;
    }
    return false;
}

bool Decoder::parse_ok_body(const std::string& payload, std::size_t offset,
                            bool protocol_41, std::uint64_t& affected_rows,
                            std::uint16_t& status_flags) {
    if (offset > payload.size()) return false;
    std::uint64_t last_insert_id = 0;
    if (!parse_lenenc(payload, offset, affected_rows)) return false;
    if (!parse_lenenc(payload, offset, last_insert_id)) return false;
    (void)last_insert_id;
    status_flags = 0;
    if (protocol_41) {
        if (offset + 4 > payload.size()) return false;
        status_flags = le16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 4;
    } else if (offset + 2 <= payload.size()) {
        status_flags = le16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 2;
    }
    (void)offset;
    return true;
}

bool Decoder::parse_err_body(const std::string& payload,
                             std::uint32_t& errno_value, std::string& sqlstate,
                             bool& sqlstate_malformed) {
    sqlstate.clear();
    sqlstate_malformed = false;
    if (payload.empty() || static_cast<unsigned char>(payload[0]) != 0xff) return false;
    if (payload.size() < 3) return false;
    errno_value = le16(reinterpret_cast<const std::uint8_t*>(payload.data() + 1));
    if (payload.size() > 3 && payload[3] == '#') {
        if (payload.size() < 9) {
            sqlstate_malformed = true;
            return true;
        }
        sqlstate.assign(payload, 4, 5);
        if (!is_valid_sqlstate(sqlstate)) {
            sqlstate_malformed = true;
            sqlstate.clear();
        }
    }
    return true;
}

bool Decoder::is_eof_packet(const std::string& payload) {
    if (payload.empty()) return false;
    return static_cast<unsigned char>(payload[0]) == 0xfe && payload.size() < 9;
}

std::vector<Observation> Decoder::feed_local(Direction direction,
                                             const std::uint8_t* data, std::size_t len,
                                             std::int64_t capture_ts_ns) {
    if (finished_ || data == nullptr || len == 0) return {};
    last_ts_ns_ = capture_ts_ns;
    if (direction == Direction::kClientToServer) {
        client_buf_.insert(client_buf_.end(), data, data + len);
    } else if (direction == Direction::kServerToClient) {
        server_buf_.insert(server_buf_.end(), data, data + len);
    } else {
        return {};
    }
    process_client();
    process_server();
    process_client();
    std::vector<Observation> out;
    out.swap(out_);
    return out;
}

std::vector<Observation> Decoder::finish_local(std::int64_t capture_ts_ns) {
    if (finished_) return {};
    finished_ = true;
    if (capture_ts_ns != 0) last_ts_ns_ = capture_ts_ns;
    if (last_ts_ns_ == 0) last_ts_ns_ = 1;
    const std::uint64_t ts = static_cast<std::uint64_t>(last_ts_ns_);

    if (tls_mode_) {
        process_tls_buffer(true);
        process_tls_buffer(false);
        tls_.Finish(ts);
        update_tls_faults();
        const auto snap = tls_.Snapshot();
        if (snap.primary_fault == TlsFault::kNone && !snap.encrypted &&
            !snap.tls_negotiated) {
            tls_reassembly_ = true;
        }
    }
    flush_deferred_error();
    flush_leading_no_response();
    if (!client_buf_.empty() || !server_buf_.empty() || ssl_await_tls_ ||
        !pending_.empty()) {
        truncated_ = true;
    }
    if (tls_reassembly_) truncated_ = true;

    const auto faults = active_fault_reasons();
    const ReasonCode primary = faults.empty()
                                   ? ReasonCode::kReassemblyIncomplete
                                   : faults.front();
    const bool tls_ev = tls_mode_ && tls_.Snapshot().tls_negotiated;

    std::vector<Observation> out;
    out.swap(out_);
    if (malformed_) {
        const ReasonCode reason_code = faults.empty()
                                           ? ReasonCode::kMalformedRecord
                                           : faults.front();
        while (!pending_.empty()) {
            PendingCommand cmd = std::move(pending_.front());
            pending_.pop_front();
            if (cmd.no_response) {
                out.push_back(build_statement_observation(
                    cmd, false, ReasonCode::kObjectMissing, false));
                continue;
            }
            out.push_back(build_statement_observation(cmd, true, reason_code, true));
        }
        out.push_back(build_session_observation(last_ts_ns_));
        return out;
    }

    if (truncated_ && !capture_loss_ && handshake_response_seen_ &&
        auth_result_known_ && !tls_ev && !client_buf_.empty()) {
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.sql_missing_reason = primary;
        out.push_back(build_statement_observation(cmd, true, primary, true));
    }
    while (!pending_.empty()) {
        PendingCommand cmd = std::move(pending_.front());
        pending_.pop_front();
        if (cmd.no_response) {
            out.push_back(build_statement_observation(
                cmd, false, ReasonCode::kObjectMissing, false));
            continue;
        }
        out.push_back(build_statement_observation(cmd, true, primary, true));
        for (const auto& rs : cmd.result_sets) {
            out.push_back(build_result_set_observation(
                cmd, rs, true, primary, true));
        }
    }
    out.push_back(build_session_observation(last_ts_ns_));
    return out;
}

void Decoder::process_client() {
    if (malformed_) {
        return;
    }
    if (tls_mode_) {
        process_tls_buffer(true);
        return;
    }
    if (ssl_await_tls_) {
        if (client_buf_.empty()) {
            return;
        }
        tls_mode_ = true;
        ssl_await_tls_ = false;
        process_tls_buffer(true);
        return;
    }
    while (!client_buf_.empty() && !malformed_ && !tls_mode_) {
        if (client_buf_.size() < 4) {
            return;
        }
        const std::size_t plen =
            static_cast<std::size_t>(client_buf_[0]) |
            (static_cast<std::size_t>(client_buf_[1]) << 8) |
            (static_cast<std::size_t>(client_buf_[2]) << 16);
        if (plen > kMaxPacketBytes) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (client_buf_.size() < 4 + plen) {
            return;
        }
        std::string payload(reinterpret_cast<const char*>(client_buf_.data() + 4),
                            plen);
        client_buf_.erase(client_buf_.begin(), client_buf_.begin() + 4 + plen);

        if (local_infile_active_) {
            if (payload.empty()) {
                local_infile_active_ = false;
            }
            continue;
        }
        if (!handshake_response_seen_) {
            if (!greeting_seen_) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            if (payload.size() == 32) {
                const std::uint32_t flags =
                    le32(reinterpret_cast<const std::uint8_t*>(payload.data()));
                if ((flags & CLIENT_SSL) != 0) {
                    ssl_requested_known_ = true;
                    ssl_requested_ = true;
                    client_ssl_flag_ = true;
                    client_capabilities_ = flags;
                    client_protocol_41_ = (flags & CLIENT_PROTOCOL_41) != 0;
                    client_deprecate_eof_ = (flags & CLIENT_DEPRECATE_EOF) != 0;
                    ssl_await_tls_ = true;
                    tls_mode_ = true;
                    ssl_await_tls_ = false;
                    if (!client_buf_.empty()) {
                        process_tls_buffer(true);
                    }
                    return;
                }
            }
            parse_handshake_response(payload);
            continue;
        }
        if (auth_phase_active_) {
            continue;
        }
        if (!auth_result_known_ && auth_phase_initial_) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        handle_client_command(payload);
    }
}

void Decoder::process_server() {
    if (malformed_) {
        return;
    }
    if (tls_mode_) {
        process_tls_buffer(false);
        return;
    }
    while (!server_buf_.empty() && !malformed_ && !tls_mode_) {
        if (server_buf_.size() < 4) {
            return;
        }
        const std::size_t plen =
            static_cast<std::size_t>(server_buf_[0]) |
            (static_cast<std::size_t>(server_buf_[1]) << 8) |
            (static_cast<std::size_t>(server_buf_[2]) << 16);
        if (plen > kMaxPacketBytes) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (server_buf_.size() < 4 + plen) {
            return;
        }
        std::string payload(reinterpret_cast<const char*>(server_buf_.data() + 4),
                            plen);
        server_buf_.erase(server_buf_.begin(), server_buf_.begin() + 4 + plen);
        if (!greeting_seen_) {
            parse_greeting(payload);
            continue;
        }
        handle_server_packet(payload);
        if (!malformed_) {
            flush_leading_no_response();
        }
    }
    while (!orphan_server_packets_.empty() && !pending_.empty() &&
           !malformed_ && !tls_mode_) {
        std::string payload = std::move(orphan_server_packets_.front());
        orphan_server_packets_.pop_front();
        handle_server_packet(payload);
        if (!malformed_) {
            flush_leading_no_response();
        }
    }
}

void Decoder::parse_greeting(const std::string& payload) {
    if (payload.size() < 1) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    std::size_t offset = 0;
    const auto proto =
        static_cast<unsigned char>(payload[offset++]);
    if (proto != 10) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    std::string version;
    if (!read_cstring(payload, offset, version)) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    // An empty server_version is a legal wire value (the field is present with
    // an empty value); it is recorded as an absent cell after the rest of the
    // greeting parses, not as a malformed greeting.
    if (offset + 4 + 8 + 1 + 2 > payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const std::uint32_t conn_id =
        le32(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
    offset += 4;
    offset += 8; // auth_plugin_data_part_1 (discard)
    offset += 1; // filler
    const std::uint16_t cap_lower =
        le16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
    offset += 2;
    std::uint32_t caps = cap_lower;
    if (offset + 1 + 2 + 2 + 1 + 10 > payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const std::uint8_t greeting_charset = payload[offset];
    offset += 1; // charset
    text_charset_ = mysql_charset_family(greeting_charset);
    offset += 2; // status flags
    const std::uint16_t cap_upper =
        le16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
    offset += 2;
    caps |= static_cast<std::uint32_t>(cap_upper) << 16;
    const auto auth_data_len =
        static_cast<unsigned char>(payload[offset++]);
    offset += 10; // reserved
    if ((caps & CLIENT_SECURE_CONNECTION) != 0) {
        std::size_t skip = auth_data_len > 8
                               ? static_cast<std::size_t>(auth_data_len - 8)
                               : 13u;
        if (skip < 13u) {
            skip = 13u;
        }
        if (offset + skip > payload.size()) {
            // Truncated auth plugin data; greeting is malformed.
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += skip;
    }
    if ((caps & CLIENT_PLUGIN_AUTH) != 0 && offset < payload.size()) {
        std::string plugin;
        if (!read_cstring(payload, offset, plugin)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (!plugin.empty()) {
            auth_plugin_ = TruncateUtf8Codepoints(plugin, 128);
            auth_plugin_present_ = true;
        }
    }
    if (offset > payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    greeting_seen_ = true;
    server_version_ = stored_text(version, text_charset_, 128);
    // An empty greeting version is a legal (if degenerate) wire value: the
    // server did send a field, so it is structurally absent rather than
    // unobserved.  The contract's string cells are non-empty, so a present
    // empty cell would make the emitter reject the whole batch.
    server_version_present_ = !server_version_.empty();
    server_version_empty_ = !server_version_present_;
    capability_flags_ = caps;
    capability_present_ = true;
    connection_id_ = conn_id;
    connection_id_present_ = true;
}

void Decoder::parse_handshake_response(const std::string& payload) {
    if (payload.size() < 32) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const auto* p = reinterpret_cast<const std::uint8_t*>(payload.data());
    const std::uint32_t flags = le32(p);
    const std::uint8_t client_charset = p[8];
    text_charset_ = mysql_charset_family(client_charset);
    client_capabilities_ = flags;
    client_protocol_41_ = (flags & CLIENT_PROTOCOL_41) != 0;
    client_deprecate_eof_ = (flags & CLIENT_DEPRECATE_EOF) != 0;
    client_ssl_flag_ = (flags & CLIENT_SSL) != 0;
    ssl_requested_ = client_ssl_flag_;
    ssl_requested_known_ = true;
    if (payload.size() == 32 && (flags & CLIENT_SSL) != 0) {
        ssl_await_tls_ = false;
        tls_mode_ = true;
        return;
    }
    std::size_t offset = 32;
    std::string uname;
    if (!read_cstring(payload, offset, uname)) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    username_ = stored_text(uname, text_charset_, 4096);
    // An empty user name is the protocol spelling of an anonymous login.  The
    // contract's string cells are non-empty, so it is recorded as absent: a
    // present empty cell would make the emitter reject the whole batch and
    // hide the authentication evidence for anonymous scans.
    username_present_ = !username_.empty();
    // Authentication response is credential material: parse length and skip.
    if ((flags & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA) != 0) {
        std::uint64_t alen = 0;
        if (!parse_lenenc(payload, offset, alen) ||
            alen > payload.size() - offset) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(alen);
    } else if ((flags & CLIENT_SECURE_CONNECTION) != 0) {
        if (offset >= payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const auto alen = static_cast<unsigned char>(payload[offset++]);
        if (static_cast<std::size_t>(alen) > payload.size() - offset) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += alen;
    } else {
        std::string ignored;
        if (!read_cstring(payload, offset, ignored)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
    }
    if ((flags & CLIENT_CONNECT_WITH_DB) != 0) {
        std::string db;
        if (!read_cstring(payload, offset, db)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        schema_ = stored_text(db, text_charset_, 4096);
        // CLIENT_CONNECT_WITH_DB with an empty database name means "no default
        // schema"; absent, never a present empty cell.
        schema_present_ = !schema_.empty();
    }
    if ((flags & CLIENT_PLUGIN_AUTH) != 0) {
        std::string plugin;
        if (!read_cstring(payload, offset, plugin)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (!plugin.empty()) {
            auth_plugin_ = TruncateUtf8Codepoints(plugin, 128);
            auth_plugin_present_ = true;
        }
    }
    if ((flags & CLIENT_CONNECT_ATTRS) != 0) {
        std::uint64_t attr_len = 0;
        if (!parse_lenenc(payload, offset, attr_len) ||
            attr_len > payload.size() - offset) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(attr_len);
    }
    if (offset != payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    handshake_response_seen_ = true;
    auth_phase_active_ = true;
    auth_phase_initial_ = true;
    auth_result_known_ = false;
}

std::vector<std::string> Decoder::split_mysql_statements(
    const std::string& sql, bool& ok) {
    std::vector<std::string> pieces;
    ok = true;
    enum class State { Normal, Single, Double, Backtick, LineComment, HashComment,
                       BlockComment };
    State state = State::Normal;
    std::size_t start = 0;
    const std::size_t n = sql.size();
    for (std::size_t i = 0; i < n; ++i) {
        const char c = sql[i];
        if (state == State::LineComment) {
            if (c == '\n') {
                state = State::Normal;
            }
            continue;
        }
        if (state == State::HashComment) {
            if (c == '\n') {
                state = State::Normal;
            }
            continue;
        }
        if (state == State::BlockComment) {
            if (c == '*' && i + 1 < n && sql[i + 1] == '/') {
                state = State::Normal;
                ++i;
            }
            continue;
        }
        if (state == State::Single || state == State::Double ||
            state == State::Backtick) {
            const char quote = state == State::Single
                                   ? '\''
                                   : (state == State::Double ? '"' : '`');
            if (c == '\\') {
                if (i + 1 >= n) {
                    ok = false;
                    return {};
                }
                ++i;
                continue;
            }
            if (c == quote) {
                if (i + 1 < n && sql[i + 1] == quote) {
                    ++i;
                    continue;
                }
                state = State::Normal;
            }
            continue;
        }
        if (c == '\'') {
            state = State::Single;
        } else if (c == '"') {
            state = State::Double;
        } else if (c == '`') {
            state = State::Backtick;
        } else if (c == '#') {
            state = State::HashComment;
        } else if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
            state = State::LineComment;
            ++i;
        } else if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
            state = State::BlockComment;
            ++i;
        } else if (c == ';') {
            pieces.push_back(sql.substr(start, i - start));
            start = i + 1;
        }
    }
    if (state != State::Normal) {
        ok = false;
        return {};
    }
    pieces.push_back(sql.substr(start));
    return pieces;
}

Decoder::PendingCommand Decoder::make_sql_command(const std::string& command,
                                                  const std::string& sql,
                                                  bool split_failed) {
    PendingCommand cmd;
    cmd.statement_index = ++statement_index_next_;
    cmd.command_name = command;
    cmd.sql_command = true;
    cmd.schema_present = schema_present_;
    cmd.schema = schema_;
    if (split_failed) {
        cmd.sql_ok = false;
        cmd.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
        cmd.sql_missing_decode_unsupported = true;
        cmd.sql_class_unsupported = true;
        return cmd;
    }
    std::string decoded_sql;
    const auto decode_status =
        decode_mysql_text(sql, text_charset_, decoded_sql);
    if (decode_status != TextDecodeStatus::kOk) {
        cmd.sql_ok = false;
        cmd.sql_missing_reason =
            decode_status == TextDecodeStatus::kUnsupported
                ? ReasonCode::kFieldDecodeUnsupported
                : ReasonCode::kMalformedRecord;
        cmd.sql_missing_decode_unsupported =
            decode_status == TextDecodeStatus::kUnsupported;
        cmd.sql_class_unsupported = true;
        return cmd;
    }
    const std::string trimmed = trim_ascii(decoded_sql);
    const auto normalized = NormalizeSqlTemplateUtf8(trimmed);
    if (normalized.status == AlgorithmStatus::kOk) {
        cmd.sql_ok = true;
        cmd.sql_template = normalized.sql_template;
        cmd.sql_sha256 = normalized.sha256;
        cmd.sql_class.clear();
        cmd.sql_class_unsupported = true;
    } else {
        cmd.sql_ok = false;
        cmd.sql_missing_reason =
            normalized.status == AlgorithmStatus::kDecodeUnsupported
                ? ReasonCode::kFieldDecodeUnsupported
                : ReasonCode::kMalformedRecord;
        cmd.sql_class_unsupported = true;
    }
    return cmd;
}

void Decoder::handle_client_command(const std::string& payload) {
    flush_deferred_error();
    flush_leading_no_response();
    if (payload.empty()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const auto opcode = static_cast<unsigned char>(payload[0]);
    const char* name = command_name_for_byte(opcode);
    if (name == nullptr) {
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_unknown = true;
        cmd.protocol_fault = true;
        cmd.sql_command = false;
        cmd.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
        cmd.sql_class_unsupported = true;
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        protocol_fault_ = true;
        finalize_command(std::move(cmd), false, ReasonCode::kObjectMissing, false);
        return;
    }
    const std::string command = name;
    const std::string args = payload.substr(1);

    if (opcode == 1) { // COM_QUIT: no response
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        cmd.no_response = true;
        pending_.push_back(std::move(cmd));
        flush_leading_no_response();
        return;
    }
    if (opcode == 25) { // COM_STMT_CLOSE: stmt_id, no response
        if (args.size() < 4) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.stmt_id_present = true;
        cmd.stmt_id = le32(reinterpret_cast<const std::uint8_t*>(args.data()));
        auto it = prepared_.find(cmd.stmt_id);
        if (it != prepared_.end()) {
            cmd.sql_command = true;
            cmd.sql_ok = it->second.ok;
            cmd.sql_template = it->second.sql_template;
            cmd.sql_sha256 = it->second.sql_sha256;
            cmd.sql_missing_reason = it->second.fail_reason;
            cmd.sql_class = it->second.sql_class;
            cmd.sql_class_unsupported = it->second.sql_class_unsupported;
        }
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        cmd.no_response = true;
        pending_.push_back(std::move(cmd));
        flush_leading_no_response();
        return;
    }
    if (opcode == 24) { // COM_STMT_SEND_LONG_DATA: no response, data discarded
        if (args.size() < 4) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.stmt_id_present = true;
        cmd.stmt_id = le32(reinterpret_cast<const std::uint8_t*>(args.data()));
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        cmd.no_response = true;
        pending_.push_back(std::move(cmd));
        flush_leading_no_response();
        return;
    }
    if (opcode == 3) { // COM_QUERY
        std::string sql_args = args;
        if ((client_capabilities_ & CLIENT_QUERY_ATTRIBUTES) != 0) {
            // COM_QUERY carries lenenc parameter_count + parameter_set_count
            // before SQL text when CLIENT_QUERY_ATTRIBUTES is negotiated.
            std::size_t qoff = 0;
            std::uint64_t param_count = 0;
            std::uint64_t param_set_count = 0;
            if (!parse_lenenc(sql_args, qoff, param_count) ||
                !parse_lenenc(sql_args, qoff, param_set_count)) {
                PendingCommand cmd = make_sql_command(command, std::string(), true);
                cmd.local_infile_applicable = true;
                pending_.push_back(std::move(cmd));
                return;
            }
            if (param_count != 0 || param_set_count > 1) {
                // Parameterized COM_QUERY attribute payloads are binary material;
                // fail closed without attempting to extract SQL text.
                PendingCommand cmd = make_sql_command(command, std::string(), true);
                cmd.local_infile_applicable = true;
                pending_.push_back(std::move(cmd));
                return;
            }
            sql_args = sql_args.substr(qoff);
        }
        bool ok = true;
        std::vector<std::string> pieces = split_mysql_statements(sql_args, ok);
        if (!ok) {
            PendingCommand cmd =
                make_sql_command(command, std::string(), true);
            cmd.local_infile_applicable = true;
            pending_.push_back(std::move(cmd));
            return;
        }
        bool any = false;
        for (const auto& piece : pieces) {
            if (trim_ascii(piece).empty()) {
                continue;
            }
            PendingCommand cmd = make_sql_command(command, piece, false);
            cmd.local_infile_applicable = true;
            pending_.push_back(std::move(cmd));
            any = true;
        }
        if (!any) {
            // Empty query still is a command packet unit.
            PendingCommand cmd;
            cmd.statement_index = ++statement_index_next_;
            cmd.command_name = command;
            cmd.sql_command = true;
            cmd.sql_ok = false;
            cmd.sql_missing_reason = ReasonCode::kMalformedRecord;
            cmd.sql_class_unsupported = true;
            cmd.local_infile_applicable = true;
            cmd.schema_present = schema_present_;
            cmd.schema = schema_;
            pending_.push_back(std::move(cmd));
        }
        return;
    }
    if (opcode == 22) { // COM_STMT_PREPARE
        PendingCommand cmd = make_sql_command(command, args, false);
        cmd.is_prepare = true;
        pending_.push_back(std::move(cmd));
        return;
    }
    if (opcode == 23) { // COM_STMT_EXECUTE
        if (args.size() < 9) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.is_execute = true;
        cmd.sql_command = true;
        cmd.stmt_id_present = true;
        cmd.stmt_id = le32(reinterpret_cast<const std::uint8_t*>(args.data()));
        // flags at args[4], iteration_count at args[5..9]; parameter values are
        // binary payload material and are deliberately not decoded.
        auto it = prepared_.find(cmd.stmt_id);
        if (it != prepared_.end()) {
            cmd.sql_ok = it->second.ok;
            cmd.sql_template = it->second.sql_template;
            cmd.sql_sha256 = it->second.sql_sha256;
            cmd.sql_missing_reason = it->second.fail_reason;
            cmd.sql_class = it->second.sql_class;
            cmd.sql_class_unsupported = it->second.sql_class_unsupported;
        } else {
            cmd.sql_ok = false;
            cmd.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
            cmd.sql_class_unsupported = true;
        }
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        pending_.push_back(std::move(cmd));
        return;
    }
    if (opcode == 28) { // COM_STMT_FETCH
        if (args.size() < 8) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.is_execute = true;
        cmd.is_fetch = true;
        cmd.sql_command = true;
        cmd.stmt_id_present = true;
        cmd.stmt_id = le32(reinterpret_cast<const std::uint8_t*>(args.data()));
        auto it = prepared_.find(cmd.stmt_id);
        if (it != prepared_.end()) {
            cmd.sql_ok = it->second.ok;
            cmd.sql_template = it->second.sql_template;
            cmd.sql_sha256 = it->second.sql_sha256;
            cmd.sql_missing_reason = it->second.fail_reason;
            cmd.sql_class = it->second.sql_class;
            cmd.sql_class_unsupported = it->second.sql_class_unsupported;
        } else {
            cmd.sql_ok = false;
            cmd.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
            cmd.sql_class_unsupported = true;
        }
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        pending_.push_back(std::move(cmd));
        return;
    }
    if (opcode == 2) { // COM_INIT_DB
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.is_init_db = true;
        cmd.pending_schema = stored_text(args, text_charset_, 4096);
        // A commit for COM_INIT_DB happens only for a non-empty database name
        // (see the OK path), so an empty name stays absent end to end.
        cmd.schema_present = schema_present_;
        cmd.schema = schema_;
        pending_.push_back(std::move(cmd));
        return;
    }
    if (opcode == 17) { // COM_CHANGE_USER
        std::size_t offset = 0;
        CharsetFamily change_charset = text_charset_;
        bool change_charset_present = false;
        std::string uname;
        if (!read_cstring(args, offset, uname)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::uint64_t auth_len = 0;
        if (!parse_lenenc(args, offset, auth_len) ||
            auth_len > args.size() - offset) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(auth_len);
        std::string new_schema;
        bool has_schema = false;
        if (offset < args.size()) {
            if (!read_cstring(args, offset, new_schema)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            has_schema = true;
        }
        if (client_protocol_41_ && offset + 2 <= args.size()) {
            const auto charset_id = le16(
                reinterpret_cast<const std::uint8_t*>(args.data() + offset));
            offset += 2;
            change_charset_present = true;
            change_charset =
                charset_id <= 0xffu
                    ? mysql_charset_family(
                          static_cast<std::uint8_t>(charset_id))
                    : CharsetFamily::kUnsupported;
        }
        std::string plugin;
        bool has_plugin = false;
        if ((client_capabilities_ & CLIENT_PLUGIN_AUTH) != 0 &&
            offset < args.size()) {
            if (!read_cstring(args, offset, plugin)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            has_plugin = true;
        }
        if ((client_capabilities_ & CLIENT_CONNECT_ATTRS) != 0 &&
            offset < args.size()) {
            std::uint64_t attr_len = 0;
            if (!parse_lenenc(args, offset, attr_len) ||
                attr_len > args.size() - offset) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            offset += static_cast<std::size_t>(attr_len);
        }
        if (offset > args.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingCommand cmd;
        cmd.statement_index = ++statement_index_next_;
        cmd.command_name = command;
        cmd.is_change_user = true;
        cmd.pending_username = stored_text(uname, change_charset, 4096);
        // An empty user name is the protocol spelling of an anonymous login.
        // It still clears the identity, so the wire form is remembered
        // separately from "is this cell printable": the OK commit always
        // applies it and derives absence from the empty value.
        cmd.pending_username_present = !cmd.pending_username.empty();
        cmd.has_schema = has_schema;
        if (has_schema) {
            cmd.pending_schema = stored_text(new_schema, change_charset, 4096);
        }
        cmd.pending_charset_present = change_charset_present;
        cmd.pending_charset = change_charset;
        if (has_plugin && !plugin.empty()) {
            cmd.pending_auth_plugin = TruncateUtf8Codepoints(plugin, 128);
            cmd.pending_plugin_present = true;
        }
        cmd.schema_present = has_schema ? !cmd.pending_schema.empty()
                                       : schema_present_;
        cmd.schema = has_schema ? cmd.pending_schema : schema_;
        pending_.push_back(std::move(cmd));
        auth_phase_active_ = true;
        auth_phase_initial_ = false;
        auth_result_known_ = false;
        return;
    }
    // Generic command with a response packet (OK/ERR/resultset).
    PendingCommand cmd;
    cmd.statement_index = ++statement_index_next_;
    cmd.command_name = command;
    cmd.sql_command = false;
    cmd.schema_present = schema_present_;
    cmd.schema = schema_;
    if (opcode == 26 || opcode == 27) {
        if (args.size() >= 4) {
            // COM_STMT_RESET / COM_SET_OPTION may carry a stmt/option id.
            if (opcode == 26) {
                cmd.stmt_id_present = true;
                cmd.stmt_id =
                    le32(reinterpret_cast<const std::uint8_t*>(args.data()));
            }
        }
    }
    pending_.push_back(std::move(cmd));
}

void Decoder::handle_server_packet(const std::string& payload) {
    if (!greeting_seen_) {
        parse_greeting(payload);
        return;
    }
    if (auth_phase_active_) {
        handle_auth_packet(payload);
        return;
    }
    if (deferred_error_cmd_.has_value()) {
        if (payload.empty()) {
            return;
        }
        const bool response_pending = std::any_of(
            pending_.begin(), pending_.end(),
            [](const PendingCommand& pending) { return !pending.no_response; });
        if (!response_pending &&
            static_cast<unsigned char>(payload[0]) == 0xff) {
            handle_error_packet(payload, &*deferred_error_cmd_, false);
            return;
        }
        flush_deferred_error();
    }
    if (payload.empty()) return;
    flush_leading_no_response();
    if (pending_.empty()) {
        if (greeting_seen_ && auth_result_known_ && !auth_phase_active_) {
            orphan_server_packets_.push_back(payload);
        }
        return;
    }
    PendingCommand& cmd = pending_.front();
    switch (cmd.phase) {
    case RespPhase::AwaitLocalInfileResult:
        if (static_cast<unsigned char>(payload[0]) == 0x00) {
            std::uint64_t affected = 0;
            std::uint16_t status = 0;
            if (!parse_ok_body(payload, 1, client_protocol_41_, affected,
                               status)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            cmd.affected_rows_present = true;
            cmd.affected_rows = affected;
            cmd.in_transaction_known = true;
            cmd.in_transaction = (status & SERVER_STATUS_IN_TRANS) != 0;
            in_transaction_known_ = true;
            in_transaction_ = cmd.in_transaction;
            if (cmd.result_sets.empty()) {
                PendingResultSet rs;
                rs.resultset_index = 1;
                rs.affected_rows_present = true;
                rs.affected_rows = affected;
                cmd.result_sets.push_back(rs);
            }
            finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
            pending_.pop_front();
        } else if (static_cast<unsigned char>(payload[0]) == 0xff) {
            handle_error_packet(payload, &cmd, false);
            if (malformed_) {
                return;
            }
            defer_current_error();
        } else {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    case RespPhase::PrepareMeta: {
        const bool eof = is_eof_packet(payload);
        if (cmd.prepare_eof_pending) {
            if (!eof) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            cmd.prepare_eof_pending = false;
            if (cmd.prepare_stage == 0) {
                cmd.prepare_stage = 1;
                if (cmd.columns_remaining == 0) {
                    finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                    pending_.pop_front();
                }
            } else {
                finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                pending_.pop_front();
            }
            return;
        }
        if (cmd.prepare_stage == 0) {
            if (eof || cmd.params_remaining == 0) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            --cmd.params_remaining;
            if (cmd.params_remaining == 0) {
                if (!client_deprecate_eof_) {
                    cmd.prepare_eof_pending = true;
                } else {
                    cmd.prepare_stage = 1;
                    if (cmd.columns_remaining == 0) {
                        finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                        pending_.pop_front();
                    }
                }
            }
            return;
        }
        if (cmd.prepare_stage == 1) {
            if (eof || cmd.columns_remaining == 0) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            --cmd.columns_remaining;
            if (cmd.columns_remaining == 0) {
                if (!client_deprecate_eof_) {
                    cmd.prepare_eof_pending = true;
                } else {
                    finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                    pending_.pop_front();
                }
            }
            return;
        }
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    case RespPhase::AwaitFirst: {
        const auto b0 = static_cast<unsigned char>(payload[0]);
        if (b0 == 0xff) {
            handle_error_packet(payload, &cmd, false);
            if (malformed_) {
                return;
            }
            defer_current_error();
            return;
        }
        if (cmd.is_prepare && b0 == 0x00) {
            const std::size_t need = client_protocol_41_ ? 12u : 9u;
            if (payload.size() < need) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            const auto* p =
                reinterpret_cast<const std::uint8_t*>(payload.data());
            const std::uint32_t stmt_id = le32(p + 1);
            const std::uint16_t num_columns = le16(p + 5);
            const std::uint16_t num_params = le16(p + 7);
            cmd.stmt_id_present = true;
            cmd.stmt_id = stmt_id;
            PreparedMeta meta;
            meta.ok = cmd.sql_ok;
            meta.sql_template = cmd.sql_template;
            meta.sql_sha256 = cmd.sql_sha256;
            meta.fail_reason = cmd.sql_missing_reason;
            meta.sql_class = cmd.sql_class;
            meta.sql_class_unsupported = cmd.sql_class_unsupported;
            meta.num_params = num_params;
            meta.num_columns = num_columns;
            prepared_[stmt_id] = meta;
            cmd.params_remaining = num_params;
            cmd.columns_remaining = num_columns;
            cmd.prepare_stage = (num_params > 0) ? 0 : 1;
            cmd.prepare_eof_pending = false;
            if (num_params == 0 && num_columns == 0) {
                finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                pending_.pop_front();
            } else {
                cmd.phase = RespPhase::PrepareMeta;
            }
            return;
        }
        if (b0 == 0x00) {
            std::uint64_t affected = 0;
            std::uint16_t status = 0;
            if (!parse_ok_body(payload, 1, client_protocol_41_, affected,
                               status)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            cmd.affected_rows_present = true;
            cmd.affected_rows = affected;
            cmd.in_transaction_known = true;
            cmd.in_transaction = (status & SERVER_STATUS_IN_TRANS) != 0;
            in_transaction_known_ = true;
            in_transaction_ = cmd.in_transaction;
            if (cmd.is_init_db) {
                // COM_INIT_DB always replaces the default schema, including an
                // empty database name, which means "no default schema".
                schema_ = cmd.pending_schema;
                schema_present_ = !schema_.empty();
            }
            if (cmd.result_sets.empty()) {
                PendingResultSet rs;
                rs.resultset_index = 1;
                rs.affected_rows_present = true;
                rs.affected_rows = affected;
                cmd.result_sets.push_back(rs);
            }
            finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
            pending_.pop_front();
            return;
        }
        if (b0 == 0xfb) {
            cmd.local_infile_seen = true;
            cmd.local_infile_applicable = true;
            local_infile_active_ = true;
            cmd.phase = RespPhase::AwaitLocalInfileResult;
            return;
        }
        if (cmd.is_fetch) {
            cmd.result_sets.push_back(PendingResultSet{1, 0, payload.size(), false});
            cmd.result_sets.back().returned_rows = 1;
            cmd.phase = RespPhase::FetchRows;
            return;
        }
        std::size_t offset = 0;
        std::uint64_t ncols = 0;
        if (!parse_lenenc(payload, offset, ncols) || ncols == 0 ||
            ncols > 4096) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PendingResultSet rs;
        rs.resultset_index =
            static_cast<std::uint32_t>(cmd.result_sets.size() + 1);
        rs.result_bytes = payload.size();
        cmd.result_sets.push_back(rs);
        cmd.columns_remaining = static_cast<std::uint32_t>(ncols);
        cmd.phase = RespPhase::Columns;
        return;
    }
    case RespPhase::Columns: {
        if (payload.empty()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (cmd.columns_remaining == 0) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        --cmd.columns_remaining;
        if (!cmd.result_sets.empty()) {
            cmd.result_sets.back().result_bytes += payload.size();
        }
        if (cmd.columns_remaining == 0) {
            cmd.phase = client_deprecate_eof_ ? RespPhase::Rows
                                              : RespPhase::ColumnEof;
        }
        return;
    }
    case RespPhase::ColumnEof: {
        if (!is_eof_packet(payload)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::uint16_t status = 0;
        if (payload.size() >= 5) {
            status = le16(
                reinterpret_cast<const std::uint8_t*>(payload.data() + 3));
            cmd.in_transaction_known = true;
            cmd.in_transaction = (status & SERVER_STATUS_IN_TRANS) != 0;
            in_transaction_known_ = true;
            in_transaction_ = cmd.in_transaction;
        }
        if (!cmd.result_sets.empty()) {
            cmd.result_sets.back().result_bytes += payload.size();
        }
        cmd.phase = RespPhase::Rows;
        return;
    }
    case RespPhase::Rows:
    case RespPhase::FetchRows: {
        const auto b0 = static_cast<unsigned char>(payload[0]);
        if (b0 == 0xff) {
            handle_error_packet(payload, &cmd, false);
            if (malformed_) {
                return;
            }
            defer_current_error();
            return;
        }
        if (is_eof_packet(payload) ||
            (client_deprecate_eof_ && b0 == 0x00)) {
            std::uint16_t status = 0;
            if (is_eof_packet(payload)) {
                if (payload.size() >= 5) {
                    status = le16(reinterpret_cast<const std::uint8_t*>(
                        payload.data() + 3));
                }
            } else {
                std::uint64_t affected = 0;
                if (!parse_ok_body(payload, 1, client_protocol_41_, affected,
                                   status)) {
                    { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                    return;
                }
            }
            cmd.in_transaction_known = true;
            cmd.in_transaction = (status & SERVER_STATUS_IN_TRANS) != 0;
            in_transaction_known_ = true;
            in_transaction_ = cmd.in_transaction;
            if (!cmd.result_sets.empty()) {
                cmd.result_sets.back().result_bytes += payload.size();
                cmd.result_sets.back().terminated = true;
            }
            const bool more = (status & SERVER_MORE_RESULTS_EXISTS) != 0;
            if (more && pending_.size() > 1) {
                finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                pending_.pop_front();
            } else if (more) {
                cmd.phase = RespPhase::AwaitFirst;
            } else {
                finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
                pending_.pop_front();
            }
            return;
        }
        if (cmd.result_sets.empty()) {
            PendingResultSet rs;
            rs.resultset_index = 1;
            cmd.result_sets.push_back(rs);
        }
        cmd.result_sets.back().returned_rows++;
        cmd.result_sets.back().result_bytes += payload.size();
        return;
    }
    }
}

void Decoder::defer_current_error() {
    flush_deferred_error();
    if (!pending_.empty()) {
        deferred_error_cmd_ = std::move(pending_.front());
        pending_.pop_front();
    }
}

void Decoder::flush_deferred_error() {
    if (!deferred_error_cmd_.has_value()) {
        return;
    }
    PendingCommand cmd = std::move(*deferred_error_cmd_);
    deferred_error_cmd_.reset();
    out_.push_back(build_statement_observation(cmd, false, ReasonCode::kObjectMissing, false));
    for (const auto& rs : cmd.result_sets) {
        out_.push_back(build_result_set_observation(cmd, rs, false, ReasonCode::kObjectMissing, false));
    }
}

void Decoder::flush_leading_no_response() {
    if (deferred_error_cmd_.has_value()) {
        return;
    }
    while (!pending_.empty() && pending_.front().no_response) {
        finalize_command(std::move(pending_.front()), false,
                         ReasonCode::kObjectMissing, false);
        pending_.pop_front();
    }
}

void Decoder::handle_auth_packet(const std::string& payload) {
    if (payload.empty()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const auto b0 = static_cast<unsigned char>(payload[0]);
    const bool change_user = !pending_.empty() && pending_.front().is_change_user;
    if (b0 == 0x00) {
        std::uint64_t affected = 0;
        std::uint16_t status = 0;
        if (!parse_ok_body(payload, 1, client_protocol_41_, affected, status)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        in_transaction_known_ = true;
        in_transaction_ = (status & SERVER_STATUS_IN_TRANS) != 0;
        auth_result_known_ = true;
        auth_success_ = true;
        auth_ok_seen_ = true;
        auth_phase_active_ = false;
        if (change_user) {
            PendingCommand& cmd = pending_.front();
            // COM_CHANGE_USER always replaces the identity: an empty user name
            // means anonymous and an empty database name means no default
            // schema.  Keeping the previous value would attribute later
            // statements to the old user/schema.
            username_ = cmd.pending_username;
            username_present_ = !username_.empty();
            if (cmd.has_schema) {
                schema_ = cmd.pending_schema;
                schema_present_ = !schema_.empty();
            }
            if (cmd.pending_plugin_present) {
                auth_plugin_ = cmd.pending_auth_plugin;
                auth_plugin_present_ = true;
            }
            if (cmd.pending_charset_present) {
                text_charset_ = cmd.pending_charset;
            }
            cmd.affected_rows_present = true;
            cmd.affected_rows = affected;
            cmd.in_transaction_known = true;
            cmd.in_transaction = (status & SERVER_STATUS_IN_TRANS) != 0;
            if (cmd.result_sets.empty()) {
                PendingResultSet rs;
                rs.resultset_index = 1;
                rs.affected_rows_present = true;
                rs.affected_rows = affected;
                cmd.result_sets.push_back(rs);
            }
            finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
            pending_.pop_front();
        }
        return;
    }
    if (b0 == 0xff) {
        std::uint32_t err = 0;
        std::string sqlstate;
        bool bad_sqlstate = false;
        if (!parse_err_body(payload, err, sqlstate, bad_sqlstate)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        any_error_ = true;
        auto block = make_mysql_error_block(err, sqlstate, bad_sqlstate, "auth");
        session_error_blocks_.push_back(block);
        auth_result_known_ = true;
        auth_success_ = false;
        // A failed COM_CHANGE_USER leaves the old authenticated session
        // usable; a failed initial login remains in auth phase so repeated
        // auth errors still merge as auth evidence.
        if (change_user) auth_phase_active_ = false;
        const bool auth_failure =
            err == 1045 || sqlstate.rfind("28", 0) == 0;
        if (auth_failure) auth_failed_seen_ = true;
        if (change_user) {
            PendingCommand& cmd = pending_.front();
            cmd.error = true;
            cmd.err_errno.Observe(std::to_string(err));
            cmd.err_sqlstate.Observe(
                bad_sqlstate ? "M:" : (sqlstate.empty() ? "A:" : "V:" + sqlstate));
            cmd.err_phase.Observe("auth");
            finalize_command(std::move(pending_.front()), false, ReasonCode::kObjectMissing, false);
            pending_.pop_front();
        }
        return;
    }
    if (b0 == 0xfe) {
        if (payload.size() == 1) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::size_t offset = 1;
        std::string plugin;
        if (!read_cstring(payload, offset, plugin)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (!plugin.empty()) {
            auth_plugin_ = TruncateUtf8Codepoints(plugin, 128);
            auth_plugin_present_ = true;
            if (change_user) {
                pending_.front().pending_auth_plugin = auth_plugin_;
                pending_.front().pending_plugin_present = true;
            }
        }
        // auth switch data discarded
        return;
    }
    if (b0 == 0x01) {
        // AuthMoreData (e.g. caching_sha2 fast-auth material) discarded.
        return;
    }
    { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
}

void Decoder::handle_error_packet(const std::string& payload,
                                  PendingCommand* cmd, bool auth_phase) {
    std::uint32_t err = 0;
    std::string sqlstate;
    bool bad_sqlstate = false;
    if (!parse_err_body(payload, err, sqlstate, bad_sqlstate)) {
        malformed_ = true;
        client_buf_.clear();
        server_buf_.clear();
        return;
    }
    const std::string phase = auth_phase ? "auth" : "statement";
    any_error_ = true;
    auto block = make_mysql_error_block(err, sqlstate, bad_sqlstate, phase);
    session_error_blocks_.push_back(block);
    if (cmd != nullptr) {
        cmd->error = true;
        cmd->err_errno.Observe(std::to_string(err));
        cmd->err_sqlstate.Observe(
            bad_sqlstate ? "M:" : (sqlstate.empty() ? "A:" : "V:" + sqlstate));
        cmd->err_phase.Observe(phase);
    }
    if (auth_phase && (err == 1045 || sqlstate.rfind("28", 0) == 0)) {
        auth_failed_seen_ = true;
    }
}

void Decoder::handle_ok_packet(const std::string& /*payload*/,
                               PendingCommand* /*cmd*/, bool /*auth_phase*/,
                               bool /*after_resultset*/) {}

void Decoder::finalize_command(PendingCommand&& cmd, bool truncated,
                               ReasonCode trunc_reason, bool has_trunc_reason) {
    out_.push_back(build_statement_observation(cmd, truncated, trunc_reason,
                                               has_trunc_reason));
    for (const auto& rs : cmd.result_sets) {
        out_.push_back(build_result_set_observation(
            cmd, rs, truncated, trunc_reason, has_trunc_reason));
    }
}

void Decoder::emit_aborted_unknown(const std::string& /*name*/,
                                   bool /*unknown*/) {}

Observation Decoder::build_session_observation(std::int64_t ts) const {
    Observation obs;
    obs.protocol = Protocol::kMysql;
    obs.record_kind = RecordKind::kSession;
    obs.capture_ts_ns = ts > 0 ? static_cast<std::uint64_t>(ts)
                               : static_cast<std::uint64_t>(last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.analyzer_component = "xbits/db/mysql";
    obs.analyzer_version = "0.1.0";

    const auto faults = active_fault_reasons();
    const bool fault_flag = !faults.empty();
    const ReasonCode fault = fault_flag ? faults.front()
                                        : ReasonCode::kAnalyzerRecordMissing;
    const auto snap = tls_.Snapshot();
    const bool enc_established =
        tls_mode_ && snap.tls_negotiated && !snap.renegotiating;
    const bool clean_encrypted =
        enc_established && snap.encrypted && !fault_flag;
    obs.visibility = clean_encrypted ? Visibility::kEncrypted : Visibility::kClear;

    static const char* const kSessionOutputFields[] = {
        "mysql.server_version",
        "mysql.capability_flags",
        "mysql.ssl_requested",
        "mysql.auth_plugin",
        "mysql.username",
        "mysql.schema",
        "mysql.connection_outcome",
        "mysql.ssl_negotiated",
        "mysql.auth_success",
        "mysql.connection_id",
        "mysql.errno",
        "mysql.sqlstate",
        "mysql.error_phase",
        "mysql.in_transaction",
    };

    if (enc_established) {
        if (server_version_present_) {
            put(obs, "mysql.server_version", present_string(server_version_));
        } else if (server_version_empty_) {
            // The greeting was fully witnessed before TLS was negotiated and it
            // carried server_version with an empty value: the value is known to
            // be empty, so encryption cannot have erased it.  Structurally
            // absent, never R_ENCRYPTED_CONTENT.
            put(obs, "mysql.server_version", absent_field());
        } else {
            put(obs, "mysql.server_version",
                not_observed_field(ReasonCode::kEncryptedContent));
        }
        if (capability_present_) {
            put(obs, "mysql.capability_flags",
                present_string(format_hex_u64(capability_flags_)));
        } else {
            put(obs, "mysql.capability_flags",
                not_observed_field(ReasonCode::kEncryptedContent));
        }
        if (ssl_requested_known_ && ssl_requested_) {
            put(obs, "mysql.ssl_requested", present_bool(true));
        } else if (ssl_requested_known_) {
            put(obs, "mysql.ssl_requested", present_bool(false));
        } else {
            put(obs, "mysql.ssl_requested",
                not_observed_field(ReasonCode::kEncryptedContent));
        }
        put(obs, "mysql.ssl_negotiated", present_bool(true));
        put(obs, "mysql.connection_outcome",
            present_string(fault_flag ? "incomplete" : "encrypted"));
        for (const char* name : kSessionOutputFields) {
            const std::string field(name);
            if (field == "mysql.server_version" ||
                field == "mysql.capability_flags" ||
                field == "mysql.ssl_requested" ||
                field == "mysql.ssl_negotiated" ||
                field == "mysql.connection_outcome") {
                continue;
            }
            put(obs, field, not_observed_field(ReasonCode::kEncryptedContent));
        }        add_reason(obs, ReasonCode::kEncryptedContent);
        for (const auto reason : faults) add_reason(obs, reason);
        return obs;
    }

    auto unobserved = [&](const char* name, ReasonCode rc) {
        put(obs, name, not_observed_field(rc));
    };
    auto set_absent_local = [&](const char* name) { put(obs, name, absent_field()); };

    if (server_version_present_) {
        put(obs, "mysql.server_version", present_string(server_version_));
    } else if (server_version_empty_) {
        // The greeting carried the field with an empty value: absent, not an
        // analyzer record that never arrived.
        set_absent_local("mysql.server_version");
    } else if (fault_flag) {
        unobserved("mysql.server_version", fault);
    } else {
        unobserved("mysql.server_version", ReasonCode::kAnalyzerRecordMissing);
    }
    if (capability_present_) {
        put(obs, "mysql.capability_flags",
            present_string(format_hex_u64(capability_flags_)));
    } else if (fault_flag) {
        unobserved("mysql.capability_flags", fault);
    } else {
        unobserved("mysql.capability_flags", ReasonCode::kAnalyzerRecordMissing);
    }
    if (ssl_requested_known_) {
        put(obs, "mysql.ssl_requested", present_bool(ssl_requested_));
    } else if (fault_flag) {
        unobserved("mysql.ssl_requested", fault);
    } else {
        unobserved("mysql.ssl_requested", ReasonCode::kAnalyzerRecordMissing);
    }

    if (auth_plugin_present_) {
        put(obs, "mysql.auth_plugin", present_string(auth_plugin_));
    } else if ((handshake_response_seen_ && auth_result_known_) || fault_flag) {
        if (fault_flag) unobserved("mysql.auth_plugin", fault);
        else set_absent_local("mysql.auth_plugin");
    } else if (handshake_response_seen_) {
        set_absent_local("mysql.auth_plugin");
    } else {
        unobserved("mysql.auth_plugin", ReasonCode::kAnalyzerRecordMissing);
    }
    if (username_present_) {
        put(obs, "mysql.username", present_string(username_));
    } else if (handshake_response_seen_ && auth_result_known_) {
        set_absent_local("mysql.username");
    } else if (fault_flag) {
        unobserved("mysql.username", fault);
    } else if (handshake_response_seen_) {
        set_absent_local("mysql.username");
    } else {
        unobserved("mysql.username", ReasonCode::kAnalyzerRecordMissing);
    }
    if (schema_present_) {
        put(obs, "mysql.schema", present_string(schema_));
    } else if (handshake_response_seen_ && auth_result_known_) {
        set_absent_local("mysql.schema");
    } else if (fault_flag) {
        unobserved("mysql.schema", fault);
    } else if (handshake_response_seen_) {
        set_absent_local("mysql.schema");
    } else {
        unobserved("mysql.schema", ReasonCode::kAnalyzerRecordMissing);
    }

    if (tls_mode_ && !ssl_negotiated_known_) {
        unobserved("mysql.ssl_negotiated", fault_flag ? fault
                    : ReasonCode::kReassemblyIncomplete);
    } else if (ssl_negotiated_known_ && ssl_negotiated_ && !fault_flag) {
        put(obs, "mysql.ssl_negotiated", present_bool(true));
    } else if (fault_flag) {
        unobserved("mysql.ssl_negotiated", fault);
    } else if (ssl_requested_known_ && !ssl_requested_ &&
               handshake_response_seen_) {
        put(obs, "mysql.ssl_negotiated", present_bool(false));
    } else if (handshake_response_seen_) {
        unobserved("mysql.ssl_negotiated", ReasonCode::kAnalyzerRecordMissing);
    } else {
        unobserved("mysql.ssl_negotiated", ReasonCode::kAnalyzerRecordMissing);
    }

    if (auth_result_known_) {
        put(obs, "mysql.auth_success", present_bool(auth_success_));
    } else if (fault_flag) {
        unobserved("mysql.auth_success", fault);
    } else {
        unobserved("mysql.auth_success", ReasonCode::kAnalyzerRecordMissing);
    }
    if (connection_id_present_) {
        put(obs, "mysql.connection_id", present_uint(connection_id_));
    } else if (fault_flag) {
        unobserved("mysql.connection_id", fault);
    } else {
        unobserved("mysql.connection_id", ReasonCode::kAnalyzerRecordMissing);
    }

    if (fault_flag) {
        put(obs, "mysql.connection_outcome", present_string("incomplete"));
    } else if (auth_failed_seen_) {
        put(obs, "mysql.connection_outcome", present_string("auth_failed"));
    } else if (any_error_ || protocol_error_seen_ || !auth_success_) {
        if (auth_result_known_ && !auth_success_ && !auth_failed_seen_) {
            put(obs, "mysql.connection_outcome", present_string("error"));
        } else if (any_error_) {
            put(obs, "mysql.connection_outcome", present_string("error"));
        } else if (auth_ok_seen_) {
            put(obs, "mysql.connection_outcome", present_string("ok"));
        } else {
            unobserved("mysql.connection_outcome",
                       ReasonCode::kAnalyzerRecordMissing);
        }
    } else if (auth_ok_seen_) {
        put(obs, "mysql.connection_outcome", present_string("ok"));
    } else {
        unobserved("mysql.connection_outcome",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (!session_error_blocks_.empty()) {
        const std::string_view names[] = {
            "mysql.errno", "mysql.sqlstate", "mysql.error_phase"};
        auto merged = MergeMultiErrorFields(names, session_error_blocks_);
        for (auto& cell : merged) {
            if (cell.canonical_name == "mysql.error_phase" &&
                cell.state == FieldState::kPresent &&
                std::holds_alternative<std::string>(*cell.value)) {
                const auto& phase = std::get<std::string>(*cell.value);
                if (phase != "auth" && phase != "protocol") {
                    cell = FieldCell::Absent("mysql.error_phase",
                                             WitnessType::kDerivedProtocolState);
                }
            }
            put(obs, cell.canonical_name, cell);
        }
    } else if (protocol_fault_) {
        put(obs, "mysql.errno", absent_field());
        put(obs, "mysql.sqlstate", absent_field());
        put(obs, "mysql.error_phase", present_string("protocol"));
    } else if (fault_flag) {
        unobserved("mysql.errno", fault);
        unobserved("mysql.sqlstate", fault);
        unobserved("mysql.error_phase", fault);
    } else {
        set_absent_local("mysql.errno");
        set_absent_local("mysql.sqlstate");
        set_absent_local("mysql.error_phase");
    }
    if (in_transaction_known_) {
        put(obs, "mysql.in_transaction", present_bool(in_transaction_));
    } else if (fault_flag) {
        unobserved("mysql.in_transaction", fault);
    } else if (auth_result_known_) {
        set_absent_local("mysql.in_transaction");
    } else {
        unobserved("mysql.in_transaction", ReasonCode::kAnalyzerRecordMissing);
    }

    if (fault_flag) {
        for (const char* name : kSessionOutputFields) {
            if (!has_field(obs, name)) unobserved(name, fault);
        }    }
    if (protocol_fault_) add_reason(obs, ReasonCode::kFieldDecodeUnsupported);
    for (const auto reason : faults) add_reason(obs, reason);
    return obs;
}

Observation Decoder::build_statement_observation(PendingCommand& cmd,
                                                 bool truncated,
                                                 ReasonCode trunc_reason,
                                                 bool has_trunc_reason) const {
    Observation obs;
    obs.protocol = Protocol::kMysql;
    obs.record_kind = RecordKind::kStatement;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.statement_index = cmd.statement_index;
    obs.analyzer_component = "xbits/db/mysql";
    obs.analyzer_version = "0.1.0";

    put(obs, "mysql.statement_index", present_uint(cmd.statement_index));

    if (cmd.command_unknown) {
        put(obs, "mysql.command",
            not_observed_field(ReasonCode::kFieldEnumUnknown));
    } else if (!cmd.command_name.empty()) {
        put(obs, "mysql.command", present_string(cmd.command_name));
    } else if (truncated && has_trunc_reason) {
        put(obs, "mysql.command", not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.command", absent_field());
    }

    if (cmd.stmt_id_present) {
        put(obs, "mysql.stmt_id", present_uint(cmd.stmt_id));
    } else if (truncated && has_trunc_reason) {
        put(obs, "mysql.stmt_id", not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.stmt_id", absent_field());
    }

    if (truncated && has_trunc_reason) {
        put(obs, "mysql.sql_template", not_observed_field(trunc_reason));
        put(obs, "mysql.sql_sha256", not_observed_field(trunc_reason));
    } else if (cmd.sql_command) {
        if (cmd.sql_ok) {
            put(obs, "mysql.sql_template", present_string(cmd.sql_template));
            put(obs, "mysql.sql_sha256", present_string(cmd.sql_sha256));
        } else {
            put(obs, "mysql.sql_template",
                not_observed_field(cmd.sql_missing_reason));
            put(obs, "mysql.sql_sha256",
                not_observed_field(cmd.sql_missing_reason));
        }
    } else {
        put(obs, "mysql.sql_template", not_applicable_field());
        put(obs, "mysql.sql_sha256", not_applicable_field());
    }
    put(obs, "mysql.raw_sql_ref", not_applicable_field());

    if (cmd.error) {
        put(obs, "mysql.errno", mysql_errno_cell(cmd.err_errno));
        put(obs, "mysql.sqlstate", mysql_sqlstate_cell(cmd.err_sqlstate));
        auto phase_cell = mysql_phase_cell(cmd.err_phase);
        if (phase_cell.state == FieldState::kPresent &&
            std::holds_alternative<std::string>(*phase_cell.value) &&
            std::get<std::string>(*phase_cell.value) == "auth") {
            phase_cell = FieldCell::Absent("mysql.error_phase",
                                           WitnessType::kDerivedProtocolState);
        }
        put(obs, "mysql.error_phase", phase_cell);
    } else if (cmd.protocol_fault) {
        put(obs, "mysql.errno", absent_field());
        put(obs, "mysql.sqlstate", absent_field());
        put(obs, "mysql.error_phase", present_string("protocol"));
    } else if (truncated && has_trunc_reason) {
        put(obs, "mysql.errno", not_observed_field(trunc_reason));
        put(obs, "mysql.sqlstate", not_observed_field(trunc_reason));
        put(obs, "mysql.error_phase", not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.errno", absent_field());
        put(obs, "mysql.sqlstate", absent_field());
        put(obs, "mysql.error_phase", absent_field());
    }

    if (cmd.local_infile_applicable) {
        if (truncated && !cmd.local_infile_seen && has_trunc_reason) {
            put(obs, "mysql.local_infile_requested",
                not_observed_field(trunc_reason));
        } else if (cmd.local_infile_seen) {
            put(obs, "mysql.local_infile_requested", present_bool(true));
        } else if (cmd.error) {
            put(obs, "mysql.local_infile_requested",
                not_observed_field(ReasonCode::kAnalyzerRecordMissing));
        } else {
            put(obs, "mysql.local_infile_requested", absent_field());
        }
    } else if (truncated && has_trunc_reason) {
        put(obs, "mysql.local_infile_requested",
            not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.local_infile_requested", not_applicable_field());
    }

    if (truncated && has_trunc_reason) {
        put(obs, "mysql.sql_class", not_observed_field(trunc_reason));
    } else {
        // A real SQL parser is required to classify statements; until then
        // fail closed for every command instead of using keyword heuristics.
        put(obs, "mysql.sql_class",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
    }

    if (has_trunc_reason) add_reason(obs, trunc_reason);
    if (cmd.protocol_fault) add_reason(obs, ReasonCode::kFieldDecodeUnsupported);
    return obs;
}

Observation Decoder::build_result_set_observation(
    const PendingCommand& cmd, const PendingResultSet& rs, bool truncated,
    ReasonCode trunc_reason, bool has_trunc_reason) const {
    Observation obs;
    obs.protocol = Protocol::kMysql;
    obs.record_kind = RecordKind::kResultSet;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.statement_index = cmd.statement_index;
    obs.resultset_index = rs.resultset_index;
    obs.analyzer_component = "xbits/db/mysql";
    obs.analyzer_version = "0.1.0";

    put(obs, "mysql.statement_index", present_uint(cmd.statement_index));
    put(obs, "mysql.resultset_index", present_uint(rs.resultset_index));
    if (rs.affected_rows_present) {
        if (truncated && has_trunc_reason) {
            put(obs, "mysql.affected_rows",
                not_observed_field(trunc_reason));
        } else {
            put(obs, "mysql.affected_rows",
                present_uint(rs.affected_rows));
        }
    } else if (truncated && has_trunc_reason) {
        put(obs, "mysql.affected_rows", not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.affected_rows", absent_field());
    }
    if (rs.affected_rows_present) {
        put(obs, "mysql.returned_rows", absent_field());
        put(obs, "mysql.result_bytes", absent_field());
    } else if (!truncated) {
        put(obs, "mysql.returned_rows", present_uint(rs.returned_rows));
        put(obs, "mysql.result_bytes", present_uint(rs.result_bytes));
    } else if (has_trunc_reason) {
        put(obs, "mysql.returned_rows", not_observed_field(trunc_reason));
        put(obs, "mysql.result_bytes", not_observed_field(trunc_reason));
    } else {
        put(obs, "mysql.returned_rows", absent_field());
        put(obs, "mysql.result_bytes", absent_field());
    }
    if (has_trunc_reason) add_reason(obs, trunc_reason);
    return obs;
}

} // namespace xbits::db::mysql

namespace xbits::db::mysql {
namespace {
struct DecoderRegistrar {
    DecoderRegistrar() {
        DecoderRegistry::Instance().Register(
            Protocol::kMysql,
            std::string(AnalyzerComponent(Protocol::kMysql)),
            [] { return std::make_unique<Decoder>(); });
    }
};
const DecoderRegistrar kDecoderRegistrar;
} // namespace
} // namespace xbits::db::mysql
