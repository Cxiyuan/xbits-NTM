#include "Decoder.h"
#include "analyzer/registry.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <stdexcept>

#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/sha256.h"
#include "common/unicode.h"

namespace xbits::db::postgresql {

namespace {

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
FieldCell sqlstate_cell_from_obs(const std::string& name,
                                 const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent(name);
    if (obs.conflict()) {
        return FieldCell::NotObserved(name, ReasonCode::kFieldDecodeUnsupported);
    }
    const std::string& key = *obs.value();
    if (key == "M:") {
        return FieldCell::NotObserved(name, ReasonCode::kMalformedRecord);
    }
    if (key == "A:") return FieldCell::Absent(name);
    return FieldCell::PresentString(name, key.substr(2), WitnessType::kWireField);
}
FieldCell phase_cell_from_obs(const std::string& name,
                              const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent(name);
    if (obs.conflict()) {
        return FieldCell::NotObserved(name, ReasonCode::kFieldDecodeUnsupported);
    }
    return FieldCell::PresentString(name, *obs.value(),
                                    WitnessType::kDerivedProtocolState);
}
FieldCell sha_cell_from_obs(const std::string& name,
                            const MultiObservation<std::string>& obs) {
    if (!obs.seen()) return FieldCell::Absent(name);
    if (obs.conflict()) {
        return FieldCell::NotObserved(name, ReasonCode::kFieldDecodeUnsupported);
    }
    const std::string& key = *obs.value();
    if (key == "A:") return FieldCell::Absent(name);
    return FieldCell::PresentString(name, key.substr(2), WitnessType::kHashOnly,
                                    std::nullopt, "error-message-v1");
}

bool has_field(const Observation& obs, const std::string& name) {
    for (const auto& cell : obs.fields) {
        if (cell.canonical_name == name) return true;
    }
    return false;
}
bool is_utf8_encoding_name(const std::string& value) {
    std::string upper;
    upper.reserve(value.size());
    for (unsigned char c : value) {
        upper.push_back(static_cast<char>(std::toupper(c)));
    }
    return upper == "UTF8" || upper == "UNICODE" || upper == "UTF-8";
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

std::optional<std::string> transaction_command_tag(const std::string& sql) {
    const std::string trimmed = trim_ascii(sql);
    if (trimmed.empty()) return std::nullopt;
    std::size_t end = 0;
    while (end < trimmed.size() && trimmed[end] != ' ' &&
           trimmed[end] != '\t' && trimmed[end] != '\n' &&
           trimmed[end] != '\r') {
        ++end;
    }
    std::string word = trimmed.substr(0, end);
    for (char& c : word) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    if (word == "BEGIN" || word == "COMMIT" || word == "ROLLBACK" ||
        word == "START") {
        return word;
    }
    return std::nullopt;
}

std::string command_tag_from_payload(const std::string& payload) {
    const std::size_t nul = payload.find('\0');
    const std::string tag = payload.substr(0, nul);
    const std::size_t end = tag.find(' ');
    return end == std::string::npos ? tag : tag.substr(0, end);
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

constexpr const char* kProtocol = "postgresql";
constexpr const char* kAnalyzerComponent = "xbits/db/postgresql";
constexpr const char* kAnalyzerVersion = "0.1.0";
constexpr std::size_t kMaxFrameBytes = 64u * 1024u * 1024u;

std::uint16_t be16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) |
                                      static_cast<std::uint16_t>(p[1]));
}

std::uint32_t be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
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

bool is_sqlstate_valid(const std::string& value) {
    if (value.size() != 5) {
        return false;
    }
    for (char c : value) {
        const bool upper = c >= 'A' && c <= 'Z';
        const bool digit = c >= '0' && c <= '9';
        if (!upper && !digit) {
            return false;
        }
    }
    return true;
}

bool is_known_frontend_type(char c) {
    switch (c) {
    case 'Q':
    case 'P':
    case 'B':
    case 'D':
    case 'E':
    case 'C':
    case 'H':
    case 'S':
    case 'X':
    case 'p':
    case 'd':
    case 'c':
    case 'f':
    case 'F':
        return true;
    default:
        return false;
    }
}

bool is_known_backend_type(char c) {
    switch (c) {
    case 'R':
    case 'S':
    case 'K':
    case 'Z':
    case 'E':
    case 'N':
    case 'T':
    case 'D':
    case 'C':
    case '1':
    case '2':
    case '3':
    case 't':
    case 'n':
    case 'G':
    case 'H':
    case 'W':
    case 'd':
    case 'c':
    case 'f':
    case 'I':
    case 'A':
    case 's':
    case 'v':
        return true;
    default:
        return false;
    }
}

bool starts_tls_record(const std::vector<std::uint8_t>& buf) {
    // Do not trust a 3-byte prefix as encryption evidence (B2); this only
    // detects the attempt so the TLS record tracker can validate framing and
    // handshake state or fail closed as a fault.
    return buf.size() >= 2 && buf[0] == 0x16 && buf[1] == 0x03;
}

} // namespace

Decoder::Decoder() = default;

std::string_view Decoder::protocol_name() const noexcept {
    return "postgresql";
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

bool Decoder::has_fault() const noexcept {
    return capture_loss_ || truncated_ || tls_reassembly_ || malformed_ || protocol_fault_;
}

std::optional<ReasonCode> Decoder::primary_fault_reason() const {
    const auto reasons = active_fault_reasons();
    if (reasons.empty()) return std::nullopt;
    return reasons.front();
}

void Decoder::sanitize_text_fields(Observation& obs) {
    const ReasonCode reason = text_charset_unsupported_
                                  ? ReasonCode::kFieldDecodeUnsupported
                                  : ReasonCode::kMalformedRecord;
    bool changed = false;
    for (auto& cell : obs.fields) {
        if (cell.state != FieldState::kPresent || !cell.value.has_value()) continue;
        const auto* text = std::get_if<std::string>(&*cell.value);
        if (text == nullptr) continue;
        if (!text_charset_unsupported_ && IsValidUtf8(*text)) continue;
        cell.state = FieldState::kNotObserved;
        cell.value.reset();
        cell.reason_code = reason;
        cell.normalization_version.reset();
        changed = true;
    }
    if (!changed) return;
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
    if (finished_ || capture_loss_) {
        return;
    }
    capture_loss_ = true;
    // Any response already queued belongs to a request whose capture is no
    // longer trustworthy.  Discard the rest of its response batch instead of
    // binding it to a later request.
    gap_response_active_ = !orphan_server_frames_.empty();
    orphan_server_frames_.clear();
    if (capture_ts_ns != 0) {
        last_ts_ns_ = static_cast<std::int64_t>(capture_ts_ns);
    }
    if (tls_mode_) {
        tls_.NotifyCaptureLoss(capture_ts_ns);
    }
}

void Decoder::NotifyMalformed(std::uint64_t capture_ts_ns) {
    if (finished_ || malformed_) {
        return;
    }
    malformed_ = true;
    gap_response_active_ = false;
    orphan_server_frames_.clear();
    if (capture_ts_ns != 0) {
        last_ts_ns_ = static_cast<std::int64_t>(capture_ts_ns);
    }
    if (tls_mode_) {
        tls_.NotifyMalformed(capture_ts_ns);
    }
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
        ssl_accepted_wait_tls_ = false;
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

std::vector<Observation> Decoder::feed_local(Direction direction,
                                             const std::uint8_t* data, std::size_t len,
                                             std::int64_t capture_ts_ns) {
    if (finished_ || data == nullptr || len == 0) {
        return {};
    }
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
    if (finished_) {
        return {};
    }
    finished_ = true;
    if (capture_ts_ns != 0) {
        last_ts_ns_ = capture_ts_ns;
    }
    if (last_ts_ns_ == 0) {
        last_ts_ns_ = 1;
    }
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

    if (!client_buf_.empty() || !server_buf_.empty() ||
        ssl_reply_pending_ || ssl_accepted_wait_tls_ || !pending_.empty()) {
        truncated_ = true;
    }
    if (tls_reassembly_) {
        truncated_ = true;
    }

    const auto faults = active_fault_reasons();
    const ReasonCode primary = faults.empty()
                                   ? ReasonCode::kReassemblyIncomplete
                                   : faults.front();

    std::vector<Observation> out;
    if (malformed_) {
        if (!completed_.empty()) {
            auto flushed = flush_completed(false, ReasonCode::kObjectMissing, false);
            out.insert(out.end(), flushed.begin(), flushed.end());
        }
        const ReasonCode reason_code = faults.empty()
                                           ? ReasonCode::kMalformedRecord
                                           : faults.front();
        while (!pending_.empty()) {
            PendingStatement stmt = pending_.front();
            pending_.pop_front();
            out.push_back(build_statement_observation(stmt, true, reason_code, true));
            for (const auto& rs : stmt.result_sets) {
                out.push_back(build_result_set_observation(
                    stmt, rs, true, reason_code, true));
            }
        }
        out.push_back(build_session_observation(last_ts_ns_));
        return out;
    }

    const bool tls_ev = tls_mode_ && tls_.Snapshot().tls_negotiated;
    if (truncated_ && !capture_loss_ && startup_done_ && !tls_ev &&
        !client_buf_.empty()) {
        const char type = static_cast<char>(client_buf_[0]);
        if (type == 'Q' || type == 'E') {
            PendingStatement stmt;
            stmt.statement_index = ++statement_index_next_;
            stmt.extended = type == 'E';
            stmt.sql_ok = false;
            stmt.sql_missing_reason = primary;
            out.push_back(build_statement_observation(stmt, true, primary, true));
        }
    }

    while (!pending_.empty()) {
        PendingStatement stmt = pending_.front();
        pending_.pop_front();
        out.push_back(build_statement_observation(stmt, true, primary, true));
        for (const auto& rs : stmt.result_sets) {
            out.push_back(build_result_set_observation(
                stmt, rs, true, primary, true));
        }
    }

    if (!completed_.empty()) {
        auto flushed = flush_completed(false, ReasonCode::kObjectMissing, false);
        out.insert(out.end(), flushed.begin(), flushed.end());
    }

    out.push_back(build_session_observation(last_ts_ns_));
    return out;
}

void Decoder::process_client() {
    if (malformed_ || cancelled_) {
        return;
    }
    if (tls_mode_) {
        process_tls_buffer(true);
        return;
    }
    if (ssl_accepted_wait_tls_) {
        if (client_buf_.empty()) {
            return;
        }
        tls_mode_ = true;
        process_tls_buffer(true);
        return;
    }
    if (!startup_done_) {
        if (client_buf_.empty()) {
            return;
        }
        if (starts_tls_record(client_buf_)) {
            // Direct TLS without an observed SSLRequest; validated by the TLS
            // record/handshake tracker, not by a 3-byte prefix alone.
            direct_tls_ = true;
            tls_mode_ = true;
            process_tls_buffer(true);
            return;
        }
        if (client_buf_.size() < 4) {
            return;
        }
        const std::uint32_t len = be32(client_buf_.data());
        if (len < 8 || len > kMaxFrameBytes) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (client_buf_.size() < len) {
            return;
        }
        std::string frame(reinterpret_cast<const char*>(client_buf_.data()), len);
        client_buf_.erase(client_buf_.begin(), client_buf_.begin() + len);
        handle_startup_frame(frame);
        if (ssl_reply_pending_) {
            return;
        }
        if (!startup_done_ || malformed_ || cancelled_) {
            return;
        }
    }
    while (!client_buf_.empty() && !malformed_ && !tls_mode_ &&
           !ssl_accepted_wait_tls_ && !cancelled_) {
        const char type = static_cast<char>(client_buf_[0]);
        if (client_buf_.size() < 5) {
            return;
        }
        const std::uint32_t len = be32(client_buf_.data() + 1);
        if (len < 4 || len > kMaxFrameBytes) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (client_buf_.size() < 1u + len) {
            return;
        }
        if (!is_known_frontend_type(type)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::string payload(reinterpret_cast<const char*>(client_buf_.data() + 5),
                            len - 4);
        client_buf_.erase(client_buf_.begin(),
                          client_buf_.begin() + 1u + len);
        handle_frontend_frame(type, payload, last_ts_ns_);
    }
}

void Decoder::process_server() {
    if (malformed_ || cancelled_) {
        return;
    }
    if (tls_mode_) {
        process_tls_buffer(false);
        return;
    }
    if (ssl_reply_pending_ && !startup_done_) {
        if (server_buf_.empty()) {
            return;
        }
        const std::uint8_t reply = server_buf_.front();
        if (reply != 'S' && reply != 'N') {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        server_buf_.erase(server_buf_.begin());
        ssl_reply_pending_ = false;
        ssl_requested_ = true;
        if (reply == 'S') {
            ssl_accepted_wait_tls_ = true;
            tls_mode_ = true;
            if (!server_buf_.empty()) {
                process_tls_buffer(false);
            }
            return;
        }
        ssl_negotiated_ = false;
        ssl_negotiated_known_ = true;
    }
    if (!startup_done_ || tls_mode_ || ssl_accepted_wait_tls_) {
        return;
    }
    while (!server_buf_.empty() && !malformed_ && !tls_mode_ && !cancelled_) {
        const char type = static_cast<char>(server_buf_[0]);
        if (server_buf_.size() < 5) {
            return;
        }
        const std::uint32_t len = be32(server_buf_.data() + 1);
        if (len < 4 || len > kMaxFrameBytes) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (server_buf_.size() < 1u + len) {
            return;
        }
        if (!is_known_backend_type(type)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::string payload(
            reinterpret_cast<const char*>(server_buf_.data() + 5), len - 4);
        server_buf_.erase(server_buf_.begin(),
                          server_buf_.begin() + 1u + len);
        handle_backend_frame(type, payload, last_ts_ns_);
    }
    while (!orphan_server_frames_.empty() && !pending_.empty() &&
           !malformed_ && !tls_mode_ && !cancelled_) {
        auto frame = std::move(orphan_server_frames_.front());
        orphan_server_frames_.pop_front();
        handle_backend_frame(frame.first, frame.second, last_ts_ns_);
    }
}

void Decoder::handle_startup_frame(const std::string& frame) {
    if (frame.size() < 8) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const auto* p = reinterpret_cast<const std::uint8_t*>(frame.data());
    const std::uint32_t code = be32(p + 4);
    if (code == 80877103u || code == 80877104u) {
        if (frame.size() != 8) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (code == 80877103u) {
            ssl_requested_ = true;
            ssl_reply_pending_ = true;
        } else {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    }
    if (code == 80877102u) {
        // CancelRequest carries a secret key; never store or expose it.
        cancelled_ = true;
        client_buf_.clear();
        server_buf_.clear();
        return;
    }
    const std::uint32_t major = code >> 16;
    const std::uint32_t minor = code & 0xffffu;
    if (major == 0) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    protocol_version_ = std::to_string(major) + "." + std::to_string(minor);
    protocol_version_present_ = true;
    std::size_t offset = 8;
    while (offset < frame.size()) {
        if (static_cast<std::uint8_t>(frame[offset]) == 0) {
            break;
        }
        std::string key;
        if (!read_cstring(frame, offset, key)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (key.empty()) {
            break;
        }
        std::string value;
        if (!read_cstring(frame, offset, value)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (key == "user") {
            username_ = TruncateUtf8Codepoints(value, 4096);
            username_present_ = true;
        } else if (key == "database") {
            database_ = TruncateUtf8Codepoints(value, 4096);
            database_present_ = true;
        } else if (key == "application_name") {
            application_name_ = TruncateUtf8Codepoints(value, 256);
            application_name_present_ = true;
        } else if (key == "client_encoding") {
            client_encoding_ = TruncateUtf8Codepoints(value, 4096);
            client_encoding_present_ = true;
            text_charset_unsupported_ = !is_utf8_encoding_name(value);
        }
        // All other startup parameters are discarded (never emitted).
    }
    startup_done_ = true;
}

void Decoder::handle_frontend_frame(char type, const std::string& payload,
                                    std::int64_t /*ts*/) {
    if (type == 'Q') {
        std::size_t offset = 0;
        std::string sql;
        if (!read_cstring(payload, offset, sql)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        queue_simple_query(sql);
        return;
    }
    if (type == 'P') {
        std::size_t offset = 0;
        std::string stmt_name;
        std::string query;
        if (!read_cstring(payload, offset, stmt_name) ||
            !read_cstring(payload, offset, query)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (offset + 2 > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::uint16_t nparams =
            be16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 2;
        if (offset + static_cast<std::size_t>(nparams) * 4u > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(nparams) * 4u;
        if (offset != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        PreparedStatement prep;
        const auto normalized = NormalizeSqlTemplateUtf8(query);
        if (normalized.status == AlgorithmStatus::kOk) {
            prep.ok = true;
            prep.sql_template = normalized.sql_template;
            prep.sql_sha256 = normalized.sha256;
        } else {
            prep.ok = false;
            prep.fail_reason = normalized.status == AlgorithmStatus::kDecodeUnsupported
                                   ? ReasonCode::kFieldDecodeUnsupported
                                   : ReasonCode::kMalformedRecord;
        }
        prepared_[stmt_name] = std::move(prep);
        return;
    }
    if (type == 'B') {
        std::size_t offset = 0;
        std::string portal;
        std::string stmt_name;
        if (!read_cstring(payload, offset, portal) ||
            !read_cstring(payload, offset, stmt_name)) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (offset + 2 > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::uint16_t nformats =
            be16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 2;
        if (offset + static_cast<std::size_t>(nformats) * 2u > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(nformats) * 2u;
        if (offset + 2 > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::uint16_t nparams =
            be16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 2;
        for (std::uint16_t i = 0; i < nparams; ++i) {
            if (offset + 4 > payload.size()) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            const std::int32_t vlen = static_cast<std::int32_t>(
                be32(reinterpret_cast<const std::uint8_t*>(payload.data() + offset)));
            offset += 4;
            if (vlen == -1) {
                continue;
            }
            if (vlen < 0 || offset + static_cast<std::size_t>(vlen) >
                                payload.size()) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            offset += static_cast<std::size_t>(vlen);
        }
        if (offset + 2 > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::uint16_t nresult_formats =
            be16(reinterpret_cast<const std::uint8_t*>(payload.data() + offset));
        offset += 2;
        if (offset + static_cast<std::size_t>(nresult_formats) * 2u >
            payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(nresult_formats) * 2u;
        if (offset != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        portals_[portal] = stmt_name;
        return;
    }
    if (type == 'D') {
        if (payload.size() < 2) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::size_t offset = 1;
        std::string name;
        if (!read_cstring(payload, offset, name) || offset != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    }
    if (type == 'E') {
        std::size_t offset = 0;
        std::string portal;
        if (!read_cstring(payload, offset, portal) ||
            offset + 4 != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        queue_extended_execute(portal);
        return;
    }
    if (type == 'C') {
        if (payload.size() < 2) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        std::size_t offset = 1;
        std::string name;
        if (!read_cstring(payload, offset, name) || offset != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    }
    if (type == 'H' || type == 'S') {
        if (!payload.empty()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    }
    if (type == 'X') {
        if (!payload.empty()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        }
        return;
    }
    if (type == 'p') {
        if (expect_sasl_initial_) {
            std::size_t offset = 0;
            std::string mech;
            if (!read_cstring(payload, offset, mech)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            if (mech == "SCRAM-SHA-256-PLUS") {
                auth_mechanism_ = "scram-sha-256-plus";
                auth_mechanism_present_ = true;
                auth_mechanism_unknown_ = false;
            } else if (mech == "SCRAM-SHA-256") {
                auth_mechanism_ = "scram-sha-256";
                auth_mechanism_present_ = true;
                auth_mechanism_unknown_ = false;
            } else {
                auth_mechanism_present_ = false;
                auth_mechanism_unknown_ = true;
            }
            expect_sasl_initial_ = false;
        }
        // Password/SASL/GSS payload is authentication material: discard.
        return;
    }
    if (type == 'd') {
        if (!pending_.empty()) {
            pending_.front().copy_bytes += payload.size();
            pending_.front().copy_seen = true;
            if (pending_.front().copy_direction.empty()) {
                pending_.front().copy_direction = "to_server";
            }
        }
        return;
    }
    if (type == 'c' || type == 'f') {
        copy_active_ = false;
        // CopyFail/notice text is discarded and never emitted.
        return;
    }
    if (type == 'F') {
        // Legacy FunctionCall: unsupported protocol unit; keep session healthy
        // but do not invent statement fields.
        return;
    }
}

void Decoder::queue_simple_query(const std::string& sql) {
    bool ok = true;
    std::vector<std::string> pieces = split_top_level_statements(sql, ok);
    if (!ok || pieces.empty()) {
        if (!ok) {
            PendingStatement stmt;
            stmt.statement_index = ++statement_index_next_;
            stmt.query_kind = "simple";
            stmt.sql_ok = false;
            stmt.sql_missing_reason = ReasonCode::kMalformedRecord;
            pending_.push_back(std::move(stmt));
        }
        // Empty query -> EmptyQueryResponse, no statement unit.
        return;
    }
    for (const auto& piece : pieces) {
        const std::string trimmed = trim_ascii(piece);
        if (trimmed.empty()) {
            continue;
        }
        PendingStatement stmt;
        stmt.statement_index = ++statement_index_next_;
        stmt.query_kind = "simple";
        stmt.extended = false;
        const auto normalized = NormalizeSqlTemplateUtf8(trimmed);
        if (normalized.status == AlgorithmStatus::kOk) {
            stmt.sql_ok = true;
            stmt.sql_template = normalized.sql_template;
            stmt.sql_sha256 = normalized.sha256;
        } else {
            stmt.sql_ok = false;
            stmt.sql_missing_reason =
                normalized.status == AlgorithmStatus::kDecodeUnsupported
                    ? ReasonCode::kFieldDecodeUnsupported
                    : ReasonCode::kMalformedRecord;
        }
        pending_.push_back(std::move(stmt));
    }
}

void Decoder::queue_extended_execute(const std::string& portal) {
    PendingStatement stmt;
    stmt.statement_index = ++statement_index_next_;
    stmt.query_kind = "extended";
    stmt.extended = true;
    stmt.portal_name = TruncateUtf8Codepoints(portal, 128);
    auto portal_it = portals_.find(portal);
    if (portal_it == portals_.end()) {
        stmt.sql_ok = false;
        stmt.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
    } else {
        auto prep_it = prepared_.find(portal_it->second);
        if (prep_it == prepared_.end()) {
            stmt.sql_ok = false;
            stmt.sql_missing_reason = ReasonCode::kFieldDecodeUnsupported;
        } else {
            stmt.sql_ok = prep_it->second.ok;
            stmt.sql_template = prep_it->second.sql_template;
            stmt.sql_sha256 = prep_it->second.sql_sha256;
            stmt.sql_missing_reason = prep_it->second.fail_reason;
        }
    }
    pending_.push_back(std::move(stmt));
}

void Decoder::handle_backend_frame(char type, const std::string& payload,
                                   std::int64_t /*ts*/) {
    if (gap_response_active_) {
        // A response batch from the lost capture cannot be correlated with
        // any statement index.  Drop every frame through ReadyForQuery rather
        // than allowing a later request to inherit its rows or command tag.
        if (type == 'Z') {
            gap_response_active_ = false;
        }
        return;
    }
    if (capture_loss_ && !pending_.empty()) {
        const auto expected =
            transaction_command_tag(pending_.front().sql_template);
        if (expected.has_value()) {
            // BEGIN/COMMIT/ROLLBACK/START never return rows, so only a
            // CommandComplete carrying exactly the expected command tag can
            // positively prove it belongs to the pending transaction
            // statement across the loss.  Every other response-bearing frame
            // (ErrorResponse included) may still be the tail of the lost
            // generation, so it gaps/resyncs to its own ReadyForQuery instead
            // of being bound to the new request.
            const bool response_bearing =
                type == 'T' || type == 'D' || type == 'C' || type == 'E' ||
                type == 'I' || type == 'G' || type == 'H' || type == 'W' ||
                type == 'd' || type == 'c' || type == 'f';
            if (response_bearing) {
                const bool expected_complete =
                    type == 'C' &&
                    command_tag_from_payload(payload) == *expected;
                if (!expected_complete) {
                    gap_response_active_ = true;
                    return;
                }
            }
        }
    }
    if (capture_loss_ && pending_.empty() && completed_.empty() &&
        startup_done_ && (auth_ok_seen_ || auth_result_known_) &&
        (type == 'T' || type == 'D' || type == 'C' || type == 'E' ||
         type == 'I' || type == 'G' || type == 'H' || type == 'W' ||
         type == 'd' || type == 'c' || type == 'f')) {
        gap_response_active_ = true;
        return;
    }
    if (pending_.empty() && completed_.empty() && startup_done_ &&
        (auth_ok_seen_ || auth_result_known_) &&
        (type == 'T' || type == 'D' || type == 'C' || type == 'E' ||
         type == 'I' || type == 'G' || type == 'H' || type == 'W' ||
         type == 'd' || type == 'c' || type == 'f')) {
        orphan_server_frames_.emplace_back(type, payload);
        return;
    }
    if (type == 'R') {
        handle_auth_request(payload);
        return;
    }
    if (type == 'S') {
        std::size_t offset = 0;
        std::string key;
        std::string value;
        if (!read_cstring(payload, offset, key) ||
            !read_cstring(payload, offset, value) || offset != payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (key == "server_version" && !value.empty()) {
            server_version_ = TruncateUtf8Codepoints(value, 128);
            server_version_present_ = true;
        } else if (key == "client_encoding" && !value.empty()) {
            client_encoding_ = TruncateUtf8Codepoints(value, 4096);
            client_encoding_present_ = true;
            text_charset_unsupported_ = !is_utf8_encoding_name(value);
        }
        return;
    }
    if (type == 'K' || type == 'N' || type == 'A' || type == '1' ||
        type == '2' || type == '3' || type == 't' || type == 'n' ||
        type == 'v' || type == 's') {
        // BackendKeyData (secret), NoticeResponse/NotificationResponse,
        // ParseComplete/BindComplete/CloseComplete, ParameterDescription,
        // NoData, PortalSuspended: never emit payload-derived values.
        return;
    }
    if (type == 'Z') {
        handle_ready_for_query(payload);
        return;
    }
    if (type == 'E') {
        handle_error_response(payload, !auth_ok_seen_ && !auth_result_known_);
        return;
    }
    if (type == 'T') {
        handle_row_description(payload);
        return;
    }
    if (type == 'D') {
        handle_data_row(payload);
        return;
    }
    if (type == 'C') {
        handle_command_complete(payload);
        return;
    }
    if (type == 'I') {
        if (!payload.empty()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        complete_current_statement(false);
        return;
    }
    if (type == 'G' || type == 'H' || type == 'W') {
        if (payload.size() < 3) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::uint8_t fmt = static_cast<std::uint8_t>(payload[0]);
        (void)fmt;
        const std::uint16_t ncols =
            be16(reinterpret_cast<const std::uint8_t*>(payload.data() + 1));
        if (payload.size() != 3u + static_cast<std::size_t>(ncols) * 2u) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        copy_active_ = true;
        copy_any_seen_ = true;
        const std::string direction = type == 'G' ? "to_server" : "to_client";
        copy_direction_ = direction;
        if (!pending_.empty()) {
            pending_.front().copy_seen = true;
            pending_.front().copy_direction = direction;
        }
        return;
    }
    if (type == 'd') {
        copy_active_ = true;
        copy_any_seen_ = true;
        if (!pending_.empty()) {
            pending_.front().copy_seen = true;
            pending_.front().copy_bytes += payload.size();
            if (pending_.front().copy_direction.empty()) {
                pending_.front().copy_direction =
                    copy_direction_.empty() ? "to_client" : copy_direction_;
            }
        }
        return;
    }
    if (type == 'c') {
        copy_active_ = false;
        return;
    }
    if (type == 'f') {
        copy_active_ = false;
        return;
    }
}

void Decoder::handle_auth_request(const std::string& payload) {
    if (payload.size() < 4) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const std::uint32_t code =
        be32(reinterpret_cast<const std::uint8_t*>(payload.data()));
    auto set_mech = [this](const char* mech) {
        auth_mechanism_ = mech;
        auth_mechanism_present_ = true;
        auth_mechanism_unknown_ = false;
    };
    switch (code) {
    case 0:
        auth_ok_seen_ = true;
        auth_result_known_ = true;
        auth_success_ = true;
        if (!auth_mechanism_present_ && !auth_mechanism_unknown_) {
            set_mech("trust");
        }
        break;
    case 1:
    case 3:
        set_mech("password");
        break;
    case 2:
    case 7:
    case 8:
        set_mech("gss");
        break;
    case 4:
        set_mech("password");
        break;
    case 5:
        set_mech("md5");
        break;
    case 6:
        set_mech("ident");
        break;
    case 9:
        set_mech("sspi");
        break;
    case 10: {
        std::size_t offset = 4;
        bool has_plus = false;
        bool has_plain = false;
        while (offset < payload.size()) {
            std::string mech;
            if (!read_cstring(payload, offset, mech)) {
                { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
                return;
            }
            if (mech.empty()) {
                break;
            }
            if (mech == "SCRAM-SHA-256-PLUS") {
                has_plus = true;
            } else if (mech == "SCRAM-SHA-256") {
                has_plain = true;
            }
        }
        if (has_plain) {
            set_mech("scram-sha-256");
        } else if (has_plus) {
            set_mech("scram-sha-256-plus");
        } else {
            auth_mechanism_present_ = false;
            auth_mechanism_unknown_ = true;
        }
        expect_sasl_initial_ = true;
        break;
    }
    case 11:
    case 12:
        if (!auth_mechanism_present_ && !auth_mechanism_unknown_) {
            set_mech("scram-sha-256");
        }
        break;
    default:
        auth_mechanism_present_ = false;
        auth_mechanism_unknown_ = true;
        break;
    }
}

void Decoder::handle_error_response(const std::string& payload, bool during_auth) {
    std::string sqlstate;
    std::string message;
    bool has_message = false;
    std::size_t offset = 0;
    while (offset < payload.size()) {
        const char ftype = payload[offset++];
        if (ftype == '\0') break;
        std::string value;
        if (!read_cstring(payload, offset, value)) {
            malformed_ = true;
            client_buf_.clear();
            server_buf_.clear();
            return;
        }
        if (ftype == 'C') sqlstate = value;
        else if (ftype == 'M') { message = value; has_message = true; }
    }
    const bool sqlstate_ok = sqlstate.empty() || is_sqlstate_valid(sqlstate);
    const std::string phase = during_auth ? "auth" : "statement";
    any_error_ = true;
    if (during_auth) {
        auth_failed_seen_ = true;
        auth_result_known_ = true;
        auth_success_ = false;
    } else {
        statement_error_seen_ = true;
    }

    std::vector<FieldCell> block;
    block.push_back(FieldCell::PresentString(
        "postgresql.error_phase", phase, WitnessType::kDerivedProtocolState));
    if (!sqlstate_ok) {
        block.push_back(FieldCell::NotObserved(
            "postgresql.sqlstate", ReasonCode::kMalformedRecord));
    } else if (!sqlstate.empty()) {
        block.push_back(FieldCell::PresentString(
            "postgresql.sqlstate", sqlstate, WitnessType::kWireField));
    } else {
        block.push_back(FieldCell::Absent("postgresql.sqlstate"));
    }
    if (has_message) {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(message.data());
        block.push_back(FieldCell::PresentString(
            "postgresql.error_message_sha256",
            HashErrorMessage(std::span<const std::uint8_t>(bytes, message.size())),
            WitnessType::kHashOnly, std::nullopt, "error-message-v1"));
    } else {
        block.push_back(FieldCell::Absent("postgresql.error_message_sha256"));
    }
    session_error_blocks_.push_back(block);

    if (!during_auth) {
        PendingStatement* target = nullptr;
        if (!pending_.empty()) {
            target = &pending_.front();
        } else if (!completed_.empty() && completed_.back().error) {
            target = &completed_.back();
        }
        if (target != nullptr) {
            target->error = true;
            target->err_phase.Observe(phase);
            target->err_sqlstate.Observe(
                !sqlstate_ok ? "M:" : (sqlstate.empty() ? "A:" : "V:" + sqlstate));
            target->err_sha.Observe(has_message ? "P:" + HashErrorMessage(
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(message.data()),
                    message.size()))
                                               : "A:");
            if (!pending_.empty()) {
                complete_current_statement(true);
            }
        }
    }
}

void Decoder::handle_command_complete(const std::string& payload) {
    std::string tag;
    std::size_t offset = 0;
    if (!read_cstring(payload, offset, tag) || offset != payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    if (pending_.empty()) {
        return;
    }
    PendingStatement& stmt = pending_.front();
    std::vector<std::string> tokens;
    {
        std::size_t start = 0;
        while (start < tag.size()) {
            while (start < tag.size() && tag[start] == ' ') {
                ++start;
            }
            std::size_t end = start;
            while (end < tag.size() && tag[end] != ' ') {
                ++end;
            }
            if (end > start) {
                tokens.push_back(tag.substr(start, end - start));
            }
            start = end;
        }
    }
    auto all_digits = [](const std::string& s) {
        if (s.empty()) {
            return false;
        }
        for (char c : s) {
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    };
    std::string command_tag = tag;
    bool has_count = false;
    std::uint64_t count = 0;
    if (tokens.size() >= 2 && all_digits(tokens.back())) {
        const bool insert_with_oid =
            tokens.front() == "INSERT" && tokens.size() >= 3 &&
            all_digits(tokens[1]);
        const bool counted_cmd =
            tokens.front() == "SELECT" || tokens.front() == "UPDATE" ||
            tokens.front() == "DELETE" || tokens.front() == "MOVE" ||
            tokens.front() == "FETCH" || tokens.front() == "COPY" ||
            tokens.front() == "MERGE";
        if (insert_with_oid || counted_cmd) {
            command_tag = tokens.front();
            try {
                count = std::stoull(tokens.back());
                has_count = true;
            } catch (...) {
                has_count = false;
            }
        }
    }
    stmt.has_command_complete = true;
    stmt.command_tag = TruncateUtf8Codepoints(command_tag, 4096);
    stmt.has_row_count = has_count;
    stmt.row_count = count;
    if (!stmt.result_sets.empty()) {
        stmt.result_sets.back().has_row_count = has_count;
        stmt.result_sets.back().row_count = count;
    } else if (has_count && !stmt.error && !stmt.aborted) {
        PendingResultSet rs;
        rs.resultset_index = 1;
        rs.has_row_count = true;
        rs.row_count = count;
        stmt.result_sets.push_back(rs);
    }
    complete_current_statement(false);
}

void Decoder::handle_row_description(const std::string& payload) {
    if (payload.size() < 2) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const std::uint16_t ncols =
        be16(reinterpret_cast<const std::uint8_t*>(payload.data()));
    std::size_t offset = 2;
    for (std::uint16_t i = 0; i < ncols; ++i) {
        std::string name;
        if (!read_cstring(payload, offset, name) ||
            offset + 18u > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += 18u;
    }
    if (offset != payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    if (pending_.empty()) {
        // Response to Describe without an Execute: no statement unit emitted.
        return;
    }
    PendingResultSet rs;
    rs.resultset_index =
        static_cast<std::uint32_t>(pending_.front().result_sets.size() + 1);
    pending_.front().result_sets.push_back(rs);
}

void Decoder::handle_data_row(const std::string& payload) {
    if (payload.size() < 2) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const std::uint16_t ncols =
        be16(reinterpret_cast<const std::uint8_t*>(payload.data()));
    std::size_t offset = 2;
    for (std::uint16_t i = 0; i < ncols; ++i) {
        if (offset + 4u > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        const std::int32_t vlen = static_cast<std::int32_t>(
            be32(reinterpret_cast<const std::uint8_t*>(payload.data() + offset)));
        offset += 4;
        if (vlen == -1) {
            continue;
        }
        if (vlen < 0 || offset + static_cast<std::size_t>(vlen) > payload.size()) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        offset += static_cast<std::size_t>(vlen);
    }
    if (offset != payload.size()) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    if (pending_.empty()) {
        return;
    }
    if (pending_.front().result_sets.empty()) {
        PendingResultSet rs;
        rs.resultset_index = 1;
        pending_.front().result_sets.push_back(rs);
    }
}

void Decoder::handle_ready_for_query(const std::string& payload) {
    if (payload.size() != 1) {
        { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
        return;
    }
    const char status = payload[0];
    if (status == 'I') {
        transaction_status_ = "idle";
        transaction_known_ = true;
        transaction_unknown_ = false;
    } else if (status == 'T') {
        transaction_status_ = "in_transaction";
        transaction_known_ = true;
        transaction_unknown_ = false;
    } else if (status == 'E') {
        transaction_status_ = "failed_transaction";
        transaction_known_ = true;
        transaction_unknown_ = false;
    } else {
        transaction_unknown_ = true;
        transaction_known_ = false;
    }
    // Statements queued after an ErrorResponse were aborted by the backend.
    while (!pending_.empty()) {
        pending_.front().aborted = true;
        complete_current_statement(false);
    }
    auto flushed = flush_completed(false, ReasonCode::kObjectMissing, false);
    out_.insert(out_.end(), flushed.begin(), flushed.end());
}

void Decoder::complete_current_statement(bool /*error*/) {
    if (pending_.empty()) {
        return;
    }
    PendingStatement stmt = std::move(pending_.front());
    pending_.pop_front();
    completed_.push_back(std::move(stmt));
}

std::vector<Observation> Decoder::flush_completed(bool truncated,
                                                  ReasonCode trunc_reason,
                                                  bool has_trunc_reason) {
    std::vector<Observation> out;
    while (!completed_.empty()) {
        PendingStatement stmt = std::move(completed_.front());
        completed_.pop_front();
        out.push_back(build_statement_observation(
            stmt, truncated, trunc_reason, has_trunc_reason));
        for (const auto& rs : stmt.result_sets) {
            out.push_back(build_result_set_observation(
                stmt, rs, truncated, trunc_reason, has_trunc_reason));
        }
    }
    return out;
}

std::vector<std::string> Decoder::split_top_level_statements(
    const std::string& sql, bool& ok) {
    std::vector<std::string> pieces;
    ok = true;
    enum class State { Normal, Single, Double, Backtick, Dollar, LineComment,
                       BlockComment };
    State state = State::Normal;
    std::string dollar_tag;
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
        if (state == State::BlockComment) {
            if (c == '*' && i + 1 < n && sql[i + 1] == '/') {
                state = State::Normal;
                ++i;
            }
            continue;
        }
        if (state == State::Dollar) {
            if (sql.compare(i, dollar_tag.size(), dollar_tag) == 0) {
                i += dollar_tag.size() - 1;
                state = State::Normal;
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
        // Normal state.
        if (c == '\'') {
            state = State::Single;
        } else if (c == '"') {
            state = State::Double;
        } else if (c == '`') {
            state = State::Backtick;
        } else if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
            state = State::LineComment;
            ++i;
        } else if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
            state = State::BlockComment;
            ++i;
        } else if (c == '$') {
            std::size_t j = i + 1;
            if (j < n && sql[j] == '$') {
                ++j;
            } else if (j < n &&
                       ((sql[j] >= 'A' && sql[j] <= 'Z') ||
                        (sql[j] >= 'a' && sql[j] <= 'z') || sql[j] == '_')) {
                ++j;
                while (j < n &&
                       ((sql[j] >= 'A' && sql[j] <= 'Z') ||
                        (sql[j] >= 'a' && sql[j] <= 'z') ||
                        (sql[j] >= '0' && sql[j] <= '9') || sql[j] == '_')) {
                    ++j;
                }
                if (j >= n || sql[j] != '$') {
                    j = 0;
                } else {
                    ++j;
                }
            } else {
                j = 0;
            }
            if (j != 0) {
                dollar_tag = sql.substr(i, j - i);
                state = State::Dollar;
                i = j - 1;
            }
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

Observation Decoder::build_session_observation(std::int64_t ts) const {
    Observation obs;
    obs.protocol = Protocol::kPostgresql;
    obs.record_kind = RecordKind::kSession;
    obs.capture_ts_ns = ts > 0 ? static_cast<std::uint64_t>(ts)
                               : static_cast<std::uint64_t>(last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.analyzer_component = "xbits/db/postgresql";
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
        "postgresql.protocol_version",
        "postgresql.ssl_requested",
        "postgresql.ssl_negotiated",
        "postgresql.database",
        "postgresql.username",
        "postgresql.auth_mechanism",
        "postgresql.auth_success",
        "postgresql.application_name",
        "postgresql.client_encoding",
        "postgresql.server_version",
        "postgresql.connection_outcome",
        "postgresql.transaction_status",
        "postgresql.error_phase",
        "postgresql.sqlstate",
        "postgresql.error_message_sha256",
    };

    if (enc_established) {
        if (ssl_requested_) {
            put(obs, "postgresql.ssl_requested", present_bool(true));
        } else {
            put(obs, "postgresql.ssl_requested", absent_field());
        }
        put(obs, "postgresql.ssl_negotiated", present_bool(true));
        put(obs, "postgresql.connection_outcome",
            present_string(fault_flag ? "incomplete" : "encrypted"));
        for (const char* name : kSessionOutputFields) {
            const std::string field(name);
            if (field == "postgresql.ssl_requested" ||
                field == "postgresql.ssl_negotiated" ||
                field == "postgresql.connection_outcome") {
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
    auto set_absent_local = [&](const char* name) {
        put(obs, name, absent_field());
    };

    if (protocol_version_present_) {
        put(obs, "postgresql.protocol_version",
            present_string(protocol_version_));
    } else if (startup_done_) {
        set_absent_local("postgresql.protocol_version");
    } else if (fault_flag) {
        unobserved("postgresql.protocol_version", fault);
    } else {
        unobserved("postgresql.protocol_version",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (ssl_requested_) {
        put(obs, "postgresql.ssl_requested", present_bool(true));
    } else if (startup_done_) {
        put(obs, "postgresql.ssl_requested", present_bool(false));
    } else if (fault_flag) {
        unobserved("postgresql.ssl_requested", fault);
    } else {
        unobserved("postgresql.ssl_requested",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (tls_mode_ && !ssl_negotiated_known_ && !fault_flag) {
        unobserved("postgresql.ssl_negotiated",
                   ReasonCode::kReassemblyIncomplete);
    } else if (ssl_negotiated_known_ && ssl_negotiated_ && !fault_flag) {
        put(obs, "postgresql.ssl_negotiated", present_bool(true));
    } else if (ssl_negotiated_known_ && !ssl_negotiated_) {
        if (!fault_flag && startup_done_ && !ssl_reply_pending_ &&
            !ssl_accepted_wait_tls_ && !tls_mode_) {
            put(obs, "postgresql.ssl_negotiated", present_bool(false));
        } else if (fault_flag) {
            unobserved("postgresql.ssl_negotiated", fault);
        } else {
            unobserved("postgresql.ssl_negotiated",
                       ReasonCode::kReassemblyIncomplete);
        }
    } else if (fault_flag) {
        unobserved("postgresql.ssl_negotiated", fault);
    } else if (ssl_reply_pending_ || ssl_accepted_wait_tls_ || tls_mode_) {
        unobserved("postgresql.ssl_negotiated",
                   ReasonCode::kReassemblyIncomplete);
    } else if (startup_done_ && !ssl_requested_) {
        put(obs, "postgresql.ssl_negotiated", present_bool(false));
    } else {
        unobserved("postgresql.ssl_negotiated",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    auto put_optional_string = [&](const char* name, bool known,
                                   const std::string& value) {
        if (known) {
            put(obs, name, present_string(value));
        } else if (startup_done_) {
            set_absent_local(name);
        } else if (fault_flag) {
            unobserved(name, fault);
        } else {
            unobserved(name, ReasonCode::kAnalyzerRecordMissing);
        }
    };
    put_optional_string("postgresql.database", database_present_, database_);
    put_optional_string("postgresql.username", username_present_, username_);
    put_optional_string("postgresql.application_name", application_name_present_,
                        application_name_);
    put_optional_string("postgresql.client_encoding", client_encoding_present_,
                        client_encoding_);

    if (server_version_present_) {
        put(obs, "postgresql.server_version", present_string(server_version_));
    } else if (startup_done_ && auth_result_known_) {
        set_absent_local("postgresql.server_version");
    } else if (fault_flag) {
        unobserved("postgresql.server_version", fault);
    } else {
        unobserved("postgresql.server_version",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (auth_mechanism_unknown_) {
        unobserved("postgresql.auth_mechanism",
                   ReasonCode::kFieldEnumUnknown);
    } else if (auth_mechanism_present_) {
        put(obs, "postgresql.auth_mechanism",
            present_string(auth_mechanism_));
    } else if (startup_done_ && auth_result_known_) {
        set_absent_local("postgresql.auth_mechanism");
    } else if (fault_flag) {
        unobserved("postgresql.auth_mechanism", fault);
    } else if (startup_done_) {
        set_absent_local("postgresql.auth_mechanism");
    } else {
        unobserved("postgresql.auth_mechanism",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (auth_result_known_) {
        put(obs, "postgresql.auth_success", present_bool(auth_success_));
    } else if (fault_flag) {
        unobserved("postgresql.auth_success", fault);
    } else {
        unobserved("postgresql.auth_success",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (fault_flag) {
        put(obs, "postgresql.connection_outcome", present_string("incomplete"));
    } else if (auth_failed_seen_) {
        put(obs, "postgresql.connection_outcome", present_string("auth_failed"));
    } else if (any_error_) {
        put(obs, "postgresql.connection_outcome", present_string("error"));
    } else if (auth_ok_seen_) {
        put(obs, "postgresql.connection_outcome", present_string("ok"));
    } else if (startup_done_ && auth_result_known_ && auth_success_) {
        put(obs, "postgresql.connection_outcome", present_string("ok"));
    } else {
        unobserved("postgresql.connection_outcome",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (transaction_unknown_) {
        unobserved("postgresql.transaction_status",
                   ReasonCode::kFieldEnumUnknown);
    } else if (transaction_known_) {
        put(obs, "postgresql.transaction_status",
            present_string(transaction_status_));
    } else if (fault_flag) {
        unobserved("postgresql.transaction_status", fault);
    } else if (startup_done_) {
        set_absent_local("postgresql.transaction_status");
    } else {
        unobserved("postgresql.transaction_status",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    // Error response cells are aggregated per-field with the shared merger.
    if (!session_error_blocks_.empty()) {
        const std::string_view names[] = {
            "postgresql.error_phase",
            "postgresql.sqlstate",
            "postgresql.error_message_sha256",
        };
        auto merged = MergeMultiErrorFields(names, session_error_blocks_);
        for (auto& cell : merged) {
            if (cell.canonical_name == "postgresql.error_phase" &&
                cell.state == FieldState::kPresent &&
                std::holds_alternative<std::string>(*cell.value) &&
                std::get<std::string>(*cell.value) == "statement") {
                cell = FieldCell::Absent("postgresql.error_phase",
                                         WitnessType::kDerivedProtocolState);
            }
            put(obs, cell.canonical_name, cell);
        }
    } else if (protocol_fault_) {
        put(obs, "postgresql.error_phase", present_string("protocol"));
        unobserved("postgresql.sqlstate", ReasonCode::kFieldDecodeUnsupported);
        unobserved("postgresql.error_message_sha256",
                   ReasonCode::kFieldDecodeUnsupported);
    } else if (fault_flag) {
        unobserved("postgresql.error_phase", fault);
        unobserved("postgresql.sqlstate", fault);
        unobserved("postgresql.error_message_sha256", fault);
    } else {
        set_absent_local("postgresql.error_phase");
        set_absent_local("postgresql.sqlstate");
        set_absent_local("postgresql.error_message_sha256");
    }

    if (fault_flag) {
        for (const char* name : kSessionOutputFields) {
            if (!has_field(obs, name)) {
                unobserved(name, fault);
            }
        }    }
    if (protocol_fault_) {
        add_reason(obs, ReasonCode::kFieldDecodeUnsupported);
    }
    for (const auto reason : faults) add_reason(obs, reason);
    return obs;
}

Observation Decoder::build_statement_observation(
    const PendingStatement& stmt, bool truncated, ReasonCode trunc_reason,
    bool has_trunc_reason) const {
    Observation obs;
    obs.protocol = Protocol::kPostgresql;
    obs.record_kind = RecordKind::kStatement;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_
                        : (stmt.statement_index > 0 ? 1 : 1));
    obs.statement_index = stmt.statement_index;
    obs.analyzer_component = "xbits/db/postgresql";
    obs.analyzer_version = "0.1.0";

    put(obs, "postgresql.statement_index",
        present_uint(stmt.statement_index));
    if (stmt.aborted) {
        put(obs, "postgresql.query_kind",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.portal_name",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.sql_template",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.sql_sha256",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.raw_sql_ref", not_applicable_field());
        put(obs, "postgresql.command_tag",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.sqlstate",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.error_message_sha256",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.error_phase",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.copy_mode",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.copy_direction",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "postgresql.copy_bytes",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        if (has_trunc_reason) add_reason(obs, trunc_reason);
        return obs;
    }

    if (!stmt.query_kind.empty()) {
        put(obs, "postgresql.query_kind", present_string(stmt.query_kind));
    } else if (truncated && has_trunc_reason) {
        put(obs, "postgresql.query_kind", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.query_kind", absent_field());
    }

    if (stmt.extended && !stmt.portal_name.empty()) {
        put(obs, "postgresql.portal_name",
            present_string(TruncateUtf8Codepoints(stmt.portal_name, 128)));
    } else if (truncated && has_trunc_reason) {
        put(obs, "postgresql.portal_name", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.portal_name", absent_field());
    }

    if (truncated && has_trunc_reason) {
        put(obs, "postgresql.sql_template", not_observed_field(trunc_reason));
        put(obs, "postgresql.sql_sha256", not_observed_field(trunc_reason));
    } else if (stmt.sql_ok) {
        put(obs, "postgresql.sql_template", present_string(stmt.sql_template));
        put(obs, "postgresql.sql_sha256", present_string(stmt.sql_sha256));
    } else {
        put(obs, "postgresql.sql_template",
            not_observed_field(stmt.sql_missing_reason));
        put(obs, "postgresql.sql_sha256",
            not_observed_field(stmt.sql_missing_reason));
    }
    put(obs, "postgresql.raw_sql_ref", not_applicable_field());

    if (stmt.has_command_complete) {
        put(obs, "postgresql.command_tag", present_string(stmt.command_tag));
    } else if (stmt.error) {
        put(obs, "postgresql.command_tag", absent_field());
    } else if (truncated && has_trunc_reason) {
        put(obs, "postgresql.command_tag", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.command_tag", absent_field());
    }

    if (stmt.error) {
        auto phase_cell = phase_cell_from_obs("postgresql.error_phase",
                                              stmt.err_phase);
        if (phase_cell.state == FieldState::kPresent &&
            std::holds_alternative<std::string>(*phase_cell.value) &&
            std::get<std::string>(*phase_cell.value) == "auth") {
            phase_cell = FieldCell::Absent("postgresql.error_phase",
                                           WitnessType::kDerivedProtocolState);
        }
        put(obs, "postgresql.error_phase", phase_cell);
        put(obs, "postgresql.sqlstate",
            sqlstate_cell_from_obs("postgresql.sqlstate", stmt.err_sqlstate));
        put(obs, "postgresql.error_message_sha256",
            sha_cell_from_obs("postgresql.error_message_sha256", stmt.err_sha));
    } else if (truncated && has_trunc_reason) {
        put(obs, "postgresql.sqlstate", not_observed_field(trunc_reason));
        put(obs, "postgresql.error_message_sha256",
            not_observed_field(trunc_reason));
        put(obs, "postgresql.error_phase", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.sqlstate", absent_field());
        put(obs, "postgresql.error_message_sha256", absent_field());
        put(obs, "postgresql.error_phase", absent_field());
    }

    if (stmt.copy_seen) {
        put(obs, "postgresql.copy_mode", present_bool(true));
        if (!stmt.copy_direction.empty()) {
            put(obs, "postgresql.copy_direction",
                present_string(stmt.copy_direction));
        } else {
            put(obs, "postgresql.copy_direction",
                not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        }
        if (truncated && !stmt.has_command_complete && has_trunc_reason) {
            put(obs, "postgresql.copy_bytes", not_observed_field(trunc_reason));
        } else {
            put(obs, "postgresql.copy_bytes", present_uint(stmt.copy_bytes));
        }
    } else if (truncated && !stmt.has_command_complete && has_trunc_reason) {
        put(obs, "postgresql.copy_mode", not_observed_field(trunc_reason));
        put(obs, "postgresql.copy_direction", not_observed_field(trunc_reason));
        put(obs, "postgresql.copy_bytes", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.copy_mode", present_bool(false));
        put(obs, "postgresql.copy_direction", absent_field());
        put(obs, "postgresql.copy_bytes", absent_field());
    }

    if (has_trunc_reason) add_reason(obs, trunc_reason);
    return obs;
}

Observation Decoder::build_result_set_observation(
    const PendingStatement& stmt, const PendingResultSet& rs,
    bool truncated, ReasonCode trunc_reason, bool has_trunc_reason) const {
    Observation obs;
    obs.protocol = Protocol::kPostgresql;
    obs.record_kind = RecordKind::kResultSet;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.statement_index = stmt.statement_index;
    obs.resultset_index = rs.resultset_index;
    obs.analyzer_component = "xbits/db/postgresql";
    obs.analyzer_version = "0.1.0";

    put(obs, "postgresql.statement_index",
        present_uint(stmt.statement_index));
    put(obs, "postgresql.resultset_index",
        present_uint(rs.resultset_index));
    if (rs.has_row_count && !truncated) {
        put(obs, "postgresql.row_count", present_uint(rs.row_count));
    } else if (truncated && has_trunc_reason) {
        put(obs, "postgresql.row_count", not_observed_field(trunc_reason));
    } else {
        put(obs, "postgresql.row_count", absent_field());
    }
    if (has_trunc_reason) add_reason(obs, trunc_reason);
    return obs;
}

} // namespace xbits::db::postgresql

namespace xbits::db::postgresql {
namespace {
struct DecoderRegistrar {
    DecoderRegistrar() {
        DecoderRegistry::Instance().Register(
            Protocol::kPostgresql,
            std::string(AnalyzerComponent(Protocol::kPostgresql)),
            [] { return std::make_unique<Decoder>(); });
    }
};
const DecoderRegistrar kDecoderRegistrar;
} // namespace
} // namespace xbits::db::postgresql
