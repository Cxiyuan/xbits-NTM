#include "Decoder.h"
#include "analyzer/registry.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <limits>
#include <map>
#include <set>

#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/sha256.h"
#include "common/unicode.h"

namespace xbits::db::redis {

namespace {

inline std::string ascii_upper(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}
inline std::string ascii_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}
inline std::string trim_ascii(const std::string& s) {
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
std::string normalize_redis_error_code(const std::string& raw, bool& recognized) {
    recognized = false;
    const std::string text = trim_ascii(raw);
    if (text.empty()) return {};
    const std::string lowered = ascii_lower(text);
    if (lowered.rfind("err invalid password", 0) == 0) {
        recognized = true;
        return "ERR invalid password";
    }
    std::size_t end = 0;
    while (end < text.size() && text[end] != ' ' && text[end] != '\t' &&
           text[end] != '\n' && text[end] != '\r' && text[end] != ':') {
        ++end;
    }
    const std::string token = ascii_upper(text.substr(0, end));
    static const char* kWhitelist[] = {
        "ERR", "ERR invalid password", "WRONGPASS", "NOAUTH", "NOPERM",
        "EXECABORT", "BUSY", "BUSYKEY", "BUSYGROUP", "LOADING", "MISCONF",
        "MASTERDOWN", "READONLY", "NOQUOTA", "CROSSSLOT", "TRYAGAIN", "MOVED",
        "ASK", "CLUSTERDOWN", "NOSCRIPT", "NOTBUSY", "UNKILLABLE", "WRONGTYPE",
        "OOM", "NOGROUP", "NOHELLO", "NOPROTO"};
    for (const char* allowed : kWhitelist) {
        if (token == allowed) {
            recognized = true;
            return token;
        }
    }
    return {};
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

constexpr const char* kProtocol = "redis";
constexpr const char* kAnalyzerComponent = "xbits/db/redis";
constexpr const char* kAnalyzerVersion = "0.1.0";
constexpr std::size_t kMaxLineBytes = 1024u * 1024u;
constexpr std::size_t kMaxBulkBytes = 64u * 1024u * 1024u;
constexpr int kMaxDepth = 64;
constexpr std::uint64_t kMaxElements = 1u << 20;

bool starts_tls_record(const std::vector<std::uint8_t>& buf) {
    // Prefix only detects a TLS attempt; validity/establishment is decided by
    // the TLS record/handshake tracker (no CH-only encryption).
    return buf.size() >= 2 && buf[0] == 0x16 && buf[1] == 0x03;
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

bool is_auth_failure_code(const std::string& code) {
    return code == "WRONGPASS" || code == "NOAUTH" ||
           code == "ERR invalid password";
}

bool is_subcommand_command(const std::string& command) {
    static const std::set<std::string> kCommands = {
        "CONFIG", "CLIENT", "ACL", "CLUSTER", "COMMAND", "XINFO",
        "XGROUP", "MEMORY", "SCRIPT", "SLOWLOG", "OBJECT", "FUNCTION",
        "LATENCY", "PUBSUB", "DEBUG", "MODULE",
    };
    return kCommands.find(command) != kCommands.end();
}

bool is_no_key_command(const std::string& command) {
    static const std::set<std::string> kNoKey = {
        "PING", "ECHO", "QUIT", "AUTH", "HELLO", "SELECT", "COMMAND",
        "CLIENT", "CONFIG", "ACL", "INFO", "DBSIZE", "FLUSHALL", "FLUSHDB",
        "TIME", "LASTSAVE", "SAVE", "BGSAVE", "BGREWRITEAOF", "MONITOR",
        "SHUTDOWN", "SLAVEOF", "REPLICAOF", "ROLE", "CLUSTER", "PUBLISH",
        "SUBSCRIBE", "PSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "PUBSUB",
        "UNWATCH", "MULTI", "EXEC", "DISCARD", "SCAN", "KEYS", "RANDOMKEY",
        "SWAPDB", "LOLWUT", "RESET", "READONLY", "READWRITE", "WAIT",
        "WAITAOF", "FUNCTION", "MODULE", "DEBUG", "SLOWLOG", "LATENCY",
        "SCRIPT", "FAILOVER", "MEMORY", "XINFO", "XGROUP", "OBJECT",
    };
    return kNoKey.find(command) != kNoKey.end();
}

} // namespace

Decoder::Decoder() = default;

std::string_view Decoder::protocol_name() const noexcept {
    return "redis";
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
    if (!client_buf_.empty() || !server_buf_.empty() || !pending_.empty()) {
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
            out.push_back(build_command_observation(cmd, true, reason_code, true, false));
            out.push_back(build_result_set_observation(cmd, true, reason_code, true));
        }
        out.push_back(build_session_observation(last_ts_ns_));
        return out;
    }
    // Complete requests observed before capture end keep their parsed command
    // fields intact; only the missing reply is marked incomplete.  Emit them
    // in pipeline order before any partial next request.
    while (!pending_.empty()) {
        PendingCommand cmd = std::move(pending_.front());
        pending_.pop_front();
        out.push_back(
            build_command_observation(cmd, false, primary, false, false));
        out.push_back(build_result_set_observation(cmd, true, primary, true));
    }
    if (truncated_ && !capture_loss_ && !tls_ev && !client_buf_.empty()) {
        PendingCommand partial;
        partial.pipeline_index = ++pipeline_index_next_;
        out.push_back(build_command_observation(partial, true, primary, true, true));
    }
    out.push_back(build_session_observation(last_ts_ns_));
    return out;
}

bool Decoder::parse_uint32(const std::string& text, std::uint32_t& out) {
    if (text.empty() || text.size() > 10) {
        return false;
    }
    std::uint64_t value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10 + static_cast<std::uint64_t>(c - '0');
    }
    if (value > 0xffffffffull) {
        return false;
    }
    out = static_cast<std::uint32_t>(value);
    return true;
}

bool Decoder::find_crlf(const std::vector<std::uint8_t>& buf, std::size_t start,
                        std::size_t& crlf_pos, bool& need_more) {
    need_more = false;
    if (start >= buf.size()) {
        need_more = true;
        return false;
    }
    const std::size_t limit =
        std::min(buf.size(), start + kMaxLineBytes + 2);
    for (std::size_t i = start; i + 1 < limit; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n') {
            crlf_pos = i;
            return true;
        }
    }
    if (limit < buf.size() || buf.size() - start <= kMaxLineBytes) {
        need_more = true;
    }
    return false;
}

bool Decoder::parse_line_int(const std::vector<std::uint8_t>& buf,
                             std::size_t start, std::size_t& after_crlf,
                             std::int64_t& value, bool& need_more) {
    std::size_t crlf = 0;
    if (!find_crlf(buf, start, crlf, need_more)) {
        return false;
    }
    need_more = false;
    if (crlf == start) {
        return false;
    }
    std::size_t i = start;
    bool negative = false;
    if (buf[i] == '-') {
        negative = true;
        ++i;
        if (i == crlf) {
            return false;
        }
    }
    std::uint64_t acc = 0;
    for (; i < crlf; ++i) {
        const auto c = buf[i];
        if (c < '0' || c > '9') {
            return false;
        }
        if (acc > (static_cast<std::uint64_t>(
                       std::numeric_limits<std::int64_t>::max()) -
                   static_cast<std::uint64_t>(c - '0')) /
                      10) {
            return false;
        }
        acc = acc * 10 + static_cast<std::uint64_t>(c - '0');
    }
    value = negative ? -static_cast<std::int64_t>(acc)
                     : static_cast<std::int64_t>(acc);
    after_crlf = crlf + 2;
    return true;
}

bool Decoder::try_parse_client_command(std::size_t& consumed,
                                       std::vector<std::string>& args,
                                       bool& need_more) const {
    consumed = 0;
    args.clear();
    need_more = false;
    if (client_buf_.empty()) {
        need_more = true;
        return false;
    }
    const auto first = client_buf_[0];
    if (first == '*') {
        std::size_t after = 0;
        std::int64_t count = 0;
        if (!parse_line_int(client_buf_, 1, after, count, need_more)) {
            return false;
        }
        if (count < 0 || static_cast<std::uint64_t>(count) > kMaxElements) {
            return false;
        }
        std::size_t offset = after;
        for (std::int64_t i = 0; i < count; ++i) {
            if (offset >= client_buf_.size()) {
                need_more = true;
                return false;
            }
            const auto t = client_buf_[offset];
            if (t == '$') {
                std::size_t after_len = 0;
                std::int64_t len = 0;
                if (!parse_line_int(client_buf_, offset + 1, after_len, len,
                                    need_more)) {
                    return false;
                }
                if (len < 0 || static_cast<std::uint64_t>(len) > kMaxBulkBytes) {
                    return false;
                }
                if (after_len + static_cast<std::size_t>(len) + 2 >
                    client_buf_.size()) {
                    need_more = true;
                    return false;
                }
                if (client_buf_[after_len + static_cast<std::size_t>(len)] != '\r' ||
                    client_buf_[after_len + static_cast<std::size_t>(len) + 1] !=
                        '\n') {
                    return false;
                }
                args.emplace_back(
                    reinterpret_cast<const char*>(client_buf_.data() + after_len),
                    static_cast<std::size_t>(len));
                offset = after_len + static_cast<std::size_t>(len) + 2;
            } else if (t == '+') {
                std::size_t crlf = 0;
                if (!find_crlf(client_buf_, offset + 1, crlf, need_more)) {
                    return false;
                }
                args.emplace_back(
                    reinterpret_cast<const char*>(client_buf_.data() + offset + 1),
                    crlf - (offset + 1));
                offset = crlf + 2;
            } else {
                return false;
            }
        }
        if (args.empty()) {
            // An empty array is not a valid Redis command.
            return false;
        }
        consumed = offset;
        return true;
    }
    if (first == '$' || first == '+' || first == '-' || first == ':' ||
        first == '_' || first == '#' || first == ',' || first == '(' ||
        first == '!' || first == '=' || first == '%' || first == '~' ||
        first == '>' || first == '|') {
        // Client requests in Redis are arrays or inline; a non-array RESP
        // value on the request direction is invalid framing.
        return false;
    }
    // Inline command: line terminated by CRLF.
    std::size_t crlf = 0;
    if (!find_crlf(client_buf_, 0, crlf, need_more)) {
        return false;
    }
    consumed = crlf + 2;
    if (crlf == 0) {
        return true; // empty inline line: no command
    }
    std::size_t i = 0;
    while (i < crlf) {
        while (i < crlf && (client_buf_[i] == ' ' || client_buf_[i] == '\t')) {
            ++i;
        }
        if (i >= crlf) {
            break;
        }
        std::size_t start = i;
        bool in_quotes = false;
        char quote = 0;
        while (i < crlf) {
            const char c = static_cast<char>(client_buf_[i]);
            if (in_quotes) {
                if (c == '\\' && i + 1 < crlf) {
                    i += 2;
                    continue;
                }
                if (c == quote) {
                    in_quotes = false;
                }
                ++i;
                continue;
            }
            if (c == '"' || c == '\'') {
                in_quotes = true;
                quote = c;
                ++i;
                continue;
            }
            if (c == ' ' || c == '\t') {
                break;
            }
            ++i;
        }
        if (in_quotes) {
            return false;
        }
        std::string token(
            reinterpret_cast<const char*>(client_buf_.data() + start),
            i - start);
        if (token.size() >= 2 &&
            ((token.front() == '"' && token.back() == '"') ||
             (token.front() == '\'' && token.back() == '\''))) {
            token = token.substr(1, token.size() - 2);
        }
        args.push_back(std::move(token));
    }
    return true;
}

bool Decoder::parse_reply(const std::vector<std::uint8_t>& buf, std::size_t pos,
                          std::size_t& consumed, int depth, bool capture_error,
                          bool& need_more, ReplyInfo& info) {
    consumed = 0;
    need_more = false;
    info = ReplyInfo{};
    if (depth > kMaxDepth) {
        return false;
    }
    if (pos >= buf.size()) {
        need_more = true;
        return false;
    }
    const char t = static_cast<char>(buf[pos]);
    info.wire_type = t;
    auto need_line = [&](std::size_t start, std::size_t& after,
                         std::string* content) -> bool {
        std::size_t crlf = 0;
        bool nm = false;
        if (!find_crlf(buf, start, crlf, nm)) {
            need_more = nm;
            return false;
        }
        after = crlf + 2;
        if (content != nullptr) {
            content->assign(
                reinterpret_cast<const char*>(buf.data() + start),
                crlf - start);
        }
        return true;
    };
    if (t == '+' || t == '-' || t == ':' || t == ',' || t == '(' ||
        t == '#') {
        std::size_t after = 0;
        std::string line;
        if (!need_line(pos + 1, after, capture_error || t == '#' ? &line
                                                              : nullptr)) {
            return false;
        }
        if (t == '#') {
            if (line.size() != 1 || (line[0] != 't' && line[0] != 'f')) {
                return false;
            }
            info.canonical_type = "boolean";
        } else if (t == '+') {
            info.canonical_type = "simple";
        } else if (t == '-') {
            info.canonical_type = "error";
            info.is_error = true;
            if (capture_error) {
                if (line.size() > kMaxBulkBytes) {
                    info.error_too_large = true;
                } else {
                    info.error_bytes = line;
                }
            }
        } else if (t == ':') {
            info.canonical_type = "integer";
        } else if (t == ',') {
            info.canonical_type = "double";
        } else {
            info.canonical_type = "big_number";
        }
        consumed = after - pos;
        return true;
    }
    if (t == '_') {
        std::size_t after = 0;
        if (!need_line(pos + 1, after, nullptr)) {
            return false;
        }
        // RESP3 null is exactly "_\r\n"; reject non-empty line.
        if (after != pos + 3) {
            return false;
        }
        info.canonical_type = "null";
        info.is_null = true;
        info.resp3_marker = true;
        consumed = after - pos;
        return true;
    }
    if (t == '$' || t == '!' || t == '=') {
        std::size_t after_len = 0;
        std::int64_t len = 0;
        if (!parse_line_int(buf, pos + 1, after_len, len, need_more)) {
            return false;
        }
        if (len == -1 && t == '$') {
            info.canonical_type = "null";
            info.is_null = true;
            consumed = after_len - pos;
            return true;
        }
        if (len < 0 || static_cast<std::uint64_t>(len) > kMaxBulkBytes) {
            return false;
        }
        const std::size_t need =
            after_len + static_cast<std::size_t>(len) + 2;
        if (need > buf.size()) {
            need_more = true;
            return false;
        }
        if (buf[after_len + static_cast<std::size_t>(len)] != '\r' ||
            buf[after_len + static_cast<std::size_t>(len) + 1] != '\n') {
            return false;
        }
        info.payload_bytes = static_cast<std::uint64_t>(len);
        if (t == '$') {
            info.canonical_type = "bulk";
        } else if (t == '!') {
            info.canonical_type = "bulk_error";
            info.is_error = true;
            info.resp3_marker = true;
            if (capture_error) {
                info.error_bytes.assign(
                    reinterpret_cast<const char*>(buf.data() + after_len),
                    static_cast<std::size_t>(len));
            }
        } else {
            info.canonical_type = "verbatim";
            info.resp3_marker = true;
        }
        consumed = need - pos;
        return true;
    }
    if (t == '*' || t == '~' || t == '>' || t == '%') {
        std::size_t after = 0;
        std::int64_t count = 0;
        if (!parse_line_int(buf, pos + 1, after, count, need_more)) {
            return false;
        }
        if (count == -1) {
            info.canonical_type = "null";
            info.is_null = true;
            consumed = after - pos;
            return true;
        }
        if (count < 0 || static_cast<std::uint64_t>(count) > kMaxElements) {
            return false;
        }
        const std::uint64_t elements =
            t == '%' ? static_cast<std::uint64_t>(count) * 2u
                     : static_cast<std::uint64_t>(count);
        std::size_t offset = after;
        std::uint64_t payload = 0;
        bool resp3 = t != '*';
        for (std::uint64_t i = 0; i < elements; ++i) {
            ReplyInfo child;
            std::size_t child_consumed = 0;
            bool child_more = false;
            if (!parse_reply(buf, offset, child_consumed, depth + 1, false,
                             child_more, child)) {
                need_more = child_more;
                return false;
            }
            payload += child.payload_bytes;
            resp3 = resp3 || child.resp3_marker;
            offset += child_consumed;
        }
        info.payload_bytes = payload;
        info.resp3_marker = resp3;
        if (t == '*') {
            info.canonical_type = "array";
        } else if (t == '~') {
            info.canonical_type = "set";
        } else if (t == '>') {
            info.canonical_type = "push";
        } else {
            info.canonical_type = "map";
        }
        consumed = offset - pos;
        return true;
    }
    if (t == '|') {
        // RESP3 attribute is valid framing but has no canonical reply_type in
        // the frozen 14-value enum: consume attribute pairs + following value
        // and fail-closed with R_FIELD_DECODE_UNSUPPORTED.
        std::size_t after = 0;
        std::int64_t count = 0;
        if (!parse_line_int(buf, pos + 1, after, count, need_more)) {
            return false;
        }
        if (count < 0 || static_cast<std::uint64_t>(count) > kMaxElements) {
            return false;
        }
        std::size_t offset = after;
        std::uint64_t payload = 0;
        for (std::int64_t i = 0; i < count * 2; ++i) {
            ReplyInfo child;
            std::size_t cc = 0;
            bool cm = false;
            if (!parse_reply(buf, offset, cc, depth + 1, false, cm, child)) {
                need_more = cm;
                return false;
            }
            payload += child.payload_bytes;
            offset += cc;
        }
        ReplyInfo next;
        std::size_t nc = 0;
        bool nm = false;
        if (!parse_reply(buf, offset, nc, depth + 1, capture_error, nm, next)) {
            need_more = nm;
            return false;
        }
        payload += next.payload_bytes;
        info.type_decode_unsupported = true;
        info.payload_bytes = payload;
        info.is_error = next.is_error;
        info.error_bytes = next.error_bytes;
        info.resp3_marker = true;
        consumed = offset + nc - pos;
        return true;
    }
    const auto uc = static_cast<unsigned char>(t);
    if (uc >= 0x21 && uc <= 0x7e) {
        // Unknown printable RESP type byte: consume one CRLF line and mark
        // reply_type enum unknown (fail-closed, not session malformed).
        std::size_t crlf = 0;
        bool nm = false;
        if (!find_crlf(buf, pos + 1, crlf, nm)) {
            need_more = nm;
            return false;
        }
        info.type_enum_unknown = true;
        consumed = crlf + 2 - pos;
        return true;
    }
    return false;
}

void Decoder::process_client() {
    if (malformed_) {
        return;
    }
    if (tls_mode_) {
        process_tls_buffer(true);
        return;
    }
    while (!client_buf_.empty() && !malformed_ && !tls_mode_) {
        if (!seen_valid_frame_ && !client_buf_.empty() &&
            client_buf_[0] == 0x16) {
            if (client_buf_.size() < 2) {
                return;
            }
            if (starts_tls_record(client_buf_)) {
                tls_mode_ = true;
                process_tls_buffer(true);
                return;
            }
        }
        std::size_t consumed = 0;
        std::vector<std::string> args;
        bool need_more = false;
        if (!try_parse_client_command(consumed, args, need_more)) {
            if (need_more) {
                return;
            }
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (consumed == 0) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        client_buf_.erase(client_buf_.begin(), client_buf_.begin() + consumed);
        if (args.empty()) {
            continue;
        }
        seen_valid_frame_ = true;
        handle_client_args(args);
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
        if (!seen_valid_frame_ && !server_buf_.empty() &&
            server_buf_[0] == 0x16) {
            if (server_buf_.size() < 2) {
                return;
            }
            if (starts_tls_record(server_buf_)) {
                tls_mode_ = true;
                process_tls_buffer(false);
                return;
            }
        }
        std::size_t consumed = 0;
        bool need_more = false;
        ReplyInfo info;
        if (!parse_reply(server_buf_, 0, consumed, 0, true, need_more, info)) {
            if (need_more) {
                return;
            }
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        if (consumed == 0) {
            { malformed_ = true; client_buf_.clear(); server_buf_.clear(); }
            return;
        }
        server_buf_.erase(server_buf_.begin(), server_buf_.begin() + consumed);
        seen_valid_frame_ = true;
        handle_server_reply(info);
    }
}

const char* Decoder::key_arg_kind(const std::string& command) {
    if (command == "XINFO" || command == "XGROUP" || command == "OBJECT") {
        return "sub";
    }
    if (is_no_key_command(command)) return nullptr;
    return "first";
}

void Decoder::handle_client_args(const std::vector<std::string>& args) {
    PendingCommand cmd;
    cmd.pipeline_index = ++pipeline_index_next_;
    cmd.command = ascii_upper(args[0]);
    cmd.argc_present = true;
    cmd.argc = args.size();
    cmd.payload_present = true;
    for (std::size_t i = 1; i < args.size(); ++i) {
        cmd.payload_bytes += args[i].size();
    }

    // Subcommand extraction for multipart commands (e.g. CONFIG GET).
    if (args.size() >= 2 && is_subcommand_command(cmd.command)) {
        cmd.subcommand_present = true;
        cmd.subcommand = ascii_upper(args[1]);
    }

    // db_index derivation from SELECT; default 0 otherwise.
    if (cmd.command == "SELECT") {
        std::uint32_t selected = 0;
        if (args.size() == 2 && parse_uint32(args[1], selected)) {
            db_index_current_ = selected;
            cmd.db_index_present = true;
            cmd.db_index = selected;
        } else {
            cmd.db_index_bad = true;
        }
    } else {
        cmd.db_index_present = true;
        cmd.db_index = db_index_current_;
    }

    // Authentication command recognition (AUTH / HELLO AUTH).  Passwords are
    // never retained.
    if (cmd.command == "AUTH") {
        cmd.auth_command = true;
        if (args.size() == 2) {
            cmd.auth_mechanism_present = true;
            cmd.auth_mechanism = "auth";
        } else if (args.size() == 3) {
            cmd.auth_mechanism_present = true;
            cmd.auth_mechanism = "acl";
            cmd.username_present = true;
            cmd.username = TruncateUtf8Codepoints(args[1], 4096);
        } else {
            cmd.auth_invalid = true;
        }
    } else if (cmd.command == "HELLO") {
        for (std::size_t i = 1; i < args.size(); ++i) {
            const std::string upper = ascii_upper(args[i]);
            if (i == 1 && upper == "3") {
                resp3_requested_ = true;
            } else if (i == 1 && upper == "2") {
                // RESP2 explicitly requested.
            } else if (i == 1 && !upper.empty() && upper[0] >= '0' &&
                       upper[0] <= '9') {
                resp_version_unknown_ = true;
            }
            if (upper == "AUTH") {
                cmd.auth_command = true;
                if (i + 2 < args.size()) {
                    cmd.auth_mechanism_present = true;
                    cmd.auth_mechanism = "acl";
                    cmd.username_present = true;
                    cmd.username = TruncateUtf8Codepoints(args[i + 1], 4096);
                } else {
                    cmd.auth_invalid = true;
                }
                break;
            }
        }
    }
    if (cmd.auth_command && !cmd.auth_invalid) {
        auth_seen_ = true;
        session_auth_mechanism_obs_.Observe(cmd.auth_mechanism);
        if (cmd.username_present) {
            session_username_present_ = true;
            session_username_ = cmd.username;
        }
        session_auth_reply_pending_ = true;
    }

    // Key extraction and binary-safe hashing.
    const bool is_eval = cmd.command == "EVAL" || cmd.command == "EVAL_RO";
    const bool is_evalsha =
        cmd.command == "EVALSHA" || cmd.command == "EVALSHA_RO";
    if (is_eval || is_evalsha) {
        cmd.eval_applicable = true;
        if (is_eval && args.size() >= 2) {
            cmd.eval_present = true;
            const auto* bytes =
                reinterpret_cast<const std::uint8_t*>(args[1].data());
            cmd.eval_script_sha256 = Sha256Hex(
                std::span<const std::uint8_t>(bytes, args[1].size()));
        }
    }
    std::size_t key_index = 0;
    bool has_key_index = false;
    if (is_eval || is_evalsha || cmd.command == "FCALL" ||
        cmd.command == "FCALL_RO") {
        if (args.size() >= 4) {
            std::uint32_t numkeys = 0;
            if (parse_uint32(args[2], numkeys) && numkeys > 0) {
                key_index = 3;
                has_key_index = true;
            }
        }
    } else {
        const char* kind = key_arg_kind(cmd.command);
        if (kind != nullptr) {
            if (std::string(kind) == "sub") {
                if (args.size() >= 3) {
                    if (cmd.command == "MEMORY" &&
                        ascii_upper(args[1]) != "USAGE") {
                        has_key_index = false;
                    } else {
                        key_index = 2;
                        has_key_index = true;
                    }
                }
            } else if (args.size() >= 2) {
                key_index = 1;
                has_key_index = true;
            }
        }
    }
    if (has_key_index && key_index < args.size()) {
        cmd.has_key = true;
        const auto* bytes =
            reinterpret_cast<const std::uint8_t*>(args[key_index].data());
        const auto key = HashRedisKey(
            std::span<const std::uint8_t>(bytes, args[key_index].size()));
        cmd.key_bytes = static_cast<std::uint32_t>(key.key_bytes);
        cmd.key_sha256 = key.key_sha256;
        cmd.key_redacted = IsSafeRedisRedactedKey("***");
    }
    pending_.push_back(std::move(cmd));
}

void Decoder::handle_error_update(PendingCommand& cmd, const ReplyInfo& info) {
    cmd.error = true;
    const std::string phase = cmd.auth_command ? "auth" : "statement";
    std::vector<FieldCell> block;
    block.push_back(FieldCell::PresentString(
        "redis.error_phase", phase, WitnessType::kDerivedProtocolState));
    if (info.error_too_large) {
        block.push_back(FieldCell::NotObserved(
            "redis.error_code", ReasonCode::kFieldDecodeUnsupported));
        block.push_back(FieldCell::NotObserved(
            "redis.error_message_sha256", ReasonCode::kFieldDecodeUnsupported));
    } else {
        bool recognized = false;
        const std::string code =
            normalize_redis_error_code(info.error_bytes, recognized);
        if (recognized) {
            block.push_back(FieldCell::PresentString(
                "redis.error_code", code, WitnessType::kWireField));
        } else {
            block.push_back(FieldCell::NotObserved(
                "redis.error_code", ReasonCode::kFieldEnumUnknown));
        }
        const auto* bytes =
            reinterpret_cast<const std::uint8_t*>(info.error_bytes.data());
        block.push_back(FieldCell::PresentString(
            "redis.error_message_sha256",
            HashErrorMessage(std::span<const std::uint8_t>(
                bytes, info.error_bytes.size())),
            WitnessType::kHashOnly, std::nullopt, "error-message-v1"));
    }
    cmd.error_blocks.push_back(std::move(block));
}

void Decoder::handle_server_reply(const ReplyInfo& info) {
    if (info.resp3_marker) saw_resp3_ = true;
    if (info.type_enum_unknown || info.type_decode_unsupported) {
        protocol_fault_ = true;
        std::vector<FieldCell> block;
        block.push_back(FieldCell::PresentString(
            "redis.error_phase", "protocol", WitnessType::kDerivedProtocolState));
        block.push_back(FieldCell::Absent("redis.error_code"));
        block.push_back(FieldCell::Absent("redis.error_message_sha256"));
        session_error_blocks_.push_back(std::move(block));
    }
    if (pending_.empty()) return;
    PendingCommand& cmd = pending_.front();
    cmd.reply_received = true;
    if (info.type_enum_unknown) {
        cmd.reply_type_enum_unknown = true;
        cmd.protocol_fault = true;
    } else if (info.type_decode_unsupported) {
        cmd.reply_type_decode_unsupported = true;
        cmd.protocol_fault = true;
    } else if (!info.canonical_type.empty()) {
        cmd.reply_type_present = true;
        cmd.reply_type = info.canonical_type;
    }
    if (!info.type_enum_unknown && !info.type_decode_unsupported) {
        cmd.reply_payload_present = true;
        cmd.reply_payload_bytes = info.payload_bytes;
    }
    if (info.is_error) {
        handle_error_update(cmd, info);
        any_error_ = true;
        session_error_blocks_.push_back(cmd.error_blocks.back());
        bool recognized = false;
        const std::string code =
            normalize_redis_error_code(info.error_bytes, recognized);
        if (cmd.auth_command ||
            (recognized && is_auth_failure_code(code))) {
            session_auth_success_seen_ = true;
            session_auth_success_ = false;
            session_auth_failed_seen_ = true;
            session_auth_reply_pending_ = false;
        }
    } else if (cmd.auth_command) {
        session_auth_success_seen_ = true;
        session_auth_success_ = true;
        session_auth_reply_pending_ = false;
    }

    PendingCommand completed = std::move(pending_.front());
    pending_.pop_front();
    out_.push_back(build_command_observation(
        completed, false, ReasonCode::kObjectMissing, false, false));
    out_.push_back(build_result_set_observation(
        completed, false, ReasonCode::kObjectMissing, false));
}

Observation Decoder::build_session_observation(std::int64_t ts) const {
    Observation obs;
    obs.protocol = Protocol::kRedis;
    obs.record_kind = RecordKind::kSession;
    obs.capture_ts_ns = ts > 0 ? static_cast<std::uint64_t>(ts)
                               : static_cast<std::uint64_t>(last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.analyzer_component = "xbits/db/redis";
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
        "redis.resp_version",
        "redis.username",
        "redis.auth_mechanism",
        "redis.auth_success",
        "redis.tls_detected",
        "redis.connection_outcome",
        "redis.db_index",
        "redis.error_code",
        "redis.error_phase",
        "redis.error_message_sha256",
    };

    if (enc_established) {
        put(obs, "redis.tls_detected", present_bool(true));
        put(obs, "redis.connection_outcome",
            present_string(fault_flag ? "incomplete" : "encrypted"));
        for (const char* name : kSessionOutputFields) {
            const std::string field(name);
            if (field == "redis.tls_detected" ||
                field == "redis.connection_outcome") {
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

    if (fault_flag) {
        unobserved("redis.tls_detected", fault);
    } else if (seen_valid_frame_) {
        put(obs, "redis.tls_detected", present_bool(false));
    } else if (truncated_) {
        unobserved("redis.tls_detected", ReasonCode::kReassemblyIncomplete);
    } else {
        unobserved("redis.tls_detected", ReasonCode::kAnalyzerRecordMissing);
    }

    if (resp_version_unknown_) {
        unobserved("redis.resp_version", ReasonCode::kFieldEnumUnknown);
    } else if (seen_valid_frame_) {
        const bool v3 = saw_resp3_ || resp3_requested_;
        put(obs, "redis.resp_version", present_string(v3 ? "3" : "2"));
    } else if (fault_flag) {
        unobserved("redis.resp_version", fault);
    } else {
        unobserved("redis.resp_version", ReasonCode::kAnalyzerRecordMissing);
    }

    if (seen_valid_frame_) {
        put(obs, "redis.db_index", present_uint(db_index_current_));
    } else if (fault_flag) {
        unobserved("redis.db_index", fault);
    } else {
        unobserved("redis.db_index", ReasonCode::kAnalyzerRecordMissing);
    }

    if (auth_seen_) {
        if (session_auth_mechanism_obs_.conflict()) {
            unobserved("redis.auth_mechanism", ReasonCode::kFieldDecodeUnsupported);
        } else if (session_auth_mechanism_obs_.seen() &&
                   session_auth_mechanism_obs_.value().has_value()) {
            put(obs, "redis.auth_mechanism",
                present_string(*session_auth_mechanism_obs_.value()));
        } else {
            unobserved("redis.auth_mechanism", ReasonCode::kFieldDecodeUnsupported);
        }
    } else if (session_auth_failed_seen_) {
        unobserved("redis.auth_mechanism", ReasonCode::kAnalyzerRecordMissing);
    } else if (fault_flag) {
        unobserved("redis.auth_mechanism", fault);
    } else if (seen_valid_frame_) {
        put(obs, "redis.auth_mechanism", present_string("none"));
    } else {
        unobserved("redis.auth_mechanism", ReasonCode::kAnalyzerRecordMissing);
    }

    if (session_username_present_) {
        put(obs, "redis.username", present_string(session_username_));
    } else if (fault_flag && !seen_valid_frame_) {
        unobserved("redis.username", fault);
    } else {
        set_absent_local("redis.username");
    }

    if (session_auth_failed_seen_) {
        put(obs, "redis.auth_success", present_bool(false));
    } else if (session_auth_success_seen_) {
        put(obs, "redis.auth_success", present_bool(session_auth_success_));
    } else if (auth_seen_) {
        unobserved("redis.auth_success",
                   fault_flag ? fault : ReasonCode::kReassemblyIncomplete);
    } else if (fault_flag) {
        unobserved("redis.auth_success", fault);
    } else if (seen_valid_frame_) {
        set_absent_local("redis.auth_success");
    } else {
        unobserved("redis.auth_success", ReasonCode::kAnalyzerRecordMissing);
    }

    if (fault_flag) {
        put(obs, "redis.connection_outcome", present_string("incomplete"));
    } else if (session_auth_failed_seen_) {
        put(obs, "redis.connection_outcome", present_string("auth_failed"));
    } else if (any_error_) {
        put(obs, "redis.connection_outcome", present_string("error"));
    } else if (seen_valid_frame_) {
        put(obs, "redis.connection_outcome", present_string("ok"));
    } else {
        unobserved("redis.connection_outcome",
                   ReasonCode::kAnalyzerRecordMissing);
    }

    if (!session_error_blocks_.empty()) {
        const std::string_view names[] = {
            "redis.error_code", "redis.error_phase", "redis.error_message_sha256"};
        auto merged = MergeMultiErrorFields(names, session_error_blocks_);
        for (auto& cell : merged) {
            if (cell.canonical_name == "redis.error_phase" &&
                cell.state == FieldState::kPresent &&
                std::holds_alternative<std::string>(*cell.value) &&
                std::get<std::string>(*cell.value) == "statement") {
                cell = FieldCell::Absent("redis.error_phase",
                                         WitnessType::kDerivedProtocolState);
            }
            put(obs, cell.canonical_name, cell);
        }
    } else if (protocol_fault_) {
        set_absent_local("redis.error_code");
        put(obs, "redis.error_phase", present_string("protocol"));
        set_absent_local("redis.error_message_sha256");
    } else if (fault_flag) {
        unobserved("redis.error_code", fault);
        unobserved("redis.error_phase", fault);
        unobserved("redis.error_message_sha256", fault);
    } else {
        set_absent_local("redis.error_code");
        set_absent_local("redis.error_phase");
        set_absent_local("redis.error_message_sha256");
    }

    if (fault_flag) {
        for (const char* name : kSessionOutputFields) {
            if (!has_field(obs, name)) unobserved(name, fault);
        }    }
    for (const auto reason : faults) add_reason(obs, reason);
    return obs;
}

Observation Decoder::build_command_observation(const PendingCommand& cmd,
                                               bool truncated,
                                               ReasonCode trunc_reason,
                                               bool has_trunc_reason,
                                               bool partial_request) const {
    Observation obs;
    obs.protocol = Protocol::kRedis;
    obs.record_kind = RecordKind::kCommand;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.pipeline_index = cmd.pipeline_index;
    obs.analyzer_component = "xbits/db/redis";
    obs.analyzer_version = "0.1.0";

    put(obs, "redis.pipeline_index", present_uint(cmd.pipeline_index));
    if (partial_request) {
        put(obs, "redis.command", not_observed_field(trunc_reason));
        put(obs, "redis.subcommand", not_observed_field(trunc_reason));
        put(obs, "redis.argc", not_observed_field(trunc_reason));
        put(obs, "redis.key_sha256", not_observed_field(trunc_reason));
        put(obs, "redis.key_redacted", not_observed_field(trunc_reason));
        put(obs, "redis.key_bytes", not_observed_field(trunc_reason));
        put(obs, "redis.payload_bytes", not_observed_field(trunc_reason));
        put(obs, "redis.eval_script_sha256", not_observed_field(trunc_reason));
        if (has_trunc_reason) add_reason(obs, trunc_reason);
        return obs;
    }

    if (!cmd.command.empty()) {
        put(obs, "redis.command", present_string(cmd.command));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.command", not_observed_field(trunc_reason));
    } else {
        put(obs, "redis.command", absent_field());
    }
    if (cmd.subcommand_present) {
        put(obs, "redis.subcommand", present_string(cmd.subcommand));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.subcommand", not_observed_field(trunc_reason));
    } else {
        put(obs, "redis.subcommand", absent_field());
    }
    if (cmd.argc_present) {
        put(obs, "redis.argc", present_uint(cmd.argc));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.argc", not_observed_field(trunc_reason));
    } else {
        put(obs, "redis.argc", absent_field());
    }
    if (cmd.has_key) {
        put(obs, "redis.key_sha256", present_string(cmd.key_sha256));
        if (cmd.key_redacted && IsSafeRedisRedactedKey("***")) {
            put(obs, "redis.key_redacted", present_string("***"));
        } else {
            put(obs, "redis.key_redacted",
                not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        }
        put(obs, "redis.key_bytes", present_uint(cmd.key_bytes));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.key_sha256", not_observed_field(trunc_reason));
        put(obs, "redis.key_redacted", not_observed_field(trunc_reason));
        put(obs, "redis.key_bytes", not_observed_field(trunc_reason));
    } else {
        put(obs, "redis.key_sha256", absent_field());
        put(obs, "redis.key_redacted", absent_field());
        put(obs, "redis.key_bytes", absent_field());
    }
    if (cmd.payload_present) {
        put(obs, "redis.payload_bytes", present_uint(cmd.payload_bytes));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.payload_bytes", not_observed_field(trunc_reason));
    } else {
        put(obs, "redis.payload_bytes", absent_field());
    }
    if (cmd.eval_present) {
        put(obs, "redis.eval_script_sha256",
            present_string(cmd.eval_script_sha256));
    } else if (truncated && has_trunc_reason) {
        put(obs, "redis.eval_script_sha256", not_observed_field(trunc_reason));
    } else if (cmd.eval_applicable) {
        put(obs, "redis.eval_script_sha256", absent_field());
    } else {
        put(obs, "redis.eval_script_sha256", not_applicable_field());
    }
    if (has_trunc_reason) add_reason(obs, trunc_reason);
    return obs;
}

Observation Decoder::build_result_set_observation(const PendingCommand& cmd,
                                                  bool truncated,
                                                  ReasonCode trunc_reason,
                                                  bool has_trunc_reason) const {
    Observation obs;
    obs.protocol = Protocol::kRedis;
    obs.record_kind = RecordKind::kResultSet;
    obs.capture_ts_ns = static_cast<std::uint64_t>(
        last_ts_ns_ > 0 ? last_ts_ns_ : 1);
    obs.pipeline_index = cmd.pipeline_index;
    obs.analyzer_component = "xbits/db/redis";
    obs.analyzer_version = "0.1.0";

    put(obs, "redis.pipeline_index", present_uint(cmd.pipeline_index));

    if (!cmd.reply_received) {
        if (truncated && has_trunc_reason) {
            put(obs, "redis.reply_type", not_observed_field(trunc_reason));
            put(obs, "redis.reply_payload_bytes",
                not_observed_field(trunc_reason));
            put(obs, "redis.error_code", not_observed_field(trunc_reason));
            put(obs, "redis.error_phase", not_observed_field(trunc_reason));
            put(obs, "redis.error_message_sha256",
                not_observed_field(trunc_reason));
        } else {
            put(obs, "redis.reply_type", absent_field());
            put(obs, "redis.reply_payload_bytes", absent_field());
            put(obs, "redis.error_code", absent_field());
            put(obs, "redis.error_phase", absent_field());
            put(obs, "redis.error_message_sha256", absent_field());
        }
        if (has_trunc_reason) add_reason(obs, trunc_reason);
        return obs;
    }

    if (cmd.reply_type_enum_unknown) {
        put(obs, "redis.reply_type",
            not_observed_field(ReasonCode::kFieldEnumUnknown));
        put(obs, "redis.reply_payload_bytes",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
    } else if (cmd.reply_type_decode_unsupported) {
        put(obs, "redis.reply_type",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
        put(obs, "redis.reply_payload_bytes",
            not_observed_field(ReasonCode::kFieldDecodeUnsupported));
    } else {
        if (cmd.reply_type_present) {
            put(obs, "redis.reply_type", present_string(cmd.reply_type));
        } else if (has_trunc_reason) {
            put(obs, "redis.reply_type", not_observed_field(trunc_reason));
        } else {
            put(obs, "redis.reply_type", absent_field());
        }
        if (cmd.reply_payload_present) {
            put(obs, "redis.reply_payload_bytes",
                present_uint(cmd.reply_payload_bytes));
        } else if (has_trunc_reason) {
            put(obs, "redis.reply_payload_bytes",
                not_observed_field(trunc_reason));
        } else {
            put(obs, "redis.reply_payload_bytes", absent_field());
        }
    }

    if (!cmd.error_blocks.empty()) {
        const std::string_view names[] = {
            "redis.error_code", "redis.error_phase", "redis.error_message_sha256"};
        auto merged = MergeMultiErrorFields(names, cmd.error_blocks);
        for (auto& cell : merged) {
            put(obs, cell.canonical_name, cell);
        }
    } else if (cmd.protocol_fault) {
        put(obs, "redis.error_code", absent_field());
        put(obs, "redis.error_phase", present_string("protocol"));
        put(obs, "redis.error_message_sha256", absent_field());
        add_reason(obs, ReasonCode::kFieldDecodeUnsupported);
    } else {
        put(obs, "redis.error_code", absent_field());
        put(obs, "redis.error_phase", absent_field());
        put(obs, "redis.error_message_sha256", absent_field());
    }
    if (has_trunc_reason) add_reason(obs, trunc_reason);
    return obs;
}

} // namespace xbits::db::redis

namespace xbits::db::redis {
namespace {
struct DecoderRegistrar {
    DecoderRegistrar() {
        DecoderRegistry::Instance().Register(
            Protocol::kRedis,
            std::string(AnalyzerComponent(Protocol::kRedis)),
            [] { return std::make_unique<Decoder>(); });
    }
};
const DecoderRegistrar kDecoderRegistrar;
} // namespace
} // namespace xbits::db::redis
