#include "common/session.h"

#include <arpa/inet.h>

#include <array>
#include <cstddef>
#include <limits>
#include <string>

#include "common/sha256.h"

namespace xbits::db {
namespace {

bool IsAllowedEventIdCharacter(char value) noexcept {
    return (value >= 'A' && value <= 'Z') ||
           (value >= 'a' && value <= 'z') ||
           (value >= '0' && value <= '9') || value == '.' || value == '_' ||
           value == ':' || value == '/' || value == '@' || value == '+' ||
           value == '-';
}

bool IsValidEventId(std::string_view value) noexcept {
    if (value.empty() || value.size() > 128) {
        return false;
    }
    for (const char character : value) {
        if (!IsAllowedEventIdCharacter(character)) {
            return false;
        }
    }
    return true;
}

bool IsValidSafeToken(std::string_view value, std::size_t maximum) noexcept {
    if (value.empty() || value.size() > maximum) {
        return false;
    }
    for (const unsigned char character : value) {
        if (character < 0x21 || character > 0x7e) {
            return false;
        }
    }
    return true;
}

bool IsValidAnalyzerComponent(std::string_view value) noexcept {
    return value == "xbits/db/postgresql" || value == "xbits/db/redis" ||
           value == "xbits/db/mysql" || value == "xbits/db/mssql" ||
           value == "xbits/db/oracle";
}

bool IsValidIpText(std::string_view value) noexcept {
    // Validate numeric IPv4/IPv6 literals in-process.  Scoped IPv6 text and
    // host names are deliberately rejected so session-key inputs are
    // unambiguous and cannot depend on resolver state.
    if (value.empty() || value.size() > 45) {
        return false;
    }
    if (value.find('\0') != std::string_view::npos ||
        value.find('%') != std::string_view::npos) {
        return false;
    }
    const std::string text(value);
    std::array<unsigned char, 16> buffer{};
    return inet_pton(AF_INET, text.c_str(), buffer.data()) == 1 ||
           inet_pton(AF_INET6, text.c_str(), buffer.data()) == 1;
}

void AppendJsonString(std::string_view value, std::string* output) {
    static constexpr char kHex[] = "0123456789abcdef";
    output->push_back('"');
    for (const unsigned char character : value) {
        switch (character) {
        case '"': output->append("\\\""); break;
        case '\\': output->append("\\\\"); break;
        case '\b': output->append("\\b"); break;
        case '\f': output->append("\\f"); break;
        case '\n': output->append("\\n"); break;
        case '\r': output->append("\\r"); break;
        case '\t': output->append("\\t"); break;
        default:
            if (character < 0x20) {
                output->append("\\u00");
                output->push_back(kHex[character >> 4]);
                output->push_back(kHex[character & 0x0f]);
            } else {
                output->push_back(static_cast<char>(character));
            }
            break;
        }
    }
    output->push_back('"');
}

bool ValidateSessionInputs(const SessionBinding& binding,
                           std::string* diagnostic) {
    auto fail = [&](std::string message) {
        if (diagnostic != nullptr) {
            *diagnostic = std::move(message);
        }
        return false;
    };
    if (binding.schema != kDbSessionSchema) {
        return fail("db_session/schema must equal xbits.db-session/v1");
    }
    if (!IsValidEventId(binding.engine_id)) {
        return fail("db_session/engine_id is missing or invalid");
    }
    if (!IsValidEventId(binding.capture_scope_id)) {
        return fail("db_session/capture_scope_id is missing or invalid");
    }
    if (!IsValidAnalyzerComponent(binding.analyzer_component)) {
        return fail("db_session/analyzer_component is not an approved component");
    }
    if (!IsValidSafeToken(binding.analyzer_version, 128)) {
        return fail("db_session/analyzer_version is missing or invalid");
    }
    if (binding.session_start_ts_ns == 0) {
        return fail("db_session/session_start_ts_ns must be positive");
    }
    if (binding.method == SessionMethod::kUid) {
        if (!binding.zeek_uid.has_value() ||
            !IsValidSafeToken(*binding.zeek_uid, 256)) {
            return fail("uid method requires a safe non-empty zeek_uid");
        }
        if (binding.fallback.has_value()) {
            return fail("uid method forbids tuple fallback");
        }
        return true;
    }
    if (binding.zeek_uid.has_value()) {
        return fail("tuple method requires zeek_uid to be absent or null");
    }
    if (!binding.fallback.has_value()) {
        return fail("tuple method requires fallback identity");
    }
    const TupleFallback& fallback = *binding.fallback;
    if (fallback.transport != "tcp") {
        return fail("db_session/fallback/transport must equal tcp");
    }
    if (!IsValidIpText(fallback.orig_h) || !IsValidIpText(fallback.resp_h)) {
        return fail("db_session/fallback requires valid IP text");
    }
    if (fallback.orig_p == 0 || fallback.orig_p > 65535 ||
        fallback.resp_p == 0 || fallback.resp_p > 65535) {
        return fail("db_session/fallback ports must be 1..65535");
    }
    if (fallback.first_packet_ts_ns == 0 ||
        fallback.first_packet_ts_ns != binding.session_start_ts_ns) {
        return fail("db_session/fallback/first_packet_ts_ns must equal session_start_ts_ns");
    }
    return true;
}

} // namespace

std::optional<std::string> ComputeSessionKey(const SessionBinding& binding,
                                             std::string* diagnostic) {
    if (!ValidateSessionInputs(binding, diagnostic)) {
        return std::nullopt;
    }

    std::string canonical;
    canonical.reserve(256);
    canonical.push_back('[');
    AppendJsonString("dbk-v1", &canonical);
    canonical.append(binding.method == SessionMethod::kUid
                         ? ",\"uid\","
                         : ",\"tuple\",");
    AppendJsonString(binding.engine_id, &canonical);
    canonical.push_back(',');
    AppendJsonString(binding.analyzer_component, &canonical);
    canonical.push_back(',');
    AppendJsonString(binding.capture_scope_id, &canonical);

    if (binding.method == SessionMethod::kUid) {
        canonical.push_back(',');
        AppendJsonString(*binding.zeek_uid, &canonical);
    } else {
        const TupleFallback& fallback = *binding.fallback;
        canonical.push_back(',');
        AppendJsonString(fallback.transport, &canonical);
        canonical.push_back(',');
        AppendJsonString(fallback.orig_h, &canonical);
        canonical.push_back(',');
        canonical.append(std::to_string(fallback.orig_p));
        canonical.push_back(',');
        AppendJsonString(fallback.resp_h, &canonical);
        canonical.push_back(',');
        canonical.append(std::to_string(fallback.resp_p));
        canonical.push_back(',');
        canonical.append(std::to_string(fallback.first_packet_ts_ns));
    }
    canonical.push_back(']');
    return std::string("dbk1:") + Sha256Hex(canonical);
}

SessionBuildResult BuildUidSession(std::string engine_id,
                                   std::string capture_scope_id,
                                   std::string analyzer_component,
                                   std::string analyzer_version,
                                   std::string zeek_uid,
                                   std::uint64_t session_start_ts_ns) {
    SessionBuildResult result;
    result.binding.engine_id = std::move(engine_id);
    result.binding.capture_scope_id = std::move(capture_scope_id);
    result.binding.analyzer_component = std::move(analyzer_component);
    result.binding.analyzer_version = std::move(analyzer_version);
    result.binding.session_start_ts_ns = session_start_ts_ns;
    result.binding.method = SessionMethod::kUid;
    result.binding.zeek_uid = std::move(zeek_uid);
    const auto key = ComputeSessionKey(result.binding, &result.diagnostic);
    if (key.has_value()) {
        result.binding.session_key = *key;
        result.diagnostic.clear();
    }
    return result;
}

SessionBuildResult BuildTupleSession(std::string engine_id,
                                     std::string capture_scope_id,
                                     std::string analyzer_component,
                                     std::string analyzer_version,
                                     std::string transport,
                                     std::string orig_h,
                                     std::uint32_t orig_p,
                                     std::string resp_h,
                                     std::uint32_t resp_p,
                                     std::uint64_t first_packet_ts_ns) {
    SessionBuildResult result;
    result.binding.engine_id = std::move(engine_id);
    result.binding.capture_scope_id = std::move(capture_scope_id);
    result.binding.analyzer_component = std::move(analyzer_component);
    result.binding.analyzer_version = std::move(analyzer_version);
    result.binding.session_start_ts_ns = first_packet_ts_ns;
    result.binding.method = SessionMethod::kTuple;
    result.binding.fallback = TupleFallback{
        std::move(transport), std::move(orig_h), orig_p,
        std::move(resp_h), resp_p, first_packet_ts_ns};
    const auto key = ComputeSessionKey(result.binding, &result.diagnostic);
    if (key.has_value()) {
        result.binding.session_key = *key;
        result.diagnostic.clear();
    }
    return result;
}

} // namespace xbits::db
