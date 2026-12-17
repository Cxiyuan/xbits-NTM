#include "common/algorithms.h"

#include <algorithm>
#include <array>

#include "common/sha256.h"
#include "common/unicode.h"

namespace xbits::db {
namespace {

constexpr std::size_t kSqlTemplateMaxCodepoints = 4096;
constexpr std::size_t kProcNameMaxCodepoints = 256;

bool IsAsciiIdent(char32_t codepoint) noexcept {
    return (codepoint >= U'A' && codepoint <= U'Z') ||
           (codepoint >= U'a' && codepoint <= U'z') ||
           (codepoint >= U'0' && codepoint <= U'9') ||
           codepoint == U'_' || codepoint == U'$';
}

bool IsSqlIdent(char32_t codepoint) noexcept {
    // Deliberately ASCII-only lexical classes; non-ASCII code points are data
    // and are never treated as identifiers, digits, or whitespace.
    return IsAsciiIdent(codepoint);
}

bool IsAsciiDigit(char32_t codepoint) noexcept {
    return codepoint >= U'0' && codepoint <= U'9';
}

bool IsHexDigit(char32_t codepoint) noexcept {
    return IsAsciiDigit(codepoint) ||
           (codepoint >= U'A' && codepoint <= U'F') ||
           (codepoint >= U'a' && codepoint <= U'f');
}

bool IsSqlWhitespace(char32_t codepoint) noexcept {
    return codepoint == U' ' || codepoint == U'\t' || codepoint == U'\n' ||
           codepoint == U'\r' || codepoint == U'\f' || codepoint == U'\v';
}

bool IsIntroducer(char32_t codepoint) noexcept {
    return codepoint == U'E' || codepoint == U'e' ||
           codepoint == U'N' || codepoint == U'n' ||
           codepoint == U'B' || codepoint == U'b' ||
           codepoint == U'X' || codepoint == U'x';
}

bool ScanQuoted(std::u32string_view sql,
                std::size_t quote_offset,
                char32_t quote,
                std::size_t* next) noexcept {
    std::size_t offset = quote_offset + 1;
    while (offset < sql.size()) {
        if (sql[offset] == U'\\') {
            if (offset + 1 >= sql.size()) {
                return false;
            }
            offset += 2;
            continue;
        }
        if (sql[offset] == quote) {
            if (offset + 1 < sql.size() && sql[offset + 1] == quote) {
                offset += 2;
                continue;
            }
            *next = offset + 1;
            return true;
        }
        ++offset;
    }
    return false;
}

std::optional<std::size_t> MatchDollarTag(std::u32string_view sql,
                                          std::size_t offset) noexcept {
    if (offset >= sql.size() || sql[offset] != U'$') {
        return std::nullopt;
    }
    std::size_t end = offset + 1;
    if (end < sql.size() && sql[end] == U'$') {
        return end + 1;
    }
    if (end >= sql.size()) {
        return std::nullopt;
    }
    const char32_t first = sql[end];
    if (!((first >= U'A' && first <= U'Z') ||
          (first >= U'a' && first <= U'z') || first == U'_')) {
        return std::nullopt;
    }
    ++end;
    while (end < sql.size()) {
        const char32_t current = sql[end];
        if ((current >= U'A' && current <= U'Z') ||
            (current >= U'a' && current <= U'z') ||
            IsAsciiDigit(current) || current == U'_') {
            ++end;
            continue;
        }
        break;
    }
    if (end >= sql.size() || sql[end] != U'$') {
        return std::nullopt;
    }
    return end + 1;
}

std::optional<std::size_t> MatchAsciiHexNumber(
    std::u32string_view sql, std::size_t offset) noexcept {
    if (offset + 2 > sql.size() || sql[offset] != U'0' ||
        sql[offset + 1] != U'x') {
        return std::nullopt;
    }
    std::size_t end = offset + 2;
    while (end < sql.size() && IsHexDigit(sql[end])) {
        ++end;
    }
    if (end == offset + 2) {
        return std::nullopt;
    }
    return end;
}

std::optional<std::size_t> MatchDecimalNumber(
    std::u32string_view sql, std::size_t offset) noexcept {
    std::size_t end = offset;
    bool has_digits = false;
    if (end < sql.size() && IsAsciiDigit(sql[end])) {
        has_digits = true;
        do {
            ++end;
        } while (end < sql.size() && IsAsciiDigit(sql[end]));
        if (end < sql.size() && sql[end] == U'.') {
            ++end;
            while (end < sql.size() && IsAsciiDigit(sql[end])) {
                ++end;
            }
        }
    } else if (end < sql.size() && sql[end] == U'.' &&
               end + 1 < sql.size() && IsAsciiDigit(sql[end + 1])) {
        has_digits = true;
        ++end;
        while (end < sql.size() && IsAsciiDigit(sql[end])) {
            ++end;
        }
    }
    if (!has_digits) {
        return std::nullopt;
    }
    if (end < sql.size() && (sql[end] == U'e' || sql[end] == U'E')) {
        std::size_t exponent = end + 1;
        if (exponent < sql.size() &&
            (sql[exponent] == U'+' || sql[exponent] == U'-')) {
            ++exponent;
        }
        const std::size_t digits_begin = exponent;
        while (exponent < sql.size() && IsAsciiDigit(sql[exponent])) {
            ++exponent;
        }
        if (exponent > digits_begin) {
            end = exponent;
        }
    }
    return end;
}

SqlTemplateResult SqlFailure(AlgorithmStatus status) {
    SqlTemplateResult result;
    result.status = status;
    return result;
}

} // namespace

std::string_view AlgorithmReason(AlgorithmStatus status) noexcept {
    switch (status) {
    case AlgorithmStatus::kOk: return "";
    case AlgorithmStatus::kMalformedRecord: return "R_MALFORMED_RECORD";
    case AlgorithmStatus::kDecodeUnsupported:
        return "R_FIELD_DECODE_UNSUPPORTED";
    }
    return "";
}

SqlTemplateResult NormalizeSqlTemplateUnicode(std::u32string_view sql) {
    if (sql.find(U'\0') != std::u32string_view::npos) {
        return SqlFailure(AlgorithmStatus::kMalformedRecord);
    }
    std::u32string output;
    output.reserve(sql.size());
    std::size_t offset = 0;
    while (offset < sql.size()) {
        const char32_t current = sql[offset];
        const char32_t next = offset + 1 < sql.size() ? sql[offset + 1] : 0;
        const char32_t previous = offset > 0 ? sql[offset - 1] : 0;
        const bool previous_ident =
            offset > 0 && IsSqlIdent(previous);

        if (IsIntroducer(current) && next == U'\'' && !previous_ident) {
            std::size_t end = 0;
            if (!ScanQuoted(sql, offset + 1, U'\'', &end)) {
                return SqlFailure(AlgorithmStatus::kMalformedRecord);
            }
            output.push_back(U'?');
            offset = end;
            continue;
        }

        if (current == U'\'' || current == U'"' || current == U'`') {
            std::size_t end = 0;
            if (!ScanQuoted(sql, offset, current, &end)) {
                return SqlFailure(AlgorithmStatus::kMalformedRecord);
            }
            output.push_back(U'?');
            offset = end;
            continue;
        }

        if (current == U'$') {
            if (const auto tag_end = MatchDollarTag(sql, offset);
                tag_end.has_value()) {
                const std::u32string_view tag =
                    sql.substr(offset, *tag_end - offset);
                std::size_t search = *tag_end;
                bool found = false;
                while (search + tag.size() <= sql.size()) {
                    if (sql.substr(search, tag.size()) == tag) {
                        found = true;
                        break;
                    }
                    ++search;
                }
                if (!found) {
                    return SqlFailure(AlgorithmStatus::kMalformedRecord);
                }
                output.push_back(U'?');
                offset = search + tag.size();
                continue;
            }
            output.push_back(current);
            ++offset;
            continue;
        }

        if (current == U'-' && next == U'-') {
            output.push_back(U' ');
            std::size_t end = offset + 2;
            while (end < sql.size() && sql[end] != U'\n') {
                ++end;
            }
            offset = end;
            continue;
        }

        if (current == U'#') {
            return SqlFailure(AlgorithmStatus::kMalformedRecord);
        }

        if (current == U'/' && next == U'*') {
            std::size_t end = offset + 2;
            bool closed = false;
            while (end < sql.size()) {
                if (end + 1 < sql.size() && sql[end] == U'/' &&
                    sql[end + 1] == U'*') {
                    return SqlFailure(AlgorithmStatus::kMalformedRecord);
                }
                if (end + 1 < sql.size() && sql[end] == U'*' &&
                    sql[end + 1] == U'/') {
                    closed = true;
                    end += 2;
                    break;
                }
                ++end;
            }
            if (!closed) {
                return SqlFailure(AlgorithmStatus::kMalformedRecord);
            }
            output.push_back(U' ');
            offset = end;
            continue;
        }

        if ((IsAsciiDigit(current) ||
             (current == U'.' && IsAsciiDigit(next))) &&
            !previous_ident) {
            const auto number_end =
                current == U'0' && next == U'x'
                    ? MatchAsciiHexNumber(sql, offset)
                    : MatchDecimalNumber(sql, offset);
            if (number_end.has_value() &&
                (*number_end == sql.size() ||
                 !IsSqlIdent(sql[*number_end]))) {
                output.push_back(U'?');
                offset = *number_end;
                continue;
            }
        }

        output.push_back(current);
        ++offset;
    }

    std::u32string collapsed;
    collapsed.reserve(output.size());
    for (const char32_t codepoint : output) {
        if (IsSqlWhitespace(codepoint)) {
            if (!collapsed.empty() && collapsed.back() != U' ') {
                collapsed.push_back(U' ');
            }
        } else {
            collapsed.push_back(codepoint);
        }
    }
    while (!collapsed.empty() && collapsed.back() == U' ') {
        collapsed.pop_back();
    }
    if (!collapsed.empty() && collapsed.back() == U';') {
        collapsed.pop_back();
        while (!collapsed.empty() && collapsed.back() == U' ') {
            collapsed.pop_back();
        }
    }
    if (collapsed.empty()) {
        return SqlFailure(AlgorithmStatus::kMalformedRecord);
    }
    if (collapsed.size() > kSqlTemplateMaxCodepoints) {
        return SqlFailure(AlgorithmStatus::kDecodeUnsupported);
    }

    SqlTemplateResult result;
    if (!EncodeUtf8(collapsed, &result.sql_template)) {
        return SqlFailure(AlgorithmStatus::kMalformedRecord);
    }
    result.status = AlgorithmStatus::kOk;
    result.sha256 = Sha256Hex(result.sql_template);
    return result;
}

SqlTemplateResult NormalizeSqlTemplateUtf8(std::string_view sql) {
    std::u32string codepoints;
    if (!DecodeUtf8(sql, &codepoints)) {
        return SqlFailure(AlgorithmStatus::kMalformedRecord);
    }
    return NormalizeSqlTemplateUnicode(codepoints);
}

SqlTemplateResult NormalizeSqlTemplateUtf16Le(
    std::span<const std::uint8_t> bytes) {
    std::u32string codepoints;
    if (!DecodeUtf16Le(bytes, &codepoints)) {
        return SqlFailure(AlgorithmStatus::kMalformedRecord);
    }
    return NormalizeSqlTemplateUnicode(codepoints);
}

SqlTemplateResult NormalizeSqlTemplate(std::string_view sql) {
    return NormalizeSqlTemplateUtf8(sql);
}

ProcNameResult NormalizeRpcProcNameUnicode(std::u32string_view name) {
    ProcNameResult result;
    if (name.empty()) {
        return result;
    }
    for (const char32_t codepoint : name) {
        if (codepoint == 0) {
            return result;
        }
    }
    const std::u32string emitted =
        TruncateCodepoints(name, kProcNameMaxCodepoints);
    if (!EncodeUtf8(emitted, &result.proc_name)) {
        return result;
    }
    result.status = AlgorithmStatus::kOk;
    result.sha256 = Sha256Hex(result.proc_name);
    return result;
}

ProcNameResult NormalizeRpcProcNameUtf8(std::string_view name) {
    std::u32string codepoints;
    if (!DecodeUtf8(name, &codepoints)) {
        return ProcNameResult{};
    }
    return NormalizeRpcProcNameUnicode(codepoints);
}

ProcNameResult NormalizeRpcProcNameUtf16Le(
    std::span<const std::uint8_t> bytes) {
    std::u32string codepoints;
    if (!DecodeUtf16Le(bytes, &codepoints)) {
        return ProcNameResult{};
    }
    return NormalizeRpcProcNameUnicode(codepoints);
}

std::string HashErrorMessage(std::span<const std::uint8_t> bytes) {
    return Sha256Hex(bytes);
}

RedisKeyResult HashRedisKey(std::span<const std::uint8_t> raw_key) {
    return RedisKeyResult{raw_key.size(), Sha256Hex(raw_key)};
}

bool IsSafeRedisRedactedKey(std::string_view value) noexcept {
    if (value == "***" || value == "[redacted]") {
        return true;
    }
    if (value.size() < 4 ||
        !((value[0] >= 'A' && value[0] <= 'Z') ||
          (value[0] >= 'a' && value[0] <= 'z'))) {
        return false;
    }
    std::size_t prefix_end = 1;
    while (prefix_end < value.size() && prefix_end < 8) {
        const char current = value[prefix_end];
        if ((current >= 'A' && current <= 'Z') ||
            (current >= 'a' && current <= 'z') || current == '_' ||
            current == '.' || current == ':' || current == '/' ||
            current == '@' || current == '-') {
            ++prefix_end;
            continue;
        }
        break;
    }
    const std::string_view suffix = value.substr(prefix_end);
    std::size_t stars = 0;
    while (stars < suffix.size() && suffix[stars] == '*') {
        ++stars;
    }
    if (stars == suffix.size()) {
        return stars >= 3;
    }
    if (stars != 0) {
        return false;
    }
    static constexpr std::string_view kEllipsis = "\xe2\x80\xa6";
    std::size_t offset = 0;
    std::size_t count = 0;
    while (offset < suffix.size() && suffix.substr(offset, kEllipsis.size()) == kEllipsis) {
        offset += kEllipsis.size();
        ++count;
    }
    return offset == suffix.size() && count >= 1 && count <= 3;
}

} // namespace xbits::db
