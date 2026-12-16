#include "tns_crypto.h"

// PRIVATE TEMPORARY implementation of sql-template-v1 / SHA-256 for standalone
// decoder tests.  Replace with shared PR-1/PR-2 normalization + golden-vector
// implementation on rebase; do not keep two long-term rule sets.

#include <array>
#include <cstring>
#include <vector>

namespace xbits::db::tns {
namespace {

constexpr std::array<std::uint32_t, 64> kSha256K{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline std::uint32_t Rotr(std::uint32_t x, int n) noexcept {
    return (x >> n) | (x << (32 - n));
}

void Sha256Block(std::array<std::uint32_t, 8>& h, const std::uint8_t* block) {
    std::uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
               (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<std::uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        const std::uint32_t s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
        const std::uint32_t s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
        const std::uint32_t ch = (e & f) ^ (~e & g);
        const std::uint32_t t1 = hh + s1 + ch + kSha256K[i] + w[i];
        const std::uint32_t s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t t2 = s0 + maj;
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

bool IsAsciiIdent(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

bool IsAsciiWs(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

bool IsDigit(unsigned char c) noexcept { return c >= '0' && c <= '9'; }

} // namespace

std::string Sha256Hex(std::string_view bytes) {
    std::array<std::uint32_t, 8> h{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::vector<std::uint8_t> msg(bytes.begin(), bytes.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(msg.size()) * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) {
        msg.push_back(0);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xff));
    }
    for (std::size_t off = 0; off < msg.size(); off += 64) {
        Sha256Block(h, msg.data() + off);
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (std::uint32_t v : h) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            out.push_back(kHex[(v >> shift) & 0xf]);
        }
    }
    return out;
}

bool ValidUtf8(std::string_view input) noexcept {
    std::size_t i = 0;
    while (i < input.size()) {
        const auto c = static_cast<unsigned char>(input[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t n = 0;
        std::uint32_t cp = 0;
        if ((c & 0xe0) == 0xc0) { n = 1; cp = c & 0x1f; }
        else if ((c & 0xf0) == 0xe0) { n = 2; cp = c & 0x0f; }
        else if ((c & 0xf8) == 0xf0) { n = 3; cp = c & 0x07; }
        else { return false; }
        if (i + n >= input.size()) return false;
        for (std::size_t j = 1; j <= n; ++j) {
            const auto cc = static_cast<unsigned char>(input[i + j]);
            if ((cc & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3f);
        }
        if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) ||
            (n == 3 && cp < 0x10000) || cp > 0x10ffff ||
            (cp >= 0xd800 && cp <= 0xdfff)) {
            return false;
        }
        i += n + 1;
    }
    return true;
}

std::size_t Utf8ScalarCount(std::string_view input) noexcept {
    std::size_t count = 0;
    for (unsigned char c : input) {
        if ((c & 0xc0) != 0x80) {
            ++count;
        }
    }
    return count;
}

namespace {

SqlTemplateResult NormalizeSqlTemplateImpl(std::string_view sql) {
    SqlTemplateResult result;
    if (!ValidUtf8(sql) || sql.find('\0') != std::string_view::npos) {
        result.status = SqlTemplateStatus::kMalformedRecord;
        return result;
    }
    std::string out;
    out.reserve(sql.size());
    const std::size_t n = sql.size();
    std::size_t i = 0;
    auto fail = [&](SqlTemplateStatus st) {
        result.status = st;
        result.sql_template.clear();
        result.sql_sha256.clear();
        return result;
    };
    // Scan quoted token starting at index qpos (the quote char). Returns index
    // just past closing quote, or npos on malformed.
    auto scan_quoted = [&](std::size_t qpos, char quote) -> std::size_t {
        std::size_t j = qpos + 1;
        while (j < n) {
            if (sql[j] == '\\') {
                if (j + 1 >= n) return std::string_view::npos;
                j += 2;
                continue;
            }
            if (sql[j] == quote) {
                if (j + 1 < n && sql[j + 1] == quote) {
                    j += 2;
                    continue;
                }
                return j + 1;
            }
            ++j;
        }
        return std::string_view::npos;
    };
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(sql[i]);
        const unsigned char nxt = (i + 1 < n) ? static_cast<unsigned char>(sql[i + 1]) : 0;
        // 1. introducer E/e/N/n/B/b/X/x immediately before quote at identifier boundary.
        if ((c == 'E' || c == 'e' || c == 'N' || c == 'n' || c == 'B' || c == 'b' ||
             c == 'X' || c == 'x') && nxt == '\'' &&
            (i == 0 || !IsAsciiIdent(static_cast<unsigned char>(sql[i - 1])))) {
            const auto end = scan_quoted(i + 1, '\'');
            if (end == std::string_view::npos) return fail(SqlTemplateStatus::kMalformedRecord);
            out.push_back('?');
            i = end;
            continue;
        }
        // 2. plain quotes
        if (sql[i] == '\'' || sql[i] == '"' || sql[i] == '`') {
            const auto end = scan_quoted(i, sql[i]);
            if (end == std::string_view::npos) return fail(SqlTemplateStatus::kMalformedRecord);
            out.push_back('?');
            i = end;
            continue;
        }
        // 3. PostgreSQL dollar quote
        if (sql[i] == '$') {
            std::size_t tag_end = i + 1;
            bool valid_tag = true;
            if (tag_end < n && sql[tag_end] == '$') {
                // $$ tag
            } else if (tag_end < n && ((sql[tag_end] >= 'A' && sql[tag_end] <= 'Z') ||
                                       (sql[tag_end] >= 'a' && sql[tag_end] <= 'z') ||
                                       sql[tag_end] == '_')) {
                ++tag_end;
                while (tag_end < n && ((sql[tag_end] >= 'A' && sql[tag_end] <= 'Z') ||
                                       (sql[tag_end] >= 'a' && sql[tag_end] <= 'z') ||
                                       IsDigit(static_cast<unsigned char>(sql[tag_end])) ||
                                       sql[tag_end] == '_')) {
                    ++tag_end;
                }
                if (tag_end >= n || sql[tag_end] != '$') valid_tag = false;
            } else {
                valid_tag = false;
            }
            if (valid_tag) {
                const std::string_view tag = sql.substr(i, tag_end - i + 1);
                const auto end = sql.find(tag, tag_end + 1);
                if (end == std::string_view::npos) return fail(SqlTemplateStatus::kMalformedRecord);
                out.push_back('?');
                i = end + tag.size();
                continue;
            }
            out.push_back('$');
            ++i;
            continue;
        }
        // 4. -- line comment to newline (newline not consumed)
        if (sql[i] == '-' && nxt == '-') {
            const auto nl = sql.find('\n', i + 2);
            out.push_back(' ');
            i = (nl == std::string_view::npos) ? n : nl;
            continue;
        }
        // 5. # comment outside quotes fail-closed
        if (sql[i] == '#') {
            return fail(SqlTemplateStatus::kMalformedRecord);
        }
        // 6. single-level /* ... */ block comment; nested or unclosed fail
        if (sql[i] == '/' && nxt == '*') {
            std::size_t j = i + 2;
            bool closed = false;
            while (j < n) {
                if (j + 1 < n && sql[j] == '/' && sql[j + 1] == '*') {
                    return fail(SqlTemplateStatus::kMalformedRecord);
                }
                if (j + 1 < n && sql[j] == '*' && sql[j + 1] == '/') {
                    out.push_back(' ');
                    i = j + 2;
                    closed = true;
                    break;
                }
                ++j;
            }
            if (!closed) return fail(SqlTemplateStatus::kMalformedRecord);
            continue;
        }
        // 7. numeric literal at identifier boundary
        if ((IsDigit(c) || (c == '.' && IsDigit(nxt))) &&
            (i == 0 || !IsAsciiIdent(static_cast<unsigned char>(sql[i - 1])))) {
            std::size_t j = i;
            bool matched = false;
            if (c == '0' && nxt == 'x') {
                std::size_t k = i + 2;
                while (k < n && ((sql[k] >= '0' && sql[k] <= '9') ||
                                 (sql[k] >= 'A' && sql[k] <= 'F') ||
                                 (sql[k] >= 'a' && sql[k] <= 'f'))) {
                    ++k;
                }
                if (k > i + 2 &&
                    (k >= n || !IsAsciiIdent(static_cast<unsigned char>(sql[k])))) {
                    j = k;
                    matched = true;
                }
            } else {
                std::size_t k = i;
                if (sql[k] == '.') {
                    ++k;
                    while (k < n && IsDigit(static_cast<unsigned char>(sql[k]))) ++k;
                } else {
                    while (k < n && IsDigit(static_cast<unsigned char>(sql[k]))) ++k;
                    if (k < n && sql[k] == '.') {
                        ++k;
                        while (k < n && IsDigit(static_cast<unsigned char>(sql[k]))) ++k;
                    }
                }
                if (k < n && (sql[k] == 'e' || sql[k] == 'E')) {
                    std::size_t e = k + 1;
                    if (e < n && (sql[e] == '+' || sql[e] == '-')) ++e;
                    std::size_t digits = e;
                    while (e < n && IsDigit(static_cast<unsigned char>(sql[e]))) ++e;
                    if (e > digits) k = e;
                }
                // If immediately followed by identifier char, not a numeric literal.
                if (k > i && (k >= n || !IsAsciiIdent(static_cast<unsigned char>(sql[k])))) {
                    j = k;
                    matched = true;
                }
            }
            if (matched) {
                out.push_back('?');
                i = j;
                continue;
            }
        }
        out.push_back(sql[i]);
        ++i;
    }
    // Collapse ASCII whitespace runs to single space and trim.
    std::string collapsed;
    collapsed.reserve(out.size());
    bool in_ws = false;
    for (unsigned char c : out) {
        if (IsAsciiWs(c)) {
            in_ws = true;
            continue;
        }
        if (in_ws && !collapsed.empty()) collapsed.push_back(' ');
        in_ws = false;
        collapsed.push_back(static_cast<char>(c));
    }
    if (!collapsed.empty() && collapsed.back() == ';') {
        collapsed.pop_back();
        while (!collapsed.empty() && collapsed.back() == ' ') collapsed.pop_back();
    }
    if (collapsed.empty()) {
        return fail(SqlTemplateStatus::kMalformedRecord);
    }
    if (!ValidUtf8(collapsed)) {
        return fail(SqlTemplateStatus::kMalformedRecord);
    }
    if (Utf8ScalarCount(collapsed) > 4096) {
        return fail(SqlTemplateStatus::kDecodeUnsupported);
    }
    result.status = SqlTemplateStatus::kOk;
    result.sql_template = collapsed;
    result.sql_sha256 = Sha256Hex(collapsed);
    return result;
}

} // namespace

SqlTemplateResult NormalizeSqlTemplateV1(std::string_view utf8_sql) {
    return NormalizeSqlTemplateImpl(utf8_sql);
}

SqlTemplateResult NormalizeSqlTemplateV1(std::string_view bytes,
                                         SqlCharset charset) {
    if (charset != SqlCharset::kUtf8) {
        SqlTemplateResult result;
        result.status = SqlTemplateStatus::kDecodeUnsupported;
        return result;
    }
    return NormalizeSqlTemplateImpl(bytes);
}

} // namespace xbits::db::tns
