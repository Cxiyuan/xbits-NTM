#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace xbits::db::tns {

std::string Sha256Hex(std::string_view bytes);

enum class SqlTemplateStatus {
    kOk,
    kMalformedRecord,
    kDecodeUnsupported,
};

struct SqlTemplateResult {
    SqlTemplateStatus status = SqlTemplateStatus::kMalformedRecord;
    std::string sql_template;
    std::string sql_sha256;
};

// PRIVATE TEMPORARY normalization helper (sql-template-v1 / error-message-v1
// byte domain) for standalone decoder tests.  It MUST be replaced by the
// shared PR-1/PR-2 normalization + golden-vector implementation on rebase;
// this is not a second long-term rule set.  Input is decoded Unicode UTF-8;
// non-ASCII code points are preserved; lexical classes are ASCII-only.
SqlTemplateResult NormalizeSqlTemplateV1(std::string_view utf8_sql);

enum class SqlCharset {
    kUtf8,
    kUnsupported,
};

// Charset-aware entry point: unsupported negotiated charsets fail closed as
// kDecodeUnsupported with no partial template/hash.
SqlTemplateResult NormalizeSqlTemplateV1(std::string_view bytes, SqlCharset charset);

bool ValidUtf8(std::string_view input) noexcept;
std::size_t Utf8ScalarCount(std::string_view input) noexcept;

} // namespace xbits::db::tns
