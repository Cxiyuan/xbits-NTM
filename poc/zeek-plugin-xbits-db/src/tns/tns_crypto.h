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

// sql-template-v1 per Gate 0 inputs / advisor v0.3.1 final decisions.
// Input is already decoded Unicode (UTF-8 bytes).  Non-ASCII code points are
// preserved as UTF-8; all lexical classes are ASCII-only by contract.
SqlTemplateResult NormalizeSqlTemplateV1(std::string_view utf8_sql);

bool ValidUtf8(std::string_view input) noexcept;
std::size_t Utf8ScalarCount(std::string_view input) noexcept;

} // namespace xbits::db::tns
