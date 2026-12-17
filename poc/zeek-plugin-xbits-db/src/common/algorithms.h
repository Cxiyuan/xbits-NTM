#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace xbits::db {

enum class AlgorithmStatus {
    kOk,
    kMalformedRecord,
    kDecodeUnsupported,
};

std::string_view AlgorithmReason(AlgorithmStatus status) noexcept;

struct SqlTemplateResult {
    AlgorithmStatus status = AlgorithmStatus::kMalformedRecord;
    std::string sql_template;
    std::string sha256;
};

SqlTemplateResult NormalizeSqlTemplateUnicode(std::u32string_view sql);
SqlTemplateResult NormalizeSqlTemplateUtf8(std::string_view sql);
SqlTemplateResult NormalizeSqlTemplateUtf16Le(
    std::span<const std::uint8_t> bytes);
SqlTemplateResult NormalizeSqlTemplate(std::string_view sql);

struct ProcNameResult {
    AlgorithmStatus status = AlgorithmStatus::kMalformedRecord;
    std::string proc_name;
    std::string sha256;
};

ProcNameResult NormalizeRpcProcNameUnicode(std::u32string_view name);
ProcNameResult NormalizeRpcProcNameUtf8(std::string_view name);
ProcNameResult NormalizeRpcProcNameUtf16Le(
    std::span<const std::uint8_t> bytes);

// error-message-v1 hashes exact protocol-defined raw bytes.  Empty payloads
// are valid and hashable.  MultiObservation<RawBytes> enforces idempotence for
// equal observations and field-local fail-closed conflict for different ones.
std::string HashErrorMessage(std::span<const std::uint8_t> bytes);

struct RedisKeyResult {
    std::size_t key_bytes = 0;
    std::string key_sha256;
};

RedisKeyResult HashRedisKey(std::span<const std::uint8_t> raw_key);
bool IsSafeRedisRedactedKey(std::string_view value) noexcept;

// Generic deterministic multi-observation accumulator.  Callers retain the
// optional value only while the observation is idempotent, and emit
// R_FIELD_DECODE_UNSUPPORTED for that single field once conflict() is true.
template <typename T>
class MultiObservation final {
public:
    void Observe(const T& value) {
        if (!seen_) {
            value_ = value;
            seen_ = true;
            return;
        }
        if (*value_ != value) {
            conflict_ = true;
        }
    }

    bool seen() const noexcept { return seen_; }
    bool conflict() const noexcept { return conflict_; }
    const std::optional<T>& value() const noexcept { return value_; }

private:
    bool seen_ = false;
    bool conflict_ = false;
    std::optional<T> value_;
};

} // namespace xbits::db
