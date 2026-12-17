// Generated-field catalog shared by validation, emission, and test tooling.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "common/observation.h"

namespace xbits::db {

enum class FieldValueType {
    kString,
    kInteger,
    kEnum,
    kBoolean,
};

enum class FieldScope {
    kSession,
    kStatement,
    kResult,
};

enum class FieldPattern {
    kNone,
    kSha256Hex,
    kRawSqlRef,
    kSqlstate,
    kIdentifier,
    kRedisRedactedKey,
    kRedisErrorCode,
    kHexCode,
    kOraCode,
};

enum class PredicateOp {
    kAlways,
    kEq,
    kIn,
};

struct CatalogField {
    std::string_view canonical_name;
    Protocol protocol;
    FieldValueType type;
    FieldScope scope;
    bool must;
    std::uint8_t allowed_states_mask;
    std::array<std::uint16_t, 4> allowed_reason_masks;
    WitnessType witness;
    bool has_normalization_version;
    std::string_view normalization_version;
    bool has_minimum;
    std::uint64_t minimum;
    bool has_maximum;
    std::uint64_t maximum;
    std::uint32_t min_chars;
    std::uint32_t max_chars;
    FieldPattern pattern;
    PredicateOp predicate_op;
    std::string_view predicate_field;
    std::uint16_t predicate_value_offset;
    std::uint16_t predicate_value_count;
    std::uint16_t enum_offset;
    std::uint16_t enum_count;
    bool pre_encryption_preserved;
};

inline constexpr std::size_t kCatalogFieldCount = 130;
inline constexpr std::string_view kCatalogSourceSha256 =
    "648e95fcaee8f87cff216ab12b8162a1a9d710db31afc1a15473008fe719f27d";

const std::array<CatalogField, kCatalogFieldCount>& CatalogFields() noexcept;
const CatalogField* FindCatalogField(Protocol protocol,
                                     std::string_view canonical_name) noexcept;
std::span<const std::string_view> CatalogEnumValues(
    const CatalogField& field) noexcept;
std::span<const std::string_view> CatalogPredicateValues(
    const CatalogField& field) noexcept;
std::size_t CatalogFieldCount(Protocol protocol) noexcept;
std::size_t CatalogMustFieldCount(Protocol protocol) noexcept;
bool CatalogAllowsState(const CatalogField& field, FieldState state) noexcept;
bool CatalogAllowsReason(const CatalogField& field, FieldState state,
                         ReasonCode reason) noexcept;

} // namespace xbits::db
