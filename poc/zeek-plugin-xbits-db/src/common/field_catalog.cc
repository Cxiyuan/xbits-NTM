#include "common/field_catalog.h"

#include <limits>

namespace xbits::db {
namespace {

#include "common/field_catalog.inc"

constexpr std::uint8_t StateBit(FieldState state) noexcept {
    return static_cast<std::uint8_t>(1u << static_cast<unsigned>(state));
}

} // namespace

const std::array<CatalogField, kCatalogFieldCount>& CatalogFields() noexcept {
    return kCatalogFields;
}

const CatalogField* FindCatalogField(Protocol protocol,
                                     std::string_view canonical_name) noexcept {
    for (const auto& field : kCatalogFields) {
        if (field.protocol == protocol && field.canonical_name == canonical_name) {
            return &field;
        }
    }
    return nullptr;
}

std::span<const std::string_view> CatalogEnumValues(
    const CatalogField& field) noexcept {
    return {kCatalogEnumValues.data() + field.enum_offset, field.enum_count};
}

std::span<const std::string_view> CatalogPredicateValues(
    const CatalogField& field) noexcept {
    return {kCatalogPredicateValues.data() + field.predicate_value_offset,
            field.predicate_value_count};
}

std::size_t CatalogFieldCount(Protocol protocol) noexcept {
    std::size_t count = 0;
    for (const auto& field : kCatalogFields) {
        if (field.protocol == protocol) {
            ++count;
        }
    }
    return count;
}

std::size_t CatalogMustFieldCount(Protocol protocol) noexcept {
    std::size_t count = 0;
    for (const auto& field : kCatalogFields) {
        if (field.protocol == protocol && field.must) {
            ++count;
        }
    }
    return count;
}

bool CatalogAllowsState(const CatalogField& field, FieldState state) noexcept {
    return (field.allowed_states_mask & StateBit(state)) != 0;
}

bool CatalogAllowsReason(const CatalogField& field, FieldState state,
                         ReasonCode reason) noexcept {
    const auto index = static_cast<std::size_t>(state);
    if (index >= field.allowed_reason_masks.size()) {
        return false;
    }
    const auto bit = static_cast<std::uint16_t>(1u << static_cast<unsigned>(reason));
    return (field.allowed_reason_masks[index] & bit) != 0;
}

} // namespace xbits::db
