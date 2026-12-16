// Oracle field manifest bridge generated from advisory overlay v0.3.4
// (sha256 dc60f67e..., Oracle 26/17/9) pending PR-1 formal field_overlay_v0.7_r4.
// No canonical field names, must flags, or frozen enum values are hand-copied
// in the decoder: all lookups go through the generated manifest below and must
// be regenerated from PR-1 formal overlay/effective catalog on rebase.
#pragma once

#include <string>
#include <string_view>

namespace xbits::db::tns {

#include "schema/oracle_field_manifest.inc"

inline constexpr std::string_view kOracleAnalyzerComponent = "xbits/db/oracle";
inline constexpr std::string_view kOracleAnalyzerVersion = "0.1.0-oracle21c-ttc-v6";

inline const OracleFieldSpec& FieldSpec(OracleFieldId id) noexcept {
    return kOracleFieldSpecs[static_cast<unsigned>(id)];
}

inline std::string_view FieldName(OracleFieldId id) noexcept {
    return std::string_view(FieldSpec(id).canonical_name);
}

inline bool IsMustField(OracleFieldId id) noexcept {
    return FieldSpec(id).must;
}

inline bool IsEnumValueAllowed(OracleFieldId id, std::string_view value) noexcept {
    const auto& spec = FieldSpec(id);
    for (int i = 0; i < spec.enum_count; ++i) {
        if (value == spec.enum_values[i]) {
            return true;
        }
    }
    return false;
}

inline bool ManifestHasField(std::string_view canonical_name) noexcept {
    for (const auto& spec : kOracleFieldSpecs) {
        if (canonical_name == spec.canonical_name) {
            return true;
        }
    }
    return false;
}

inline bool ManifestHasAllMustFields() noexcept {
    int must = 0;
    for (const auto& spec : kOracleFieldSpecs) {
        if (spec.must) {
            ++must;
        }
    }
    return must == kOracleMustFieldCount;
}

} // namespace xbits::db::tns
