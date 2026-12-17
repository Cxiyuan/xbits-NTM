#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace xbits::db {

// Strict decoders reject overlong UTF-8, surrogate code points, out-of-range
// scalars, truncated sequences, odd UTF-16LE lengths, and unpaired surrogates.
// No BOM stripping, case folding, or Unicode normalization is performed.
bool DecodeUtf8(std::string_view input, std::u32string* output) noexcept;
bool IsValidUtf8(std::string_view input) noexcept;
bool EncodeUtf8(std::u32string_view input, std::string* output) noexcept;

bool DecodeUtf16Le(std::span<const std::uint8_t> input,
                   std::u32string* output) noexcept;
bool Utf16LeToUtf8(std::span<const std::uint8_t> input,
                   std::string* output) noexcept;

std::size_t Utf8CodepointCount(std::string_view input) noexcept;
std::u32string TruncateCodepoints(std::u32string_view input,
                                  std::size_t maximum) noexcept;
std::string TruncateUtf8Codepoints(std::string_view input,
                                   std::size_t maximum) noexcept;

} // namespace xbits::db
