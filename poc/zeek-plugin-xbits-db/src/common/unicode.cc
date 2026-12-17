#include "common/unicode.h"

#include <algorithm>

namespace xbits::db {
namespace {

void AppendUtf8(char32_t codepoint, std::string* output) {
    if (codepoint <= 0x7f) {
        output->push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ff) {
        output->push_back(static_cast<char>(0xc0u | (codepoint >> 6)));
        output->push_back(static_cast<char>(0x80u | (codepoint & 0x3fu)));
    } else if (codepoint <= 0xffff) {
        output->push_back(static_cast<char>(0xe0u | (codepoint >> 12)));
        output->push_back(static_cast<char>(0x80u | ((codepoint >> 6) & 0x3fu)));
        output->push_back(static_cast<char>(0x80u | (codepoint & 0x3fu)));
    } else {
        output->push_back(static_cast<char>(0xf0u | (codepoint >> 18)));
        output->push_back(static_cast<char>(0x80u | ((codepoint >> 12) & 0x3fu)));
        output->push_back(static_cast<char>(0x80u | ((codepoint >> 6) & 0x3fu)));
        output->push_back(static_cast<char>(0x80u | (codepoint & 0x3fu)));
    }
}

bool ValidScalar(char32_t codepoint) noexcept {
    return codepoint <= 0x10ffff &&
           !(codepoint >= 0xd800 && codepoint <= 0xdfff);
}

} // namespace

bool DecodeUtf8(std::string_view input, std::u32string* output) noexcept {
    if (output == nullptr) {
        return false;
    }
    output->clear();
    output->reserve(input.size());
    std::size_t offset = 0;
    while (offset < input.size()) {
        const auto first = static_cast<unsigned char>(input[offset]);
        if (first < 0x80) {
            output->push_back(static_cast<char32_t>(first));
            ++offset;
            continue;
        }

        std::size_t continuation_count = 0;
        char32_t codepoint = 0;
        char32_t minimum = 0;
        if ((first & 0xe0u) == 0xc0u) {
            continuation_count = 1;
            codepoint = first & 0x1fu;
            minimum = 0x80;
        } else if ((first & 0xf0u) == 0xe0u) {
            continuation_count = 2;
            codepoint = first & 0x0fu;
            minimum = 0x800;
        } else if ((first & 0xf8u) == 0xf0u) {
            continuation_count = 3;
            codepoint = first & 0x07u;
            minimum = 0x10000;
        } else {
            return false;
        }
        if (offset + continuation_count >= input.size()) {
            return false;
        }
        for (std::size_t i = 1; i <= continuation_count; ++i) {
            const auto byte =
                static_cast<unsigned char>(input[offset + i]);
            if ((byte & 0xc0u) != 0x80u) {
                return false;
            }
            codepoint = (codepoint << 6) | (byte & 0x3fu);
        }
        if (codepoint < minimum || !ValidScalar(codepoint)) {
            return false;
        }
        output->push_back(codepoint);
        offset += continuation_count + 1;
    }
    return true;
}

bool IsValidUtf8(std::string_view input) noexcept {
    std::u32string ignored;
    return DecodeUtf8(input, &ignored);
}

bool EncodeUtf8(std::u32string_view input, std::string* output) noexcept {
    if (output == nullptr) {
        return false;
    }
    output->clear();
    output->reserve(input.size());
    for (const char32_t codepoint : input) {
        if (!ValidScalar(codepoint)) {
            output->clear();
            return false;
        }
        AppendUtf8(codepoint, output);
    }
    return true;
}

bool DecodeUtf16Le(std::span<const std::uint8_t> input,
                   std::u32string* output) noexcept {
    if (output == nullptr || input.size() % 2 != 0) {
        return false;
    }
    output->clear();
    output->reserve(input.size() / 2);
    for (std::size_t offset = 0; offset < input.size(); offset += 2) {
        const std::uint16_t unit = static_cast<std::uint16_t>(input[offset]) |
                                   (static_cast<std::uint16_t>(input[offset + 1])
                                    << 8);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            if (offset + 2 >= input.size()) {
                return false;
            }
            const std::uint16_t low =
                static_cast<std::uint16_t>(input[offset + 2]) |
                (static_cast<std::uint16_t>(input[offset + 3]) << 8);
            if (low < 0xdc00 || low > 0xdfff) {
                return false;
            }
            const char32_t codepoint =
                0x10000u +
                ((static_cast<char32_t>(unit) - 0xd800u) << 10) +
                (static_cast<char32_t>(low) - 0xdc00u);
            output->push_back(codepoint);
            offset += 2;
        } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            return false;
        } else {
            output->push_back(static_cast<char32_t>(unit));
        }
    }
    return true;
}

bool Utf16LeToUtf8(std::span<const std::uint8_t> input,
                   std::string* output) noexcept {
    std::u32string codepoints;
    return DecodeUtf16Le(input, &codepoints) && EncodeUtf8(codepoints, output);
}

std::size_t Utf8CodepointCount(std::string_view input) noexcept {
    std::u32string codepoints;
    if (!DecodeUtf8(input, &codepoints)) {
        return input.size();
    }
    return codepoints.size();
}

std::u32string TruncateCodepoints(std::u32string_view input,
                                  std::size_t maximum) noexcept {
    if (input.size() <= maximum) {
        return std::u32string(input);
    }
    return std::u32string(input.substr(0, maximum));
}

std::string TruncateUtf8Codepoints(std::string_view input,
                                   std::size_t maximum) noexcept {
    std::u32string codepoints;
    if (!DecodeUtf8(input, &codepoints) || codepoints.size() <= maximum) {
        return std::string(input);
    }
    std::string output;
    EncodeUtf8(std::u32string_view(codepoints).substr(0, maximum), &output);
    return output;
}

} // namespace xbits::db
