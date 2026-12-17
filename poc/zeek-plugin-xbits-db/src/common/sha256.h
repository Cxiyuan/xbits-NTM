#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace xbits::db {

class Sha256 final {
public:
    Sha256();

    void Update(std::span<const std::uint8_t> bytes) noexcept;
    void Update(std::string_view bytes) noexcept;
    std::array<std::uint8_t, 32> FinalBytes();
    std::string FinalHex();

private:
    void Transform(const std::uint8_t block[64]) noexcept;

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::uint64_t bit_length_ = 0;
    std::size_t buffer_length_ = 0;
    bool finalized_ = false;
};

std::array<std::uint8_t, 32> Sha256Bytes(std::span<const std::uint8_t> bytes);
std::string Sha256Hex(std::span<const std::uint8_t> bytes);
std::string Sha256Hex(std::string_view bytes);

} // namespace xbits::db
