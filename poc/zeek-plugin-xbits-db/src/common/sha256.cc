#include "common/sha256.h"

#include <algorithm>
#include <array>

namespace xbits::db {
namespace {

constexpr std::array<std::uint32_t, 64> kRoundConstants{
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

std::uint32_t RotateRight(std::uint32_t value, unsigned count) noexcept {
    return (value >> count) | (value << (32u - count));
}

} // namespace

Sha256::Sha256() {
    state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
}

void Sha256::Transform(const std::uint8_t block[64]) noexcept {
    std::array<std::uint32_t, 64> words{};
    for (std::size_t i = 0; i < 16; ++i) {
        const std::size_t offset = i * 4;
        words[i] = (static_cast<std::uint32_t>(block[offset]) << 24) |
                   (static_cast<std::uint32_t>(block[offset + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[offset + 2]) << 8) |
                   static_cast<std::uint32_t>(block[offset + 3]);
    }
    for (std::size_t i = 16; i < words.size(); ++i) {
        const std::uint32_t s0 = RotateRight(words[i - 15], 7) ^
                                 RotateRight(words[i - 15], 18) ^
                                 (words[i - 15] >> 3);
        const std::uint32_t s1 = RotateRight(words[i - 2], 17) ^
                                 RotateRight(words[i - 2], 19) ^
                                 (words[i - 2] >> 10);
        words[i] = words[i - 16] + s0 + words[i - 7] + s1;
    }

    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];

    for (std::size_t i = 0; i < words.size(); ++i) {
        const std::uint32_t s1 =
            RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
        const std::uint32_t choice = (e & f) ^ ((~e) & g);
        const std::uint32_t temp1 = h + s1 + choice + kRoundConstants[i] + words[i];
        const std::uint32_t s0 =
            RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t temp2 = s0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::Update(std::span<const std::uint8_t> bytes) noexcept {
    if (finalized_) {
        return;
    }
    bit_length_ += static_cast<std::uint64_t>(bytes.size()) * 8u;
    std::size_t offset = 0;
    if (buffer_length_ != 0) {
        const std::size_t take = std::min(bytes.size(), 64u - buffer_length_);
        std::copy_n(bytes.begin(), take, buffer_.begin() + buffer_length_);
        buffer_length_ += take;
        offset += take;
        if (buffer_length_ == 64) {
            Transform(buffer_.data());
            buffer_length_ = 0;
        }
    }
    while (offset + 64 <= bytes.size()) {
        Transform(bytes.data() + offset);
        offset += 64;
    }
    if (offset < bytes.size()) {
        const std::size_t remaining = bytes.size() - offset;
        std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                    remaining,
                    buffer_.begin());
        buffer_length_ = remaining;
    }
}

void Sha256::Update(std::string_view bytes) noexcept {
    Update(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()));
}

std::array<std::uint8_t, 32> Sha256::FinalBytes() {
    if (!finalized_) {
        finalized_ = true;
        buffer_[buffer_length_++] = 0x80;
        if (buffer_length_ > 56) {
            std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_length_),
                      buffer_.end(), 0);
            Transform(buffer_.data());
            buffer_length_ = 0;
        }
        std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_length_),
                  buffer_.begin() + 56, 0);
        for (std::size_t i = 0; i < 8; ++i) {
            const unsigned shift = static_cast<unsigned>((7 - i) * 8);
            buffer_[56 + i] =
                static_cast<std::uint8_t>((bit_length_ >> shift) & 0xffu);
        }
        Transform(buffer_.data());
    }

    std::array<std::uint8_t, 32> output{};
    for (std::size_t i = 0; i < state_.size(); ++i) {
        output[i * 4] = static_cast<std::uint8_t>(state_[i] >> 24);
        output[i * 4 + 1] = static_cast<std::uint8_t>(state_[i] >> 16);
        output[i * 4 + 2] = static_cast<std::uint8_t>(state_[i] >> 8);
        output[i * 4 + 3] = static_cast<std::uint8_t>(state_[i]);
    }
    return output;
}

std::string Sha256::FinalHex() {
    static constexpr char kHex[] = "0123456789abcdef";
    const auto bytes = FinalBytes();
    std::string output;
    output.resize(64);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        output[i * 2] = kHex[bytes[i] >> 4];
        output[i * 2 + 1] = kHex[bytes[i] & 0x0fu];
    }
    return output;
}

std::array<std::uint8_t, 32> Sha256Bytes(std::span<const std::uint8_t> bytes) {
    Sha256 hasher;
    hasher.Update(bytes);
    return hasher.FinalBytes();
}

std::string Sha256Hex(std::span<const std::uint8_t> bytes) {
    Sha256 hasher;
    hasher.Update(bytes);
    return hasher.FinalHex();
}

std::string Sha256Hex(std::string_view bytes) {
    Sha256 hasher;
    hasher.Update(bytes);
    return hasher.FinalHex();
}

} // namespace xbits::db
