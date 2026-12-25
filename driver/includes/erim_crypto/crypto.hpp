#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

#include "csprng.hpp"

namespace erim::crypto
{
    using Hash256 = std::array<uint8_t, 32>;
    using Hash512 = std::array<uint8_t, 64>;
    using Key32   = std::array<uint8_t, 32>;
    using Iv16    = std::array<uint8_t, 16>;
    using Sig64   = std::array<uint8_t, 64>;

    Hash256 sha256(std::span<const uint8_t> data) noexcept;
    Hash512 sha512(std::span<const uint8_t> data) noexcept;

    Hash256 hmac_sha256(
        std::span<const uint8_t> key,
        std::span<const uint8_t> data
    ) noexcept;

    // RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256 (32-byte derived key)
    Hash256 pbkdf2_hmac_sha256(
        std::string_view password,
        std::span<const uint8_t> salt,
        uint32_t iterations = 10000
    ) noexcept;

    void secure_wipe(void* ptr, size_t len) noexcept;
    void secure_wipe(std::string& s) noexcept;

    std::string to_hex(std::span<const uint8_t> bytes);
    bool from_hex(std::string_view hex, uint8_t* out, size_t out_len) noexcept;

    bool constant_time_eq(
        std::span<const uint8_t> a,
        std::span<const uint8_t> b
    ) noexcept;

    bool constant_time_eq(std::string_view a, std::string_view b) noexcept;

    class Aes256Ctr final {
    public:
        void init(const Key32& key, const Iv16& iv) noexcept;
        void process(uint8_t* data, size_t len) noexcept;

    private:
        void encrypt_block(const uint8_t in[16], uint8_t out[16]) const noexcept;
        void increment_counter() noexcept;

        uint32_t m_rk[60]{};
        uint8_t  m_counter[16]{};
        uint8_t  m_keystream[16]{};
        size_t   m_ks_offset{16};
    };

    // RFC 7748 X25519
    Key32 x25519_scalarmult(const Key32& scalar, const Key32& u_coord) noexcept;
    Key32 x25519_public_key(const Key32& secret_scalar) noexcept;

    // RFC 8032 Ed25519
    Key32 ed25519_public_key(const Key32& seed) noexcept;
    Sig64 ed25519_sign(
        const Key32& seed,
        const Key32& pub,
        std::span<const uint8_t> msg
    ) noexcept;
    bool ed25519_verify(
        const Key32& pub,
        std::span<const uint8_t> msg,
        const Sig64& sig
    ) noexcept;

    // Quick RFC self-verification (SHA-256, SHA-512, X25519, Ed25519, AES-256)
    bool self_test() noexcept;
}
