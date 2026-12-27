#pragma once

#include <windows.h>
#include <bcrypt.h>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace erim::crypto
{
    inline void random_bytes(uint8_t* out, size_t len) {
        if (len == 0u) return;
        const NTSTATUS st = ::BCryptGenRandom(
            nullptr, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG
        );
        if (st != 0) throw std::runtime_error("BCryptGenRandom failed");
    }
}  // namespace erim::crypto
