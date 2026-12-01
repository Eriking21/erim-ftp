#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>

#include <windows.h>
#include <bcrypt.h>

namespace erim::crypto
{
    inline void random_bytes(uint8_t* out, size_t len) {
        if (len == 0) return;
        NTSTATUS st = BCryptGenRandom(
            nullptr,
            out,
            static_cast<ULONG>(len),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG
        );
        if (st != 0) {
            throw std::runtime_error("BCryptGenRandom failed");
        }
    }
}
