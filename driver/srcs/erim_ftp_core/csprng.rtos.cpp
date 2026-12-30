#include "erim_crypto/csprng.hpp"

#include <stdexcept>

extern "C" bool erim_rtos_random_bytes(uint8_t* out, size_t len) noexcept;

namespace erim::crypto
{
    void random_bytes(uint8_t* out, size_t len) {
        if (len == 0u || !out) return;
        if (!erim_rtos_random_bytes(out, len)) {
            throw std::runtime_error("erim_rtos_random_bytes failed");
        }
    }
}  // namespace erim::crypto
