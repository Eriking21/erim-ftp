#include "erim_crypto/csprng.hpp"

#include <esp_random.h>

namespace erim::crypto
{
    void random_bytes(uint8_t* out, size_t len) {
        if (len == 0u || !out) return;
        esp_fill_random(out, len);
    }
}  // namespace erim::crypto
