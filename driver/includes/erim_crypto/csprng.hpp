#pragma once

#include <cstddef>
#include <cstdint>

namespace erim::crypto
{
    void random_bytes(uint8_t* out, size_t len);
}  // namespace erim::crypto
