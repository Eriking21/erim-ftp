#pragma once

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <stdexcept>

namespace erim::crypto
{
    inline void random_bytes(uint8_t* out, size_t len) {
        if (len == 0) return;
        std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
        if (!urandom) {
            throw std::runtime_error("Failed to open /dev/urandom");
        }
        urandom.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
        if (!urandom) {
            throw std::runtime_error("Failed to read random bytes from /dev/urandom");
        }
    }
}
