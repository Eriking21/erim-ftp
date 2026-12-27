#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>

#if defined(__linux__)
#    include <sys/random.h>
#else
#    include <stdlib.h>
#endif

namespace erim::crypto
{
    inline void random_bytes(uint8_t* out, size_t len) {
        if (len == 0u) return;
#if defined(__linux__)
        size_t done = 0u;
        while (done < len) {
            const ssize_t n = ::getrandom(out + done, len - done, 0u);
            if (n <= 0) throw std::runtime_error("getrandom failed");
            done += (size_t)n;
        }
#else
        ::arc4random_buf(out, len);
#endif
    }
}  // namespace erim::crypto
