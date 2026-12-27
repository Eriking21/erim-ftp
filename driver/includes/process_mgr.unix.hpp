#pragma once

#include <string_view>
#include <sys/types.h>
#include <unistd.h>

namespace erim::proc
{
    inline constexpr const char* kPlatformName = "unix";

    [[nodiscard]] inline bool
    path_seg_equal(std::string_view a, std::string_view b) noexcept {
        return a == b;
    }
}  // namespace erim::proc
