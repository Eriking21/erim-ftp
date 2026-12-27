#pragma once

#include <cctype>
#include <string_view>

namespace erim::proc
{
    inline constexpr const char* kPlatformName = "windows";

    [[nodiscard]] inline bool
    path_seg_equal(std::string_view a, std::string_view b) noexcept {
        if (a.size() != b.size()) return false;
        for (size_t i = 0u; i < a.size(); ++i) {
            if (std::tolower((unsigned char)a[i])
                != std::tolower((unsigned char)b[i])) {
                return false;
            }
        }
        return true;
    }
}  // namespace erim::proc
