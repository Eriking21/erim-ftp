#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

namespace erim::qr
{
    struct QrCode {
        int                  size{0};
        std::vector<uint8_t> modules; // 1 = dark, 0 = light (row-major size * size)

        [[nodiscard]] bool at(int x, int y) const noexcept {
            if (x < 0 || y < 0 || x >= size || y >= size) return false;
            return modules[static_cast<size_t>(y * size + x)] != 0;
        }
    };

    // Encodes UTF-8 text (up to 106 bytes) into an ISO/IEC 18004 QR Code (ECC Level M)
    QrCode encode_text(std::string_view text);
}
