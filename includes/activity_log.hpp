#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace erim::logs
{
    void append_event(
        std::string_view proto,
        uint16_t port,
        std::string_view peer_ip,
        std::string_view message
    );

    std::vector<std::string> read_recent_lines(size_t max_lines = 120);
    void clear_logs();
}
