#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace erim::reg
{
    struct ServerRecord {
        uint64_t    pid{0};
        uint16_t    port{0};
        uint16_t    pasv_port_min{0};
        uint16_t    pasv_port_max{0};
        std::string mode;
        std::string users_summary;
        std::string dir;
        std::string started_at;
    };

    // Loads registry, prunes dead PIDs automatically, and persists cleaned state
    std::vector<ServerRecord> load_active_records();
    void register_server(const ServerRecord& rec);
    void unregister_port(uint16_t port);
    void unregister_pid(uint64_t pid);
    std::optional<ServerRecord> find_by_port(uint16_t port);
    std::string current_timestamp_utc();
}
