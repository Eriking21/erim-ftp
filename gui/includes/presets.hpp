#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace erim::presets
{
    struct ServerPreset {
        std::string name;
        std::string dir;
        std::string users_spec;
        std::string mode{"ftp"};
        uint16_t    port{2121};
    };

    std::vector<ServerPreset> load_presets();
    void save_preset(const ServerPreset& preset);
    bool delete_preset(std::string_view name);
}
