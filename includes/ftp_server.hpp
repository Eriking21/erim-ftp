#pragma once

#include "auth.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace erim::server
{
    struct ServerConfig {
        std::string                      bind_host{"0.0.0.0"};
        uint16_t                         port{2121};
        uint16_t                         pasv_port_min{0};
        uint16_t                         pasv_port_max{0};
        std::vector<erim::auth::UserRule> users;
        std::filesystem::path            root_dir;
        bool                             use_ftps{false};
    };

    // Runs blocking FTP or Explicit FTPS server until stop is requested.
    int run_ftp_server(
        const ServerConfig& cfg,
        const std::function<void(bool, const std::string&)>& on_ready = {}
    );
}
