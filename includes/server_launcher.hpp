#pragma once

#include "auth.hpp"
#include "cli.hpp"
#include "registry.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace erim::launcher
{
    struct StartRequest {
        erim::cli::Mode                  mode{erim::cli::Mode::Ftp};
        uint16_t                         port{2121};
        uint16_t                         pasv_port_min{0};
        uint16_t                         pasv_port_max{0};
        std::vector<erim::auth::UserRule> users;
        std::filesystem::path            dir{"."};
    };

    struct StartResult {
        bool                    ok{false};
        erim::reg::ServerRecord record;
        std::string             lan_ip;
        std::string             error;
    };

    StartResult start_server_daemon(const StartRequest& req);
    bool stop_server_by_port(uint16_t port, std::string& message_out);
    int stop_all_servers(std::string& message_out);
}
