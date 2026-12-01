#pragma once

#include "auth.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace erim::cli
{
    enum class Action {
        StartServer,
        DaemonWorker,
        ListServers,
        StopServer,
        ShowLogs,
        Help
    };

    enum class Mode {
        Ftp,
        Ftps,
        Sftp,
        Daemon
    };

    struct CliOptions {
        Action                            action{Action::StartServer};
        Mode                              mode{Mode::Ftp};
        std::vector<erim::auth::UserRule> users;
        uint16_t                          port{0};
        bool                              has_port{false};
        uint16_t                          pasv_port_min{0};
        uint16_t                          pasv_port_max{0};
        std::filesystem::path             dir{"."};
        std::string                       stop_target; // port number or "all"
    };

    std::string mode_to_string(Mode m);
    bool parse_port_range(
        std::string_view val,
        uint16_t& min_out,
        uint16_t& max_out,
        std::string& error_out
    );
    bool parse_args(int argc, char* argv[], CliOptions& out, std::string& error_out);
    void print_help();
}
