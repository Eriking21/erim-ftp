#pragma once

#include "auth.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace erim::cli
{
    enum class Action {
        StartServer,
        ListServers,
        StopServer,
        ShowLogs,
        Help,
        InternalWorker
    };

    enum class Mode {
        Ftp,
        Ftps,
        Sftp
    };

    struct CliOptions {
        Action                      action{Action::StartServer};
        Mode                        mode{Mode::Ftp};
        std::vector<erim::auth::UserRule> users;
        uint16_t                    port{0};
        bool                        has_port{false};
        std::filesystem::path       dir{"."};
        std::string                 stop_target; // port number or "all"
        std::string                 ready_file;  // internal worker handshake path
    };

    std::string mode_to_string(Mode m);
    bool parse_args(int argc, char* argv[], CliOptions& out, std::string& error_out);
    void print_help();
}
