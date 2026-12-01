#pragma once

#include <functional>
#include <string>

#include "ftp_server.hpp"

namespace erim::server
{
    // Runs native C++23 SSHv2 + SFTP v3 server (curve25519-sha256, ssh-ed25519,
    // aes256-ctr, hmac-sha2-256) strictly chrooted to cfg.root_dir.
    int run_sftp_server(
        const ServerConfig& cfg,
        const std::function<void(bool, const std::string&)>& on_ready = {}
    );
}
