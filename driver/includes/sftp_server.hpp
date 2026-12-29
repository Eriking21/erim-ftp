#pragma once

#include <cstdint>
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

    // Runs SFTP server with an optionally pre-loaded 32-byte Ed25519 host seed
    // (pass nullptr to generate a fresh seed and persist asynchronously).
    int run_sftp_server_with_seed(
        const ServerConfig& cfg,
        const uint8_t* host_seed_32,
        const std::function<void(bool, const std::string&)>& on_ready = {}
    );
}  // namespace erim::server
