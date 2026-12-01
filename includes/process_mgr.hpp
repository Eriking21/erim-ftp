#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#include "process_mgr.win.hpp"
#else
#include "process_mgr.unix.hpp"
#endif

namespace erim::proc
{
    std::filesystem::path get_self_executable_path();
    std::filesystem::path get_state_directory();
    uint64_t get_current_pid() noexcept;
    bool is_process_alive(uint64_t pid) noexcept;

    // Initializes graceful stop signal handler / named event for the current daemon
    void init_stop_signal();
    bool is_stop_requested() noexcept;
    void request_local_stop() noexcept;

    // Gracefully stops PID, falling back to forced termination after timeout
    bool stop_process(uint64_t pid, int graceful_timeout_ms = 2000);

    // Spawns detached daemon worker passing serialized user ACL JSON via env var
    uint64_t spawn_detached_worker(
        const std::filesystem::path& exe_path,
        const std::vector<std::string>& args,
        std::string_view env_users_json,
        std::string& error_out
    );

    std::string get_env_var(std::string_view name);
}
