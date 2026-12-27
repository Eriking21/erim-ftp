#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#    include "process_mgr.win.hpp"
#else
#    include "process_mgr.unix.hpp"
#endif

namespace erim::proc
{
    struct SpawnDaemonResult {
        uint64_t pid{0};
        std::string ready_response;
        std::string spawn_error;
    };

    std::filesystem::path get_self_executable_path();
    std::filesystem::path get_state_directory();
    uint64_t get_current_pid() noexcept;
    bool is_process_alive(uint64_t pid) noexcept;
    // Stronger check: verifies PID is alive AND its executable is erim-ftp-cli
    // (prevents false positives or accidental kills if OS reuses a PID after reboot)
    bool is_erim_daemon_alive(uint64_t pid) noexcept;

    // Initializes graceful stop signal handler / named event for the current daemon
    void init_stop_signal();
    bool is_stop_requested() noexcept;
    void request_local_stop() noexcept;
    // Rearma o sinal local (permite reiniciar o servidor in-process, ex.: drivers/ftp.dll)
    void clear_local_stop() noexcept;

    // Gracefully stops PID, falling back to forced termination after timeout
    bool stop_process(uint64_t pid, int graceful_timeout_ms = 2000);

    // Spawns detached daemon, writes config payload via ephemeral stdin pipe,
    // and reads single readiness line ("OK" / "ERR:...") from stdout pipe.
    SpawnDaemonResult spawn_detached_daemon(
        const std::filesystem::path& exe_path,
        const std::vector<std::string>& args,
        std::string_view stdin_payload,
        int ready_timeout_ms = 5000
    );

    // Daemon worker side: reads all bytes from stdin pipe and closes handle (destroying buffer)
    std::string read_all_stdin_and_close();

    // Daemon worker side: writes readiness line to stdout pipe and closes handle
    void write_ready_stdout_and_close(std::string_view line);

    std::string get_env_var(std::string_view name);
}
