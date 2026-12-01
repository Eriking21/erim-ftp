#include "process_mgr.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

namespace erim::proc
{
    namespace
    {
        std::atomic<bool> g_stop_flag{false};

        void posix_sig_handler(int) {
            g_stop_flag.store(true, std::memory_order_release);
        }
    } // namespace

    std::filesystem::path get_self_executable_path() {
#if defined(__APPLE__)
        uint32_t sz = 0;
        _NSGetExecutablePath(nullptr, &sz);
        std::string buf(sz, '\0');
        if (_NSGetExecutablePath(buf.data(), &sz) == 0) {
            return std::filesystem::canonical(buf.c_str());
        }
        return {};
#else
        std::error_code ec;
        return std::filesystem::read_symlink("/proc/self/exe", ec);
#endif
    }

    std::filesystem::path get_state_directory() {
        std::filesystem::path base;
        std::string home = get_env_var("HOME");
        if (!home.empty()) {
            base = std::filesystem::path(home) / ".local" / "share" / "erim-ftp";
        }
        else {
            base = std::filesystem::temp_directory_path() / "erim-ftp";
        }
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        return base;
    }

    uint64_t get_current_pid() noexcept {
        return static_cast<uint64_t>(::getpid());
    }

    bool is_process_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        return (::kill(static_cast<pid_t>(pid), 0) == 0);
    }

    void init_stop_signal() {
        std::signal(SIGTERM, posix_sig_handler);
        std::signal(SIGINT, posix_sig_handler);
    }

    bool is_stop_requested() noexcept {
        return g_stop_flag.load(std::memory_order_acquire);
    }

    void request_local_stop() noexcept {
        g_stop_flag.store(true, std::memory_order_release);
    }

    bool stop_process(uint64_t pid, int graceful_timeout_ms) {
        if (!is_process_alive(pid)) return true;
        ::kill(static_cast<pid_t>(pid), SIGTERM);

        auto deadline = std::chrono::steady_clock::now()
                      + std::chrono::milliseconds(graceful_timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (!is_process_alive(pid)) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }

        ::kill(static_cast<pid_t>(pid), SIGKILL);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        return !is_process_alive(pid);
    }

    uint64_t spawn_detached_worker(
        const std::filesystem::path& exe_path,
        const std::vector<std::string>& args,
        std::string_view env_users_json,
        std::string& error_out
    ) {
        pid_t pid = ::fork();
        if (pid < 0) {
            error_out = "fork() failed";
            return 0;
        }
        if (pid == 0) {
            ::setsid();
            ::setenv("ERIM_FTP_USERS_JSON", std::string(env_users_json).c_str(), 1);

            std::string exe_str = exe_path.string();
            std::vector<char*> argv;
            argv.push_back(exe_str.data());
            std::vector<std::string> owned = args;
            for (auto& a : owned) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);
            ::execv(exe_str.c_str(), argv.data());
            ::_exit(127);
        }
        return static_cast<uint64_t>(pid);
    }

    std::string get_env_var(std::string_view name) {
        const char* val = std::getenv(std::string(name).c_str());
        return val ? std::string(val) : std::string{};
    }
}
