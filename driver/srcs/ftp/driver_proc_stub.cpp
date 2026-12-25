#ifndef _CRT_SECURE_NO_WARNINGS
#    define _CRT_SECURE_NO_WARNINGS
#endif
#include "process_mgr.hpp"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <string>

namespace erim::proc
{
    namespace
    {
        std::atomic<bool> g_stop_flag{false};
    }  // namespace

    std::string get_env_var(std::string_view name) {
        if (name.empty()) return {};
        std::string key(name);
        if (const char* v = std::getenv(key.c_str()); v && *v) {
            return std::string(v);
        }
        return {};
    }

    std::filesystem::path get_state_directory() {
        std::filesystem::path base;
        std::string           app = get_env_var("LOCALAPPDATA");
        if (!app.empty()) {
            base = std::filesystem::path(app) / "erim-ftp";
        } else {
            base = std::filesystem::temp_directory_path() / "erim-ftp";
        }
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        return base;
    }

    bool is_stop_requested() noexcept {
        return g_stop_flag.load(std::memory_order_acquire);
    }

    void request_local_stop() noexcept {
        g_stop_flag.store(true, std::memory_order_release);
    }

    void clear_local_stop() noexcept {
        g_stop_flag.store(false, std::memory_order_release);
    }
}  // namespace erim::proc
