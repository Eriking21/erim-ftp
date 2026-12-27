#include "ftp_ticket_io.hpp"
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
        std::string key(name);
        if (const char* v = std::getenv(key.c_str()); v && *v)
            return std::string(v);
        return {};
    }

    std::filesystem::path get_state_directory() {
        std::filesystem::path base;
        const std::string_view tmp_sv = erim::snapshot::resources_tmp_dir_sv();
        if (!tmp_sv.empty()) {
            base = std::filesystem::path(std::string(tmp_sv)) / "erim-ftp";
        }
        else {
            std::string app = get_env_var("LOCALAPPDATA");
            if (!app.empty()) {
                base = std::filesystem::path(app) / "erim-ftp";
            }
            else {
                std::string tmp = get_env_var("TEMP");
                if (tmp.empty()) tmp = get_env_var("TMPDIR");
                if (!tmp.empty())
                    base = std::filesystem::path(tmp) / "erim-ftp";
                else
                    base = std::filesystem::path(".") / "erim-ftp";
            }
        }
        (void)erim::ftp_io::file_mkdir(base.string().c_str(), true);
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
