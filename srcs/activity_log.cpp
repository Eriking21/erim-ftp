#include "activity_log.hpp"

#include "process_mgr.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>

namespace erim::logs
{
    namespace
    {
        std::mutex g_log_mutex;

        std::filesystem::path log_file_path() {
            return erim::proc::get_state_directory() / "activity.log";
        }

        std::string current_hms() {
            auto        now = std::chrono::system_clock::now();
            std::time_t tt  = std::chrono::system_clock::to_time_t(now);
            std::tm     tm{};
#if defined(_WIN32)
            localtime_s(&tm, &tt);
#else
            localtime_r(&tt, &tm);
#endif
            char buf[16];
            std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
            return buf;
        }
    } // namespace

    void append_event(
        std::string_view proto,
        uint16_t port,
        std::string_view peer_ip,
        std::string_view message
    ) {
        std::lock_guard<std::mutex> lock(g_log_mutex);
        auto                        path = log_file_path();
        std::error_code             ec;

        // Rotate if log exceeds 512 KB
        if (std::filesystem::exists(path, ec)
            && std::filesystem::file_size(path, ec) > 512u * 1024u) {
            std::filesystem::remove(path, ec);
        }

        std::ofstream fout(path, std::ios::out | std::ios::app);
        if (!fout) return;
        fout << "[" << current_hms() << "] "
             << "[" << proto << ":" << port << "] "
             << (peer_ip.empty() ? "?" : peer_ip) << "  "
             << message << "\n";
        fout.flush();
    }

    std::vector<std::string> read_recent_lines(size_t max_lines) {
        std::vector<std::string> all;
        auto                     path = log_file_path();
        std::ifstream            fin(path);
        if (!fin) return all;

        std::string line;
        while (std::getline(fin, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            all.push_back(std::move(line));
        }

        if (all.size() > max_lines) {
            all.erase(
                all.begin(),
                all.begin() + static_cast<ptrdiff_t>(all.size() - max_lines)
            );
        }
        return all;
    }

    void clear_logs() {
        std::lock_guard<std::mutex> lock(g_log_mutex);
        std::ofstream               fout(log_file_path(), std::ios::out | std::ios::trunc);
    }
}
