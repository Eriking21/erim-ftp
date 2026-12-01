#include "registry.hpp"

#include "process_mgr.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

namespace erim::reg
{
    namespace
    {
        using json = nlohmann::json;

        std::filesystem::path registry_file_path() {
            return erim::proc::get_state_directory() / "instances.json";
        }

        void save_records(const std::vector<ServerRecord>& records) {
            json arr = json::array();
            for (const auto& r : records) {
                json entry = {
                    {"pid", r.pid},
                    {"port", r.port},
                    {"mode", r.mode},
                    {"users", r.users_summary},
                    {"dir", r.dir},
                    {"started_at", r.started_at}
                };
                if (r.pasv_port_min != 0 && r.pasv_port_max >= r.pasv_port_min) {
                    entry["pasv_min"] = r.pasv_port_min;
                    entry["pasv_max"] = r.pasv_port_max;
                }
                arr.push_back(std::move(entry));
            }
            auto tmp = registry_file_path();
            tmp += ".tmp";
            {
                std::ofstream fout(tmp, std::ios::out | std::ios::trunc);
                if (fout) {
                    fout << arr.dump(2) << "\n";
                }
            }
            std::error_code ec;
            std::filesystem::rename(tmp, registry_file_path(), ec);
            if (ec) {
                std::filesystem::copy_file(
                    tmp, registry_file_path(),
                    std::filesystem::copy_options::overwrite_existing, ec
                );
                std::filesystem::remove(tmp, ec);
            }
        }
    } // namespace

    std::string current_timestamp_utc() {
        auto        now = std::chrono::system_clock::now();
        std::time_t tt  = std::chrono::system_clock::to_time_t(now);
        std::tm     tm{};
#if defined(_WIN32)
        localtime_s(&tm, &tt);
#else
        localtime_r(&tt, &tm);
#endif
        char buf[32];
        std::snprintf(
            buf,
            sizeof(buf),
            "%04d-%02d-%02d %02d:%02d:%02d",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        );
        return buf;
    }

    std::vector<ServerRecord> load_active_records() {
        std::vector<ServerRecord> alive;
        auto                      path = registry_file_path();
        std::error_code           ec;
        if (!std::filesystem::exists(path, ec)) return alive;

        bool dirty = false;
        try {
            std::ifstream fin(path);
            if (!fin) return alive;
            json j;
            fin >> j;
            if (!j.is_array()) return alive;

            for (const auto& item : j) {
                if (!item.is_object()) continue;
                ServerRecord r;
                r.pid           = item.value("pid", uint64_t{0});
                r.port          = item.value("port", uint16_t{0});
                r.pasv_port_min = item.value("pasv_min", uint16_t{0});
                r.pasv_port_max = item.value("pasv_max", uint16_t{0});
                r.mode          = item.value("mode", std::string{"ftp"});
                r.users_summary = item.value("users", item.value("username", std::string{"::r"}));
                r.dir           = item.value("dir", std::string{});
                r.started_at    = item.value("started_at", std::string{});

                if (r.pid != 0 && erim::proc::is_erim_daemon_alive(r.pid)) {
                    alive.push_back(std::move(r));
                }
                else {
                    dirty = true;
                }
            }
        }
        catch (...) {
            dirty = true;
        }

        if (dirty) {
            save_records(alive);
        }
        return alive;
    }

    void register_server(const ServerRecord& rec) {
        auto records = load_active_records();
        records.erase(
            std::remove_if(
                records.begin(),
                records.end(),
                [&](const ServerRecord& r) { return r.port == rec.port || r.pid == rec.pid; }
            ),
            records.end()
        );
        records.push_back(rec);
        save_records(records);
    }

    void unregister_port(uint16_t port) {
        auto records = load_active_records();
        records.erase(
            std::remove_if(
                records.begin(),
                records.end(),
                [port](const ServerRecord& r) { return r.port == port; }
            ),
            records.end()
        );
        save_records(records);
    }

    void unregister_pid(uint64_t pid) {
        auto records = load_active_records();
        records.erase(
            std::remove_if(
                records.begin(),
                records.end(),
                [pid](const ServerRecord& r) { return r.pid == pid; }
            ),
            records.end()
        );
        save_records(records);
    }

    std::optional<ServerRecord> find_by_port(uint16_t port) {
        auto records = load_active_records();
        for (const auto& r : records) {
            if (r.port == port) return r;
        }
        return std::nullopt;
    }
}
