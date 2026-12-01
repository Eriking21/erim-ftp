#include "presets.hpp"

#include "process_mgr.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>

namespace erim::presets
{
    namespace
    {
        using json = nlohmann::json;

        std::filesystem::path presets_path() {
            return erim::proc::get_state_directory() / "presets.json";
        }

        void write_all(const std::vector<ServerPreset>& list) {
            json arr = json::array();
            for (const auto& p : list) {
                arr.push_back({
                    {"name", p.name},
                    {"dir", p.dir},
                    {"users", p.users_spec},
                    {"mode", p.mode},
                    {"port", p.port}
                });
            }
            std::ofstream fout(presets_path(), std::ios::out | std::ios::trunc);
            if (fout) fout << arr.dump(2) << "\n";
        }
    } // namespace

    std::vector<ServerPreset> load_presets() {
        std::vector<ServerPreset> out;
        std::ifstream             fin(presets_path());
        if (!fin) return out;
        try {
            json j;
            fin >> j;
            if (!j.is_array()) return out;
            for (const auto& item : j) {
                if (!item.is_object()) continue;
                ServerPreset p;
                p.name       = item.value("name", std::string{});
                p.dir        = item.value("dir", std::string{});
                p.users_spec = item.value("users", std::string{});
                p.mode       = item.value("mode", std::string{"ftp"});
                p.port       = item.value("port", uint16_t{2121});
                if (!p.name.empty()) out.push_back(std::move(p));
            }
        }
        catch (...) {}
        return out;
    }

    void save_preset(const ServerPreset& preset) {
        if (preset.name.empty()) return;
        auto list = load_presets();
        list.erase(
            std::remove_if(
                list.begin(), list.end(),
                [&](const ServerPreset& p) { return p.name == preset.name; }
            ),
            list.end()
        );
        list.push_back(preset);
        write_all(list);
    }

    bool delete_preset(std::string_view name) {
        auto   list   = load_presets();
        size_t before = list.size();
        list.erase(
            std::remove_if(
                list.begin(), list.end(),
                [&](const ServerPreset& p) { return p.name == name; }
            ),
            list.end()
        );
        if (list.size() == before) return false;
        write_all(list);
        return true;
    }
}
