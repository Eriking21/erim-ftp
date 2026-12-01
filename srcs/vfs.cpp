#include "vfs.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <sstream>

namespace erim::vfs
{
    namespace
    {
        int64_t file_time_to_epoch(std::filesystem::file_time_type ftime) noexcept {
            using namespace std::chrono;
            auto sctp = time_point_cast<system_clock::duration>(
                ftime - std::filesystem::file_time_type::clock::now()
                + system_clock::now()
            );
            return duration_cast<seconds>(sctp.time_since_epoch()).count();
        }

        std::tm to_utc_tm(int64_t epoch) noexcept {
            std::time_t tt = static_cast<std::time_t>(epoch);
            std::tm     out{};
#if defined(_WIN32)
            gmtime_s(&out, &tt);
#else
            gmtime_r(&tt, &out);
#endif
            return out;
        }

        std::string path_to_utf8(const std::filesystem::path& p) {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
        }

        std::filesystem::path utf8_to_path(std::string_view s) {
            std::u8string u8(
                reinterpret_cast<const char8_t*>(s.data()),
                reinterpret_cast<const char8_t*>(s.data() + s.size())
            );
            return std::filesystem::path(u8);
        }
    } // namespace

    ChrootVfs::ChrootVfs(std::filesystem::path root_dir, bool allow_write)
        : m_allow_write(allow_write) {
        std::error_code ec;
        auto canon = std::filesystem::weakly_canonical(root_dir, ec);
        m_root     = ec ? root_dir : canon;
    }

    std::string ChrootVfs::normalize_virtual(
        std::string_view cwd,
        std::string_view input
    ) const {
        std::string combined;
        if (!input.empty() && (input.front() == '/' || input.front() == '\\')) {
            combined = std::string(input);
        }
        else {
            combined = std::string(cwd);
            if (combined.empty() || combined.back() != '/') {
                combined.push_back('/');
            }
            combined += input;
        }

        for (char& ch : combined) {
            if (ch == '\\') ch = '/';
        }

        std::vector<std::string> parts;
        size_t i = 0;
        while (i < combined.size()) {
            while (i < combined.size() && combined[i] == '/') ++i;
            size_t j = i;
            while (j < combined.size() && combined[j] != '/') ++j;
            if (j > i) {
                std::string seg = combined.substr(i, j - i);
                if (seg == ".") {
                    // stay
                }
                else if (seg == "..") {
                    if (!parts.empty()) parts.pop_back();
                }
                else {
                    parts.push_back(std::move(seg));
                }
            }
            i = j;
        }

        if (parts.empty()) return "/";
        std::string out;
        for (const auto& p : parts) {
            out.push_back('/');
            out += p;
        }
        return out;
    }

    std::optional<std::filesystem::path> ChrootVfs::resolve_host(
        std::string_view vpath
    ) const {
        std::string norm = normalize_virtual("/", vpath);
        std::filesystem::path candidate = m_root;
        if (norm.size() > 1) {
            candidate /= utf8_to_path(std::string_view(norm).substr(1));
        }

        std::error_code ec;
        auto resolved = std::filesystem::weakly_canonical(candidate, ec);
        if (ec) return std::nullopt;

        // Verify resolved path is inside or equal to m_root
        auto root_it = m_root.begin();
        auto res_it  = resolved.begin();
        for (; root_it != m_root.end(); ++root_it, ++res_it) {
            if (res_it == resolved.end()) return std::nullopt;
#if defined(_WIN32)
            std::string a = path_to_utf8(*root_it);
            std::string b = path_to_utf8(*res_it);
            std::transform(a.begin(), a.end(), a.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            std::transform(b.begin(), b.end(), b.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            if (a != b) return std::nullopt;
#else
            if (*root_it != *res_it) return std::nullopt;
#endif
        }
        return resolved;
    }

    std::optional<VfsEntry> ChrootVfs::stat(std::string_view vpath) const {
        auto hp = resolve_host(vpath);
        if (!hp) return std::nullopt;

        std::error_code ec;
        if (!std::filesystem::exists(*hp, ec) || ec) return std::nullopt;

        VfsEntry e;
        e.name   = path_to_utf8(hp->filename());
        if (e.name.empty()) e.name = "/";
        e.is_dir = std::filesystem::is_directory(*hp, ec);
        if (!e.is_dir) {
            e.size = std::filesystem::file_size(*hp, ec);
            if (ec) e.size = 0;
        }
        auto ft = std::filesystem::last_write_time(*hp, ec);
        e.mtime = ec ? 0 : file_time_to_epoch(ft);
        return e;
    }

    std::vector<VfsEntry> ChrootVfs::list_dir(std::string_view vpath) const {
        std::vector<VfsEntry> out;
        auto hp = resolve_host(vpath);
        if (!hp) return out;

        std::error_code ec;
        if (!std::filesystem::is_directory(*hp, ec) || ec) return out;

        for (const auto& entry : std::filesystem::directory_iterator(*hp, ec)) {
            if (ec) break;
            std::error_code eec;
            VfsEntry ve;
            ve.name   = path_to_utf8(entry.path().filename());
            ve.is_dir = entry.is_directory(eec);
            if (!ve.is_dir) {
                ve.size = entry.file_size(eec);
                if (eec) ve.size = 0;
            }
            auto ft = entry.last_write_time(eec);
            ve.mtime = eec ? 0 : file_time_to_epoch(ft);
            out.push_back(std::move(ve));
        }

        std::sort(out.begin(), out.end(), [](const VfsEntry& a, const VfsEntry& b) {
            if (a.is_dir != b.is_dir) return a.is_dir > b.is_dir;
            return a.name < b.name;
        });
        return out;
    }

    std::string ChrootVfs::format_unix_ls_line(const VfsEntry& e) {
        static constexpr const char* kMonths[12] = {
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
        };
        std::tm tm = to_utc_tm(e.mtime);
        int     m  = std::clamp(tm.tm_mon, 0, 11);

        char buf[128];
        std::snprintf(
            buf,
            sizeof(buf),
            "%s 1 erim erim %12llu %s %2d %02d:%02d ",
            e.is_dir ? "drwxr-xr-x" : "-rw-r--r--",
            static_cast<unsigned long long>(e.size),
            kMonths[m],
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min
        );
        return std::string(buf) + e.name + "\r\n";
    }

    std::string ChrootVfs::format_mlsd_line(const VfsEntry& e) {
        std::ostringstream oss;
        oss << "type=" << (e.is_dir ? "dir" : "file")
            << ";size=" << e.size
            << ";modify=" << format_mdtm(e.mtime)
            << "; " << e.name << "\r\n";
        return oss.str();
    }

    std::string ChrootVfs::format_mdtm(int64_t mtime) {
        std::tm tm = to_utc_tm(mtime);
        char    buf[32];
        std::snprintf(
            buf,
            sizeof(buf),
            "%04d%02d%02d%02d%02d%02d",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        );
        return buf;
    }
}
