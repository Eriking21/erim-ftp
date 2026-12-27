#include "vfs.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

#include "process_mgr.hpp"
#include "snapshot.hxx"

namespace erim::vfs
{
    namespace
    {
        struct UtcParts {
            int year{1970};
            int mon{0};   // 0..11
            int mday{1};  // 1..31
            int hour{0};
            int min{0};
            int sec{0};
        };

        UtcParts to_utc_parts(int64_t epoch) noexcept {
            int64_t days = epoch / 86400LL;
            int64_t sod  = epoch % 86400LL;
            if (sod < 0) {
                sod += 86400LL;
                --days;
            }
            const int64_t z    = days + 719468LL;
            const int64_t era  = (z >= 0 ? z : z - 146096LL) / 146097LL;
            const uint32_t doe = (uint32_t)(z - era * 146097LL);
            const uint32_t yoe =
                (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
            int64_t y          = (int64_t)yoe + era * 400LL;
            const uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
            const uint32_t mp  = (5u * doy + 2u) / 153u;
            const uint32_t d   = doy - (153u * mp + 2u) / 5u + 1u;
            const uint32_t m   = mp + (mp < 10u ? 3u : (uint32_t)(-9));
            y += (m <= 2u) ? 1 : 0;

            UtcParts out{};
            out.year = (int)y;
            out.mon  = (int)(m - 1u);
            out.mday = (int)d;
            out.hour = (int)(sod / 3600LL);
            out.min  = (int)((sod % 3600LL) / 60LL);
            out.sec  = (int)(sod % 60LL);
            return out;
        }

        std::string path_to_utf8(const std::filesystem::path& p) {
            auto u8 = p.u8string();
            return std::string((const char*)u8.data(), u8.size());
        }

        std::filesystem::path utf8_to_path(std::string_view s) {
            std::u8string u8(
                (const char8_t*)s.data(), (const char8_t*)(s.data() + s.size())
            );
            return std::filesystem::path(u8);
        }
    }  // namespace

    ChrootVfs::ChrootVfs(std::filesystem::path root_dir, bool allow_write)
        : m_allow_write(allow_write) {
        char buf[512]{};
        const std::string s = path_to_utf8(root_dir);
        if (erim::snapshot::fs_canonical(s.c_str(), buf, sizeof(buf)))
            m_root = utf8_to_path(buf);
        else
            m_root = root_dir.lexically_normal();
    }

    std::string ChrootVfs::normalize_virtual(
        std::string_view cwd, std::string_view input
    ) const {
        std::string combined;
        if (!input.empty() && (input.front() == '/' || input.front() == '\\')) {
            combined = std::string(input);
        }
        else {
            combined = std::string(cwd);
            if (combined.empty() || combined.back() != '/')
                combined.push_back('/');
            combined += input;
        }

        for (char& ch : combined) {
            if (ch == '\\') ch = '/';
        }

        std::vector<std::string> parts;
        size_t i = 0u;
        while (i < combined.size()) {
            while (i < combined.size() && combined[i] == '/') ++i;
            size_t j = i;
            while (j < combined.size() && combined[j] != '/') ++j;
            if (j > i) {
                std::string seg = combined.substr(i, j - i);
                if (seg == ".") {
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

    std::optional<std::filesystem::path>
    ChrootVfs::resolve_host(std::string_view vpath) const {
        std::string norm                = normalize_virtual("/", vpath);
        std::filesystem::path candidate = m_root;
        if (norm.size() > 1u)
            candidate /= utf8_to_path(std::string_view(norm).substr(1u));

        char buf[512]{};
        const std::string cand_s = path_to_utf8(candidate);
        std::filesystem::path resolved =
            erim::snapshot::fs_canonical(cand_s.c_str(), buf, sizeof(buf))
                ? utf8_to_path(buf)
                : candidate.lexically_normal();

        auto root_it = m_root.begin();
        auto res_it  = resolved.begin();
        for (; root_it != m_root.end(); ++root_it, ++res_it) {
            if (res_it == resolved.end()) return std::nullopt;
            const std::string a = path_to_utf8(*root_it);
            const std::string b = path_to_utf8(*res_it);
            if (!erim::proc::path_seg_equal(a, b)) return std::nullopt;
        }
        return resolved;
    }

    std::optional<VfsEntry> ChrootVfs::stat(std::string_view vpath) const {
        auto hp = resolve_host(vpath);
        if (!hp) return std::nullopt;

        const std::string hp_s = path_to_utf8(*hp);
        erim::snapshot::FsStat st{};
        if (!erim::snapshot::fs_stat(hp_s.c_str(), &st) || !st.exists)
            return std::nullopt;

        VfsEntry e;
        e.name = path_to_utf8(hp->filename());
        if (e.name.empty()) e.name = "/";
        e.is_dir = st.is_dir;
        e.size   = st.is_dir ? 0u : st.size;
        e.mtime  = st.mtime_epoch_ns / 1000000000LL;
        return e;
    }

    std::vector<VfsEntry> ChrootVfs::list_dir(std::string_view vpath) const {
        std::vector<VfsEntry> out;
        auto hp = resolve_host(vpath);
        if (!hp) return out;

        const std::string hp_s = path_to_utf8(*hp);
        auto cb                = [](void* ctx,
                     const erim::snapshot::FsDirEntry& de) noexcept -> bool {
            auto* vec = (std::vector<VfsEntry>*)ctx;
            VfsEntry ve;
            ve.name   = de.name;
            ve.is_dir = de.is_dir;
            ve.size   = de.size;
            ve.mtime  = de.mtime_epoch_s;
            vec->push_back(std::move(ve));
            return true;
        };
        erim::snapshot::fs_list_dir(hp_s.c_str(), cb, &out);

        std::sort(
            out.begin(), out.end(), [](const VfsEntry& a, const VfsEntry& b) {
                if (a.is_dir != b.is_dir) return a.is_dir > b.is_dir;
                return a.name < b.name;
            }
        );
        return out;
    }

    std::string ChrootVfs::format_unix_ls_line(const VfsEntry& e) {
        static constexpr const char* kMonths[12] = {"Jan", "Feb", "Mar", "Apr",
                                                    "May", "Jun", "Jul", "Aug",
                                                    "Sep", "Oct", "Nov", "Dec"};
        const UtcParts tm                        = to_utc_parts(e.mtime);

        char buf[128];
        std::snprintf(
            buf,
            sizeof(buf),
            "%s 1 erim erim %12llu %s %2d %02d:%02d ",
            e.is_dir ? "drwxr-xr-x" : "-rw-r--r--",
            (unsigned long long)e.size,
            kMonths[tm.mon],
            tm.mday,
            tm.hour,
            tm.min
        );
        return std::string(buf) + e.name + "\r\n";
    }

    std::string ChrootVfs::format_mlsd_line(const VfsEntry& e) {
        std::ostringstream oss;
        oss << "type=" << (e.is_dir ? "dir" : "file") << ";size=" << e.size
            << ";modify=" << format_mdtm(e.mtime) << "; " << e.name << "\r\n";
        return oss.str();
    }

    std::string ChrootVfs::format_mdtm(int64_t mtime) {
        const UtcParts tm = to_utc_parts(mtime);
        char buf[32];
        std::snprintf(
            buf,
            sizeof(buf),
            "%04d%02d%02d%02d%02d%02d",
            tm.year,
            tm.mon + 1,
            tm.mday,
            tm.hour,
            tm.min,
            tm.sec
        );
        return buf;
    }
}  // namespace erim::vfs
