#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace erim::vfs
{
    struct VfsEntry {
        std::string name;
        bool is_dir{false};
        uint64_t size{0};
        int64_t mtime{0};
    };

    class ChrootVfs final {
       public:
        ChrootVfs(std::filesystem::path root_dir, bool allow_write);

        [[nodiscard]] const std::filesystem::path& root() const noexcept {
            return m_root;
        }
        [[nodiscard]] bool can_write() const noexcept { return m_allow_write; }

        // Resolves relative/absolute virtual path strictly inside "/"
        [[nodiscard]] std::string
        normalize_virtual(std::string_view cwd, std::string_view input) const;

        // Maps a normalized virtual path ("/sub/file") to an absolute host path
        // Returns std::nullopt if the target escapes m_root (e.g., via symlink)
        [[nodiscard]] std::optional<std::filesystem::path>
        resolve_host(std::string_view vpath) const;

        // Pure-Ticket async Routine operations (FILE_POOL -> ftp_pool callback)
        void stat_async(
            std::string_view vpath,
            void (*cb)(void*, std::optional<VfsEntry>) noexcept,
            void* ctx
        ) const noexcept;

        void list_dir_async(
            std::string_view vpath,
            void (*cb)(void*, std::vector<VfsEntry>) noexcept,
            void* ctx
        ) const noexcept;

        [[nodiscard]] static std::string format_unix_ls_line(const VfsEntry& e);
        [[nodiscard]] static std::string format_mlsd_line(const VfsEntry& e);
        [[nodiscard]] static std::string format_mdtm(int64_t mtime);

       private:
        std::filesystem::path m_root;
        bool m_allow_write{false};
    };
}  // namespace erim::vfs
