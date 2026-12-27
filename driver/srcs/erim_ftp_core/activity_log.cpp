#include "activity_log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <new>

#include "ftp_ticket_io.hpp"
#include "process_mgr.hpp"

namespace erim::logs
{
    namespace
    {
        struct LogNode {
            LogNode* next{nullptr};
            bool clear_op{false};
            std::string line;
        };

        std::atomic<LogNode*> g_head{nullptr};
        std::atomic<uint32_t> g_draining{0u};

        std::filesystem::path log_file_path() {
            return erim::proc::get_state_directory() / "activity.log";
        }

        std::string current_hms() {
            const auto now      = std::chrono::system_clock::now();
            using P             = std::chrono::system_clock::period;
            const int64_t ticks = (int64_t)now.time_since_epoch().count();
            const int64_t secs  = (ticks * P::num) / P::den;
            int64_t sod         = secs % 86400LL;
            if (sod < 0) sod += 86400LL;
            const int hh = (int)(sod / 3600LL);
            const int mm = (int)((sod % 3600LL) / 60LL);
            const int ss = (int)(sod % 60LL);
            char buf[16];
            std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", hh, mm, ss);
            return buf;
        }

        void drain_if_owner() noexcept {
            for (;;) {
                uint32_t expected = 0u;
                if (!g_draining.compare_exchange_strong(
                        expected, 1u, std::memory_order_acq_rel
                    )) {
                    return;
                }
                LogNode* list =
                    g_head.exchange(nullptr, std::memory_order_acq_rel);
                if (list) {
                    LogNode* rev = nullptr;
                    while (list) {
                        LogNode* nxt = list->next;
                        list->next   = rev;
                        rev          = list;
                        list         = nxt;
                    }
                    const std::string path_s = log_file_path().string();
                    while (rev) {
                        LogNode* nxt = rev->next;
                        if (rev->clear_op) {
                            (void)erim::ftp_io::file_write_atomic(
                                path_s.c_str(), "", 0u
                            );
                        }
                        else {
                            erim::snapshot::FsStat st{};
                            if (erim::ftp_io::file_stat(path_s.c_str(), &st)
                                && st.size > 512u * 1024u) {
                                (void)erim::ftp_io::file_remove(path_s.c_str());
                            }
                            std::string out = rev->line;
                            out.push_back('\n');
                            (void)erim::ftp_io::file_append_all(
                                path_s.c_str(), out.data(), out.size()
                            );
                        }
                        delete rev;
                        rev = nxt;
                    }
                }
                g_draining.store(0u, std::memory_order_release);
                if (g_head.load(std::memory_order_acquire) == nullptr) return;
            }
        }

        void push_log_node(LogNode* node) noexcept {
            if (!node) return;
            LogNode* old = g_head.load(std::memory_order_relaxed);
            do {
                node->next = old;
            } while (!g_head.compare_exchange_weak(
                old, node, std::memory_order_release, std::memory_order_relaxed
            ));
            drain_if_owner();
        }
    }  // namespace

    void append_event(
        std::string_view proto,
        uint16_t port,
        std::string_view peer_ip,
        std::string_view message
    ) {
        std::string line;
        line.reserve(64u + proto.size() + peer_ip.size() + message.size());
        line += "[";
        line += current_hms();
        line += "] [";
        line += proto;
        line += ":";
        line += std::to_string(port);
        line += "] ";
        line += peer_ip.empty() ? "?" : peer_ip;
        line += "  ";
        line += message;
        push_log_node(new (std::nothrow)
                          LogNode{nullptr, false, std::move(line)});
    }

    std::vector<std::string> read_recent_lines(size_t max_lines) {
        std::vector<std::string> all;
        const std::string path_s = log_file_path().string();
        uint8_t* raw             = nullptr;
        size_t raw_len           = 0u;
        if (!erim::ftp_io::file_read_all(path_s.c_str(), &raw, &raw_len))
            return all;

        std::string_view sv((const char*)raw, raw_len);
        size_t pos = 0u;
        while (pos < sv.size()) {
            size_t nl = sv.find('\n', pos);
            if (nl == std::string_view::npos) nl = sv.size();
            std::string line(sv.substr(pos, nl - pos));
            if (!line.empty() && line.back() == '\r') line.pop_back();
            all.push_back(std::move(line));
            pos = nl + 1u;
        }
        erim::snapshot::fs_free_buf(raw);

        if (all.size() > max_lines) {
            all.erase(
                all.begin(), all.begin() + (ptrdiff_t)(all.size() - max_lines)
            );
        }
        return all;
    }

    void clear_logs() {
        push_log_node(new (std::nothrow) LogNode{nullptr, true, {}});
    }
}  // namespace erim::logs
