#include "activity_log.hpp"

#include "process_mgr.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <new>

namespace erim::logs
{
    namespace
    {
        // Fila MPSC lock-free (0 mutex): o produtor que ganhar o CAS de flush escreve o lote FIFO!
        struct LogNode {
            LogNode*    next{nullptr};
            bool        clear_op{false};
            std::string line;
        };

        std::atomic<LogNode*> g_head{nullptr};
        std::atomic<uint32_t> g_draining{0u};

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

        void drain_if_owner() noexcept {
            for (;;) {
                uint32_t expected = 0u;
                if (!g_draining.compare_exchange_strong(expected, 1u, std::memory_order_acq_rel)) {
                    return; // outro produtor já está a drenar tudo
                }
                LogNode* list = g_head.exchange(nullptr, std::memory_order_acq_rel);
                if (list) {
                    // Inverte LIFO -> FIFO
                    LogNode* rev = nullptr;
                    while (list) {
                        LogNode* nxt = list->next;
                        list->next   = rev;
                        rev          = list;
                        list         = nxt;
                    }
                    const auto path = log_file_path();
                    while (rev) {
                        LogNode* nxt = rev->next;
                        if (rev->clear_op) {
                            std::ofstream fout(path, std::ios::out | std::ios::trunc);
                        }
                        else {
                            std::error_code ec;
                            if (std::filesystem::exists(path, ec)
                                && std::filesystem::file_size(path, ec) > 512u * 1024u) {
                                std::filesystem::remove(path, ec);
                            }
                            std::ofstream fout(path, std::ios::out | std::ios::app);
                            if (fout) {
                                fout << rev->line << "\n";
                                fout.flush();
                            }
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
            } while (!g_head.compare_exchange_weak(old, node, std::memory_order_release, std::memory_order_relaxed));
            drain_if_owner();
        }
    } // namespace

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
        push_log_node(new (std::nothrow) LogNode{ nullptr, false, std::move(line) });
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
        push_log_node(new (std::nothrow) LogNode{ nullptr, true, {} });
    }
}
