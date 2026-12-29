#include "activity_log.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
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

        constexpr size_t kRingCap = 128u;

        struct RingSlot {
            std::atomic<uint32_t> seq{0u};
            uint32_t len{0u};
            char text[256]{};
        };

        std::atomic<LogNode*> g_head{nullptr};
        std::atomic<uint32_t> g_draining{0u};
        std::atomic<uint64_t> g_ring_write{0u};
        std::atomic<uint64_t> g_ring_floor{0u};
        RingSlot g_ring[kRingCap]{};

        void ring_push_serialized(std::string_view line) noexcept {
            const uint64_t idx =
                g_ring_write.load(std::memory_order_relaxed);
            RingSlot& slot    = g_ring[idx % kRingCap];
            const uint32_t s0 = slot.seq.load(std::memory_order_relaxed);
            slot.seq.store(s0 + 1u, std::memory_order_release);
            const size_t n =
                (line.size() < sizeof(slot.text) - 1u)
                    ? line.size()
                    : (sizeof(slot.text) - 1u);
            if (n > 0u) std::memcpy(slot.text, line.data(), n);
            slot.text[n] = '\0';
            slot.len     = (uint32_t)n;
            slot.seq.store(s0 + 2u, std::memory_order_release);
            g_ring_write.store(idx + 1u, std::memory_order_release);
        }

        void ring_clear_serialized() noexcept {
            const uint64_t cur = g_ring_write.load(std::memory_order_acquire);
            g_ring_floor.store(cur, std::memory_order_release);
        }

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

        struct DrainCtx {
            LogNode* cur{nullptr};
            std::string path_s;
            std::string payload;
            erim::unified::FsStat st{};
            int32_t ok{0};
        };

        void drain_if_owner() noexcept;
        void process_next(DrainCtx* ctx) noexcept;

        void finish_drain(DrainCtx* ctx) noexcept {
            while (ctx->cur) {
                LogNode* nxt = ctx->cur->next;
                delete ctx->cur;
                ctx->cur = nxt;
            }
            delete ctx;
            g_draining.store(0u, std::memory_order_release);
            if (g_head.load(std::memory_order_acquire) != nullptr) {
                drain_if_owner();
            }
        }

        void on_node_done(void* raw) noexcept {
            auto* ctx        = (DrainCtx*)raw;
            LogNode* done_nd = ctx->cur;
            ctx->cur         = done_nd ? done_nd->next : nullptr;
            delete done_nd;
            process_next(ctx);
        }

        void on_remove_done(void* raw) noexcept {
            auto* ctx = (DrainCtx*)raw;
            ctx->ok   = 0;
            const bool sent =
                erim::ftp_io::dispatch_file_then<
                    erim::unified::FileTask::FileAppendAll>(
                    erim::unified::FileWriteAllReq{
                        ctx->path_s.c_str(),
                        ctx->payload.data(),
                        ctx->payload.size(),
                        &ctx->ok,
                        nullptr
                    },
                    &on_node_done,
                    ctx
                );
            if (!sent) finish_drain(ctx);
        }

        void on_stat_done(void* raw) noexcept {
            auto* ctx = (DrainCtx*)raw;
            if (ctx->ok != 0 && ctx->st.size > 512u * 1024u) {
                ctx->ok = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRemove>(
                        erim::unified::FilePathReq{
                            ctx->path_s.c_str(), &ctx->ok, nullptr
                        },
                        &on_remove_done,
                        ctx
                    );
                if (!sent) finish_drain(ctx);
                return;
            }
            on_remove_done(ctx);
        }

        void process_next(DrainCtx* ctx) noexcept {
            if (!ctx->cur) {
                finish_drain(ctx);
                return;
            }
            if (ctx->cur->clear_op) {
                ring_clear_serialized();
                ctx->ok = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileWriteAtomic>(
                        erim::unified::FileWriteAllReq{
                            ctx->path_s.c_str(), "", 0u, &ctx->ok, nullptr
                        },
                        &on_node_done,
                        ctx
                    );
                if (!sent) finish_drain(ctx);
                return;
            }

            ring_push_serialized(ctx->cur->line);
            try {
                ctx->payload = ctx->cur->line;
                ctx->payload.push_back('\n');
            } catch (...) {
                finish_drain(ctx);
                return;
            }
            ctx->st = erim::unified::FsStat{};
            ctx->ok = 0;
            const bool sent =
                erim::ftp_io::dispatch_file_then<
                    erim::unified::FileTask::FileStat>(
                    erim::unified::FileStatReq{
                        ctx->path_s.c_str(), &ctx->st, &ctx->ok, nullptr
                    },
                    &on_stat_done,
                    ctx
                );
            if (!sent) finish_drain(ctx);
        }

        void drain_if_owner() noexcept {
            uint32_t expected = 0u;
            if (!g_draining.compare_exchange_strong(
                    expected, 1u, std::memory_order_acq_rel
                )) {
                return;
            }
            LogNode* list =
                g_head.exchange(nullptr, std::memory_order_acq_rel);
            if (!list) {
                g_draining.store(0u, std::memory_order_release);
                if (g_head.load(std::memory_order_acquire) != nullptr) {
                    drain_if_owner();
                }
                return;
            }

            LogNode* rev = nullptr;
            while (list) {
                LogNode* nxt = list->next;
                list->next   = rev;
                rev          = list;
                list         = nxt;
            }

            auto* ctx = new (std::nothrow) DrainCtx{};
            if (!ctx) {
                while (rev) {
                    LogNode* nxt = rev->next;
                    delete rev;
                    rev = nxt;
                }
                g_draining.store(0u, std::memory_order_release);
                return;
            }
            ctx->cur    = rev;
            ctx->path_s = log_file_path().string();
            process_next(ctx);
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
        const uint64_t end   = g_ring_write.load(std::memory_order_acquire);
        const uint64_t floor = g_ring_floor.load(std::memory_order_acquire);
        const uint64_t win_start =
            (end > kRingCap) ? (end - kRingCap) : 0u;
        const uint64_t start = (floor > win_start) ? floor : win_start;
        if (start >= end) return all;

        const uint64_t count = end - start;
        const uint64_t begin =
            (count > max_lines) ? (end - max_lines) : start;
        all.reserve((size_t)(end - begin));

        char buf[256];
        for (uint64_t idx = begin; idx < end; ++idx) {
            const RingSlot& slot = g_ring[idx % kRingCap];
            const uint32_t s1    = slot.seq.load(std::memory_order_acquire);
            if ((s1 & 1u) != 0u) continue;
            const uint32_t n =
                (slot.len < sizeof(buf)) ? slot.len : (uint32_t)(sizeof(buf) - 1u);
            if (n > 0u) std::memcpy(buf, slot.text, n);
            std::atomic_thread_fence(std::memory_order_acquire);
            const uint32_t s2 = slot.seq.load(std::memory_order_relaxed);
            if (s1 != s2) continue;
            all.emplace_back(buf, n);
        }
        return all;
    }

    void clear_logs() {
        push_log_node(new (std::nothrow) LogNode{nullptr, true, {}});
    }
}  // namespace erim::logs
