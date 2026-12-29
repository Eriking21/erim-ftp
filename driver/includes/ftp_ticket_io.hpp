#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <utility>

#include "unified.hxx"

namespace erim::ftp_io
{
    struct FtpJobBox {
        void (*fn)(void*) noexcept {nullptr};
        void* ctx{nullptr};
    };

    inline constexpr uint32_t kMaxFtpPoolThreads    = 16u;
    inline constexpr uint32_t kMaxConcurrentClients = 15u;

    namespace detail
    {
        struct FtpIoState {
            std::atomic<erim::unified::PoolId> ftp_pool{erim::unified::AUTO_POOL};
            std::atomic<uint32_t> started_threads{0u};
            std::atomic<uint32_t> active_clients{0u};
            void* const* self_cbs{nullptr};
            uint8_t cb_run_job{0u};
        };

        inline FtpIoState& state() noexcept {
            static FtpIoState g_st{};
            return g_st;
        }
    }  // namespace detail

    [[nodiscard]] inline bool try_acquire_client_slot() noexcept {
        auto& st     = detail::state();
        uint32_t cur = st.active_clients.load(std::memory_order_acquire);
        for (;;) {
            if (cur >= kMaxConcurrentClients) return false;
            if (st.active_clients.compare_exchange_weak(
                    cur, cur + 1u, std::memory_order_acq_rel,
                    std::memory_order_acquire
                )) {
                return true;
            }
        }
    }

    inline void release_client_slot() noexcept {
        auto& st     = detail::state();
        uint32_t cur = st.active_clients.load(std::memory_order_acquire);
        while (cur > 0u) {
            if (st.active_clients.compare_exchange_weak(
                    cur, cur - 1u, std::memory_order_acq_rel,
                    std::memory_order_acquire
                )) {
                return;
            }
        }
    }

    [[nodiscard]] inline uint32_t active_client_count() noexcept {
        return detail::state().active_clients.load(std::memory_order_acquire);
    }

    inline void
    set_driver_dispatch(void* const* self_cbs, uint8_t cb_run_job) noexcept {
        auto& st      = detail::state();
        st.self_cbs   = self_cbs;
        st.cb_run_job = cb_run_job;
    }

    inline void ensure_file_pool() noexcept {
        auto& fp = erim::unified::pool(erim::unified::FILE_POOL);
        if (fp.get_readers() == 0u) [[unlikely]] {
            fp.start(2u);
        }
    }

    inline void ensure_snapshot_pool() noexcept {
        auto& sp = erim::unified::pool(erim::unified::SNAPSHOT_POOL);
        if (sp.get_readers() == 0u) [[unlikely]] {
            sp.start(1u);
        }
    }

    inline erim::unified::PoolId ensure_ftp_pool(uint32_t min_threads = 1u) noexcept {
        auto& st = detail::state();
        erim::unified::PoolId pid =
            st.ftp_pool.load(std::memory_order_acquire);
        if (pid >= erim::unified::MAX_POOLS_COUNT) [[unlikely]] {
            pid = erim::unified::resolve_or_create_pool(
                "ftp", erim::unified::PoolKind::Normal
            );
            if (pid >= erim::unified::MAX_POOLS_COUNT) {
                pid = erim::unified::ROUTINE_POOL;
            }
            st.ftp_pool.store(pid, std::memory_order_release);
        }
        const uint32_t clamped =
            (min_threads <= kMaxFtpPoolThreads) ? min_threads
                                                : kMaxFtpPoolThreads;
        auto& p            = erim::unified::pool(pid);
        const uint32_t cur = p.get_readers();
        if (cur >= clamped) return pid;

        uint32_t started = st.started_threads.load(std::memory_order_acquire);
        while (started < clamped) {
            if (st.started_threads.compare_exchange_weak(
                    started, clamped, std::memory_order_acq_rel,
                    std::memory_order_acquire
                )) {
                const uint32_t live = p.get_readers();
                if (live < clamped) p.start(clamped - live);
                break;
            }
        }
        return pid;
    }

    [[nodiscard]] inline bool
    dispatch_client_job(void (*fn)(void*) noexcept, void* ctx) noexcept {
        if (!fn) return false;
        auto* box = new (std::nothrow) FtpJobBox{fn, ctx};
        if (!box) return false;

        const uint32_t active           = active_client_count();
        const uint32_t want             = (active < kMaxFtpPoolThreads)
                                              ? (active + 1u)
                                              : kMaxFtpPoolThreads;
        const erim::unified::PoolId pid = ensure_ftp_pool(want);

        const auto& st        = detail::state();
        const bool pinned_drv = (st.self_cbs != nullptr && st.cb_run_job != 0u);

        if (!pinned_drv) {
            struct StandaloneRunner {
                FtpJobBox* box;
                erim::unified::Ticket::Routine<3u, 1u, 0u> r{};
                static uint32_t run(
                    erim::unified::DriverVirtualDevice* raw, erim::unified::Ticket*
                ) noexcept {
                    auto* sr = (StandaloneRunner*)raw;
                    auto* b  = sr->box;
                    auto f   = b->fn;
                    void* c  = b->ctx;
                    delete b;
                    delete sr;
                    if (f) f(c);
                    return 1u;
                }
            };
            static void* const kSrCbs[2] = {
                nullptr, (void*)&StandaloneRunner::run
            };
            auto* sr = new (std::nothrow) StandaloneRunner{box, {}};
            if (!sr) {
                delete box;
                return false;
            }
            auto* s0      = (erim::unified::SessionSlot*)(&sr->r[0]);
            s0->dev       = (erim::unified::DriverVirtualDevice*)sr;
            s0->callbacks = kSrCbs;
            sr->r[1]      = erim::unified::Ticket{
                     .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::DeviceCall,
                    erim::unified::DeviceTask::Call,
                    pid,
                    1u
                ),
                     .idx   = (1u << 8u) | 1u,
                     .value = erim::unified::Unit::zero()
            };
            sr->r[2] = erim::unified::Ticket{
                .head  = erim::unified::Ticket::Head::make(erim::unified::ServiceId::Noop),
                .idx   = 0u,
                .value = erim::unified::Unit::zero()
            };
            sr->r.store(pid);
            return true;
        }

        erim::unified::Ticket* base =
            erim::unified::routine_bucket_alloc(2u, pid, 3u, 1u, 4u, 4u);
        if (!base) {
            delete box;
            return false;
        }

        erim::hotlib::retain_version(st.self_cbs);
        auto* sess      = (erim::unified::SessionSlot*)(base + 2u);
        sess->dev       = (erim::unified::DriverVirtualDevice*)box;
        sess->callbacks = st.self_cbs;

        base[3u] = erim::unified::Ticket{
            .head = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::DeviceCall,
                erim::unified::DeviceTask::Call,
                pid,
                st.cb_run_job
            ),
            .idx   = (1u << 8u) | 1u,
            .value = erim::unified::Unit::zero()
        };
        base[4u] = erim::unified::Ticket{
            .head  = erim::unified::Ticket::Head::make(erim::unified::ServiceId::Noop),
            .idx   = 3u,
            .value = erim::unified::Unit::zero()
        };
        const erim::unified::Ticket master{
            .head    = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::Master, 0u, pid
            ),
            .idx     = 3u,
            .routine = base
        };
        erim::unified::pool(pid).store(master);
        return true;
    }

    // ── Pure-Ticket Async ServiceId::File -> Continuation Routine ────────────
    // Step 1 executes on FILE_POOL (ServiceId::File / FileTaskId).
    // Step 2 automatically hops to ftp_pool and invokes cont_fn(cont_ctx).
    // Zero waiting, zero pool bypasses, HotVersionBlock retained in DLL mode.
    template <uint8_t FileTaskId, typename ReqT>
    [[nodiscard]] inline bool dispatch_file_then(
        const ReqT& req,
        void (*cont_fn)(void*) noexcept,
        void* cont_ctx
    ) noexcept {
        ensure_file_pool();

        if (!cont_fn) {
            return erim::Routine<erim::unified::FILE_POOL>()
                .template service<erim::unified::ServiceId::File, FileTaskId>(req)
                .deliver();
        }

        auto* box = new (std::nothrow) FtpJobBox{cont_fn, cont_ctx};
        if (!box) return false;

        const erim::unified::PoolId ftp_pid = ensure_ftp_pool(1u);
        const auto& st                   = detail::state();
        const bool pinned_drv = (st.self_cbs != nullptr && st.cb_run_job != 0u);

        constexpr uint32_t kFileSlots = erim::unified::step_slots_v<ReqT>;
        constexpr bool kInlineInValue =
            (sizeof(ReqT) <= 8u && alignof(ReqT) <= 8u);

        auto write_file_step = [&](erim::unified::Ticket* dst) noexcept {
            dst[0] = erim::unified::Ticket{
                .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::File,
                    FileTaskId,
                    erim::unified::FILE_POOL,
                    0u
                ),
                .idx   = ((kFileSlots & 0xFFu) << 8u),
                .value = erim::unified::Unit::zero()
            };
            if constexpr (kInlineInValue) {
                std::memcpy(&dst[0].value, &req, sizeof(ReqT));
            }
            else {
                dst[0].value =
                    erim::unified::Unit::from_u32((uint32_t)sizeof(ReqT));
                std::memcpy(dst + 1u, &req, sizeof(ReqT));
                constexpr size_t kTail =
                    (size_t)(kFileSlots - 1u) * 16u - sizeof(ReqT);
                if constexpr (kTail > 0u) {
                    std::memset(
                        (uint8_t*)(dst + 1u) + sizeof(ReqT), 0, kTail
                    );
                }
            }
        };

        if (!pinned_drv) {
            struct StandaloneFileRunner {
                FtpJobBox* box;
                erim::unified::Ticket::Routine<kFileSlots + 3u, 1u, 0u> r{};
                static uint32_t run(
                    erim::unified::DriverVirtualDevice* raw, erim::unified::Ticket*
                ) noexcept {
                    auto* sr = (StandaloneFileRunner*)raw;
                    auto* b  = sr->box;
                    auto f   = b->fn;
                    void* c  = b->ctx;
                    delete b;
                    delete sr;
                    if (f) f(c);
                    return 1u;
                }
            };
            static void* const kSrCbs[2] = {
                nullptr, (void*)&StandaloneFileRunner::run
            };
            auto* sr = new (std::nothrow) StandaloneFileRunner{box, {}};
            if (!sr) {
                delete box;
                return false;
            }
            auto* s0      = (erim::unified::SessionSlot*)(&sr->r[0]);
            s0->dev       = (erim::unified::DriverVirtualDevice*)sr;
            s0->callbacks = kSrCbs;
            write_file_step(&sr->r[1]);
            constexpr uint32_t kContIdx = 1u + kFileSlots;
            sr->r[kContIdx]             = erim::unified::Ticket{
                            .head = erim::unified::Ticket::Head::make(
                    erim::unified::ServiceId::DeviceCall,
                    erim::unified::DeviceTask::Call,
                    ftp_pid,
                    1u
                ),
                            .idx   = (1u << 8u) | (kContIdx & 0xFFu),
                            .value = erim::unified::Unit::zero()
            };
            sr->r[kContIdx + 1u] = erim::unified::Ticket{
                .head  = erim::unified::Ticket::Head::make(erim::unified::ServiceId::Noop),
                .idx   = 0u,
                .value = erim::unified::Unit::zero()
            };
            sr->r.store(erim::unified::FILE_POOL);
            return true;
        }

        constexpr uint32_t kFirst      = 3u;
        constexpr uint32_t kContPos    = kFirst + kFileSlots;
        constexpr uint32_t kNoopPos    = kContPos + 1u;
        constexpr uint32_t kTotalSlots = kNoopPos + 1u;
        constexpr uint32_t kBucket     = (kTotalSlots + 3u) / 4u;

        erim::unified::Ticket* base = erim::unified::routine_bucket_alloc(
            kBucket,
            erim::unified::FILE_POOL,
            kFirst,
            1u,
            kNoopPos,
            kNoopPos
        );
        if (!base) {
            delete box;
            return false;
        }

        erim::hotlib::retain_version(st.self_cbs);
        auto* sess      = (erim::unified::SessionSlot*)(base + 2u);
        sess->dev       = (erim::unified::DriverVirtualDevice*)box;
        sess->callbacks = st.self_cbs;

        write_file_step(base + kFirst);
        base[kContPos] = erim::unified::Ticket{
            .head = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::DeviceCall,
                erim::unified::DeviceTask::Call,
                ftp_pid,
                st.cb_run_job
            ),
            .idx   = (1u << 8u) | ((kContPos - 2u) & 0xFFu),
            .value = erim::unified::Unit::zero()
        };
        base[kNoopPos] = erim::unified::Ticket{
            .head  = erim::unified::Ticket::Head::make(erim::unified::ServiceId::Noop),
            .idx   = kNoopPos - 1u,
            .value = erim::unified::Unit::zero()
        };
        const erim::unified::Ticket master{
            .head = erim::unified::Ticket::Head::make(
                erim::unified::ServiceId::Master, 0u, erim::unified::FILE_POOL
            ),
            .idx     = kFirst,
            .routine = base
        };
        erim::unified::pool(erim::unified::FILE_POOL).store(master);
        return true;
    }

    // ── Fire-and-Forget Async File Helpers (owned heap buffers freed on done) ─
    inline void file_mkdir_async(std::string path, bool recursive) noexcept {
        if (path.empty()) return;
        struct Ctx {
            std::string path;
            int32_t ok{0};
        };
        auto* ctx = new (std::nothrow) Ctx{std::move(path), 0};
        if (!ctx) return;
        const bool sent = dispatch_file_then<erim::unified::FileTask::FileMkdir>(
            erim::unified::FileMkdirReq{
                ctx->path.c_str(),
                &ctx->ok,
                nullptr,
                recursive ? (uint8_t)1u : (uint8_t)0u
            },
            [](void* raw) noexcept { delete (Ctx*)raw; },
            ctx
        );
        if (!sent) delete ctx;
    }

    inline void
    file_write_atomic_async(std::string path, std::string data) noexcept {
        if (path.empty()) return;
        struct Ctx {
            std::string path;
            std::string data;
            int32_t ok{0};
        };
        auto* ctx =
            new (std::nothrow) Ctx{std::move(path), std::move(data), 0};
        if (!ctx) return;
        const bool sent =
            dispatch_file_then<erim::unified::FileTask::FileWriteAtomic>(
                erim::unified::FileWriteAllReq{
                    ctx->path.c_str(),
                    ctx->data.data(),
                    ctx->data.size(),
                    &ctx->ok,
                    nullptr
                },
                [](void* raw) noexcept { delete (Ctx*)raw; },
                ctx
            );
        if (!sent) delete ctx;
    }

    inline void file_close_async(void* handle) noexcept {
        if (!handle) return;
        ensure_file_pool();
        erim::unified::Ticket tk{};
        tk.head = erim::unified::Ticket::Head::make(
            erim::unified::ServiceId::File,
            erim::unified::FileTask::FileClose,
            erim::unified::FILE_POOL,
            1u
        );
        tk.value = erim::unified::Unit::from_ptr(handle);
        erim::unified::pool(erim::unified::FILE_POOL).store(tk);
    }

    inline void submit_snap_bool(
        uint8_t* owner_key, const erim::unified::Snap* snap, bool v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::unified::SNAPSHOT_POOL>()
            .service<
                erim::unified::ServiceId::Snapshot,
                erim::unified::SnapTask::SnapWrite>(
                erim::unified::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::unified::Unit::from_u8(v ? 1u : 0u),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }

    inline void submit_snap_u32(
        uint8_t* owner_key, const erim::unified::Snap* snap, uint32_t v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::unified::SNAPSHOT_POOL>()
            .service<
                erim::unified::ServiceId::Snapshot,
                erim::unified::SnapTask::SnapWrite>(
                erim::unified::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::unified::Unit::from_u32(v),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }

    inline void submit_snap_u64(
        uint8_t* owner_key, const erim::unified::Snap* snap, uint64_t v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::unified::SNAPSHOT_POOL>()
            .service<
                erim::unified::ServiceId::Snapshot,
                erim::unified::SnapTask::SnapWrite>(
                erim::unified::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::unified::Unit::from_u64(v),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }
}  // namespace erim::ftp_io
