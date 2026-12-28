#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "snapshot.hxx"

namespace erim::ftp_io
{
    struct FtpJobBox {
        void (*fn)(void*) noexcept {nullptr};
        void* ctx{nullptr};
    };

    namespace detail
    {
        struct FtpIoState {
            std::atomic<erim::pool::PoolId> ftp_pool{erim::pool::AUTO_POOL};
            void* const* self_cbs{nullptr};
            uint8_t cb_run_job{0u};
        };

        inline FtpIoState& state() noexcept {
            static FtpIoState g_st{};
            return g_st;
        }

        inline uint32_t standalone_job_cb(
            erim::snapshot::VirtualDevice* raw, erim::pool::Ticket*
        ) noexcept {
            auto* box = (FtpJobBox*)raw;
            auto fn   = box->fn;
            void* ctx = box->ctx;
            delete box;
            if (fn) fn(ctx);
            return 1u;
        }

        inline void* const* standalone_cbs() noexcept {
            static void* const kCbs[2] = {nullptr, (void*)&standalone_job_cb};
            return kCbs;
        }
    }  // namespace detail

    inline void
    set_driver_dispatch(void* const* self_cbs, uint8_t cb_run_job) noexcept {
        auto& st      = detail::state();
        st.self_cbs   = self_cbs;
        st.cb_run_job = cb_run_job;
    }

    inline void ensure_file_pool() noexcept {
        auto& fp = erim::pool::pool(erim::pool::FILE_POOL);
        if (fp.get_readers() == 0u) [[unlikely]] {
            fp.start(2u);
        }
    }

    inline void ensure_snapshot_pool() noexcept {
        auto& sp = erim::pool::pool(erim::pool::SNAPSHOT_POOL);
        if (sp.get_readers() == 0u) [[unlikely]] {
            sp.start(1u);
        }
    }

    inline erim::pool::PoolId ensure_ftp_pool(uint32_t min_threads = 1u) noexcept {
        auto& st = detail::state();
        erim::pool::PoolId pid =
            st.ftp_pool.load(std::memory_order_acquire);
        if (pid >= erim::pool::MAX_POOLS_COUNT) [[unlikely]] {
            pid = erim::pool::resolve_or_create_pool(
                "ftp", erim::pool::PoolKind::Normal
            );
            if (pid >= erim::pool::MAX_POOLS_COUNT) {
                pid = erim::pool::ROUTINE_POOL;
            }
            st.ftp_pool.store(pid, std::memory_order_release);
        }
        auto& p = erim::pool::pool(pid);
        if (p.get_readers() < min_threads) {
            p.start(min_threads - p.get_readers());
        }
        return pid;
    }

    inline void wait_u32_zero(std::atomic<uint32_t>& done) noexcept {
        while (done.load(std::memory_order_acquire) == 0u) {
            if (auto wf = erim::pool::runtime().hooks.pool_slot_wait) {
                wf((erim::pool::Ticket*)&done, 0u);
            }
            else {
                break;
            }
        }
    }

    [[nodiscard]] inline bool
    dispatch_client_job(void (*fn)(void*) noexcept, void* ctx) noexcept {
        if (!fn) return false;
        auto* box = new (std::nothrow) FtpJobBox{fn, ctx};
        if (!box) return false;

        const erim::pool::PoolId pid = ensure_ftp_pool(1u);
        erim::pool::pool(pid).add_threads(1u);

        const auto& st         = detail::state();
        const bool pinned_drv  = (st.self_cbs != nullptr && st.cb_run_job != 0u);
        void* const* cbs       = pinned_drv ? st.self_cbs : detail::standalone_cbs();
        const uint8_t cb_idx   = pinned_drv ? st.cb_run_job : (uint8_t)1u;

        erim::pool::Ticket* base =
            erim::pool::routine_bucket_alloc(2u, pid, 3u, 1u, 4u, 4u);
        if (!base) {
            delete box;
            return false;
        }

        if (pinned_drv) erim::hotlib::retain_version(cbs);
        auto* sess      = (erim::pool::SessionSlot*)(base + 2u);
        sess->dev       = (erim::snapshot::VirtualDevice*)box;
        sess->callbacks = pinned_drv ? cbs : nullptr;
        // For standalone CLI/GUI without HotVersionBlock, avoid release_version
        if (!pinned_drv) {
            sess->callbacks = cbs;
            // Use raw 3-ticket cleanup-free execution? No: routine_bucket_clean
            // calls release_version(callbacks) if non-null! Instead keep a tiny
            // self-owned Ticket::Routine for non-DLL standalone builds.
            erim::pool::recycle_bucket_only(base);
            struct StandaloneRunner {
                FtpJobBox* box;
                erim::pool::Ticket::Routine<3u, 1u, 0u> r{};
                static uint32_t run(
                    erim::snapshot::VirtualDevice* raw, erim::pool::Ticket*
                ) noexcept {
                    auto* sr  = (StandaloneRunner*)raw;
                    auto* b   = sr->box;
                    auto f    = b->fn;
                    void* c   = b->ctx;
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
            auto* s0      = (erim::pool::SessionSlot*)(&sr->r[0]);
            s0->dev       = (erim::snapshot::VirtualDevice*)sr;
            s0->callbacks = kSrCbs;
            sr->r[1]      = erim::pool::Ticket{
                     .head = erim::pool::Ticket::Head::make(
                    erim::pool::ServiceId::DeviceCall,
                    erim::pool::DeviceTask::Call,
                    pid,
                    1u
                ),
                     .idx   = (1u << 8u) | 1u,
                     .value = erim::pool::Unified_t::zero()
            };
            sr->r[2] = erim::pool::Ticket{
                .head  = erim::pool::Ticket::Head::make(erim::pool::ServiceId::Noop),
                .idx   = 0u,
                .value = erim::pool::Unified_t::zero()
            };
            sr->r.store(pid);
            return true;
        }

        base[3u] = erim::pool::Ticket{
            .head = erim::pool::Ticket::Head::make(
                erim::pool::ServiceId::DeviceCall,
                erim::pool::DeviceTask::Call,
                pid,
                cb_idx
            ),
            .idx   = (1u << 8u) | 1u,
            .value = erim::pool::Unified_t::zero()
        };
        base[4u] = erim::pool::Ticket{
            .head  = erim::pool::Ticket::Head::make(erim::pool::ServiceId::Noop),
            .idx   = 3u,
            .value = erim::pool::Unified_t::zero()
        };
        const erim::pool::Ticket master{
            .head    = erim::pool::Ticket::Head::make(
                erim::pool::ServiceId::Master, 0u, pid
            ),
            .idx     = 3u,
            .routine = base
        };
        erim::pool::pool(pid).store(master);
        return true;
    }

    // ── Pure-Ticket ServiceId::File Helpers (0 fs_* hooks!) ──────────────────
    [[nodiscard]] inline bool
    file_stat(const char* path, erim::snapshot::FsStat* out_stat) noexcept {
        if (!path || !*path || !out_stat) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileStat>(
                     erim::snapshot::FileStatReq{path, out_stat, &ok, &done}
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool file_list_dir(
        const char* path, erim::snapshot::FsDirCallback cb, void* ctx
    ) noexcept {
        if (!path || !*path || !cb) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileListDir>(
                     erim::snapshot::FileListDirReq{path, cb, ctx, &ok, &done}
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool file_read_all(
        const char* path, uint8_t** out_buf, size_t* out_len
    ) noexcept {
        if (!path || !*path || !out_buf || !out_len) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileReadAll>(
                     erim::snapshot::FileReadAllReq{
                         path, out_buf, out_len, &ok, &done
                     }
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool file_write_atomic(
        const char* path, const void* data, size_t len
    ) noexcept {
        if (!path || !*path) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileWriteAtomic>(
                     erim::snapshot::FileWriteAllReq{
                         path, data, len, &ok, &done
                     }
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool file_append_all(
        const char* path, const void* data, size_t len
    ) noexcept {
        if (!path || !*path) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileAppendAll>(
                     erim::snapshot::FileWriteAllReq{
                         path, data, len, &ok, &done
                     }
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool
    file_mkdir(const char* path, bool recursive) noexcept {
        if (!path || !*path) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileMkdir>(
                     erim::snapshot::FileMkdirReq{
                         path, &ok, &done, recursive ? (uint8_t)1u : (uint8_t)0u
                     }
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool file_remove(const char* path) noexcept {
        if (!path || !*path) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileRemove>(
                     erim::snapshot::FilePathReq{path, &ok, &done}
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline bool
    file_rename(const char* src, const char* dst) noexcept {
        if (!src || !*src || !dst || !*dst) return false;
        ensure_file_pool();
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileRename>(
                     erim::snapshot::FileTwoPathReq{src, dst, &ok, &done, 1u}
                 )
                 .deliver()) {
            return false;
        }
        wait_u32_zero(done);
        return ok != 0;
    }

    [[nodiscard]] inline void*
    file_open(const char* path, uint32_t mode) noexcept {
        if (!path || !*path) return nullptr;
        ensure_file_pool();
        void* h    = nullptr;
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileOpen>(
                     erim::snapshot::FileOpenReq{path, &h, &ok, &done, mode}
                 )
                 .deliver()) {
            return nullptr;
        }
        wait_u32_zero(done);
        return (ok != 0) ? h : nullptr;
    }

    [[nodiscard]] inline size_t file_read(
        void* handle, void* buf, size_t bytes, int64_t offset = -1
    ) noexcept {
        if (!handle || !buf || bytes == 0u) return 0u;
        ensure_file_pool();
        size_t got = 0u;
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileRead>(
                     erim::snapshot::FileIoReq{
                         handle,
                         nullptr,
                         buf,
                         (uint64_t)bytes,
                         offset,
                         &got,
                         &ok,
                         &done,
                         0u
                     }
                 )
                 .deliver()) {
            return 0u;
        }
        wait_u32_zero(done);
        return (ok != 0) ? got : 0u;
    }

    [[nodiscard]] inline size_t file_write(
        void* handle,
        const void* buf,
        size_t bytes,
        int64_t offset   = -1,
        bool flush_after = false
    ) noexcept {
        if (!handle || !buf || bytes == 0u) return 0u;
        ensure_file_pool();
        size_t put = 0u;
        int32_t ok = 0;
        std::atomic<uint32_t> done{0u};
        if (!erim::Routine<erim::pool::FILE_POOL>()
                 .service<
                     erim::pool::ServiceId::File,
                     erim::pool::FileTask::FileWrite>(
                     erim::snapshot::FileIoReq{
                         handle,
                         nullptr,
                         (void*)buf,
                         (uint64_t)bytes,
                         offset,
                         &put,
                         &ok,
                         &done,
                         flush_after ? (uint8_t)1u : (uint8_t)0u
                     }
                 )
                 .deliver()) {
            return 0u;
        }
        wait_u32_zero(done);
        return (ok != 0) ? put : 0u;
    }

    inline void file_close_async(void* handle) noexcept {
        if (!handle) return;
        ensure_file_pool();
        erim::pool::Ticket tk{};
        tk.head = erim::pool::Ticket::Head::make(
            erim::pool::ServiceId::File,
            erim::pool::FileTask::FileClose,
            erim::pool::FILE_POOL,
            1u
        );
        tk.value = erim::pool::Unified_t::from_ptr(handle);
        erim::pool::pool(erim::pool::FILE_POOL).store(tk);
    }

    inline void submit_snap_bool(
        uint8_t* owner_key, const erim::snapshot::Snap* snap, bool v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::pool::SNAPSHOT_POOL>()
            .service<
                erim::pool::ServiceId::Snapshot,
                erim::pool::SnapTask::SnapWrite>(
                erim::snapshot::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::pool::Unified_t::from_u8(v ? 1u : 0u),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }

    inline void submit_snap_u32(
        uint8_t* owner_key, const erim::snapshot::Snap* snap, uint32_t v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::pool::SNAPSHOT_POOL>()
            .service<
                erim::pool::ServiceId::Snapshot,
                erim::pool::SnapTask::SnapWrite>(
                erim::snapshot::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::pool::Unified_t::from_u32(v),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }

    inline void submit_snap_u64(
        uint8_t* owner_key, const erim::snapshot::Snap* snap, uint64_t v
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        (void)erim::Routine<erim::pool::SNAPSHOT_POOL>()
            .service<
                erim::pool::ServiceId::Snapshot,
                erim::pool::SnapTask::SnapWrite>(
                erim::snapshot::SnapWriteReq{
                    snap,
                    nullptr,
                    erim::pool::Unified_t::from_u64(v),
                    owner_key,
                    nullptr,
                    nullptr
                }
            )
            .deliver();
    }

    inline void submit_snap_utf8(
        uint8_t* owner_key,
        const erim::snapshot::Snap* snap,
        std::string_view text
    ) noexcept {
        if (!owner_key || !snap) return;
        ensure_snapshot_pool();
        erim::pool::TrivialVarlen<const char> vec{};
        if (!text.empty()) {
            vec =
                erim::pool::TrivialVarlen<const char>(text.data(), text.size());
            if (!vec.ptr) return;
        }
        std::atomic<uint32_t> done{0u};
        const bool ok =
            erim::Routine<erim::pool::SNAPSHOT_POOL>()
                .service<
                    erim::pool::ServiceId::Snapshot,
                    erim::pool::SnapTask::SnapWriteVec>(
                    erim::snapshot::SnapWriteReq{
                        snap,
                        nullptr,
                        erim::pool::to_unified(vec),
                        owner_key,
                        nullptr,
                        &done
                    }
                )
                .deliver();
        if (ok) wait_u32_zero(done);
        if (vec.ptr) vec.unsubscribe();
    }
}  // namespace erim::ftp_io
