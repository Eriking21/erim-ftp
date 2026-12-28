// Driver Plugin VirtualDevice: ftp.<2b16>.dll|so (erim-ftp, pure-Ticket v2)
// Zero ERIM dllimport, zero spin-loops, zero notify_all(), zero C++ casts,
// zero .text function pointers embedded in Tickets!

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "auth.hpp"
#include "device_plugin.hpp"
#include "ftp_driver.hpp"
#include "ftp_server.hpp"
#include "ftp_ticket_io.hpp"
#include "process_mgr.hpp"
#include "sftp_server.hpp"

namespace erim::ftp_driver
{
    namespace
    {
        using erim::ftp::FtpLib;
        using erim::ftp::FtpStatusReq;
        using erim::pool::DeviceTask;
        using erim::pool::PoolId;
        using erim::pool::PoolKind;
        using erim::pool::ServiceId;
        using erim::pool::SessionSlot;
        using erim::pool::step_jump;
        using erim::pool::Ticket;
        using erim::snapshot::SelfEntry;
        using erim::snapshot::Snap;
        using erim::snapshot::SubEntry;
        using erim::snapshot::Unified_t;
        using erim::snapshot::VirtualDevice;

        enum class FtpMode : uint8_t { Ftp = 0u, Ftps = 1u, Sftp = 2u };

        std::atomic<bool> g_server_in_use{false};
        void* const* g_self_cbs{nullptr};
        uint8_t g_cb_run_server{0u};
        uint8_t g_cb_run_job{0u};

        std::string trim_sv(std::string_view sv) {
            while (!sv.empty()
                   && (sv.front() == ' ' || sv.front() == '\t'
                       || sv.front() == '\r' || sv.front() == '\n')) {
                sv.remove_prefix(1u);
            }
            while (!sv.empty()
                   && (sv.back() == ' ' || sv.back() == '\t'
                       || sv.back() == '\r' || sv.back() == '\n')) {
                sv.remove_suffix(1u);
            }
            return std::string(sv);
        }

        std::string lower_sv(std::string_view sv) {
            std::string out(sv);
            std::transform(
                out.begin(), out.end(), out.begin(), [](unsigned char c) {
                    return (char)std::tolower(c);
                }
            );
            return out;
        }

        bool parse_u16(std::string_view sv, uint16_t& out) {
            const std::string s = trim_sv(sv);
            if (s.empty() || s.size() > 5u) return false;
            uint32_t v = 0u;
            for (char c : s) {
                if (c < '0' || c > '9') return false;
                v = v * 10u + (uint32_t)(c - '0');
            }
            if (v == 0u || v > 65535u) return false;
            out = (uint16_t)v;
            return true;
        }

        struct FtpDriverConfig {
            FtpMode mode{FtpMode::Ftp};
            erim::server::ServerConfig server;
        };

        // Accepts either:
        //   "ftp://mode=ftp;port=2121;dir=...;users=::r"
        //   "sftp://port=2222;dir=..."
        //   "mode=ftp;port=2121;..."
        bool parse_url_or_params(
            std::string_view raw, FtpDriverConfig& out, std::string& err
        ) {
            bool port_set = false;
            std::string users_spec;

            if (const size_t sep = raw.find("://");
                sep != std::string_view::npos) {
                const std::string proto = lower_sv(raw.substr(0u, sep));
                if (proto == "ftps")
                    out.mode = FtpMode::Ftps;
                else if (proto == "sftp")
                    out.mode = FtpMode::Sftp;
                else
                    out.mode = FtpMode::Ftp;
                raw = raw.substr(sep + 3u);
                if (const size_t q = raw.find('?');
                    q != std::string_view::npos) {
                    raw = raw.substr(q + 1u);
                }
            }

            size_t pos = 0u;
            while (pos <= raw.size()) {
                size_t end = raw.find(';', pos);
                if (end == std::string_view::npos) end = raw.size();
                std::string_view item = raw.substr(pos, end - pos);
                pos                   = end + 1u;

                const std::string t = trim_sv(item);
                if (t.empty()) continue;
                const size_t eq = t.find('=');
                if (eq == std::string::npos) {
                    if (end == raw.size()) break;
                    continue;
                }
                const std::string key =
                    lower_sv(trim_sv(std::string_view(t).substr(0u, eq)));
                const std::string val =
                    trim_sv(std::string_view(t).substr(eq + 1u));

                if (key == "mode") {
                    const std::string m = lower_sv(val);
                    if (m == "ftp")
                        out.mode = FtpMode::Ftp;
                    else if (m == "ftps")
                        out.mode = FtpMode::Ftps;
                    else if (m == "sftp")
                        out.mode = FtpMode::Sftp;
                    else {
                        err = "Modo invalido (ftp|ftps|sftp): " + val;
                        return false;
                    }
                }
                else if (key == "port") {
                    if (!parse_u16(val, out.server.port)) {
                        err = "Porta invalida: " + val;
                        return false;
                    }
                    port_set = true;
                }
                else if (key == "dir") {
                    out.server.root_dir = std::filesystem::path(val);
                }
                else if (key == "users") {
                    users_spec = val;
                }
                else if (key == "bind") {
                    if (!val.empty()) out.server.bind_host = val;
                }
                else if (key == "pasv") {
                    const size_t dash = val.find('-');
                    if (dash == std::string::npos
                        || !parse_u16(
                            std::string_view(val).substr(0u, dash),
                            out.server.pasv_port_min
                        )
                        || !parse_u16(
                            std::string_view(val).substr(dash + 1u),
                            out.server.pasv_port_max
                        )
                        || out.server.pasv_port_min
                               > out.server.pasv_port_max) {
                        err = "Gama passiva invalida (min-max): " + val;
                        return false;
                    }
                }
                if (end == raw.size()) break;
            }

            if (!port_set)
                out.server.port = (out.mode == FtpMode::Sftp) ? 2222u : 2121u;
            out.server.use_ftps = (out.mode == FtpMode::Ftps);

            if (out.server.root_dir.empty()) {
                const std::string_view res_sv =
                    erim::snapshot::resources_dir_sv();
                if (!res_sv.empty()) {
                    out.server.root_dir =
                        std::filesystem::path(std::string(res_sv));
                }
                else {
                    const std::string_view root_sv =
                        erim::snapshot::store_root_sv();
                    out.server.root_dir =
                        !root_sv.empty()
                            ? std::filesystem::path(std::string(root_sv))
                            : std::filesystem::path(".");
                }
            }
            erim::snapshot::FsStat root_st{};
            if (!erim::ftp_io::file_stat(
                    out.server.root_dir.string().c_str(), &root_st
                )
                || !root_st.is_dir) {
                err = "Pasta partilhada inexistente: "
                      + out.server.root_dir.string();
                return false;
            }

            if (!erim::auth::parse_user_rules(
                    users_spec, out.server.users, err
                )) {
                if (err.empty()) err = "Regras de utilizador invalidas.";
                return false;
            }
            return true;
        }

        static constexpr erim::snapshot::SnapDesc kFtpDescs[] = {
            {"connected", erim::snapshot::TypeCode::VAR_BOOL()},
            {"status", erim::snapshot::TypeCode::VAR_U32()},
            {"pending", erim::snapshot::TypeCode::VAR_U32()},
            {"err_code", erim::snapshot::TypeCode::VAR_U32()},
            {"active_clients", erim::snapshot::TypeCode::VAR_U32()},
            {"bytes_done", erim::snapshot::TypeCode::VAR_U64()},
            {"total_bytes", erim::snapshot::TypeCode::VAR_U64()},
            {"cwd", erim::snapshot::TypeCode::VEC_UTF8()},
            {"last_file", erim::snapshot::TypeCode::VEC_UTF8()},
        };

        struct FtpSnaps {
            Snap* const connected;
            Snap* const status;
            Snap* const pending;
            Snap* const err_code;
            Snap* const active_clients;
            Snap* const bytes_done;
            Snap* const total_bytes;
            Snap* const cwd;
            Snap* const last_file;
        };

        class FtpVirtualDevice final : public VirtualDevice {
           public:
            FtpVirtualDevice(FtpDriverConfig cfg, std::string url)
                : m_cfg(std::move(cfg)), m_url(std::move(url)) {
                bind_device<FtpVirtualDevice>();
            }

            ~FtpVirtualDevice() noexcept { disconnect(); }

            void resolve_snaps() noexcept {
                if (m_snaps_resolved || m_url.empty()) return;
                erim::ftp_io::ensure_snapshot_pool();
                int32_t ok = 0;
                std::atomic<uint32_t> done{0u};
                const bool sent =
                    erim::Routine<erim::pool::SNAPSHOT_POOL>()
                        .service<
                            ServiceId::Snapshot,
                            erim::pool::SnapTask::SnapResolveDescsPrefixed>(
                            erim::snapshot::SnapResolveDescsPrefixedReq{
                                m_url.c_str(),
                                kFtpDescs,
                                raw,
                                (uint32_t)std::size(kFtpDescs),
                                device_uid,
                                &ok,
                                &done
                            }
                        )
                        .deliver();
                if (sent) erim::ftp_io::wait_u32_zero(done);
                if (sent && ok > 0) {
                    m_snaps_resolved = true;
                    connected        = snaps.connected;
                    if (snaps.cwd) {
                        auto saved_cwd =
                            snaps.cwd->pull<erim::pool::TrivialVarlen<char>>();
                        if (saved_cwd.ptr && saved_cwd.count() > 0u) {
                            m_cfg.server.root_dir = std::filesystem::path(
                                std::string_view(
                                    saved_cwd.ptr, saved_cwd.count()
                                )
                            );
                        }
                        else if (has_owner_key) {
                            auto u8 = m_cfg.server.root_dir.u8string();
                            erim::ftp_io::submit_snap_utf8(
                                owner_key,
                                snaps.cwd,
                                std::string_view(
                                    (const char*)u8.data(), u8.size()
                                )
                            );
                        }
                        if (saved_cwd.ptr) saved_cwd.unsubscribe();
                    }
                }
            }

            void connect() {
                resolve_snaps();
                if (m_worker_active.load(std::memory_order_acquire) != 0u)
                    return;

                bool expected = false;
                if (!g_server_in_use.compare_exchange_strong(expected, true)) {
                    set_status(
                        State::Error,
                        "ja existe um servidor activo neste ftp.dll"
                    );
                    return;
                }

                void* const* cbs =
                    version_callbacks ? version_callbacks : g_self_cbs;
                if (!cbs || g_cb_run_server == 0u) {
                    g_server_in_use.store(false, std::memory_order_release);
                    set_status(
                        State::Error, "callback run_server nao resolvido"
                    );
                    return;
                }

                erim::proc::clear_local_stop();
                set_status(State::Starting, {});
                m_worker_active.store(1u, std::memory_order_release);

                const PoolId pid = erim::ftp_io::ensure_ftp_pool(1u);
                erim::pool::pool(pid).add_threads(1u);

                Ticket* base =
                    erim::pool::routine_bucket_alloc(2u, pid, 3u, 1u, 4u, 4u);
                if (!base) {
                    m_worker_active.store(0u, std::memory_order_release);
                    g_server_in_use.store(false, std::memory_order_release);
                    set_status(State::Error, "sem memoria para rotina ftp");
                    return;
                }
                erim::hotlib::retain_version(cbs);
                auto* sess      = (SessionSlot*)(base + 2u);
                sess->dev       = this;
                sess->callbacks = cbs;

                base[3u] = Ticket{
                    .head = Ticket::Head::make(
                        ServiceId::DeviceCall,
                        DeviceTask::Call,
                        pid,
                        g_cb_run_server
                    ),
                    .idx   = (1u << 8u) | 1u,
                    .value = Unified_t::zero()
                };
                base[4u] = Ticket{
                    .head  = Ticket::Head::make(ServiceId::Noop),
                    .idx   = 3u,
                    .value = Unified_t::zero()
                };
                const Ticket master{
                    .head    = Ticket::Head::make(ServiceId::Master, 0u, pid),
                    .idx     = 3u,
                    .routine = base
                };
                erim::pool::pool(pid).store(master);
            }

            void disconnect() noexcept {
                if (m_worker_active.load(std::memory_order_acquire) != 0u)
                    erim::proc::request_local_stop();
                if (has_owner_key) {
                    if (snaps.connected) {
                        erim::ftp_io::submit_snap_bool(
                            owner_key, snaps.connected, false
                        );
                    }
                    if (snaps.status) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key, snaps.status, (uint32_t)State::Stopped
                        );
                    }
                }
                m_state.store(State::Stopped, std::memory_order_release);
                m_published_state = State::Stopped;
            }

            void pull(SelfEntry*) {}
            void push(SelfEntry*, Unified_t) {}
            void push(SubEntry*, Unified_t) {}

            void sync() {
                resolve_snaps();
                const State st = m_state.load(std::memory_order_acquire);
                if (st == m_published_state) return;
                m_published_state = st;

                if (has_owner_key) {
                    if (snaps.connected) {
                        erim::ftp_io::submit_snap_bool(
                            owner_key, snaps.connected, st == State::Listening
                        );
                    }
                    if (snaps.status) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key, snaps.status, (uint32_t)st
                        );
                    }
                    if (snaps.err_code) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key,
                            snaps.err_code,
                            st == State::Error ? 1u : 0u
                        );
                    }
                }
            }

            step_jump<void> op_start() noexcept {
                connect();
                return step_jump<void>::Success;
            }

            step_jump<void> op_stop() noexcept {
                disconnect();
                return step_jump<void>::Success;
            }

            step_jump<FtpStatusReq>
            op_status(const FtpStatusReq& req) noexcept {
                if (req.out_state)
                    *req.out_state =
                        (uint8_t)m_state.load(std::memory_order_acquire);
                if (req.out_done) {
                    req.out_done->store(1u, std::memory_order_release);
                    erim::pool::platform::wake_one_u32(*req.out_done);
                }
                return step_jump<FtpStatusReq>::Success;
            }

            step_jump<void> op_run_server() noexcept {
                run_server();
                m_worker_active.store(0u, std::memory_order_release);
                g_server_in_use.store(false, std::memory_order_release);
                return step_jump<void>::Success;
            }

           private:
            enum class State : uint8_t {
                Stopped   = 0u,
                Starting  = 1u,
                Listening = 2u,
                Error     = 3u
            };

            FtpDriverConfig m_cfg;
            std::string m_url;
            bool m_snaps_resolved{false};
            union {
                Snap* raw[std::size(kFtpDescs)]{};
                FtpSnaps snaps;
            };
            std::atomic<uint32_t> m_worker_active{0u};
            std::atomic<State> m_state{State::Stopped};
            State m_published_state{State::Stopped};
            std::string m_error;

            void set_status(State st, std::string_view err) {
                if (st == State::Error) m_error.assign(err);
                m_state.store(st, std::memory_order_release);
            }

            void run_server() {
                auto on_ready = [this](bool ok, const std::string& err) {
                    set_status(ok ? State::Listening : State::Error, err);
                };

                const int rc =
                    (m_cfg.mode == FtpMode::Sftp)
                        ? erim::server::run_sftp_server(m_cfg.server, on_ready)
                        : erim::server::run_ftp_server(m_cfg.server, on_ready);

                if (m_state.load(std::memory_order_acquire) != State::Error) {
                    if (rc != 0 && !erim::proc::is_stop_requested()) {
                        set_status(
                            State::Error,
                            "servidor terminou com codigo " + std::to_string(rc)
                        );
                    }
                    else {
                        set_status(State::Stopped, {});
                    }
                }
            }

            Snap* find_self_snap(std::string_view local_name) noexcept {
                const size_t n = self_vars.count();
                for (size_t i = 0u; i < n; ++i) {
                    if (self_vars[i].name_sv() == local_name)
                        return self_vars[i].snap;
                }
                return nullptr;
            }
        };

        step_jump<void> op_run_job(VirtualDevice* raw) noexcept {
            auto* box = (erim::ftp_io::FtpJobBox*)raw;
            auto fn   = box->fn;
            void* ctx = box->ctx;
            delete box;
            if (fn) fn(ctx);
            return step_jump<void>::Success;
        }

        VirtualDevice* create_ftp_device(
            const char* url, uint32_t url_len, uint32_t device_uid
        ) noexcept {
            const std::string_view raw = (url && url_len > 0u)
                                             ? std::string_view(url, url_len)
                                             : std::string_view{};
            FtpDriverConfig cfg{};
            std::string err;
            if (!parse_url_or_params(raw, cfg, err)) return nullptr;

            auto* dev = new (std::nothrow)
                FtpVirtualDevice(std::move(cfg), std::string(raw));
            if (!dev) return nullptr;
            dev->device_uid = device_uid;
            dev->resolve_snaps();
            return dev;
        }

        void destroy_ftp_device(VirtualDevice* dev) noexcept {
            delete (FtpVirtualDevice*)dev;
        }

        constexpr auto kDeclRunJob = erim::decl_of<"run_job", void>();

        bool bind_ftp_imports(const erim::hotlib::HostResolver* r) noexcept {
            if (!r) return true;
            FtpLib self{};
            if (r->resolve(self)) g_cb_run_server = self.run_server.idx;
            if (r->resolve_decl) {
                g_cb_run_job =
                    r->resolve_decl(r->ctx, "ftp", kDeclRunJob.data);
            }
            erim::ftp_io::set_driver_dispatch(g_self_cbs, g_cb_run_job);
            return true;
        }

        constexpr const char* kProtocols[] = {"ftp", "ftps", "sftp"};

        constexpr erim::ErimExportEntry kExports[] = {
            erim::make_export<"start", &FtpVirtualDevice::op_start>(),
            erim::make_export<"stop", &FtpVirtualDevice::op_stop>(),
            erim::make_export<"status", &FtpVirtualDevice::op_status>(),
            erim::make_export<"run_server", &FtpVirtualDevice::op_run_server>(),
            erim::make_export<"run_job", &op_run_job>()
        };

        constexpr erim::ErimLibDesc kDesc{
            erim::kHotAbiVersion,
            "ftp",
            kProtocols,
            3u,
            kExports,
            5u,
            &bind_ftp_imports,
            &create_ftp_device,
            &destroy_ftp_device
        };
    }  // namespace
}  // namespace erim::ftp_driver

[[gnu::section(".erim"), gnu::used]] extern const auto kErimHotManifest =
    erim::make_hot_manifest<
        erim::kHotFlagDeviceDriver,
        erim::StringList<"ftp", "ftps", "sftp">,
        erim::StringList<
            erim::decl_of<"start", void>(),
            erim::decl_of<"stop", void>(),
            erim::decl_of<"status", erim::ftp::FtpStatusReq>(),
            erim::decl_of<"run_server", void>(),
            erim::decl_of<"run_job", void>()>>();

extern "C" const erim::ErimLibDesc*
erim_lib_query(erim::hotlib::HotVersionBlock* self_blk) noexcept {
    erim::ftp_driver::g_self_cbs = self_blk ? self_blk->callbacks : nullptr;
    (void)erim::pool::resolve_or_create_pool(
        "ftp", erim::pool::PoolKind::Normal
    );
    erim::ftp_io::set_driver_dispatch(
        erim::ftp_driver::g_self_cbs, erim::ftp_driver::g_cb_run_job
    );
    return &erim::ftp_driver::kDesc;
}
