// Driver Plugin DriverVirtualDevice: ftp.<2b16>.dll|so (erim-ftp, pure-Ticket v2)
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
#include "erim_crypto/crypto.hpp"
#include "ftp_driver.hpp"
#include "ftp_server.hpp"
#include "ftp_ticket_io.hpp"
#include "ftp_tls_bridge.hpp"
#include "process_mgr.hpp"
#include "sftp_server.hpp"

namespace erim::ftp_driver
{
    namespace
    {
        using erim::ftp::FtpLib;
        using erim::ftp::FtpSnaps;
        using erim::ftp::FtpStatusReq;
        using erim::ftp::kFtpDeviceSnaps;
        using erim::unified::DeviceTask;
        using erim::unified::PoolId;
        using erim::unified::PoolKind;
        using erim::unified::ServiceId;
        using erim::unified::SessionSlot;
        using erim::unified::step_jump;
        using erim::unified::Ticket;
        using PublishedSnap = erim::unified::DriverVirtualDevice::PublishedSnap;
        using erim::unified::Snap;
        using SubscribedSnap = erim::unified::DriverVirtualDevice::SubscribedSnap;
        using erim::unified::Unit;
        using erim::unified::DriverVirtualDevice;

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
                    erim::unified::resources_dir_sv();
                if (!res_sv.empty()) {
                    out.server.root_dir =
                        std::filesystem::path(std::string(res_sv));
                }
                else {
                    const std::string_view root_sv =
                        erim::unified::store_root_sv();
                    out.server.root_dir =
                        !root_sv.empty()
                            ? std::filesystem::path(std::string(root_sv))
                            : std::filesystem::path(".");
                }
            }
            if (!erim::auth::parse_user_rules(
                    users_spec, out.server.users, err
                )) {
                if (err.empty()) err = "Regras de utilizador invalidas.";
                return false;
            }
            return true;
        }

        class FtpVirtualDevice final : public DriverVirtualDevice {
           public:
            FtpVirtualDevice(FtpDriverConfig cfg, std::string url)
                : m_cfg(std::move(cfg)), m_url(std::move(url)) {
                bind_device<FtpVirtualDevice>();
            }

            ~FtpVirtualDevice() noexcept {
                disconnect();
                erim::crypto::secure_wipe(m_host_seed, sizeof(m_host_seed));
            }

            void add_ref() noexcept {
                m_refs.fetch_add(1u, std::memory_order_relaxed);
            }

            void release_ref() noexcept {
                if (m_refs.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
                    delete this;
                }
            }

            void bind_snaps(const FtpSnaps& s) noexcept {
                m_connected_snap = s.connected;
                m_status_snap    = s.status;
                m_err_code_snap  = s.err_code;
                m_cwd_snap       = s.cwd;
                m_server_snap    = s.server;
                connected        = s.connected;
                if (m_server_snap && has_owner_key) {
                    erim::ftp_io::submit_snap_u64(
                        owner_key,
                        m_server_snap,
                        (uint64_t)(uintptr_t)&m_cfg.server
                    );
                }
            }

            void connect() {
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

                (void)erim::ftp_io::ensure_ftp_pool(2u);

                struct RootCheckCtx {
                    FtpVirtualDevice* dev{nullptr};
                    std::string root_path;
                    erim::unified::FsStat st{};
                    int32_t ok{0};
                };

                add_ref();
                auto* ctx = new (std::nothrow)
                    RootCheckCtx{this, m_cfg.server.root_dir.string(), {}, 0};
                if (!ctx) {
                    m_worker_active.store(0u, std::memory_order_release);
                    g_server_in_use.store(false, std::memory_order_release);
                    set_status(State::Error, "sem memoria para rotina ftp");
                    release_ref();
                    return;
                }

                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileStat>(
                        erim::unified::FileStatReq{
                            ctx->root_path.c_str(), &ctx->st, &ctx->ok, nullptr
                        },
                        [](void* raw) noexcept {
                            auto* c   = (RootCheckCtx*)raw;
                            auto* dev = c->dev;
                            const bool dir_ok =
                                (c->ok != 0 && c->st.exists && c->st.is_dir);
                            const std::string rp = std::move(c->root_path);
                            delete c;

                            if (!dir_ok) {
                                dev->set_status(
                                    State::Error,
                                    "Pasta partilhada inexistente: " + rp
                                );
                                dev->m_worker_active.store(
                                    0u, std::memory_order_release
                                );
                                g_server_in_use.store(
                                    false, std::memory_order_release
                                );
                                dev->release_ref();
                                return;
                            }

                            if (dev->m_cfg.mode == FtpMode::Sftp) {
                                struct KeyLoadCtx {
                                    FtpVirtualDevice* dev{nullptr};
                                    std::string key_path;
                                    uint8_t* raw_buf{nullptr};
                                    size_t raw_len{0u};
                                    int32_t ok{0};
                                };
                                auto* kctx = new (std::nothrow) KeyLoadCtx{
                                    dev,
                                    (erim::proc::get_state_directory()
                                     / "host_ed25519.seed")
                                        .string(),
                                    nullptr,
                                    0u,
                                    0
                                };
                                if (kctx) {
                                    const bool ksent =
                                        erim::ftp_io::dispatch_file_then<
                                            erim::unified::FileTask::FileReadAll>(
                                            erim::unified::FileReadAllReq{
                                                kctx->key_path.c_str(),
                                                &kctx->raw_buf,
                                                &kctx->raw_len,
                                                &kctx->ok,
                                                nullptr
                                            },
                                            [](void* kraw) noexcept {
                                                auto* kc = (KeyLoadCtx*)kraw;
                                                auto* d  = kc->dev;
                                                d->m_has_host_seed = false;
                                                if (kc->ok != 0 && kc->raw_buf
                                                    && kc->raw_len >= 32u) {
                                                    std::memcpy(
                                                        d->m_host_seed,
                                                        kc->raw_buf,
                                                        32u
                                                    );
                                                    d->m_has_host_seed = true;
                                                }
                                                if (kc->raw_buf) {
                                                    erim::crypto::secure_wipe(
                                                        kc->raw_buf, kc->raw_len
                                                    );
                                                    erim::unified::fs_free_buf(
                                                        kc->raw_buf
                                                    );
                                                }
                                                delete kc;
                                                (void)d->op_run_server();
                                                d->release_ref();
                                            },
                                            kctx
                                        );
                                    if (ksent) return;
                                    delete kctx;
                                }
                            }

                            (void)dev->op_run_server();
                            dev->release_ref();
                        },
                        ctx
                    );
                if (!sent) {
                    delete ctx;
                    m_worker_active.store(0u, std::memory_order_release);
                    g_server_in_use.store(false, std::memory_order_release);
                    set_status(State::Error, "falha ao despachar rotina ftp");
                    release_ref();
                }
            }

            void mark_destroying() noexcept {
                disconnect();
                m_destroying.store(true, std::memory_order_release);
                m_connected_snap = nullptr;
                m_status_snap    = nullptr;
                m_err_code_snap  = nullptr;
                m_cwd_snap       = nullptr;
                m_server_snap    = nullptr;
                connected        = nullptr;
            }

            void disconnect() noexcept {
                if (m_worker_active.load(std::memory_order_acquire) != 0u)
                    erim::proc::request_local_stop();
                if (!m_destroying.load(std::memory_order_acquire)
                    && has_owner_key) {
                    if (m_connected_snap) {
                        erim::ftp_io::submit_snap_bool(
                            owner_key, m_connected_snap, false
                        );
                    }
                    if (m_status_snap) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key, m_status_snap, (uint32_t)State::Stopped
                        );
                    }
                    if (m_server_snap) {
                        erim::ftp_io::submit_snap_u64(
                            owner_key, m_server_snap, 0u
                        );
                    }
                }
                m_state.store(State::Stopped, std::memory_order_release);
                m_published_state = State::Stopped;
            }

            void pull(PublishedSnap*) {}
            void push(PublishedSnap*, Unit) {}
            void push(SubscribedSnap*, Unit) {}

            void sync() {
                const State st = m_state.load(std::memory_order_acquire);
                if (st == m_published_state) return;
                m_published_state = st;

                if (has_owner_key) {
                    if (m_connected_snap) {
                        erim::ftp_io::submit_snap_bool(
                            owner_key, m_connected_snap, st == State::Listening
                        );
                    }
                    if (m_status_snap) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key, m_status_snap, (uint32_t)st
                        );
                    }
                    if (m_err_code_snap) {
                        erim::ftp_io::submit_snap_u32(
                            owner_key,
                            m_err_code_snap,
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
            Snap* m_connected_snap{nullptr};
            Snap* m_status_snap{nullptr};
            Snap* m_err_code_snap{nullptr};
            Snap* m_cwd_snap{nullptr};
            Snap* m_server_snap{nullptr};
            std::atomic<uint32_t> m_refs{1u};
            std::atomic<bool> m_destroying{false};
            std::atomic<uint32_t> m_worker_active{0u};
            std::atomic<State> m_state{State::Stopped};
            State m_published_state{State::Stopped};
            std::string m_error;
            uint8_t m_host_seed[32]{};
            bool m_has_host_seed{false};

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
                        ? erim::server::run_sftp_server_with_seed(
                              m_cfg.server,
                              m_has_host_seed ? m_host_seed : nullptr,
                              on_ready
                          )
                        : erim::server::run_ftp_server(m_cfg.server, on_ready);
                if (m_has_host_seed) {
                    erim::crypto::secure_wipe(m_host_seed, sizeof(m_host_seed));
                    m_has_host_seed = false;
                }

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

        FtpVirtualDevice*
        dev_from_call(FtpSnaps& snaps, Ticket* tk, bool& out_has_snaps) noexcept {
            out_has_snaps =
                tk != nullptr
                && (tk->idx
                    & (erim::unified::kCallFlagPassSnaps
                       | erim::unified::kCallFlagSharedSnaps))
                       != 0u;
            if (tk) {
                const uint32_t sess_delta = (uint8_t)tk->idx;
                if (sess_delta != 0u) {
                    auto* sess = (const SessionSlot*)(tk - sess_delta);
                    if (sess->dev) return (FtpVirtualDevice*)sess->dev;
                }
            }
            if (out_has_snaps && snaps.dev) {
                return (FtpVirtualDevice*)(uintptr_t)snaps.dev->pull<uint64_t>();
            }
            return nullptr;
        }

        uint32_t ftp_start(FtpSnaps& snaps, Ticket* tk) noexcept {
            bool has_snaps = false;
            auto* dev      = dev_from_call(snaps, tk, has_snaps);
            if (!dev) return 0u;
            if (has_snaps) dev->bind_snaps(snaps);
            dev->connect();
            return 1u;
        }

        uint32_t ftp_stop(FtpSnaps& snaps, Ticket* tk) noexcept {
            bool has_snaps = false;
            auto* dev      = dev_from_call(snaps, tk, has_snaps);
            if (!dev) return 0u;
            if (has_snaps) dev->bind_snaps(snaps);
            dev->disconnect();
            return 1u;
        }

        uint32_t ftp_status(FtpSnaps& snaps, Ticket* tk) noexcept {
            bool has_snaps = false;
            auto* dev      = dev_from_call(snaps, tk, has_snaps);
            if (!dev || !tk) return erim::unified::step_slots_v<FtpStatusReq>;
            if (has_snaps) dev->bind_snaps(snaps);
            const auto& req = erim::unified::ticket_inline_arg<FtpStatusReq>(*tk);
            dev->op_status(req);
            return erim::unified::step_slots_v<FtpStatusReq>;
        }

        uint32_t ftp_run_server(FtpSnaps& snaps, Ticket* tk) noexcept {
            bool has_snaps = false;
            auto* dev      = dev_from_call(snaps, tk, has_snaps);
            if (!dev) return 0u;
            if (has_snaps) dev->bind_snaps(snaps);
            dev->op_run_server();
            return 1u;
        }

        uint32_t op_run_job(
            erim::ftp_io::FtpJobBox& box_ref, Ticket* /*tk*/
        ) noexcept {
            auto* box = &box_ref;
            auto fn   = box->fn;
            void* ctx = box->ctx;
            delete box;
            if (fn) fn(ctx);
            return 1u;
        }

        DriverVirtualDevice* create_ftp_device(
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
            return dev;
        }

        void destroy_ftp_device(DriverVirtualDevice* dev) noexcept {
            if (!dev) return;
            auto* d = (FtpVirtualDevice*)dev;
            d->mark_destroying();
            d->release_ref();
        }

        constexpr auto kDeclRunJob = erim::decl_of<"run_job", void>();
#if defined(ERIM_FTP_HAS_TLS_DRIVER)
        constexpr auto kDeclTlsUpgrade =
            erim::decl_of<"upgrade", erim::tls::TlsUpgradeReq>();
        constexpr auto kDeclTlsSend =
            erim::decl_of<"send", erim::tls::TlsSendReq>();
        constexpr auto kDeclTlsRecv =
            erim::decl_of<"recv", erim::tls::TlsRecvReq>();
        constexpr auto kDeclTlsClose =
            erim::decl_of<"close", erim::tls::TlsCloseReq>();
        constexpr auto kDeclTlsStatus =
            erim::decl_of<"status", erim::tls::TlsStatsReq>();
#endif

        bool bind_ftp_imports(const erim::hotlib::HostResolver* r) noexcept {
            if (!r) return true;
            FtpLib self{};
            if (r->resolve(self)) g_cb_run_server = self.run_server.idx;
            if (r->resolve_decl) {
                g_cb_run_job =
                    r->resolve_decl(r->ctx, "ftp", kDeclRunJob.data);
            }
            erim::ftp_io::set_driver_dispatch(g_self_cbs, g_cb_run_job);
#if defined(ERIM_FTP_HAS_TLS_DRIVER)
            // Optional cross-driver binding: 0 when tls.dll is not installed
            uint8_t cb_tls_upgrade = 0u;
            uint8_t cb_tls_send    = 0u;
            uint8_t cb_tls_recv    = 0u;
            uint8_t cb_tls_close   = 0u;
            uint8_t cb_tls_status  = 0u;
            if (r->resolve_decl) {
                cb_tls_upgrade =
                    r->resolve_decl(r->ctx, "tls", kDeclTlsUpgrade.data);
                cb_tls_send =
                    r->resolve_decl(r->ctx, "tls", kDeclTlsSend.data);
                cb_tls_recv =
                    r->resolve_decl(r->ctx, "tls", kDeclTlsRecv.data);
                cb_tls_close =
                    r->resolve_decl(r->ctx, "tls", kDeclTlsClose.data);
                cb_tls_status =
                    r->resolve_decl(r->ctx, "tls", kDeclTlsStatus.data);
            }
            erim::ftp_tls::set_ftp_tls_bindings(
                cb_tls_upgrade,
                cb_tls_send,
                cb_tls_recv,
                cb_tls_close,
                cb_tls_status
            );
#else
            erim::ftp_tls::set_ftp_tls_bindings(0u, 0u, 0u, 0u, 0u);
#endif
            return true;
        }

        constexpr const char* kProtocols[] = {"ftp", "ftps", "sftp"};

        constexpr erim::ErimExportEntry kExports[] = {
            {erim::kDeclOf<"start", void>.data,
             erim::as_callback<&ftp_start>()},
            {erim::kDeclOf<"stop", void>.data,
             erim::as_callback<&ftp_stop>()},
            {erim::kDeclOf<"status", FtpStatusReq>.data,
             erim::as_callback<&ftp_status>()},
            {erim::kDeclOf<"run_server", void>.data,
             erim::as_callback<&ftp_run_server>()},
            {kDeclRunJob.data, erim::as_callback<&op_run_job>()}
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
    (void)erim::unified::resolve_or_create_pool(
        "ftp", erim::unified::PoolKind::Normal
    );
    erim::ftp_io::set_driver_dispatch(
        erim::ftp_driver::g_self_cbs, erim::ftp_driver::g_cb_run_job
    );
    return &erim::ftp_driver::kDesc;
}
