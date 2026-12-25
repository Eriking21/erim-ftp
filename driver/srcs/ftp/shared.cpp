// Driver Plugin VirtualDevice: drivers/ftp.dll (erim-ftp)
// Independente de qualquer host - depende apenas do contrato erim_snapshot/device_plugin.hpp.
//   - Corre o servidor FTP / FTPS / SFTP nativo do erim-ftp numa thread de trabalho
//     (in-process, sem daemon) enquanto o VirtualDevice estiver ligado.
//   - conn_params: pares `chave=valor` separados por ';'
//       mode=ftp|ftps|sftp   (padrao: ftp)
//       port=<n>             (padrao: 2121 FTP/FTPS, 2222 SFTP)
//       dir=<pasta>          (padrao: pasta actual)
//       users=<regras>       (padrao: ::r -> anonimo so leitura; mesma sintaxe de -u)
//       pasv=<min>-<max>     (opcional, gama de portas passivas FTP/FTPS)
//       bind=<host>          (padrao: 0.0.0.0)
//     Ex.: "mode=sftp;port=2222;dir=C:\\share;users=admin:segredo:rw"
//   - Estado publicado (na thread do host, em sync()):
//       connected            -> true enquanto o servidor estiver a escutar
//       self_var "ftp.status" (VECutf08, opcional) -> "listening" / "stopped" / "error: ..."

#include "device_plugin.hpp"

#include "auth.hpp"
#include "ftp_server.hpp"
#include "process_mgr.hpp"
#include "sftp_server.hpp"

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

namespace erim::ftp_driver
{
    namespace
    {
        using erim::snapshot::DeviceCreateParams;
        using erim::snapshot::DevicePluginDescriptor;
        using erim::snapshot::DevicePresetDesc;
        using erim::snapshot::DeviceRole;
        using erim::snapshot::SelfEntry;
        using erim::snapshot::Snap;
        using erim::snapshot::SubEntry;
        using erim::snapshot::Unified_t;
        using erim::snapshot::VirtualDevice;

        enum class FtpMode : uint8_t { Ftp, Ftps, Sftp };

        // O sinal de paragem do erim-ftp e global ao modulo: apenas 1 servidor
        // activo por instancia de ftp.dll.
        std::atomic<bool> g_server_in_use{false};

        std::string trim_sv(std::string_view sv) {
            while (!sv.empty()
                   && (sv.front() == ' ' || sv.front() == '\t'
                       || sv.front() == '\r' || sv.front() == '\n')) {
                sv.remove_prefix(1);
            }
            while (!sv.empty()
                   && (sv.back() == ' ' || sv.back() == '\t'
                       || sv.back() == '\r' || sv.back() == '\n')) {
                sv.remove_suffix(1);
            }
            return std::string(sv);
        }

        std::string lower_sv(std::string_view sv) {
            std::string out(sv);
            std::transform(
                out.begin(),
                out.end(),
                out.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); }
            );
            return out;
        }

        bool parse_u16(std::string_view sv, uint16_t& out) {
            std::string s = trim_sv(sv);
            if (s.empty() || s.size() > 5) return false;
            uint32_t v = 0;
            for (char c : s) {
                if (c < '0' || c > '9') return false;
                v = v * 10u + static_cast<uint32_t>(c - '0');
            }
            if (v == 0 || v > 65535u) return false;
            out = static_cast<uint16_t>(v);
            return true;
        }

        void publish_utf8_output(uint8_t* key, Snap* snap, std::string_view text) noexcept {
            if (!snap || !key) return;
            erim::tickets::TrivialVarlen<const char> vec{};
            if (!text.empty()) {
                vec = erim::tickets::TrivialVarlen<const char>(text.data(), text.size());
                if (!vec.ptr) return;
            }
            erim::snapshot::submit_write(key, snap, vec);
        }

        struct FtpDriverConfig {
            FtpMode                    mode{FtpMode::Ftp};
            erim::server::ServerConfig server;
        };

        bool parse_conn_params(
            std::string_view raw,
            FtpDriverConfig& out,
            std::string& err
        ) {
            bool        port_set = false;
            std::string users_spec;

            size_t pos = 0;
            while (pos <= raw.size()) {
                size_t end = raw.find(';', pos);
                if (end == std::string_view::npos) end = raw.size();
                std::string_view item = raw.substr(pos, end - pos);
                pos                   = end + 1;

                std::string t = trim_sv(item);
                if (t.empty()) continue;
                const size_t eq = t.find('=');
                if (eq == std::string::npos) {
                    err = "Parametro sem '=': " + t;
                    return false;
                }
                const std::string key = lower_sv(trim_sv(std::string_view(t).substr(0, eq)));
                const std::string val = trim_sv(std::string_view(t).substr(eq + 1));

                if (key == "mode") {
                    const std::string m = lower_sv(val);
                    if (m == "ftp") out.mode = FtpMode::Ftp;
                    else if (m == "ftps") out.mode = FtpMode::Ftps;
                    else if (m == "sftp") out.mode = FtpMode::Sftp;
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
                        || !parse_u16(std::string_view(val).substr(0, dash), out.server.pasv_port_min)
                        || !parse_u16(std::string_view(val).substr(dash + 1), out.server.pasv_port_max)
                        || out.server.pasv_port_min > out.server.pasv_port_max) {
                        err = "Gama passiva invalida (min-max): " + val;
                        return false;
                    }
                }
                else {
                    err = "Parametro desconhecido: " + key;
                    return false;
                }
                if (end == raw.size()) break;
            }

            if (!port_set) {
                out.server.port = (out.mode == FtpMode::Sftp) ? 2222 : 2121;
            }
            out.server.use_ftps = (out.mode == FtpMode::Ftps);

            if (out.server.root_dir.empty()) {
                char cur[512]{};
                if (erim::snapshot::fs_current_dir(cur, sizeof(cur))) {
                    out.server.root_dir = std::filesystem::path(cur);
                }
            }
            erim::snapshot::FsStat root_st{};
            if (!erim::snapshot::fs_stat(
                    out.server.root_dir.string().c_str(), &root_st
                )
                || !root_st.is_dir) {
                err = "Pasta partilhada inexistente: " + out.server.root_dir.string();
                return false;
            }

            // Senhas sao convertidas de imediato em salt + PBKDF2 (nunca guardadas em claro)
            if (!erim::auth::parse_user_rules(users_spec, out.server.users, err)) {
                if (err.empty()) err = "Regras de utilizador invalidas.";
                return false;
            }
            return true;
        }

        class FtpVirtualDevice final : public VirtualDevice {
           public:
            explicit FtpVirtualDevice(FtpDriverConfig cfg) : m_cfg(std::move(cfg)) {
                bind_device<FtpVirtualDevice>();
            }

            ~FtpVirtualDevice() noexcept { disconnect(); }

            void connect() {
                if (m_worker_done.load(std::memory_order_acquire) == 0u) return;

                bool expected = false;
                if (!g_server_in_use.compare_exchange_strong(expected, true)) {
                    set_status(State::Error, "ja existe um servidor activo neste ftp.dll");
                    return;
                }

                erim::proc::clear_local_stop();
                set_status(State::Starting, {});
                m_worker_done.store(0u, std::memory_order_release);
                erim::snapshot::register_device_service();
                erim::tickets::pool(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS).add_threads(1u);
                m_run_routine[0]           = erim::tickets::Ticket{};
                m_run_routine[0].value.ptr = (void*)this;
                m_run_routine[1]           = erim::tickets::Ticket{
                    .head  = erim::tickets::Ticket::Head::make(
                        erim::tickets::ServiceId::DeviceCall, 0u,
                        erim::tickets::PoolNumber::COMMUNICATION_MANAGERS
                    ),
                    .idx   = 1u,
                    .value = {.ptr = (void*)&FtpVirtualDevice::run_thunk}
                };
                m_run_routine[2] = erim::tickets::Ticket{};
                m_run_routine.store(erim::tickets::PoolNumber::COMMUNICATION_MANAGERS);
            }

            void disconnect() {
                if (m_worker_done.load(std::memory_order_acquire) == 0u) {
                    erim::proc::request_local_stop();
                    while (m_worker_done.load(std::memory_order_acquire) == 0u) {}
                    g_server_in_use.store(false, std::memory_order_release);
                }
                if (connected && has_owner_key) {
                    erim::snapshot::submit_write(owner_key, connected, false);
                }
                if (has_owner_key) {
                    publish_utf8_output(owner_key, find_self_snap("ftp.status"), "stopped");
                }
                m_state.store(State::Stopped, std::memory_order_release);
                m_published_state = State::Stopped;
            }

            void pull(SelfEntry*) {}
            void push(SelfEntry*, Unified_t) {}
            void push(SubEntry*, Unified_t) {}

            // Publica o estado do servidor nos Snaps apenas na thread do host
            void sync() {
                const State st = m_state.load(std::memory_order_acquire);
                if (st == m_published_state) return;
                m_published_state = st;

                if (connected && has_owner_key) {
                    erim::snapshot::submit_write(owner_key, connected, st == State::Listening);
                }

                std::string text;
                switch (st) {
                    case State::Starting:  text = "starting"; break;
                    case State::Listening: text = "listening"; break;
                    case State::Stopped:   text = "stopped"; break;
                    case State::Error: {
                        // Sincronizado por m_state.load(acquire) <- m_state.store(release) (0 mutex!)
                        text = "error: " + m_error;
                        break;
                    }
                }
                if (has_owner_key) {
                    publish_utf8_output(owner_key, find_self_snap("ftp.status"), text);
                }
            }

           private:
            enum class State : uint8_t { Stopped, Starting, Listening, Error };

            static erim::tickets::jump<0> run_thunk(void* ctx) noexcept {
                auto* self = (FtpVirtualDevice*)ctx;
                self->run_server();
                self->m_worker_done.store(1u, std::memory_order_release);
                self->m_worker_done.notify_all();
                return erim::tickets::jump<0>::Success;
            }

            FtpDriverConfig                         m_cfg;
            erim::tickets::Ticket::Routine<3, 1, 0> m_run_routine{};
            std::atomic<uint32_t>                   m_worker_done{1u};
            std::atomic<State> m_state{State::Stopped};
            State              m_published_state{State::Stopped};
            std::string        m_error;

            void set_status(State st, std::string_view err) {
                if (st == State::Error) {
                    m_error.assign(err);
                }
                m_state.store(st, std::memory_order_release);
            }

            void run_server() {
                auto on_ready = [this](bool ok, const std::string& err) {
                    set_status(ok ? State::Listening : State::Error, err);
                };

                const int rc = (m_cfg.mode == FtpMode::Sftp)
                                 ? erim::server::run_sftp_server(m_cfg.server, on_ready)
                                 : erim::server::run_ftp_server(m_cfg.server, on_ready);

                if (m_state.load(std::memory_order_acquire) != State::Error) {
                    if (rc != 0 && !erim::proc::is_stop_requested()) {
                        set_status(State::Error, "servidor terminou com codigo " + std::to_string(rc));
                    }
                    else {
                        set_status(State::Stopped, {});
                    }
                }
            }

            Snap* find_self_snap(std::string_view local_name) noexcept {
                const size_t n = self_vars.count();
                for (size_t i = 0; i < n; ++i) {
                    if (self_vars[i].name_sv() == local_name) {
                        return self_vars[i].snap;
                    }
                }
                return nullptr;
            }
        };

        VirtualDevice* create_ftp_device(
            const DeviceCreateParams* params,
            char* err_buf,
            size_t err_buf_cap
        ) noexcept {
            auto fail = [&](const std::string& msg) -> VirtualDevice* {
                if (err_buf && err_buf_cap > 0) {
                    std::snprintf(err_buf, err_buf_cap, "%s", msg.c_str());
                }
                return nullptr;
            };

            if (!params) return fail("Parametros nulos.");
            if (params->role != DeviceRole::Plant) {
                return fail("Driver 'ftp' e apenas para dispositivos de planta (device >= 2).");
            }

            const std::string_view raw =
                (params->conn_params && params->conn_params_len > 0)
                    ? std::string_view(params->conn_params, params->conn_params_len)
                    : std::string_view{};

            FtpDriverConfig cfg{};
            std::string     err;
            if (!parse_conn_params(raw, cfg, err)) return fail(err);

            auto* dev = new (std::nothrow) FtpVirtualDevice(std::move(cfg));
            if (!dev) return fail("Sem memoria.");
            dev->device_uid = params->device_uid;
            dev->connected  = params->connected_snap;
            return dev;
        }

        const DevicePresetDesc kFtpPresets[] = {
            {"ftp_anon_ro", "ftp", "mode=ftp;port=2121;users=::r"},
            {"sftp_local",  "ftp", "mode=sftp;port=2222;users=::r"},
        };

        const DevicePresetDesc* get_ftp_presets(size_t* out_count) noexcept {
            if (out_count) *out_count = sizeof(kFtpPresets) / sizeof(kFtpPresets[0]);
            return kFtpPresets;
        }

        const DevicePluginDescriptor kFtpDescriptor{
            .abi_version           = erim::snapshot::kDevicePluginAbiVersion,
            .driver_name           = "ftp",
            .description           = "Servidor FTP / FTPS / SFTP nativo (erim-ftp) como VirtualDevice",
            .create_device         = &create_ftp_device,
            .get_presets           = &get_ftp_presets,
            .pending_request_count = nullptr,
            .request_peer_close    = nullptr,
        };
    } // namespace
} // namespace erim::ftp_driver

ERIM_DEVICE_PLUGIN_EXPORT const erim::snapshot::DevicePluginDescriptor*
erim_device_plugin_query() noexcept {
    return &erim::ftp_driver::kFtpDescriptor;
}
