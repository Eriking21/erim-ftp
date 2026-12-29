#include "ftp_server.hpp"
#include "ftp_ticket_io.hpp"

#include "activity_log.hpp"
#include "erim_crypto/crypto.hpp"
#include "net_socket.hpp"
#include "process_mgr.hpp"
#include "tls_transport.hpp"
#include "vfs.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <new>
#include <sstream>
#include <vector>

namespace erim::server
{
    namespace
    {
        class Channel final {
           public:
            explicit Channel(erim::net::SocketHandle fd) : m_fd(fd) {}
            ~Channel() { close(); }

            Channel(const Channel&)            = delete;
            Channel& operator=(const Channel&) = delete;

            bool
            upgrade_tls(erim::tls::TlsServerContext& ctx, std::string& err) {
                auto conn =
                    std::make_unique<erim::tls::TlsConnection>(ctx, m_fd);
                if (!conn->handshake(err)) return false;
                m_tls = std::move(conn);
                return true;
            }

            [[nodiscard]] bool is_tls() const noexcept {
                return m_tls != nullptr;
            }

            bool send_all(const void* data, size_t len) {
                if (m_tls) return m_tls->send_all(data, len);
                return erim::net::send_all(m_fd, data, len);
            }

            bool send_str(std::string_view s) {
                return send_all(s.data(), s.size());
            }

            int64_t recv_some(void* buf, size_t len) {
                if (m_tls) return m_tls->recv_some(buf, len);
                return erim::net::recv_some(m_fd, buf, len);
            }

            bool read_line(std::string& line_out) {
                line_out.clear();
                while (true) {
                    auto nl = m_line_buf.find('\n');
                    if (nl != std::string::npos) {
                        line_out = m_line_buf.substr(0, nl);
                        m_line_buf.erase(0, nl + 1);
                        if (!line_out.empty() && line_out.back() == '\r') {
                            line_out.pop_back();
                        }
                        return true;
                    }
                    if (m_line_buf.size() > 8192) return false;
                    char tmp[1024];
                    int64_t n = recv_some(tmp, sizeof(tmp));
                    if (n <= 0) return false;
                    m_line_buf.append(tmp, (size_t)(n));
                }
            }

            void close() {
                if (m_tls) {
                    m_tls->shutdown();
                    m_tls.reset();
                }
                if (m_fd != erim::net::kInvalidSocket) {
                    erim::net::close_socket(m_fd);
                    m_fd = erim::net::kInvalidSocket;
                }
            }

            [[nodiscard]] erim::net::SocketHandle raw_fd() const noexcept {
                return m_fd;
            }

           private:
            erim::net::SocketHandle m_fd{erim::net::kInvalidSocket};
            std::unique_ptr<erim::tls::TlsConnection> m_tls;
            std::string m_line_buf;
        };

        std::string to_upper(std::string_view s) {
            std::string out(s);
            std::transform(
                out.begin(), out.end(), out.begin(),
                [](unsigned char c) { return (char)(std::toupper(c)); }
            );
            return out;
        }

        struct SessionContext {
            const ServerConfig& cfg;
            erim::vfs::ChrootVfs vfs;
            erim::tls::TlsServerContext* tls_ctx{nullptr};
            std::string local_ip;

            bool authenticated{false};
            std::string pending_user;
            std::string cwd{"/"};
            bool prot_private{false};
            uint64_t rest_offset{0};
            std::string rename_from_vpath;

            erim::net::SocketHandle pasv_listen{erim::net::kInvalidSocket};
            bool has_active_port{false};
            std::string active_host;
            uint16_t active_port{0};

            ~SessionContext() { close_pasv(); }

            void close_pasv() {
                if (pasv_listen != erim::net::kInvalidSocket) {
                    erim::net::close_socket(pasv_listen);
                    pasv_listen = erim::net::kInvalidSocket;
                }
            }

            std::unique_ptr<Channel> open_data_channel(std::string& err) {
                erim::net::SocketHandle dfd = erim::net::kInvalidSocket;
                if (pasv_listen != erim::net::kInvalidSocket) {
                    dfd = erim::net::accept_with_timeout(pasv_listen, 15000);
                    close_pasv();
                    if (dfd == erim::net::kInvalidSocket) {
                        err = "Passive data connection timed out";
                        return nullptr;
                    }
                }
                else if (has_active_port) {
                    dfd =
                        erim::net::connect_tcp(active_host, active_port, 10000);
                    has_active_port = false;
                    if (dfd == erim::net::kInvalidSocket) {
                        err = "Active PORT data connection failed";
                        return nullptr;
                    }
                }
                else {
                    err = "Use PASV, EPSV, or PORT first";
                    return nullptr;
                }

                erim::net::set_socket_timeout(dfd, 30000);
                auto ch = std::make_unique<Channel>(dfd);
                if (prot_private && tls_ctx && tls_ctx->is_ready()) {
                    if (!ch->upgrade_tls(*tls_ctx, err)) {
                        return nullptr;
                    }
                }
                return ch;
            }
        };

        erim::net::SocketHandle open_passive_listen_socket(
            const ServerConfig& cfg, std::atomic<uint32_t>& pasv_cursor
        ) {
            if (cfg.pasv_port_min == 0
                || cfg.pasv_port_max < cfg.pasv_port_min) {
                return erim::net::create_listen_socket("0.0.0.0", 0, 1);
            }

            const uint32_t min_p = cfg.pasv_port_min;
            const uint32_t span =
                (uint32_t)(cfg.pasv_port_max - cfg.pasv_port_min) + 1u;

            for (uint32_t attempt = 0; attempt < span; ++attempt) {
                uint32_t idx =
                    pasv_cursor.fetch_add(1u, std::memory_order_relaxed) % span;
                uint16_t port = (uint16_t)(min_p + idx);
                if (port == cfg.port) continue;
                auto fd = erim::net::create_listen_socket("0.0.0.0", port, 1);
                if (fd != erim::net::kInvalidSocket) {
                    return fd;
                }
            }
            return erim::net::kInvalidSocket;
        }

        // Pure-Ticket Async Continuation FTP Client Session
        // Never waits on FILE_POOL; chains ServiceId::File -> ftp_pool callback.
        struct FtpClientSession {
            ServerConfig cfg;
            std::shared_ptr<erim::tls::TlsServerContext> tls_ctx;
            std::string peer_ip;
            std::string_view proto;
            std::shared_ptr<std::atomic<uint32_t>> pasv_cursor;
            Channel ctrl;
            SessionContext s;

            // Pending async file operation state
            std::string pending_cmd;
            std::string pending_arg;
            std::string pending_target;
            std::string pending_path1;
            std::string pending_path2;
            std::unique_ptr<Channel> data_ch;
            void* file_handle{nullptr};
            erim::unified::FsStat fs_stat{};
            int32_t fs_ok{0};
            size_t io_got{0u};
            size_t io_want{0u};
            int64_t io_offset{0};
            std::vector<char> io_buf;

            FtpClientSession(
                erim::net::SocketHandle cfd,
                std::string pip,
                ServerConfig c,
                std::shared_ptr<erim::tls::TlsServerContext> tctx,
                std::shared_ptr<std::atomic<uint32_t>> pcur
            )
                : cfg(std::move(c)),
                  tls_ctx(std::move(tctx)),
                  peer_ip(std::move(pip)),
                  proto(cfg.use_ftps ? "FTPS" : "FTP"),
                  pasv_cursor(std::move(pcur)),
                  ctrl(cfd),
                  s{cfg,
                    erim::vfs::ChrootVfs(cfg.root_dir, false),
                    tls_ctx.get(),
                    erim::net::get_socket_local_ip(cfd),
                    false,
                    {},
                    "/",
                    false,
                    0,
                    {},
                    erim::net::kInvalidSocket,
                    false,
                    {},
                    0} {}

            ~FtpClientSession() {
                if (file_handle) {
                    erim::ftp_io::file_close_async(file_handle);
                    file_handle = nullptr;
                }
                if (data_ch) {
                    data_ch->close();
                    data_ch.reset();
                }
                erim::ftp_io::release_client_slot();
            }

            static void start_thunk(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                erim::net::set_socket_timeout(self->ctrl.raw_fd(), 120000);
                self->ctrl.send_str("220 erim-ftp C++23 Server Ready\r\n");
                self->resume_loop();
            }

            void close_transfer(bool send_reply, bool ok_reply) noexcept {
                if (file_handle) {
                    erim::ftp_io::file_close_async(file_handle);
                    file_handle = nullptr;
                }
                if (data_ch) {
                    data_ch->close();
                    data_ch.reset();
                }
                if (send_reply) {
                    ctrl.send_str(
                        ok_reply ? "226 Transfer complete.\r\n"
                                 : "426 Transfer aborted.\r\n"
                    );
                }
                resume_loop();
            }

            // ── Async Continuations ──────────────────────────────────────────
            static void on_cwd_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (st && st->is_dir) {
                    self->s.cwd = self->pending_target;
                    self->ctrl.send_str(
                        "250 Directory changed to " + self->s.cwd + ".\r\n"
                    );
                }
                else {
                    self->ctrl.send_str("550 Directory not found.\r\n");
                }
                self->resume_loop();
            }

            static void on_list_dir(
                void* raw, std::vector<erim::vfs::VfsEntry> entries
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                std::string payload;
                for (const auto& e : entries) {
                    if (self->pending_cmd == "NLST") {
                        payload += e.name + "\r\n";
                    }
                    else if (self->pending_cmd == "MLSD") {
                        payload += erim::vfs::ChrootVfs::format_mlsd_line(e);
                    }
                    else {
                        payload +=
                            erim::vfs::ChrootVfs::format_unix_ls_line(e);
                    }
                }
                if (self->data_ch) {
                    self->data_ch->send_str(payload);
                    self->data_ch->close();
                    self->data_ch.reset();
                }
                self->ctrl.send_str("226 Transfer complete.\r\n");
                self->resume_loop();
            }

            static void on_mlst_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (!st) {
                    self->ctrl.send_str("550 Not found.\r\n");
                }
                else {
                    self->ctrl.send_str(
                        "250-Listing " + self->pending_target + "\r\n "
                        + erim::vfs::ChrootVfs::format_mlsd_line(*st)
                        + "250 End\r\n"
                    );
                }
                self->resume_loop();
            }

            static void on_size_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (st && !st->is_dir) {
                    self->ctrl.send_str(
                        "213 " + std::to_string(st->size) + "\r\n"
                    );
                }
                else {
                    self->ctrl.send_str("550 File not found.\r\n");
                }
                self->resume_loop();
            }

            static void on_mdtm_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (st) {
                    self->ctrl.send_str(
                        "213 "
                        + erim::vfs::ChrootVfs::format_mdtm(st->mtime)
                        + "\r\n"
                    );
                }
                else {
                    self->ctrl.send_str("550 File not found.\r\n");
                }
                self->resume_loop();
            }

            // ── RETR Async Chain: Stat -> Open -> Read loop -> Close ─────────
            static void on_retr_stat(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_stat.is_regular) {
                    self->ctrl.send_str("550 File not found.\r\n");
                    self->resume_loop();
                    return;
                }
                self->file_handle = nullptr;
                self->fs_ok       = 0;
                const bool sent   = erim::ftp_io::dispatch_file_then<
                      erim::unified::FileTask::FileOpen>(
                    erim::unified::FileOpenReq{
                        self->pending_path1.c_str(),
                        &self->file_handle,
                        &self->fs_ok,
                        nullptr,
                        erim::unified::kFsOpenRead
                    },
                    &on_retr_open,
                    self
                );
                if (!sent) {
                    self->ctrl.send_str("550 Cannot open file.\r\n");
                    self->resume_loop();
                }
            }

            static void on_retr_open(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || !self->file_handle) {
                    self->file_handle = nullptr;
                    self->ctrl.send_str("550 Cannot open file.\r\n");
                    self->resume_loop();
                    return;
                }
                self->io_offset =
                    (self->s.rest_offset > 0) ? (int64_t)self->s.rest_offset : 0;
                self->s.rest_offset = 0;

                self->ctrl.send_str(
                    "150 Opening binary mode data connection.\r\n"
                );
                std::string err;
                self->data_ch = self->s.open_data_channel(err);
                if (!self->data_ch) {
                    erim::ftp_io::file_close_async(self->file_handle);
                    self->file_handle = nullptr;
                    self->ctrl.send_str("425 " + err + ".\r\n");
                    self->resume_loop();
                    return;
                }
                try {
                    self->io_buf.resize(65536u);
                } catch (...) {
                    erim::ftp_io::file_close_async(self->file_handle);
                    self->file_handle = nullptr;
                    self->data_ch->close();
                    self->data_ch.reset();
                    self->ctrl.send_str("451 Out of memory.\r\n");
                    self->resume_loop();
                    return;
                }
                self->retr_read_next();
            }

            void retr_read_next() noexcept {
                io_got = 0u;
                fs_ok  = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRead>(
                        erim::unified::FileIoReq{
                            file_handle,
                            nullptr,
                            io_buf.data(),
                            (uint64_t)io_buf.size(),
                            io_offset,
                            &io_got,
                            &fs_ok,
                            nullptr,
                            0u
                        },
                        &on_retr_read,
                        this
                    );
                if (!sent) close_transfer(true, false);
            }

            static void on_retr_read(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0) {
                    self->close_transfer(true, false);
                    return;
                }
                if (self->io_got == 0u) {
                    erim::logs::append_event(
                        self->proto,
                        self->cfg.port,
                        self->peer_ip,
                        "DOWNLOAD " + self->pending_target
                    );
                    self->close_transfer(true, true);
                    return;
                }
                self->io_offset += (int64_t)self->io_got;
                if (!self->data_ch
                    || !self->data_ch->send_all(
                        self->io_buf.data(), self->io_got
                    )) {
                    self->close_transfer(true, false);
                    return;
                }
                self->retr_read_next();
            }

            // ── STOR / APPE Async Chain: Open -> Recv/Write loop -> Close ────
            static void on_stor_open(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || !self->file_handle) {
                    self->file_handle = nullptr;
                    self->ctrl.send_str("550 Cannot open file for writing.\r\n");
                    self->resume_loop();
                    return;
                }
                self->ctrl.send_str("150 Ok to send data.\r\n");
                std::string err;
                self->data_ch = self->s.open_data_channel(err);
                if (!self->data_ch) {
                    erim::ftp_io::file_close_async(self->file_handle);
                    self->file_handle = nullptr;
                    self->ctrl.send_str("425 " + err + ".\r\n");
                    self->resume_loop();
                    return;
                }
                try {
                    self->io_buf.resize(65536u);
                } catch (...) {
                    erim::ftp_io::file_close_async(self->file_handle);
                    self->file_handle = nullptr;
                    self->data_ch->close();
                    self->data_ch.reset();
                    self->ctrl.send_str("451 Out of memory.\r\n");
                    self->resume_loop();
                    return;
                }
                self->io_offset = (self->pending_cmd == "APPE") ? -1 : 0;
                self->stor_recv_next();
            }

            void stor_recv_next() noexcept {
                if (!data_ch) {
                    close_transfer(true, false);
                    return;
                }
                const int64_t n =
                    data_ch->recv_some(io_buf.data(), io_buf.size());
                if (n == 0) {
                    erim::logs::append_event(
                        proto, cfg.port, peer_ip, "UPLOAD " + pending_target
                    );
                    close_transfer(true, true);
                    return;
                }
                if (n < 0) {
                    close_transfer(true, false);
                    return;
                }
                io_want = (size_t)n;
                io_got  = 0u;
                fs_ok   = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileWrite>(
                        erim::unified::FileIoReq{
                            file_handle,
                            nullptr,
                            io_buf.data(),
                            (uint64_t)io_want,
                            io_offset,
                            &io_got,
                            &fs_ok,
                            nullptr,
                            0u
                        },
                        &on_stor_write,
                        this
                    );
                if (!sent) close_transfer(true, false);
            }

            static void on_stor_write(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || self->io_got != self->io_want) {
                    self->close_transfer(true, false);
                    return;
                }
                if (self->io_offset >= 0) {
                    self->io_offset += (int64_t)self->io_want;
                }
                self->stor_recv_next();
            }

            // ── DELE / MKD / RMD / RNFR / RNTO Continuations ────────────────
            static void on_dele_stat(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_stat.is_regular) {
                    self->ctrl.send_str("550 Could not delete file.\r\n");
                    self->resume_loop();
                    return;
                }
                self->fs_ok = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRemove>(
                        erim::unified::FilePathReq{
                            self->pending_path1.c_str(), &self->fs_ok, nullptr
                        },
                        &on_dele_remove,
                        self
                    );
                if (!sent) {
                    self->ctrl.send_str("550 Could not delete file.\r\n");
                    self->resume_loop();
                }
            }

            static void on_dele_remove(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok != 0) {
                    erim::logs::append_event(
                        self->proto,
                        self->cfg.port,
                        self->peer_ip,
                        "DELETE " + self->pending_arg
                    );
                    self->ctrl.send_str("250 File deleted.\r\n");
                }
                else {
                    self->ctrl.send_str("550 Could not delete file.\r\n");
                }
                self->resume_loop();
            }

            static void on_mkd_done(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok != 0) {
                    self->ctrl.send_str(
                        "257 \"" + self->pending_target + "\" created.\r\n"
                    );
                }
                else {
                    self->ctrl.send_str("550 Could not create directory.\r\n");
                }
                self->resume_loop();
            }

            static void on_rmd_stat(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_stat.is_dir) {
                    self->ctrl.send_str("550 Could not remove directory.\r\n");
                    self->resume_loop();
                    return;
                }
                self->fs_ok = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRemove>(
                        erim::unified::FilePathReq{
                            self->pending_path1.c_str(), &self->fs_ok, nullptr
                        },
                        &on_rmd_remove,
                        self
                    );
                if (!sent) {
                    self->ctrl.send_str("550 Could not remove directory.\r\n");
                    self->resume_loop();
                }
            }

            static void on_rmd_remove(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok != 0) {
                    self->ctrl.send_str("250 Directory removed.\r\n");
                }
                else {
                    self->ctrl.send_str("550 Could not remove directory.\r\n");
                }
                self->resume_loop();
            }

            static void on_rnfr_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (st) {
                    self->s.rename_from_vpath = self->pending_target;
                    self->ctrl.send_str("350 Ready for RNTO.\r\n");
                }
                else {
                    self->ctrl.send_str("550 Source not found.\r\n");
                }
                self->resume_loop();
            }

            static void on_rnto_done(void* raw) noexcept {
                auto* self = (FtpClientSession*)raw;
                if (self->fs_ok != 0) {
                    self->ctrl.send_str("250 Rename successful.\r\n");
                }
                else {
                    self->ctrl.send_str("550 Rename failed.\r\n");
                }
                self->resume_loop();
            }

            // ── Main Command Loop (pauses & returns on any FILE_POOL op) ────
            void resume_loop() noexcept {
                auto& vfs = s.vfs;
                std::string line;
                while (!erim::proc::is_stop_requested()
                       && ctrl.read_line(line)) {
                    if (line.empty()) continue;

                    size_t sp       = line.find(' ');
                    std::string cmd = to_upper(
                        sp == std::string::npos ? line : line.substr(0, sp)
                    );
                    std::string arg = (sp == std::string::npos)
                                          ? std::string{}
                                          : line.substr(sp + 1);

                    if (cmd == "QUIT") {
                        ctrl.send_str("221 Goodbye.\r\n");
                        break;
                    }
                    if (cmd == "NOOP") {
                        ctrl.send_str("200 OK.\r\n");
                        continue;
                    }
                    if (cmd == "SYST") {
                        ctrl.send_str("215 UNIX Type: L8\r\n");
                        continue;
                    }
                    if (cmd == "FEAT") {
                        std::string feat =
                            "211-Features:\r\n"
                            " UTF8\r\n"
                            " PASV\r\n"
                            " EPSV\r\n"
                            " SIZE\r\n"
                            " MDTM\r\n"
                            " REST STREAM\r\n"
                            " MLST type*;size*;modify*;\r\n"
                            " MLSD\r\n";
                        if (cfg.use_ftps) {
                            feat +=
                                " AUTH TLS\r\n"
                                " PBSZ\r\n"
                                " PROT\r\n";
                        }
                        feat += "211 End\r\n";
                        ctrl.send_str(feat);
                        continue;
                    }
                    if (cmd == "OPTS") {
                        std::string up = to_upper(arg);
                        if (up == "UTF8 ON" || up == "UTF-8 ON") {
                            ctrl.send_str("200 UTF8 mode enabled.\r\n");
                        }
                        else {
                            ctrl.send_str("200 OK.\r\n");
                        }
                        continue;
                    }
                    if (cmd == "AUTH") {
                        std::string up = to_upper(arg);
                        if (!cfg.use_ftps || !s.tls_ctx
                            || !s.tls_ctx->is_ready()) {
                            ctrl.send_str(
                                "502 TLS not enabled on this server.\r\n"
                            );
                            continue;
                        }
                        if (up != "TLS" && up != "SSL" && up != "TLS-C") {
                            ctrl.send_str("504 Unsupported AUTH mechanism.\r\n");
                            continue;
                        }
                        if (ctrl.is_tls()) {
                            ctrl.send_str("534 Already secured with TLS.\r\n");
                            continue;
                        }
                        ctrl.send_str("234 Proceed with TLS negotiation.\r\n");
                        std::string tls_err;
                        if (!ctrl.upgrade_tls(*s.tls_ctx, tls_err)) {
                            break;
                        }
                        continue;
                    }
                    if (cmd == "PBSZ") {
                        if (!ctrl.is_tls()) {
                            ctrl.send_str("503 AUTH TLS required first.\r\n");
                        }
                        else {
                            ctrl.send_str("200 PBSZ=0\r\n");
                        }
                        continue;
                    }
                    if (cmd == "PROT") {
                        std::string up = to_upper(arg);
                        if (!ctrl.is_tls()) {
                            ctrl.send_str("503 AUTH TLS required first.\r\n");
                        }
                        else if (up == "P") {
                            s.prot_private = true;
                            ctrl.send_str(
                                "200 Protection level set to Private.\r\n"
                            );
                        }
                        else if (up == "C") {
                            s.prot_private = false;
                            ctrl.send_str(
                                "200 Protection level set to Clear.\r\n"
                            );
                        }
                        else {
                            ctrl.send_str("536 Unsupported protection level.\r\n");
                        }
                        continue;
                    }
                    if (cmd == "USER") {
                        if (cfg.use_ftps && !ctrl.is_tls()) {
                            ctrl.send_str(
                                "530 FTPS requires AUTH TLS before login.\r\n"
                            );
                            continue;
                        }
                        s.pending_user  = arg;
                        s.authenticated = false;
                        ctrl.send_str("331 Password required.\r\n");
                        continue;
                    }
                    if (cmd == "PASS") {
                        if (cfg.use_ftps && !ctrl.is_tls()) {
                            ctrl.send_str(
                                "530 FTPS requires AUTH TLS before login.\r\n"
                            );
                            continue;
                        }
                        auto auth = erim::auth::authenticate_password(
                            cfg.users, s.pending_user, arg
                        );
                        erim::crypto::secure_wipe(arg);
                        erim::crypto::secure_wipe(line);
                        if (auth.authenticated) {
                            s.authenticated = true;
                            s.vfs           = erim::vfs::ChrootVfs(
                                cfg.root_dir, auth.allow_write
                            );
                            erim::logs::append_event(
                                proto, cfg.port, peer_ip,
                                "LOGIN OK user=" + auth.matched_label
                                    + (auth.allow_write ? " (rw)" : " (r)")
                            );
                            ctrl.send_str("230 Login successful.\r\n");
                        }
                        else {
                            s.authenticated = false;
                            erim::logs::append_event(
                                proto, cfg.port, peer_ip,
                                "LOGIN FAIL user=" + s.pending_user
                            );
                            ctrl.send_str("530 Login incorrect.\r\n");
                        }
                        continue;
                    }

                    if (!s.authenticated) {
                        ctrl.send_str("530 Please login with USER and PASS.\r\n");
                        continue;
                    }

                    if (cmd == "PWD" || cmd == "XPWD") {
                        ctrl.send_str(
                            "257 \"" + s.cwd + "\" is current directory.\r\n"
                        );
                    }
                    else if (cmd == "TYPE") {
                        ctrl.send_str("200 Type set to " + arg + ".\r\n");
                    }
                    else if (cmd == "CWD") {
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        vfs.stat_async(pending_target, &on_cwd_stat, this);
                        return;
                    }
                    else if (cmd == "CDUP" || cmd == "XCUP") {
                        s.cwd = vfs.normalize_virtual(s.cwd, "..");
                        ctrl.send_str(
                            "250 Directory changed to " + s.cwd + ".\r\n"
                        );
                    }
                    else if (cmd == "PASV") {
                        s.close_pasv();
                        s.has_active_port = false;
                        s.pasv_listen =
                            open_passive_listen_socket(cfg, *pasv_cursor);
                        if (s.pasv_listen == erim::net::kInvalidSocket) {
                            ctrl.send_str("425 Cannot open passive socket.\r\n");
                            continue;
                        }
                        uint16_t p     = erim::net::get_socket_port(s.pasv_listen);
                        std::string ip = s.local_ip;
                        std::replace(ip.begin(), ip.end(), '.', ',');
                        std::ostringstream oss;
                        oss << "227 Entering Passive Mode (" << ip << ","
                            << (p >> 8) << "," << (p & 0xFF) << ").\r\n";
                        ctrl.send_str(oss.str());
                    }
                    else if (cmd == "EPSV") {
                        s.close_pasv();
                        s.has_active_port = false;
                        s.pasv_listen =
                            open_passive_listen_socket(cfg, *pasv_cursor);
                        if (s.pasv_listen == erim::net::kInvalidSocket) {
                            ctrl.send_str("425 Cannot open passive socket.\r\n");
                            continue;
                        }
                        uint16_t p = erim::net::get_socket_port(s.pasv_listen);
                        ctrl.send_str(
                            "229 Entering Extended Passive Mode (|||"
                            + std::to_string(p) + "|)\r\n"
                        );
                    }
                    else if (cmd == "PORT") {
                        int h1 = 0, h2 = 0, h3 = 0, h4 = 0, p1 = 0, p2 = 0;
                        char trailing = '\0';
                        if (std::sscanf(
                                arg.c_str(), "%d,%d,%d,%d,%d,%d%c", &h1, &h2,
                                &h3, &h4, &p1, &p2, &trailing
                            ) == 6
                            && h1 >= 0 && h1 <= 255 && h2 >= 0 && h2 <= 255
                            && h3 >= 0 && h3 <= 255 && h4 >= 0 && h4 <= 255
                            && p1 >= 0 && p1 <= 255 && p2 >= 0 && p2 <= 255) {
                            const std::string port_host =
                                std::to_string(h1) + "." + std::to_string(h2)
                                + "." + std::to_string(h3) + "."
                                + std::to_string(h4);
                            const uint16_t port_num =
                                (uint16_t)((p1 << 8) | p2);
                            if (port_num < 1024u || peer_ip.empty()
                                || port_host != peer_ip) {
                                ctrl.send_str(
                                    "504 PORT host/port rejected.\r\n"
                                );
                            }
                            else {
                                s.close_pasv();
                                s.active_host     = port_host;
                                s.active_port     = port_num;
                                s.has_active_port = true;
                                ctrl.send_str(
                                    "200 PORT command successful.\r\n"
                                );
                            }
                        }
                        else {
                            ctrl.send_str("501 Syntax error in PORT.\r\n");
                        }
                    }
                    else if (cmd == "LIST" || cmd == "NLST" || cmd == "MLSD") {
                        std::string target_arg = arg;
                        if (!target_arg.empty() && target_arg.front() == '-') {
                            auto sp2   = target_arg.find(' ');
                            target_arg = (sp2 == std::string::npos)
                                             ? ""
                                             : target_arg.substr(sp2 + 1);
                        }
                        pending_target =
                            target_arg.empty()
                                ? s.cwd
                                : vfs.normalize_virtual(s.cwd, target_arg);
                        pending_cmd = cmd;

                        std::string err;
                        ctrl.send_str(
                            "150 Opening data connection for directory list.\r\n"
                        );
                        data_ch = s.open_data_channel(err);
                        if (!data_ch) {
                            ctrl.send_str("425 " + err + ".\r\n");
                            continue;
                        }
                        vfs.list_dir_async(pending_target, &on_list_dir, this);
                        return;
                    }
                    else if (cmd == "MLST") {
                        pending_target =
                            arg.empty() ? s.cwd
                                        : vfs.normalize_virtual(s.cwd, arg);
                        vfs.stat_async(pending_target, &on_mlst_stat, this);
                        return;
                    }
                    else if (cmd == "SIZE") {
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        vfs.stat_async(pending_target, &on_size_stat, this);
                        return;
                    }
                    else if (cmd == "MDTM") {
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        vfs.stat_async(pending_target, &on_mdtm_stat, this);
                        return;
                    }
                    else if (cmd == "REST") {
                        try {
                            s.rest_offset = std::stoull(arg);
                            ctrl.send_str(
                                "350 Restarting at "
                                + std::to_string(s.rest_offset) + ".\r\n"
                            );
                        } catch (...) {
                            ctrl.send_str("501 Invalid REST offset.\r\n");
                        }
                    }
                    else if (cmd == "RETR") {
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        auto hp        = vfs.resolve_host(pending_target);
                        if (!hp) {
                            ctrl.send_str("550 File not found.\r\n");
                            continue;
                        }
                        pending_path1 = hp->string();
                        fs_stat       = erim::unified::FsStat{};
                        fs_ok         = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_retr_stat,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 File not found.\r\n");
                    }
                    else if (cmd == "STOR" || cmd == "APPE") {
                        if (!vfs.can_write()) {
                            ctrl.send_str(
                                "550 Permission denied (read-only mode).\r\n"
                            );
                            continue;
                        }
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        auto hp        = vfs.resolve_host(pending_target);
                        if (!hp) {
                            ctrl.send_str("550 Invalid path.\r\n");
                            continue;
                        }
                        pending_cmd   = cmd;
                        pending_path1 = hp->string();
                        const uint32_t mode =
                            (cmd == "APPE") ? erim::unified::kFsOpenAppend
                                            : erim::unified::kFsOpenWriteTrunc;
                        file_handle = nullptr;
                        fs_ok       = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileOpen>(
                                erim::unified::FileOpenReq{
                                    pending_path1.c_str(),
                                    &file_handle,
                                    &fs_ok,
                                    nullptr,
                                    mode
                                },
                                &on_stor_open,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 Cannot open file for writing.\r\n");
                    }
                    else if (cmd == "DELE") {
                        if (!vfs.can_write()) {
                            ctrl.send_str(
                                "550 Permission denied (read-only mode).\r\n"
                            );
                            continue;
                        }
                        auto hp = vfs.resolve_host(
                            vfs.normalize_virtual(s.cwd, arg)
                        );
                        if (!hp) {
                            ctrl.send_str("550 Could not delete file.\r\n");
                            continue;
                        }
                        pending_arg   = arg;
                        pending_path1 = hp->string();
                        fs_stat       = erim::unified::FsStat{};
                        fs_ok         = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_dele_stat,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 Could not delete file.\r\n");
                    }
                    else if (cmd == "MKD" || cmd == "XMKD") {
                        if (!vfs.can_write()) {
                            ctrl.send_str(
                                "550 Permission denied (read-only mode).\r\n"
                            );
                            continue;
                        }
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        auto hp        = vfs.resolve_host(pending_target);
                        if (!hp) {
                            ctrl.send_str("550 Could not create directory.\r\n");
                            continue;
                        }
                        pending_path1 = hp->string();
                        fs_ok         = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileMkdir>(
                                erim::unified::FileMkdirReq{
                                    pending_path1.c_str(), &fs_ok, nullptr, 0u
                                },
                                &on_mkd_done,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 Could not create directory.\r\n");
                    }
                    else if (cmd == "RMD" || cmd == "XRMD") {
                        if (!vfs.can_write()) {
                            ctrl.send_str(
                                "550 Permission denied (read-only mode).\r\n"
                            );
                            continue;
                        }
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        auto hp        = vfs.resolve_host(pending_target);
                        if (pending_target == "/" || !hp) {
                            ctrl.send_str("550 Could not remove directory.\r\n");
                            continue;
                        }
                        pending_path1 = hp->string();
                        fs_stat       = erim::unified::FsStat{};
                        fs_ok         = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_rmd_stat,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 Could not remove directory.\r\n");
                    }
                    else if (cmd == "RNFR") {
                        if (!vfs.can_write()) {
                            ctrl.send_str(
                                "550 Permission denied (read-only mode).\r\n"
                            );
                            continue;
                        }
                        pending_target = vfs.normalize_virtual(s.cwd, arg);
                        vfs.stat_async(pending_target, &on_rnfr_stat, this);
                        return;
                    }
                    else if (cmd == "RNTO") {
                        if (!vfs.can_write() || s.rename_from_vpath.empty()) {
                            ctrl.send_str("503 Bad sequence of commands.\r\n");
                            continue;
                        }
                        auto from_hp = vfs.resolve_host(s.rename_from_vpath);
                        auto to_hp =
                            vfs.resolve_host(vfs.normalize_virtual(s.cwd, arg));
                        s.rename_from_vpath.clear();
                        if (!from_hp || !to_hp) {
                            ctrl.send_str("550 Rename failed.\r\n");
                            continue;
                        }
                        pending_path1 = from_hp->string();
                        pending_path2 = to_hp->string();
                        fs_ok         = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileRename>(
                                erim::unified::FileTwoPathReq{
                                    pending_path1.c_str(),
                                    pending_path2.c_str(),
                                    &fs_ok,
                                    nullptr,
                                    1u
                                },
                                &on_rnto_done,
                                this
                            );
                        if (sent) return;
                        ctrl.send_str("550 Rename failed.\r\n");
                    }
                    else {
                        ctrl.send_str("502 Command not implemented.\r\n");
                    }
                }
                delete this;
            }
        };
    }  // namespace

    int run_ftp_server(
        const ServerConfig& cfg,
        const std::function<void(bool, const std::string&)>& on_ready
    ) {
        erim::net::NetGuard net_guard;

        std::shared_ptr<erim::tls::TlsServerContext> tls_ctx;
        if (cfg.use_ftps) {
            tls_ctx = std::make_shared<erim::tls::TlsServerContext>();
            std::string tls_err;
            if (!tls_ctx->initialize(tls_err)) {
                if (on_ready)
                    on_ready(false, "FTPS TLS init failed: " + tls_err);
                return 1;
            }
        }

        erim::net::SocketHandle listen_fd =
            erim::net::create_listen_socket(cfg.bind_host, cfg.port, 64);
        if (listen_fd == erim::net::kInvalidSocket) {
            if (on_ready) {
                on_ready(
                    false, "Failed to bind port " + std::to_string(cfg.port)
                );
            }
            return 1;
        }

        if (on_ready) on_ready(true, "");

        auto pasv_cursor = std::make_shared<std::atomic<uint32_t>>(0u);
        (void)erim::ftp_io::ensure_ftp_pool(2u);

        while (!erim::proc::is_stop_requested()) {
            std::string peer_ip;
            erim::net::SocketHandle cfd =
                erim::net::accept_with_timeout(listen_fd, 250, &peer_ip);
            if (cfd == erim::net::kInvalidSocket) continue;

            if (!erim::ftp_io::try_acquire_client_slot()) {
                static constexpr std::string_view kBusy =
                    "421 Too many concurrent connections.\r\n";
                (void)erim::net::send_all(cfd, kBusy.data(), kBusy.size());
                erim::net::close_socket(cfd);
                continue;
            }

            auto* sess = new (std::nothrow) FtpClientSession(
                cfd, std::move(peer_ip), cfg, tls_ctx, pasv_cursor
            );
            if (!sess) {
                erim::ftp_io::release_client_slot();
                erim::net::close_socket(cfd);
                continue;
            }
            if (!erim::ftp_io::dispatch_client_job(
                    &FtpClientSession::start_thunk, sess
                )) {
                delete sess;
            }
        }

        erim::net::close_socket(listen_fd);
        return 0;
    }
}  // namespace erim::server
