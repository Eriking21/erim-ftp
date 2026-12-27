#include "ftp_server.hpp"
#include "snapshot.hxx"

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
#include <fstream>
#include <memory>
#include <sstream>
#include <vector>
#include "snapshot.hpp"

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

        void handle_ftp_client(
            erim::net::SocketHandle cfd,
            const std::string& peer_ip,
            const ServerConfig& cfg,
            erim::tls::TlsServerContext* tls_ctx,
            std::shared_ptr<std::atomic<uint32_t>> pasv_cursor
        ) {
            const std::string_view proto = cfg.use_ftps ? "FTPS" : "FTP";
            erim::net::set_socket_timeout(cfd, 120000);
            Channel ctrl(cfd);

            SessionContext s{
                cfg,
                erim::vfs::ChrootVfs(cfg.root_dir, false),
                tls_ctx,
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
                0
            };
            auto& vfs = s.vfs;

            ctrl.send_str("220 erim-ftp C++23 Server Ready\r\n");

            std::string line;
            while (!erim::proc::is_stop_requested() && ctrl.read_line(line)) {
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
                    if (!cfg.use_ftps || !tls_ctx || !tls_ctx->is_ready()) {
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
                    if (!ctrl.upgrade_tls(*tls_ctx, tls_err)) {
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
                        ctrl.send_str("200 Protection level set to Clear.\r\n");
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
                    std::string target = vfs.normalize_virtual(s.cwd, arg);
                    auto st            = vfs.stat(target);
                    if (st && st->is_dir) {
                        s.cwd = target;
                        ctrl.send_str(
                            "250 Directory changed to " + s.cwd + ".\r\n"
                        );
                    }
                    else {
                        ctrl.send_str("550 Directory not found.\r\n");
                    }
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
                    if (std::sscanf(
                            arg.c_str(), "%d,%d,%d,%d,%d,%d", &h1, &h2, &h3,
                            &h4, &p1, &p2
                        )
                        == 6) {
                        s.close_pasv();
                        s.active_host =
                            std::to_string(h1) + "." + std::to_string(h2) + "."
                            + std::to_string(h3) + "." + std::to_string(h4);
                        s.active_port     = (uint16_t)((p1 << 8) | p2);
                        s.has_active_port = true;
                        ctrl.send_str("200 PORT command successful.\r\n");
                    }
                    else {
                        ctrl.send_str("501 Syntax error in PORT.\r\n");
                    }
                }
                else if (cmd == "LIST" || cmd == "NLST" || cmd == "MLSD") {
                    // Strip common flags like "-la" from LIST
                    std::string target_arg = arg;
                    if (!target_arg.empty() && target_arg.front() == '-') {
                        auto sp2   = target_arg.find(' ');
                        target_arg = (sp2 == std::string::npos)
                                         ? ""
                                         : target_arg.substr(sp2 + 1);
                    }
                    std::string target =
                        target_arg.empty()
                            ? s.cwd
                            : vfs.normalize_virtual(s.cwd, target_arg);

                    std::string err;
                    ctrl.send_str(
                        "150 Opening data connection for directory list.\r\n"
                    );
                    auto data_ch = s.open_data_channel(err);
                    if (!data_ch) {
                        ctrl.send_str("425 " + err + ".\r\n");
                        continue;
                    }

                    auto entries = vfs.list_dir(target);
                    std::string payload;
                    for (const auto& e : entries) {
                        if (cmd == "NLST") {
                            payload += e.name + "\r\n";
                        }
                        else if (cmd == "MLSD") {
                            payload +=
                                erim::vfs::ChrootVfs::format_mlsd_line(e);
                        }
                        else {
                            payload +=
                                erim::vfs::ChrootVfs::format_unix_ls_line(e);
                        }
                    }
                    data_ch->send_str(payload);
                    data_ch->close();
                    ctrl.send_str("226 Transfer complete.\r\n");
                }
                else if (cmd == "MLST") {
                    std::string target =
                        arg.empty() ? s.cwd : vfs.normalize_virtual(s.cwd, arg);
                    auto st = vfs.stat(target);
                    if (!st) {
                        ctrl.send_str("550 Not found.\r\n");
                    }
                    else {
                        ctrl.send_str(
                            "250-Listing " + target + "\r\n "
                            + erim::vfs::ChrootVfs::format_mlsd_line(*st)
                            + "250 End\r\n"
                        );
                    }
                }
                else if (cmd == "SIZE") {
                    std::string target = vfs.normalize_virtual(s.cwd, arg);
                    auto st            = vfs.stat(target);
                    if (st && !st->is_dir) {
                        ctrl.send_str(
                            "213 " + std::to_string(st->size) + "\r\n"
                        );
                    }
                    else {
                        ctrl.send_str("550 File not found.\r\n");
                    }
                }
                else if (cmd == "MDTM") {
                    std::string target = vfs.normalize_virtual(s.cwd, arg);
                    auto st            = vfs.stat(target);
                    if (st) {
                        ctrl.send_str(
                            "213 "
                            + erim::vfs::ChrootVfs::format_mdtm(st->mtime)
                            + "\r\n"
                        );
                    }
                    else {
                        ctrl.send_str("550 File not found.\r\n");
                    }
                }
                else if (cmd == "REST") {
                    try {
                        s.rest_offset = std::stoull(arg);
                        ctrl.send_str(
                            "350 Restarting at " + std::to_string(s.rest_offset)
                            + ".\r\n"
                        );
                    } catch (...) {
                        ctrl.send_str("501 Invalid REST offset.\r\n");
                    }
                }
                else if (cmd == "RETR") {
                    std::string target = vfs.normalize_virtual(s.cwd, arg);
                    auto hp            = vfs.resolve_host(target);
                    erim::snapshot::FsStat st{};
                    const std::string hp_s = hp ? hp->string() : std::string{};
                    if (!hp || !erim::snapshot::fs_stat(hp_s.c_str(), &st)
                        || !st.is_regular) {
                        ctrl.send_str("550 File not found.\r\n");
                        continue;
                    }
                    void* fin = erim::snapshot::fs_open(
                        hp_s.c_str(), erim::snapshot::kFsOpenRead
                    );
                    if (!fin) {
                        ctrl.send_str("550 Cannot open file.\r\n");
                        continue;
                    }
                    if (s.rest_offset > 0) {
                        erim::snapshot::fs_seek(
                            fin, (int64_t)s.rest_offset, SEEK_SET
                        );
                        s.rest_offset = 0;
                    }

                    ctrl.send_str(
                        "150 Opening binary mode data connection.\r\n"
                    );
                    std::string err;
                    auto data_ch = s.open_data_channel(err);
                    if (!data_ch) {
                        erim::snapshot::fs_close(fin);
                        ctrl.send_str("425 " + err + ".\r\n");
                        continue;
                    }

                    std::vector<char> buf(65536);
                    bool ok = true;
                    for (;;) {
                        const size_t got = erim::snapshot::fs_read(
                            fin, buf.data(), buf.size()
                        );
                        if (got == 0u) break;
                        if (!data_ch->send_all(buf.data(), got)) {
                            ok = false;
                            break;
                        }
                    }
                    erim::snapshot::fs_close(fin);
                    data_ch->close();
                    if (ok) {
                        erim::logs::append_event(
                            proto, cfg.port, peer_ip, "DOWNLOAD " + target
                        );
                    }
                    ctrl.send_str(
                        ok ? "226 Transfer complete.\r\n"
                           : "426 Transfer aborted.\r\n"
                    );
                }
                else if (cmd == "STOR" || cmd == "APPE") {
                    if (!vfs.can_write()) {
                        ctrl.send_str(
                            "550 Permission denied (read-only mode).\r\n"
                        );
                        continue;
                    }
                    std::string target = vfs.normalize_virtual(s.cwd, arg);
                    auto hp            = vfs.resolve_host(target);
                    if (!hp) {
                        ctrl.send_str("550 Invalid path.\r\n");
                        continue;
                    }
                    const std::string hp_s = hp->string();
                    const uint32_t mode =
                        (cmd == "APPE") ? erim::snapshot::kFsOpenAppend
                                        : erim::snapshot::kFsOpenWriteTrunc;
                    void* fout = erim::snapshot::fs_open(hp_s.c_str(), mode);
                    if (!fout) {
                        ctrl.send_str("550 Cannot open file for writing.\r\n");
                        continue;
                    }

                    ctrl.send_str("150 Ok to send data.\r\n");
                    std::string err;
                    auto data_ch = s.open_data_channel(err);
                    if (!data_ch) {
                        erim::snapshot::fs_close(fout);
                        ctrl.send_str("425 " + err + ".\r\n");
                        continue;
                    }

                    std::vector<char> buf(65536);
                    bool ok = true;
                    while (true) {
                        int64_t n = data_ch->recv_some(buf.data(), buf.size());
                        if (n == 0) break;
                        if (n < 0) {
                            ok = false;
                            break;
                        }
                        if (erim::snapshot::fs_write(
                                fout, buf.data(), (size_t)n
                            )
                            != (size_t)n) {
                            ok = false;
                            break;
                        }
                    }
                    erim::snapshot::fs_flush(fout);
                    erim::snapshot::fs_close(fout);
                    data_ch->close();
                    if (ok) {
                        erim::logs::append_event(
                            proto, cfg.port, peer_ip, "UPLOAD " + target
                        );
                    }
                    ctrl.send_str(
                        ok ? "226 Transfer complete.\r\n"
                           : "426 Transfer aborted.\r\n"
                    );
                }
                else if (cmd == "DELE") {
                    if (!vfs.can_write()) {
                        ctrl.send_str(
                            "550 Permission denied (read-only mode).\r\n"
                        );
                        continue;
                    }
                    auto hp =
                        vfs.resolve_host(vfs.normalize_virtual(s.cwd, arg));
                    erim::snapshot::FsStat st{};
                    const std::string hp_s = hp ? hp->string() : std::string{};
                    if (hp && erim::snapshot::fs_stat(hp_s.c_str(), &st)
                        && st.is_regular
                        && erim::snapshot::fs_remove(hp_s.c_str())) {
                        erim::logs::append_event(
                            proto, cfg.port, peer_ip, "DELETE " + arg
                        );
                        ctrl.send_str("250 File deleted.\r\n");
                    }
                    else {
                        ctrl.send_str("550 Could not delete file.\r\n");
                    }
                }
                else if (cmd == "MKD" || cmd == "XMKD") {
                    if (!vfs.can_write()) {
                        ctrl.send_str(
                            "550 Permission denied (read-only mode).\r\n"
                        );
                        continue;
                    }
                    std::string vt         = vfs.normalize_virtual(s.cwd, arg);
                    auto hp                = vfs.resolve_host(vt);
                    const std::string hp_s = hp ? hp->string() : std::string{};
                    if (hp && erim::snapshot::fs_mkdir(hp_s.c_str(), false)) {
                        ctrl.send_str("257 \"" + vt + "\" created.\r\n");
                    }
                    else {
                        ctrl.send_str("550 Could not create directory.\r\n");
                    }
                }
                else if (cmd == "RMD" || cmd == "XRMD") {
                    if (!vfs.can_write()) {
                        ctrl.send_str(
                            "550 Permission denied (read-only mode).\r\n"
                        );
                        continue;
                    }
                    std::string vt = vfs.normalize_virtual(s.cwd, arg);
                    auto hp        = vfs.resolve_host(vt);
                    erim::snapshot::FsStat st{};
                    const std::string hp_s = hp ? hp->string() : std::string{};
                    if (vt != "/" && hp
                        && erim::snapshot::fs_stat(hp_s.c_str(), &st)
                        && st.is_dir
                        && erim::snapshot::fs_remove(hp_s.c_str())) {
                        ctrl.send_str("250 Directory removed.\r\n");
                    }
                    else {
                        ctrl.send_str("550 Could not remove directory.\r\n");
                    }
                }
                else if (cmd == "RNFR") {
                    if (!vfs.can_write()) {
                        ctrl.send_str(
                            "550 Permission denied (read-only mode).\r\n"
                        );
                        continue;
                    }
                    std::string vt = vfs.normalize_virtual(s.cwd, arg);
                    if (vfs.stat(vt)) {
                        s.rename_from_vpath = vt;
                        ctrl.send_str("350 Ready for RNTO.\r\n");
                    }
                    else {
                        ctrl.send_str("550 Source not found.\r\n");
                    }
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
                    if (from_hp && to_hp
                        && erim::snapshot::fs_rename(
                            from_hp->string().c_str(), to_hp->string().c_str()
                        )) {
                        ctrl.send_str("250 Rename successful.\r\n");
                        continue;
                    }
                    ctrl.send_str("550 Rename failed.\r\n");
                }
                else {
                    ctrl.send_str("502 Command not implemented.\r\n");
                }
            }
        }
    }  // namespace

    int run_ftp_server(
        const ServerConfig& cfg,
        const std::function<void(bool, const std::string&)>& on_ready
    ) {
        erim::net::NetGuard net_guard;

        std::unique_ptr<erim::tls::TlsServerContext> tls_ctx;
        if (cfg.use_ftps) {
            tls_ctx = std::make_unique<erim::tls::TlsServerContext>();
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

        using CfgPtr = decltype(&cfg);
        using TlsPtr = decltype(tls_ctx.get());
        struct FtpClientJob {
            erim::net::SocketHandle cfd;
            std::string peer_ip;
            CfgPtr cfg;
            TlsPtr tls_ptr;
            std::shared_ptr<std::atomic<uint32_t>> pasv_cursor;
            erim::pool::Ticket::Routine<3, 1, 0> run_routine{};

            static erim::pool::jump<0> run_thunk(void* ctx) noexcept {
                auto* job = (FtpClientJob*)ctx;
                handle_ftp_client(
                    job->cfd, job->peer_ip, *job->cfg, job->tls_ptr,
                    job->pasv_cursor
                );
                delete job;
                return erim::pool::jump<0>::Success;
            }
        };

        erim::snapshot::register_device_service();
        while (!erim::proc::is_stop_requested()) {
            std::string peer_ip;
            erim::net::SocketHandle cfd =
                erim::net::accept_with_timeout(listen_fd, 250, &peer_ip);
            if (cfd == erim::net::kInvalidSocket) continue;

            auto* job = new (std::nothrow)
                FtpClientJob{cfd,           std::move(peer_ip), &cfg,
                             tls_ctx.get(), pasv_cursor,        {}};
            if (!job) {
                erim::net::close_socket(cfd);
                continue;
            }
            erim::pool::pool(erim::pool::PoolNumber::COMMUNICATION_MANAGERS)
                .add_threads(1u);
            job->run_routine[0]           = erim::pool::Ticket{};
            job->run_routine[0].value.ptr = (void*)job;
            job->run_routine[1]           = erim::pool::Ticket{
                          .head = erim::pool::Ticket::Head::make(
                    erim::pool::ServiceId::DeviceCall, 0u,
                    erim::pool::PoolNumber::COMMUNICATION_MANAGERS
                ),
                          .idx   = 1u,
                          .value = {.ptr = (void*)&FtpClientJob::run_thunk}
            };
            job->run_routine[2] = erim::pool::Ticket{};
            job->run_routine.store(
                erim::pool::PoolNumber::COMMUNICATION_MANAGERS
            );
        }

        erim::net::close_socket(listen_fd);
        return 0;
    }
}
