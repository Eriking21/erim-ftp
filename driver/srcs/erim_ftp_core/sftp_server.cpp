#include "sftp_server.hpp"
#include "ftp_ticket_io.hpp"

#include "activity_log.hpp"
#include "erim_crypto/crypto.hpp"
#include "net_socket.hpp"
#include "process_mgr.hpp"
#include "vfs.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace erim::server
{
    namespace
    {
        inline std::string path_to_utf8(const std::filesystem::path& p) {
            auto u8 = p.u8string();
            return std::string((const char*)u8.data(), u8.size());
        }

        // SSH Message Numbers (RFC 4253 / 4252 / 4254)
        constexpr uint8_t SSH_MSG_DISCONNECT                = 1;
        constexpr uint8_t SSH_MSG_IGNORE                    = 2;
        constexpr uint8_t SSH_MSG_UNIMPLEMENTED             = 3;
        constexpr uint8_t SSH_MSG_DEBUG                     = 4;
        constexpr uint8_t SSH_MSG_SERVICE_REQUEST           = 5;
        constexpr uint8_t SSH_MSG_SERVICE_ACCEPT            = 6;
        constexpr uint8_t SSH_MSG_EXT_INFO                  = 7;
        constexpr uint8_t SSH_MSG_KEXINIT                   = 20;
        constexpr uint8_t SSH_MSG_NEWKEYS                   = 21;
        constexpr uint8_t SSH_MSG_KEX_ECDH_INIT             = 30;
        constexpr uint8_t SSH_MSG_KEX_ECDH_REPLY            = 31;
        constexpr uint8_t SSH_MSG_USERAUTH_REQUEST          = 50;
        constexpr uint8_t SSH_MSG_USERAUTH_FAILURE          = 51;
        constexpr uint8_t SSH_MSG_USERAUTH_SUCCESS          = 52;
        constexpr uint8_t SSH_MSG_USERAUTH_PK_OK            = 60;
        constexpr uint8_t SSH_MSG_GLOBAL_REQUEST            = 80;
        constexpr uint8_t SSH_MSG_REQUEST_FAILURE           = 82;
        constexpr uint8_t SSH_MSG_CHANNEL_OPEN              = 90;
        constexpr uint8_t SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 91;
        constexpr uint8_t SSH_MSG_CHANNEL_WINDOW_ADJUST     = 93;
        constexpr uint8_t SSH_MSG_CHANNEL_DATA              = 94;
        constexpr uint8_t SSH_MSG_CHANNEL_EOF               = 96;
        constexpr uint8_t SSH_MSG_CHANNEL_CLOSE             = 97;
        constexpr uint8_t SSH_MSG_CHANNEL_REQUEST           = 98;
        constexpr uint8_t SSH_MSG_CHANNEL_SUCCESS           = 99;
        constexpr uint8_t SSH_MSG_CHANNEL_FAILURE           = 100;

        // SFTP v3 Packet Types
        constexpr uint8_t SSH_FXP_INIT     = 1;
        constexpr uint8_t SSH_FXP_VERSION  = 2;
        constexpr uint8_t SSH_FXP_OPEN     = 3;
        constexpr uint8_t SSH_FXP_CLOSE    = 4;
        constexpr uint8_t SSH_FXP_READ     = 5;
        constexpr uint8_t SSH_FXP_WRITE    = 6;
        constexpr uint8_t SSH_FXP_LSTAT    = 7;
        constexpr uint8_t SSH_FXP_FSTAT    = 8;
        constexpr uint8_t SSH_FXP_SETSTAT  = 9;
        constexpr uint8_t SSH_FXP_FSETSTAT = 10;
        constexpr uint8_t SSH_FXP_OPENDIR  = 11;
        constexpr uint8_t SSH_FXP_READDIR  = 12;
        constexpr uint8_t SSH_FXP_REMOVE   = 13;
        constexpr uint8_t SSH_FXP_MKDIR    = 14;
        constexpr uint8_t SSH_FXP_RMDIR    = 15;
        constexpr uint8_t SSH_FXP_REALPATH = 16;
        constexpr uint8_t SSH_FXP_STAT     = 17;
        constexpr uint8_t SSH_FXP_RENAME   = 18;
        constexpr uint8_t SSH_FXP_STATUS   = 101;
        constexpr uint8_t SSH_FXP_HANDLE   = 102;
        constexpr uint8_t SSH_FXP_DATA     = 103;
        constexpr uint8_t SSH_FXP_NAME     = 104;
        constexpr uint8_t SSH_FXP_ATTRS    = 105;

        // SFTP Status Codes
        constexpr uint32_t SSH_FX_OK                = 0;
        constexpr uint32_t SSH_FX_EOF               = 1;
        constexpr uint32_t SSH_FX_NO_SUCH_FILE      = 2;
        constexpr uint32_t SSH_FX_PERMISSION_DENIED = 3;
        constexpr uint32_t SSH_FX_FAILURE           = 4;
        constexpr uint32_t SSH_FX_OP_UNSUPPORTED    = 8;

        // SFTP Open Flags
        [[maybe_unused]] constexpr uint32_t SSH_FXF_READ = 0x00000001u;
        constexpr uint32_t SSH_FXF_WRITE                 = 0x00000002u;
        constexpr uint32_t SSH_FXF_APPEND                = 0x00000004u;
        constexpr uint32_t SSH_FXF_CREAT                 = 0x00000008u;
        constexpr uint32_t SSH_FXF_TRUNC                 = 0x00000010u;
        constexpr uint32_t SSH_FXF_EXCL                  = 0x00000020u;

        // SFTP Attr Flags
        constexpr uint32_t SSH_FILEXFER_ATTR_SIZE        = 0x00000001u;
        constexpr uint32_t SSH_FILEXFER_ATTR_PERMISSIONS = 0x00000004u;
        constexpr uint32_t SSH_FILEXFER_ATTR_ACMODTIME   = 0x00000008u;

        class ByteWriter {
           public:
            void put_u8(uint8_t v) { m_buf.push_back(v); }
            void put_u32(uint32_t v) {
                m_buf.push_back((uint8_t)((v >> 24) & 0xFFu));
                m_buf.push_back((uint8_t)((v >> 16) & 0xFFu));
                m_buf.push_back((uint8_t)((v >> 8) & 0xFFu));
                m_buf.push_back((uint8_t)(v & 0xFFu));
            }
            void put_u64(uint64_t v) {
                put_u32((uint32_t)((v >> 32) & 0xFFFFFFFFu));
                put_u32((uint32_t)(v & 0xFFFFFFFFu));
            }
            void put_raw(const void* data, size_t len) {
                const auto* p = (const uint8_t*)(data);
                m_buf.insert(m_buf.end(), p, p + len);
            }
            void put_str(std::string_view s) {
                put_u32((uint32_t)(s.size()));
                put_raw(s.data(), s.size());
            }
            void put_bytes(std::span<const uint8_t> b) {
                put_u32((uint32_t)(b.size()));
                put_raw(b.data(), b.size());
            }
            void put_mpint(std::span<const uint8_t> be_unsigned) {
                size_t i = 0;
                while (i < be_unsigned.size() && be_unsigned[i] == 0) ++i;
                if (i == be_unsigned.size()) {
                    put_u32(0);
                    return;
                }
                bool need_zero = (be_unsigned[i] & 0x80u) != 0;
                size_t len = (be_unsigned.size() - i) + (need_zero ? 1u : 0u);
                put_u32((uint32_t)(len));
                if (need_zero) put_u8(0);
                put_raw(be_unsigned.data() + i, be_unsigned.size() - i);
            }
            void put_attrs(const erim::vfs::VfsEntry& e) {
                put_u32(
                    SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS
                    | SSH_FILEXFER_ATTR_ACMODTIME
                );
                put_u64(e.size);
                put_u32(e.is_dir ? 0040755u : 0100644u);
                uint32_t ts = (uint32_t)(e.mtime > 0 ? e.mtime : 0);
                put_u32(ts);
                put_u32(ts);
            }

            [[nodiscard]] const std::vector<uint8_t>& data() const noexcept {
                return m_buf;
            }

            void wipe() noexcept {
                if (!m_buf.empty()) {
                    erim::crypto::secure_wipe(m_buf.data(), m_buf.size());
                    m_buf.clear();
                }
            }

           private:
            std::vector<uint8_t> m_buf;
        };

        class ByteReader {
           public:
            ByteReader(const uint8_t* data, size_t len)
                : m_data(data), m_len(len) {}

            bool get_u8(uint8_t& out) {
                if (m_pos + 1 > m_len) return false;
                out = m_data[m_pos++];
                return true;
            }
            bool get_u32(uint32_t& out) {
                if (m_pos + 4 > m_len) return false;
                out = ((uint32_t)(m_data[m_pos]) << 24)
                      | ((uint32_t)(m_data[m_pos + 1]) << 16)
                      | ((uint32_t)(m_data[m_pos + 2]) << 8)
                      | (uint32_t)(m_data[m_pos + 3]);
                m_pos += 4;
                return true;
            }
            bool get_u64(uint64_t& out) {
                uint32_t hi = 0, lo = 0;
                if (!get_u32(hi) || !get_u32(lo)) return false;
                out = ((uint64_t)(hi) << 32) | (uint64_t)(lo);
                return true;
            }
            bool get_str(std::string& out) {
                uint32_t n = 0;
                if (!get_u32(n) || m_pos + n > m_len) return false;
                out.assign((const char*)(m_data + m_pos), n);
                m_pos += n;
                return true;
            }
            bool get_bytes(std::vector<uint8_t>& out) {
                uint32_t n = 0;
                if (!get_u32(n) || m_pos + n > m_len) return false;
                out.assign(m_data + m_pos, m_data + m_pos + n);
                m_pos += n;
                return true;
            }
            bool skip(size_t n) {
                if (m_pos + n > m_len) return false;
                m_pos += n;
                return true;
            }

           private:
            const uint8_t* m_data;
            size_t m_len;
            size_t m_pos{0};
        };

        struct HostKeyPair {
            erim::crypto::Key32 seed{};
            erim::crypto::Key32 pub{};
        };

        HostKeyPair make_host_key_from_seed(const uint8_t* seed_32) {
            HostKeyPair kp{};
            if (seed_32) {
                std::memcpy(kp.seed.data(), seed_32, 32u);
                kp.pub = erim::crypto::ed25519_public_key(kp.seed);
                return kp;
            }
            erim::crypto::random_bytes(kp.seed.data(), 32);
            kp.pub = erim::crypto::ed25519_public_key(kp.seed);

            const std::string key_path =
                (erim::proc::get_state_directory() / "host_ed25519.seed")
                    .string();
            erim::ftp_io::file_write_atomic_async(
                key_path,
                std::string((const char*)kp.seed.data(), kp.seed.size())
            );
            return kp;
        }

        std::vector<uint8_t> base64_decode(std::string_view in) {
            static constexpr int8_t kDec[128] = {
                -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
                52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
                -1, 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14,
                15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
                -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
                41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1
            };
            std::vector<uint8_t> out;
            uint32_t val = 0;
            int bits     = -8;
            for (unsigned char c : in) {
                if (c == '=') break;
                if (c >= 128 || kDec[c] < 0) continue;
                val = (val << 6) | (uint32_t)(kDec[c]);
                bits += 6;
                if (bits >= 0) {
                    out.push_back((uint8_t)((val >> bits) & 0xFFu));
                    bits -= 8;
                }
            }
            return out;
        }

        std::vector<std::string> authorized_keys_paths() {
            std::vector<std::string> paths;
            paths.push_back(
                (erim::proc::get_state_directory() / "authorized_keys").string()
            );
            std::string home = erim::proc::get_env_var("USERPROFILE");
            if (home.empty()) home = erim::proc::get_env_var("HOME");
            if (!home.empty()) {
                paths.push_back(
                    (std::filesystem::path(home) / ".ssh" / "authorized_keys")
                        .string()
                );
            }
            return paths;
        }

        void parse_authorized_ed25519_buffer(
            std::string_view sv, std::vector<erim::crypto::Key32>& keys
        ) {
            size_t pos = 0u;
            while (pos < sv.size()) {
                size_t nl = sv.find('\n', pos);
                if (nl == std::string_view::npos) nl = sv.size();
                std::string line(sv.substr(pos, nl - pos));
                pos = nl + 1u;
                if (line.empty() || line[0] == '#') continue;
                size_t sp1 = line.find(' ');
                if (sp1 == std::string::npos) continue;
                std::string_view type(line.data(), sp1);
                if (type != "ssh-ed25519") continue;
                size_t start = line.find_first_not_of(' ', sp1);
                if (start == std::string::npos) continue;
                size_t end = line.find_first_of(" \r\n\t", start);
                std::string_view b64 =
                    (end == std::string::npos)
                        ? std::string_view(line).substr(start)
                        : std::string_view(line).substr(start, end - start);
                auto blob = base64_decode(b64);
                ByteReader br(blob.data(), blob.size());
                std::string ktype;
                std::vector<uint8_t> kbytes;
                if (br.get_str(ktype) && ktype == "ssh-ed25519"
                    && br.get_bytes(kbytes) && kbytes.size() == 32) {
                    erim::crypto::Key32 k{};
                    std::memcpy(k.data(), kbytes.data(), 32);
                    keys.push_back(k);
                }
            }
        }

        bool is_key_authorized(
            const std::vector<erim::crypto::Key32>& auth_keys,
            const erim::crypto::Key32& pub
        ) noexcept {
            for (const auto& k : auth_keys) {
                if (erim::crypto::constant_time_eq(k, pub)) return true;
            }
            return false;
        }

        bool resolve_pubkey_permission(
            const std::vector<erim::auth::UserRule>& rules,
            std::string_view user,
            bool& allow_write_out
        ) {
            for (const auto& r : rules) {
                if (r.is_exact_user()
                    && erim::crypto::constant_time_eq(r.username, user)) {
                    allow_write_out = r.allow_write;
                    return true;
                }
            }
            for (const auto& r : rules) {
                if (r.is_anonymous()) {
                    allow_write_out = r.allow_write;
                    return true;
                }
            }
            return false;
        }

        class SshTransport final {
           public:
            explicit SshTransport(erim::net::SocketHandle fd) : m_fd(fd) {}
            ~SshTransport() noexcept {
                m_cipher_c2s.wipe();
                m_cipher_s2c.wipe();
                erim::crypto::secure_wipe(m_mac_c2s.data(), m_mac_c2s.size());
                erim::crypto::secure_wipe(m_mac_s2c.data(), m_mac_s2c.size());
            }

            bool send_packet(std::span<const uint8_t> payload) {
                size_t block_size = m_enc_s2c ? 16u : 8u;
                size_t base_len   = 4 + 1 + payload.size();
                size_t pad_len    = block_size - (base_len % block_size);
                if (pad_len < 4) pad_len += block_size;

                uint32_t pkt_len = (uint32_t)(1 + payload.size() + pad_len);
                std::vector<uint8_t> pkt(4 + pkt_len);
                pkt[0] = (uint8_t)((pkt_len >> 24) & 0xFFu);
                pkt[1] = (uint8_t)((pkt_len >> 16) & 0xFFu);
                pkt[2] = (uint8_t)((pkt_len >> 8) & 0xFFu);
                pkt[3] = (uint8_t)(pkt_len & 0xFFu);
                pkt[4] = (uint8_t)(pad_len);
                if (!payload.empty()) {
                    std::memcpy(pkt.data() + 5, payload.data(), payload.size());
                }
                erim::crypto::random_bytes(
                    pkt.data() + 5 + payload.size(), pad_len
                );

                std::vector<uint8_t> mac_bytes;
                if (m_enc_s2c) {
                    ByteWriter mac_in;
                    mac_in.put_u32(m_seq_s2c);
                    mac_in.put_raw(pkt.data(), pkt.size());
                    auto mac =
                        erim::crypto::hmac_sha256(m_mac_s2c, mac_in.data());
                    mac_bytes.assign(mac.begin(), mac.end());
                    m_cipher_s2c.process(pkt.data(), pkt.size());
                }

                ++m_seq_s2c;
                if (!erim::net::send_all(m_fd, pkt.data(), pkt.size()))
                    return false;
                if (!mac_bytes.empty()) {
                    if (!erim::net::send_all(
                            m_fd, mac_bytes.data(), mac_bytes.size()
                        )) {
                        return false;
                    }
                }
                return true;
            }

            bool recv_packet(std::vector<uint8_t>& payload_out) {
                uint8_t hdr[4];
                if (!erim::net::recv_exact(m_fd, hdr, 4)) return false;
                if (m_enc_c2s) {
                    m_cipher_c2s.process(hdr, 4);
                }
                uint32_t pkt_len =
                    ((uint32_t)(hdr[0]) << 24) | ((uint32_t)(hdr[1]) << 16)
                    | ((uint32_t)(hdr[2]) << 8) | (uint32_t)(hdr[3]);
                if (pkt_len < 2 || pkt_len > 350000u) return false;

                std::vector<uint8_t> body(pkt_len);
                if (!erim::net::recv_exact(m_fd, body.data(), pkt_len))
                    return false;
                if (m_enc_c2s) {
                    m_cipher_c2s.process(body.data(), pkt_len);
                }

                if (m_enc_c2s) {
                    uint8_t recv_mac[32];
                    if (!erim::net::recv_exact(m_fd, recv_mac, 32))
                        return false;

                    ByteWriter mac_in;
                    mac_in.put_u32(m_seq_c2s);
                    mac_in.put_raw(hdr, 4);
                    mac_in.put_raw(body.data(), body.size());
                    auto calc_mac =
                        erim::crypto::hmac_sha256(m_mac_c2s, mac_in.data());
                    if (!erim::crypto::constant_time_eq(calc_mac, recv_mac)) {
                        return false;
                    }
                }

                ++m_seq_c2s;
                uint8_t pad_len = body[0];
                if ((size_t)(pad_len) + 1u > body.size()) return false;
                size_t pay_len = body.size() - 1u - pad_len;
                payload_out.assign(
                    body.begin() + 1, body.begin() + 1 + (ptrdiff_t)(pay_len)
                );
                return true;
            }

            void enable_s2c(
                const erim::crypto::Key32& key,
                const erim::crypto::Iv16& iv,
                const erim::crypto::Key32& mac_key
            ) {
                m_cipher_s2c.init(key, iv);
                m_mac_s2c = mac_key;
                m_enc_s2c = true;
            }

            void enable_c2s(
                const erim::crypto::Key32& key,
                const erim::crypto::Iv16& iv,
                const erim::crypto::Key32& mac_key
            ) {
                m_cipher_c2s.init(key, iv);
                m_mac_c2s = mac_key;
                m_enc_c2s = true;
            }

           private:
            erim::net::SocketHandle m_fd;
            uint32_t m_seq_c2s{0};
            uint32_t m_seq_s2c{0};
            bool m_enc_c2s{false};
            bool m_enc_s2c{false};
            erim::crypto::Aes256Ctr m_cipher_c2s;
            erim::crypto::Aes256Ctr m_cipher_s2c;
            erim::crypto::Key32 m_mac_c2s{};
            erim::crypto::Key32 m_mac_s2c{};
        };

        std::vector<uint8_t> derive_ssh_key(
            std::span<const uint8_t> mpint_k,
            const erim::crypto::Hash256& h,
            char letter,
            const erim::crypto::Hash256& session_id,
            size_t needed_len
        ) {
            ByteWriter w1;
            w1.put_raw(mpint_k.data(), mpint_k.size());
            w1.put_raw(h.data(), h.size());
            w1.put_u8((uint8_t)(letter));
            w1.put_raw(session_id.data(), session_id.size());
            auto k = erim::crypto::sha256(w1.data());

            std::vector<uint8_t> out(k.begin(), k.end());
            while (out.size() < needed_len) {
                ByteWriter wn;
                wn.put_raw(mpint_k.data(), mpint_k.size());
                wn.put_raw(h.data(), h.size());
                wn.put_raw(out.data(), out.size());
                auto kn = erim::crypto::sha256(wn.data());
                out.insert(out.end(), kn.begin(), kn.end());
            }
            out.resize(needed_len);
            return out;
        }

        struct OpenHandle {
            bool is_dir{false};
            std::string vpath;
            std::vector<erim::vfs::VfsEntry> dir_entries;
            size_t dir_index{0};
            struct FsCloser {
                void operator()(void* h) const noexcept {
                    erim::ftp_io::file_close_async(h);
                }
            };
            std::unique_ptr<void, FsCloser> file;
        };

        // Pure-Ticket Async Continuation SSH + SFTP v3 Client Session
        // Zero waiting on FILE_POOL; chains ServiceId::File -> ftp_pool callback.
        struct SftpClientSession {
            erim::net::SocketHandle cfd;
            std::string peer_ip;
            ServerConfig cfg;
            HostKeyPair host_key;
            SshTransport ssh;
            erim::vfs::ChrootVfs vfs;

            // Preloaded authorized_keys state
            std::vector<std::string> auth_paths;
            size_t auth_path_idx{0u};
            uint8_t* auth_raw{nullptr};
            size_t auth_raw_len{0u};
            int32_t auth_ok{0};
            std::vector<erim::crypto::Key32> authorized_keys;

            // SSH session state
            erim::crypto::Hash256 exchange_h{};
            bool authed{false};
            bool channel_open{false};
            bool sftp_active{false};
            bool has_wildcard_pass{false};
            uint32_t client_chan_id{0u};
            uint32_t rx_consumed{0u};

            // SFTP state
            std::vector<uint8_t> m_rx;
            uint64_t m_next_handle{0u};
            std::unordered_map<std::string, OpenHandle> m_handles;

            // Pending async SFTP operation state
            uint32_t pending_req_id{0u};
            uint32_t pending_pflags{0u};
            bool pending_wants_write{false};
            std::string pending_norm;
            std::string pending_path1;
            std::string pending_path2;
            const char* pending_fail_msg{"Operation failed"};
            erim::unified::FsStat fs_stat{};
            int32_t fs_ok{0};
            void* fs_handle{nullptr};
            size_t fs_io_bytes{0u};
            std::vector<char> fs_read_buf;
            std::vector<uint8_t> fs_write_buf;

            SftpClientSession(
                erim::net::SocketHandle fd,
                std::string pip,
                ServerConfig c,
                HostKeyPair hk
            )
                : cfd(fd),
                  peer_ip(std::move(pip)),
                  cfg(std::move(c)),
                  host_key(hk),
                  ssh(fd),
                  vfs(cfg.root_dir, false) {
                for (const auto& rule : cfg.users) {
                    if (rule.is_wildcard_pass()) {
                        has_wildcard_pass = true;
                        break;
                    }
                }
            }

            ~SftpClientSession() {
                m_handles.clear();
                erim::crypto::secure_wipe(
                    host_key.seed.data(), host_key.seed.size()
                );
                if (cfd != erim::net::kInvalidSocket) {
                    erim::net::close_socket(cfd);
                    cfd = erim::net::kInvalidSocket;
                }
                erim::ftp_io::release_client_slot();
            }

            static std::vector<uint8_t>
            make_status(uint32_t id, uint32_t code, std::string_view msg) {
                ByteWriter w;
                w.put_u8(SSH_FXP_STATUS);
                w.put_u32(id);
                w.put_u32(code);
                w.put_str(msg);
                w.put_str("en");
                return w.data();
            }

            static constexpr size_t kMaxOpenHandles = 64u;

            std::string alloc_handle(OpenHandle&& h) {
                if (m_handles.size() >= kMaxOpenHandles) return {};
                std::string key = "h" + std::to_string(++m_next_handle);
                m_handles.emplace(key, std::move(h));
                return key;
            }

            bool send_channel_data(std::span<const uint8_t> data) {
                size_t off = 0u;
                while (off < data.size()) {
                    size_t chunk = std::min<size_t>(32000u, data.size() - off);
                    ByteWriter cw;
                    cw.put_u8(SSH_MSG_CHANNEL_DATA);
                    cw.put_u32(client_chan_id);
                    cw.put_u32((uint32_t)(chunk));
                    cw.put_raw(data.data() + off, chunk);
                    if (!ssh.send_packet(cw.data())) return false;
                    off += chunk;
                }
                return true;
            }

            bool send_sftp_response(std::span<const uint8_t> resp) {
                if (resp.empty()) return true;
                ByteWriter framed;
                framed.put_u32((uint32_t)(resp.size()));
                framed.put_raw(resp.data(), resp.size());
                return send_channel_data(framed.data());
            }

            // ── Startup: Async preload of authorized_keys ───────────────────
            static void start_thunk(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                erim::net::set_socket_timeout(self->cfd, 120000);
                self->auth_paths    = authorized_keys_paths();
                self->auth_path_idx = 0u;
                self->load_next_auth_file();
            }

            void load_next_auth_file() noexcept {
                if (auth_path_idx >= auth_paths.size()) {
                    run_handshake_and_loop();
                    return;
                }
                auth_raw     = nullptr;
                auth_raw_len = 0u;
                auth_ok      = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileReadAll>(
                        erim::unified::FileReadAllReq{
                            auth_paths[auth_path_idx].c_str(),
                            &auth_raw,
                            &auth_raw_len,
                            &auth_ok,
                            nullptr
                        },
                        &on_auth_key_read,
                        this
                    );
                if (!sent) {
                    run_handshake_and_loop();
                }
            }

            static void on_auth_key_read(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (self->auth_ok != 0 && self->auth_raw
                    && self->auth_raw_len > 0u) {
                    parse_authorized_ed25519_buffer(
                        std::string_view(
                            (const char*)self->auth_raw, self->auth_raw_len
                        ),
                        self->authorized_keys
                    );
                }
                if (self->auth_raw) {
                    erim::unified::fs_free_buf(self->auth_raw);
                    self->auth_raw = nullptr;
                }
                ++self->auth_path_idx;
                self->load_next_auth_file();
            }

            // ── SSHv2 Handshake & Key Exchange ──────────────────────────────
            void run_handshake_and_loop() noexcept {
                const std::string server_ver = "SSH-2.0-erim_ftp_1.0";
                std::string banner           = server_ver + "\r\n";
                if (!erim::net::send_all(cfd, banner.data(), banner.size())) {
                    delete this;
                    return;
                }

                std::string client_ver;
                try {
                    client_ver.reserve(256u);
                    while (true) {
                        client_ver.clear();
                        char ch = 0;
                        while (client_ver.size() < 256) {
                            int64_t n = erim::net::recv_some(cfd, &ch, 1);
                            if (n <= 0) {
                                delete this;
                                return;
                            }
                            if (ch == '\n') break;
                            if (ch != '\r') client_ver.push_back(ch);
                        }
                        if (client_ver.rfind("SSH-2.0-", 0) == 0) break;
                    }
                } catch (...) {
                    delete this;
                    return;
                }

                ByteWriter kex_s;
                kex_s.put_u8(SSH_MSG_KEXINIT);
                uint8_t cookie[16];
                erim::crypto::random_bytes(cookie, sizeof(cookie));
                kex_s.put_raw(cookie, sizeof(cookie));
                kex_s.put_str("curve25519-sha256,curve25519-sha256@libssh.org");
                kex_s.put_str("ssh-ed25519");
                kex_s.put_str("aes256-ctr");
                kex_s.put_str("aes256-ctr");
                kex_s.put_str("hmac-sha2-256");
                kex_s.put_str("hmac-sha2-256");
                kex_s.put_str("none");
                kex_s.put_str("none");
                kex_s.put_str("");
                kex_s.put_str("");
                kex_s.put_u8(0);
                kex_s.put_u32(0);

                if (!ssh.send_packet(kex_s.data())) {
                    delete this;
                    return;
                }

                std::vector<uint8_t> kex_c;
                while (true) {
                    if (!ssh.recv_packet(kex_c)) {
                        delete this;
                        return;
                    }
                    if (!kex_c.empty() && kex_c[0] == SSH_MSG_KEXINIT) break;
                }

                std::vector<uint8_t> pkt;
                while (true) {
                    if (!ssh.recv_packet(pkt)) {
                        delete this;
                        return;
                    }
                    if (!pkt.empty() && pkt[0] == SSH_MSG_KEX_ECDH_INIT) break;
                }

                ByteReader r_kex(pkt.data() + 1, pkt.size() - 1);
                std::vector<uint8_t> q_c_vec;
                if (!r_kex.get_bytes(q_c_vec) || q_c_vec.size() != 32) {
                    delete this;
                    return;
                }

                erim::crypto::Key32 q_c{};
                std::memcpy(q_c.data(), q_c_vec.data(), 32);

                erim::crypto::Key32 e_priv{};
                erim::crypto::random_bytes(e_priv.data(), 32);
                erim::crypto::Key32 q_s = erim::crypto::x25519_public_key(e_priv);
                erim::crypto::Key32 shared_k =
                    erim::crypto::x25519_scalarmult(e_priv, q_c);
                erim::crypto::secure_wipe(e_priv.data(), e_priv.size());

                uint8_t non_zero = 0;
                for (uint8_t b : shared_k) non_zero |= b;
                if (non_zero == 0) {
                    erim::crypto::secure_wipe(shared_k.data(), shared_k.size());
                    delete this;
                    return;
                }

                ByteWriter k_s;
                k_s.put_str("ssh-ed25519");
                k_s.put_bytes(host_key.pub);

                ByteWriter mpint_k;
                mpint_k.put_mpint(shared_k);
                erim::crypto::secure_wipe(shared_k.data(), shared_k.size());

                ByteWriter h_in;
                h_in.put_str(client_ver);
                h_in.put_str(server_ver);
                h_in.put_bytes(kex_c);
                h_in.put_bytes(kex_s.data());
                h_in.put_bytes(k_s.data());
                h_in.put_bytes(q_c);
                h_in.put_bytes(q_s);
                h_in.put_raw(mpint_k.data().data(), mpint_k.data().size());

                exchange_h = erim::crypto::sha256(h_in.data());
                erim::crypto::Sig64 raw_sig = erim::crypto::ed25519_sign(
                    host_key.seed, host_key.pub, exchange_h
                );

                ByteWriter sig_blob;
                sig_blob.put_str("ssh-ed25519");
                sig_blob.put_bytes(raw_sig);

                ByteWriter reply;
                reply.put_u8(SSH_MSG_KEX_ECDH_REPLY);
                reply.put_bytes(k_s.data());
                reply.put_bytes(q_s);
                reply.put_bytes(sig_blob.data());
                if (!ssh.send_packet(reply.data())) {
                    delete this;
                    return;
                }

                uint8_t newkeys_msg[1] = {SSH_MSG_NEWKEYS};
                if (!ssh.send_packet(newkeys_msg)) {
                    delete this;
                    return;
                }

                auto iv_c2s_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'A', exchange_h, 16
                );
                auto iv_s2c_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'B', exchange_h, 16
                );
                auto key_c2s_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'C', exchange_h, 32
                );
                auto key_s2c_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'D', exchange_h, 32
                );
                auto mac_c2s_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'E', exchange_h, 32
                );
                auto mac_s2c_v = derive_ssh_key(
                    mpint_k.data(), exchange_h, 'F', exchange_h, 32
                );

                erim::crypto::Iv16 iv_c2s{}, iv_s2c{};
                erim::crypto::Key32 key_c2s{}, key_s2c{}, mac_c2s{}, mac_s2c{};
                std::memcpy(iv_c2s.data(), iv_c2s_v.data(), 16);
                std::memcpy(iv_s2c.data(), iv_s2c_v.data(), 16);
                std::memcpy(key_c2s.data(), key_c2s_v.data(), 32);
                std::memcpy(key_s2c.data(), key_s2c_v.data(), 32);
                std::memcpy(mac_c2s.data(), mac_c2s_v.data(), 32);
                std::memcpy(mac_s2c.data(), mac_s2c_v.data(), 32);

                auto wipe_kex_material = [&]() noexcept {
                    mpint_k.wipe();
                    erim::crypto::secure_wipe(iv_c2s_v.data(), iv_c2s_v.size());
                    erim::crypto::secure_wipe(iv_s2c_v.data(), iv_s2c_v.size());
                    erim::crypto::secure_wipe(key_c2s_v.data(), key_c2s_v.size());
                    erim::crypto::secure_wipe(key_s2c_v.data(), key_s2c_v.size());
                    erim::crypto::secure_wipe(mac_c2s_v.data(), mac_c2s_v.size());
                    erim::crypto::secure_wipe(mac_s2c_v.data(), mac_s2c_v.size());
                    erim::crypto::secure_wipe(iv_c2s.data(), iv_c2s.size());
                    erim::crypto::secure_wipe(iv_s2c.data(), iv_s2c.size());
                    erim::crypto::secure_wipe(key_c2s.data(), key_c2s.size());
                    erim::crypto::secure_wipe(key_s2c.data(), key_s2c.size());
                    erim::crypto::secure_wipe(mac_c2s.data(), mac_c2s.size());
                    erim::crypto::secure_wipe(mac_s2c.data(), mac_s2c.size());
                };

                ssh.enable_s2c(key_s2c, iv_s2c, mac_s2c);

                while (true) {
                    if (!ssh.recv_packet(pkt)) {
                        wipe_kex_material();
                        delete this;
                        return;
                    }
                    if (!pkt.empty() && pkt[0] == SSH_MSG_NEWKEYS) break;
                }
                ssh.enable_c2s(key_c2s, iv_c2s, mac_c2s);
                wipe_kex_material();

                resume_ssh_loop();
            }

            // ── SFTP Async Continuations ────────────────────────────────────
            void finish_sftp_op(std::span<const uint8_t> resp) noexcept {
                if (!send_sftp_response(resp)) {
                    delete this;
                    return;
                }
                const bool cont_ssh = process_sftp_rx();
                if (cont_ssh) {
                    resume_ssh_loop();
                }
            }

            static void on_realpath_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (SftpClientSession*)raw;
                erim::vfs::VfsEntry e = st.value_or(
                    erim::vfs::VfsEntry{self->pending_norm, true, 0, 0}
                );
                ByteWriter w;
                w.put_u8(SSH_FXP_NAME);
                w.put_u32(self->pending_req_id);
                w.put_u32(1);
                w.put_str(self->pending_norm);
                w.put_str(self->pending_norm);
                w.put_attrs(e);
                self->finish_sftp_op(w.data());
            }

            static void on_stat_done(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (!st) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_NO_SUCH_FILE,
                        "No such file"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                ByteWriter w;
                w.put_u8(SSH_FXP_ATTRS);
                w.put_u32(self->pending_req_id);
                w.put_attrs(*st);
                self->finish_sftp_op(w.data());
            }

            static void on_opendir_stat(
                void* raw, std::optional<erim::vfs::VfsEntry> st
            ) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (!st || !st->is_dir) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_NO_SUCH_FILE,
                        "Not a directory"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                self->vfs.list_dir_async(
                    self->pending_norm, &on_opendir_list, self
                );
            }

            static void on_opendir_list(
                void* raw, std::vector<erim::vfs::VfsEntry> entries
            ) noexcept {
                auto* self = (SftpClientSession*)raw;
                OpenHandle oh;
                oh.is_dir      = true;
                oh.vpath       = self->pending_norm;
                oh.dir_entries = std::move(entries);
                oh.dir_index   = 0;

                const std::string hid = self->alloc_handle(std::move(oh));
                if (hid.empty()) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE,
                        "Too many open handles"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                ByteWriter w;
                w.put_u8(SSH_FXP_HANDLE);
                w.put_u32(self->pending_req_id);
                w.put_str(hid);
                self->finish_sftp_op(w.data());
            }

            static void on_open_stat(void* raw) noexcept {
                auto* self        = (SftpClientSession*)raw;
                const bool exists = (self->fs_ok != 0 && self->fs_stat.exists);
                const uint32_t pf = self->pending_pflags;

                if ((pf & SSH_FXF_EXCL) && (pf & SSH_FXF_CREAT) && exists) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE,
                        "File already exists"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                if (!exists && !(pf & SSH_FXF_CREAT)) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_NO_SUCH_FILE,
                        "No such file"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }

                uint32_t mode = erim::unified::kFsOpenRead;
                if (self->pending_wants_write) {
                    if (pf & SSH_FXF_APPEND) {
                        mode = erim::unified::kFsOpenAppend;
                    }
                    else if ((pf & SSH_FXF_TRUNC) || !exists) {
                        mode = erim::unified::kFsOpenWriteTrunc;
                    }
                    else {
                        mode = erim::unified::kFsOpenReadWrite;
                    }
                }

                self->fs_handle = nullptr;
                self->fs_ok     = 0;
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileOpen>(
                        erim::unified::FileOpenReq{
                            self->pending_path1.c_str(),
                            &self->fs_handle,
                            &self->fs_ok,
                            nullptr,
                            mode
                        },
                        &on_open_done,
                        self
                    );
                if (!sent) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Cannot open file"
                    );
                    self->finish_sftp_op(resp);
                }
            }

            static void on_open_done(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_handle) {
                    self->fs_handle = nullptr;
                    auto resp       = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Cannot open file"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                OpenHandle oh;
                oh.is_dir = false;
                oh.vpath  = self->pending_norm;
                oh.file.reset(self->fs_handle);
                self->fs_handle = nullptr;

                const std::string hid = self->alloc_handle(std::move(oh));
                if (hid.empty()) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE,
                        "Too many open handles"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                ByteWriter w;
                w.put_u8(SSH_FXP_HANDLE);
                w.put_u32(self->pending_req_id);
                w.put_str(hid);
                self->finish_sftp_op(w.data());
            }

            static void on_read_done(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (self->fs_ok == 0 || self->fs_io_bytes == 0u) {
                    auto resp =
                        make_status(self->pending_req_id, SSH_FX_EOF, "EOF");
                    self->finish_sftp_op(resp);
                    return;
                }
                ByteWriter w;
                w.put_u8(SSH_FXP_DATA);
                w.put_u32(self->pending_req_id);
                w.put_u32((uint32_t)self->fs_io_bytes);
                w.put_raw(self->fs_read_buf.data(), self->fs_io_bytes);
                self->finish_sftp_op(w.data());
            }

            static void on_write_done(void* raw) noexcept {
                auto* self    = (SftpClientSession*)raw;
                const bool ok = (self->fs_ok != 0
                                 && self->fs_io_bytes
                                        == self->fs_write_buf.size());
                auto resp = make_status(
                    self->pending_req_id,
                    ok ? SSH_FX_OK : SSH_FX_FAILURE,
                    ok ? "OK" : "Write failed"
                );
                self->finish_sftp_op(resp);
            }

            static void on_status_bool_done(void* raw) noexcept {
                auto* self    = (SftpClientSession*)raw;
                const bool ok = (self->fs_ok != 0);
                auto resp     = make_status(
                    self->pending_req_id,
                    ok ? SSH_FX_OK : SSH_FX_FAILURE,
                    ok ? "OK" : self->pending_fail_msg
                );
                self->finish_sftp_op(resp);
            }

            static void on_remove_stat(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_stat.is_regular) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Remove failed"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                self->fs_ok            = 0;
                self->pending_fail_msg = "Remove failed";
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRemove>(
                        erim::unified::FilePathReq{
                            self->pending_path1.c_str(), &self->fs_ok, nullptr
                        },
                        &on_status_bool_done,
                        self
                    );
                if (!sent) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Remove failed"
                    );
                    self->finish_sftp_op(resp);
                }
            }

            static void on_rmdir_stat(void* raw) noexcept {
                auto* self = (SftpClientSession*)raw;
                if (self->fs_ok == 0 || !self->fs_stat.is_dir) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Rmdir failed"
                    );
                    self->finish_sftp_op(resp);
                    return;
                }
                self->fs_ok            = 0;
                self->pending_fail_msg = "Rmdir failed";
                const bool sent =
                    erim::ftp_io::dispatch_file_then<
                        erim::unified::FileTask::FileRemove>(
                        erim::unified::FilePathReq{
                            self->pending_path1.c_str(), &self->fs_ok, nullptr
                        },
                        &on_status_bool_done,
                        self
                    );
                if (!sent) {
                    auto resp = make_status(
                        self->pending_req_id, SSH_FX_FAILURE, "Rmdir failed"
                    );
                    self->finish_sftp_op(resp);
                }
            }

            // ── SFTP Packet Loop (pauses & returns false on any FILE_POOL op
            //    or disconnect; returns true when caller should continue SSH) ─
            bool process_sftp_rx() noexcept {
                while (m_rx.size() >= 4u) {
                    uint32_t len = ((uint32_t)(m_rx[0]) << 24)
                                   | ((uint32_t)(m_rx[1]) << 16)
                                   | ((uint32_t)(m_rx[2]) << 8)
                                   | (uint32_t)(m_rx[3]);
                    if (len == 0 || len > 512000u) {
                        m_rx.clear();
                        break;
                    }
                    if (m_rx.size() < 4u + len) break;

                    std::vector<uint8_t> pkt_data(
                        m_rx.begin() + 4,
                        m_rx.begin() + (ptrdiff_t)(4u + len)
                    );
                    m_rx.erase(
                        m_rx.begin(), m_rx.begin() + (ptrdiff_t)(4u + len)
                    );

                    ByteReader r(pkt_data.data(), pkt_data.size());
                    uint8_t type = 0;
                    if (!r.get_u8(type)) continue;

                    if (type == SSH_FXP_INIT) {
                        uint32_t client_ver = 3;
                        r.get_u32(client_ver);
                        ByteWriter w;
                        w.put_u8(SSH_FXP_VERSION);
                        w.put_u32(3);
                        if (!send_sftp_response(w.data())) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    uint32_t req_id = 0;
                    if (!r.get_u32(req_id)) continue;

                    if (type == SSH_FXP_REALPATH) {
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        pending_norm   = vfs.normalize_virtual("/", p);
                        vfs.stat_async(pending_norm, &on_realpath_stat, this);
                        return false;
                    }

                    if (type == SSH_FXP_STAT || type == SSH_FXP_LSTAT) {
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        pending_norm   = vfs.normalize_virtual("/", p);
                        vfs.stat_async(pending_norm, &on_stat_done, this);
                        return false;
                    }

                    if (type == SSH_FXP_FSTAT) {
                        std::string hid;
                        if (!r.get_str(hid)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto it = m_handles.find(hid);
                        if (it == m_handles.end()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Invalid handle"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        vfs.stat_async(it->second.vpath, &on_stat_done, this);
                        return false;
                    }

                    if (type == SSH_FXP_OPENDIR) {
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        pending_norm   = vfs.normalize_virtual("/", p);
                        vfs.stat_async(pending_norm, &on_opendir_stat, this);
                        return false;
                    }

                    if (type == SSH_FXP_READDIR) {
                        std::string hid;
                        if (!r.get_str(hid)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto it = m_handles.find(hid);
                        if (it == m_handles.end() || !it->second.is_dir) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Invalid dir handle"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto& oh = it->second;
                        if (oh.dir_index >= oh.dir_entries.size()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_EOF, "End of directory"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }

                        size_t batch = std::min<size_t>(
                            64, oh.dir_entries.size() - oh.dir_index
                        );
                        ByteWriter w;
                        w.put_u8(SSH_FXP_NAME);
                        w.put_u32(req_id);
                        w.put_u32((uint32_t)(batch));
                        for (size_t i = 0; i < batch; ++i) {
                            const auto& e = oh.dir_entries[oh.dir_index++];
                            std::string line =
                                erim::vfs::ChrootVfs::format_unix_ls_line(e);
                            while (!line.empty()
                                   && (line.back() == '\r'
                                       || line.back() == '\n')) {
                                line.pop_back();
                            }
                            w.put_str(e.name);
                            w.put_str(line);
                            w.put_attrs(e);
                        }
                        if (!send_sftp_response(w.data())) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_OPEN) {
                        std::string p;
                        uint32_t pflags = 0;
                        if (!r.get_str(p) || !r.get_u32(pflags)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        bool wants_write =
                            (pflags
                             & (SSH_FXF_WRITE | SSH_FXF_APPEND | SSH_FXF_CREAT
                                | SSH_FXF_TRUNC | SSH_FXF_EXCL))
                            != 0;
                        if (wants_write && !vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string norm = vfs.normalize_virtual("/", p);
                        auto hp          = vfs.resolve_host(norm);
                        if (!hp) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Invalid path"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id      = req_id;
                        pending_pflags      = pflags;
                        pending_wants_write = wants_write;
                        pending_norm        = std::move(norm);
                        pending_path1       = path_to_utf8(*hp);
                        fs_stat             = erim::unified::FsStat{};
                        fs_ok               = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_open_stat,
                                this
                            );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Cannot open file"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_READ) {
                        std::string hid;
                        uint64_t offset = 0;
                        uint32_t rlen   = 0;
                        if (!r.get_str(hid) || !r.get_u64(offset)
                            || !r.get_u32(rlen)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto it = m_handles.find(hid);
                        if (it == m_handles.end() || it->second.is_dir
                            || !it->second.file
                            || offset > (uint64_t)INT64_MAX) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE,
                                    "Invalid file handle or offset"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        const size_t to_read = std::min<size_t>(rlen, 32768u);
                        pending_req_id       = req_id;
                        try {
                            fs_read_buf.resize(to_read);
                        } catch (...) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Out of memory"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        fs_io_bytes = 0u;
                        fs_ok       = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileRead>(
                                erim::unified::FileIoReq{
                                    it->second.file.get(),
                                    nullptr,
                                    fs_read_buf.data(),
                                    (uint64_t)to_read,
                                    (int64_t)offset,
                                    &fs_io_bytes,
                                    &fs_ok,
                                    nullptr,
                                    0u
                                },
                                &on_read_done,
                                this
                            );
                        if (sent) return false;
                        if (!send_sftp_response(
                                make_status(req_id, SSH_FX_EOF, "EOF")
                            )) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_WRITE) {
                        if (!vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string hid;
                        uint64_t offset = 0;
                        fs_write_buf.clear();
                        if (!r.get_str(hid) || !r.get_u64(offset)
                            || !r.get_bytes(fs_write_buf)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto it = m_handles.find(hid);
                        if (it == m_handles.end() || it->second.is_dir
                            || !it->second.file
                            || offset > (uint64_t)INT64_MAX) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE,
                                    "Invalid file handle or offset"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        if (fs_write_buf.empty()) {
                            if (!send_sftp_response(
                                    make_status(req_id, SSH_FX_OK, "OK")
                                )) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        fs_io_bytes    = 0u;
                        fs_ok          = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileWrite>(
                                erim::unified::FileIoReq{
                                    it->second.file.get(),
                                    nullptr,
                                    fs_write_buf.data(),
                                    (uint64_t)fs_write_buf.size(),
                                    (int64_t)offset,
                                    &fs_io_bytes,
                                    &fs_ok,
                                    nullptr,
                                    0u
                                },
                                &on_write_done,
                                this
                            );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Write failed"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_CLOSE) {
                        std::string hid;
                        if (!r.get_str(hid)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        m_handles.erase(hid);
                        if (!send_sftp_response(
                                make_status(req_id, SSH_FX_OK, "OK")
                            )) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_REMOVE) {
                        if (!vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto hp =
                            vfs.resolve_host(vfs.normalize_virtual("/", p));
                        if (!hp) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Remove failed"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        pending_path1  = path_to_utf8(*hp);
                        fs_stat        = erim::unified::FsStat{};
                        fs_ok          = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_remove_stat,
                                this
                            );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Remove failed"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_MKDIR) {
                        if (!vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto hp =
                            vfs.resolve_host(vfs.normalize_virtual("/", p));
                        if (!hp) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Mkdir failed"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id   = req_id;
                        pending_path1    = path_to_utf8(*hp);
                        pending_fail_msg = "Mkdir failed";
                        fs_ok            = 0;
                        const bool sent  = erim::ftp_io::dispatch_file_then<
                             erim::unified::FileTask::FileMkdir>(
                            erim::unified::FileMkdirReq{
                                pending_path1.c_str(), &fs_ok, nullptr, 0u
                            },
                            &on_status_bool_done,
                            this
                        );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Mkdir failed"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_RMDIR) {
                        if (!vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string p;
                        if (!r.get_str(p)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string vt = vfs.normalize_virtual("/", p);
                        auto hp        = vfs.resolve_host(vt);
                        if (vt == "/" || !hp) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Rmdir failed"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id = req_id;
                        pending_path1  = path_to_utf8(*hp);
                        fs_stat        = erim::unified::FsStat{};
                        fs_ok          = 0;
                        const bool sent =
                            erim::ftp_io::dispatch_file_then<
                                erim::unified::FileTask::FileStat>(
                                erim::unified::FileStatReq{
                                    pending_path1.c_str(),
                                    &fs_stat,
                                    &fs_ok,
                                    nullptr
                                },
                                &on_rmdir_stat,
                                this
                            );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Rmdir failed"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_RENAME) {
                        if (!vfs.can_write()) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_PERMISSION_DENIED,
                                    "Read-only mode"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        std::string oldp, newp;
                        if (!r.get_str(oldp) || !r.get_str(newp)) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Bad packet"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        auto hp1 =
                            vfs.resolve_host(vfs.normalize_virtual("/", oldp));
                        auto hp2 =
                            vfs.resolve_host(vfs.normalize_virtual("/", newp));
                        if (!hp1 || !hp2) {
                            if (!send_sftp_response(make_status(
                                    req_id, SSH_FX_FAILURE, "Rename failed"
                                ))) {
                                delete this;
                                return false;
                            }
                            continue;
                        }
                        pending_req_id   = req_id;
                        pending_path1    = path_to_utf8(*hp1);
                        pending_path2    = path_to_utf8(*hp2);
                        pending_fail_msg = "Rename failed";
                        fs_ok            = 0;
                        const bool sent  = erim::ftp_io::dispatch_file_then<
                             erim::unified::FileTask::FileRename>(
                            erim::unified::FileTwoPathReq{
                                pending_path1.c_str(),
                                pending_path2.c_str(),
                                &fs_ok,
                                nullptr,
                                1u
                            },
                            &on_status_bool_done,
                            this
                        );
                        if (sent) return false;
                        if (!send_sftp_response(make_status(
                                req_id, SSH_FX_FAILURE, "Rename failed"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (type == SSH_FXP_SETSTAT || type == SSH_FXP_FSETSTAT) {
                        if (!send_sftp_response(make_status(
                                req_id,
                                vfs.can_write() ? SSH_FX_OK
                                                : SSH_FX_PERMISSION_DENIED,
                                vfs.can_write() ? "OK" : "Read-only mode"
                            ))) {
                            delete this;
                            return false;
                        }
                        continue;
                    }

                    if (!send_sftp_response(make_status(
                            req_id, SSH_FX_OP_UNSUPPORTED,
                            "Unsupported operation"
                        ))) {
                        delete this;
                        return false;
                    }
                }

                return true;
            }

            // ── Main SSH Packet Loop ────────────────────────────────────────
            void resume_ssh_loop() noexcept {
                std::vector<uint8_t> pkt;
                while (!erim::proc::is_stop_requested()
                       && ssh.recv_packet(pkt)) {
                    if (pkt.empty()) continue;
                    uint8_t msg = pkt[0];

                    if (msg == SSH_MSG_DISCONNECT) break;
                    if (msg == SSH_MSG_IGNORE || msg == SSH_MSG_DEBUG
                        || msg == SSH_MSG_EXT_INFO) {
                        continue;
                    }

                    ByteReader r(pkt.data() + 1, pkt.size() - 1);

                    if (msg == SSH_MSG_SERVICE_REQUEST) {
                        std::string svc;
                        if (r.get_str(svc) && svc == "ssh-userauth") {
                            ByteWriter w;
                            w.put_u8(SSH_MSG_SERVICE_ACCEPT);
                            w.put_str(svc);
                            if (!ssh.send_packet(w.data())) break;
                        }
                        continue;
                    }

                    if (msg == SSH_MSG_USERAUTH_REQUEST) {
                        std::string user, svc, method;
                        if (!r.get_str(user) || !r.get_str(svc)
                            || !r.get_str(method)) {
                            break;
                        }

                        erim::auth::AuthResult auth{};
                        if (method == "none") {
                            auto res =
                                erim::auth::authenticate_none(cfg.users, user);
                            if (res.authenticated
                                && (res.matched_label != "anonymous"
                                    || !has_wildcard_pass)) {
                                auth = res;
                            }
                        }
                        else if (method == "password") {
                            uint8_t change = 0;
                            std::string pass;
                            if (r.get_u8(change) && r.get_str(pass)) {
                                auth = erim::auth::authenticate_password(
                                    cfg.users, user, pass
                                );
                                erim::crypto::secure_wipe(pass);
                            }
                        }
                        else if (method == "publickey") {
                            uint8_t has_sig = 0;
                            std::string alg;
                            std::vector<uint8_t> pub_blob;
                            if (r.get_u8(has_sig) && r.get_str(alg)
                                && r.get_bytes(pub_blob)
                                && alg == "ssh-ed25519") {
                                ByteReader pbr(
                                    pub_blob.data(), pub_blob.size()
                                );
                                std::string kt;
                                std::vector<uint8_t> kbytes;
                                bool perm_w = false;
                                if (pbr.get_str(kt) && kt == "ssh-ed25519"
                                    && pbr.get_bytes(kbytes)
                                    && kbytes.size() == 32
                                    && resolve_pubkey_permission(
                                        cfg.users, user, perm_w
                                    )) {
                                    erim::crypto::Key32 client_pub{};
                                    std::memcpy(
                                        client_pub.data(), kbytes.data(), 32
                                    );
                                    if (is_key_authorized(
                                            authorized_keys, client_pub
                                        )) {
                                        if (has_sig == 0) {
                                            ByteWriter pkok;
                                            pkok.put_u8(SSH_MSG_USERAUTH_PK_OK);
                                            pkok.put_str(alg);
                                            pkok.put_bytes(pub_blob);
                                            if (!ssh.send_packet(pkok.data()))
                                                break;
                                            continue;
                                        }
                                        std::vector<uint8_t> sig_blob;
                                        if (r.get_bytes(sig_blob)) {
                                            ByteReader sbr(
                                                sig_blob.data(), sig_blob.size()
                                            );
                                            std::string st;
                                            std::vector<uint8_t> sbytes;
                                            if (sbr.get_str(st)
                                                && st == "ssh-ed25519"
                                                && sbr.get_bytes(sbytes)
                                                && sbytes.size() == 64) {
                                                erim::crypto::Sig64 sig64{};
                                                std::memcpy(
                                                    sig64.data(), sbytes.data(),
                                                    64
                                                );

                                                ByteWriter signed_data;
                                                signed_data.put_bytes(
                                                    exchange_h
                                                );
                                                signed_data.put_u8(
                                                    SSH_MSG_USERAUTH_REQUEST
                                                );
                                                signed_data.put_str(user);
                                                signed_data.put_str(svc);
                                                signed_data.put_str(
                                                    "publickey"
                                                );
                                                signed_data.put_u8(1);
                                                signed_data.put_str(alg);
                                                signed_data.put_bytes(pub_blob);

                                                if (erim::crypto::ed25519_verify(
                                                        client_pub,
                                                        signed_data.data(),
                                                        sig64
                                                    )) {
                                                    auth.authenticated = true;
                                                    auth.allow_write   = perm_w;
                                                    auth.matched_label =
                                                        user + "[ed25519]";
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if (auth.authenticated) {
                            authed = true;
                            vfs    = erim::vfs::ChrootVfs(
                                cfg.root_dir, auth.allow_write
                            );
                            erim::logs::append_event(
                                "SFTP", cfg.port, peer_ip,
                                "LOGIN OK user=" + auth.matched_label
                                    + (auth.allow_write ? " (rw)" : " (r)")
                            );
                            uint8_t succ[1] = {SSH_MSG_USERAUTH_SUCCESS};
                            if (!ssh.send_packet(succ)) break;
                        }
                        else {
                            if (method == "password") {
                                erim::logs::append_event(
                                    "SFTP", cfg.port, peer_ip,
                                    "LOGIN FAIL user=" + user
                                );
                            }
                            ByteWriter fail;
                            fail.put_u8(SSH_MSG_USERAUTH_FAILURE);
                            fail.put_str("publickey,password");
                            fail.put_u8(0);
                            if (!ssh.send_packet(fail.data())) break;
                        }
                        continue;
                    }

                    if (!authed) continue;

                    if (msg == SSH_MSG_GLOBAL_REQUEST) {
                        std::string req;
                        uint8_t want_reply = 0;
                        if (r.get_str(req) && r.get_u8(want_reply)
                            && want_reply) {
                            uint8_t rf[1] = {SSH_MSG_REQUEST_FAILURE};
                            ssh.send_packet(rf);
                        }
                        continue;
                    }

                    if (msg == SSH_MSG_CHANNEL_OPEN) {
                        std::string ctype;
                        uint32_t sender_ch = 0, init_win = 0, max_pkt = 0;
                        if (!r.get_str(ctype) || !r.get_u32(sender_ch)
                            || !r.get_u32(init_win) || !r.get_u32(max_pkt)) {
                            break;
                        }
                        client_chan_id = sender_ch;
                        channel_open   = true;

                        ByteWriter conf;
                        conf.put_u8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION);
                        conf.put_u32(client_chan_id);
                        conf.put_u32(0);
                        conf.put_u32(2u * 1024u * 1024u);
                        conf.put_u32(32768u);
                        if (!ssh.send_packet(conf.data())) break;
                        continue;
                    }

                    if (!channel_open) continue;

                    if (msg == SSH_MSG_CHANNEL_REQUEST) {
                        uint32_t rec_ch = 0;
                        std::string req_type;
                        uint8_t want_reply = 0;
                        if (!r.get_u32(rec_ch) || !r.get_str(req_type)
                            || !r.get_u8(want_reply)) {
                            break;
                        }
                        bool accepted = false;
                        if (req_type == "subsystem") {
                            std::string subsys;
                            if (r.get_str(subsys) && subsys == "sftp") {
                                sftp_active = true;
                                accepted    = true;
                            }
                        }
                        if (want_reply) {
                            ByteWriter resp;
                            resp.put_u8(
                                accepted ? SSH_MSG_CHANNEL_SUCCESS
                                         : SSH_MSG_CHANNEL_FAILURE
                            );
                            resp.put_u32(client_chan_id);
                            if (!ssh.send_packet(resp.data())) break;
                        }
                        continue;
                    }

                    if (msg == SSH_MSG_CHANNEL_WINDOW_ADJUST) {
                        continue;
                    }

                    if (msg == SSH_MSG_CHANNEL_DATA && sftp_active) {
                        uint32_t rec_ch = 0;
                        std::vector<uint8_t> data;
                        if (!r.get_u32(rec_ch) || !r.get_bytes(data)) break;

                        rx_consumed += (uint32_t)(data.size());
                        if (rx_consumed >= 512u * 1024u) {
                            ByteWriter adj;
                            adj.put_u8(SSH_MSG_CHANNEL_WINDOW_ADJUST);
                            adj.put_u32(client_chan_id);
                            adj.put_u32(rx_consumed);
                            if (!ssh.send_packet(adj.data())) break;
                            rx_consumed = 0;
                        }

                        static constexpr size_t kMaxRxBufferBytes =
                            2u * 1024u * 1024u;
                        if (data.size() > kMaxRxBufferBytes
                            || m_rx.size() > kMaxRxBufferBytes - data.size()) {
                            break;
                        }
                        try {
                            m_rx.insert(m_rx.end(), data.begin(), data.end());
                        } catch (...) {
                            break;
                        }
                        if (process_sftp_rx()) continue;
                        return;
                    }

                    if (msg == SSH_MSG_CHANNEL_EOF
                        || msg == SSH_MSG_CHANNEL_CLOSE) {
                        ByteWriter cl;
                        cl.put_u8(SSH_MSG_CHANNEL_CLOSE);
                        cl.put_u32(client_chan_id);
                        ssh.send_packet(cl.data());
                        break;
                    }

                    ByteWriter unimp;
                    unimp.put_u8(SSH_MSG_UNIMPLEMENTED);
                    unimp.put_u32(0);
                    ssh.send_packet(unimp.data());
                }

                delete this;
            }
        };
    }  // namespace

    int run_sftp_server_with_seed(
        const ServerConfig& cfg,
        const uint8_t* host_seed_32,
        const std::function<void(bool, const std::string&)>& on_ready
    ) {
        if (!erim::crypto::self_test()) {
            if (on_ready) on_ready(false, "Crypto self-test failed");
            return 1;
        }

        erim::net::NetGuard net_guard;
        HostKeyPair host_key = make_host_key_from_seed(host_seed_32);

        erim::net::SocketHandle listen_fd =
            erim::net::create_listen_socket(cfg.bind_host, cfg.port, 64);
        if (listen_fd == erim::net::kInvalidSocket) {
            erim::crypto::secure_wipe(
                host_key.seed.data(), host_key.seed.size()
            );
            if (on_ready) {
                on_ready(
                    false, "Failed to bind port " + std::to_string(cfg.port)
                );
            }
            return 1;
        }

        if (on_ready) on_ready(true, "");

        (void)erim::ftp_io::ensure_ftp_pool(2u);
        while (!erim::proc::is_stop_requested()) {
            std::string peer_ip;
            erim::net::SocketHandle cfd =
                erim::net::accept_with_timeout(listen_fd, 250, &peer_ip);
            if (cfd == erim::net::kInvalidSocket) continue;

            if (!erim::ftp_io::try_acquire_client_slot()) {
                erim::net::close_socket(cfd);
                continue;
            }

            auto* sess = new (std::nothrow)
                SftpClientSession(cfd, std::move(peer_ip), cfg, host_key);
            if (!sess) {
                erim::ftp_io::release_client_slot();
                erim::net::close_socket(cfd);
                continue;
            }
            if (!erim::ftp_io::dispatch_client_job(
                    &SftpClientSession::start_thunk, sess
                )) {
                delete sess;
            }
        }

        erim::crypto::secure_wipe(host_key.seed.data(), host_key.seed.size());
        erim::net::close_socket(listen_fd);
        return 0;
    }

    int run_sftp_server(
        const ServerConfig& cfg,
        const std::function<void(bool, const std::string&)>& on_ready
    ) {
        return run_sftp_server_with_seed(cfg, nullptr, on_ready);
    }
}  // namespace erim::server
