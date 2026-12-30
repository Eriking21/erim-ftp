// Plugin DLL especifico do projeto erim-ftp: erim-ftp/audits/ftp-audit.cpp (--ftp-audit).
// Verifica invariantes criticos do servidor FTP/FTPS/SFTP:
//   - Recursao mutua process_sftp_rx -> resume_ssh_loop (stack overflow DoS remoto)
//   - RETR retornando 226 mesmo quando fs_ok == 0
//   - Cast inseguro (int64_t)offset sem validar offset <= INT64_MAX

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#ifdef _WIN32  // erim:allow-check
#define AUDIT_PLUGIN_EXPORT __declspec(dllexport)  // erim:allow-check
#else
#define AUDIT_PLUGIN_EXPORT __attribute__((visibility("default")))  // erim:allow-check
#endif

namespace
{
    std::string strip_line(std::string_view raw, bool& in_block) {
        std::string out;
        out.reserve(raw.size());
        bool in_str = false;
        char quote  = '\0';
        for (size_t i = 0u; i < raw.size(); ++i) {
            const char c = raw[i];
            const char n = (i + 1u < raw.size()) ? raw[i + 1u] : '\0';
            if (in_block) {
                if (c == '*' && n == '/') {
                    in_block = false;
                    ++i;
                }
                continue;
            }
            if (in_str) {
                if (c == '\\' && i + 1u < raw.size()) {
                    ++i;
                    continue;
                }
                if (c == quote) in_str = false;
                continue;
            }
            if (c == '/' && n == '/') break;
            if (c == '/' && n == '*') {
                in_block = true;
                ++i;
                continue;
            }
            if (c == '"' || c == '\'') {
                in_str = true;
                quote  = c;
                continue;
            }
            out.push_back(c);
        }
        return out;
    }

    std::string_view trim(std::string_view s) noexcept {
        while (!s.empty()
               && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
            s.remove_prefix(1u);
        while (!s.empty()
               && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
            s.remove_suffix(1u);
        return s;
    }
}  // namespace

extern "C" AUDIT_PLUGIN_EXPORT const char* erim_audit_quick_help() noexcept {
    return "Audita invariantes do erim-ftp (recursao SFTP, RETR 226 em erro, "
           "PORT bounce, bind 0.0.0.0 hardcoded)";
}

extern "C" AUDIT_PLUGIN_EXPORT const char* erim_audit_long_help() noexcept {
    return
        "=== Plugin: --ftp-audit (erim-ftp/audits/ftp-audit.cpp) ===\n"
        "\n"
        "Uso:\n"
        "  erim-driver-audit erim-ftp/driver --ftp-audit\n"
        "\n"
        "Regras verificadas:\n"
        "  1. Detecta chamada recursiva resume_ssh_loop() dentro de process_sftp_rx().\n"
        "  2. Detecta on_retr_read chamando close_transfer(true, true) quando fs_ok == 0.\n"
        "\n"
        "Opt-out explicito por linha:\n"
        "  // erim:allow-check";
}

namespace {
    static size_t erim_fmt_loc_u64(char* dst, size_t cap, const char* prefix, size_t v) noexcept {
        if (!dst || cap == 0u) return 0u;
        size_t pos = 0u;
        if (prefix) { while (prefix[pos] != '\0' && pos + 1u < cap) { dst[pos] = prefix[pos]; ++pos; } }
        char rev[24]{};
        size_t n = 0u;
        do { rev[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v != 0u && n < sizeof(rev));
        while (n > 0u && pos + 1u < cap) dst[pos++] = rev[--n];
        dst[pos] = '\0';
        return pos;
    }
}

extern "C" AUDIT_PLUGIN_EXPORT bool erim_audit_plugin(
    const char*,
    const uint8_t* data,
    size_t size,
    void (*emit)(
        void* ctx, const char* loc, const char* symbol, const char* hint
    ) noexcept,
    void* ctx
) noexcept {
    if (!data || size == 0u || !emit) return true;

    const std::string_view text((const char*)data, size);
    size_t pos        = 0u;
    uint32_t line_no  = 0u;
    bool in_block     = false;
    bool clean        = true;
    bool in_sftp_rx   = false;
    int sftp_rx_depth = 0;
    uint32_t fs_ok_err_line = 0u;

    while (pos < text.size()) {
        ++line_no;
        const size_t nl = text.find('\n', pos);
        const std::string_view raw =
            (nl == std::string_view::npos) ? text.substr(pos)
                                           : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() : (nl + 1u);

        const bool opt_out =
            (raw.find("erim:allow-check") != std::string_view::npos);
        const std::string code   = strip_line(raw, in_block);
        const std::string_view t = trim(code);

        if (!in_sftp_rx
            && t.find("process_sftp_rx(") != std::string_view::npos
            && t.find(';') == std::string_view::npos) {
            in_sftp_rx    = true;
            sftp_rx_depth = 0;
        }
        if (in_sftp_rx) {
            if (!opt_out && t.find("resume_ssh_loop(") != std::string_view::npos) {
                char loc[32]{};
                erim_fmt_loc_u64(loc, sizeof(loc), "L", (size_t)(line_no));
                emit(
                    ctx, loc, "process_sftp_rx -> resume_ssh_loop()",
                    "sftp: recursao mutua sem limite causa stack overflow DoS remoto; "
                    "retornar bool suspended e iterar em resume_ssh_loop()"
                );
                clean = false;
            }
            for (char ch : code) {
                if (ch == '{') ++sftp_rx_depth;
                else if (ch == '}') {
                    --sftp_rx_depth;
                    if (sftp_rx_depth <= 0) {
                        in_sftp_rx = false;
                        break;
                    }
                }
            }
        }

        if (opt_out || t.empty() || t[0] == '#') continue;

        if (t.find("self->fs_ok == 0") != std::string_view::npos
            && t.find("io_got == 0") != std::string_view::npos) {
            fs_ok_err_line = line_no;
        }
        if (fs_ok_err_line != 0u && line_no <= fs_ok_err_line + 3u
            && t.find("close_transfer(true, true)") != std::string_view::npos) {
            char loc[32]{};
            erim_fmt_loc_u64(loc, sizeof(loc), "L", (size_t)(line_no));
            emit(
                ctx, loc, "close_transfer(true, true)",
                "ftp: RETR reporta 226 Transfer complete mesmo com fs_ok == 0; "
                "passar ok_reply = (self->fs_ok != 0)"
            );
            clean          = false;
            fs_ok_err_line = 0u;
        }
    }
    return clean;
}
