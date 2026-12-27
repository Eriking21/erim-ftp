#include "process_mgr.hpp"
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <sstream>
#include <thread>

namespace erim::proc
{
    namespace
    {
        std::atomic<bool> g_stop_flag{false};
        HANDLE            g_stop_event{nullptr};

        std::wstring utf8_to_wide(std::string_view s) {
            if (s.empty()) return {};
            int len = MultiByteToWideChar(
                CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0
            );
            std::wstring out(static_cast<size_t>(len), L'\0');
            MultiByteToWideChar(
                CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len
            );
            return out;
        }

        std::string wide_to_utf8(std::wstring_view ws) {
            if (ws.empty()) return {};
            int len = WideCharToMultiByte(
                CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                nullptr, 0, nullptr, nullptr
            );
            std::string out(static_cast<size_t>(len), '\0');
            WideCharToMultiByte(
                CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                out.data(), len, nullptr, nullptr
            );
            return out;
        }

        std::wstring quote_win_arg(const std::wstring& arg) {
            if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
                return arg;
            }
            std::wstring out = L"\"";
            size_t       bs  = 0;
            for (wchar_t ch : arg) {
                if (ch == L'\\') {
                    ++bs;
                }
                else if (ch == L'"') {
                    out.append(bs * 2 + 1, L'\\');
                    out.push_back(L'"');
                    bs = 0;
                }
                else {
                    out.append(bs, L'\\');
                    bs = 0;
                    out.push_back(ch);
                }
            }
            out.append(bs * 2, L'\\');
            out.push_back(L'"');
            return out;
        }

        BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
            if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT
                || ctrl_type == CTRL_CLOSE_EVENT) {
                request_local_stop();
                return TRUE;
            }
            return FALSE;
        }

        std::wstring stop_event_name(uint64_t pid) {
            return L"Local\\erim_ftp_stop_" + std::to_wstring(pid);
        }
    } // namespace

    std::filesystem::path get_self_executable_path() {
        std::wstring buf(32768, L'\0');
        DWORD        n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        buf.resize(static_cast<size_t>(n));
        return std::filesystem::path(buf);
    }

    std::filesystem::path get_state_directory() {
        std::filesystem::path base;
        std::string           local_app = get_env_var("LOCALAPPDATA");
        if (!local_app.empty()) {
            base = std::filesystem::path(utf8_to_wide(local_app)) / L"erim-ftp";
        }
        else {
            base = std::filesystem::temp_directory_path() / L"erim-ftp";
        }
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
        return base;
    }

    uint64_t get_current_pid() noexcept {
        return static_cast<uint64_t>(GetCurrentProcessId());
    }

    bool is_process_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (!h) return false;
        DWORD code  = 0;
        bool  alive = (GetExitCodeProcess(h, &code) != 0 && code == STILL_ACTIVE);
        CloseHandle(h);
        return alive;
    }

    bool is_erim_daemon_alive(uint64_t pid) noexcept {
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
        if (!h) return false;
        DWORD code  = 0;
        bool  alive = (GetExitCodeProcess(h, &code) != 0 && code == STILL_ACTIVE);
        if (!alive) {
            CloseHandle(h);
            return false;
        }
        std::wstring img(32768, L'\0');
        DWORD        sz = static_cast<DWORD>(img.size());
        bool         ok = (QueryFullProcessImageNameW(h, 0, img.data(), &sz) != 0);
        CloseHandle(h);
        if (!ok || sz == 0) return false;
        img.resize(static_cast<size_t>(sz));
        std::filesystem::path p(img);
        std::wstring          fname = p.filename().wstring();
        for (wchar_t& ch : fname) {
            if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
        return fname == L"erim-ftp-cli.exe" || fname == L"erim-ftp.exe";
    }

    void init_stop_signal() {
        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
        std::wstring ev_name = stop_event_name(get_current_pid());
        g_stop_event         = CreateEventW(nullptr, TRUE, FALSE, ev_name.c_str());
    }

    bool is_stop_requested() noexcept {
        if (g_stop_flag.load(std::memory_order_acquire)) return true;
        if (g_stop_event != nullptr) {
            if (WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) {
                g_stop_flag.store(true, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    void request_local_stop() noexcept {
        g_stop_flag.store(true, std::memory_order_release);
        if (g_stop_event != nullptr) {
            SetEvent(g_stop_event);
        }
    }

    void clear_local_stop() noexcept {
        g_stop_flag.store(false, std::memory_order_release);
        if (g_stop_event != nullptr) {
            ResetEvent(g_stop_event);
        }
    }

    bool stop_process(uint64_t pid, int graceful_timeout_ms) {
        if (!is_process_alive(pid)) return true;

        std::wstring ev_name = stop_event_name(pid);
        HANDLE       ev      = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name.c_str());
        if (ev != nullptr) {
            SetEvent(ev);
            CloseHandle(ev);
        }

        HANDLE proc = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, static_cast<DWORD>(pid));
        if (!proc) return !is_process_alive(pid);

        DWORD wait_res = WaitForSingleObject(proc, static_cast<DWORD>(graceful_timeout_ms));
        if (wait_res == WAIT_OBJECT_0) {
            CloseHandle(proc);
            return true;
        }

        BOOL term = TerminateProcess(proc, 0);
        WaitForSingleObject(proc, 1000);
        CloseHandle(proc);
        return (term != 0) || !is_process_alive(pid);
    }

    SpawnDaemonResult spawn_detached_daemon(
        const std::filesystem::path& exe_path,
        const std::vector<std::string>& args,
        std::string_view stdin_payload,
        int ready_timeout_ms
    ) {
        SpawnDaemonResult res;

        SECURITY_ATTRIBUTES sa{};
        sa.nLength        = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE stdin_rd  = nullptr;
        HANDLE stdin_wr  = nullptr;
        HANDLE stdout_rd = nullptr;
        HANDLE stdout_wr = nullptr;

        if (!CreatePipe(&stdin_rd, &stdin_wr, &sa, 0)) {
            res.spawn_error = "CreatePipe(stdin) failed";
            return res;
        }
        if (!CreatePipe(&stdout_rd, &stdout_wr, &sa, 0)) {
            CloseHandle(stdin_rd);
            CloseHandle(stdin_wr);
            res.spawn_error = "CreatePipe(stdout) failed";
            return res;
        }

        // Parent ends must NOT be inherited by child
        SetHandleInformation(stdin_wr, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(stdout_rd, HANDLE_FLAG_INHERIT, 0);

        HANDLE nul_err = CreateFileW(
            L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr
        );

        std::wstring cmdline = quote_win_arg(exe_path.wstring());
        for (const auto& a : args) {
            cmdline.push_back(L' ');
            cmdline += quote_win_arg(utf8_to_wide(a));
        }
        std::vector<wchar_t> cmd_mut(cmdline.begin(), cmdline.end());
        cmd_mut.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb          = sizeof(si);
        si.dwFlags     = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
        si.wShowWindow = SW_HIDE;
        si.hStdInput   = stdin_rd;
        si.hStdOutput  = stdout_wr;
        si.hStdError   = (nul_err != INVALID_HANDLE_VALUE) ? nul_err : stdout_wr;

        PROCESS_INFORMATION pi{};
        DWORD flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
        BOOL  ok    = CreateProcessW(
            exe_path.c_str(),
            cmd_mut.data(),
            nullptr,
            nullptr,
            TRUE,
            flags,
            nullptr,
            nullptr,
            &si,
            &pi
        );

        // Close child-side handles in parent immediately
        CloseHandle(stdin_rd);
        CloseHandle(stdout_wr);
        if (nul_err != INVALID_HANDLE_VALUE) CloseHandle(nul_err);

        if (!ok) {
            CloseHandle(stdin_wr);
            CloseHandle(stdout_rd);
            res.spawn_error = "CreateProcessW failed with Win32 error "
                            + std::to_string(GetLastError());
            return res;
        }

        res.pid = static_cast<uint64_t>(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        // Write config JSON into ephemeral stdin pipe and close write end (sends EOF)
        size_t off = 0;
        while (off < stdin_payload.size()) {
            DWORD written = 0;
            DWORD chunk   = static_cast<DWORD>(
                (stdin_payload.size() - off > 65536u) ? 65536u : (stdin_payload.size() - off)
            );
            if (!WriteFile(stdin_wr, stdin_payload.data() + off, chunk, &written, nullptr)
                || written == 0) {
                break;
            }
            off += written;
        }
        CloseHandle(stdin_wr);

        // Read readiness response ("OK\n" or "ERR:...\n") from stdout pipe with timeout
        auto        deadline = std::chrono::steady_clock::now()
                             + std::chrono::milliseconds(ready_timeout_ms);
        std::string buf;
        while (std::chrono::steady_clock::now() < deadline) {
            DWORD avail = 0;
            if (!PeekNamedPipe(stdout_rd, nullptr, 0, nullptr, &avail, nullptr)) {
                // Pipe closed by child (EOF)
                break;
            }
            if (avail > 0) {
                char  tmp[512];
                DWORD got = 0;
                if (!ReadFile(
                        stdout_rd, tmp,
                        static_cast<DWORD>(avail < sizeof(tmp) ? avail : sizeof(tmp)),
                        &got, nullptr
                    )
                    || got == 0) {
                    break;
                }
                buf.append(tmp, got);
                if (buf.find('\n') != std::string::npos) break;
            }
            else {
                if (!is_process_alive(res.pid)) {
                    // Drain any final bytes
                    DWORD final_avail = 0;
                    if (PeekNamedPipe(stdout_rd, nullptr, 0, nullptr, &final_avail, nullptr)
                        && final_avail > 0) {
                        continue;
                    }
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            }
        }
        CloseHandle(stdout_rd);

        auto nl = buf.find('\n');
        if (nl != std::string::npos) buf.resize(nl);
        while (!buf.empty() && buf.back() == '\r') buf.pop_back();
        res.ready_response = std::move(buf);
        return res;
    }

    std::string read_all_stdin_and_close() {
        HANDLE      h_in = GetStdHandle(STD_INPUT_HANDLE);
        std::string out;
        if (h_in != nullptr && h_in != INVALID_HANDLE_VALUE) {
            char  tmp[4096];
            DWORD got = 0;
            while (ReadFile(h_in, tmp, sizeof(tmp), &got, nullptr) && got > 0) {
                out.append(tmp, got);
                if (out.size() > 1024u * 1024u) break;
            }
            CloseHandle(h_in);
            SetStdHandle(STD_INPUT_HANDLE, INVALID_HANDLE_VALUE);
        }
        return out;
    }

    void write_ready_stdout_and_close(std::string_view line) {
        HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h_out != nullptr && h_out != INVALID_HANDLE_VALUE) {
            std::string msg(line);
            msg.push_back('\n');
            DWORD written = 0;
            WriteFile(h_out, msg.data(), static_cast<DWORD>(msg.size()), &written, nullptr);
            FlushFileBuffers(h_out);
            CloseHandle(h_out);
            SetStdHandle(STD_OUTPUT_HANDLE, INVALID_HANDLE_VALUE);
        }
    }

    std::string get_env_var(std::string_view name) {
        std::wstring wname  = utf8_to_wide(name);
        DWORD        needed = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
        if (needed == 0) return {};
        std::wstring buf(static_cast<size_t>(needed), L'\0');
        DWORD        written = GetEnvironmentVariableW(wname.c_str(), buf.data(), needed);
        buf.resize(static_cast<size_t>(written));
        return wide_to_utf8(buf);
    }
}
