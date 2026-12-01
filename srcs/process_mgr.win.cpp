#include "process_mgr.hpp"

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
            size_t bs        = 0;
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
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        buf.resize(static_cast<size_t>(n));
        return std::filesystem::path(buf);
    }

    std::filesystem::path get_state_directory() {
        std::filesystem::path base;
        std::string local_app = get_env_var("LOCALAPPDATA");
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
        DWORD code = 0;
        bool alive = (GetExitCodeProcess(h, &code) != 0 && code == STILL_ACTIVE);
        CloseHandle(h);
        return alive;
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

    bool stop_process(uint64_t pid, int graceful_timeout_ms) {
        if (!is_process_alive(pid)) return true;

        std::wstring ev_name = stop_event_name(pid);
        HANDLE ev            = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name.c_str());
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

    uint64_t spawn_detached_worker(
        const std::filesystem::path& exe_path,
        const std::vector<std::string>& args,
        std::string_view env_users_json,
        std::string& error_out
    ) {
        std::wstring cmdline = quote_win_arg(exe_path.wstring());
        for (const auto& a : args) {
            cmdline.push_back(L' ');
            cmdline += quote_win_arg(utf8_to_wide(a));
        }

        // Temporarily set secret ACL JSON env var so child inherits it without CLI exposure
        SetEnvironmentVariableW(L"ERIM_FTP_USERS_JSON", utf8_to_wide(env_users_json).c_str());

        STARTUPINFOW si{};
        si.cb          = sizeof(si);
        si.dwFlags     = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> cmd_mut(cmdline.begin(), cmdline.end());
        cmd_mut.push_back(L'\0');

        DWORD flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
        BOOL  ok    = CreateProcessW(
            exe_path.c_str(),
            cmd_mut.data(),
            nullptr,
            nullptr,
            FALSE,
            flags,
            nullptr,
            nullptr,
            &si,
            &pi
        );

        // Immediately clear secrets from parent environment
        SetEnvironmentVariableW(L"ERIM_FTP_USERS_JSON", nullptr);

        if (!ok) {
            error_out = "CreateProcessW failed with Win32 error " + std::to_string(GetLastError());
            return 0;
        }

        uint64_t pid = static_cast<uint64_t>(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return pid;
    }

    std::string get_env_var(std::string_view name) {
        std::wstring wname = utf8_to_wide(name);
        DWORD needed       = GetEnvironmentVariableW(wname.c_str(), nullptr, 0);
        if (needed == 0) return {};
        std::wstring buf(static_cast<size_t>(needed), L'\0');
        DWORD written = GetEnvironmentVariableW(wname.c_str(), buf.data(), needed);
        buf.resize(static_cast<size_t>(written));
        return wide_to_utf8(buf);
    }
}
