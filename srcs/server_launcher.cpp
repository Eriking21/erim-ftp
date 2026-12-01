#include "server_launcher.hpp"

#include "net_socket.hpp"
#include "process_mgr.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <thread>
#include <vector>

namespace erim::launcher
{
    namespace
    {
        std::string path_to_utf8(const std::filesystem::path& p) {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
        }

        std::filesystem::path resolve_cli_worker_exe() {
            auto self = erim::proc::get_self_executable_path();
            if (self.empty()) return {};
            auto dir = self.parent_path();
#if defined(_WIN32)
            auto cli_exe = dir / L"erim-ftp-cli.exe";
#else
            auto cli_exe = dir / "erim-ftp-cli";
#endif
            std::error_code ec;
            if (std::filesystem::exists(cli_exe, ec)) return cli_exe;
            return self;
        }
    } // namespace

    StartResult start_server_daemon(const StartRequest& req) {
        StartResult res;

        if (req.port == 0) {
            res.error = "Porta invalida (use 1..65535).";
            return res;
        }

        auto users = req.users;
        if (users.empty()) {
            users.push_back(erim::auth::UserRule{"", "", false}); // default ::r
        }

        std::error_code ec;
        auto            abs_dir = std::filesystem::weakly_canonical(req.dir, ec);
        if (ec || !std::filesystem::exists(abs_dir, ec)
            || !std::filesystem::is_directory(abs_dir, ec)) {
            res.error = "Pasta nao encontrada ou invalida: " + path_to_utf8(req.dir);
            return res;
        }

        if (auto existing = erim::reg::find_by_port(req.port)) {
            res.error = "Ja existe um servidor (" + existing->mode + ") rodando na porta "
                      + std::to_string(req.port) + " (PID " + std::to_string(existing->pid) + ").";
            return res;
        }

        auto worker_exe = resolve_cli_worker_exe();
        if (worker_exe.empty()) {
            res.error = "Executavel erim-ftp-cli nao encontrado.";
            return res;
        }

        auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        auto ready_path = erim::proc::get_state_directory()
                        / ("ready_" + std::to_string(erim::proc::get_current_pid())
                           + "_" + std::to_string(nonce) + ".tmp");

        std::string mode_str   = erim::cli::mode_to_string(req.mode);
        std::string dir_utf8   = path_to_utf8(abs_dir);
        std::string ready_str  = path_to_utf8(ready_path);
        std::string users_json = erim::auth::serialize_rules_json(users);

        std::vector<std::string> worker_args = {
            "--_worker",
            "--_ready=" + ready_str,
            "--mode=" + mode_str,
            "--port=" + std::to_string(req.port),
            "--dir=" + dir_utf8
        };

        std::string spawn_err;
        uint64_t    pid = erim::proc::spawn_detached_worker(
            worker_exe, worker_args, users_json, spawn_err
        );
        if (pid == 0) {
            res.error = "Falha ao iniciar processo em segundo plano: " + spawn_err;
            return res;
        }

        std::string status;
        auto        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            if (std::filesystem::exists(ready_path, ec)) {
                std::ifstream fin(ready_path);
                if (fin) {
                    std::getline(fin, status);
                    if (!status.empty()) break;
                }
            }
            if (!erim::proc::is_process_alive(pid)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }

        std::filesystem::remove(ready_path, ec);

        if (status != "OK") {
            erim::proc::stop_process(pid, 500);
            if (status.starts_with("ERR:")) {
                res.error = status.substr(4);
            }
            else {
                res.error = "Servidor nao respondeu ao inicializar na porta "
                          + std::to_string(req.port) + ".";
            }
            return res;
        }

        res.record.pid           = pid;
        res.record.port          = req.port;
        res.record.mode          = mode_str;
        res.record.users_summary = erim::auth::format_rules_summary(users);
        res.record.dir           = dir_utf8;
        res.record.started_at    = erim::reg::current_timestamp_utc();
        erim::reg::register_server(res.record);

        res.lan_ip = "127.0.0.1";
        {
            erim::net::NetGuard ng;
            res.lan_ip = erim::net::get_local_lan_ip();
        }
        res.ok = true;
        return res;
    }

    bool stop_server_by_port(uint16_t port, std::string& message_out) {
        auto rec = erim::reg::find_by_port(port);
        if (!rec) {
            message_out = "Nenhum servidor ativo encontrado na porta "
                        + std::to_string(port) + ".";
            return false;
        }
        if (erim::proc::stop_process(rec->pid)) {
            erim::reg::unregister_port(port);
            message_out = "Servidor " + rec->mode + " na porta " + std::to_string(port)
                        + " (PID " + std::to_string(rec->pid) + ") encerrado.";
            return true;
        }
        message_out = "Falha ao encerrar o processo PID " + std::to_string(rec->pid) + ".";
        return false;
    }

    int stop_all_servers(std::string& message_out) {
        auto records = erim::reg::load_active_records();
        if (records.empty()) {
            message_out = "Nenhum servidor ativo encontrado.";
            return 0;
        }
        int stopped = 0;
        for (const auto& r : records) {
            if (erim::proc::stop_process(r.pid)) {
                erim::reg::unregister_port(r.port);
                ++stopped;
            }
        }
        message_out = std::to_string(stopped) + " servidor(es) encerrado(s).";
        return stopped;
    }
}
